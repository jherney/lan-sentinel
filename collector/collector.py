#!/usr/bin/env python3
"""LAN Sentinel collector daemon — polls ARP/DNS/ports, detects anomalies, writes SQLite."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import re
import json
import time
import signal
import threading
import subprocess
import urllib.request
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from netcore import (
    init_db, scan_arp, scan_dhcp_leases, get_hostname, get_vendor, scan_ports,
    get_gateway_ips, mark_gateways, upsert_device, add_dns_query, add_alert,
    add_port_scan, alert_recently_fired, get_recent_devices, set_meta,
    add_ping_sample, now_iso, read_iface_rates, add_iface_samples, replace_services,
    set_device_status, get_device_statuses, get_last_port_scan, prune_old_data,
    Device, DnsQuery, Alert, DB_PATH,
)
from nettools import ping_host, scan_mdns_services, diff_ports

# -------- Config --------
POLL_INTERVAL = 15          # seconds between ARP scans
PORT_SCAN_INTERVAL = 300    # seconds between port scans (5 min)
DNS_POLL_INTERVAL = 2       # seconds between DNS log checks
ALERT_COOLDOWN = 300        # dedup window for repeat alerts (seconds)
PING_INTERVAL = 30          # gateway + internet RTT samples
BANDWIDTH_INTERVAL = 5      # interface counter samples
REACH_INTERVAL = 60         # per-device ICMP reachability
MDNS_INTERVAL = int(os.environ.get("LAN_SENTINEL_MDNS_INTERVAL", "300"))  # seconds; LAN_SENTINEL_MDNS_INTERVAL overrides
DOWN_THRESHOLD = 3          # consecutive failed pings before "device down"
INTERNET_TARGET = "1.1.1.1"  # override with LAN_SENTINEL_INTERNET_TARGET
# Known-bad domains only (add your own). Ad/tracker domains are intentionally not
# listed: they are noise, not threats, and would raise a "critical" alert per query.
THREAT_DOMAINS = {"malware-c2.example"}
WEBHOOK_URL = os.environ.get("LAN_SENTINEL_WEBHOOK_URL", "").strip()
DNS_QUERY_RE = re.compile(r"query\[(\w+)\]\s+(\S+)\s+from\s+(\S+)")
# ------------------------


SUSPICIOUS_PORTS = {23, 3389, 5900}  # telnet, RDP, VNC


def notify_webhook(alert: dict) -> None:
    """POST one alert to LAN_SENTINEL_WEBHOOK_URL. Never blocks the collector."""
    if not WEBHOOK_URL:
        return
    try:
        req = urllib.request.Request(
            WEBHOOK_URL,
            data=json.dumps(alert).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status >= 400:
                print(f"[{datetime.now()}] Webhook returned HTTP {resp.status}", flush=True)
    except Exception as e:
        print(f"[{datetime.now()}] Webhook failed: {e}", flush=True)


def fire_alert(category: str, level: str, message: str, *, ip: str = "", mac: str = "",
               cooldown: int | None = ALERT_COOLDOWN, dedupe_by: str = "mac") -> int | None:
    """Raise an alert unless the same category fired for this device within `cooldown`.

    cooldown=None always fires. dedupe_by picks which device key the guard uses.
    """
    if cooldown is not None:
        key = {"device_ip": ip} if dedupe_by == "ip" else {"device_mac": mac}
        if alert_recently_fired(category, within_secs=cooldown, **key):
            return None
    ts = now_iso()
    alert_id = add_alert(Alert(timestamp=ts, level=level, category=category,
                    message=message, device_ip=ip, device_mac=mac))
    if WEBHOOK_URL:
        payload = {
            "id": alert_id, "timestamp": ts, "level": level,
            "category": category, "message": message, "device_ip": ip, "device_mac": mac,
        }
        threading.Thread(target=notify_webhook, args=(payload,), daemon=True).start()
    return alert_id


def is_threat(domain: str) -> bool:
    """Exact or subdomain match — 'evil.com' must not match 'notevil.com'."""
    domain = domain.lower().rstrip(".")
    return any(domain == t or domain.endswith("." + t) for t in THREAT_DOMAINS)


def find_mac_spoofs(devices: list[Device]) -> dict[str, list[str]]:
    """Return MAC -> IPs for any MAC appearing on more than one address."""
    mac_ips: dict[str, list[str]] = {}
    for dev in devices:
        ips = mac_ips.setdefault(dev.mac, [])
        if dev.ip not in ips:
            ips.append(dev.ip)
    return {mac: ips for mac, ips in mac_ips.items() if len(ips) > 1}


class DnsMonitor(threading.Thread):
    """Tails DNS query logs. Prefers dnsmasq/syslog files, falls back to journalctl.

    Reports its active source via meta('dns_source') so the UI can show when
    DNS monitoring is unavailable instead of silently showing nothing.
    """

    FILE_CANDIDATES = ["/var/log/dnsmasq.log", "/var/log/syslog", "/var/log/messages"]

    def __init__(self, stop_event: threading.Event):
        super().__init__(daemon=True, name="dns-monitor")
        self.stop_event = stop_event
        self.source = "none"

    def run(self):
        while not self.stop_event.is_set():
            try:
                log_file = next((p for p in self.FILE_CANDIDATES
                                 if Path(p).exists() and os.access(p, os.R_OK)), None)
                if log_file:
                    self.source = log_file
                    set_meta("dns_source", log_file)
                    self._tail_file(log_file)
                else:
                    self.source = "journalctl"
                    set_meta("dns_source", "journalctl (dnsmasq)")
                    self._tail_journal()
            except Exception as e:
                print(f"[{datetime.now()}] DNS monitor error: {e}", flush=True)
                set_meta("dns_source", f"error: {e}")
            self.stop_event.wait(DNS_POLL_INTERVAL)

    def _process_line(self, line: str):
        m = DNS_QUERY_RE.search(line)
        if not m:
            return
        qtype, domain, src_ip = m.groups()
        now = now_iso()
        add_dns_query(DnsQuery(timestamp=now, src_ip=src_ip, domain=domain,
                               query_type=qtype, answer=""))
        if is_threat(domain):
            fire_alert("dns_threat", "critical", f"Threat domain queried: {domain} by {src_ip}",
                       ip=src_ip, dedupe_by="ip")

    def _tail_file(self, path: str):
        """Tail from EOF; handle rotation/truncation; stop if file unreadable."""
        pos = os.path.getsize(path)  # start at end — never replay history
        inode = os.stat(path).st_ino
        while not self.stop_event.is_set():
            try:
                st = os.stat(path)
                if st.st_ino != inode or st.st_size < pos:
                    pos, inode = 0, st.st_ino  # rotated/truncated
                with open(path, "r", errors="replace") as f:
                    f.seek(pos)
                    for line in f:
                        self._process_line(line)
                    pos = f.tell()
            except (PermissionError, FileNotFoundError):
                return
            self.stop_event.wait(DNS_POLL_INTERVAL)

    def _tail_journal(self):
        """Follow the systemd journal for dnsmasq query lines (new entries only)."""
        import shutil
        if shutil.which("journalctl"):
            proc = subprocess.Popen(
                ["journalctl", "-f", "-n", "0", "--no-pager", "-o", "cat"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
            )
        else:
            set_meta("dns_source", "none (no journalctl available)")
            self.source = "none"
            self.stop_event.wait(30)
            return
        if proc.stdout is None:
            proc.terminate()
            return
        try:
            while not self.stop_event.is_set():
                line = proc.stdout.readline()
                if not line:
                    break
                if "dnsmasq" in line:
                    self._process_line(line)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


class PingMonitor(threading.Thread):
    """ICMP RTT samples for the gateway and an internet target."""

    def __init__(self, stop_event: threading.Event):
        super().__init__(daemon=True, name="ping-monitor")
        self.stop_event = stop_event

    def run(self):
        internet = os.environ.get("LAN_SENTINEL_INTERNET_TARGET", INTERNET_TARGET)
        last_prune = 0.0
        while not self.stop_event.is_set():
            try:
                targets = list(dict.fromkeys(get_gateway_ips() + [internet]))
                for target in targets:
                    ok, rtt, _ = ping_host(target, count=1, timeout=1)
                    add_ping_sample(target, rtt, ok)
                if time.time() - last_prune > 600:
                    prune_old_data(24)
                    last_prune = time.time()
            except Exception as e:
                print(f"[{datetime.now()}] Ping monitor error: {e}", flush=True)
            self.stop_event.wait(PING_INTERVAL)


class BandwidthMonitor(threading.Thread):
    """Rolling per-interface RX/TX rates from /proc/net/dev."""

    def __init__(self, stop_event: threading.Event):
        super().__init__(daemon=True, name="bandwidth-monitor")
        self.stop_event = stop_event

    def run(self):
        while not self.stop_event.is_set():
            try:
                add_iface_samples(read_iface_rates())
            except Exception as e:
                print(f"[{datetime.now()}] Bandwidth monitor error: {e}", flush=True)
            self.stop_event.wait(BANDWIDTH_INTERVAL)


class ReachabilityMonitor(threading.Thread):
    """Per-device ICMP health, uptime counters and down/up alerts."""

    def __init__(self, stop_event: threading.Event):
        super().__init__(daemon=True, name="reachability-monitor")
        self.stop_event = stop_event

    def run(self):
        while not self.stop_event.is_set():
            try:
                devices = get_recent_devices(500)
                with ThreadPoolExecutor(max_workers=8) as ex:
                    results = list(ex.map(lambda d: (d, ping_host(d.ip, count=1, timeout=1)), devices))
                previous = get_device_statuses()
                now = now_iso()
                for dev, (ok, rtt, _output) in results:
                    prior = previous.get(dev.mac, {})
                    ok_count = int(prior.get("ok_count", 0)) + 1 if ok else 0
                    fail_count = int(prior.get("fail_count", 0)) + 1 if not ok else 0
                    set_device_status(
                        dev.mac, ok, rtt, ok_count, fail_count,
                        now if ok else prior.get("last_ok", ""),
                        now if not ok else prior.get("last_fail", ""),
                    )
                    add_ping_sample(dev.ip, rtt, ok)
                    if fail_count == DOWN_THRESHOLD:
                        fire_alert("device_down", "warning",
                                   f"Device unreachable (ICMP): {dev.ip} ({dev.mac})",
                                   ip=dev.ip, mac=dev.mac)
                    if ok and int(prior.get("fail_count", 0)) >= DOWN_THRESHOLD:
                        fire_alert("device_up", "info",
                                   f"Device reachable again: {dev.ip} ({dev.mac})",
                                   ip=dev.ip, mac=dev.mac)
            except Exception as e:
                print(f"[{datetime.now()}] Reachability monitor error: {e}", flush=True)
            self.stop_event.wait(REACH_INTERVAL)


class MdnsMonitor(threading.Thread):
    """Snapshot mDNS/DNS-SD services advertised on physical LAN interfaces."""

    def __init__(self, stop_event: threading.Event):
        super().__init__(daemon=True, name="mdns-monitor")
        self.stop_event = stop_event

    def run(self):
        while not self.stop_event.is_set():
            try:
                services = scan_mdns_services()
                if services is None:
                    # avahi missing/failed: keep the last good snapshot rather
                    # than presenting an empty LAN as having no services.
                    print(f"[{datetime.now()}] mDNS scan failed; keeping previous snapshot", flush=True)
                    set_meta("mdns_last_scan_error", "scan failed; previous snapshot kept")
                else:
                    replace_services(services)
                    set_meta("mdns_last_scan", now_iso())
                    set_meta("mdns_last_scan_error", "")
            except Exception as e:
                print(f"[{datetime.now()}] mDNS monitor error: {e}", flush=True)
            self.stop_event.wait(MDNS_INTERVAL)


class Collector:
    def __init__(self):
        self.stop_event = threading.Event()
        self.known_macs: dict[str, str] = {}       # mac -> last IP
        self.known_hostnames: dict[str, str] = {}  # ip -> hostname
        self.last_port_scan = 0.0
        self._scan_lock = threading.Lock()
        self.threads: list[threading.Thread] = []

    def start(self):
        init_db()
        # Seed state from DB so restarts don't re-alert every device as "new"
        for dev in get_recent_devices(limit=1000):
            self.known_macs[dev.mac] = dev.ip
            if dev.hostname:
                self.known_hostnames[dev.ip] = dev.hostname
        print(f"[{datetime.now()}] LAN Sentinel collector started. DB: {DB_PATH} "
              f"({len(self.known_macs)} known devices)", flush=True)
        for cls in (DnsMonitor, PingMonitor, BandwidthMonitor, ReachabilityMonitor, MdnsMonitor):
            t = cls(self.stop_event)
            t.start()
            self.threads.append(t)
        self._main_loop()

    def stop(self):
        self.stop_event.set()
        # Give daemon threads a moment to finish in-flight work before exit.
        for t in self.threads:
            t.join(timeout=2)

    def _main_loop(self):
        while not self.stop_event.is_set():
            loop_start = time.time()
            try:
                set_meta("collector_heartbeat", now_iso())
                self._scan_arp()
                self._maybe_port_scan()
                set_meta("collector_heartbeat", now_iso())
            except Exception as e:
                print(f"[{datetime.now()}] Collector error: {e}", flush=True)
            elapsed = time.time() - loop_start
            self.stop_event.wait(max(0.5, POLL_INTERVAL - elapsed))

    def _scan_arp(self):
        """Poll ARP table: new devices, true MAC spoofing, IP/hostname changes."""
        devices = scan_arp()
        dhcp = scan_dhcp_leases()
        now = now_iso()

        # Enrich in parallel — serial DNS/mDNS lookups would stall the poll loop
        def enrich(dev: Device) -> Device:
            dev.hostname = dhcp.get(dev.mac, "") or get_hostname(dev.ip) or ""
            dev.vendor = get_vendor(dev.mac)
            dev.first_seen = now
            dev.last_seen = now
            return dev
        with ThreadPoolExecutor(max_workers=8) as ex:
            devices = list(ex.map(enrich, devices))

        # True spoofing = one MAC answering at several IPs in the SAME scan
        for mac, ips in find_mac_spoofs(devices).items():
            sample = next(d for d in devices if d.mac == mac)
            fire_alert("mac_spoof", "critical",
                       f"MAC {mac} seen on multiple IPs simultaneously: {', '.join(ips)}",
                       ip=sample.ip, mac=mac)

        for dev in devices:
            is_new = dev.mac not in self.known_macs
            old_ip = self.known_macs.get(dev.mac)
            self.known_macs[dev.mac] = dev.ip
            upsert_device(dev)

            if is_new:
                fire_alert("new_device", "warning",
                           f"New device: {dev.ip} ({dev.mac}) {dev.hostname} [{dev.vendor}]".replace("  ", " "),
                           ip=dev.ip, mac=dev.mac, cooldown=None)
            elif old_ip and old_ip != dev.ip:
                # DHCP lease move — informational, not spoofing
                fire_alert("ip_change", "info", f"{dev.mac} moved IP: {old_ip} -> {dev.ip}",
                           ip=dev.ip, mac=dev.mac)

            if dev.ip in self.known_hostnames and self.known_hostnames[dev.ip] != dev.hostname and dev.hostname:
                fire_alert("hostname_change", "info",
                           f"{dev.ip} hostname changed: {self.known_hostnames[dev.ip]} -> {dev.hostname}",
                           ip=dev.ip, mac=dev.mac)
            if dev.hostname:
                self.known_hostnames[dev.ip] = dev.hostname

        mark_gateways(get_gateway_ips())

    def _maybe_port_scan(self):
        """Dispatch periodic port scan to a worker thread (never blocks ARP polling)."""
        now_ts = time.time()
        if now_ts - self.last_port_scan < PORT_SCAN_INTERVAL:
            return
        if not self._scan_lock.acquire(blocking=False):
            return  # previous scan still running
        self.last_port_scan = now_ts
        targets = list(self.known_macs.items())
        threading.Thread(target=self._port_scan_worker, args=(targets,),
                         daemon=True, name="port-scan").start()

    def _port_scan_worker(self, targets: list[tuple[str, str]]):
        try:
            with ThreadPoolExecutor(max_workers=6) as ex:
                results = ex.map(lambda t: (t[0], t[1], scan_ports(t[1])), targets)
                for mac, ip, ports in results:
                    previous, prev_ts = get_last_port_scan(ip)
                    current = set(ports)
                    # A stale baseline (daemon restart / long outage) is not a real change
                    if prev_ts:
                        try:
                            age = (datetime.now() - datetime.fromisoformat(prev_ts)).total_seconds()
                        except ValueError:
                            age = 0
                        if age > 900:
                            previous = current
                    opened, closed = diff_ports(previous, current)
                    add_port_scan(ip, ports)  # store empty results too, so closures are visible
                    if opened:
                        fire_alert("port_opened", "warning", f"New open ports on {ip}: {sorted(opened)}",
                                   ip=ip, mac=mac, cooldown=3600)
                    if closed:
                        fire_alert("port_closed", "info", f"Ports no longer open on {ip}: {sorted(closed)}",
                                   ip=ip, mac=mac, cooldown=3600)
                    suspicious = [p for p in ports if p in SUSPICIOUS_PORTS]
                    if suspicious:
                        fire_alert("port_change", "warning", f"Suspicious open ports on {ip}: {suspicious}",
                                   ip=ip, mac=mac, cooldown=3600)
        except Exception as e:
            print(f"[{datetime.now()}] Port scan error: {e}", flush=True)
        finally:
            self._scan_lock.release()


if __name__ == "__main__":
    c = Collector()
    signal.signal(signal.SIGTERM, lambda *_: c.stop())
    try:
        c.start()
    except KeyboardInterrupt:
        pass
    finally:
        c.stop()
        print("\nCollector stopped.", flush=True)
