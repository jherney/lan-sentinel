"""Network probes and diagnostics shared by the collector and web API.

Every helper here is bounded (timeouts / size limits) because it runs inside a
daemon or an HTTP request on a LAN-exposed dashboard. User-supplied targets are
restricted to private/loopback addresses to avoid turning the dashboard into an
open proxy.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from typing import Optional

from netcore import is_virtual_iface

MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
PING_STATS_RE = re.compile(r"(\d+)\s+packets transmitted,\s*(\d+)\s+(?:packets )?received")
PING_RTT_RE = re.compile(r"(?:rtt|round-trip)\s+min/avg/max[^=]*=\s*[\d.]+/([\d.]+)/")


def resolve_private_target(target: str) -> tuple[Optional[str], str]:
    """Resolve to ONE private/loopback/link-local IP. Returns (ip, "") or (None, error).

    Callers must connect to the returned IP, not the hostname, so a DNS answer
    cannot change between the check and the probe (DNS rebinding / SSRF).
    """
    target = (target or "").strip()
    if not target or not HOST_RE.fullmatch(target) or ".." in target or target.startswith("-"):
        return None, "Invalid target — use an IP or hostname (letters, digits, dots, dashes)"
    try:
        ips = [ipaddress.ip_address(target)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
        except Exception:
            return None, "Could not resolve target"
        ips = []
        for info in infos:
            try:
                ips.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                pass
        if not ips:
            return None, "Could not resolve target"
    for ip in ips:
        if ip.version == 6:
            # IPv6: only loopback, link-local and ULA. This also rejects
            # IPv4-mapped global addresses such as ::ffff:8.8.8.8.
            allowed = ip.is_loopback or ip.is_link_local or ip.is_private
        else:
            allowed = ip.is_private or ip.is_loopback or ip.is_link_local
        if not allowed:
            return None, "Only private/LAN targets are allowed"
    return str(ips[0]), ""


def validate_private_target(target: str) -> tuple[bool, str]:
    """Only LAN/private/loopback targets. Blocks SSRF via the tools API."""
    ip, err = resolve_private_target(target)
    return ip is not None, err


def parse_ping(output: str) -> tuple[bool, Optional[float]]:
    """Parse `ping -c N` output into (any replies, average RTT ms)."""
    m = PING_STATS_RE.search(output)
    if not m:
        return False, None
    received = int(m.group(2))
    rtt = None
    r = PING_RTT_RE.search(output)
    if r:
        try:
            rtt = round(float(r.group(1)), 2)
        except ValueError:
            pass
    return received > 0, rtt


def ping_host(host: str, count: int = 1, timeout: int = 1) -> tuple[bool, Optional[float], str]:
    """ bounded ICMP probe. Returns (ok, avg_rtt_ms, raw_output). """
    try:
        proc = subprocess.run(
            ["ping", "-n", "-c", str(count), "-W", str(timeout), "-q", "--", host],
            capture_output=True, text=True, timeout=count * timeout + 3,
        )
        out = proc.stdout + proc.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return False, None, str(e)
    ok, rtt = parse_ping(out)
    return ok, rtt, out


def run_traceroute(host: str, max_hops: int = 8) -> str:
    try:
        proc = subprocess.run(
            ["traceroute", "-n", "-q", "1", "-w", "1", "-m", str(max_hops), "--", host],
            capture_output=True, text=True, timeout=20,
        )
        return (proc.stdout + proc.stderr).strip() or "No traceroute output"
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return f"traceroute failed: {e}"


def tcp_check(host: str, port: int, timeout: float = 2.0) -> str:
    if not 1 <= port <= 65535:
        return "Port must be 1-65535"
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return f"TCP {host}:{port} — open (connected)"
    except Exception as e:
        return f"TCP {host}:{port} — closed/filtered ({type(e).__name__})"


def dns_lookup(name: str) -> str:
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        ips = sorted({str(i[4][0]) for i in infos})
        return name + " -> " + ", ".join(ips) if ips else "No address"
    except Exception as e:
        return f"Lookup failed: {e}"


def build_wol_packet(mac: str) -> bytes:
    """Classic Wake-on-LAN magic packet: 6xFF + MAC repeated 16 times."""
    if not MAC_RE.fullmatch(mac or ""):
        raise ValueError("Invalid MAC address")
    return b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16


def send_wol(mac: str, ip: str = "") -> tuple[bool, str]:
    """Broadcast a magic packet to the LAN (and the device's /24 broadcast)."""
    try:
        packet = build_wol_packet(mac)
    except ValueError as e:
        return False, str(e)
    targets = ["255.255.255.255"]
    if ip and re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", ip):
        subnet_bcast = ".".join(ip.split(".")[:3] + ["255"])
        if subnet_bcast not in targets:
            targets.append(subnet_bcast)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for target in targets:
                sock.sendto(packet, (target, 9))
        return True, "Magic packet sent to " + ", ".join(targets)
    except Exception as e:
        return False, f"Wake failed: {e}"


def parse_mdns_services(output: str) -> list[dict]:
    """Parse `avahi-browse -artp` '=' records, skipping virtual interfaces."""
    services: list[dict] = []
    for line in (output or "").splitlines():
        parts = line.split(";")
        if len(parts) < 9 or parts[0] != "=":
            continue
        iface, ipver, name, stype, _domain, host, ip, port = parts[1:9]
        if ipver != "IPv4" or is_virtual_iface(iface) or ip.startswith("127."):
            continue
        try:
            port_num = int(port)
        except ValueError:
            continue
        services.append({
            "name": name.strip('"'), "service_type": stype,
            "host": host, "ip": ip, "port": port_num,
        })
    return services


def scan_mdns_services(timeout: int = 15) -> list[dict] | None:
    """Return the service snapshot, or None if the scan could not run.

    None is distinct from an empty list: an empty list means "avahi worked and
    found no services", while None means "avahi missing/failed" so the caller
    can keep the last good snapshot instead of wiping it.
    """
    try:
        proc = subprocess.run(
            ["avahi-browse", "-artp"], capture_output=True, text=True, timeout=timeout
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return parse_mdns_services(proc.stdout)


def diff_ports(previous: set[int], current: set[int]) -> tuple[set[int], set[int]]:
    """Return (newly opened, newly closed) ports between two scans."""
    return current - previous, previous - current
