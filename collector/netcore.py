"""Core network data collection — reused by collector daemon and web app."""
import sqlite3
import subprocess
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional
import threading
from contextlib import closing

DB_PATH = Path(__file__).parent.parent / "data" / "lan_sentinel.db"
DB_PATH.parent.mkdir(exist_ok=True)

# Interfaces that are not physical LAN (docker bridges, VM nets, tunnels)
VIRTUAL_IFACE_PREFIXES = (
    "lo", "docker", "veth", "br-", "virbr", "tun", "tap",
    "cni", "flannel", "nomad", "vboxnet", "nerdctl", "podman",
)

@dataclass
class Device:
    ip: str
    mac: str
    hostname: str
    vendor: str
    first_seen: str
    last_seen: str
    is_trusted: bool = False
    is_gateway: bool = False

@dataclass
class DnsQuery:
    id: int = 0
    timestamp: str = ""
    src_ip: str = ""
    domain: str = ""
    query_type: str = ""
    answer: str = ""

@dataclass
class Alert:
    id: int = 0
    timestamp: str = ""
    level: str = ""  # info, warning, critical
    category: str = ""  # new_device, mac_spoof, ip_change, dns_threat, port_change, hostname_change
    message: str = ""
    device_ip: str = ""
    device_mac: str = ""
    acknowledged: bool = False

def _connect() -> sqlite3.Connection:
    """New connection; 10s busy timeout since collector and web write the same file."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=1000")
    return conn

def _db_retry(fn, attempts: int = 5) -> object:
    """Run db fn with exponential backoff on 'database is locked' errors.

    Sleeps 0.05s, 0.1s, 0.2s, 0.4s, 0.8s between retries (~1.55s total).
    """
    delay = 0.05
    last_err = None
    for attempt in range(attempts):
        try:
            return fn()
        except sqlite3.OperationalError as e:
            last_err = e
            if "locked" not in str(e).lower() or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay *= 2
    raise last_err

def init_db():
    """Create tables if they don't exist."""
    with closing(_connect()) as conn:
        conn.execute("PRAGMA wal_autocheckpoint=1000")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS devices (
                mac TEXT PRIMARY KEY,
                ip TEXT,
                hostname TEXT,
                vendor TEXT,
                first_seen TEXT,
                last_seen TEXT,
                is_trusted INTEGER DEFAULT 0,
                is_gateway INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS device_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT,
                ip TEXT,
                timestamp TEXT,
                FOREIGN KEY(mac) REFERENCES devices(mac)
            );
            CREATE TABLE IF NOT EXISTS dns_queries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                src_ip TEXT,
                domain TEXT,
                query_type TEXT,
                answer TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                level TEXT,
                category TEXT,
                message TEXT,
                device_ip TEXT,
                device_mac TEXT,
                acknowledged INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS port_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                target_ip TEXT,
                open_ports TEXT
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE IF NOT EXISTS ping_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                target TEXT,
                rtt_ms REAL,
                ok INTEGER
            );
            CREATE TABLE IF NOT EXISTS iface_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                iface TEXT,
                rx_bps REAL,
                tx_bps REAL
            );
            CREATE TABLE IF NOT EXISTS device_status (
                mac TEXT PRIMARY KEY,
                online INTEGER DEFAULT 0,
                rtt_ms REAL,
                ok_count INTEGER DEFAULT 0,
                fail_count INTEGER DEFAULT 0,
                last_ok TEXT,
                last_fail TEXT,
                updated TEXT
            );
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                service_type TEXT,
                host TEXT,
                ip TEXT,
                port INTEGER,
                timestamp TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_ping_target_time ON ping_samples(target, timestamp);
            CREATE INDEX IF NOT EXISTS idx_iface_time ON iface_samples(iface, timestamp);
            CREATE INDEX IF NOT EXISTS idx_dns_time ON dns_queries(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_cat ON alerts(category, device_mac, timestamp);
            CREATE INDEX IF NOT EXISTS idx_history_mac_time ON device_history(mac, timestamp);
        """)

# ---- MAC vendor lookup (cached OUI database) ----
_oui_cache: Optional[dict[str, str]] = None
_oui_lock = threading.Lock()

def _load_oui() -> dict[str, str]:
    """Load OUI prefixes once. Supports hwdata oui.txt and nmap-mac-prefixes."""
    oui: dict[str, str] = {}
    # Fedora/RHEL: /usr/share/hwdata/oui.txt — "286FB9     (base 16)\t\tVendor"
    hwdata = Path("/usr/share/hwdata/oui.txt")
    if hwdata.exists():
        try:
            with open(hwdata, encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = re.match(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$", line)
                    if m:
                        oui[m.group(1).upper()] = m.group(2).strip()
        except Exception:
            pass
    # nmap format: "286FB9 Vendor Name"
    nmap = Path("/usr/share/nmap/nmap-mac-prefixes")
    if nmap.exists():
        try:
            with open(nmap, encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split(maxsplit=1)
                    if len(parts) == 2 and re.fullmatch(r"[0-9A-Fa-f]{6}", parts[0]):
                        oui.setdefault(parts[0].upper(), parts[1].strip())
        except Exception:
            pass
    return oui

def get_vendor(mac: str) -> str:
    """Lookup MAC vendor from cached local OUI database."""
    global _oui_cache
    with _oui_lock:
        if _oui_cache is None:
            _oui_cache = _load_oui()
    prefix = mac.upper().replace(":", "").replace("-", "")[:6]
    return _oui_cache.get(prefix, "Unknown")

def is_virtual_iface(iface: str) -> bool:
    return iface.startswith(VIRTUAL_IFACE_PREFIXES)

def scan_arp() -> list[Device]:
    """Parse `ip -4 neigh show` for LAN devices (virtual interfaces excluded)."""
    devices = []
    seen: set[tuple[str, str]] = set()
    try:
        out = subprocess.check_output(["ip", "-4", "neigh", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.strip().split("\n"):
            # 192.168.1.5 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            m = re.match(r"(\S+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-f:]{17})\s+(\w+)", line, re.I)
            if m:
                ip, iface, mac, state = m.groups()
                if is_virtual_iface(iface):
                    continue
                if state.lower() in ("reachable", "stale", "delay", "probe"):
                    key = (ip, mac.lower())
                    if key in seen:  # same host reachable via multiple NICs
                        continue
                    seen.add(key)
                    devices.append(Device(
                        ip=ip, mac=mac.lower(), hostname="", vendor="",
                        first_seen="", last_seen="", is_gateway=False
                    ))
    except Exception:
        pass
    return devices

def get_gateway_ips() -> list[str]:
    """Default-route gateway IPs (may be multiple with multi-WAN)."""
    ips = []
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL)
        for m in re.finditer(r"default via (\S+)", out):
            if m.group(1) not in ips:
                ips.append(m.group(1))
    except Exception:
        pass
    return ips

def scan_dhcp_leases() -> dict[str, str]:
    """Parse dnsmasq leases file if present -> {mac: hostname}."""
    leases = {}
    for path in ["/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases"]:
        p = Path(path)
        if p.exists():
            try:
                for line in p.read_text().splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        mac = parts[1].lower()
                        hostname = parts[3] if parts[3] != "*" else ""
                        leases[mac] = hostname
            except Exception:
                pass
            break
    return leases

_hostname_cache: dict[str, tuple[str, float]] = {}  # ip -> (hostname, looked_up_at)
_HOSTNAME_RETRY_SECS = 600

def get_hostname(ip: str) -> str:
    """Reverse DNS (getent) then mDNS (avahi-resolve), cached with retry TTL."""
    now = time.time()
    cached = _hostname_cache.get(ip)
    if cached and (cached[0] or now - cached[1] < _HOSTNAME_RETRY_SECS):
        return cached[0]
    name = ""
    try:
        out = subprocess.check_output(
            ["getent", "hosts", ip], text=True, stderr=subprocess.DEVNULL, timeout=2
        )
        parts = out.strip().split()
        if len(parts) >= 2:
            name = parts[1]
    except Exception:
        pass
    if not name:
        try:
            out = subprocess.check_output(
                ["avahi-resolve", "-4", "-a", ip], text=True, stderr=subprocess.DEVNULL, timeout=2
            )
            parts = out.strip().split()
            if len(parts) >= 2:
                name = parts[1].rstrip(".")
        except Exception:
            pass
    _hostname_cache[ip] = (name, now)
    return name

DEFAULT_SCAN_PORTS = "22,23,80,443,3389,5900,8080,8443"

def scan_ports(target_ip: str, ports: str = DEFAULT_SCAN_PORTS) -> list[int]:
    """Quick TCP scan using nmap if available, else parallel socket connect."""
    open_ports = []
    try:
        out = subprocess.check_output(
            ["nmap", "-p", ports, "--open", "-oG", "-", target_ip],
            text=True, stderr=subprocess.DEVNULL, timeout=10
        )
        for line in out.splitlines():
            if "Ports:" in line:
                for part in line.split("Ports:")[1].split(","):
                    if "/open/" in part:
                        port = int(part.split("/")[0])
                        open_ports.append(port)
        return open_ports
    except Exception:
        pass
    # fallback: parallel socket connect scan
    import socket
    from concurrent.futures import ThreadPoolExecutor
    def check(port: int) -> Optional[int]:
        try:
            with socket.create_connection((target_ip, port), timeout=0.5):
                return port
        except Exception:
            return None
    with ThreadPoolExecutor(max_workers=8) as ex:
        for result in ex.map(check, map(int, ports.split(","))):
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports)

# Thread-safe DB access
_db_lock = threading.Lock()

def _db_select(query: str, params: tuple = ()) -> list[dict]:
    def work() -> list[dict]:
        with _db_lock:
            with closing(_connect()) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.execute(query, params)
                return [dict(row) for row in cur.fetchall()]
    return _db_retry(work)

def _db_exec(query: str, params: tuple = ()) -> int:
    def work() -> int:
        with _db_lock:
            with closing(_connect()) as conn:
                cur = conn.execute(query, params)
                conn.commit()
                return cur.lastrowid or 0
    return _db_retry(work)

def now_iso() -> str:
    return datetime.now().isoformat()

def _db_tx(fn):
    """Run fn(conn) under the DB lock in one committed transaction."""
    def work():
        with _db_lock:
            with closing(_connect()) as conn:
                result = fn(conn)
                conn.commit()
                return result
    return _db_retry(work)

def set_meta(key: str, value: str):
    _db_exec("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
             (key, value))

def get_meta(key: str, default: str = "") -> str:
    rows = _db_select("SELECT value FROM meta WHERE key=?", (key,))
    return rows[0]["value"] if rows else default

def upsert_device(dev: Device):
    now = now_iso()
    existing = _db_select("SELECT mac, ip, is_trusted, is_gateway FROM devices WHERE mac=?", (dev.mac,))
    if existing:
        row = existing[0]
        _db_exec("""
            UPDATE devices SET ip=?, hostname=?, vendor=?, last_seen=?
            WHERE mac=?
        """, (dev.ip, dev.hostname, dev.vendor, now, dev.mac))
        # record history if IP changed
        if row["ip"] != dev.ip:
            _db_exec("INSERT INTO device_history (mac, ip, timestamp) VALUES (?, ?, ?)",
                     (dev.mac, dev.ip, now))
    else:
        _db_exec("""
            INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen, is_trusted, is_gateway)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (dev.mac, dev.ip, dev.hostname, dev.vendor, now, now,
              int(dev.is_trusted), int(dev.is_gateway)))
        _db_exec("INSERT INTO device_history (mac, ip, timestamp) VALUES (?, ?, ?)",
                   (dev.mac, dev.ip, now))

def mark_gateways(gateway_ips: list[str]):
    """Set is_gateway=1 for devices whose IP is a default route, 0 for the rest."""
    placeholders = ",".join("?" for _ in gateway_ips)
    _db_exec(f"UPDATE devices SET is_gateway = CASE WHEN ip IN ({placeholders or "NULL"}) THEN 1 ELSE 0 END",
             tuple(gateway_ips))

def add_dns_query(dns: DnsQuery):
    _db_exec("""
        INSERT INTO dns_queries (timestamp, src_ip, domain, query_type, answer)
        VALUES (?, ?, ?, ?, ?)
    """, (dns.timestamp, dns.src_ip, dns.domain, dns.query_type, dns.answer))

def add_alert(alert: Alert) -> int:
    return _db_exec("""
        INSERT INTO alerts (timestamp, level, category, message, device_ip, device_mac, acknowledged)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (alert.timestamp, alert.level, alert.category, alert.message,
          alert.device_ip, alert.device_mac, int(alert.acknowledged)))

def alert_recently_fired(category: str, device_mac: str = "", device_ip: str = "", within_secs: int = 300) -> bool:
    """Dedup guard: same category+device alerted within the cooldown window?

    Matches on whichever device identifiers are provided (mac, ip, or both).
    """
    cutoff = datetime.fromtimestamp(time.time() - within_secs).isoformat()
    q = "SELECT id FROM alerts WHERE category=? AND timestamp>?"
    params: list = [category, cutoff]
    if device_mac:
        q += " AND device_mac=?"
        params.append(device_mac)
    if device_ip:
        q += " AND device_ip=?"
        params.append(device_ip)
    q += " LIMIT 1"
    return bool(_db_select(q, tuple(params)))

def add_port_scan(target_ip: str, open_ports: list[int]):
    _db_exec("""
        INSERT INTO port_scans (timestamp, target_ip, open_ports)
        VALUES (?, ?, ?)
    """, (now_iso(), target_ip, json.dumps(open_ports)))

def get_recent_devices(limit: int = 100) -> list[Device]:
    rows = _db_select("""
        SELECT mac, ip, hostname, vendor, first_seen, last_seen, is_trusted, is_gateway
        FROM devices ORDER BY last_seen DESC LIMIT ?
    """, (limit,))
    return [Device(**{**r, "is_trusted": bool(r["is_trusted"]), "is_gateway": bool(r["is_gateway"])}) for r in rows]

def get_recent_alerts(limit: int = 50, unacked_only: bool = False) -> list[Alert]:
    q = "SELECT * FROM alerts"
    params = []
    if unacked_only:
        q += " WHERE acknowledged=0"
    q += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    params.append(limit)
    rows = _db_select(q, tuple(params))
    return [Alert(**{**r, "acknowledged": bool(r["acknowledged"])}) for r in rows]

def get_dns_queries(limit: int = 200) -> list[DnsQuery]:
    rows = _db_select("""
        SELECT timestamp, src_ip, domain, query_type, answer
        FROM dns_queries ORDER BY timestamp DESC, id DESC LIMIT ?
    """, (limit,))
    return [DnsQuery(**r) for r in rows]

def get_device_history(mac: str, limit: int = 50) -> list[dict]:
    return _db_select("""
        SELECT ip, timestamp FROM device_history WHERE mac=? ORDER BY timestamp DESC LIMIT ?
    """, (mac, limit))

def acknowledge_alert(alert_id: int):
    _db_exec("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))

def set_device_trust(mac: str, trusted: bool):
    _db_exec("UPDATE devices SET is_trusted=? WHERE mac=?", (int(trusted), mac.lower()))

def get_stats() -> dict:
    row = _db_select("""
        SELECT
            (SELECT COUNT(*) FROM devices) AS devices,
            (SELECT COUNT(*) FROM alerts) AS alerts_total,
            (SELECT COUNT(*) FROM alerts WHERE acknowledged=0) AS alerts_unacked,
            (SELECT COUNT(*) FROM dns_queries) AS dns_queries,
            (SELECT COUNT(*) FROM device_status WHERE online=1) AS online,
            (SELECT COUNT(*) FROM services) AS services
    """)
    return row[0] if row else {
        "devices": 0, "alerts_total": 0, "alerts_unacked": 0,
        "dns_queries": 0, "online": 0, "services": 0,
    }

# ---- Health, bandwidth, mDNS services ----

def add_ping_sample(target: str, rtt_ms: Optional[float], ok: bool):
    _db_exec("INSERT INTO ping_samples (timestamp, target, rtt_ms, ok) VALUES (?, ?, ?, ?)",
             (now_iso(), target, rtt_ms, int(bool(ok))))

def get_ping_samples(target: str = "", minutes: int = 60, limit: int = 1000) -> list[dict]:
    cutoff = datetime.fromtimestamp(time.time() - max(1, minutes) * 60).isoformat()
    q = "SELECT timestamp, target, rtt_ms, ok FROM ping_samples WHERE timestamp>?"
    params: list = [cutoff]
    if target:
        q += " AND target=?"
        params.append(target)
    q += " ORDER BY timestamp ASC, id ASC LIMIT ?"
    params.append(limit)
    return _db_select(q, tuple(params))

def get_ping_summary(target: str, minutes: int = 1440) -> dict:
    rows = get_ping_samples(target, minutes, limit=100000)
    if not rows:
        return {"samples": 0, "uptime_pct": None, "avg_rtt_ms": None,
                "min_rtt_ms": None, "max_rtt_ms": None}
    ok = [r["rtt_ms"] for r in rows if r["ok"] and r["rtt_ms"] is not None]
    good = sum(1 for r in rows if r["ok"])
    return {
        "samples": len(rows),
        "uptime_pct": round(100.0 * good / len(rows), 1),
        "avg_rtt_ms": round(sum(ok) / len(ok), 2) if ok else None,
        "min_rtt_ms": round(min(ok), 2) if ok else None,
        "max_rtt_ms": round(max(ok), 2) if ok else None,
    }

_prev_iface_counters: dict[str, tuple[float, int, int]] = {}
_prev_iface_lock = threading.Lock()

def read_iface_rates(proc_path: str = "/proc/net/dev") -> list[dict]:
    """Instantaneous RX/TX bits per second from kernel interface counters."""
    now = time.monotonic()
    rates = []
    try:
        with open(proc_path, encoding="utf-8") as f:
            lines = f.read().splitlines()[2:]
    except OSError:
        return []
    for line in lines:
        if ":" not in line:
            continue
        name, numbers = line.split(":", 1)
        name = name.strip()
        fields = numbers.split()
        if is_virtual_iface(name) or len(fields) < 16:
            continue
        try:
            rx, tx = int(fields[0]), int(fields[8])
        except ValueError:
            continue
        with _prev_iface_lock:
            prev = _prev_iface_counters.get(name)
            _prev_iface_counters[name] = (now, rx, tx)
        if prev and now > prev[0]:
            dt = now - prev[0]
            rx_bps = round(max(0, rx - prev[1]) * 8 / dt, 1)
            tx_bps = round(max(0, tx - prev[2]) * 8 / dt, 1)
        else:
            rx_bps = tx_bps = 0.0
        rates.append({"iface": name, "rx_bps": rx_bps, "tx_bps": tx_bps})
    return rates

def add_iface_samples(samples: list[dict]):
    if not samples:
        return
    now = now_iso()
    _db_tx(lambda conn: conn.executemany(
        "INSERT INTO iface_samples (timestamp, iface, rx_bps, tx_bps) VALUES (?, ?, ?, ?)",
        [(now, s["iface"], s["rx_bps"], s["tx_bps"]) for s in samples],
    ))

def get_iface_samples(minutes: int = 10, limit: int = 1000) -> list[dict]:
    cutoff = datetime.fromtimestamp(time.time() - max(1, minutes) * 60).isoformat()
    return _db_select("""
        SELECT timestamp, iface, rx_bps, tx_bps FROM iface_samples
        WHERE timestamp > ? ORDER BY timestamp ASC, id ASC LIMIT ?
    """, (cutoff, limit))

def set_device_status(mac: str, online: bool, rtt_ms: Optional[float],
                      ok_count: int, fail_count: int,
                      last_ok: str = "", last_fail: str = ""):
    _db_exec("""
        INSERT INTO device_status (mac, online, rtt_ms, ok_count, fail_count, last_ok, last_fail, updated)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(mac) DO UPDATE SET online=excluded.online, rtt_ms=excluded.rtt_ms,
            ok_count=excluded.ok_count, fail_count=excluded.fail_count,
            last_ok=excluded.last_ok, last_fail=excluded.last_fail, updated=excluded.updated
    """, (mac, int(bool(online)), rtt_ms, ok_count, fail_count, last_ok, last_fail,
          now_iso()))

def get_device_statuses() -> dict[str, dict]:
    return {r["mac"]: r for r in _db_select("SELECT * FROM device_status")}

def replace_services(services: list[dict]):
    """Replace the mDNS service snapshot atomically."""
    now = now_iso()
    def work(conn):
        conn.execute("DELETE FROM services")
        conn.executemany(
            """INSERT INTO services (name, service_type, host, ip, port, timestamp)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [(s["name"], s["service_type"], s["host"], s["ip"], s["port"], now)
             for s in services],
        )
    _db_tx(work)

def get_services(limit: int = 200) -> list[dict]:
    return _db_select("""
        SELECT name, service_type, host, ip, port, timestamp FROM services
        ORDER BY service_type, name LIMIT ?
    """, (limit,))

def get_last_port_scan(ip: str) -> tuple[set[int], str]:
    rows = _db_select("SELECT open_ports, timestamp FROM port_scans WHERE target_ip=? ORDER BY id DESC LIMIT 1",
                      (ip,))
    if not rows:
        return set(), ""
    try:
        return set(json.loads(rows[0]["open_ports"])), rows[0]["timestamp"]
    except (ValueError, TypeError):
        return set(), rows[0]["timestamp"]

def get_last_open_ports(ip: str) -> set[int]:
    return get_last_port_scan(ip)[0]

def get_port_scan_history(ip: str, limit: int = 20) -> list[dict]:
    """Recent port scans for one IP, newest first, with parsed port lists."""
    rows = _db_select("""
        SELECT id, timestamp, open_ports FROM port_scans
        WHERE target_ip=? ORDER BY id DESC LIMIT ?
    """, (ip, limit))
    history = []
    for r in rows:
        try:
            ports = sorted(set(json.loads(r["open_ports"])))
        except (ValueError, TypeError):
            ports = []
        history.append({"id": r["id"], "timestamp": r["timestamp"], "ports": ports})
    return history

def prune_old_data(hours: int = 24):
    """Bound every growing table so long-running collectors don't fill the disk."""
    def cutoff(h: float) -> str:
        return datetime.fromtimestamp(time.time() - max(1, h) * 3600).isoformat()
    sample_cut, log_cut, alert_cut = cutoff(hours), cutoff(24 * 7), cutoff(24 * 30)
    unacked_cut = cutoff(24 * 90)
    def work(conn):
        conn.execute("DELETE FROM ping_samples WHERE timestamp<?", (sample_cut,))
        conn.execute("DELETE FROM iface_samples WHERE timestamp<?", (sample_cut,))
        conn.execute("DELETE FROM dns_queries WHERE timestamp<?", (log_cut,))
        conn.execute("DELETE FROM port_scans WHERE timestamp<?", (log_cut,))
        # Acknowledged alerts age out after 30 days. Unacked ones get a
        # longer 90-day retention so a genuinely unacknowledged incident is
        # never silently dropped, but the table still cannot grow forever.
        conn.execute("DELETE FROM alerts WHERE acknowledged=1 AND timestamp<?", (alert_cut,))
        conn.execute("DELETE FROM alerts WHERE acknowledged=0 AND timestamp<?", (unacked_cut,))
        conn.execute("DELETE FROM device_history WHERE timestamp<?", (alert_cut,))
    _db_tx(work)

def get_uptime_pcts(targets: list[str], minutes: int = 1440) -> dict[str, Optional[float]]:
    """Uptime % per target in one query (replaces a get_ping_summary call per device)."""
    if not targets:
        return {}
    cutoff = datetime.fromtimestamp(time.time() - max(1, minutes) * 60).isoformat()
    marks = ",".join("?" for _ in targets)
    rows = _db_select(
        f"SELECT target, COUNT(*) AS n, SUM(ok) AS good FROM ping_samples "
        f"WHERE timestamp>? AND target IN ({marks}) GROUP BY target", (cutoff, *targets))
    pcts = {r["target"]: round(100.0 * r["good"] / r["n"], 1) for r in rows}
    return {t: pcts.get(t) for t in targets}

if __name__ == "__main__":
    init_db()
    print("DB initialized at", DB_PATH)
