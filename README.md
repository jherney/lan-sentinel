# LAN Sentinel

**Always-on LAN monitor** — device presence, MAC spoofing, DNS threats, interface traffic,
per-device availability/RTT, mDNS services, Wake-on-LAN, port changes, and LAN-only network
diagnostics. Built from your existing toolkit (arp_viewer, lan_scanner, wifi-sniffer, hackcheck, system-dashboard patterns).

## Architecture

```
lan-sentinel/
├── collector/          # Background daemon (polling + detection)
│   ├── netcore.py      # Shared DB + scanning logic
│   ├── nettools.py     # Probes: ping/traceroute/TCP/DNS/WoL/mDNS, SSRF guard
│   └── collector.py    # Main polling loop + health/bandwidth/mDNS threads
├── web/                # Flask dashboard + SSE
│   ├── app.py          # REST API + SSE stream
│   ├── templates/index.html
│   └── static/
│       ├── style.css   # Terminal/cyberpunk theme
│       └── app.js      # Vanilla JS, real-time updates
├── data/               # SQLite database (auto-created)
├── tests/              # stdlib unittest suite (no pytest needed)
├── start.sh            # One-command startup (dev)
├── lan-sentinel.service       # Systemd: web UI
└── lan-sentinel-collector.service  # Systemd: collector daemon
```

## Features

| Category | Detection |
|----------|-----------|
| **Device presence** | ARP polling every 15s — new device, IP change (info), hostname change |
| **MAC spoofing** | Same MAC on multiple IPs *in the same scan* → critical alert (DHCP lease moves are info, not spoofing) |
| **DNS threats** | Tail dnsmasq/syslog files, fallback `journalctl -f` — queries to known bad domains (ads, trackers, C2) |
| **Port anomalies** | Periodic parallel port scan (background thread) — alerts on telnet/RDP/VNC exposed, plus new/closed ports against the previous scan |
| **Trust workflow** | One-click trust/untrust per device; gateway auto-detected from default route |
| **Availability + RTT** | ICMP to gateway + `1.1.1.1` every 30s; per-device reachability every 60s; online/offline badge, 24h uptime %, RTT charts; down/up alerts after 3 failed polls |
| **Live traffic** | RX/TX bits-per-second per physical interface from `/proc/net/dev`, sampled every 5s, 10-minute rolling chart |
| **Wake-on-LAN** | One-click magic-packet broadcast to a known device (UDP 9, 10s cooldown; needs NIC/BIOS WoL support) |
| **Network tools** | Ping, traceroute, TCP connect, DNS lookup from the dashboard — private/LAN targets only (SSRF guard), 2 concurrent probes max |
| **mDNS services** | `avahi-browse` snapshot every 5 min — DNS-SD name/type/host/port, virtual interfaces filtered; a failed scan keeps the last good snapshot |
| **Port history** | Last open ports and the last 50 scans per device in the details modal |
| **Alerts out-of-band** | Optional JSON webhook (`LAN_SENTINEL_WEBHOOK_URL`) on every new alert |
| **Export/backup** | CSV exports for devices/alerts and a consistent SQLite snapshot endpoint |

Alerts are deduplicated per device/category (5 min cooldown, 1 h for ports). Collector state is
seeded from the DB on startup, so restarts never re-alert known devices. Stale port baselines
(>15 min old, e.g. after a daemon restart) are skipped so they cannot produce false changes.
Docker/VM bridge interfaces and duplicate multi-NIC ARP entries are filtered out.
Ping/interface samples are pruned after 24h; DNS queries and port scans after 7 days;
acknowledged alerts after 30 days; unacked alerts after 90 days.
Target validation accepts private/loopback IPv4 and IPv6 (loopback, link-local, ULA) only —
global IPv6 addresses are rejected.

## Quick Start (Development)

```bash
cd ~/lan-sentinel
./start.sh
# → Collector PID: XXXX
# → Web UI PID: YYYY
# → Open http://127.0.0.1:5001
```

Requires:
- Python 3.10+; `ping`, `traceroute`, `avahi-browse` for the new probes (optional — probes degrade gracefully if absent)
- Tests: `.venv/bin/python -m unittest discover -s tests -v` (stdlib only)
- `nmap` optional — falls back to a parallel socket connect scan (`sudo dnf install nmap`)
- MAC vendors come from `/usr/share/hwdata/oui.txt` (Fedora `hwdata` package) or nmap's OUI file
- DNS monitoring needs a **local resolver that logs queries** (dnsmasq/Pi-hole):
  - `/var/log/dnsmasq.log` or `/var/log/syslog` readable → file tail
  - else `journalctl -f` is followed for dnsmasq lines (works for users in `systemd-journal`/`adm`)
  - if your router does DNS (no local resolver), the DNS panel stays empty and the header
    badge shows the active source — queries are only visible on the resolver itself

## Always-On Deploy (no sudo — user units)

User units are already installed at `~/.config/systemd/user/`, enabled, and running.
Linger is on (`loginctl show-user $USER -p Linger`), so both survive logout and reboot.

```bash
systemctl --user status lan-sentinel-collector lan-sentinel
systemctl --user restart lan-sentinel-collector lan-sentinel
journalctl --user -u lan-sentinel-collector -f
journalctl --user -u lan-sentinel -f
# edit: ~/.config/systemd/user/lan-sentinel{,-collector}.service
# apply: systemctl --user daemon-reload && systemctl --user restart lan-sentinel-collector lan-sentinel
```

Logs also go to `data/collector.log` and `data/web.log`.

## Production Deploy (systemd, system-wide, optional)

Only needed if you want the monitor running before any user logs in. Requires sudo.

```bash
# Install services
sudo cp lan-sentinel*.service /etc/systemd/system/
sudo systemctl daemon-reload

# Enable + start
sudo systemctl enable --now lan-sentinel-collector lan-sentinel

# Check status
sudo systemctl status lan-sentinel-collector
sudo systemctl status lan-sentinel

# Logs
journalctl -u lan-sentinel-collector -f
journalctl -u lan-sentinel -f
```

Services run as your user, write only to `~/lan-sentinel/data/`, with minimal capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN` for ARP/nmap).

## Production System-wide Deploy (gunicorn + systemd)

For production, run the web dashboard under gunicorn via a systemd unit (the collector unit stays as-is):

```bash
# System-wide gunicorn unit: /etc/systemd/system/lan-sentinel.service
[Unit]
Description=LAN Sentinel Network Monitor (gunicorn)
After=network-online.target
Wants=network-online.target

[Service]
User=jherney
Group=jherney
WorkingDirectory=/home/jherney/lan-sentinel
Environment=LAN_SENTINEL_TOKEN=abc12def34567890abcdef1234567890abcdef12
Environment=LAN_SENTINEL_HOST=0.0.0.0
ExecStart=/home/jherney/lan-sentinel/.venv/bin/gunicorn -w 1 --bind 0.0.0.0:5001 --access-logfile /home/jherney/lan-sentinel/data/web.log web.app:app
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/home/jherney/lan-sentinel/data

[Install]
WantedBy=multi-user.target

# Enable & start
sudo cp lan-sentinel*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now lan-sentinel

# Check status
systemctl status lan-sentinel
```

## Production WSGI (gunicorn)

For production deployments, run the Flask app under gunicorn instead of `app.run()`:

```bash
# Install gunicorn
$ pip install gunicorn

# Production bind example
LAN_SENTINEL_HOST=0.0.0.0 LAN_SENTINEL_TOKEN=abc12def34567890abcdef1234567890abcdef12 \
    gunicorn -w 1 --bind 0.0.0.0:5001 --access-logfile /home/jherney/lan-sentinel/data/web.log \
             web.app:app
```

See the Systemd System-wide section below for a sample unit file.

## LAN Access

The web UI binds `127.0.0.1:5001` by default. To serve other devices, set a token and a bind address:

```bash
LAN_SENTINEL_HOST=0.0.0.0 LAN_SENTINEL_TOKEN=$(openssl rand -hex 16) ./start.sh
sudo firewall-cmd --add-port=5001/tcp --permanent && sudo firewall-cmd --reload
```

Open `http://<server-lan-ip>:5001/login` once per browser and enter the token; it sets a session cookie (the token never appears in a URL or log).
The app refuses to bind a non-local address without a token. Cross-origin POSTs are rejected.

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/stats` | Device/alert/DNS/online/service counts |
| GET | `/api/status` | Collector heartbeat, DNS source, gateway IPs, mDNS scan time |
| GET | `/api/devices` | Devices with online/RTT/24h uptime fields |
| GET | `/api/bandwidth?minutes=10` | Interface RX/TX bps samples |
| GET | `/api/ping?target=&minutes=60` | RTT samples + uptime summary (defaults to gateway) |
| GET | `/api/services` | Latest mDNS/DNS-SD service snapshot |
| POST | `/api/tools` | `{"kind":"ping|traceroute|tcp|dns","target":"<LAN IP>","port":80}` — private targets only |
| POST | `/api/device/<mac>/wake` | Send WoL magic packet (10s cooldown) |
| GET | `/api/alerts` | Alerts (supports `?unacked=true`) |
| GET | `/api/dns` | Recent DNS queries |
| GET | `/api/device/<mac>/history` | IP history for device |
| GET | `/api/device/<mac>/ports` | Latest open ports + recent port scans for device |
| GET | `/api/export/devices.csv` | CSV export of devices |
| GET | `/api/export/alerts.csv` | CSV export of alerts |
| GET | `/api/backup` | SQLite snapshot download |
| GET | `/healthz` | Readiness: DB reachable and collector heartbeat fresh (503 when stale) |
| POST | `/api/alert/<id>/ack` | Acknowledge alert |
| POST | `/api/device/<mac>/trust` | Set trust (`{"trusted": true}`) |
| GET | `/events` | SSE stream (stats, devices, alerts, trust changes) |

## Webhook and TLS

Set `LAN_SENTINEL_WEBHOOK_URL` to a JSON endpoint to receive every new alert:

```bash
export LAN_SENTINEL_WEBHOOK_URL="https://ntfy.sh/your-topic"
```

Payload is a JSON object with `id`, `timestamp`, `level`, `category`, `message`,
`device_ip`, and `device_mac`. Delivery is asynchronous and never blocks the collector;
failures are logged.

For LAN exposure, terminate TLS in front of the dashboard (Caddy/nginx) and set
`LAN_SENTINEL_HOST=0.0.0.0` plus `LAN_SENTINEL_TOKEN`. The session cookie gets `Secure`
and responses get HSTS when `X-Forwarded-Proto: https` is present. Security headers
(CSP, nosniff, frame denial) are set on every response. SSE requires a single gunicorn
worker (`-w 1`) because each process keeps its own SSE client list; use Redis pub/sub
before scaling to multiple workers.

## Database Schema

```sql
devices(mac PK, ip, hostname, vendor, first_seen, last_seen, is_trusted, is_gateway)
device_history(id, mac, ip, timestamp)
dns_queries(id, timestamp, src_ip, domain, query_type, answer)
alerts(id, timestamp, level, category, message, device_ip, device_mac, acknowledged)
port_scans(id, timestamp, target_ip, open_ports_json)
ping_samples(id, timestamp, target, rtt_ms, ok)  -- gateway/internet + per-device reachability
iface_samples(id, timestamp, iface, rx_bps, tx_bps)
device_status(mac PK, online, rtt_ms, ok_count, fail_count, last_ok, last_fail, updated)
services(id, name, service_type, host, ip, port, timestamp)
meta(key PK, value)  -- collector heartbeat, DNS/mDNS source and scan time
```

## Threat Domain List

Edit `collector/collector.py` → `THREAT_DOMAINS` set (empty of real entries by default; add your own malware C2 domains).

## Extending

- **Webhooks**: Add handlers in `alerts/` that watch the `alerts` table (or SSE `alert` events)
- **New collectors**: Implement in `collector/`, import `netcore` functions
- **UI panels**: Add sections to `index.html`, wire in `app.js` via SSE or polling

## Reused From Your Toolkit

| Your Project | Reused In LAN Sentinel |
|--------------|------------------------|
| `arp_viewer.py` | `scan_arp()` |
| `lan_scanner.py` | ARP + hostname enrichment |
| `wifi-sniffer` | Passive monitoring patterns |
| `hackcheck` | IoC detection approach |
| `system-dashboard` | SSE + Flask + vanilla JS pattern |
| `nettop` (C++) | MAC vendor lookup, IP history |
| `dlna-server` | SSDP/daemon patterns |
| `band-office` | Flask + SQLite + systemd deploy |

## License

MIT — your code, your network.