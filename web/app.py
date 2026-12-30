#!/usr/bin/env python3
"""LAN Sentinel web dashboard — Flask + SSE, vanilla JS frontend."""
from flask import Flask, render_template, jsonify, request, Response, stream_with_context, redirect
import csv
import io
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import queue
import hashlib
import hmac
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "collector"))
from netcore import (
    init_db, get_recent_devices, get_recent_alerts, get_dns_queries, get_device_history,
    acknowledge_alert, set_device_trust, get_stats, get_meta, get_gateway_ips,
    get_ping_samples, get_ping_summary, get_uptime_pcts, get_iface_samples, get_device_statuses, get_services,
    get_port_scan_history,
)
import netcore
from nettools import resolve_private_target, validate_private_target, ping_host, run_traceroute, tcp_check, dns_lookup, send_wol

app = Flask(__name__, template_folder="templates", static_folder="static")

# Access control. Default bind is localhost. Set LAN_SENTINEL_HOST=0.0.0.0 to serve the LAN;
# then LAN_SENTINEL_TOKEN is required and you sign in once at /login (token is never put in a URL).
HOST = os.environ.get("LAN_SENTINEL_HOST", "127.0.0.1")
TOKEN = os.environ.get("LAN_SENTINEL_TOKEN", "")
COOKIE = "lan_sentinel_session"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}

def _session_value() -> str:
    """Cookie value derived from the token, so the raw token is never stored client-side."""
    return hmac.new(TOKEN.encode(), b"lan-sentinel-session", hashlib.sha256).hexdigest()

LOGIN_PAGE = (
    "<!doctype html><title>LAN Sentinel login</title>"
    "<form method=post action=/login><input type=password name=token autofocus "
    "placeholder='Access token'> <button>Sign in</button></form>"
)

def _is_https() -> bool:
    if request.is_secure:
        return True
    proto = request.headers.get("X-Forwarded-Proto", "")
    return proto.split(",", 1)[0].strip().lower() == "https"

@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'")
    if _is_https():
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp

@app.before_request
def guard():
    if not TOKEN:
        # Localhost-only mode: reject DNS-rebinding by requiring a loopback Host header.
        if request.host.rsplit(":", 1)[0] not in LOCAL_HOSTS:
            return jsonify({"ok": False, "error": "Bad Host header"}), 403
    if request.method == "POST":
        # CSRF: a page on another site must not be able to POST to the dashboard.
        origin = request.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] != request.host:
            return jsonify({"ok": False, "error": "Cross-origin request blocked"}), 403
    if not TOKEN or request.path in ("/login", "/health"):
        return None
    if not hmac.compare_digest(request.cookies.get(COOKIE, ""), _session_value()):
        return jsonify({"ok": False, "error": "Unauthorized — sign in at /login"}), 401
    return None

@app.route("/health")
def health():
    """Liveness endpoint for load balancers and systemd watchdogs (no auth)."""
    return jsonify({"ok": True})

@app.route("/healthz")
def healthz():
    """Readiness: DB reachable and collector heartbeat is fresh (no auth)."""
    try:
        heartbeat = get_meta("collector_heartbeat", "")
        age = None
        if heartbeat:
            try:
                age = (datetime.now() - datetime.fromisoformat(heartbeat)).total_seconds()
            except ValueError:
                age = None
        if age is None or age > 120:
            return jsonify({"ok": False, "collector_alive": False,
                            "collector_heartbeat_age": age}), 503
        return jsonify({"ok": True, "collector_alive": True,
                        "collector_heartbeat_age": round(age)})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 503

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return LOGIN_PAGE
    if TOKEN and hmac.compare_digest(request.form.get("token", ""), TOKEN):
        resp = redirect("/")
        resp.set_cookie(COOKIE, _session_value(), httponly=True, samesite="Strict",
                        secure=_is_https())
        return resp
    return jsonify({"ok": False, "error": "Wrong token"}), 401

# SSE clients - each client gets a queue.Queue
sse_clients: list[queue.Queue] = []
sse_lock = threading.Lock()

def clamp(value, high: int, low: int = 1) -> int:
    """Bound a client-supplied number (SQLite treats LIMIT -1 as unlimited)."""
    return max(low, min(low if value is None else value, high))

def _csv_response(rows: list[dict], fields: list[str], filename: str) -> Response:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    buf.seek(0)
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

def sse_broadcast(event: str, data):
    """Push event to all connected SSE clients."""
    msg = f"event: {event}\ndata: {json.dumps(data)}\n\n"
    with sse_lock:
        for q in sse_clients[:]:
            try:
                q.put_nowait(msg)
            except Exception:
                sse_clients.remove(q)

def device_json(d, statuses: dict, uptimes: dict) -> dict:
    st = statuses.get(d.mac, {})
    return {
        "mac": d.mac, "ip": d.ip, "hostname": d.hostname,
        "vendor": d.vendor, "first_seen": d.first_seen,
        "last_seen": d.last_seen, "is_trusted": d.is_trusted,
        "is_gateway": d.is_gateway,
        "online": bool(st.get("online", 0)),
        "rtt_ms": st.get("rtt_ms"),
        "last_check": st.get("updated"),
        "uptime_pct": uptimes.get(d.ip),
    }

def build_device_payload(limit: int = 100) -> list[dict]:
    devices = get_recent_devices(limit)
    statuses = get_device_statuses()
    uptimes = get_uptime_pcts([d.ip for d in devices])
    return [device_json(d, statuses, uptimes) for d in devices]

def alert_json(a) -> dict:
    return {
        "id": a.id, "timestamp": a.timestamp, "level": a.level,
        "category": a.category, "message": a.message,
        "device_ip": a.device_ip, "device_mac": a.device_mac,
        "acknowledged": a.acknowledged,
    }

def status_payload() -> dict:
    heartbeat = get_meta("collector_heartbeat", "")
    alive = False
    age = None
    if heartbeat:
        try:
            age = (datetime.now() - datetime.fromisoformat(heartbeat)).total_seconds()
            alive = age < 45
        except ValueError:
            pass
    return {
        "collector_alive": alive,
        "collector_heartbeat_age": round(age) if age is not None else None,
        "dns_source": get_meta("dns_source", "starting…"),
        "gateways": get_gateway_ips(),
        "mdns_last_scan": get_meta("mdns_last_scan", ""),
        "online": get_stats()["online"],
    }

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())

@app.route("/api/status")
def api_status():
    return jsonify(status_payload())

@app.route("/api/devices")
def api_devices():
    limit = clamp(request.args.get("limit", 100, type=int), 1000)
    return jsonify(build_device_payload(limit))

@app.route("/api/alerts")
def api_alerts():
    limit = clamp(request.args.get("limit", 50, type=int), 1000)
    unacked = request.args.get("unacked", "false").lower() == "true"
    return jsonify([alert_json(a) for a in get_recent_alerts(limit, unacked)])

@app.route("/api/dns")
def api_dns():
    limit = clamp(request.args.get("limit", 200, type=int), 1000)
    return jsonify([{
        "timestamp": d.timestamp, "src_ip": d.src_ip, "domain": d.domain,
        "query_type": d.query_type, "answer": d.answer
    } for d in get_dns_queries(limit)])

@app.route("/api/device/<mac>/history")
def api_device_history(mac: str):
    limit = clamp(request.args.get("limit", 50, type=int), 1000)
    return jsonify(get_device_history(mac, limit))

@app.route("/api/device/<mac>/ports")
def api_device_ports(mac: str):
    device = next((d for d in get_recent_devices(500) if d.mac.lower() == mac.lower()), None)
    if not device:
        return jsonify({"ok": False, "error": "Unknown device"}), 404
    scans = get_port_scan_history(device.ip, 50)
    return jsonify({
        "mac": device.mac,
        "ip": device.ip,
        "latest": scans[0]["ports"] if scans else [],
        "scans": scans,
    })

@app.route("/api/alert/<int:alert_id>/ack", methods=["POST"])
def api_ack_alert(alert_id: int):
    acknowledge_alert(alert_id)
    sse_broadcast("alert_ack", {"id": alert_id})
    return jsonify({"ok": True})

@app.route("/api/device/<mac>/trust", methods=["POST"])
def api_set_trust(mac: str):
    data = request.get_json(silent=True) or {}
    trusted = bool(data.get("trusted", False))
    set_device_trust(mac, trusted)
    sse_broadcast("device_trust", {"mac": mac, "trusted": trusted})
    return jsonify({"ok": True})

# Bounded concurrent diagnostics + WoL rate limit (dashboard has no auth)
_tool_semaphore = threading.Semaphore(2)
_wol_last: dict[str, float] = {}

@app.route("/api/bandwidth")
def api_bandwidth():
    minutes = clamp(request.args.get("minutes", 10, type=int), 1440)
    return jsonify(get_iface_samples(minutes, 1000))

@app.route("/api/ping")
def api_ping():
    target = request.args.get("target", "").strip()
    minutes = clamp(request.args.get("minutes", 60, type=int), 1440)
    if not target:
        gateways = get_gateway_ips()
        target = gateways[0] if gateways else ""
    if not target:
        return jsonify({"target": "", "summary": {}, "samples": []})
    return jsonify({
        "target": target,
        "summary": get_ping_summary(target, minutes),
        "samples": get_ping_samples(target, minutes, 1000),
    })

@app.route("/api/services")
def api_services():
    return jsonify(get_services())

@app.route("/api/export/devices.csv")
def api_export_devices():
    rows = [{
        "mac": d.mac, "ip": d.ip, "hostname": d.hostname, "vendor": d.vendor,
        "first_seen": d.first_seen, "last_seen": d.last_seen,
        "is_trusted": "true" if d.is_trusted else "false",
        "is_gateway": "true" if d.is_gateway else "false",
    } for d in get_recent_devices(100000)]
    return _csv_response(rows, ["mac", "ip", "hostname", "vendor", "first_seen",
                               "last_seen", "is_trusted", "is_gateway"],
                        "lan-sentinel-devices.csv")

@app.route("/api/export/alerts.csv")
def api_export_alerts():
    rows = [alert_json(a) for a in get_recent_alerts(100000)]
    return _csv_response(rows, ["id", "timestamp", "level", "category", "message",
                               "device_ip", "device_mac", "acknowledged"],
                        "lan-sentinel-alerts.csv")

@app.route("/api/backup")
def api_backup():
    """Consistent SQLite snapshot via the online backup API."""
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    try:
        src = sqlite3.connect(netcore.DB_PATH)
        dst = sqlite3.connect(path)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        with open(path, "rb") as f:
            data = f.read()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return Response(
        data,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="lan-sentinel-backup.sqlite3"'},
    )

@app.route("/api/tools", methods=["POST"])
def api_tools():
    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind", "")).lower()
    target = str(data.get("target", "")).strip()
    if kind not in ("ping", "traceroute", "tcp", "dns"):
        return jsonify({"ok": False, "error": "Unknown tool (ping/traceroute/tcp/dns)"}), 400
    ip, err = resolve_private_target(target)
    if ip is None:
        return jsonify({"ok": False, "error": err}), 400
    with _tool_semaphore:
        try:
            if kind == "ping":
                reachable, rtt, raw = ping_host(ip, count=2, timeout=1)
                output = (f"{target}: reachable, avg RTT {rtt} ms\n" if reachable else f"{target}: unreachable\n")
                output += raw.strip()
            elif kind == "traceroute":
                output = run_traceroute(ip)
            elif kind == "tcp":
                try:
                    port = int(data.get("port", 80))
                except (TypeError, ValueError):
                    return jsonify({"ok": False, "error": "Port must be an integer"}), 400
                output = tcp_check(ip, port)
            else:
                output = dns_lookup(target)
        except Exception as e:
            return jsonify({"ok": False, "error": f"{type(e).__name__}: {e}"}), 500
    return jsonify({"ok": True, "output": output})

@app.route("/api/device/<mac>/wake", methods=["POST"])
def api_wake(mac: str):
    mac = mac.lower()
    device = next((d for d in get_recent_devices(500) if d.mac.lower() == mac), None)
    if not device:
        return jsonify({"ok": False, "error": "Unknown device"}), 404
    ok, err = validate_private_target(device.ip)
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    now = time.time()
    if now - _wol_last.get(mac, 0) < 10:
        return jsonify({"ok": False, "error": "Wake rate limit: 10s cooldown"}), 429
    sent, msg = send_wol(mac, device.ip)
    if not sent:
        return jsonify({"ok": False, "error": msg}), 500
    _wol_last[mac] = now
    return jsonify({"ok": True, "message": msg})

@app.route("/events")
def sse_stream():
    """Server-Sent Events endpoint for real-time updates."""
    q: queue.Queue = queue.Queue()
    with sse_lock:
        sse_clients.append(q)

    def event_stream():
        try:
            yield f"event: connected\ndata: {json.dumps({'ok': True})}\n\n"
            yield f"event: status\ndata: {json.dumps(status_payload())}\n\n"
            while True:
                try:
                    msg = q.get(timeout=15)
                    yield msg
                except queue.Empty:
                    yield ": keepalive\n\n"  # proxies/browsers drop idle streams
        except GeneratorExit:
            pass
        finally:
            with sse_lock:
                if q in sse_clients:
                    sse_clients.remove(q)

    return Response(stream_with_context(event_stream()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

# Background thread: push updates whenever DB state actually changes
def background_updater():
    last_fingerprint = None
    while True:
        time.sleep(5)
        try:
            stats = get_stats()
            devices = build_device_payload(100)
            alerts = [alert_json(a) for a in get_recent_alerts(50)]
            status = status_payload()
            fingerprint = hashlib.md5(json.dumps(
                [stats, devices, alerts, status["collector_alive"], status["dns_source"]],
                sort_keys=True).encode()).hexdigest()
            if fingerprint != last_fingerprint:
                last_fingerprint = fingerprint
                sse_broadcast("stats", stats)
                sse_broadcast("devices", devices)
                sse_broadcast("alerts", alerts)
                sse_broadcast("status", status)
        except Exception as e:
            print(f"[updater] error: {e}", flush=True)

if __name__ == "__main__":
    if HOST not in ("127.0.0.1", "localhost", "::1") and not TOKEN:
        sys.exit("Refusing to bind %s without LAN_SENTINEL_TOKEN (dashboard can send WoL and run probes)." % HOST)
    init_db()
    threading.Thread(target=background_updater, daemon=True).start()
    import signal
    def _shutdown(*_):
        sys.exit(0)
    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    app.run(host=HOST, port=5001, debug=False, threaded=True)
