#!/bin/bash
# LAN Sentinel - Startup script
set -e

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLLECTOR_DIR="$ROOT_DIR/collector"
WEB_DIR="$ROOT_DIR/web"
DATA_DIR="$ROOT_DIR/data"

# Create data directory
mkdir -p "$DATA_DIR"

# Activate venv if exists, otherwise create
if [ ! -d "$ROOT_DIR/.venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv "$ROOT_DIR/.venv"
    "$ROOT_DIR/.venv/bin/pip" install --upgrade pip
    "$ROOT_DIR/.venv/bin/pip" install -r "$ROOT_DIR/requirements.txt"
fi

# Check for nmap (needed for port scanning)
if ! command -v nmap &> /dev/null; then
    echo "WARNING: nmap not found. Port scanning will use slower socket fallback."
    echo "Install with: sudo dnf install nmap (or apt install nmap)"
fi

# Check for dnsmasq log access
if [ ! -r /var/log/dnsmasq.log ] && [ ! -r /var/log/syslog ]; then
    echo "WARNING: Cannot read dnsmasq logs. DNS monitoring will be limited."
    echo "Fix with: sudo usermod -a -G adm $USER (then re-login)"
fi

echo "Starting LAN Sentinel..."
echo "  DB: $DATA_DIR/lan_sentinel.db"
echo "  Collector: $COLLECTOR_DIR/collector.py"
echo "  Web UI: http://127.0.0.1:5001"

COLLECTOR_PID=""
WEB_PID=""
trap 'kill $COLLECTOR_PID $WEB_PID 2>/dev/null; wait 2>/dev/null; echo "Stopped."' INT TERM

# Start collector in background
cd "$COLLECTOR_DIR"
"$ROOT_DIR/.venv/bin/python" collector.py &
COLLECTOR_PID=$!
echo "Collector PID: $COLLECTOR_PID"

# Start web UI
cd "$WEB_DIR"
"$ROOT_DIR/.venv/bin/python" app.py &
WEB_PID=$!
echo "Web UI PID: $WEB_PID"

wait $COLLECTOR_PID $WEB_PID