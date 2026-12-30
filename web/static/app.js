// LAN Sentinel - Frontend JS
(function() {
    'use strict';

    // State
    const state = {
        devices: new Map(),
        alerts: new Map(),
        dnsQueries: [],
        bandwidth: [],
        ping: { target: '', summary: {}, samples: [] },
        services: [],
        sse: null
    };

    // DOM Elements
    const els = {
        connStatus: document.getElementById('conn-status'),
        deviceCount: document.getElementById('device-count'),
        alertCount: document.getElementById('alert-count'),
        collectorStatus: document.getElementById('collector-status'),
        dnsStatus: document.getElementById('dns-status'),
        onlineCount: document.getElementById('online-count'),
        bandwidthChart: document.getElementById('bandwidth-chart'),
        ifaceStats: document.getElementById('iface-stats'),
        ifaceSummary: document.getElementById('iface-summary'),
        pingChart: document.getElementById('ping-chart'),
        pingStats: document.getElementById('ping-stats'),
        pingTarget: document.getElementById('ping-target'),
        servicesList: document.getElementById('services-list'),
        servicesCount: document.getElementById('services-count'),
        toolKind: document.getElementById('tool-kind'),
        toolTarget: document.getElementById('tool-target'),
        toolPort: document.getElementById('tool-port'),
        toolRun: document.getElementById('tool-run'),
        toolOutput: document.getElementById('tool-output'),
        alertsList: document.getElementById('alerts-list'),
        devicesTbody: document.getElementById('devices-tbody'),
        dnsList: document.getElementById('dns-list'),
        deviceFilter: document.getElementById('device-filter'),
        unackedOnly: document.getElementById('unacked-only'),
        deviceModal: document.getElementById('device-modal'),
        modalTitle: document.getElementById('modal-title'),
        deviceDetail: document.getElementById('device-detail'),
        historyTbody: document.getElementById('history-tbody'),
        portsSection: document.getElementById('ports-section'),
        closeModalButton: document.getElementById('close-modal')
    };

    // Utility
    const fmtWith = (iso, method) => {
        const d = new Date(iso);
        return isNaN(d) ? String(iso || '\u2014') : d[method]();
    };
    const fmtTime = (iso) => fmtWith(iso, 'toLocaleTimeString');
    const fmtDateTime = (iso) => fmtWith(iso, 'toLocaleString');
    function escapeHtml(s) {
        return String(s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    const fmtRate = (bps) => {
        var v = Number(bps) || 0;
        if (v >= 1e9) return (v / 1e9).toFixed(2) + ' Gb/s';
        if (v >= 1e6) return (v / 1e6).toFixed(2) + ' Mb/s';
        if (v >= 1e3) return (v / 1e3).toFixed(1) + ' kb/s';
        return Math.round(v) + ' b/s';
    };
    // Numeric-only series -> inline SVG polyline (no user strings reach innerHTML here)
    function sparkline(values, color) {
        var nums = (values || []).filter(function(v) { return typeof v === 'number' && isFinite(v); });
        var base = '<line x1="0" y1="86" x2="300" y2="86" stroke="#1e2a3a" stroke-width="1"/>';
        if (nums.length < 2) return base;
        var max = Math.max.apply(null, nums.concat([1]));
        var pts = nums.map(function(v, i) {
            var x = 4 + i * 292 / (nums.length - 1);
            var y = 84 - (v / max) * 78;
            return x.toFixed(1) + ',' + y.toFixed(1);
        }).join(' ');
        return base + '<polyline points="' + pts + '" fill="none" stroke="' + color +
               '" stroke-width="1.5" stroke-linejoin="round"/>';
    }

    // SSE Connection
    // EventSource reconnects on its own after a drop; we only mirror its state in the badge.
    function connectSSE() {
        state.sse = new EventSource('/events');

        state.sse.onopen = () => {
            els.connStatus.classList.remove('disconnected');
            els.connStatus.classList.add('connected');
            // EventSource reconnects by itself, but missed events are not
            // replayed. Re-sync device/alerts panels on every (re)connect.
            refreshDevicesAndAlerts();
        };

        state.sse.onerror = () => {
            els.connStatus.classList.remove('connected');
            els.connStatus.classList.add('disconnected');
        };

        state.sse.addEventListener('stats', (e) => updateStats(JSON.parse(e.data)));
        state.sse.addEventListener('devices', (e) => updateDevices(JSON.parse(e.data)));
        state.sse.addEventListener('alerts', (e) => updateAlerts(JSON.parse(e.data)));
        state.sse.addEventListener('status', (e) => updateStatus(JSON.parse(e.data)));
        state.sse.addEventListener('alert_ack', (e) => handleAlertAck(JSON.parse(e.data)));
        state.sse.addEventListener('device_trust', (e) => handleDeviceTrust(JSON.parse(e.data)));
    }

    // API Calls
    async function api(path, options) {
        options = options || {};
        options.headers = options.headers || {};
        options.headers['Content-Type'] = 'application/json';
        const res = await fetch(path, options);
        if (!res.ok) {
            var detail = '';
            try { detail = (await res.json()).error || ''; } catch (_) { /* non-JSON error */ }
            throw new Error(res.status + ' ' + res.statusText + (detail ? ' — ' + detail : ''));
        }
        return res.json();
    }

    // Initial Load
    async function refreshDevicesAndAlerts() {
        try {
            const [devices, alerts] = await Promise.all([
                api('/api/devices?limit=100'),
                api('/api/alerts?limit=50')
            ]);
            devices.forEach(function(d) { state.devices.set(d.mac, d); });
            state.alerts = new Map(alerts.map(function(a) { return [a.id, a]; }));
            renderDevices();
            renderAlerts();
        } catch (err) {
            console.error('Refresh failed:', err);
        }
    }

    async function loadInitial() {
        try {
            const [stats, devices, alerts, dns, status, bandwidth, ping, services] = await Promise.all([
                api('/api/stats'),
                api('/api/devices?limit=100'),
                api('/api/alerts?limit=50'),
                api('/api/dns?limit=100'),
                api('/api/status'),
                api('/api/bandwidth?minutes=10'),
                api('/api/ping?minutes=60'),
                api('/api/services')
            ]);
            updateStats(stats);
            devices.forEach(function(d) { state.devices.set(d.mac, d); });
            alerts.forEach(function(a) { state.alerts.set(a.id, a); });
            state.dnsQueries = dns;
            state.bandwidth = bandwidth;
            state.ping = ping;
            state.services = services;
            updateStatus(status);
            renderAll();
        } catch (err) {
            console.error('Initial load failed:', err);
        }
    }

    // Render Functions
    function renderAll() {
        renderDevices();
        renderAlerts();
        renderDNS();
        renderMetrics();
        renderServices();
    }

    function updateStats(stats) {
        els.deviceCount.textContent = stats.devices + ' device' + (stats.devices !== 1 ? 's' : '');
        els.onlineCount.textContent = (stats.online || 0) + ' online';
        const alertText = stats.alerts_unacked > 0 ? stats.alerts_unacked + ' unacked' : 'no alerts';
        els.alertCount.textContent = alertText;
        els.alertCount.className = 'badge' + (stats.alerts_unacked > 0 ? ' warning' : '');
    }

    function updateStatus(status) {
        if (status.collector_alive) {
            els.collectorStatus.textContent = 'collector: live';
            els.collectorStatus.className = 'badge ok';
            els.collectorStatus.title = 'Last poll ' + status.collector_heartbeat_age + 's ago';
        } else {
            els.collectorStatus.textContent = 'collector: down';
            els.collectorStatus.className = 'badge err';
            els.collectorStatus.title = status.collector_heartbeat_age === null
                ? 'No heartbeat yet' : 'Last poll ' + status.collector_heartbeat_age + 's ago';
        }
        const src = status.dns_source || 'unknown';
        const dnsOk = src !== 'none' && !src.startsWith('error') && !src.startsWith('none');
        els.dnsStatus.textContent = 'dns: ' + (dnsOk ? src.replace('/var/log/', '') : 'unavailable');
        els.dnsStatus.className = 'badge' + (dnsOk ? ' ok' : ' warning');
        els.dnsStatus.title = 'DNS source: ' + src;
    }

    function renderDevices() {
        const filter = els.deviceFilter.value.toLowerCase();
        const devices = Array.from(state.devices.values())
            .filter(function(d) {
                return d.ip.includes(filter) || d.mac.includes(filter) ||
                       (d.hostname || '').toLowerCase().includes(filter) ||
                       (d.vendor || '').toLowerCase().includes(filter);
            })
            .sort(function(a, b) { return new Date(b.last_seen) - new Date(a.last_seen); });

        els.devicesTbody.innerHTML = devices.map(function(d) {
            var trustClass = d.is_gateway ? 'gateway' : (d.is_trusted ? 'yes' : 'no');
            var trustText = d.is_gateway ? 'Gateway' : (d.is_trusted ? 'Trusted' : 'Untrusted');
            var trustIcon = d.is_gateway ? '\u{1F310} ' : (d.is_trusted ? '\u2713 ' : '\u2717 ');
            var mac = escapeHtml(d.mac);
            var statusText = d.online ? 'online' : 'offline';
            var statusTitle = d.last_check ? 'Last ICMP check: ' + fmtDateTime(d.last_check) : 'No ICMP check yet';
            if (d.rtt_ms !== null && d.rtt_ms !== undefined) statusTitle += ' · RTT ' + d.rtt_ms + ' ms';
            if (d.uptime_pct !== null && d.uptime_pct !== undefined) statusTitle += ' · 24h uptime ' + d.uptime_pct + '%';
            return '<tr class="' + (d.is_trusted ? 'trusted' : '') + '" data-mac="' + mac + '">' +
                '<td>' + escapeHtml(d.ip) + '</td>' +
                '<td><span class="reach ' + (d.online ? 'up' : 'down') + '" title="' + escapeHtml(statusTitle) + '">' + statusText + '</span></td>' +
                '<td class="mac">' + mac + '</td>' +
                '<td>' + escapeHtml(d.hostname || '\u2014') + '</td>' +
                '<td class="vendor">' + escapeHtml(d.vendor || 'Unknown') + '</td>' +
                '<td class="time">' + fmtTime(d.last_seen) + '</td>' +
                '<td><span class="trust-badge ' + trustClass + '">' + trustIcon + trustText + '</span></td>' +
                '<td>' +
                '<button class="btn btn-detail" data-action="detail" data-mac="' + mac + '" aria-label="Details for ' + escapeHtml(d.ip) + '">Details</button>' +
                '<button class="btn btn-trust ' + (d.is_trusted ? 'trusted' : '') + '" data-action="trust" data-mac="' + mac + '" data-trusted="' + (!d.is_trusted) + '" ' + (d.is_gateway ? 'disabled' : '') + ' aria-label="' + (d.is_trusted ? 'Untrust' : 'Trust') + ' ' + escapeHtml(d.ip) + '">' +
                (d.is_trusted ? 'Untrust' : 'Trust') + '</button>' +
                '<button class="btn btn-wake" data-action="wake" data-mac="' + mac + '" title="Send Wake-on-LAN magic packet" aria-label="Wake ' + escapeHtml(d.ip) + '">Wake</button>' +
                '</td></tr>';
        }).join('') || '<tr><td colspan="8" class="empty">No devices found</td></tr>';
    }

    function renderAlerts() {
        const showUnacked = els.unackedOnly.checked;
        const alerts = Array.from(state.alerts.values())
            .filter(function(a) { return !showUnacked || !a.acknowledged; })
            .sort(function(a, b) { return new Date(b.timestamp) - new Date(a.timestamp); });

        els.alertsList.innerHTML = alerts.map(function(a) {
            return '<div class="alert-item ' + escapeHtml(a.level) + '" data-id="' + a.id + '">' +
                '<div class="alert-header">' +
                '<div class="alert-meta">' +
                '<span class="alert-level ' + escapeHtml(a.level) + '">' + escapeHtml(a.level.toUpperCase()) + '</span>' +
                '<span class="alert-category">' + escapeHtml(a.category) + '</span>' +
                '<span>' + fmtDateTime(a.timestamp) + '</span>' +
                '</div>' +
                (!a.acknowledged ? '<button class="btn btn-ack" data-action="ack" data-id="' + a.id + '" aria-label="Acknowledge alert ' + a.id + '">Acknowledge</button>' : '') +
                '</div>' +
                '<div class="alert-message">' + escapeHtml(a.message) + '</div>' +
                '<div class="alert-meta">' +
                '<span>IP: ' + escapeHtml(a.device_ip || '\u2014') + '</span>' +
                (a.device_mac ? '<span>MAC: ' + escapeHtml(a.device_mac) + '</span>' : '') +
                '</div></div>';
        }).join('') || '<div class="empty">No alerts</div>';
    }

    function renderDNS() {
        const items = state.dnsQueries.slice(0, 50);
        els.dnsList.innerHTML = items.map(function(d) {
            return '<div class="dns-item">' +
                '<span class="dns-time">' + fmtTime(d.timestamp) + '</span>' +
                '<span class="dns-src">' + escapeHtml(d.src_ip) + '</span>' +
                '<span class="dns-domain">' + escapeHtml(d.domain) + '</span>' +
                '<span class="dns-type">' + escapeHtml(d.query_type) + '</span>' +
                '</div>';
        }).join('') || '<div class="empty">No DNS queries yet</div>';
    }

    function renderMetrics() {
        var samples = state.bandwidth || [];
        var last = {};
        samples.forEach(function(s) { last[s.iface] = s; });
        var ifaces = Object.keys(last).sort();
        els.ifaceSummary.textContent = ifaces.length
            ? ifaces.length + ' interface' + (ifaces.length !== 1 ? 's' : '') : 'sampling…';
        els.ifaceStats.innerHTML = ifaces.map(function(name) {
            var s = last[name];
            return '<div class="metric-row"><span class="metric-name">' + escapeHtml(name) + '</span>' +
                '<span class="metric-rx">\u2193 ' + fmtRate(s.rx_bps) + '</span>' +
                '<span class="metric-tx">\u2191 ' + fmtRate(s.tx_bps) + '</span></div>';
        }).join('') || '<div class="empty">No interface samples yet</div>';
        var primary = ifaces[0];
        els.bandwidthChart.innerHTML = sparkline(
            samples.filter(function(s) { return s.iface === primary; })
                .map(function(s) { return Number(s.rx_bps) + Number(s.tx_bps); }), '#00d4aa');

        var ping = state.ping || {};
        els.pingTarget.textContent = ping.target || 'gateway';
        var ps = ping.samples || [];
        els.pingChart.innerHTML = sparkline(ps.map(function(s) { return s.ok ? Number(s.rtt_ms) || 0 : 0; }), '#44aaff');
        var sum = ping.summary || {};
        var n = function(v, suffix) {
            return (v === null || v === undefined) ? '\u2014' : v + (suffix || '');
        };
        els.pingStats.innerHTML =
            '<div class="metric-row"><span class="metric-name">Uptime</span><span>' + n(sum.uptime_pct, '%') + '</span></div>' +
            '<div class="metric-row"><span class="metric-name">Avg RTT</span><span>' + n(sum.avg_rtt_ms, ' ms') + '</span></div>' +
            '<div class="metric-row"><span class="metric-name">Max RTT</span><span>' + n(sum.max_rtt_ms, ' ms') + '</span></div>';
    }

    function renderServices() {
        var svcs = state.services || [];
        els.servicesCount.textContent = svcs.length + ' found';
        els.servicesList.innerHTML = svcs.map(function(s) {
            return '<div class="service-item">' +
                '<span class="service-type">' + escapeHtml(s.service_type) + '</span>' +
                '<span class="service-name">' + escapeHtml(s.name) + '</span>' +
                '<span class="service-host">' + escapeHtml(s.host) + '</span>' +
                '<span class="service-addr">' + escapeHtml(s.ip) + ':' + escapeHtml(s.port) + '</span>' +
                '</div>';
        }).join('') || '<div class="empty">No mDNS services discovered</div>';
    }

    // Event delegation — no inline onclick with interpolated data (XSS-safe)
    els.devicesTbody.addEventListener('click', function(e) {
        var btn = e.target.closest('button[data-action]');
        if (!btn) return;
        var mac = btn.getAttribute('data-mac');
        if (btn.dataset.action === 'detail') showDeviceDetail(mac);
        else if (btn.dataset.action === 'trust') toggleTrust(mac, btn.dataset.trusted === 'true');
        else if (btn.dataset.action === 'wake') wakeDevice(mac, btn);
    });
    els.alertsList.addEventListener('click', function(e) {
        var btn = e.target.closest('button[data-action="ack"]');
        if (btn) ackAlert(parseInt(btn.dataset.id, 10));
    });

    // Actions
    async function ackAlert(id) {
        try {
            await api('/api/alert/' + id + '/ack', { method: 'POST' });
            var alert = state.alerts.get(id);
            if (alert) { alert.acknowledged = true; renderAlerts(); }
        } catch (err) { console.error('Ack failed:', err); }
    }

    async function toggleTrust(mac, trusted) {
        try {
            await api('/api/device/' + encodeURIComponent(mac) + '/trust', { method: 'POST', body: JSON.stringify({ trusted: trusted }) });
            var dev = state.devices.get(mac);
            if (dev) { dev.is_trusted = trusted; renderDevices(); }
        } catch (err) { console.error('Trust toggle failed:', err); }
    }

    async function wakeDevice(mac, btn) {
        var original = btn.textContent;
        btn.disabled = true;
        btn.textContent = 'Sending…';
        try {
            var result = await api('/api/device/' + encodeURIComponent(mac) + '/wake', { method: 'POST' });
            btn.textContent = 'Sent ✓';
            console.log('WoL:', result.message);
        } catch (err) {
            btn.textContent = 'Failed';
            console.error('Wake failed:', err);
        }
        setTimeout(function() { btn.textContent = original; btn.disabled = false; }, 2500);
    }

    async function runTool() {
        var kind = els.toolKind.value;
        var target = els.toolTarget.value.trim();
        if (!target) { els.toolOutput.textContent = 'Enter a LAN IP or hostname.'; return; }
        var body = { kind: kind, target: target };
        if (kind === 'tcp') body.port = parseInt(els.toolPort.value, 10);
        els.toolRun.disabled = true;
        els.toolOutput.textContent = 'Running ' + kind + ' → ' + target + ' …';
        try {
            var result = await api('/api/tools', { method: 'POST', body: JSON.stringify(body) });
            els.toolOutput.textContent = result.output || '(no output)';
        } catch (err) {
            els.toolOutput.textContent = 'Error: ' + (err.message || String(err));
        } finally {
            els.toolRun.disabled = false;
        }
    }

    function renderPorts(data) {
        if (!data.scans || !data.scans.length) {
            return '<h4>Open Ports</h4><div class="empty">No port scans yet</div>';
        }
        var chip = function(port) { return '<span class="port-chip">' + port + '</span>'; };
        var latest = data.scans[0].ports || [];
        var latestHtml = latest.length ? latest.map(chip).join('') : '<span class="empty">No open ports</span>';
        var rows = data.scans.slice(0, 10).map(function(s) {
            var ports = (s.ports && s.ports.length) ? s.ports.map(chip).join(' ') : '—';
            return '<tr><td class="time">' + fmtDateTime(s.timestamp) + '</td><td>' + ports + '</td></tr>';
        }).join('');
        return '<h4>Open Ports</h4>' +
            '<div class="port-current"><span class="detail-label">Latest</span><div class="port-chips">' + latestHtml + '</div></div>' +
            '<table class="history-table ports-table"><thead><tr><th>Scan</th><th>Open ports</th></tr></thead><tbody>' +
            rows + '</tbody></table>';
    }

    async function showDeviceDetail(mac) {
        var dev = state.devices.get(mac);
        if (!dev) return;
        els.modalTitle.textContent = dev.ip + ' (' + dev.mac + ')';
        els.deviceDetail.innerHTML =
            '<span class="detail-label">IP</span><span class="detail-value">' + escapeHtml(dev.ip) + '</span>' +
            '<span class="detail-label">MAC</span><span class="detail-value">' + escapeHtml(dev.mac) + '</span>' +
            '<span class="detail-label">Hostname</span><span class="detail-value">' + escapeHtml(dev.hostname || '\u2014') + '</span>' +
            '<span class="detail-label">Vendor</span><span class="detail-value">' + escapeHtml(dev.vendor || 'Unknown') + '</span>' +
            '<span class="detail-label">First Seen</span><span class="detail-value">' + fmtDateTime(dev.first_seen) + '</span>' +
            '<span class="detail-label">Last Seen</span><span class="detail-value">' + fmtDateTime(dev.last_seen) + '</span>' +
            '<span class="detail-label">Trusted</span><span class="detail-value">' + (dev.is_trusted ? 'Yes' : 'No') + '</span>' +
            '<span class="detail-label">Gateway</span><span class="detail-value">' + (dev.is_gateway ? 'Yes' : 'No') + '</span>';
        try {
            var history = await api('/api/device/' + encodeURIComponent(mac) + '/history?limit=50');
            els.historyTbody.innerHTML = history.map(function(h) {
                return '<tr><td class="ip">' + escapeHtml(h.ip) + '</td><td class="time">' + fmtDateTime(h.timestamp) + '</td></tr>';
            }).join('') || '<tr><td colspan="2" class="empty">No history</td></tr>';
            var ports = await api('/api/device/' + encodeURIComponent(mac) + '/ports');
            els.portsSection.innerHTML = renderPorts(ports);
        } catch (err) { console.error('History load failed:', err); }
        els.deviceModal.showModal();
    }

    window.closeModal = function() {
        els.deviceModal.close();
    };

    if (els.closeModalButton) {
        els.closeModalButton.addEventListener('click', closeModal);
    }

    // SSE Event Handlers
    function updateDevices(devices) {
        devices.forEach(function(d) { state.devices.set(d.mac, d); });
        renderDevices();
    }

    function updateAlerts(alerts) {
        state.alerts = new Map(alerts.map(function(a) { return [a.id, a]; }));
        renderAlerts();
    }

    function handleAlertAck(data) {
        var alert = state.alerts.get(data.id);
        if (alert) { alert.acknowledged = true; renderAlerts(); }
    }

    function handleDeviceTrust(data) {
        var dev = state.devices.get(data.mac);
        if (dev) { dev.is_trusted = data.trusted; renderDevices(); }
    }

    // DNS updates come via periodic polling (simpler than SSE for high volume)
    async function pollDNS() {
        try {
            var dns = await api('/api/dns?limit=200');
            state.dnsQueries = dns;
            renderDNS();
        } catch (err) { console.error('DNS poll failed:', err); }
    }

    // Filter handler
    els.deviceFilter.addEventListener('input', renderDevices);
    els.unackedOnly.addEventListener('change', renderAlerts);

    // Close modal on backdrop click
    els.deviceModal.addEventListener('click', function(e) {
        if (e.target === els.deviceModal) closeModal();
    });

    // Poll metric panels (lower volume than SSE events)
    async function pollMetrics() {
        try {
            var results = await Promise.all([
                api('/api/bandwidth?minutes=10'),
                api('/api/ping?minutes=60'),
                api('/api/services')
            ]);
            state.bandwidth = results[0];
            state.ping = results[1];
            state.services = results[2];
            renderMetrics();
            renderServices();
        } catch (err) { console.error('Metrics poll failed:', err); }
    }

    els.toolKind.addEventListener('change', function() {
        els.toolPort.hidden = els.toolKind.value !== 'tcp';
    });
    els.toolRun.addEventListener('click', runTool);

    // Start
    loadInitial();
    connectSSE();
    setInterval(pollDNS, 10000); // Poll DNS every 10s
    setInterval(pollMetrics, 10000); // Poll charts/services every 10s
})();
