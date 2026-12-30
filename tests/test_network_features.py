"""Unit + API tests for LAN Sentinel networking features (stdlib unittest)."""
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "collector"))
sys.path.insert(0, str(ROOT / "web"))

import netcore
import nettools
import collector
import app as webapp


class TargetValidationTests(unittest.TestCase):
    def test_private_ip_allowed(self):
        ok, _ = nettools.validate_private_target("192.168.2.1")
        self.assertTrue(ok)

    def test_public_ip_rejected(self):
        ok, err = nettools.validate_private_target("1.1.1.1")
        self.assertFalse(ok)
        self.assertIn("private", err.lower())

    def test_hostname_with_shell_chars_rejected(self):
        ok, _ = nettools.validate_private_target("host;rm -rf /")
        self.assertFalse(ok)

    def test_loopback_allowed(self):
        ok, _ = nettools.validate_private_target("127.0.0.1")
        self.assertTrue(ok)


class NetworkToolTests(unittest.TestCase):
    def test_wol_magic_packet(self):
        mac = "aa:bb:cc:dd:ee:ff"
        packet = nettools.build_wol_packet(mac)
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:], bytes.fromhex("aabbccddeeff") * 16)
        with self.assertRaises(ValueError):
            nettools.build_wol_packet("not-a-mac")

    def test_parse_ping_success_and_failure(self):
        ok, rtt = nettools.parse_ping(
            "2 packets transmitted, 2 received, 0% packet loss, time 1001ms\n"
            "rtt min/avg/max/mdev = 1.092/1.590/2.088/0.498 ms"
        )
        self.assertTrue(ok)
        self.assertEqual(rtt, 1.59)
        ok, rtt = nettools.parse_ping("1 packets transmitted, 0 received, 100% packet loss")
        self.assertFalse(ok)
        self.assertIsNone(rtt)

    def test_parse_mdns_filters_virtual_interfaces(self):
        sample = "\n".join([
            "+;wlp2s0;IPv4;_googlecast._tcp;local",
            "=;wlp2s0;IPv4;Living Room;_googlecast._tcp;local;tube.local;192.168.2.74;8009;",
            "=;docker0;IPv4;ignore;_http._tcp;local;x.local;172.17.0.2;80;",
            "=;wlp2s0;IPv6;ignore;_http._tcp;local;x.local;fe80::1;80;",
        ])
        services = nettools.parse_mdns_services(sample)
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0]["ip"], "192.168.2.74")
        self.assertEqual(services[0]["port"], 8009)

    def test_diff_ports(self):
        opened, closed = nettools.diff_ports({22, 80}, {80, 443})
        self.assertEqual(opened, {443})
        self.assertEqual(closed, {22})


class InterfaceRateTests(unittest.TestCase):
    def test_rate_from_counter_delta(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dev"
            header = ("Inter-|   Receive                                                |  Transmit\n"
                      " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n")
            path.write_text(header + "eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
                                     "lo: 5000 10 0 0 0 0 0 0 5000 10 0 0 0 0 0 0\n")
            netcore._prev_iface_counters.clear()
            first = netcore.read_iface_rates(str(path))
            self.assertEqual(len(first), 1)  # lo filtered
            time.sleep(0.05)
            path.write_text(header + "eth0: 2000 20 0 0 0 0 0 0 4000 30 0 0 0 0 0 0\n"
                                     "lo: 5000 10 0 0 0 0 0 0 5000 10 0 0 0 0 0 0\n")
            second = netcore.read_iface_rates(str(path))
            self.assertEqual(second[0]["iface"], "eth0")
            self.assertGreater(second[0]["rx_bps"], 0)
            self.assertGreater(second[0]["tx_bps"], 0)


class HealthDbTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "test.db"
        self.patcher = patch.object(netcore, "DB_PATH", self.db)
        self.patcher.start()
        netcore.init_db()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_ping_samples_and_summary(self):
        netcore.add_ping_sample("192.168.2.1", 2.0, True)
        netcore.add_ping_sample("192.168.2.1", 4.0, True)
        netcore.add_ping_sample("192.168.2.1", None, False)
        summary = netcore.get_ping_summary("192.168.2.1")
        self.assertEqual(summary["samples"], 3)
        self.assertEqual(summary["uptime_pct"], 66.7)
        self.assertEqual(summary["avg_rtt_ms"], 3.0)
        self.assertEqual(len(netcore.get_ping_samples("192.168.2.1", 5)), 3)

    def test_status_services_ports_stats(self):
        netcore.set_device_status("aa:bb:cc:dd:ee:ff", True, 1.5, 3, 0, "now", "")
        self.assertTrue(netcore.get_device_statuses()["aa:bb:cc:dd:ee:ff"]["online"])
        netcore.replace_services([
            {"name": "Printer", "service_type": "_ipp._tcp", "host": "p.local",
             "ip": "192.168.2.50", "port": 631}
        ])
        self.assertEqual(netcore.get_services()[0]["port"], 631)
        netcore.add_port_scan("192.168.2.50", [22, 80])
        self.assertEqual(netcore.get_last_open_ports("192.168.2.50"), {22, 80})
        netcore.add_iface_samples([{"iface": "eth0", "rx_bps": 10.0, "tx_bps": 5.0}])
        self.assertEqual(len(netcore.get_iface_samples(5)), 1)
        self.assertEqual(netcore.get_stats()["online"], 1)

    def test_uptime_pcts_bulk_matches_summary(self):
        netcore.add_ping_sample("10.0.0.1", 1.0, True)
        netcore.add_ping_sample("10.0.0.1", None, False)
        pcts = netcore.get_uptime_pcts(["10.0.0.1", "10.0.0.9"])
        self.assertEqual(pcts, {"10.0.0.1": 50.0, "10.0.0.9": None})

    def test_gateway_flag_cleared_when_route_disappears(self):
        netcore.upsert_device(netcore.Device(ip="10.0.0.1", mac="aa:aa:aa:aa:aa:aa", hostname="",
                                             vendor="", first_seen="", last_seen=""))
        netcore.mark_gateways(["10.0.0.1"])
        self.assertTrue(netcore.get_recent_devices()[0].is_gateway)
        netcore.mark_gateways([])
        self.assertFalse(netcore.get_recent_devices()[0].is_gateway)

    def test_trust_is_case_insensitive(self):
        netcore.upsert_device(netcore.Device(ip="10.0.0.2", mac="bb:bb:bb:bb:bb:bb", hostname="",
                                             vendor="", first_seen="", last_seen=""))
        netcore.set_device_trust("BB:BB:BB:BB:BB:BB", True)
        self.assertTrue(netcore.get_recent_devices()[0].is_trusted)

    def test_prune_old_data(self):
        netcore.add_ping_sample("192.168.2.1", 1.0, True)
        netcore.add_iface_samples([{"iface": "eth0", "rx_bps": 1, "tx_bps": 1}])
        netcore.prune_old_data(24)
        self.assertEqual(len(netcore.get_ping_samples("", 60 * 24 * 30)), 1)

    def test_prune_old_unacked_alerts_but_keep_recent(self):
        old = (datetime.now() - timedelta(days=100)).isoformat()
        netcore.add_alert(netcore.Alert(timestamp=old, level="warning", category="old",
                                message="old", device_ip="10.0.0.1",
                                device_mac="aa:aa:aa:aa:aa:aa"))
        netcore.add_alert(netcore.Alert(timestamp=datetime.now().isoformat(), level="warning",
                                category="new", message="new", device_ip="10.0.0.2",
                                device_mac="bb:bb:bb:bb:bb:bb"))
        netcore.prune_old_data(24)
        alerts = netcore.get_recent_alerts(10)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].category, "new")


class ApiSecurityTests(unittest.TestCase):
    def setUp(self):
        self.client = webapp.app.test_client()
        self.tmp = tempfile.TemporaryDirectory()
        self.patcher = patch.object(netcore, "DB_PATH", Path(self.tmp.name) / "api-test.db")
        self.patcher.start()
        netcore.init_db()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_tools_reject_public_target(self):
        res = self.client.post("/api/tools", json={"kind": "ping", "target": "1.1.1.1"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("private", res.get_json()["error"].lower())

    def test_wake_rejects_unknown_mac(self):
        res = self.client.post("/api/device/aa:bb:cc:dd:ee:ff/wake")
        self.assertEqual(res.status_code, 404)

    def test_new_endpoints_respond(self):
        for path in ("/api/bandwidth", "/api/ping", "/api/services"):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200, path)
            json.loads(res.data)

    def test_cross_origin_post_blocked(self):
        res = self.client.post("/api/tools", json={"kind": "ping", "target": "127.0.0.1"},
                               headers={"Origin": "http://evil.example"})
        self.assertEqual(res.status_code, 403)

    def test_token_required_when_configured(self):
        with patch.object(webapp, "TOKEN", "s3cret"):
            self.assertEqual(self.client.get("/api/stats").status_code, 401)
            self.assertEqual(self.client.post("/login", data={"token": "wrong"}).status_code, 401)
            self.assertEqual(self.client.post("/login", data={"token": "s3cret"}).status_code, 302)
            self.assertEqual(self.client.get("/api/stats").status_code, 200)

    def test_rebinding_host_rejected_in_local_mode(self):
        res = self.client.get("/api/stats", headers={"Host": "attacker.example:5001"})
        self.assertEqual(res.status_code, 403)

    def test_device_port_history_endpoint(self):
        netcore.upsert_device(netcore.Device(ip="10.0.0.50", mac="aa:bb:cc:dd:ee:ff",
                                            hostname="", vendor="",
                                            first_seen="", last_seen=""))
        netcore.add_port_scan("10.0.0.50", [22, 80])
        netcore.add_port_scan("10.0.0.50", [22, 443])
        res = self.client.get("/api/device/aa:bb:cc:dd:ee:ff/ports")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["latest"], [22, 443])
        self.assertEqual(len(data["scans"]), 2)
        self.assertEqual(self.client.get("/api/device/de:ad:be:ef:00:01/ports").status_code, 404)

    def test_csv_exports_and_backup(self):
        netcore.upsert_device(netcore.Device(ip="10.0.0.51", mac="aa:bb:cc:dd:ee:01",
                                            hostname="printer", vendor="",
                                            first_seen="", last_seen=""))
        netcore.add_alert(netcore.Alert(timestamp=datetime.now().isoformat(), level="warning",
                                category="test", message="hello", device_ip="10.0.0.51"))
        devices = self.client.get("/api/export/devices.csv")
        self.assertEqual(devices.status_code, 200)
        self.assertIn("text/csv", devices.headers["Content-Type"])
        self.assertIn(b"mac", devices.data)
        alerts = self.client.get("/api/export/alerts.csv")
        self.assertEqual(alerts.status_code, 200)
        self.assertIn(b"hello", alerts.data)
        backup = self.client.get("/api/backup")
        self.assertEqual(backup.status_code, 200)
        self.assertTrue(backup.data.startswith(b"SQLite format 3\x00"))

    def test_healthz_readiness(self):
        self.assertEqual(self.client.get("/healthz").status_code, 503)
        netcore.set_meta("collector_heartbeat", datetime.now().isoformat())
        self.assertEqual(self.client.get("/healthz").status_code, 200)
        netcore.set_meta("collector_heartbeat",
                         (datetime.now() - timedelta(seconds=300)).isoformat())
        self.assertEqual(self.client.get("/healthz").status_code, 503)

    def test_security_headers(self):
        res = self.client.get("/api/stats")
        self.assertIn("default-src 'self'", res.headers.get("Content-Security-Policy", ""))
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")

    def test_login_cookie_secure_when_https(self):
        with patch.object(webapp, "TOKEN", "s3cret"):
            res = self.client.post("/login", data={"token": "s3cret"},
                                   headers={"X-Forwarded-Proto": "https"})
            self.assertEqual(res.status_code, 302)
            self.assertIn("Secure", res.headers.get("Set-Cookie", ""))


class ThreatAndSpoofTests(unittest.TestCase):
    def test_is_threat_exact_subdomain_and_lookalike(self):
        self.assertTrue(collector.is_threat("malware-c2.example"))
        self.assertTrue(collector.is_threat("sub.malware-c2.example"))
        self.assertTrue(collector.is_threat("MALWARE-C2.EXAMPLE."))
        self.assertFalse(collector.is_threat("notevil.com"))

    def test_find_mac_spoofs_detects_multi_ip(self):
        def dev(ip, mac):
            return collector.Device(ip=ip, mac=mac, hostname="", vendor="",
                                    first_seen="", last_seen="")
        devices = [
            dev("10.0.0.1", "aa:aa:aa:aa:aa:aa"),
            dev("10.0.0.2", "aa:aa:aa:aa:aa:aa"),
            dev("10.0.0.3", "bb:bb:bb:bb:bb:bb"),
        ]
        self.assertEqual(
            collector.find_mac_spoofs(devices),
            {"aa:aa:aa:aa:aa:aa": ["10.0.0.1", "10.0.0.2"]},
        )


class WebhookTests(unittest.TestCase):
    def test_notify_webhook_posts_json(self):
        with patch("collector.WEBHOOK_URL", "http://example.test/hook"), \
                patch("collector.urllib.request.urlopen") as mock_urlopen:
            mock_urlopen.return_value.__enter__.return_value.status = 200
            collector.notify_webhook({"id": 1, "category": "test", "message": "hi"})
            mock_urlopen.assert_called_once()
            req = mock_urlopen.call_args[0][0]
            self.assertEqual(req.full_url, "http://example.test/hook")
            self.assertEqual(json.loads(req.data.decode("utf-8"))["category"], "test")


class MdnsFailureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.patcher = patch.object(netcore, "DB_PATH", Path(self.tmp.name) / "mdns.db")
        self.patcher.start()
        netcore.init_db()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_scan_mdns_returns_none_on_missing_binary(self):
        with patch.object(nettools.subprocess, "run", side_effect=FileNotFoundError):
            self.assertIsNone(nettools.scan_mdns_services())

    def test_scan_mdns_empty_success_is_empty_list(self):
        completed = subprocess.CompletedProcess(
            args=["avahi-browse"], returncode=0, stdout="", stderr=""
        )
        with patch.object(nettools.subprocess, "run", return_value=completed):
            self.assertEqual(nettools.scan_mdns_services(), [])

    def test_mdns_monitor_keeps_snapshot_on_failure(self):
        netcore.replace_services([{
            "name": "Printer", "service_type": "_ipp._tcp", "host": "p.local",
            "ip": "10.0.0.50", "port": 631,
        }])
        with patch.object(collector, "scan_mdns_services", return_value=None):
            t = collector.MdnsMonitor(threading.Event())
            t.start()
            t.join(timeout=2)
            t.stop_event.set()
            t.join(timeout=1)
        self.assertEqual(len(netcore.get_services()), 1)
        self.assertEqual(
            netcore.get_meta("mdns_last_scan_error"),
            "scan failed; previous snapshot kept",
        )

class ResolveTargetTests(unittest.TestCase):
    def test_returns_pinned_ip_and_rejects_leading_dash(self):
        self.assertEqual(nettools.resolve_private_target("192.168.1.5"), ("192.168.1.5", ""))
        self.assertIsNone(nettools.resolve_private_target("-oProxy")[0])
        self.assertIsNone(nettools.resolve_private_target("8.8.8.8")[0])

    def test_public_ipv6_rejected(self):
        ok, err = nettools.validate_private_target("2606:4700::1111")
        self.assertFalse(ok)
        self.assertIn("private", err.lower())

    def test_global_ipv4_mapped_ipv6_rejected(self):
        ok, _ = nettools.validate_private_target("::ffff:8.8.8.8")
        self.assertFalse(ok)

    def test_link_local_and_loopback_ipv6_allowed(self):
        self.assertTrue(nettools.validate_private_target("fe80::1")[0])
        self.assertTrue(nettools.validate_private_target("::1")[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
