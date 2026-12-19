#!/usr/bin/env python3
"""Regression tests for PoolBridge-managed Xray SOCKS outbound UDP settings.

This test is configuration-only: it does not assert that PoolBridge's UDP
relay is implemented or that WireGuard end-to-end connectivity works.
"""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("poolbridge_xui", ROOT / "scripts" / "xui.py")
xui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xui)


class XuiUDPConfigTest(unittest.TestCase):
    def test_socks_outbound_requests_udp(self):
        listen = "127.0.0.1:10801"
        config = {"mappings": [{
            "listen": listen, "remote_id": "foreign-1",
            "exit_id": "exit-1"
        }]}
        mapping, outbound = xui.target(config, {"listen": listen})
        self.assertEqual(mapping["listen"], listen)
        self.assertEqual(outbound["protocol"], "socks")
        self.assertEqual(outbound["settings"]["servers"], [
            {"address": "127.0.0.1", "port": 10801, "udp": True}
        ])

    def test_no_unmanaged_mapping(self):
        with self.assertRaises(ValueError):
            xui.target({"mappings": []}, {"listen": "127.0.0.1:10801"})

    def test_reject_non_loopback_socks(self):
        config = {"mappings": [{
            "listen": "0.0.0.0:10801", "remote_id": "foreign-1",
            "exit_id": "exit-1"
        }]}
        with self.assertRaises(ValueError):
            xui.target(config, {"listen": "0.0.0.0:10801"})


if __name__ == "__main__":
    unittest.main()
