"""Security boundaries and failure behavior for simultaneous native paths."""
import copy
import base64
import hashlib
import http.server
import json
from pathlib import Path
import sys
import tempfile
import subprocess
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import operations as ops
import reverse_transport as rt
import resource_budget as budget
import control


class ReverseEngines(unittest.TestCase):
    def test_budget_rejects_new_path_before_memory_exhaustion(self):
        with patch.object(budget, 'snapshot', return_value={'current': 470_000_000, 'limit': 500_000_000}):
            with self.assertRaisesRegex(ValueError, 'budget'): budget.admit()

    def test_budget_never_exceeds_decimal_500_mb(self):
        with patch.object(Path, 'read_text', return_value='MemTotal: 1048576 kB\n'):
            self.assertLess(budget.limit(), 500_000_000)
        with patch.object(Path, 'read_text', return_value='MemTotal: 99999999 kB\n'):
            self.assertEqual(budget.limit(), 500_000_000)
        self.assertIn('MemorySwapMax=0', budget.slice_text())

    def test_native_keys_are_engine_and_link_specific(self):
        values = {rt.secret('A'*20, kind, char*12) for kind in rt.ENGINES for char in 'ab'}
        self.assertEqual(len(values), 2*len(rt.ENGINES))

    def test_frp_binds_only_one_loopback_proxy_port_and_verifies_tls(self):
        values = {'callback': '192.0.2.1:50331', 'address': '127.0.0.1:44001', 'tls_port': 9443, 'secret': 'x'*64}
        server = rt.config_text('frp', 'server', 'a'*12, values)
        client = rt.config_text('frp', 'client', 'a'*12, values)
        self.assertIn('proxyBindAddr = "127.0.0.1"', server)
        self.assertIn('allowPorts = [{ single = 44001 }]', server)
        self.assertIn('transport.tls.force = true', server)
        self.assertIn('transport.tls.trustedCaFile', client)
        self.assertIn('transport.poolCount = 0', client)
        self.assertNotIn('webServer', server+client)

    def test_rathole_noise_uses_pinned_public_key(self):
        values = {'callback': '192.0.2.1:50331', 'address': '127.0.0.1:44001', 'tls_port': 9443,
                  'secret': 'x'*64, 'public': 'A'*43+'='}
        client = rt.config_text('rathole', 'client', 'a'*12, values)
        self.assertIn('type = "noise"', client)
        self.assertIn('remote_public_key = "'+values['public']+'"', client)
        self.assertIn('local_addr = "127.0.0.1:9443"', client)

    def test_invalid_engine_identity_and_control_schema_are_refused(self):
        for value in ('../frp', 'hysteria', 'sh'):
            with self.assertRaises(ValueError): rt.engine(value)
        with self.assertRaises(ValueError): rt.validate_public('rathole', 'bad')
        with self.assertRaises(ValueError): rt.validate_public('frp', 'not a certificate')
        with self.assertRaisesRegex(ValueError, 'schema'):
            control.dispatch({'action': 'reverse_apply', 'id': 'a'*12, 'shell': 'anything'})

    def test_named_key_cannot_replace_or_remove_another_keys_link(self):
        config = {'token': 'x'*20, 'reverse_links': {'a'*12: {'engine': 'frp', 'credential_id': 'b'*12}},
                  'api_keys': [{'id': 'c'*12, 'token': 'y'*20}]}
        with patch.object(rt, 'service') as service, patch.object(rt, 'stop') as stop:
            with self.assertRaisesRegex(ValueError, 'different API key'):
                rt.apply_foreign(config, {'engine': 'frp', 'id': 'a'*12}, key_id='c'*12)
            with self.assertRaisesRegex(ValueError, 'different API key'):
                rt.remove_foreign(config, 'a'*12, key_id='c'*12)
        service.assert_not_called();stop.assert_not_called()

    def test_reverse_diagnostics_are_scoped_and_do_not_return_logs(self):
        identifier = 'a'*12
        config = {'listen': '0.0.0.0:9443', 'reverse_links': {identifier: {
            'engine': 'frp-quic', 'callback': '192.0.2.1:50329', 'credential_id': 'b'*12}}}
        with patch.object(rt, 'unit_status') as status:
            with self.assertRaisesRegex(ValueError, 'different API key'):
                rt.status_foreign(config, identifier, key_id='c'*12)
            status.assert_not_called()
        with patch.object(rt.subprocess, 'run', side_effect=[
            subprocess.CompletedProcess([], 0, stdout='ActiveState=active\nResult=success\n'),
            subprocess.CompletedProcess([], 0, stdout='private test token; connect timeout: no recent network activity')
        ]), patch.object(rt, 'tcp_reachable', side_effect=[False, True]):
            status = rt.status_foreign(config, identifier, key_id='b'*12)
        self.assertEqual(status, {'state': 'active', 'reason': 'network timeout or unreachable', 'callback_tcp': False, 'core_tcp': True})

    def test_native_failure_collects_diagnostics_before_cleanup(self):
        remote = {'id': 'a'*12, 'transport': 'frp-quic', 'address': '127.0.0.1:44001',
                  'reverse': {'callback': '192.0.2.1:50329'}}
        foreign = {'state': 'active', 'reason': 'network timeout or unreachable', 'callback_tcp': False, 'core_tcp': True}
        with patch.object(rt, 'identity'), patch.object(rt.ssh, 'control_call', side_effect=[{}, foreign]) as call, \
             patch.object(rt.ssh, 'wait_ready', side_effect=ValueError('frp-quic data path failed')), \
             patch.object(rt, 'unit_status', return_value={'state': 'active', 'reason': 'no classified error'}):
            with self.assertRaisesRegex(ValueError, 'Callback TCP: unreachable; foreign core: reachable'):
                rt.sync_foreign(remote)
        self.assertEqual(call.call_args.args[1], {'action': 'reverse_status', 'id': remote['id']})

    def test_websocket_upgrade_probe_checks_actual_http_response(self):
        class Upgrade(http.server.BaseHTTPRequestHandler):
            def do_GET(handler):
                if handler.path != '/~!frp' or not handler.headers.get('Origin'):
                    handler.send_error(404)
                    return
                key = handler.headers['Sec-WebSocket-Key']
                accept = base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                handler.send_response(handler.server.status)
                handler.send_header('Sec-WebSocket-Accept', accept)
                handler.end_headers()

            def log_message(self, *args):
                pass

        with http.server.HTTPServer(('127.0.0.1', 0), Upgrade) as server:
            server.status = 101
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                address = '127.0.0.1:'+str(server.server_port)
                self.assertEqual(rt.websocket_reachability(address), 'upgrade verified')
                server.status = 403
                self.assertEqual(rt.websocket_reachability(address), 'HTTP 403')
            finally:
                server.shutdown()
                worker.join()

    def test_add_path_reuses_saved_credential_without_replacing_old_mappings(self):
        original = {'role': 'iran', 'remotes': [{'id': 'a'*12, 'name': 'My server', 'endpoint': '192.0.2.1:9444', 'token': 'x'*20}],
                    'mappings': [{'listen': '127.0.0.1:10801', 'remote_id': 'a'*12, 'exit_id': 'one'}]}
        before = copy.deepcopy(original)
        with tempfile.TemporaryDirectory() as temp, patch.object(m, 'ETC', Path(temp)), patch.object(m, 'load', return_value=original), patch.object(m.CONFIG.__class__, 'exists', return_value=True), patch.object(ops, 'enroll', return_value={'message': 'ok'}) as enroll:
            ops.execute('add_path', {'id': 'a'*12, 'protocol': 'frp', 'token': 'untrusted', 'reverse': {'callback': '192.0.2.2:50330'}})
        self.assertEqual(enroll.call_args.args[2], 'x'*20)
        self.assertEqual(original, before)


if __name__ == '__main__': unittest.main()
