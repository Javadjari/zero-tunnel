"""Cold SSH readiness, pinned authentication, retired transports and scoped engines."""
import copy
from pathlib import Path
import sys
import subprocess
import socket
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import ssh_transport as ssh
import upgrade
import backpack_transport as bp
import operations as ops


class TransportReadiness(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith('linux'), 'Ubuntu listener semantics')
    def test_listener_preflight_reuses_time_wait_but_rejects_active_listener(self):
        with socket.socket() as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(('0.0.0.0', 0));server.listen()
            port = server.getsockname()[1]
            with self.assertRaises(ValueError): ops.free_port(preferred=port)
            with socket.create_connection(('127.0.0.1', port)) as client:
                accepted, _ = server.accept()
                accepted.shutdown(socket.SHUT_RDWR);accepted.close()
                self.assertEqual(client.recv(1), b'')
        self.assertEqual(ops.free_port(preferred=port), port)

    def test_cold_ssh_forward_is_retried_until_authenticated(self):
        remote = {'id': 'a'*12, 'address': '127.0.0.1:12345'}
        with patch.object(m, 'inventory', side_effect=[ConnectionRefusedError(), ConnectionResetError(), {'exits': ['ok']}]) as check, patch.object(ssh.time, 'sleep'):
            self.assertEqual(ssh.wait_ready(remote), {'exits': ['ok']})
        self.assertEqual(check.call_count, 3)

    def test_bad_pin_is_never_retried_or_accepted(self):
        with patch.object(m, 'inventory', side_effect=ValueError('Certificate fingerprint mismatch')) as check, patch.object(ssh.time, 'sleep') as sleep:
            with self.assertRaisesRegex(ValueError, 'fingerprint'):
                ssh.wait_ready({'id': 'a'*12})
        check.assert_called_once();sleep.assert_not_called()

    def test_timeout_preserves_old_connection(self):
        with patch.object(m, 'inventory', side_effect=ConnectionRefusedError()), patch.object(ssh.time, 'sleep') as sleep:
            with self.assertRaisesRegex(ValueError, 'Previous connection preserved'):
                ssh.wait_ready({'id': 'a'*12}, timeout=0)
        sleep.assert_not_called()

    def test_migration_only_commits_after_all_new_paths_verify(self):
        config = {'role': 'iran', 'remotes': [dict(id='a'*12, name='old', transport='zero', endpoint='192.0.2.1:9444', token='x'*20)],
                  'mappings': [dict(listen='127.0.0.1:10801', remote_id='a'*12, exit_id='one')]}
        original = copy.deepcopy(config)
        replacement = dict(id='b'*12, transport='ssh')
        events = []
        with patch.object(m.CONFIG.__class__, 'exists', return_value=True), patch.object(m, 'load', return_value=config), patch.object(ssh, 'connect', return_value=replacement), patch.object(m, 'save', side_effect=lambda candidate: events.append(copy.deepcopy(candidate))), patch.object(ssh, 'remove', side_effect=lambda *args, **kwargs: events.append(args[0])), patch.object(upgrade, 'clean_removed_services'):
            upgrade.migrate()
        self.assertEqual(config, original)
        self.assertEqual(events[0]['mappings'][0]['listen'], '127.0.0.1:10801')
        self.assertEqual(events[0]['mappings'][0]['remote_id'], 'b'*12)
        self.assertEqual(events[1], 'a'*12)

    def test_failed_migration_does_not_save_or_remove_old_path(self):
        config = {'role': 'iran', 'remotes': [dict(id='a'*12, transport='hysteria2', endpoint='192.0.2.1:9444', token='x'*20)], 'mappings': []}
        with patch.object(m.CONFIG.__class__, 'exists', return_value=True), patch.object(m, 'load', return_value=config), patch.object(ssh, 'connect', side_effect=ValueError('offline')), patch.object(m, 'save') as save, patch.object(ssh, 'remove') as remove:
            with self.assertRaises(ValueError): upgrade.migrate()
        save.assert_not_called();remove.assert_not_called()


class BackPackBoundaries(unittest.TestCase):
    def test_foreign_status_redacts_keys_and_rejects_unknown_links(self):
        identifier, token = 'a'*12, 'x'*20
        config = {'token': token, 'backpack_links': {identifier: {}}}
        def run(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout='ActiveState=active\nMemoryCurrent=1024\n' if args[0] == 'systemctl' else token+' '+bp.secret(token, identifier))
        with patch.object(bp.subprocess, 'run', side_effect=run):
            status = bp.status_foreign(config, identifier)
        self.assertEqual(status['memory_bytes'], 1024)
        self.assertNotIn(token, status['logs'])
        self.assertNotIn(bp.secret(token, identifier), status['logs'])
        with self.assertRaises(ValueError), patch.object(bp.subprocess, 'run') as command:
            bp.status_foreign(config, 'b'*12)
        command.assert_not_called()
    def test_callback_rejects_private_and_non_ip_targets(self):
        for value in ('127.0.0.1:50329', '169.254.169.254:50329', 'example.com:50329', '0.0.0.0:50329', '192.0.2.1:22'):
            with self.assertRaises(ValueError): bp.callback(value)

    def test_config_only_exposes_loopback_forward_and_small_pool(self):
        values = dict(mode='tcpmux', callback='198.51.100.1:50329', address='127.0.0.1:12345', tls_port=9443, secret='derived')
        text = bp.config_text('server', values)
        self.assertIn('127.0.0.1:12345=127.0.0.1:9443', text)
        self.assertIn('peer_auth = "required"', text)
        self.assertIn('accept_udp = false', text)
        self.assertIn('skip_optz = true', text)
        self.assertIn('web_port = 0', text)
        self.assertIn('mux_recievebuffer = 1048576', text)
        self.assertIn('max_connections = 64', text)

    def test_secret_is_domain_separated_and_scoped_to_link(self):
        a, b = bp.secret('x'*20, 'a'*12), bp.secret('x'*20, 'b'*12)
        self.assertNotEqual(a, b);self.assertNotEqual(a, 'x'*20)
        with self.assertRaises(ValueError): bp.secret('x'*20, '../../etc')
