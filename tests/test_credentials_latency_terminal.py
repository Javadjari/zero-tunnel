import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import credentials
import operations as ops
import panel
import backpack_transport as bp
import latency
import terminal_text as text


class CredentialsAndDisplay(unittest.TestCase):
    def config(self):
        return {'role': 'foreign', 'token': 'r'*20, 'ssh_port': 19444,
                'api_keys': [{'id': 'a'*12, 'name': 'Iran', 'created': 1, 'token': 'k'*20, 'ssh_port': 43333}]}

    def test_public_state_never_exposes_named_token(self):
        value = panel.public_config(self.config())
        self.assertNotIn('k'*20, json.dumps(value))
        self.assertEqual(value['api_keys'][0]['last_four'], 'kkkk')

    def test_profile_is_copy_and_revoked_id_is_rejected(self):
        config = self.config()
        profile = credentials.view(config, 'a'*12)
        self.assertEqual(profile['token'], 'k'*20)
        self.assertEqual(profile['ssh_port'], 43333)
        profile['hedioum_ports']['exit'] = 50001
        self.assertNotIn('hedioum_ports', config['api_keys'][0])
        with self.assertRaises(ValueError): credentials.view(config, 'b'*12)

    def test_different_key_cannot_change_or_inspect_backpack_link(self):
        config = self.config()
        config['backpack_links'] = {'c'*12: {'credential_id': 'b'*12}}
        with patch.object(bp, 'service') as service, patch.object(bp, 'stop') as stop:
            with self.assertRaises(ValueError): bp.apply_foreign(config, 'c'*12, '192.0.2.1:50000', 'tcp', key_id='a'*12)
            with self.assertRaises(ValueError): bp.remove_foreign(config, 'c'*12, key_id='a'*12)
            with self.assertRaises(ValueError): bp.status_foreign(config, 'c'*12, key_id='a'*12)
        service.assert_not_called();stop.assert_not_called()

    def test_failed_key_listener_restores_old_config(self):
        old = self.config()
        with patch.object(ops, 'locked'), patch.object(m.CONFIG.__class__, 'exists', return_value=True), patch.object(m, 'load', side_effect=lambda: json.loads(json.dumps(old))), patch.object(m, 'save') as save, patch.object(ops, 'free_port', return_value=50000), patch.object(m.ssh_transport, 'server', side_effect=RuntimeError('failed')), patch.object(credentials, 'stop_listener'):
            with self.assertRaises(RuntimeError): ops.execute('create_key', {'name': 'Other Iran'})
        self.assertEqual(save.call_args.args[0], old)

    def test_ping_keeps_fractional_rtt_and_reports_packet_loss(self):
        output = '3 packets transmitted, 2 received, 33.3333% packet loss\nrtt min/avg/max/mdev = 42.111/43.222/44.333/1.111 ms\n'
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, output)):
            result = latency.ping('192.0.2.1')
        self.assertEqual(result['rtt_ms'], 43.222)
        self.assertEqual(result['loss_percent'], 33.3333)
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, '3 packets transmitted, 0 received, 100% packet loss\n')):
            self.assertIsNone(latency.ping('192.0.2.1')['rtt_ms'])

    def test_visual_persian_shapes_and_keeps_ip_port_key_intact(self):
        with patch.object(text, 'MODE', 'visual'):
            value = text.display('سرور ایران 192.0.2.1:9444 abcDEF1234567890_-xy')
        self.assertIn('192.0.2.1:9444', value)
        self.assertIn('abcDEF1234567890_-xy', value)
        self.assertTrue(any('\ufb50' <= c <= '\ufeff' for c in value))
        with patch.object(text, 'MODE', 'logical'):
            self.assertEqual(text.display('سرور ایران'), 'سرور ایران')

    def test_terminal_status_reloads_names_after_panel_edit(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder)/'config.json'
            config.write_text(json.dumps({'role': 'foreign', 'listen': '127.0.0.1:9443', 'exits': [{'id': 'one', 'ip': '192.0.2.1', 'name': 'نام جدید'}]}, ensure_ascii=False), encoding='utf-8')
            with patch.object(m, 'CONFIG', config), patch.object(m.subprocess, 'run'), patch.object(text, 'MODE', 'logical'), redirect_stdout(io.StringIO()) as out:
                m.show({'role': 'foreign', 'exits': []})
            self.assertIn('نام جدید', out.getvalue())
