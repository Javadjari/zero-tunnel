import base64
import importlib.util
import json
import io
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock

spec = importlib.util.spec_from_file_location('manager', Path(__file__).resolve().parents[1] / 'scripts/manager.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ManagerTests(unittest.TestCase):
    def test_ssh_pairing_migrates_key_and_preserves_legacy_access(self):
        config = {'role': 'foreign', 'token': 'old-key-' * 5, 'exits': []}
        old = config['token']
        with patch.object(m, 'save'), patch.object(m.ssh_transport, 'server'), patch.object(m, 'port', return_value=9444), patch.object(m, 'pairing_host', return_value='192.0.2.1'), redirect_stdout(io.StringIO()) as output:
            m.pairing(config)
        self.assertEqual(len(config['token']), 20)
        self.assertIn(old, config['legacy_tokens'])
        self.assertNotIn('PB1.', output.getvalue())
        self.assertEqual(config['ssh_port'], 9444)

    def test_failed_ssh_pairing_restores_original_config(self):
        config = {'role': 'foreign', 'token': 'old-key-' * 5}
        with patch.object(m, 'save') as save, patch.object(m.ssh_transport, 'server', side_effect=RuntimeError('failed')), patch.object(m, 'port', return_value=9444):
            with self.assertRaises(RuntimeError):
                m.pairing(config)
        self.assertEqual(save.call_args.args[0], config)
        self.assertNotIn('ssh_port', config)

    def test_ssh_endpoint_rejects_config_injection(self):
        for address in ('-oProxyCommand=bad', 'example.com', '192.0.2.1\nUser bad', '192.0.2.1:22'):
            with self.assertRaises(ValueError):
                m.ssh_transport.endpoint(address)
        self.assertEqual(m.ssh_transport.endpoint('192.0.2.1'), ('192.0.2.1', 9444))
        self.assertEqual(m.ssh_transport.endpoint('[2001:db8::1]:19444'), ('2001:db8::1', 19444))

    def test_failed_enrollment_cleans_up_created_forward(self):
        remote = {'id': 'a'*12, 'transport': 'ssh'}
        with patch.object(m, 'ask', side_effect=['192.0.2.1', '1']), patch.object(m.getpass, 'getpass', return_value='a'*20), patch.object(m.ssh_transport, 'connect', return_value=remote), patch.object(m, 'inventory', side_effect=OSError('offline')), patch.object(m.ssh_transport, 'remove') as remove:
            with self.assertRaises(OSError):
                m.add_remote({'role': 'iran', 'remotes': [], 'mappings': []})
        remove.assert_called_once_with('a'*12)

    def test_pairing_blank_input_uses_public_exit_and_prints_valid_code(self):
        with tempfile.TemporaryDirectory() as folder:
            cert = Path(folder) / 'server.crt'
            cert.write_text('test certificate')
            config = {'role': 'foreign', 'listen': '0.0.0.0:9443',
                      'token': 'k' * 40, 'cert': str(cert),
                      'exits': [{'ip': '10.0.0.2'}, {'ip': '8.8.8.8'}]}
            output = io.StringIO()
            with patch('builtins.input', return_value='') as prompt, patch.object(m.ssl, 'PEM_cert_to_DER_cert', return_value=b'certificate'), redirect_stdout(output):
                m.pairing(config, legacy=True)
            self.assertIn('[8.8.8.8]', prompt.call_args.args[0])
            code = next(line for line in output.getvalue().splitlines() if line.startswith('PB1.'))
            self.assertEqual(m.parse_pairing(code)['address'], '8.8.8.8:9443')

    def test_pairing_nat_without_public_ip_reprompts_instead_of_exiting(self):
        config = {'exits': [{'ip': '10.0.0.2'}]}
        with patch('builtins.input', side_effect=['', 'https://vpn.example.com:9443', 'vpn.example.com']) as prompt, redirect_stdout(io.StringIO()):
            self.assertEqual(m.pairing_host(config), 'vpn.example.com')
        self.assertEqual(prompt.call_count, 3)

    def test_pairing_validation(self):
        remote = {'address': '[2001:db8::1]:9443', 'token': 'a'*40, 'fingerprint': 'b'*64}
        value = 'PB1.' + base64.urlsafe_b64encode(json.dumps(remote).encode()).decode()
        self.assertEqual(m.parse_pairing(value), remote)
        remote['fingerprint'] = 'bad'
        with self.assertRaises(ValueError):
            m.parse_pairing('PB1.' + base64.urlsafe_b64encode(json.dumps(remote).encode()).decode())

    def test_rollback_on_restart_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            config = directory / 'config.json'
            old = b'{"role":"iran","remotes":[],"mappings":[]}'
            config.write_bytes(old)
            def command(*args, **kwargs):
                if args[:3] == ('systemctl', 'is-active', '--quiet'):
                    import subprocess
                    raise subprocess.CalledProcessError(1, args)
            with patch.object(m, 'ETC', directory), patch.object(m, 'CONFIG', config), patch.object(m, 'run', side_effect=command), patch.object(m.time, 'sleep'):
                with self.assertRaises(RuntimeError):
                    m.save({'role': 'foreign'})
                self.assertEqual(config.read_bytes(), old)
                self.assertEqual(list(directory.glob('.config-*')), [])

    def test_discover_filters_scope_and_loopback(self):
        data = [{'ifname': 'eth0', 'addr_info': [
            {'local': '127.0.0.1', 'scope': 'host'},
            {'local': 'fe80::1', 'scope': 'link'},
            {'local': '198.51.100.3', 'scope': 'global'},
            {'local': '10.0.0.2', 'scope': 'global'}]}]
        with patch.object(m.subprocess, 'check_output', return_value=json.dumps(data)):
            self.assertEqual(m.discover(), [('10.0.0.2', 'eth0'), ('198.51.100.3', 'eth0')])

    def test_wrong_pin_never_sends_api_key(self):
        connection = MagicMock()
        connection.sock.getpeercert.return_value = b'untrusted certificate'
        remote = {'address': 'example.com:9443', 'token': 'secret'*8, 'fingerprint': '0'*64}
        with patch.object(m.http.client, 'HTTPSConnection', return_value=connection):
            with self.assertRaisesRegex(ValueError, 'fingerprint mismatch'):
                m.inventory(remote)
        connection.request.assert_not_called()
        connection.close.assert_called_once()

    def test_api_update_uses_download_installer(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)
            (source / '.poolbridge-origin.json').write_text(json.dumps({
                'transport': 'github-api', 'repo': 'Javadjari/poolbridge', 'ref': 'main'}))
            with patch.object(m, 'SOURCE', source), patch.object(m, 'run') as command:
                m.update()
            command.assert_called_once_with(m.sys.executable, str(source / 'bootstrap.py'),
                                             '--update', '--repo', 'Javadjari/poolbridge', '--ref', 'main')


if __name__ == '__main__':
    unittest.main()
