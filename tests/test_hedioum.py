import sys
from pathlib import Path
import unittest
import tempfile
import hashlib
import subprocess
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import hedioum_transport as hd


class HedioumBoundaries(unittest.TestCase):
    def test_verified_existing_binary_reused_without_adopting_config(self):
        with tempfile.TemporaryDirectory() as folder:
            vendor, own = Path(folder)/'vendor', Path(folder)/'own'/'hedioum'
            vendor.write_bytes(b'verified-binary')
            digest = hashlib.sha256(vendor.read_bytes()).hexdigest()
            with patch.object(hd, 'BINARY', own), patch.object(hd, 'EXISTING_BINARIES', (vendor,)), patch.object(hd.platform, 'machine', return_value='x86_64'), patch.dict(hd.DIGESTS, amd64=digest), patch.object(hd.urllib.request, 'urlopen') as download:
                hd.install()
            self.assertEqual(own.read_bytes(), vendor.read_bytes())
            download.assert_not_called()

    def test_active_wrong_process_on_port_is_not_accepted(self):
        def command(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout='123\n' if args[0] == 'systemctl' else 'LISTEN users:(("other",pid=456,fd=3))')
        with patch.object(hd.subprocess, 'run', side_effect=command), patch('time.sleep'):
            with self.assertRaisesRegex(ValueError, 'occupied'):
                hd.verify_listener('poolbridge-hedioum-server-test.service', 50319)

    def test_blocked_public_port_has_specific_secret_free_error(self):
        remote = {'id': 'a'*12, 'endpoint': '192.0.2.1:9444', 'socks_exits': {'one': '127.0.0.1:9999'}, 'hedioum_ports': {'one': 50319}, 'token': 'secret'}
        def connect(address, **kwargs):
            if address[0] != '127.0.0.1':
                raise OSError('blocked')
            from unittest.mock import MagicMock
            return MagicMock()
        with patch.object(hd.subprocess, 'run'), patch.object(hd.socket, 'create_connection', side_effect=connect):
            with self.assertRaisesRegex(ValueError, 'foreign TCP unreachable: 50319') as error:
                hd.full_probe(remote)
        self.assertNotIn('secret', str(error.exception))

    def test_each_exit_has_its_own_binding_and_secret(self):
        config = {'token': 'x'*20}
        first = hd.server_config(config, {'id': 'a', 'ip': '192.0.2.1'}, 49001)
        second = hd.server_config(config, {'id': 'b', 'ip': '2001:db8::1'}, 49002)
        self.assertEqual(first['egress_bind_ip'], '192.0.2.1')
        self.assertEqual(second['egress_ip_mode'], 'ipv6')
        self.assertNotEqual(first['auth_token'], second['auth_token'])
        self.assertEqual(first['http_decoy_port'], -1)
        self.assertEqual(first['mimics'], [{'type': 'tls', 'port': 49001}])

    def test_native_ssh_mode_stays_on_its_managed_port(self):
        config = hd.server_config({'token': 'x'*20, 'hedioum_mimic': 'ssh'}, {'id': 'a', 'ip': '192.0.2.1'}, 50320)
        self.assertEqual(config['mimics'], [{'type': 'ssh', 'port': 50320, 'decoy': '127.0.0.1:9'}])
        with self.assertRaises(ValueError): hd.mode({'hedioum_mimic': 'shell'})

    def test_sni_rejects_urls_ips_and_configuration_fragments(self):
        self.assertEqual(hd.server_name('Tunnel.Example.COM'), 'tunnel.example.com')
        for value in ('https://example.com', '192.0.2.1', 'a\nb.example', 'example.com:443', '../example.com'):
            with self.assertRaises(ValueError): hd.server_name(value)

    def test_vendor_files_are_isolated_in_a_private_root(self):
        folder = hd.root('link', 'a'*12)
        self.assertEqual(hd.configuration(folder).parts[-3:], ('etc', 'hedioum', 'hedioum.json'))
        settings = hd.properties(folder)
        self.assertIn('RootDirectory='+str(folder), settings)
        self.assertIn('CapabilityBoundingSet=', settings)
        self.assertIn('ReadWritePaths=+/etc/hedioum', settings)
        self.assertNotIn('--open-firewall', ' '.join(settings))


if __name__ == '__main__':
    unittest.main()
