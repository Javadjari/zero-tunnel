import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import ssh_transport as ssh
import ssh_client_engines as engines


class SSHClientEngines(unittest.TestCase):
    def test_existing_pin_is_preserved_in_library_configuration(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder/'known_hosts').write_text('poolbridge-foreign ssh-ed25519 test-key\n')
            remote = {'transport': 'ssh-async', 'endpoint': '[2001:db8::1]:9444',
                      'address': '127.0.0.1:12345', 'tls_port': 9443}
            config = engines.configuration(remote, folder)
            self.assertEqual(config['host'], '2001:db8::1')
            self.assertEqual(config['local_port'], 12345)
            self.assertEqual(config['target_port'], 9443)
            self.assertEqual(Path(config['known_hosts']).read_text(), '[2001:db8::1]:9444 ssh-ed25519 test-key\n')

    def test_library_data_service_is_isolated_and_uses_existing_ssh_port(self):
        for protocol in engines.ENGINES:
            with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                folder = root/'ssh'/('a'*12)
                folder.mkdir(parents=True)
                (folder/'known_hosts').write_text('poolbridge-foreign ssh-ed25519 test-key\n')
                remote = {'id': 'a'*12, 'transport': protocol, 'endpoint': '192.0.2.1:9444',
                          'address': '127.0.0.1:12345', 'tls_port': 9443}
                with patch.object(ssh, 'ETC', root), patch.object(ssh, 'UNITS', root), \
                     patch.object(engines, 'ensure_dependency') as dependency, patch.object(ssh, 'start') as start:
                    ssh.link(remote)
                dependency.assert_called_once_with(protocol)
                unit = 'poolbridge-link-'+remote['id']+'.service'
                start.assert_called_once_with(unit)
                content = (root/unit).read_text()
                self.assertIn('ssh_client_engines.py', content)
                self.assertIn('Slice=poolbridge.slice', content)
                self.assertIn('MemoryMax=96M', content)
                self.assertIn('IPAddressAllow=127.0.0.1 ::1 192.0.2.1', content)
                config = json.loads((folder/'library-forward.json').read_text())
                self.assertEqual(config['protocol'], protocol)
                self.assertEqual(config['port'], 9444)
                self.assertNotIn('token', config)
