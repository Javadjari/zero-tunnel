import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import hedioum_transport as hd


class HedioumBoundaries(unittest.TestCase):
    def test_each_exit_has_its_own_binding_and_secret(self):
        config = {'token': 'x'*20}
        first = hd.server_config(config, {'id': 'a', 'ip': '192.0.2.1'}, 49001)
        second = hd.server_config(config, {'id': 'b', 'ip': '2001:db8::1'}, 49002)
        self.assertEqual(first['egress_bind_ip'], '192.0.2.1')
        self.assertEqual(second['egress_ip_mode'], 'ipv6')
        self.assertNotEqual(first['auth_token'], second['auth_token'])
        self.assertEqual(first['http_decoy_port'], -1)
        self.assertEqual(first['mimics'], [{'type': 'tls', 'port': 49001}])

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
