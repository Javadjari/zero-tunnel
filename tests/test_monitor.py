"""Regression: polling must never spawn full native health-check processes."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import monitor
import hedioum_transport as hd


class LightweightMonitoring(unittest.TestCase):
    def test_periodic_probe_uses_lightweight_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            sampler = monitor.Monitor(Path(folder))
            remote = {'id': 'a'*12, 'transport': 'hedioum'}
            with patch.object(m, 'inventory', return_value={'native_check': 'manual'}) as inventory:
                result = sampler.probe(remote)
            self.assertTrue(result['online'])
            self.assertTrue(inventory.call_args.args[0]['lightweight'])
            sampler.pool.shutdown()

    def test_only_mapped_exit_ids_are_activated(self):
        remote = {'id': 'a'*12, 'transport': 'hedioum', 'socks_exits': {'one': '127.0.0.1:50001', 'two': '127.0.0.1:50002'}}
        config = {'role': 'iran', 'remotes': [remote], 'mappings': [{'remote_id': 'a'*12, 'exit_id': 'one'}]}
        m.mapped_exits(config)
        self.assertEqual(remote['active_exit_ids'], ['one'])
        config['mappings'].clear()
        m.mapped_exits(config)
        with patch.object(hd, 'remove') as remove, patch.object(hd, 'install') as install:
            hd.link(remote)
        remove.assert_called_once_with('a'*12)
        install.assert_not_called()

    def test_native_configuration_omits_unused_exits(self):
        remote = {'id': 'a'*12, 'endpoint': '192.0.2.1:9444', 'token': 'x'*20,
                  'active_exit_ids': ['one'], 'socks_exits': {'one': '127.0.0.1:50001', 'two': '127.0.0.1:50002'},
                  'hedioum_ports': {'one': 50319, 'two': 50320}}
        with patch.object(hd, 'install'), patch.object(hd, 'service') as service:
            hd.link(remote)
        nodes = service.call_args.args[2]['foreign_nodes']
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]['target_port'], 50319)
        self.assertEqual((nodes[0]['min_connections'], nodes[0]['max_connections']), (1, 2))
