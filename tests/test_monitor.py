"""Regression: polling must never spawn full native health-check processes."""
from pathlib import Path
import sys
import tempfile
import sqlite3
import json
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import monitor
import hedioum_transport as hd


class LightweightMonitoring(unittest.TestCase):
    def test_history_is_time_filtered_downsampled_and_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            sampler=monitor.Monitor(Path(folder));now=time.time()
            with sqlite3.connect(str(Path(folder)/'metrics.sqlite3')) as db:
                db.executemany('INSERT INTO samples VALUES (?, ?)',[(now-i*10,json.dumps({'time':now-i*10,'cpu':i%100})) for i in range(9000)])
            db.close()
            points=sampler.history_window(86400)
            self.assertLessEqual(len(points),361)
            self.assertTrue(all(p['time']>=now-86400 for p in points))
            self.assertEqual(points,sorted(points,key=lambda p:p['time']))
            with self.assertRaises(ValueError): sampler.history_window(999999999)
            sampler.pool.shutdown()

    def test_latest_sample_is_available_without_full_history(self):
        with tempfile.TemporaryDirectory() as folder:
            sampler=monitor.Monitor(Path(folder));sampler.history.append({'time':time.time(),'cpu':12})
            with patch('resource_budget.snapshot',return_value={'current':1,'limit':500000000}):
                result=sampler.snapshot(history=False)
            self.assertEqual(result['history'],[])
            self.assertEqual(result['latest']['cpu'],12)
            sampler.pool.shutdown()
    def test_group_diagnostic_reports_partial_api_loss_separately(self):
        import latency
        with patch.object(m, 'inventory', side_effect=[{}, OSError('timeout'), {}]), patch.object(latency, 'ping', return_value={'loss_percent': 100}), patch.object(latency, 'tcp_control', return_value={'ok': True, 'ms': 10}):
            result = latency.route_test({'name':'route','endpoint':'192.0.2.1:9444','transport':'ssh'})
        self.assertFalse(result['ok'])
        self.assertEqual(result['api_loss'], 33.3)
        self.assertEqual(result['ping']['loss_percent'], 100)
        self.assertTrue(result['control_tcp']['ok'])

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
