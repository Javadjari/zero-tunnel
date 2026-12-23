import copy
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import operations as ops


class QuickSetup(unittest.TestCase):
    def setUp(self):
        self.config = {'role': 'iran', 'remotes': [{'id': 'a'*12, 'name': 'existing', 'endpoint': '192.0.2.1:9444', 'token': 'x'*20}],
                       'mappings': [{'name': 'existing', 'listen': '127.0.0.1:10801', 'remote_id': 'a'*12, 'exit_id': 'one'}]}
        self.data = {'name': 'new', 'address': '192.0.2.2:9444', 'token': 'y'*20,
                     'paths': [{'protocol': 'ssh', 'port': 10802, 'exit_id': 'one'},
                               {'protocol': 'frp', 'port': 10803, 'exit_id': 'one', 'callback': '8.8.8.8:50329'}]}

    def test_existing_and_in_batch_duplicate_socks_ports_fail_before_connections(self):
        for ports in ((10801,10803), (10802,10802)):
            data = copy.deepcopy(self.data)
            for item, port in zip(data['paths'], ports): item['port'] = port
            with patch.object(ops, 'free_port'), patch.object(m.ssh_transport, 'connect') as connect:
                with self.assertRaisesRegex(ValueError, 'SOCKS port'):
                    ops.quick_add(self.config, data)
                connect.assert_not_called()

    def test_real_listener_collision_is_rejected(self):
        with socket.socket() as listener:
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                listener.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
            listener.bind(('0.0.0.0',0));listener.listen()
            with self.assertRaisesRegex(ValueError, 'occupied'):
                ops.socks_port(self.config, listener.getsockname()[1])

    def test_callback_and_socks_port_must_be_distinct(self):
        data = copy.deepcopy(self.data)
        data['paths'][1]['callback'] = '8.8.8.8:10802'
        with patch.object(ops, 'free_port'), patch.object(m.ssh_transport, 'connect') as connect:
            with self.assertRaisesRegex(ValueError, 'callback'):
                ops.quick_add(self.config, data)
            connect.assert_not_called()

    def test_new_reverse_engines_require_callback_before_connecting(self):
        for protocol in ('frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
            with self.subTest(protocol=protocol):
                data = copy.deepcopy(self.data)
                data['paths'][1] = {'protocol': protocol, 'port': 10803, 'exit_id': 'one'}
                with patch.object(ops, 'free_port'), patch.object(m.ssh_transport, 'connect') as connect:
                    with self.assertRaisesRegex(ValueError, 'Iran IP and callback port'):
                        ops.quick_add(self.config, data)
                    connect.assert_not_called()

    def test_quick_batch_commits_once_with_all_ports_and_no_mutation_of_original(self):
        before = copy.deepcopy(self.config)
        with patch.object(ops, 'free_port'), patch.object(m.ssh_transport, 'connect', side_effect=[{'id': 'b'*12,'transport':'ssh'}, {'id': 'c'*12,'transport':'frp'}]), \
             patch.object(m, 'inventory', return_value={'exits': [{'id':'one','ip':'192.0.2.20','name':'Exit'}]}), patch.object(m,'save') as save:
            result = ops.quick_add(self.config, self.data)
        save.assert_called_once()
        candidate = save.call_args.args[0]
        self.assertEqual(len(candidate['remotes']),3)
        self.assertEqual([x['listen'] for x in candidate['mappings']], ['127.0.0.1:10801','127.0.0.1:10802','127.0.0.1:10803'])
        self.assertEqual(self.config,before)
        self.assertEqual(len(result['paths']),2)
        self.assertNotIn('token',str(result))

    def test_second_path_failure_removes_only_new_paths_and_does_not_save(self):
        before = copy.deepcopy(self.config)
        with patch.object(ops,'free_port'), patch.object(m.ssh_transport,'connect',side_effect=[{'id':'b'*12},ValueError('network')]), \
             patch.object(m,'inventory',return_value={'exits':[{'id':'one','ip':'192.0.2.20','name':'Exit'}]}), \
             patch.object(m,'save') as save, patch.object(m.ssh_transport,'remove') as remove:
            with self.assertRaisesRegex(ValueError,'network'):
                ops.quick_add(self.config,self.data)
        save.assert_not_called();remove.assert_called_once_with('b'*12)
        self.assertEqual(self.config,before)

    def test_failed_commit_removes_every_new_carrier(self):
        with patch.object(ops,'free_port'), patch.object(m.ssh_transport,'connect',side_effect=[{'id':'b'*12},{'id':'c'*12}]), \
             patch.object(m,'inventory',return_value={'exits':[{'id':'one','ip':'192.0.2.20','name':'Exit'}]}), \
             patch.object(m,'save',side_effect=RuntimeError('restored')), patch.object(m.ssh_transport,'remove') as remove:
            with self.assertRaises(RuntimeError): ops.quick_add(self.config,self.data)
        self.assertEqual([call.args[0] for call in remove.call_args_list],['c'*12,'b'*12])

    def test_inspection_always_removes_temporary_transport_and_keeps_stored_credentials(self):
        data={'id':'a'*12,'token':'untrusted','address':'untrusted'}
        with patch.object(m.ssh_transport,'connect',return_value={'id':'b'*12}) as connect, \
             patch.object(m,'inventory',side_effect=ValueError('offline')),patch.object(m.ssh_transport,'remove') as remove:
            with self.assertRaises(ValueError): ops.inspect_server(self.config,data)
        self.assertEqual(connect.call_args.args[:2],('192.0.2.1:9444','x'*20))
        remove.assert_called_once_with('b'*12)

    def test_foreign_role_rejects_quick_setup(self):
        with self.assertRaisesRegex(ValueError,'Iran'):
            ops.quick_add({'role':'foreign'},self.data)

    def test_edit_cannot_reuse_another_mapping_port(self):
        config=copy.deepcopy(self.config)
        config['mappings'].append({'name':'other','listen':'127.0.0.1:10802','remote_id':'a'*12,'exit_id':'one'})
        with tempfile.TemporaryDirectory() as folder, patch.object(m,'ETC',Path(folder)),patch.object(m,'load',return_value=config), \
             patch.object(m.CONFIG.__class__,'exists',return_value=True),patch.object(m,'save') as save:
            with self.assertRaisesRegex(ValueError,'SOCKS port'):
                ops.execute('edit_mapping',{'listen':'127.0.0.1:10801','name':'new name','port':10802})
        save.assert_not_called()


if __name__=='__main__': unittest.main()
