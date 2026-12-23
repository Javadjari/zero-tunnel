"""Real TCP and UDP traffic through each of the new native carriers."""
import json
import socket
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, '/usr/local/lib/poolbridge')
import manager as m
import operations as ops
import reverse_transport as rt
from data_path import exact, transfer
from transport_fixture import iran_role


def udp_transfer(port, exit_ip):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        echo.bind(('11.79.0.1', 0))
        echo.settimeout(15)
        client.settimeout(15)
        with socket.create_connection(('127.0.0.1', port), timeout=10) as control:
            control.sendall(b'\x05\x01\x00')
            assert exact(control, 2) == b'\x05\x00'
            control.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
            reply = exact(control, 10)
            assert reply[:4] == b'\x05\x00\x00\x01', reply
            relay = (socket.inet_ntoa(reply[4:8]), struct.unpack('!H', reply[8:])[0])
            header = b'\x00\x00\x00\x01'+socket.inet_aton('11.79.0.1')+struct.pack('!H', echo.getsockname()[1])
            source = None
            for i in range(4):
                packet = bytes([i])*1200
                client.sendto(header+packet, relay)
                data, peer = echo.recvfrom(65535)
                assert data == packet and peer[0] == exit_ip, peer
                if source is None: source = peer
                assert peer == source, 'UDP source port changed'
                echo.sendto(data, peer)
                assert client.recvfrom(65535)[0] == header+packet


original = m.load()
foreign = dict(original, exits=[{'id':'udp-exit','name':'UDP exit','ip':'11.79.0.2'}])
assigned = {a['local'] for i in json.loads(subprocess.check_output(['ip','-j','address','show','dev','lo'])) for a in i.get('addr_info', [])}
for ip in ('11.79.0.1','11.79.0.2'):
    if ip not in assigned: subprocess.run(['ip','address','add',ip+'/32','dev','lo'],check=True)
m.save(foreign)
try:
    with iran_role(m):
        for engine in (*m.ssh_transport.SSH_CARRIERS, *rt.NEW_ENGINES):
            port, callback = ops.free_port(), ops.free_port()
            while callback == port: callback = ops.free_port()
            path = {'protocol':engine,'port':port,'exit_id':'udp-exit'}
            if engine in rt.NEW_ENGINES: path['callback'] = '127.0.0.1:'+str(callback)
            result = ops.execute('quick_add', {'name':'Carrier smoke','address':'127.0.0.1:'+str(foreign['ssh_port']), 'token':foreign['token'],'paths':[path]})
            identifier = result['paths'][0]['remote_id']
            transfer(port, '11.79.0.2', 262144)
            udp_transfer(port, '11.79.0.2')
            checked = ops.execute('bulk_paths', {'operation':'check','targets':[identifier]})
            assert checked['results'][0]['ok']
            if engine in rt.NEW_ENGINES:
                status = m.ssh_transport.control_call(m.ssh_transport.ETC/'ssh'/identifier/'client.conf',
                                                        {'action':'reverse_status','id':identifier})
                assert status['state'] == 'active' and status['core_tcp'] and status['callback_tcp'], status
                if engine == 'frp-ws':
                    assert status['websocket'] == 'upgrade verified', status
            removed = ops.execute('bulk_paths', {'operation':'remove_remote','targets':[identifier]})
            assert removed['results'][0]['ok']
            print(engine+': TCP, persistent UDP, source exit, bulk check/removal passed',flush=True)
        # Repeat with four simultaneous paths and real traffic in both directions.
        from concurrent.futures import ThreadPoolExecutor
        import time
        kinds = (*m.ssh_transport.SSH_CARRIERS, 'frp-quic')
        reserved, paths = set(), []
        def unused():
            value = ops.free_port()
            while value in reserved: value = ops.free_port()
            reserved.add(value)
            return value
        for engine in kinds:
            path = {'protocol':engine,'port':unused(),'exit_id':'udp-exit'}
            if engine in rt.NEW_ENGINES: path['callback'] = '127.0.0.1:'+str(unused())
            paths.append(path)
        result = ops.execute('quick_add', {'name':'Concurrent carriers','address':'127.0.0.1:'+str(foreign['ssh_port']), 'token':foreign['token'],'paths':paths})
        group = Path('/sys/fs/cgroup/poolbridge.slice')
        before = dict(row.split() for row in (group/'memory.events').read_text().splitlines())['oom_kill']
        deadline = time.monotonic()+45
        peak = 0
        with ThreadPoolExecutor(max_workers=8) as pool:
            while time.monotonic() < deadline:
                tasks = [pool.submit(transfer, p['port'], '11.79.0.2', 262144) for p in paths]
                tasks += [pool.submit(udp_transfer, p['port'], '11.79.0.2') for p in paths]
                while not all(t.done() for t in tasks):
                    peak = max(peak, int((group/'memory.current').read_text()))
                    time.sleep(.1)
                for task in tasks: task.result()
        assert peak < int((group/'memory.max').read_text())
        assert dict(row.split() for row in (group/'memory.events').read_text().splitlines())['oom_kill'] == before
        ids = [p['remote_id'] for p in result['paths']]
        assert all(row['ok'] for row in ops.execute('bulk_paths', {'operation':'check','targets':ids})['results'])
        assert all(row['ok'] for row in ops.execute('bulk_paths', {'operation':'remove_remote','targets':ids})['results'])
        print('Four concurrent carriers: TCP + UDP, 45 seconds, group peak bytes:', peak, flush=True)
except BaseException:
    subprocess.run(['journalctl','-u','poolbridge-frp-*','-u','poolbridge-chisel-*','-n','80','--no-pager'])
    raise
finally:
    m.save(original)
