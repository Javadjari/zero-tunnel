"""Native BackPack: Iran-driven provisioning, real SOCKS data and bounded memory."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, '/usr/local/lib/poolbridge')
import manager as m
import operations as ops
import backpack_transport as bp
from data_path import udp_transfer
from transport_fixture import iran_role

foreign = m.load()
original = json.loads(m.CONFIG.read_text())
foreign_path = m.CONFIG
for ip in ('11.78.0.1', '11.78.0.2', '11.78.0.3'):
    subprocess.run(['ip', 'address', 'add', ip+'/32', 'dev', 'lo'], check=True)
foreign['exits'] = [{'id': 'bp-a', 'name': 'A', 'ip': '11.78.0.2'}, {'id': 'bp-b', 'name': 'B', 'ip': '11.78.0.3'}]
m.save(foreign)
vendor = Path('/etc/backpack')
vendor.mkdir(exist_ok=True)
marker = vendor/'poolbridge-ci-marker.toml'
marker.write_text('independent_install = true\n')


def exact(conn, count):
    data = bytearray()
    while len(data) < count:
        part = conn.recv(count-len(data))
        assert part, 'Unexpected EOF in actual BackPack data path'
        data.extend(part)
    return bytes(data)


def transfer(port, exit_ip, size=1024*1024):
    with socket.socket() as listener:
        listener.bind(('11.78.0.1', 0));listener.listen();listener.settimeout(20)
        seen, errors = [], []
        def echo():
            try:
                conn, addr = listener.accept()
                seen.append(addr[0])
                with conn:
                    conn.settimeout(25)
                    assert exact(conn, 1) == b'x'
                    conn.sendall(b'b'*size)
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=echo, daemon=True);worker.start()
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=15) as conn:
                conn.settimeout(30);conn.sendall(b'\x05\x01\x00');assert exact(conn, 2) == b'\x05\x00'
                conn.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('11.78.0.1')+struct.pack('!H', listener.getsockname()[1]))
                assert exact(conn, 10)[1] == 0
                conn.sendall(b'x');time.sleep(0.25)
                remaining = size
                while remaining:
                    part = conn.recv(min(65536, remaining))
                    assert part and part == b'b'*len(part)
                    remaining -= len(part)
        finally:
            worker.join(timeout=5)
        assert not errors, errors
        assert seen == [exit_ip], seen


def verify_upgrade(remote, socks_port, exit_ip):
    identifier = remote['id']
    units = [bp.PREFIX+role+'-'+identifier+'.service' for role in ('server', 'client')]
    paths = [m.ssh_transport.UNITS/name for name in units]
    configs = [path.read_text() for path in paths]
    with tempfile.TemporaryDirectory(prefix='.backpack-ci-', dir=bp.BINARY.parent) as temp:
        legacy = Path(temp)/'backpack'
        # CI runners are linux/amd64. Use the same verified installer for the previous release.
        with patch.multiple(bp, BINARY=legacy, VERSION='v2.0.0',
                            ARCHIVE_SHA={'amd64': '6e38749a1d749cbf11eb293457ddc94142a96659350acf6047fc7ef44a6115d3'},
                            BINARY_SHA={'amd64': '46a7251c864e6b15021abe75255764ee07360d1b86af80e6b36b45b6aed176a8'}):
            bp.install()
        legacy_configs = [config.replace(f'ExecStart={bp.BINARY} ', f'ExecStart={legacy} ') for config in configs]
        assert all(old != new for old, new in zip(legacy_configs, configs))

        def verify_versions(server_old, client_old):
            changed = []
            for name, path, old, legacy_config, current in zip(units, paths, (server_old, client_old), legacy_configs, configs):
                desired = legacy_config if old else current
                if path.read_text() != desired:
                    m.ssh_transport.write(path, desired, 0o644)
                    changed.append(name)
            if changed:
                subprocess.run(['systemctl', 'daemon-reload'], check=True)
                # The manager resets systemd's start counter before a managed restart.
                subprocess.run(['systemctl', 'reset-failed', *changed], check=True)
                subprocess.run(['systemctl', 'restart', *changed], check=True)
            m.ssh_transport.wait_ready(remote, timeout=70)
            transfer(socks_port, exit_ip, 262144)
            udp_transfer(socks_port, exit_ip, '11.78.0.1')
            print(f'BackPack server {"v2.0.0" if server_old else bp.VERSION}, client {"v2.0.0" if client_old else bp.VERSION}: pinned API, SOCKS TCP and UDP passed', flush=True)

        try:
            verify_versions(True, True)
            verify_versions(False, True)
            verify_versions(False, False)
            verify_versions(True, False)
        finally:
            verify_versions(False, False)


try:
    with iran_role(m):
        callback = '127.0.0.1:'+str(ops.free_port())
        ops.execute('add_remote', {'name': 'BackPack test', 'address': '127.0.0.1:'+str(foreign['ssh_port']),
                                 'token': foreign['token'], 'protocol': 'backpack', 'backpack': {'callback': callback, 'mode': 'tcpmux'}})
        config = m.load();remote = config['remotes'][0]
        status = ops.execute('backpack_info', {'id': remote['id']})
        assert status['active'] == 'active', status
        assert foreign['token'] not in json.dumps(status)
        assert bp.secret(foreign['token'], remote['id']) not in json.dumps(status)
        ports = []
        for exit_ in foreign['exits']:
            port = ops.free_port();ports.append(port)
            config['mappings'].append({'listen': '127.0.0.1:'+str(port), 'name': exit_['name'], 'remote_id': remote['id'], 'exit_id': exit_['id']})
        m.save(config)
        for index, port in enumerate(ports): transfer(port, foreign['exits'][index]['ip'])
        verify_upgrade(remote, ports[0], foreign['exits'][0]['ip'])
        # Rebuild only the Iran side from saved state, including deleted SSH
        # identities; the foreign peer reconnects without visiting its panel.
        for name in ('identity', 'known_hosts', 'client.conf'):
            (m.ssh_transport.ETC/'ssh'/remote['id']/name).unlink()
        m.ssh_transport.restore(m.load())
        m.ssh_transport.wait_ready(remote)
        transfer(ports[0], foreign['exits'][0]['ip'])
        units = [bp.PREFIX+'server-'+remote['id']+'.service', bp.PREFIX+'client-'+remote['id']+'.service']
        def prop(unit, key):
            return subprocess.check_output(['systemctl', 'show', unit, '--property='+key, '--value'], text=True).strip()
        groups = [Path('/sys/fs/cgroup'+prop(unit, 'ControlGroup')) for unit in units]
        restarts = [prop(unit, 'NRestarts') for unit in units]
        before_events = [dict(line.split() for line in (group/'memory.events').read_text().splitlines()) for group in groups]
        for unit in units:
            assert prop(unit, 'Slice') == 'poolbridge.slice'
            assert prop(unit, 'MemoryMax') == str(128*1024*1024)
        subprocess.run(['systemctl', 'set-property', '--runtime', 'poolbridge.slice', 'MemoryMax=460M'], check=True)
        peaks = [0, 0]
        deadline = time.monotonic()+245
        try:
            with ThreadPoolExecutor(max_workers=8) as workers:
                while time.monotonic() < deadline:
                    futures = [workers.submit(transfer, ports[i%2], foreign['exits'][i%2]['ip'], 2*1024*1024) for i in range(8)]
                    assert m.inventory(dict(remote, timeout=5))['exits']
                    while not all(f.done() for f in futures):
                        for i, group in enumerate(groups): peaks[i] = max(peaks[i], int((group/'memory.current').read_text()))
                        time.sleep(0.1)
                    for future in futures:future.result()
                    assert [prop(unit, 'NRestarts') for unit in units] == restarts
            for i, group in enumerate(groups):
                after = dict(line.split() for line in (group/'memory.events').read_text().splitlines())
                assert after['oom_kill'] == before_events[i]['oom_kill']
                assert peaks[i] < 128*1024*1024, peaks
            print('245s BackPack TCPMux soak: eight real SOCKS/TLS streams, server/client sampled peak bytes:', peaks, flush=True)
        finally:
            subprocess.run(['systemctl', 'set-property', '--runtime', 'poolbridge.slice', 'MemoryMax='+str(__import__('resource_budget').limit())], check=True)
        # Switch the live pair's carrier on the same Iran port, from Iran only.
        ops.execute('change_protocol', {'id': remote['id'], 'protocol': 'backpack', 'backpack': {'callback': callback, 'mode': 'tcp'}})
        assert m.load()['remotes'][0]['id'] == remote['id']
        transfer(ports[0], foreign['exits'][0]['ip'])
        udp_transfer(ports[0], foreign['exits'][0]['ip'], '11.78.0.1')
        # Simulate a missing foreign unit; repair from Iran recreates it.
        outside_unit = bp.PREFIX+'client-'+remote['id']+'.service'
        subprocess.run(['systemctl', 'stop', outside_unit], check=True)
        (m.ssh_transport.UNITS/outside_unit).unlink()
        result = ops.execute('repair', {})
        assert not result.get('degraded'), result
        assert (m.ssh_transport.UNITS/outside_unit).exists()
        transfer(ports[0], foreign['exits'][0]['ip'])
        # Real switch to SSH must retain every user's SOCKS port and stop the
        # foreign BackPack client through Iran's restricted management channel.
        old_id = remote['id']
        ops.execute('change_protocol', {'id': old_id, 'protocol': 'ssh'})
        config = m.load();assert [item['listen'] for item in config['mappings']] == ['127.0.0.1:'+str(p) for p in ports]
        assert subprocess.run(['systemctl', 'is-active', '--quiet', bp.PREFIX+'client-'+old_id+'.service']).returncode != 0
        for index, port in enumerate(ports):transfer(port, foreign['exits'][index]['ip'])
        remote = config['remotes'][0]
        ops.execute('change_protocol', {'id': remote['id'], 'protocol': 'backpack', 'backpack': {'callback': callback, 'mode': 'tcp'}})
        remote = m.load()['remotes'][0]
        for index, port in enumerate(ports):transfer(port, foreign['exits'][index]['ip'])
        subprocess.run(['systemctl', 'kill', '--signal=KILL', bp.PREFIX+'server-'+remote['id']+'.service'], check=True)
        m.ssh_transport.wait_ready(remote, timeout=30)
        transfer(ports[0], foreign['exits'][0]['ip'])
        ops.execute('remove_remote', {'id': remote['id']})
        assert remote['id'] not in json.loads(foreign_path.read_text()).get('backpack_links', {})
        assert marker.read_text() == 'independent_install = true\n'
        print('BackPack TCP/TCPMux: automatic two-side setup from Iran, pinned API, multi-IP SOCKS relay, live protocol switches, reconnect, remote cleanup and independent install preservation passed.', flush=True)
except BaseException:
    subprocess.run(['journalctl', '-u', 'poolbridge-backpack-*', '-u', 'poolbridge-ssh', '-n', '100', '--no-pager'])
    raise
finally:
    m.save(original)
