"""Official Hedioum on disposable Ubuntu: automatic setup, isolated roots, two source IPs."""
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
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

sys.path.insert(0, '/usr/local/lib/poolbridge')
import manager as m
import hedioum_transport as hd

# Locally assigned, synthetic global addresses keep this integration test fully
# inside the runner while exercising the vendor's public-destination policy.
for address in ('11.77.0.1', '11.77.0.2', '11.77.0.3'):
    subprocess.run(['ip', 'address', 'add', address+'/32', 'dev', 'lo'], check=True)
config = m.load()
config['exits'] = [{'id': 'hedioum-a', 'name': 'A', 'ip': '11.77.0.2'}, {'id': 'hedioum-b', 'name': 'B', 'ip': '11.77.0.3'}]
m.save(config)
# Ensure a pre-existing upstream installation is left byte-for-byte unchanged.
vendor = Path('/etc/hedioum')
vendor.mkdir(exist_ok=True)
marker = vendor/'hedioum.json'
marker.write_text('{"do_not_modify": true}')
identifier = secrets.token_hex(6)
remote = None


def exact(conn, size):
    data = b''
    while len(data) < size:
        part = conn.recv(size-len(data))
        if not part:
            raise AssertionError('Unexpected EOF')
        data += part
    return data


def relay(remote, exit_):
    with socket.socket() as echo, tempfile.TemporaryDirectory() as folder:
        echo.bind(('11.77.0.1', 0)); echo.listen(); echo.settimeout(30)
        seen = []
        payload = secrets.token_bytes(65536)
        def worker():
            conn, peer = echo.accept(); seen.append(peer[0])
            with conn:
                while True:
                    data = conn.recv(65536)
                    if not data: break
                    conn.sendall(data)
        thread = threading.Thread(target=worker, daemon=True);thread.start()
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0)); port = reserve.getsockname()[1]
        path = Path(folder)/'iran.json'
        path.write_text(json.dumps({'role': 'iran', 'remotes': [remote], 'mappings': [
            {'listen': f'127.0.0.1:{port}', 'remote_id': remote['id'], 'exit_id': exit_['id']}]}))
        core = subprocess.Popen([m.CORE, 'serve', '-config', str(path)])
        try:
            for _ in range(50):
                try:
                    conn = socket.create_connection(('127.0.0.1', port), timeout=1);break
                except OSError: time.sleep(0.1)
            else: raise AssertionError('Core SOCKS listener failed')
            with conn:
                conn.settimeout(25);conn.sendall(b'\x05\x01\x00');assert exact(conn, 2) == b'\x05\x00'
                conn.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('11.77.0.1')+struct.pack('!H', echo.getsockname()[1]))
                assert exact(conn, 10)[1] == 0
                conn.sendall(payload);assert exact(conn, len(payload)) == payload
            thread.join(timeout=5);assert seen == [exit_['ip']], seen
        finally:
            core.terminate();core.wait(timeout=10)


def memory_soak(remote):
    """Four minutes of concurrent slow consumers, alongside real light polling."""
    import monitor
    subprocess.run(['systemctl', 'set-property', '--runtime', 'poolbridge.slice', 'MemoryMax=460M'], check=True)
    unit = hd.PREFIX+'link-'+remote['id']+'.service'
    def prop(name):
        return subprocess.check_output(['systemctl', 'show', unit, '--property='+name, '--value'], text=True).strip()
    assert prop('Slice') == 'poolbridge.slice'
    assert prop('MemoryMax') == str(128*1024*1024)
    restart_count = prop('NRestarts')
    peak = 0
    with socket.socket() as listener, tempfile.TemporaryDirectory() as folder:
        listener.bind(('11.77.0.1', 0));listener.listen(32);listener.settimeout(1)
        stopped = threading.Event()
        def respond(conn):
            with conn:
                conn.settimeout(15)
                try: conn.sendall(b'x'*(4*1024*1024))
                except OSError: pass
        def accept():
            while not stopped.is_set():
                try: conn, _ = listener.accept()
                except socket.timeout: continue
                threading.Thread(target=respond, args=(conn,), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
        socks = list(remote['socks_exits'].values())
        def transfer(index):
            host, port = socks[index % len(socks)].rsplit(':', 1)
            with socket.create_connection((host, int(port)), timeout=15) as conn:
                conn.settimeout(20);conn.sendall(b'\x05\x01\x00');assert exact(conn, 2) == b'\x05\x00'
                conn.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('11.77.0.1')+struct.pack('!H', listener.getsockname()[1]))
                assert exact(conn, 10)[1] == 0
                time.sleep(1)
                remaining = 4*1024*1024
                while remaining:
                    part = conn.recv(min(65536, remaining));assert part and part == b'x'*len(part)
                    remaining -= len(part)
        sampler = monitor.Monitor(Path(folder))
        try:
            deadline = time.monotonic()+245
            with patch.object(hd, 'full_probe', side_effect=AssertionError('Periodic poll spawned a full probe')), ThreadPoolExecutor(max_workers=8) as workers:
                while time.monotonic() < deadline:
                    futures = [workers.submit(transfer, index) for index in range(8)]
                    result = sampler.probe(remote)
                    assert result['online'], result
                    for future in futures: future.result(timeout=30)
                    peak = max(peak, int(prop('MemoryCurrent')))
                    assert prop('NRestarts') == restart_count, 'Native client restarted under concurrent traffic'
                    assert prop('ActiveState') == 'active'
            assert peak < 128*1024*1024, peak
            print('245s Hedioum soak: eight concurrent consumers; sampled client peak bytes:', peak, flush=True)
        finally:
            stopped.set();sampler.pool.shutdown()
            subprocess.run(['systemctl', 'set-property', '--runtime', 'poolbridge.slice', 'MemoryMax='+str(__import__('resource_budget').limit())], check=True)


try:
    remote = m.ssh_transport.connect('127.0.0.1:'+str(config['ssh_port']), config['token'], identifier, 'hedioum')
    info = m.inventory(remote)
    assert info['counters_available'] is False and info['active_connections'] is None
    assert set(remote['socks_exits']) == {'hedioum-a', 'hedioum-b'}
    for exit_ in config['exits']: relay(remote, exit_)
    assert marker.read_text() == '{"do_not_modify": true}'
    # Killing only the Hedioum client must affect health, then recover via systemd.
    unit = hd.PREFIX+'link-'+identifier+'.service'
    subprocess.run(['systemctl', 'kill', '--signal=KILL', unit], check=True)
    for _ in range(30):
        try:
            hd.probe(remote, 5);break
        except ValueError:time.sleep(0.5)
    else:raise AssertionError('Native Hedioum client failed to recover')
    # The independent authenticated probe can finish before the restarted
    # client's own warm pool. Verify data recovery with bounded fresh requests.
    for attempt in range(10):
        try:
            relay(remote, config['exits'][0]);break
        except (OSError, AssertionError):
            if attempt == 9: raise
            time.sleep(1)
    # Move only our managed listeners to explicitly selected free TCP ports.
    import operations as ops
    ports = {}
    for exit_ in config['exits']:
        port = ops.free_port()
        while port in ports.values(): port = ops.free_port()
        ports[exit_['id']] = port
    ops.execute('hedioum_ports', {'ports': ports})
    old_identifier = identifier
    identifier = secrets.token_hex(6)
    remote = m.ssh_transport.connect('127.0.0.1:'+str(config['ssh_port']), config['token'], identifier, 'hedioum')
    m.ssh_transport.remove(old_identifier)
    assert remote['hedioum_ports'] == ports
    relay(remote, config['exits'][0])
    assert marker.read_text() == '{"do_not_modify": true}'
    # Removed foreign exit must no longer have a listening managed server.
    # Native SSH mimic supplies an alternative when the path resets raw TLS.
    ops.execute('hedioum_ports', {'ports': ports, 'mimic': 'ssh'})
    old_identifier = identifier
    identifier = secrets.token_hex(6)
    remote = m.ssh_transport.connect('127.0.0.1:'+str(config['ssh_port']), config['token'], identifier, 'hedioum')
    m.ssh_transport.remove(old_identifier)
    assert remote['hedioum_mimic'] == 'ssh'
    for exit_ in config['exits']: relay(remote, exit_)
    memory_soak(remote)
    # Keep metadata for both exits while warming only the selected mapping.
    remote['active_exit_ids'] = [config['exits'][0]['id']]
    hd.link(remote)
    nodes = json.loads(hd.configuration(hd.root('link', identifier)).read_text())['foreign_nodes']
    assert len(nodes) == 1
    relay(remote, config['exits'][0])
    remote.pop('active_exit_ids')
    hd.link(remote)
    reduced = m.load();reduced['exits'] = reduced['exits'][1:];m.save(reduced)
    removed = hd.PREFIX+'server-'+hd.exit_key('hedioum-a')+'.service'
    assert not (m.ssh_transport.UNITS/removed).exists()
    assert subprocess.run(['systemctl', 'is-active', '--quiet', removed]).returncode != 0
    relay(remote, config['exits'][1])
    print('Memory-tuned Hedioum: isolated config, source IPs, concurrent traffic, reconnect, selected mappings and exit removal passed.')
except BaseException:
    subprocess.run(['journalctl', '-u', 'poolbridge-hedioum-*', '-n', '100', '--no-pager'])
    raise
finally:
    m.ssh_transport.remove(identifier)
    assert marker.read_text() == '{"do_not_modify": true}'
