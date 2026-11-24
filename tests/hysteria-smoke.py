"""Real QUIC and Salamander relay through the pinned official Hysteria binary."""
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

sys.path.insert(0, '/usr/local/lib/poolbridge')
import manager as m
import operations
import hysteria_transport as hy

config = m.load()
# The Iran-side enrollment must enable an absent foreign sidecar itself.
config['hysteria_ports'] = {}
m.save(config)
hy.server(config)


def relay(remote):
    with socket.socket() as echo, tempfile.TemporaryDirectory() as folder:
        echo.bind(('0.0.0.0', 0)); echo.listen(); echo.settimeout(20)
        peers = []
        payload = secrets.token_bytes(8192)
        def worker():
            connection, peer = echo.accept()
            peers.append(peer[0])
            with connection:
                connection.settimeout(15)
                while True:
                    data = connection.recv(8192)
                    if not data:
                        break
                    connection.sendall(data)
        thread = threading.Thread(target=worker, daemon=True); thread.start()
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0)); port = reserve.getsockname()[1]
        cfg = Path(folder)/'iran.json'
        cfg.write_text(json.dumps({'role': 'iran', 'remotes': [remote], 'mappings': [
            {'listen': f'127.0.0.1:{port}', 'remote_id': remote['id'], 'exit_id': config['exits'][0]['id']}]}))
        core = subprocess.Popen([m.CORE, 'serve', '-config', str(cfg)])
        try:
            for _ in range(50):
                try:
                    connection = socket.create_connection(('127.0.0.1', port), timeout=1)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError('SOCKS listener failed')
            def read_exact(sock, size):
                result = b''
                while len(result) < size:
                    data = sock.recv(size-len(result))
                    if not data:
                        raise AssertionError('Unexpected EOF')
                    result += data
                return result
            with connection:
                connection.settimeout(15)
                connection.sendall(b'\x05\x01\x00')
                assert read_exact(connection, 2) == b'\x05\x00'
                connection.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H', echo.getsockname()[1]))
                assert read_exact(connection, 10)[1] == 0
                connection.sendall(payload)
                assert read_exact(connection, len(payload)) == payload
            thread.join(timeout=5)
            assert peers == [config['exits'][0]['ip']], peers
        finally:
            core.terminate(); core.wait(timeout=10)


for protocol in ('zero', *hy.PROTOCOLS):
    identifier = secrets.token_hex(6)
    remote = None
    try:
        remote = m.ssh_transport.connect('127.0.0.1:'+str(config['ssh_port']), config['token'], identifier, protocol)
        config = m.load()
        if protocol != 'zero':
            assert protocol in config['hysteria_ports'], 'Foreign activation was not automatic'
            unit = f'poolbridge-{protocol}.service'
            pid = subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', unit])
            m.ssh_transport.control_request(m.ssh_transport.ETC/'ssh'/identifier/'client.conf', protocol)
            assert subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', unit]) == pid, 'Idempotent setup restarted a healthy server'
        assert m.inventory(remote)['exits']
        relay(remote)
        if protocol == 'hysteria2-obfs':
            # Reproduce an authenticated QUIC client whose TCP forward is denied
            # by stale sidecar ACLs. Re-selecting must reconcile foreign config.
            path = m.ssh_transport.ETC / f'{protocol}.json'
            broken = json.loads(path.read_text())
            broken['acl'] = {'rules': [{'outbound': 'reject'}]}
            m.ssh_transport.write(path, json.dumps(broken))
            hy.service(f'poolbridge-{protocol}.service', 'server', path)
            replacement_id = secrets.token_hex(6)
            try:
                repaired = m.ssh_transport.connect('127.0.0.1:'+str(config['ssh_port']), config['token'], replacement_id, protocol)
                assert json.loads(path.read_text()) == hy.server_config(config, protocol, config['hysteria_ports'][protocol])
                relay(repaired)
            finally:
                m.ssh_transport.remove(replacement_id)
        if protocol == 'zero':
            assert len(remote['pool_addresses']) == 4
            assert all(p['online'] for p in m.inventory(remote)['pool_health'])
            subprocess.run(['systemctl', 'stop', f'poolbridge-link-{identifier}.service'], check=True)
            health = m.inventory(remote)['pool_health']
            assert not health[0]['online'] and all(p['online'] for p in health[1:]), health
            relay(remote)  # Data still passes with one real SSH connection absent.
            subprocess.run(['systemctl', 'start', f'poolbridge-link-{identifier}.service'], check=True)
        # Kill and restart the client; new API connections must recover.
        subprocess.run(['systemctl', 'kill', '--signal=KILL', f'poolbridge-link-{identifier}.service'], check=True)
        for _ in range(50):
            try:
                assert m.inventory(dict(remote, timeout=2))['exits']
                break
            except (OSError, ValueError):
                time.sleep(0.3)
        else:
            raise AssertionError('QUIC client did not reconnect')
        if protocol == 'zero':
            for _ in range(50):
                if all(p['online'] for p in m.inventory(remote)['pool_health']):
                    break
                time.sleep(0.3)
            else:
                raise AssertionError('Zero did not recover all warm paths')
        print(protocol+': automatic foreign setup, authenticated inventory, SOCKS relay, source IP and reconnect passed.')
    except BaseException:
        subprocess.run(['journalctl', '-u', f'poolbridge-{protocol}', '-u', f'poolbridge-link-{identifier}', '-n', '80', '--no-pager'])
        raise
    finally:
        m.ssh_transport.remove(identifier)
