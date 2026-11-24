"""Real OpenSSH/systemd integration, run as root on disposable Ubuntu CI."""
import importlib.util
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile
import threading
import time

spec = importlib.util.spec_from_file_location('manager', '/usr/local/lib/poolbridge/manager.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
transport = m.ssh_transport
config = m.load()
legacy = config['token']
config['token'] = secrets.token_urlsafe(15)
config['legacy_tokens'] = [legacy]
config['ssh_port'] = 19444
config['allow_private'] = True
config['exits'][0]['ip'] = next(ip for ip, _ in m.discover() if ':' not in ip)
m.save(config)
transport.server(config)
identifier = secrets.token_hex(6)
original_start = transport.start
def slow_forward_start(unit):
    if unit.startswith('poolbridge-link-'):
        path = transport.UNITS/unit
        lines = path.read_text().splitlines()
        lines = ["ExecStart=/bin/sh -c 'sleep 4; exec "+line[len('ExecStart='):] + "'" if line.startswith('ExecStart=') else line for line in lines]
        path.write_text('\n'.join(lines)+'\n')
    original_start(unit)
transport.start = slow_forward_start
try:
    remote = transport.connect('127.0.0.1:19444', config['token'], identifier, 'ssh')
finally:
    transport.start = original_start
try:
    assert m.inventory(remote)['exits'][0]['id'] == 'test'
    # Restore must reconstruct deleted derived identities and client config.
    for name in ('identity', 'known_hosts', 'client.conf'):
        (transport.ETC/'ssh'/identifier/name).unlink()
    transport.restore({'role': 'iran', 'remotes': [remote]})
    assert m.inventory(remote)['exits'][0]['id'] == 'test'
    # Legacy API keys continue working, including through the new transport.
    assert m.inventory(dict(remote, token=legacy))['exits'][0]['id'] == 'test'
    # All remote commands are replaced by public metadata; no shell access.
    client = str(transport.ETC / 'ssh' / identifier / 'client.conf')
    response = subprocess.check_output(['/usr/bin/ssh', '-F', client, 'poolbridge', 'printf PWNED'], text=True)
    assert 'PWNED' not in response
    assert json.loads(response)['tls_port'] == 19443
    # Control RPC does not accept shell commands, config paths, or extra fields.
    for request in ({'action': 'shell', 'protocol': 'zero'},
                    {'action': 'ensure_transport', 'protocol': 'zero', 'command': 'printf PWNED'}):
        response = subprocess.run(['/usr/bin/ssh', '-F', client, 'poolbridge', 'poolbridge-control-v1'],
                                  input=json.dumps(request)+'\n', text=True, capture_output=True, timeout=15)
        assert response.returncode != 0
        assert 'error' in json.loads(response.stdout)
    # Wrong keys must fail host verification/authentication.
    try:
        transport.connect('127.0.0.1:19444', secrets.token_urlsafe(15), secrets.token_hex(6))
    except (ValueError, subprocess.CalledProcessError):
        pass
    else:
        raise AssertionError('Wrong shared key accepted')
    # Arbitrary SSH forwards are denied by PermitOpen.
    denied = subprocess.run(['/usr/bin/ssh', '-F', client, '-W', '127.0.0.1:22', 'poolbridge'],
                            capture_output=True, timeout=15)
    assert denied.returncode != 0
    # Reconnect without re-enrollment after the managed client is killed.
    unit = f'poolbridge-link-{identifier}.service'
    subprocess.run(['systemctl', 'kill', '--signal=KILL', unit], check=True)
    for attempt in range(50):
        try:
            assert m.inventory(remote)['exits']
            break
        except (OSError, ValueError):
            time.sleep(0.2)
    else:
        raise AssertionError('Persistent SSH connection did not recover')
    # Exercise actual SOCKS -> TLS inside SSH -> selected source IP -> echo.
    with socket.socket() as listener, tempfile.TemporaryDirectory() as folder:
        listener.bind(('0.0.0.0', 0))
        listener.listen()
        listener.settimeout(20)
        observed = []
        def echo():
            connection, peer = listener.accept()
            observed.append(peer[0])
            with connection:
                connection.settimeout(10)
                connection.sendall(connection.recv(128))
        worker = threading.Thread(target=echo, daemon=True)
        worker.start()
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            socks_port = reservation.getsockname()[1]
        iran = {'role': 'iran', 'remotes': [remote], 'mappings': [
            {'listen': f'127.0.0.1:{socks_port}', 'remote_id': identifier, 'exit_id': 'test'}]}
        cfg = Path(folder) / 'iran.json'
        cfg.write_text(json.dumps(iran))
        process = subprocess.Popen([m.CORE, 'serve', '-config', str(cfg)])
        try:
            for _ in range(50):
                try:
                    connection = socket.create_connection(('127.0.0.1', socks_port), timeout=1)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError('SOCKS listener did not start')
            with connection:
                connection.settimeout(10)
                connection.sendall(b'\x05\x01\x00')
                assert connection.recv(2) == b'\x05\x00'
                target = b'\x05\x01\x00\x01' + socket.inet_aton('127.0.0.1') + struct.pack('!H', listener.getsockname()[1])
                connection.sendall(target)
                reply = b''
                while len(reply) < 10:
                    chunk = connection.recv(10-len(reply))
                    if not chunk:
                        raise AssertionError('SOCKS response ended early')
                    reply += chunk
                assert reply[1] == 0, reply
                connection.sendall(b'PoolBridge SSH smoke')
                assert connection.recv(128) == b'PoolBridge SSH smoke'
            worker.join(timeout=5)
            assert observed == [config['exits'][0]['ip']], observed
        finally:
            process.terminate()
            process.wait(timeout=10)
    # Retain this managed link for the surrounding uninstall/reinstall tests.
    (transport.ETC / 'smoke-link.json').write_text(json.dumps(remote))
    print('SSH authentication, restrictions, reconnect, SOCKS relay and source binding passed.')
except BaseException:
    transport.remove(identifier)
    subprocess.run(['journalctl', '-u', 'poolbridge-ssh', '-u', f'poolbridge-link-{identifier}', '-n', '100', '--no-pager'])
    raise
