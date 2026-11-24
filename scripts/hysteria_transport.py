"""Pinned official Hysteria 2 sidecar; transports only PoolBridge's local TLS API."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import urllib.request
import ssh_transport as ssh

VERSION = '2.14.0'
BINARY = Path('/usr/local/lib/poolbridge/hysteria')
DIGESTS = {'amd64': 'fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2',
           'arm64': 'e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab'}
PROTOCOLS = ('hysteria2', 'hysteria2-obfs')


def install():
    architecture = {'x86_64': 'amd64', 'aarch64': 'arm64', 'AMD64': 'amd64'}.get(platform.machine())
    if architecture not in DIGESTS:
        raise ValueError('Hysteria supports amd64 and arm64 here')
    expected = DIGESTS[architecture]
    if BINARY.exists() and hashlib.sha256(BINARY.read_bytes()).hexdigest() == expected:
        return
    url = f'https://github.com/HyNetworks/hysteria/releases/download/app/v{VERSION}/hysteria-linux-{architecture}'
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=BINARY.parent, prefix='.hysteria-')
    try:
        digest, size = hashlib.sha256(), 0
        with os.fdopen(fd, 'wb') as output, urllib.request.urlopen(url, timeout=45) as response:
            while True:
                data = response.read(256*1024)
                if not data:
                    break
                size += len(data)
                if size > 80*1024*1024:
                    raise ValueError('Hysteria download too large')
                digest.update(data)
                output.write(data)
        if digest.hexdigest() != expected:
            raise ValueError('Official Hysteria binary checksum mismatch')
        os.chmod(temporary, 0o755)
        os.replace(temporary, BINARY)
    finally:
        Path(temporary).unlink(missing_ok=True)


def service(unit, mode, path):
    ssh.write(ssh.UNITS / unit, f'''[Unit]
Description=PoolBridge Hysteria 2 {mode}
After=network-online.target poolbridge.service
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart={BINARY} {mode} -c {path}
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
UMask=0077
Slice=poolbridge.slice
Environment=GOMEMLIMIT=96MiB
MemoryHigh=160M
MemoryMax=256M
[Install]
WantedBy=multi-user.target
''', 0o644)
    ssh.start(unit)


def server_config(config, protocol, port):
    backend = int(config['listen'].rsplit(':', 1)[1])
    result = {'listen': f'0.0.0.0:{port}', 'tls': {'cert': config['cert'], 'key': config['key']},
              'auth': {'type': 'password', 'password': config['token']},
              'ignoreClientBandwidth': True,
              'acl': {'rules': [
                  {'outbound': 'direct', 'match': f'proto == "tcp" && dst.host == "127.0.0.1" && dst.port == {backend}'},
                  {'outbound': 'reject'}]}}
    if protocol == 'hysteria2-obfs':
        result['obfs'] = {'type': 'salamander', 'salamander': {'password': config['token']}}
    return result


def server(config):
    ports = config.get('hysteria_ports', {})
    if ports:
        install()
    for protocol in PROTOCOLS:
        unit = f'poolbridge-{protocol}.service'
        if protocol not in ports:
            subprocess.run(['systemctl', 'disable', '--now', unit], capture_output=True, check=False)
            (ssh.UNITS / unit).unlink(missing_ok=True)
            continue
        port = int(ports[protocol])
        if not 1024 <= port <= 65535:
            raise ValueError('Invalid Hysteria UDP port')
        path = ssh.ETC / f'{protocol}.json'
        ssh.write(path, json.dumps(server_config(config, protocol, port)))
        service(unit, 'server', path)
    ssh.command('systemctl', 'daemon-reload')


def link(remote):
    identifier = ssh.remote_id(remote['id'])
    protocol = remote['transport']
    if protocol not in PROTOCOLS:
        raise ValueError('Unknown Hysteria transport')
    install()
    host, _ = ssh.endpoint(remote['endpoint'])
    port = int(remote['hysteria_port'])
    hostport = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    result = {'server': hostport, 'auth': remote['token'],
              'tls': {'sni': 'poolbridge', 'insecure': True, 'pinSHA256': remote['fingerprint']},
              'tcpForwarding': [{'listen': remote['address'], 'remote': f"127.0.0.1:{int(remote['tls_port'])}"}]}
    if protocol == 'hysteria2-obfs':
        result['obfs'] = {'type': 'salamander', 'salamander': {'password': remote['token']}}
    path = ssh.ETC / 'ssh' / identifier / 'hysteria.json'
    ssh.write(path, json.dumps(result))
    service(f'poolbridge-link-{identifier}.service', 'client', path)


def uninstall():
    for protocol in PROTOCOLS:
        unit = f'poolbridge-{protocol}.service'
        subprocess.run(['systemctl', 'disable', '--now', unit], capture_output=True, check=False)
        (ssh.UNITS / unit).unlink(missing_ok=True)
