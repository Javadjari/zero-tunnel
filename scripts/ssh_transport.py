"""Restricted OpenSSH transport. No changes to the system SSH configuration."""
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time

ETC = Path('/etc/poolbridge')
UNITS = Path('/etc/systemd/system')
CORE = '/usr/local/lib/poolbridge/poolbridge-core'
SERVER = 'poolbridge-ssh.service'


def command(*args, **kwargs):
    # Private material is sent through stdin, never through process arguments.
    return subprocess.run(args, check=True, **kwargs)


def write(path, value, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(path.suffix + '.new')
    with temporary.open('w', encoding='utf-8', newline='\n') as stream:
        import os
        os.chmod(temporary, mode)
        stream.write(value)
    temporary.replace(path)


def material(token):
    if not re.fullmatch(r'[A-Za-z0-9_-]{20}', token):
        raise ValueError('Use the 20-character API key shown by poolbridge key on the foreign server')
    result = command(CORE, 'ssh-material', input=json.dumps({'token': token}),
                     text=True, capture_output=True, timeout=10)
    return json.loads(result.stdout)


def start(unit):
    command('systemctl', 'daemon-reload')
    command('systemctl', 'enable', unit)
    command('systemctl', 'restart', unit)
    time.sleep(1)
    command('systemctl', 'is-active', '--quiet', unit)


def server(config):
    keys = material(config['token'])
    p = int(config['ssh_port'])
    tls_port = int(config['listen'].rsplit(':', 1)[1])
    if not 1024 <= p <= 65535 or p == tls_port:
        raise ValueError('SSH transport port must be 1024..65535 and differ from the TLS port')
    # The backend must be reachable on IPv4 loopback for restricted forwarding.
    if config['listen'].rsplit(':', 1)[0] not in ('0.0.0.0', '127.0.0.1', '[::]', ''):
        raise ValueError('SSH transport requires the TLS listener on 0.0.0.0 or 127.0.0.1')
    paths = [ETC / 'ssh-host-key', ETC / 'ssh-authorized-keys', ETC / 'sshd_config', UNITS / SERVER]
    before = {path: path.read_bytes() if path.exists() else None for path in paths}
    active = subprocess.run(['systemctl', 'is-active', '--quiet', SERVER]).returncode == 0
    try:
        write(paths[0], keys['host_private'])
        write(paths[1], f'restrict,port-forwarding,permitopen="127.0.0.1:{tls_port}" ' + keys['client_public'] + '\n')
        write(paths[2], f'''Port {p}
ListenAddress 0.0.0.0
HostKey {paths[0]}
PidFile /run/poolbridge-sshd.pid
AuthorizedKeysFile {paths[1]}
AllowUsers root
PermitRootLogin prohibit-password
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
StrictModes yes
AllowTcpForwarding local
PermitOpen 127.0.0.1:{tls_port}
PermitListen none
AllowStreamLocalForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTTY no
PermitTunnel no
PermitUserEnvironment no
PermitUserRC no
ForceCommand {CORE} ssh-info -config {ETC / 'config.json'}
PrintMotd no
PrintLastLog no
''')
        Path('/run/sshd').mkdir(mode=0o755, exist_ok=True)
        command('/usr/sbin/sshd', '-t', '-f', str(paths[2]))
        write(paths[3], f'''[Unit]
Description=PoolBridge restricted SSH transport
After=network-online.target poolbridge.service
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/sbin/sshd -D -e -f {paths[2]}
Restart=always
RestartSec=3
KillMode=control-group
UMask=0077
[Install]
WantedBy=multi-user.target
''', 0o644)
        start(SERVER)
    except BaseException:
        subprocess.run(['systemctl', 'stop', SERVER], check=False)
        for path, data in before.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                write(path, data.decode(), 0o644 if path.parent == UNITS else 0o600)
        command('systemctl', 'daemon-reload')
        if active:
            command('systemctl', 'restart', SERVER)
        else:
            subprocess.run(['systemctl', 'disable', SERVER], check=False)
        raise


def endpoint(value):
    # Accept a plain IP, or IP:port / [IPv6]:port for an alternate transport port.
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value)), 9444
    except ValueError:
        host, port = value.rsplit(':', 1)
        host = str(ipaddress.ip_address(host.strip('[]')))
        port = int(port)
        if not 1024 <= port <= 65535:
            raise ValueError('Invalid SSH transport port')
        return host, port


def remote_id(value):
    if not re.fullmatch('[a-f0-9]{12}', value):
        raise ValueError('Invalid managed SSH connection ID')
    return value


def connect(address, token, identifier, protocol='ssh'):
    identifier = remote_id(identifier)
    host, p = endpoint(address)
    keys = material(token)
    folder = ETC / 'ssh' / identifier
    if folder.exists():
        raise ValueError('Connection ID already exists')
    folder.mkdir(parents=True, mode=0o700)
    cfg = folder / 'client.conf'
    try:
        write(folder / 'identity', keys['client_private'])
        write(folder / 'known_hosts', 'poolbridge-foreign ' + keys['host_public'] + '\n')
        write(cfg, f'''Host poolbridge
    HostName {host}
    Port {p}
    User root
    IdentityFile {folder / 'identity'}
    UserKnownHostsFile {folder / 'known_hosts'}
    GlobalKnownHostsFile /dev/null
    HostKeyAlias poolbridge-foreign
    StrictHostKeyChecking yes
    IdentitiesOnly yes
    BatchMode yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    RequestTTY no
    Compression no
    ExitOnForwardFailure yes
    ServerAliveInterval 20
    ServerAliveCountMax 3
    ConnectTimeout 10
    ConnectionAttempts 1
''')
        try:
            response = command('/usr/bin/ssh', '-F', str(cfg), 'poolbridge', 'info',
                               text=True, capture_output=True, timeout=25)
        except subprocess.CalledProcessError as error:
            raise ValueError('SSH connection failed: ' + error.stderr.strip()[:1000]) from None
        metadata = json.loads(response.stdout)
        tls_port = int(metadata['tls_port'])
        pin = metadata['fingerprint']
        if not 1 <= tls_port <= 65535 or not re.fullmatch('[a-f0-9]{64}', pin):
            raise ValueError('Invalid foreign server metadata')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            local = sock.getsockname()[1]
        if protocol not in ('ssh', 'hysteria2', 'hysteria2-obfs'):
            raise ValueError('Unsupported transport')
        remote = {'id': identifier, 'transport': protocol, 'endpoint': f'[{host}]:{p}' if ':' in host else f'{host}:{p}',
                  'address': f'127.0.0.1:{local}', 'token': token, 'fingerprint': pin,
                  'tls_port': tls_port}
        if protocol == 'ssh':
            link(remote)
        else:
            import hysteria_transport
            available = metadata.get('hysteria_ports') or {}
            if protocol not in available:
                raise ValueError('Enable this Hysteria protocol on the foreign server first')
            remote['hysteria_port'] = available[protocol]
            hysteria_transport.link(remote)
        # Starting systemd does not mean the authenticated forward is listening yet.
        for _ in range(50):
            try:
                with socket.create_connection(('127.0.0.1', local), timeout=0.2):
                    return remote
            except OSError:
                time.sleep(0.2)
        raise RuntimeError('SSH forwarding did not become ready. Check journalctl -u poolbridge-link-' + identifier)
    except BaseException:
        remove(identifier)
        raise


def link(remote):
    identifier = remote_id(remote['id'])
    _, local = remote['address'].rsplit(':', 1)
    local, target = int(local), int(remote['tls_port'])
    if not 1 <= local <= 65535 or not 1 <= target <= 65535:
        raise ValueError('Invalid forwarding ports')
    unit = f'poolbridge-link-{identifier}.service'
    write(UNITS / unit, f'''[Unit]
Description=PoolBridge persistent SSH connection {identifier}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/bin/ssh -NT -F {ETC / 'ssh' / identifier / 'client.conf'} -L 127.0.0.1:{local}:127.0.0.1:{target} poolbridge
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
UMask=0077
[Install]
WantedBy=multi-user.target
''', 0o644)
    start(unit)


def remove(identifier, keep_keys=False):
    identifier = remote_id(identifier)
    unit = f'poolbridge-link-{identifier}.service'
    subprocess.run(['systemctl', 'disable', '--now', unit], check=False, capture_output=True)
    (UNITS / unit).unlink(missing_ok=True)
    command('systemctl', 'daemon-reload')
    if not keep_keys:
        shutil.rmtree(ETC / 'ssh' / identifier, ignore_errors=True)


def restore(config):
    import hysteria_transport
    if config['role'] == 'foreign' and config.get('ssh_port'):
        server(config)
        hysteria_transport.server(config)
    for remote in config.get('remotes', []):
        if remote.get('transport') == 'ssh':
            link(remote)
        elif remote.get('transport') in hysteria_transport.PROTOCOLS:
            hysteria_transport.link(remote)


def uninstall():
    import hysteria_transport
    hysteria_transport.uninstall()
    for path in UNITS.glob('poolbridge-link-*.service'):
        identifier = path.name[len('poolbridge-link-'):-len('.service')]
        remove(identifier, keep_keys=True)
    subprocess.run(['systemctl', 'disable', '--now', SERVER], check=False, capture_output=True)
    (UNITS / SERVER).unlink(missing_ok=True)
    command('systemctl', 'daemon-reload')
