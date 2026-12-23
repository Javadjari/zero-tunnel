"""Restricted OpenSSH transport. No changes to the system SSH configuration."""
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
import ssh_client_engines as library_ssh

ETC = Path('/etc/poolbridge')
UNITS = Path('/etc/systemd/system')
CORE = '/usr/local/lib/poolbridge/poolbridge-core'
SERVER = 'poolbridge-ssh.service'
SSH_CARRIERS = ('ssh', *library_ssh.ENGINES)
MANAGED_CARRIERS = (*SSH_CARRIERS, 'hedioum', 'backpack', 'rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp')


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
    command('systemctl', 'reset-failed', unit)
    command('systemctl', 'restart', unit)
    time.sleep(1)
    command('systemctl', 'is-active', '--quiet', unit)


def server(config):
    import credentials
    suffix = credentials.suffix(config)
    unit = 'poolbridge-ssh'+suffix+'.service'
    keys = material(config['token'])
    p = int(config['ssh_port'])
    tls_port = int(config['listen'].rsplit(':', 1)[1])
    if not 1024 <= p <= 65535 or p == tls_port:
        raise ValueError('SSH transport port must be 1024..65535 and differ from the TLS port')
    # The backend must be reachable on IPv4 loopback for restricted forwarding.
    if config['listen'].rsplit(':', 1)[0] not in ('0.0.0.0', '127.0.0.1', '[::]', ''):
        raise ValueError('SSH transport requires the TLS listener on 0.0.0.0 or 127.0.0.1')
    paths = [ETC / ('ssh-host-key'+suffix), ETC / ('ssh-authorized-keys'+suffix), ETC / ('sshd_config'+suffix), UNITS / unit]
    before = {path: path.read_bytes() if path.exists() else None for path in paths}
    active = subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0
    try:
        write(paths[0], keys['host_private'])
        write(paths[1], f'restrict,port-forwarding,permitopen="127.0.0.1:{tls_port}" ' + keys['client_public'] + '\n')
        write(paths[2], f'''Port {p}
ListenAddress 0.0.0.0
HostKey {paths[0]}
PidFile /run/poolbridge-sshd{suffix}.pid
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
ForceCommand /usr/bin/python3 /usr/local/lib/poolbridge/control.py{(" --key-id "+config["_credential_id"]) if suffix else ""}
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
Slice=poolbridge.slice
[Install]
WantedBy=multi-user.target
''', 0o644)
        start(unit)
    except BaseException:
        subprocess.run(['systemctl', 'stop', unit], check=False)
        for path, data in before.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                write(path, data.decode(), 0o644 if path.parent == UNITS else 0o600)
        command('systemctl', 'daemon-reload')
        if active:
            command('systemctl', 'restart', unit)
        else:
            subprocess.run(['systemctl', 'disable', unit], check=False)
        raise


def endpoint(value):
    # Accept a plain IP, or IP:port / [IPv6]:port for an alternate transport port.
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value)), 9444
    except ValueError:
        host, separator, port = value.rpartition(':')
        if not separator or not host or not port:
            raise ValueError('Enter an IP address or IP:port (IPv6 with port must use brackets)') from None
        try:
            host = str(ipaddress.ip_address(host.strip('[]')))
            port = int(port)
        except ValueError:
            raise ValueError('Invalid IP address or transport port') from None
        if not 1024 <= port <= 65535:
            raise ValueError('Invalid SSH transport port')
        return host, port


def remote_id(value):
    if not re.fullmatch('[a-f0-9]{12}', value):
        raise ValueError('Invalid managed SSH connection ID')
    return value


def client_files(folder, host, p, keys):
    cfg = folder / 'client.conf'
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


def connect(address, token, identifier, protocol='ssh', backpack=None, reverse=None):
    if protocol not in MANAGED_CARRIERS:
        raise ValueError('Choose a supported carrier')
    import resource_budget
    resource_budget.admit()
    identifier = remote_id(identifier)
    host, p = endpoint(address)
    keys = material(token)
    folder = ETC / 'ssh' / identifier
    if folder.exists():
        raise ValueError('Connection ID already exists')
    folder.mkdir(parents=True, mode=0o700)
    cfg = folder / 'client.conf'
    try:
        import operations as ops
        ops.progress('connect')
        client_files(folder, host, p, keys)
        try:
            response = command('/usr/bin/ssh', '-F', str(cfg), 'poolbridge', 'info',
                               text=True, capture_output=True, timeout=25)
        except subprocess.CalledProcessError as error:
            raise ValueError('SSH connection failed: ' + error.stderr.strip()[:1000]) from None
        metadata = json.loads(response.stdout)
        if protocol in ('frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp') and 'reverse-v2' not in metadata.get('capabilities', []):
            raise ValueError('Update foreign server before selecting this new carrier')
        if protocol in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp') and 'reverse-v1' not in metadata.get('capabilities', []):
            raise ValueError('Update the foreign server to PoolBridge 0.8 first: sudo poolbridge update')
        if protocol == 'backpack' and 'backpack-v1' not in metadata.get('capabilities', []):
            raise ValueError('Update the foreign server to PoolBridge 0.7 first: sudo poolbridge update')
        if protocol == 'hedioum' and 'hedioum' not in metadata.get('capabilities', []):
            raise ValueError('Update the foreign server to PoolBridge 0.5 first: sudo poolbridge update')
        if metadata.get('control_version') == 1 and protocol not in ('backpack', 'rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
            ops.progress('foreign_setup')
            metadata = control_request(cfg, 'ssh' if protocol in SSH_CARRIERS else protocol)
        elif protocol == 'hedioum':
            raise ValueError('Update the foreign server first: sudo poolbridge update')
        tls_port = int(metadata['tls_port'])
        pin = metadata['fingerprint']
        if not 1 <= tls_port <= 65535 or not re.fullmatch('[a-f0-9]{64}', pin):
            raise ValueError('Invalid foreign server metadata')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            local = sock.getsockname()[1]
        remote = {'id': identifier, 'transport': protocol, 'endpoint': f'[{host}]:{p}' if ':' in host else f'{host}:{p}',
                  'address': f'127.0.0.1:{local}', 'token': token, 'fingerprint': pin,
                  'tls_port': tls_port}
        ops.progress('services')
        if protocol in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
            import reverse_transport as rt
            import manager as m
            local_config = m.load() if m.CONFIG.exists() else {}
            reverse = reverse or {}
            remote['reverse'] = {'callback': rt.bp.callback(reverse.get('callback', ''), local_config.get('allow_private', False))}
            ops.free_port(preferred=endpoint(remote['reverse']['callback'])[1])
            if protocol in rt.UDP_ENGINES: ops.free_port('udp', preferred=endpoint(remote['reverse']['callback'])[1])
            write(folder/'reverse.json', json.dumps({'engine': protocol, **remote['reverse']}))
            rt.link(remote)
            ops.progress('foreign_setup')
            rt.sync_foreign(remote)
        elif protocol == 'backpack':
            import backpack_transport as bp
            import manager as m
            local_config = m.load() if m.CONFIG.exists() else {}
            backpack = backpack or {}
            remote['backpack'] = {'callback': bp.callback(backpack.get('callback', ''), local_config.get('allow_private', False)),
                                  'mode': bp.mode(backpack.get('mode', 'tcpmux'))}
            ops.free_port(preferred=endpoint(remote['backpack']['callback'])[1])
            # Store enough to clean up a failed enrollment using the same pinned
            # SSH identity; no token is sent through process arguments.
            write(folder/'backpack.json', json.dumps(remote['backpack']))
            bp.link(remote)
            ops.progress('foreign_setup')
            control_call(cfg, {'action': 'backpack_apply', 'id': identifier, **remote['backpack']})
        else:
            link(remote)
        if protocol == 'hedioum':
            import hedioum_transport as hd
            remote['hedioum_mimic'] = hd.mode(metadata)
            remote['hedioum_server_name'] = hd.server_name(metadata.get('hedioum_server_name'))
            exits = metadata.get('hedioum_exits', [])
            if not 1 <= len(exits) <= 16:
                raise ValueError('Foreign Hedioum exits unavailable')
            sockets = []
            try:
                for _ in exits:
                    sock = socket.socket(); sock.bind(('127.0.0.1', 0)); sockets.append(sock)
                remote['socks_exits'] = {e['id']: f'127.0.0.1:{s.getsockname()[1]}' for e,s in zip(exits,sockets)}
            finally:
                for sock in sockets: sock.close()
            remote['hedioum_ports'] = {e['id']: int(e['port']) for e in exits}
            if any(not 1024 <= p <= 65535 for p in remote['hedioum_ports'].values()):
                raise ValueError('Invalid foreign Hedioum ports')
            hd.link(remote)
        # Starting systemd does not mean the authenticated forward is listening yet.
        # Verify pinned TLS AND API authentication, not merely the local socket.
        import manager as m
        ops.progress('verify')
        wait_ready(remote)
        return remote
    except BaseException:
        remove(identifier)
        raise


def control_request(cfg, protocol):
    return control_call(cfg, {'action': 'ensure_transport', 'protocol': protocol})


def control_call(cfg, request, timeout=125):
    result = subprocess.run(['/usr/bin/ssh', '-F', str(cfg), 'poolbridge', 'poolbridge-control-v1'],
                            input=json.dumps(request)+'\n',
                            capture_output=True, text=True, timeout=timeout)
    try:
        response = json.loads(result.stdout)
    except ValueError:
        raise ValueError('Foreign control request failed; verify SSH and update both servers') from None
    if result.returncode or 'error' in response:
        raise ValueError(response.get('error', 'Foreign control setup failed'))
    return response


def link(remote, channel=0):
    identifier = remote_id(remote['id'])
    _, local = remote['address'].rsplit(':', 1)
    local, target = int(local), int(remote['tls_port'])
    if not 1 <= local <= 65535 or not 1 <= target <= 65535:
        raise ValueError('Invalid forwarding ports')
    unit = f'poolbridge-link-{identifier}' + (f'-{channel}' if channel else '') + '.service'
    folder = ETC / 'ssh' / identifier
    protocol = remote.get('transport', 'ssh')
    limits = ''
    if protocol in library_ssh.ENGINES:
        library_ssh.ensure_dependency(protocol)
        config = folder/'library-forward.json'
        write(config, json.dumps(library_ssh.configuration(remote, folder)))
        command_line = f'/usr/bin/python3 /usr/local/lib/poolbridge/ssh_client_engines.py {config}'
        host, _ = endpoint(remote['endpoint'])
        limits = f'MemoryHigh=72M\nMemoryMax=96M\nMemorySwapMax=0\nTasksMax=128\nIPAddressDeny=any\nIPAddressAllow=127.0.0.1 ::1 {host}\nLogRateLimitIntervalSec=30s\nLogRateLimitBurst=100\n'
    else:
        command_line = f'/usr/bin/ssh -NT -F {folder / "client.conf"} -L 127.0.0.1:{local}:127.0.0.1:{target} poolbridge'
    write(UNITS / unit, f'''[Unit]
Description=PoolBridge persistent SSH connection {identifier} channel {channel}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart={command_line}
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
UMask=0077
{limits}Slice=poolbridge.slice
[Install]
WantedBy=multi-user.target
''', 0o644)
    start(unit)


def remove(identifier, keep_keys=False):
    identifier = remote_id(identifier)
    import hedioum_transport as hd
    hd.remove(identifier)
    import backpack_transport as bp
    folder = ETC/'ssh'/identifier
    import reverse_transport as rt
    if (folder/'reverse.json').exists():
        try:
            control_call(folder/'client.conf', {'action': 'reverse_remove', 'id': identifier}, timeout=15)
        except (OSError, ValueError, subprocess.SubprocessError):
            keep_keys = True
    for kind in rt.ENGINES:
        rt.stop(kind, 'server', identifier)
    if (folder/'backpack.json').exists():
        try:
            control_call(folder/'client.conf', {'action': 'backpack_remove', 'id': identifier}, timeout=15)
        except (OSError, ValueError, subprocess.SubprocessError):
            # Foreign offline: keep the cleanup marker and identity for repair.
            keep_keys = True
    bp.stop('server', identifier)
    for suffix in [''] + [f'-{i}' for i in range(1, 8)]:
        unit = f'poolbridge-link-{identifier}{suffix}.service'
        if (UNITS / unit).exists():
            subprocess.run(['systemctl', 'disable', '--now', unit], check=False, capture_output=True)
            (UNITS / unit).unlink(missing_ok=True)
    command('systemctl', 'daemon-reload')
    if not keep_keys:
        shutil.rmtree(ETC / 'ssh' / identifier, ignore_errors=True)


def wait_ready(remote, timeout=25):
    """Wait for a cold forward; successful systemd startup is not readiness."""
    import manager as m
    import http.client
    deadline, delay = time.monotonic()+timeout, 0.2
    while True:
        try:
            return m.inventory(dict(remote, timeout=max(0.1, min(3, deadline-time.monotonic()))))
        except (OSError, http.client.HTTPException) as error:
            if time.monotonic() >= deadline:
                if remote.get('transport') in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
                    raise ValueError(remote['transport']+' data path failed ('+type(error).__name__+'). Check foreign client and Iran listener; allow callback '+('TCP and UDP' if remote['transport'] in ('frp-quic','frp-kcp') else 'TCP')+' '+remote.get('reverse',{}).get('callback','')+' from foreign. Previous connection preserved.') from None
                if remote.get('transport') == 'backpack':
                    raise ValueError('BackPack did not pass the pinned TLS/API check. Allow the Iran callback TCP port from the foreign server and inspect poolbridge-backpack units. Previous connection preserved.') from None
                raise ValueError('Authenticated SSH forward did not become ready ('+type(error).__name__+
                                 '). Inspect poolbridge-link-'+remote['id']+' and the foreign poolbridge service. Previous connection preserved.') from None
            time.sleep(min(delay, max(0, deadline-time.monotonic())))
            delay = min(delay*2, 1)


def restore(config):
    import hedioum_transport as hd
    if config['role'] == 'foreign' and config.get('ssh_port'):
        import credentials
        for profile in credentials.profiles(config):
            server(profile)
        hd.server(config)
    for remote in config.get('remotes', []):
        if remote.get('endpoint') and remote.get('transport') in MANAGED_CARRIERS:
            host, port = endpoint(remote['endpoint'])
            client_files(ETC / 'ssh' / remote_id(remote['id']), host, port, material(remote['token']))
            if remote.get('transport') not in ('backpack', 'rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'): link(remote)
            if remote.get('transport') == 'hedioum':
                hd.link(remote)
    import backpack_transport as bp
    bp.restore(config)
    import reverse_transport as rt
    rt.restore(config)


def uninstall():
    import hedioum_transport as hd
    import upgrade
    hd.uninstall()
    import backpack_transport as bp
    bp.uninstall()
    import reverse_transport as rt
    rt.uninstall()
    upgrade.clean_removed_services()
    for path in UNITS.glob('poolbridge-link-*.service'):
        identifier = path.name[len('poolbridge-link-'):-len('.service')].split('-')[0]
        remove(identifier, keep_keys=True)
    subprocess.run(['systemctl', 'disable', '--now', SERVER], check=False, capture_output=True)
    (UNITS / SERVER).unlink(missing_ok=True)
    for path in UNITS.glob('poolbridge-ssh-key-*.service'):
        subprocess.run(['systemctl', 'disable', '--now', path.name], check=False, capture_output=True)
        path.unlink(missing_ok=True)
    command('systemctl', 'daemon-reload')
