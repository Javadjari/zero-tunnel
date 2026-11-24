"""Official Hedioum sidecars, isolated from an existing /etc/hedioum install."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import shutil
from concurrent.futures import ThreadPoolExecutor
import tempfile
import urllib.request

import ssh_transport as ssh

VERSION = 'v0.11.1'
BINARY = Path('/usr/local/lib/poolbridge/hedioum')
DIGESTS = {'amd64': '993d30635732aac28d2c5ddbb15b3c111e5fb8c9b0bf51bbaf4579438a0f04c0',
           'arm64': '536d751a9f24b514a93deda119e150b569a299689ab0d434549792c9521926fa'}
PREFIX = 'poolbridge-hedioum-'
EXISTING_BINARIES = (Path('/usr/local/bin/hedioum-tunnel'), Path('/usr/bin/hedioum-tunnel'))


def mode(config):
    value = config.get('hedioum_mimic', 'tls')
    if value not in ('tls', 'ssh'):
        raise ValueError('Hedioum mimic must be tls or ssh')
    return value


def server_name(value):
    import re
    value = str(value or '').strip().lower()
    if value:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise ValueError('TLS SNI must be a DNS hostname rather than an IP address')
    if value and (len(value) > 253 or '.' not in value or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in value.split('.'))):
        raise ValueError('Use a DNS hostname for TLS SNI, without scheme, path or port')
    return value


def install():
    arch = {'x86_64': 'amd64', 'AMD64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if arch not in DIGESTS:
        raise ValueError('Hedioum supports amd64/arm64 here')
    if BINARY.exists() and hashlib.sha256(BINARY.read_bytes()).hexdigest() == DIGESTS[arch]:
        return
    # Reuse only the exact verified upstream executable. Copy it into our own
    # installation; never adopt the vendor's configuration, service or nodes.
    for candidate in EXISTING_BINARIES:
        if candidate.is_file() and candidate.stat().st_size <= 100*1024*1024 and hashlib.sha256(candidate.read_bytes()).hexdigest() == DIGESTS[arch]:
            BINARY.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(dir=BINARY.parent, prefix='.hedioum-')
            os.close(fd)
            try:
                shutil.copyfile(candidate, temporary)
                if hashlib.sha256(Path(temporary).read_bytes()).hexdigest() != DIGESTS[arch]:
                    raise ValueError('Existing Hedioum binary changed while copying; retry installation')
                os.chmod(temporary, 0o755)
                os.replace(temporary, BINARY)
            finally:
                Path(temporary).unlink(missing_ok=True)
            return
    name = 'hedioum-tunnel' + ('-arm64' if arch == 'arm64' else '')
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=BINARY.parent, prefix='.hedioum-')
    try:
        digest, size = hashlib.sha256(), 0
        with os.fdopen(fd, 'wb') as output, urllib.request.urlopen(
                f'https://github.com/hedioum/Hedioum-Pool-Tunnel/releases/download/{VERSION}/{name}', timeout=45) as response:
            while True:
                data = response.read(256*1024)
                if not data:
                    break
                size += len(data)
                if size > 100*1024*1024:
                    raise ValueError('Hedioum download too large')
                digest.update(data); output.write(data)
        if digest.hexdigest() != DIGESTS[arch]:
            raise ValueError('Official Hedioum binary checksum mismatch')
        os.chmod(temporary, 0o755); os.replace(temporary, BINARY)
    finally:
        Path(temporary).unlink(missing_ok=True)


def exit_key(identifier):
    return hashlib.sha256(identifier.encode()).hexdigest()[:16]


def token(secret, identifier):
    return hmac.new(secret.encode(), ('PoolBridge Hedioum TLS v1:'+identifier).encode(), hashlib.sha256).hexdigest()


def root(kind, identifier):
    return ssh.ETC / 'hedioum' / f'{kind}-{identifier}'


def configuration(folder):
    return folder / 'etc' / 'hedioum' / 'hedioum.json'


def properties(folder):
    # A private filesystem root gives the vendor its expected config/cache paths
    # without reading or changing the host's own Hedioum files or service.
    return [f'RootDirectory={folder}', f'BindReadOnlyPaths={BINARY}:/hedioum /etc/resolv.conf:/etc/resolv.conf /etc/hosts:/etc/hosts',
            'ProtectSystem=strict', 'ReadWritePaths=+/etc/hedioum', 'PrivateDevices=true',
            'NoNewPrivileges=true', 'CapabilityBoundingSet=', 'ProtectHome=true']


def service(unit, folder, config):
    path = configuration(folder)
    desired = json.dumps(config, sort_keys=True)
    active = subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0
    settings = '\n'.join(properties(folder))
    unit_text = f'''[Unit]
Description=PoolBridge official Hedioum pool
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart=/hedioum --foreground
Environment=POOLBRIDGE_HEDIOUM_VERSION={VERSION}
{settings}
Restart=always
RestartSec=3
KillMode=control-group
UMask=0077
[Install]
WantedBy=multi-user.target
'''
    unit_path = ssh.UNITS/unit
    if path.exists() and path.read_text() == desired and unit_path.exists() and unit_path.read_text() == unit_text and active:
        return
    ssh.write(path, desired)
    ssh.write(unit_path, unit_text, 0o644)
    ssh.start(unit)


def server_config(config, exit_, port):
    ip = str(ipaddress.ip_address(exit_['ip']))
    return {'role': 'foreign', 'auth_token': token(config['token'], exit_['id']),
            'egress_ip_mode': 'ipv6' if ':' in ip else 'ipv4', 'egress_bind_ip': ip,
            'http_decoy_port': -1, 'mimics': [dict(type=mode(config), port=int(port),
            **({'decoy': '127.0.0.1:9'} if mode(config) == 'ssh' else {}))]}


def server(config):
    ports = config.get('hedioum_ports', {})
    desired = {exit_key(e['id']): e for e in config.get('exits', []) if e['id'] in ports}
    if desired:
        install()
    # Snapshot configuration and units for rollback, including removed exits.
    identifiers = set(desired)
    identifiers.update(p.stem[len(PREFIX+'server-'):] for p in ssh.UNITS.glob(PREFIX+'server-*.service'))
    snapshots = {}
    for key in identifiers:
        unit = PREFIX+'server-'+key+'.service'
        paths = [ssh.UNITS/unit, configuration(root('server', key))]
        snapshots[key] = ([(p, p.read_bytes() if p.exists() else None) for p in paths],
                          subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0)
    try:
        for key, exit_ in desired.items():
            port = int(ports[exit_['id']])
            if not 1024 <= port <= 65535:
                raise ValueError('Invalid Hedioum port')
            service(PREFIX+'server-'+key+'.service', root('server', key), server_config(config, exit_, port))
            # Upstream may stay alive after a listener error. Verify ownership
            # rather than treating systemd's active state as a successful bind.
            verify_listener(PREFIX+'server-'+key+'.service', port)
        for key in identifiers - set(desired):
            stop(PREFIX+'server-'+key+'.service')
    except BaseException:
        for key, (files, active) in snapshots.items():
            unit = PREFIX+'server-'+key+'.service'
            subprocess.run(['systemctl', 'stop', unit], capture_output=True)
            if files[0][1] is None:
                subprocess.run(['systemctl', 'disable', unit], capture_output=True)
            for path, content in files:
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    ssh.write(path, content.decode(), 0o644 if path.parent == ssh.UNITS else 0o600)
            subprocess.run(['systemctl', 'daemon-reload'], check=True)
            if active:
                subprocess.run(['systemctl', 'restart', unit], check=True)
        raise


def ensure(config):
    import operations as ops
    if not 1 <= len(config['exits']) <= 16:
        raise ValueError('Hedioum supports 1..16 managed exit IPs')
    previous = config.get('hedioum_ports', {})
    ports = {}
    for exit_ in config['exits']:
        port = previous.get(exit_['id'])
        if port is None:
            port = ops.free_port()
            while port in ports.values():
                port = ops.free_port()
        ports[exit_['id']] = port
    config['hedioum_ports'] = ports
    server(config)


def link(remote):
    install()
    identifier = ssh.remote_id(remote['id'])
    host, _ = ssh.endpoint(remote['endpoint'])
    mimic = mode(remote)
    sni = server_name(remote.get('hedioum_server_name'))
    nodes = []
    for exit_id, address in remote['socks_exits'].items():
        port = int(remote['hedioum_ports'][exit_id])
        nodes.append({'alias': exit_key(exit_id), 'target_ip': host, 'target_port': port,
                      'local_socks_port': int(address.rsplit(':', 1)[1]), 'socks_bind': '127.0.0.1',
                      'auth_token': token(remote['token'], exit_id),
                      'endpoints': [{'target': f'[{host}]:{port}' if ':' in host else f'{host}:{port}', 'mimic': mimic,
                                     **({'server_name': sni} if mimic == 'tls' and sni else {})}],
                      'min_connections': 2, 'max_connections': 6,
                      'bandwidth_limit_mbps': 8, 'bandwidth_jitter_mbps': 2})
    service(PREFIX+'link-'+identifier+'.service', root('link', identifier), {'role': 'iran', 'foreign_nodes': nodes})


def probe(remote, timeout=15):
    identifier = ssh.remote_id(remote['id'])
    timeout = max(3, min(int(timeout), 30))
    props = properties(root('link', identifier)) + [f'RuntimeMaxSec={timeout}']
    args = ['systemd-run', '--quiet', '--wait', '--pipe', '--collect', '--unit', PREFIX+'probe-'+secrets.token_hex(6)]
    for prop in props:
        args += ['--property', prop]
    try:
        subprocess.run(['systemctl', 'is-active', '--quiet', PREFIX+'link-'+identifier+'.service'], check=True, capture_output=True)
    except subprocess.SubprocessError:
        raise ValueError('Hedioum local client is not active; inspect poolbridge-hedioum-link service logs. Previous connection preserved.') from None
    try:
        for address in remote['socks_exits'].values():
            host, port = address.rsplit(':', 1)
            with socket.create_connection((host, int(port)), timeout=1):
                pass
    except OSError:
        raise ValueError('Hedioum local SOCKS listener is unavailable; rebuild backend or inspect the Iran client service. Previous connection preserved.') from None
    host, _ = ssh.endpoint(remote['endpoint'])
    def reachable(port):
        try:
            with socket.create_connection((host, int(port)), timeout=3):
                return None
        except OSError:
            return str(port)
    with ThreadPoolExecutor(max_workers=8) as pool:
        blocked = [port for port in pool.map(reachable, remote['hedioum_ports'].values()) if port]
    if blocked:
        raise ValueError('Hedioum foreign TCP unreachable: '+', '.join(blocked)+'. Allow these TCP ports in provider/firewall; verify foreign listeners. Previous connection preserved.')
    try:
        subprocess.run([*args, '/hedioum', 'probe'], check=True, capture_output=True, timeout=timeout+8)
    except (subprocess.SubprocessError, OSError) as error:
        ports = ', '.join(str(p) for p in remote.get('hedioum_ports', {}).values())
        # Never reflect vendor stdout/stderr: it may contain configuration.
        reason = mode(remote).upper()+' authentication or Yamux probe failed'
        output = (getattr(error, 'stdout', b'') or b'') + (getattr(error, 'stderr', b'') or b'')
        text = output.decode(errors='replace').lower()
        if isinstance(error, subprocess.TimeoutExpired) or 'timeout' in text or 'deadline' in text:
            reason = 'TCP reachable, but '+mode(remote).upper()+'/authenticated probe timed out'
        elif 'connection reset' in text:
            reason = mode(remote).upper()+' handshake reset; check the foreign listener and network path; try another managed port or Hedioum mimic'
        elif 'permission denied' in text or 'read-only file system' in text or 'namespace' in text:
            reason = 'local isolated probe could not start; rebuild backend and inspect probe service logs'
        raise ValueError('Hedioum '+reason+' (TCP '+ports+'). Inspect poolbridge-hedioum logs on both servers. Previous connection preserved.') from None


def verify_listener(unit, port):
    import time
    result = subprocess.run(['systemctl', 'show', '--property=MainPID', '--value', unit],
                            check=True, capture_output=True, text=True, timeout=5)
    pid = result.stdout.strip()
    for _ in range(20):
        listeners = subprocess.run(['ss', '-H', '-ltnp', 'sport', '=', ':'+str(port)],
                                   check=True, capture_output=True, text=True, timeout=5).stdout
        if pid not in ('', '0') and 'pid='+pid+',' in listeners:
            return
        time.sleep(.1)
    raise ValueError('Hedioum managed listener failed on TCP '+str(port)+'. Port may be occupied; choose another free port in the foreign panel. Independent Hedioum was preserved.')


def stop(unit):
    if (ssh.UNITS/unit).exists():
        subprocess.run(['systemctl', 'disable', '--now', unit], check=True, capture_output=True)
        (ssh.UNITS/unit).unlink()
        ssh.command('systemctl', 'daemon-reload')


def remove(identifier):
    stop(PREFIX+'link-'+ssh.remote_id(identifier)+'.service')


def uninstall():
    for path in list(ssh.UNITS.glob(PREFIX+'*.service')):
        stop(path.name)
