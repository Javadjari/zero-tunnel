"""Memory-tuned Hedioum sidecars, isolated from an existing /etc/hedioum install."""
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

VERSION = 'v0.11.1-pb1'
BINARY = Path('/usr/local/lib/poolbridge/hedioum')
DIGESTS = {'amd64': '57b910a2ed391b376bac865b8589753bf429f866e4bffa26fe3ef0ca822d212f',
           'arm64': 'f7d2d4805e837c0bb48bc712ce7d05f670021ccdfafc76bcb8f20be4d6834744'}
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


def file_hash(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while True:
            chunk = stream.read(256*1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class ComponentRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        from urllib.parse import urlsplit
        old, new = urlsplit(request.full_url), urlsplit(url)
        if new.scheme != 'https' or new.hostname not in ('api.github.com', 'release-assets.githubusercontent.com'):
            raise ValueError('Unexpected component download redirect')
        result = super().redirect_request(request, fp, code, message, headers, url)
        if result is not None and old.hostname != new.hostname:
            result.remove_header('Authorization')
        return result


def install():
    arch = {'x86_64': 'amd64', 'AMD64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if arch not in DIGESTS:
        raise ValueError('Hedioum supports amd64/arm64 here')
    expected = DIGESTS[arch]
    if BINARY.is_file() and file_hash(BINARY) == expected:
        return
    cache = Path('/var/cache/poolbridge') / ('hedioum-'+VERSION+'-linux-'+arch)
    # Only an exact, pinned component is reusable. Independent installations and
    # their connections/configuration are never adopted or overwritten.
    for candidate in (cache, *EXISTING_BINARIES):
        if candidate.is_file() and candidate.stat().st_size <= 100*1024*1024 and file_hash(candidate) == expected:
            BINARY.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(dir=BINARY.parent, prefix='.hedioum-')
            os.close(fd)
            try:
                shutil.copyfile(candidate, temporary)
                if file_hash(Path(temporary)) != expected:
                    raise ValueError('Cached Hedioum binary changed while copying')
                os.chmod(temporary, 0o755)
                os.replace(temporary, BINARY)
            finally:
                Path(temporary).unlink(missing_ok=True)
            return
    token_path = ssh.ETC / 'github-token'
    if not token_path.is_file():
        raise ValueError('The memory-tuned Hedioum component needs the saved read-only GitHub token. Run the private GitHub installer with your token; settings are preserved.')
    github_token = token_path.read_text().strip()
    headers = {'Authorization': 'Bearer '+github_token, 'User-Agent': 'PoolBridge-component', 'Accept': 'application/vnd.github+json'}
    opener = urllib.request.build_opener(ComponentRedirect())
    api = 'https://api.github.com/repos/Javadjari/poolbridge'
    with opener.open(urllib.request.Request(api+'/releases/tags/hedioum-'+VERSION, headers=headers), timeout=30) as response:
        metadata = json.loads(response.read(1024*1024))
    asset = next((asset for asset in metadata.get('assets', []) if asset.get('name') == 'hedioum-linux-'+arch), None)
    if asset is None or not isinstance(asset.get('id'), int):
        raise ValueError('Pinned Hedioum component is not published for this architecture')
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=BINARY.parent, prefix='.hedioum-')
    try:
        digest, size = hashlib.sha256(), 0
        download_headers = dict(headers, Accept='application/octet-stream')
        with os.fdopen(fd, 'wb') as output, opener.open(urllib.request.Request(api+'/releases/assets/'+str(asset['id']), headers=download_headers), timeout=60) as response:
            while True:
                data = response.read(256*1024)
                if not data:
                    break
                size += len(data)
                if size > 100*1024*1024:
                    raise ValueError('Hedioum component download too large')
                digest.update(data)
                output.write(data)
        if digest.hexdigest() != expected:
            raise ValueError('Pinned Hedioum component checksum mismatch')
        cache.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        cache_fd, cache_temp = tempfile.mkstemp(dir=cache.parent, prefix='.hedioum-')
        os.close(cache_fd)
        try:
            shutil.copyfile(temporary, cache_temp)
            os.chmod(cache_temp, 0o600)
            os.replace(cache_temp, cache)
        finally:
            Path(cache_temp).unlink(missing_ok=True)
        os.chmod(temporary, 0o755)
        os.replace(temporary, BINARY)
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
Description=PoolBridge memory-tuned Hedioum pool
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
ExecStart=/hedioum --foreground
Environment=POOLBRIDGE_HEDIOUM_VERSION={VERSION}
{settings}
Restart=always
RestartSec=10
KillMode=control-group
UMask=0077
Slice=poolbridge.slice
MemoryAccounting=yes
MemoryHigh=96M
MemoryMax=128M
MemorySwapMax=32M
Environment=GOMEMLIMIT=64MiB GOMAXPROCS=2 POOLBRIDGE_TCP_ONLY=1
OOMScoreAdjust=400
[Install]
WantedBy=multi-user.target
'''
    unit_path = ssh.UNITS/unit
    if path.exists() and path.read_text() == desired and unit_path.exists() and unit_path.read_text() == unit_text and active:
        return False
    ssh.write(path, desired)
    ssh.write(unit_path, unit_text, 0o644)
    ssh.start(unit)
    return True


def server_config(config, exit_, port):
    ip = str(ipaddress.ip_address(exit_['ip']))
    return {'role': 'foreign', 'auth_token': token(config['token'], exit_['id']),
            'egress_ip_mode': 'ipv6' if ':' in ip else 'ipv4', 'egress_bind_ip': ip,
            'http_decoy_port': -1, 'mimics': [dict(type=mode(config), port=int(port),
            **({'decoy': '127.0.0.1:9'} if mode(config) == 'ssh' else {}))]}


def server(config):
    import credentials
    if config.get('_credential_id'):
        import manager as m
        whole = m.load()
        credentials.save_ports(whole, config)
        config = whole
    desired = {}
    for profile in credentials.profiles(config):
        for e in profile.get('exits', []):
            if e['id'] in profile.get('hedioum_ports', {}):
                desired[exit_key(e['id'])+credentials.suffix(profile)] = (profile, e)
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
        for key, (profile, exit_) in desired.items():
            port = int(profile['hedioum_ports'][exit_['id']])
            if not 1024 <= port <= 65535:
                raise ValueError('Invalid Hedioum port')
            service(PREFIX+'server-'+key+'.service', root('server', key), server_config(profile, exit_, port))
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
    identifier = ssh.remote_id(remote['id'])
    selected = remote.get('active_exit_ids', list(remote['socks_exits']))
    if not selected:
        remove(identifier)
        return False
    install()
    host, _ = ssh.endpoint(remote['endpoint'])
    mimic = mode(remote)
    sni = server_name(remote.get('hedioum_server_name'))
    nodes = []
    for exit_id, address in remote['socks_exits'].items():
        if exit_id not in selected:
            continue
        port = int(remote['hedioum_ports'][exit_id])
        nodes.append({'alias': exit_key(exit_id), 'target_ip': host, 'target_port': port,
                      'local_socks_port': int(address.rsplit(':', 1)[1]), 'socks_bind': '127.0.0.1',
                      'auth_token': token(remote['token'], exit_id),
                      'endpoints': [{'target': f'[{host}]:{port}' if ':' in host else f'{host}:{port}', 'mimic': mimic,
                                     **({'server_name': sni} if mimic == 'tls' and sni else {})}],
                      'min_connections': 1, 'max_connections': 2,
                      'bandwidth_limit_mbps': 8, 'bandwidth_jitter_mbps': 2})
    return service(PREFIX+'link-'+identifier+'.service', root('link', identifier), {'role': 'iran', 'foreign_nodes': nodes})


def reconcile(config, verify=False):
    for remote in config.get('remotes', []):
        if remote.get('transport') == 'hedioum':
            changed = link(remote)
            if verify and changed:
                probe(remote)


def local_ready(remote):
    selected = remote.get('active_exit_ids', list(remote['socks_exits']))
    if not selected:
        return
    identifier = ssh.remote_id(remote['id'])
    try:
        subprocess.run(['systemctl', 'is-active', '--quiet', PREFIX+'link-'+identifier+'.service'], check=True, capture_output=True, timeout=3)
        for key in selected:
            host, port = remote['socks_exits'][key].rsplit(':', 1)
            with socket.create_connection((host, int(port)), timeout=1) as conn:
                conn.settimeout(1)
                conn.sendall(b'\x05\x01\x00')
                response = b''
                while len(response) < 2:
                    part = conn.recv(2-len(response))
                    if not part:
                        raise OSError('SOCKS greeting ended')
                    response += part
                if response != b'\x05\x00':
                    raise OSError('SOCKS greeting rejected')
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Hedioum local listener unavailable; inspect the client service. Background monitoring does not run the full native probe.') from None


def probe(remote, timeout=15):
    if remote.get('active_exit_ids') == []:
        return
    # Cross-process exclusion prevents CLI and panel checks spawning parallel
    # vendor processes. Monitoring never enters this full-probe path.
    import fcntl
    folder = ssh.ETC / 'hedioum'
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (folder/'probe.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('A full Hedioum check is already running; retry shortly') from None
        return full_probe(remote, timeout)


def full_probe(remote, timeout=15):
    identifier = ssh.remote_id(remote['id'])
    timeout = max(3, min(int(timeout), 30))
    props = properties(root('link', identifier)) + [f'RuntimeMaxSec={timeout}', 'Slice=poolbridge.slice',
            'MemoryMax=48M', 'MemorySwapMax=0', 'TasksMax=32', 'CPUQuota=25%', 'Environment=GOMEMLIMIT=32MiB GOMAXPROCS=1']
    args = ['systemd-run', '--quiet', '--wait', '--pipe', '--collect', '--unit', PREFIX+'probe-'+secrets.token_hex(6)]
    for prop in props:
        args += ['--property', prop]
    try:
        subprocess.run(['systemctl', 'is-active', '--quiet', PREFIX+'link-'+identifier+'.service'], check=True, capture_output=True)
    except subprocess.SubprocessError:
        raise ValueError('Hedioum local client is not active; inspect poolbridge-hedioum-link service logs. Previous connection preserved.') from None
    try:
        selected = remote.get('active_exit_ids', list(remote['socks_exits']))
        for key in selected:
            address = remote['socks_exits'][key]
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
        blocked = [port for port in pool.map(reachable, [remote['hedioum_ports'][key] for key in selected]) if port]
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
