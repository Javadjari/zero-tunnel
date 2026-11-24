"""Unmodified BackPack v2 engine, private units, controlled through PoolBridge SSH."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

import ssh_transport as ssh

VERSION = 'v2.0.0'
BINARY = Path('/usr/local/lib/poolbridge/backpack')
PREFIX = 'poolbridge-backpack-'
ARCHIVE_SHA = {'amd64': '6e38749a1d749cbf11eb293457ddc94142a96659350acf6047fc7ef44a6115d3',
               'arm64': '7f709943079b257856349ddbb370cdd1b386ea7059e11584d9ae1fcab40616fe'}
BINARY_SHA = {'amd64': '46a7251c864e6b15021abe75255764ee07360d1b86af80e6b36b45b6aed176a8',
              'arm64': '1dcc0224c28c31307b7bb47aef482465303fdd46f8c57330f718717ff392b830'}


def install():
    from hedioum_transport import file_hash
    arch = {'x86_64': 'amd64', 'AMD64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if arch not in BINARY_SHA:
        raise ValueError('BackPack requires amd64 or arm64')
    if BINARY.is_file() and file_hash(BINARY) == BINARY_SHA[arch]:
        return
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    cache = Path('/var/cache/poolbridge')/('backpack-'+VERSION+'-linux-'+arch)
    if cache.is_file() and file_hash(cache) == BINARY_SHA[arch]:
        fd, temporary = tempfile.mkstemp(dir=BINARY.parent, prefix='.backpack-cache-')
        os.close(fd)
        try:
            shutil.copyfile(cache, temporary)
            if file_hash(Path(temporary)) != BINARY_SHA[arch]:
                raise ValueError('BackPack cache changed while copying')
            os.chmod(temporary, 0o755)
            os.replace(temporary, BINARY)
        finally:
            Path(temporary).unlink(missing_ok=True)
        return
    with tempfile.TemporaryDirectory(dir=BINARY.parent, prefix='.backpack-') as folder:
        archive = Path(folder)/'release.tar.gz'
        url = 'https://github.com/AminMGMT/BackPack/releases/download/'+VERSION+'/backpack_linux_'+arch+'.tar.gz'
        with urllib.request.urlopen(url, timeout=60) as response, archive.open('wb') as stream:
            size = 0
            while True:
                data = response.read(262144)
                if not data: break
                size += len(data)
                if size > 20*1024*1024:
                    raise ValueError('BackPack archive too large')
                stream.write(data)
        if file_hash(archive) != ARCHIVE_SHA[arch]:
            raise ValueError('Pinned BackPack archive checksum mismatch')
        target = Path(folder)/'backpack'
        with tarfile.open(archive, 'r:gz') as tar:
            members = [m for m in tar.getmembers() if m.name == 'backpack' and m.isfile() and m.size <= 50*1024*1024]
            if len(members) != 1:
                raise ValueError('Invalid BackPack archive')
            with tar.extractfile(members[0]) as source, target.open('wb') as output:
                shutil.copyfileobj(source, output, 262144)
        if file_hash(target) != BINARY_SHA[arch]:
            raise ValueError('Pinned BackPack executable checksum mismatch')
        cache.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temporary = tempfile.mkstemp(dir=cache.parent, prefix='.backpack-')
        os.close(fd)
        try:
            shutil.copyfile(target, temporary)
            os.chmod(temporary, 0o600)
            os.replace(temporary, cache)
        finally:
            Path(temporary).unlink(missing_ok=True)
        target.chmod(0o755)
        os.replace(target, BINARY)


def mode(value):
    if value not in ('tcp', 'tcpmux'):
        raise ValueError('BackPack mode must be tcp or tcpmux')
    return value


def callback(value, allow_private=False):
    host, port = ssh.endpoint(value)
    ip = ipaddress.ip_address(host)
    if not allow_private and not ip.is_global:
        raise ValueError('BackPack needs a reachable public Iran IP and TCP port')
    if ip.is_unspecified or ip.is_multicast:
        raise ValueError('Invalid Iran callback address')
    return ('['+host+']' if ':' in host else host)+':'+str(port)


def secret(token, identifier):
    return hmac.new(token.encode(), ('PoolBridge BackPack v1:'+ssh.remote_id(identifier)).encode(), hashlib.sha256).hexdigest()


def config_text(role, values):
    common = dict(transport=mode(values['mode']), token=values['secret'], peer_auth='required',
                  keepalive_period=20, nodelay=True, skip_optz=True, sniffer=False, web_port=0,
                  pprof=False, log_level='warn', mux_session=2, mux_version=2, mux_framesize=16384,
                  mux_recievebuffer=1048576, mux_streambuffer=65536)
    if role == 'server':
        host, port = ssh.endpoint(values['callback'])
        common.update(bind_addr=('[::]:' if ':' in host else '0.0.0.0:')+str(port), ports=[values['address']+'=127.0.0.1:'+str(values['tls_port'])],
                      accept_udp=False, heartbeat=20, channel_size=128, mux_con=16, max_connections=64)
    else:
        common.update(remote_addr=values['callback'], connection_pool=2, aggressive_pool=False,
                      dial_timeout=5, retry_interval=3)
    return '['+role+']\n'+'\n'.join(key+' = '+(str(value).lower() if isinstance(value, bool) else json.dumps(value)) for key,value in common.items())+'\n'


def service(role, identifier, values):
    identifier = ssh.remote_id(identifier)
    install()
    folder = ssh.ETC/'backpack'
    path = folder/(role+'-'+identifier+'.toml')
    ssh.write(path, config_text(role, values))
    unit = PREFIX+role+'-'+identifier+'.service'
    host, _ = ssh.endpoint(values['callback'])
    network = 'IPAddressDeny=any\nIPAddressAllow=127.0.0.1 ::1 '+host+'\n' if role == 'client' else ''
    ssh.write(ssh.UNITS/unit, f'''[Unit]
Description=PoolBridge isolated BackPack {role}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
ExecStart={BINARY} -c {path}
Restart=always
RestartSec=5
Environment=GOMEMLIMIT=64MiB GOMAXPROCS=2
MemoryAccounting=yes
MemoryHigh=96M
MemoryMax=128M
MemorySwapMax=32M
Slice=poolbridge.slice
OOMScoreAdjust=400
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
PrivateTmp=true
ReadWritePaths={folder}
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
{network}UMask=0077
[Install]
WantedBy=multi-user.target
''', 0o644)
    ssh.start(unit)


def stop(role, identifier):
    identifier = ssh.remote_id(identifier)
    unit = PREFIX+role+'-'+identifier+'.service'
    if (ssh.UNITS/unit).exists():
        subprocess.run(['systemctl', 'disable', '--now', unit], check=True, capture_output=True, timeout=15)
        (ssh.UNITS/unit).unlink()
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
    # Runtime state and config are private and owned, never /etc/backpack.
    for path in (ssh.ETC/'backpack').glob(role+'-'+identifier+'.toml*'):
        if path.is_file(): path.unlink()


def link(remote):
    values = dict(remote['backpack'], secret=secret(remote['token'], remote['id']),
                  address=remote['address'], tls_port=remote['tls_port'])
    service('server', remote['id'], values)


def apply_foreign(config, identifier, address, transport, key_id=None):
    import credentials
    profile = credentials.view(config, key_id)
    identifier = ssh.remote_id(identifier)
    links = config.setdefault('backpack_links', {})
    if identifier not in links and len(links) >= 32:
        raise ValueError('At most 32 managed BackPack links per foreign server')
    value = {'callback': callback(address, config.get('allow_private', False)), 'mode': mode(transport)}
    previous = links.get(identifier)
    if previous and key_id and previous.get('credential_id') != key_id:
        raise ValueError('BackPack link belongs to a different API key')
    if key_id:
        value['credential_id'] = key_id
    try:
        service('client', identifier, dict(value, secret=secret(profile['token'], identifier)))
        links[identifier] = value
        import manager as m
        m.atomic_bytes(m.CONFIG, json.dumps(config).encode())
    except BaseException:
        if previous:
            service('client', identifier, dict(previous, secret=secret(profile['token'], identifier)))
        else:
            stop('client', identifier)
        raise


def remove_foreign(config, identifier, key_id=None):
    if key_id and config.get('backpack_links', {}).get(identifier, {}).get('credential_id') != key_id:
        raise ValueError('BackPack link belongs to a different API key')
    identifier = ssh.remote_id(identifier)
    stop('client', identifier)
    config.get('backpack_links', {}).pop(identifier, None)
    import manager as m
    m.atomic_bytes(m.CONFIG, json.dumps(config).encode())


def status_foreign(config, identifier, key_id=None):
    import credentials
    if key_id and config.get('backpack_links', {}).get(identifier, {}).get('credential_id') != key_id:
        raise ValueError('BackPack link belongs to a different API key')
    identifier = ssh.remote_id(identifier)
    if identifier not in config.get('backpack_links', {}):
        raise ValueError('BackPack link is not registered on this foreign server')
    unit = PREFIX+'client-'+identifier+'.service'
    result = subprocess.run(['systemctl', 'show', '--property=ActiveState,SubState,MemoryCurrent,MemoryMax,NRestarts', unit],
                            capture_output=True, text=True, timeout=5)
    fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    logs = subprocess.run(['journalctl', '-u', unit, '-n', '40', '--no-pager', '-o', 'short-iso'],
                          capture_output=True, text=True, timeout=5).stdout[-12000:]
    owner = config.get('backpack_links', {}).get(identifier, {}).get('credential_id')
    profile = credentials.view(config, owner)
    for value in [config['token'], secret(profile['token'], identifier), *[k['token'] for k in config.get('api_keys', [])], *config.get('legacy_tokens', [])]:
        if value: logs = logs.replace(value, '[redacted]')
    return {'unit': unit, 'active': fields.get('ActiveState', 'unknown'), 'detail': fields.get('SubState', 'unknown'),
            'memory_bytes': int(fields['MemoryCurrent']) if fields.get('MemoryCurrent', '').isdigit() else None,
            'memory_max': fields.get('MemoryMax'), 'restarts': fields.get('NRestarts'), 'logs': logs}


def restore(config):
    if config.get('role') == 'foreign':
        import credentials
        for identifier, value in config.get('backpack_links', {}).items():
            profile = credentials.view(config, value.get('credential_id'))
            service('client', identifier, dict(value, secret=secret(profile['token'], identifier)))
    for remote in config.get('remotes', []):
        if remote.get('transport') == 'backpack': link(remote)
    if config.get('role') == 'iran':
        active = {r['id'] for r in config.get('remotes', [])}
        for marker in (ssh.ETC/'ssh').glob('*/backpack.json'):
            identifier = marker.parent.name
            if identifier in active: continue
            try:
                ssh.control_call(marker.parent/'client.conf', {'action': 'backpack_remove', 'id': ssh.remote_id(identifier)}, timeout=10)
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
            shutil.rmtree(marker.parent)


def sync_foreign(remote):
    folder = ssh.ETC/'ssh'/ssh.remote_id(remote['id'])
    ssh.control_call(folder/'client.conf', {'action': 'backpack_apply', 'id': remote['id'], **remote['backpack']})
    ssh.wait_ready(remote)


def uninstall():
    for path in list(ssh.UNITS.glob(PREFIX+'*.service')):
        role, identifier = path.stem[len(PREFIX):].split('-', 1)
        if role == 'server':
            ssh.remove(identifier, keep_keys=True)
        else:
            stop(role, identifier)
