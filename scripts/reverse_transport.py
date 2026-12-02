"""Pinned native Rathole/FRP carriers. Fixed RPC, private state, Iran-driven setup."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

import ssh_transport as ssh
import backpack_transport as bp

ENGINES = ('rathole', 'frp')
VERSIONS = {'rathole': '0.5.0', 'frp': '0.72.0'}
ARCHIVES = {
    'rathole': {
        'amd64': ('rathole-x86_64-unknown-linux-gnu.zip', '3e7d0d0f365120cd3cd351d147d1a12ee960c8068b464d4dd533a3821873b80e'),
        'arm64': ('rathole-aarch64-unknown-linux-musl.zip', 'fa4a6fc63d86f8f1faa7c103a845e4715ce79a048455c0eec897b27237576564')},
    'frp': {
        'amd64': ('frp_0.72.0_linux_amd64.tar.gz', 'daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804'),
        'arm64': ('frp_0.72.0_linux_arm64.tar.gz', '02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf')}}
ROOT = Path('/usr/local/lib/poolbridge')


def engine(value):
    if value not in ENGINES:
        raise ValueError('Choose Rathole or FRP')
    return value


def binary(kind, role):
    return ROOT / ('rathole' if kind == 'rathole' else ('frps' if role == 'server' else 'frpc'))


def install(kind):
    engine(kind)
    arch = {'x86_64': 'amd64', 'AMD64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if arch not in ARCHIVES[kind]:
        raise ValueError('Native engine requires amd64 or arm64')
    name, digest = ARCHIVES[kind][arch]
    cache = Path('/var/cache/poolbridge') / name
    from hedioum_transport import file_hash
    ROOT.mkdir(parents=True, exist_ok=True)
    cache.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not cache.is_file() or file_hash(cache) != digest:
        repo = 'rathole-org/rathole' if kind == 'rathole' else 'fatedier/frp'
        with tempfile.TemporaryDirectory(dir=cache.parent) as temp:
            archive = Path(temp)/name
            url = 'https://github.com/'+repo+'/releases/download/v'+VERSIONS[kind]+'/'+name
            with urllib.request.urlopen(url, timeout=60) as response, archive.open('wb') as stream:
                size = 0
                while True:
                    data = response.read(262144)
                    if not data: break
                    size += len(data)
                    if size > 60*1024*1024: raise ValueError('Native archive too large')
                    stream.write(data)
            if file_hash(archive) != digest:
                raise ValueError('Pinned native archive checksum mismatch')
            archive.chmod(0o600)
            os.replace(archive, cache)
    # Extract only exact, regular executable members; never archive paths.
    names = ['rathole'] if kind == 'rathole' else ['frps', 'frpc']
    with tempfile.TemporaryDirectory(dir=ROOT) as temp:
        if kind == 'rathole':
            with zipfile.ZipFile(cache) as archive:
                for name in names:
                    member = archive.getinfo(name)
                    if member.file_size > 80*1024*1024: raise ValueError('Executable too large')
                    (Path(temp)/name).write_bytes(archive.read(member))
        else:
            with tarfile.open(cache, 'r:gz') as archive:
                for name in names:
                    member = archive.getmember('frp_'+VERSIONS[kind]+'_linux_'+arch+'/'+name)
                    if not member.isfile() or member.size > 80*1024*1024: raise ValueError('Invalid native executable')
                    with archive.extractfile(member) as source, (Path(temp)/name).open('wb') as target:
                        shutil.copyfileobj(source, target, 262144)
        for name in names:
            path = Path(temp)/name
            with path.open('rb') as stream:
                if stream.read(4) != b'\x7fELF': raise ValueError('Invalid Linux executable')
            if (ROOT/name).exists() and file_hash(ROOT/name) == file_hash(path): continue
            path.chmod(0o755)
            os.replace(path, ROOT/name)


def secret(token, kind, identifier):
    return hmac.new(token.encode(), ('PoolBridge '+engine(kind)+' v1:'+ssh.remote_id(identifier)).encode(), hashlib.sha256).hexdigest()


def folder(kind, identifier):
    return ssh.ETC / engine(kind) / ssh.remote_id(identifier)


def unit(kind, role, identifier):
    if role not in ('server', 'client'): raise ValueError('Invalid native role')
    return 'poolbridge-'+engine(kind)+'-'+role+'-'+ssh.remote_id(identifier)+'.service'


def identity(kind, identifier):
    """Only public material leaves Iran, over the authenticated SSH control RPC."""
    target = folder(kind, identifier)
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    if kind == 'rathole':
        path = target/'noise.json'
        if not path.exists():
            install(kind)
            result = subprocess.run([str(binary(kind, 'server')), '--genkey'], check=True, capture_output=True, text=True, timeout=10)
            keys = re.findall(r'^[A-Za-z0-9+/]{43}=$', result.stdout, re.M)
            if len(keys) != 2: raise ValueError('Unable to generate Noise identity')
            ssh.write(path, json.dumps({'private': keys[0], 'public': keys[1]}))
        return json.loads(path.read_text())['public']
    cert, key = target/'server.crt', target/'server.key'
    if not cert.exists() or not key.exists():
        with tempfile.TemporaryDirectory(dir=target) as temp:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                            '-nodes', '-days', '3650', '-subj', '/CN=poolbridge', '-addext', 'subjectAltName=DNS:poolbridge',
                            '-keyout', str(Path(temp)/'key'), '-out', str(Path(temp)/'cert')], check=True, capture_output=True, timeout=10)
            ssh.write(key, (Path(temp)/'key').read_text())
            ssh.write(cert, (Path(temp)/'cert').read_text())
    return cert.read_text()


def validate_public(kind, value):
    if not isinstance(value, str) or len(value) > 2048: raise ValueError('Invalid native public identity')
    if kind == 'rathole':
        try:
            if len(base64.b64decode(value, validate=True)) != 32: raise ValueError()
        except ValueError:
            raise ValueError('Invalid Noise public key') from None
    else:
        try: ssl.PEM_cert_to_DER_cert(value)
        except ValueError: raise ValueError('Invalid FRP certificate') from None
    return value


def config_text(kind, role, identifier, values):
    """All ports/targets are fixed by the manager; no user-supplied TOML."""
    engine(kind)
    host, port = ssh.endpoint(values['callback'])
    local = int(ssh.endpoint(values['address'])[1])
    tls_port = int(values['tls_port'])
    if not 1 <= tls_port <= 65535: raise ValueError('Invalid core port')
    root = folder(kind, identifier)
    quote = json.dumps
    if kind == 'rathole':
        common = ('['+role+']\n'+('bind_addr = '+quote(('[::]:' if ':' in host else '0.0.0.0:')+str(port)) if role == 'server'
                  else 'remote_addr = '+quote(values['callback']))+'\ndefault_token = '+quote(values['secret'])+'\n')
        transport = '['+role+'.transport]\ntype = "noise"\n['+role+'.transport.noise]\n'
        key = ('local_private_key = '+quote(json.loads((root/'noise.json').read_text())['private']) if role == 'server'
               else 'remote_public_key = '+quote(values['public']))
        target = 'bind_addr = '+quote('127.0.0.1:'+str(local)) if role == 'server' else 'local_addr = '+quote('127.0.0.1:'+str(tls_port))
        return common+transport+key+'\n['+role+'.services.bridge]\n'+target+'\n'
    common = 'auth.method = "token"\nauth.token = '+quote(values['secret'])+'\nauth.additionalScopes = ["HeartBeats", "NewWorkConns"]\nlog.to = "console"\nlog.level = "warn"\n'
    common += 'transport.tcpMux = true\ntransport.tcpMuxKeepaliveInterval = 20\n'
    if role == 'server':
        return common+'bindAddr = '+quote('::' if ':' in host else '0.0.0.0')+'\nbindPort = '+str(port)+'''
proxyBindAddr = "127.0.0.1"
transport.maxPoolCount = 1
transport.tls.force = true
maxPortsPerClient = 1
'''+ 'transport.tls.certFile = '+quote(str(root/'server.crt'))+'\ntransport.tls.keyFile = '+quote(str(root/'server.key'))+'\nallowPorts = [{ single = '+str(local)+' }]\n'
    return common+'serverAddr = '+quote(host)+'\nserverPort = '+str(port)+'''
loginFailExit = false
transport.protocol = "tcp"
transport.poolCount = 0
transport.dialServerTimeout = 5
transport.tls.enable = true
transport.tls.serverName = "poolbridge"
'''+ 'transport.tls.trustedCaFile = '+quote(str(root/'trusted.crt'))+'''
[[proxies]]
name = "bridge"
type = "tcp"
localIP = "127.0.0.1"
'''+ 'localPort = '+str(tls_port)+'\nremotePort = '+str(local)+'\n'


def service(kind, role, identifier, values):
    install(kind)
    path = folder(kind, identifier)
    if role == 'client' and kind == 'frp': ssh.write(path/'trusted.crt', validate_public(kind, values['public']))
    config = path/(role+'.toml')
    ssh.write(config, config_text(kind, role, identifier, values))
    executable = str(binary(kind, role))
    arguments = ('--server ' if role == 'server' else '--client ') if kind == 'rathole' else '-c '
    host, _ = ssh.endpoint(values['callback'])
    network = 'IPAddressDeny=any\nIPAddressAllow=127.0.0.1 ::1 '+host+'\n' if role == 'client' else ''
    ssh.write(ssh.UNITS/unit(kind, role, identifier), f'''[Unit]
Description=PoolBridge isolated {kind} {role}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
ExecStart={executable} {arguments}{config}
Restart=always
RestartSec=5
Environment=GOMEMLIMIT=40MiB GOMAXPROCS=2 RUST_LOG=warn
MemoryAccounting=yes
MemoryHigh=72M
MemoryMax=96M
MemorySwapMax=0
Slice=poolbridge.slice
TasksMax=128
OOMScoreAdjust=400
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
PrivateTmp=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
{network}UMask=0077
[Install]
WantedBy=multi-user.target
''', 0o644)
    ssh.start(unit(kind, role, identifier))


def stop(kind, role, identifier):
    name = unit(kind, role, identifier)
    if (ssh.UNITS/name).exists():
        subprocess.run(['systemctl', 'disable', '--now', name], check=True, capture_output=True, timeout=15)
        (ssh.UNITS/name).unlink(missing_ok=True)
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
    # Server identity retained until SSH cleanup succeeds, for repair/rollback.
    (folder(kind, identifier)/(role+'.toml')).unlink(missing_ok=True)


def link(remote):
    kind = engine(remote['transport'])
    values = dict(remote['reverse'], address=remote['address'], tls_port=remote['tls_port'],
                  secret=secret(remote['token'], kind, remote['id']))
    values['public'] = identity(kind, remote['id'])
    service(kind, 'server', remote['id'], values)
    return values['public']


def sync_foreign(remote):
    kind = engine(remote['transport'])
    public = identity(kind, remote['id'])
    ssh.control_call(ssh.ETC/'ssh'/remote['id']/'client.conf',
                     {'action': 'reverse_apply', 'engine': kind, 'id': remote['id'], **remote['reverse'],
                      'public': public, 'local_port': ssh.endpoint(remote['address'])[1]})
    ssh.wait_ready(remote)


def apply_foreign(config, request, key_id=None):
    import credentials
    import manager as m
    kind, identifier = engine(request['engine']), ssh.remote_id(request['id'])
    links = config.setdefault('reverse_links', {})
    old = links.get(identifier)
    if old and key_id and old.get('credential_id') != key_id: raise ValueError('Native link belongs to a different API key')
    if old and old['engine'] != kind: raise ValueError('Native link engine cannot be replaced in place')
    if not old and len(links) >= 16: raise ValueError('At most 16 managed native links per foreign server')
    import operations as ops
    from resource_budget import admit
    admit()
    value = {'engine': kind, 'callback': bp.callback(request['callback'], config.get('allow_private', False)),
             'public': validate_public(kind, request['public']), 'local_port': ops.number(request['local_port'])}
    if key_id: value['credential_id'] = key_id
    token = credentials.view(config, key_id)['token']
    def start_value(v):
        service(kind, 'client', identifier, dict(v, secret=secret(token, kind, identifier),
                address='127.0.0.1:'+str(v['local_port']), tls_port=ssh.endpoint(config['listen'])[1]))
    try:
        start_value(value)
        links[identifier] = value
        m.atomic_bytes(m.CONFIG, json.dumps(config).encode())
    except BaseException:
        if old: start_value(old)
        else: stop(kind, 'client', identifier)
        raise


def remove_foreign(config, identifier, key_id=None):
    import manager as m
    identifier = ssh.remote_id(identifier)
    value = config.get('reverse_links', {}).get(identifier)
    if not value: return
    if key_id and value.get('credential_id') != key_id: raise ValueError('Native link belongs to a different API key')
    stop(value['engine'], 'client', identifier)
    config['reverse_links'].pop(identifier)
    m.atomic_bytes(m.CONFIG, json.dumps(config).encode())


def restore(config):
    import credentials
    if config.get('role') == 'foreign':
        for identifier, v in config.get('reverse_links', {}).items():
            kind = engine(v['engine'])
            token = credentials.view(config, v.get('credential_id'))['token']
            service(kind, 'client', identifier, dict(v, secret=secret(token, kind, identifier),
                    address='127.0.0.1:'+str(v['local_port']), tls_port=ssh.endpoint(config['listen'])[1]))
    for remote in config.get('remotes', []):
        if remote.get('transport') in ENGINES: link(remote)
    if config.get('role') == 'iran':
        active = {r['id'] for r in config.get('remotes', [])}
        for marker in (ssh.ETC/'ssh').glob('*/reverse.json'):
            if marker.parent.name in active: continue
            try: ssh.control_call(marker.parent/'client.conf', {'action': 'reverse_remove', 'id': marker.parent.name}, timeout=10)
            except (OSError, ValueError, subprocess.SubprocessError): continue
            shutil.rmtree(marker.parent)


def uninstall():
    for kind in ENGINES:
        for path in list(ssh.UNITS.glob('poolbridge-'+kind+'-*.service')):
            role, identifier = path.stem[len('poolbridge-'+kind+'-'):].split('-', 1)
            if role == 'server': ssh.remove(identifier, keep_keys=True)
            else: stop(kind, role, identifier)
