"""Pinned native Rathole/FRP carriers. Fixed RPC, private state, Iran-driven setup."""
import base64
import gzip
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import zipfile

import ssh_transport as ssh
import backpack_transport as bp

FRP_MODES = {'frp': 'tcp', 'frp-tcp': 'tcp', 'frp-ws': 'websocket', 'frp-quic': 'quic', 'frp-kcp': 'kcp'}
ENGINES = ('rathole', *FRP_MODES, 'chisel')
UDP_ENGINES = ('frp-quic', 'frp-kcp')
NEW_ENGINES = tuple(k for k in ENGINES if k not in ('rathole', 'frp'))
VERSIONS = {'rathole': '0.5.0', 'frp': '0.72.1', 'chisel': '1.13.1'}
ARCHIVES = {
    'rathole': {
        'amd64': ('rathole-x86_64-unknown-linux-gnu.zip', '3e7d0d0f365120cd3cd351d147d1a12ee960c8068b464d4dd533a3821873b80e'),
        'arm64': ('rathole-aarch64-unknown-linux-musl.zip', 'fa4a6fc63d86f8f1faa7c103a845e4715ce79a048455c0eec897b27237576564')},
    'frp': {
        'amd64': ('frp_0.72.1_linux_amd64.tar.gz', '2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394'),
        'arm64': ('frp_0.72.1_linux_arm64.tar.gz', '3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d')}}
ARCHIVES['chisel'] = {
    'amd64': ('chisel_1.13.1_linux_amd64.gz', '7bf37f8e577d702eecf8c479d56a8aef14f75a34e46d0c91f5072dca47be4c61'),
    'arm64': ('chisel_1.13.1_linux_arm64.gz', '6b820301588e7ba20929d9305a687cd8a960ba6fd087dcdf4c9616d2c995bc6b')}
ROOT = Path('/usr/local/lib/poolbridge')


def engine(value):
    if value not in ENGINES:
        raise ValueError('Choose Rathole or FRP')
    return value


def binary(kind, role):
    return ROOT / (kind if kind in ('rathole', 'chisel') else ('frps' if role == 'server' else 'frpc'))


def install(kind):
    engine(kind)
    if kind in FRP_MODES: kind = 'frp'
    arch = {'x86_64': 'amd64', 'AMD64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if arch not in ARCHIVES[kind]:
        raise ValueError('Native engine requires amd64 or arm64')
    name, digest = ARCHIVES[kind][arch]
    cache = Path('/var/cache/poolbridge') / name
    from hedioum_transport import file_hash
    ROOT.mkdir(parents=True, exist_ok=True)
    cache.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not cache.is_file() or file_hash(cache) != digest:
        repo = {'rathole':'rathole-org/rathole', 'frp':'fatedier/frp', 'chisel':'jpillora/chisel'}[kind]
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
    names = [kind] if kind in ('rathole', 'chisel') else ['frps', 'frpc']
    with tempfile.TemporaryDirectory(dir=ROOT) as temp:
        if kind == 'rathole':
            with zipfile.ZipFile(cache) as archive:
                for name in names:
                    member = archive.getinfo(name)
                    if member.file_size > 80*1024*1024: raise ValueError('Executable too large')
                    (Path(temp)/name).write_bytes(archive.read(member))
        elif kind == 'chisel':
            with gzip.open(cache, 'rb') as archive:
                data = archive.read(80*1024*1024+1)
                if len(data) > 80*1024*1024: raise ValueError('Executable too large')
                (Path(temp)/'chisel').write_bytes(data)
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


def tcp_reachable(address, attempts=1):
    host, port = ssh.endpoint(address)
    for attempt in range(attempts):
        try:
            with socket.create_connection((host, port), timeout=3):
                return True
        except OSError:
            if attempt + 1 < attempts:
                time.sleep(1)
    return False


def websocket_reachability(address):
    """Verify FRP's documented HTTP upgrade without sending credentials."""
    host, port = ssh.endpoint(address)
    key = base64.b64encode(os.urandom(16)).decode('ascii')
    expected = base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode('ascii')).digest()).decode('ascii')
    connection = http.client.HTTPConnection(host, port, timeout=4)
    origin = 'http://'+('['+host+']' if ':' in host else host)+':'+str(port)
    try:
        connection.request('GET', '/~!frp', headers={
            'Connection': 'Upgrade', 'Upgrade': 'websocket', 'Sec-WebSocket-Key': key,
            'Sec-WebSocket-Version': '13', 'Origin': origin,
        })
        response = connection.getresponse()
        if response.status != 101:
            return f'HTTP {response.status}'
        return 'upgrade verified' if hmac.compare_digest(response.getheader('Sec-WebSocket-Accept', ''), expected) else 'invalid upgrade response'
    except TimeoutError:
        return 'upgrade timed out'
    except (OSError, http.client.HTTPException):
        return 'upgrade connection failed'
    finally:
        connection.close()


def unit_status(kind, role, identifier):
    """Return bounded, non-secret diagnostics instead of copying vendor logs."""
    name = unit(kind, role, identifier)
    try:
        result = subprocess.run(['systemctl', 'show', '-p', 'ActiveState', '-p', 'Result', name],
                                capture_output=True, text=True, timeout=4)
        fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        logs = subprocess.run(['journalctl', '-u', name, '-n', '30', '--no-pager', '-o', 'cat'],
                              capture_output=True, text=True, timeout=4).stdout.lower()
    except (OSError, subprocess.SubprocessError):
        return {'state': 'unknown', 'reason': 'diagnostics unavailable'}
    state = fields.get('ActiveState', 'unknown')
    if state not in ('active', 'inactive', 'activating', 'deactivating', 'failed'):
        state = 'unknown'
    checks = (
        (('oom-kill', 'out of memory', 'oom killer'), 'memory limit reached'),
        (('address already in use', 'port already used', 'port unavailable'), 'port already in use'),
        (('certificate', 'x509:', 'tls handshake'), 'TLS handshake or certificate error'),
        (('authentication failed', 'authorization failed', 'token is incorrect', 'invalid token'), 'authentication rejected'),
        (('connection refused',), 'connection refused'),
        (('timeout', 'timed out', 'no recent network activity', 'network is unreachable', 'no route to host'), 'network timeout or unreachable'),
        (('connection reset', 'broken pipe'), 'connection reset'),
        (('bad status', 'bad handshake', 'unexpected eof'), 'handshake rejected or closed'),
    )
    reason = next((message for patterns, message in checks if any(pattern in logs for pattern in patterns)), 'no classified error')
    if fields.get('Result') == 'oom-kill':
        reason = 'memory limit reached'
    if kind in FRP_MODES and role == 'client' and reason == 'no classified error':
        if 'start proxy success' in logs:
            reason = 'proxy registered'
        elif 'login to server success' in logs:
            reason = 'login succeeded; proxy not registered'
        elif 'try to connect to server' in logs:
            reason = 'login pending'
    return {'state': state, 'reason': reason}


def status_foreign(config, identifier, key_id=None):
    identifier = ssh.remote_id(identifier)
    value = config.get('reverse_links', {}).get(identifier)
    if not value:
        raise ValueError('Native link is not registered on this server')
    if key_id and value.get('credential_id') != key_id:
        raise ValueError('Native link belongs to a different API key')
    status = unit_status(value['engine'], 'client', identifier)
    status['callback_tcp'] = tcp_reachable(value['callback'])
    status['core_tcp'] = tcp_reachable('127.0.0.1:'+str(ssh.endpoint(config['listen'])[1]))
    if value['engine'] == 'frp-ws':
        status['websocket'] = websocket_reachability(value['callback'])
    return status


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
            # Reuse the shipped P-256 certificate generator: no extra package,
            # private-key arguments, or dependency on the host's OpenSSL config.
            subprocess.run([ssh.CORE, 'cert', '-dir', temp], check=True, capture_output=True, timeout=10)
            ssh.write(key, (Path(temp)/'server.key').read_text())
            ssh.write(cert, (Path(temp)/'server.crt').read_text())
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
    common = 'auth.method = "token"\nauth.token = '+quote(values['secret'])+'\nauth.additionalScopes = ["HeartBeats", "NewWorkConns"]\nlog.to = "console"\nlog.level = "info"\n'
    common += 'transport.tcpMux = '+('false' if kind == 'frp-tcp' else 'true')+'\ntransport.tcpMuxKeepaliveInterval = 20\n'
    if role == 'server' and kind in UDP_ENGINES:
        common += ('quicBindPort' if kind == 'frp-quic' else 'kcpBindPort')+' = '+str(port)+'\n'
    if role == 'server':
        return common+'bindAddr = '+quote('::' if ':' in host else '0.0.0.0')+'\nbindPort = '+str(port)+'''
proxyBindAddr = "127.0.0.1"
transport.maxPoolCount = 1
transport.tls.force = true
maxPortsPerClient = 1
'''+ 'transport.tls.certFile = '+quote(str(root/'server.crt'))+'\ntransport.tls.keyFile = '+quote(str(root/'server.key'))+'\nallowPorts = [{ single = '+str(local)+' }]\n'
    return common+'serverAddr = '+quote(host)+'\nserverPort = '+str(port)+'''
loginFailExit = false
transport.protocol = "'''+FRP_MODES[kind]+'''"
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
    if role == 'client' and kind in (*FRP_MODES, 'chisel'): ssh.write(path/'trusted.crt', validate_public(kind, values['public']))
    config = path/(role+'.toml')
    if kind != 'chisel': ssh.write(config, config_text(kind, role, identifier, values))
    executable = str(binary(kind, role))
    arguments = ('--server ' if role == 'server' else '--client ') if kind == 'rathole' else '-c '
    command = executable+' '+arguments+str(config)
    environment = ''
    if kind == 'chisel':
        host, port = ssh.endpoint(values['callback'])
        local = ssh.endpoint(values['address'])[1]
        if role == 'server':
            # Only the exact reverse loopback binding is authorized.
            ssh.write(path/'users.json', json.dumps({'bridge:'+values['secret']: ['^R:127[.]0[.]0[.]1:'+str(local)+'$']}))
            command = f'{executable} server --host {"::" if ":" in host else "0.0.0.0"} --port {port} --reverse --keyfile {path}/server.key --authfile {path}/users.json --tls-cert {path}/server.crt --tls-key {path}/server.key'
        else:
            ssh.write(path/'auth.env', 'AUTH=bridge:'+values['secret']+'\n')
            environment = f'EnvironmentFile={path}/auth.env\n'
            command = f'{executable} client --tls-ca {path}/trusted.crt --sni poolbridge https://{values["callback"]} R:127.0.0.1:{local}:127.0.0.1:{values["tls_port"]}'
    host, _ = ssh.endpoint(values['callback'])
    network = 'IPAddressDeny=any\nIPAddressAllow=127.0.0.1 ::1 '+host+'\n' if role == 'client' else ''
    ssh.write(ssh.UNITS/unit(kind, role, identifier), f'''[Unit]
Description=PoolBridge isolated {kind} {role}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5
[Service]
ExecStart={command}
Restart=always
RestartSec=5
Environment=GOMEMLIMIT=40MiB GOMAXPROCS=2 RUST_LOG=info
{environment}MemoryAccounting=yes
MemoryHigh=72M
MemoryMax=96M
MemorySwapMax=0
Slice=poolbridge.slice
TasksMax=128
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100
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
    try:
        ssh.start(unit(kind, role, identifier))
    except (OSError, subprocess.SubprocessError):
        status = unit_status(kind, role, identifier)
        raise ValueError(f"{kind} {role} startup failed: {status['state']} ({status['reason']}). Check the managed service journal.") from None


def stop(kind, role, identifier):
    name = unit(kind, role, identifier)
    if (ssh.UNITS/name).exists():
        subprocess.run(['systemctl', 'disable', '--now', name], check=True, capture_output=True, timeout=15)
        (ssh.UNITS/name).unlink(missing_ok=True)
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
    # Server identity retained until SSH cleanup succeeds, for repair/rollback.
    for name in (role+'.toml', 'auth.env' if role == 'client' else 'users.json'):
        (folder(kind, identifier)/name).unlink(missing_ok=True)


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
    try:
        ssh.wait_ready(remote, timeout=45)
    except ValueError as error:
        if 'data path failed' not in str(error):
            raise
        local = unit_status(kind, 'server', remote['id'])
        try:
            foreign = ssh.control_call(ssh.ETC/'ssh'/remote['id']/'client.conf',
                                       {'action': 'reverse_status', 'id': remote['id']}, timeout=28)
        except (OSError, ValueError, subprocess.SubprocessError):
            foreign = None
        # All states/reasons returned by the owning service are fixed labels, not raw logs.
        details = f"Iran service: {local['state']} ({local['reason']})."
        if isinstance(foreign, dict) and {'state', 'reason', 'callback_tcp', 'core_tcp'} <= foreign.keys():
            details += f" Foreign client: {foreign['state']} ({foreign['reason']}). Callback TCP: {'reachable' if foreign['callback_tcp'] else 'unreachable'}; foreign core: {'reachable' if foreign['core_tcp'] else 'unreachable'}."
            if kind == 'frp-ws' and 'websocket' in foreign:
                details += f" WebSocket: {foreign['websocket']}."
        else:
            details += ' Foreign diagnostics unavailable; update both servers.'
        network = 'TCP and UDP' if kind in UDP_ENGINES else 'TCP'
        raise ValueError(f"{kind}: data path unavailable. {details} Check {network} {remote['reverse']['callback']} from foreign. Previous connection preserved.") from None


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
    # Verify the actual reverse direction from the foreign server before
    # starting a new TCP carrier. UDP readiness is verified by the full API probe.
    if kind not in UDP_ENGINES:
        if not tcp_reachable(value['callback'], attempts=3):
            raise ValueError(f'Iran callback TCP {value["callback"]} unreachable from foreign. Check Iran firewall/provider and callback IP.')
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
        for path in list(ssh.UNITS.glob('poolbridge-'+kind+'-server-*.service')) + list(ssh.UNITS.glob('poolbridge-'+kind+'-client-*.service')):
            role, identifier = path.stem[len('poolbridge-'+kind+'-'):].split('-', 1)
            if role == 'server': ssh.remove(identifier, keep_keys=True)
            else: stop(kind, role, identifier)
