"""Optional, isolated Certbot IP certificates for the console only.

No proxy, resident ACME daemon, firewall mutation or tunnel certificate rotation.
"""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time

import manager as m

CERTBOT_VERSION = '5.10.0'
RENEW = 'poolbridge-panel-cert-renew'


def metadata_path():
    return m.ETC / 'panel-certificate.json'


def stamp():
    try:
        return metadata_path().stat().st_mtime_ns
    except FileNotFoundError:
        return 0


def paths():
    if metadata_path().exists():
        meta = json.loads(metadata_path().read_text())
        digest = meta['digest']
        if not re.fullmatch(r'[a-f0-9]{64}', digest):
            raise ValueError('Invalid panel certificate metadata')
        folder = m.ETC / 'panel-tls' / 'public' / digest
        return folder / 'fullchain.pem', folder / 'privkey.pem'
    return m.ETC / 'panel-tls/server.crt', m.ETC / 'panel-tls/server.key'


def context():
    cert, key = paths()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def status():
    try:
        meta = json.loads(metadata_path().read_text())
        return {'kind': 'letsencrypt-ip', 'ip': meta['ip'], 'expires': meta['expires'],
                'expired': meta['expires'] <= time.time(), 'renewal': 'every-6-hours'}
    except (OSError, ValueError, KeyError, TypeError):
        return {'kind': 'self-signed', 'renewal': None}


def validate(data):
    try:
        ip = ipaddress.ip_address(str(data.get('ip', '')).strip())
    except ValueError:
        raise ValueError('Enter the public IPv4 or IPv6 address used to open this panel') from None
    if not ip.is_global or getattr(ip, 'scope_id', None) is not None:
        raise ValueError('A publicly routable IP is required')
    if data.get('agree') not in (True, 'on'):
        raise ValueError("Accept Let's Encrypt subscriber terms before requesting a certificate")
    email = str(data.get('email', '')).strip()
    if not re.fullmatch(r'[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}', email):
        raise ValueError('Enter a valid contact email address')
    webroot = str(data.get('webroot', '')).strip()
    if webroot:
        root = Path(webroot)
        if not root.is_absolute() or not root.is_dir() or any(ch in webroot for ch in '\r\n\x00'):
            raise ValueError('Webroot must be an existing absolute directory served on public TCP 80')
        webroot = str(root.resolve())
    return {'ip': str(ip), 'email': email, 'webroot': webroot,
            'name': 'poolbridge-panel-'+str(ip).replace(':', '-')}


@contextlib.contextmanager
def locked():
    import fcntl  # Ubuntu only; independent of the panel job queue and Certbot's own lock.
    m.ETC.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (m.ETC / 'panel-acme.lock').open('a') as lock:
        os.chmod(lock.name, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Certificate issuance or renewal is already running') from None
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def run(args, timeout=600):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        # Do not echo account data, hook environment, private key paths or arbitrary Certbot output to the UI.
        if str(args[0]).endswith('apt-get') or '-m' in args:
            raise ValueError('Unable to install the isolated Certbot client. Check Ubuntu apt repositories and access to pypi.org; then retry.')
        raise ValueError('Certificate command failed. Check public TCP 80, the IP/webroot, and /etc/poolbridge/acme/logs/letsencrypt.log')
    return result


def client(install=False):
    root = m.ETC / 'acme-client'
    binary = root / 'bin/certbot'
    if not binary.exists() and install:
        run(['/usr/bin/apt-get', 'install', '-y', 'python3-venv'])
        run(['/usr/bin/python3', '-m', 'venv', root])
        run([root / 'bin/python', '-m', 'pip', 'install', '--disable-pip-version-check', '--no-cache-dir',
             '--only-binary=:all:', 'certbot=='+CERTBOT_VERSION, 'acme=='+CERTBOT_VERSION])
    if not binary.exists():
        raise ValueError('The managed Certbot client is missing; request the IP certificate again')
    return binary


def common(binary):
    root = m.ETC / 'acme'
    return [binary, '--config', '/dev/null', '--config-dir', root / 'config', '--work-dir', root / 'work',
            '--logs-dir', root / 'logs', '--non-interactive']


def check_port(ip):
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', 80))
        except OSError:
            raise ValueError('TCP 80 is already in use. Choose the webroot served by the existing HTTP server; PoolBridge will not stop it.') from None


def deploy(name=None, expected_ip=None):
    """Publish a complete versioned pair; existing TLS context remains usable on error."""
    if name is None:
        request = json.loads((m.ETC / 'panel-acme.json').read_text())
        name, expected_ip = request['name'], request['ip']
    expected_ip = str(ipaddress.ip_address(expected_ip))
    if name != 'poolbridge-panel-'+expected_ip.replace(':', '-'):
        raise ValueError('Invalid managed certificate name')
    source = m.ETC / 'acme/config/live' / name
    cert, key = source / 'fullchain.pem', source / 'privkey.pem'
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    decoded = ssl._ssl._test_decode_cert(str(cert))
    addresses = [str(ipaddress.ip_address(value)) for kind, value in decoded.get('subjectAltName', ()) if kind == 'IP Address']
    expires = ssl.cert_time_to_seconds(decoded['notAfter'])
    if expected_ip not in addresses or expires <= time.time()+300:
        raise ValueError('Certificate IP or expiry validation failed; previous panel certificate preserved')
    cert_bytes, key_bytes = cert.read_bytes(), key.read_bytes()
    digest = hashlib.sha256(cert_bytes+key_bytes).hexdigest()
    folder = m.ETC / 'panel-tls/public' / digest
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    m.atomic_bytes(folder / 'fullchain.pem', cert_bytes)
    m.atomic_bytes(folder / 'privkey.pem', key_bytes)
    m.atomic_bytes(metadata_path(), json.dumps({'ip': expected_ip, 'expires': expires, 'digest': digest}).encode())
    # Keep one previous pair for inspection; never follow arbitrary paths or remove ACME lineage files.
    for previous in sorted(folder.parent.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[2:]:
        if previous.is_dir() and not previous.is_symlink() and re.fullmatch(r'[a-f0-9]{64}', previous.name) and previous != folder:
            for filename in ('fullchain.pem', 'privkey.pem'):
                (previous / filename).unlink(missing_ok=True)
            try:
                previous.rmdir()
            except OSError:
                pass


def restore_timer():
    if not (m.ETC / 'panel-acme.json').exists():
        return
    units = m.ssh_transport.UNITS
    m.ssh_transport.write(units / (RENEW+'.service'), '''[Unit]
Description=Renew PoolBridge console IP certificate
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/lib/poolbridge/panel.py tls-renew
UMask=0077
Slice=poolbridge.slice
MemoryMax=192M
TimeoutStartSec=600
Nice=10
''', 0o644)
    m.ssh_transport.write(units / (RENEW+'.timer'), '''[Unit]
Description=Check PoolBridge IP certificate every six hours
[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
RandomizedDelaySec=15m
Persistent=true
[Install]
WantedBy=timers.target
''', 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', RENEW+'.timer'])


def issue(data):
    from operations import progress
    progress('validate')
    request = validate(data)
    import panel
    if not panel.SETTINGS.exists():
        raise ValueError('Install the panel first')
    if panel.read_settings()['port'] == 80:
        raise ValueError('Move the HTTPS panel away from TCP 80 before using HTTP-01')
    with locked():
        if not request['webroot']:
            check_port(request['ip'])
        progress('acme_client')
        binary = client(install=True)
        args = common(binary)+['certonly', '--agree-tos', '--email', request['email'], '--preferred-profile', 'shortlived',
                              '--ip-address', request['ip'], '--cert-name', request['name'], '--key-type', 'ecdsa']
        if request['webroot']:
            args += ['--webroot', '--webroot-path', request['webroot']]
        else:
            args += ['--standalone', '--preferred-challenges', 'http', '--http-01-address', '::' if ':' in request['ip'] else '0.0.0.0']
        progress('acme_order')
        run(args)
        progress('acme_deploy')
        deploy(request['name'], request['ip'])
        # Renewal uses Certbot's saved authenticator, email and webroot; no duplicate private data.
        m.atomic_bytes(m.ETC / 'panel-acme.json', json.dumps({k: request[k] for k in ('name', 'ip')}).encode())
        progress('acme_timer')
        restore_timer()
    return {'message': 'IP certificate installed. Automatic renewal enabled; new HTTPS connections use it without restarting tunnels.', **status()}


def renew():
    with locked():
        request = json.loads((m.ETC / 'panel-acme.json').read_text())
        ip = str(ipaddress.ip_address(request['ip']))
        if request['name'] != 'poolbridge-panel-'+ip.replace(':', '-'):
            raise ValueError('Invalid managed certificate name')
        run(common(client())+['renew', '--cert-name', request['name'], '--quiet', '--deploy-hook',
                             '/usr/bin/python3 /usr/local/lib/poolbridge/panel.py tls-deploy'])


def menu():
    print('Panel TLS:', json.dumps(status()))
    print("Let's Encrypt IP certificates last about 6 days. Automatic renewal checks every 6 hours.")
    print('Public TCP 80 must reach this server for issuance AND renewal. Existing services will not be stopped.')
    ip = m.ask('Public panel IP (IPv4 or IPv6)')
    email = m.ask('ACME contact email')
    webroot = m.ask('Existing HTTP webroot on TCP 80 (blank = standalone)')
    print('Subscriber terms: https://letsencrypt.org/repository/')
    agree = m.ask("Accept Let's Encrypt subscriber terms? y/n", 'n') == 'y'
    print(issue({'ip': ip, 'email': email, 'webroot': webroot, 'agree': agree})['message'])


def uninstall():
    for suffix in ('.timer', '.service'):
        subprocess.run(['systemctl', 'disable', '--now', RENEW+suffix], capture_output=True, check=False)
        (m.ssh_transport.UNITS / (RENEW+suffix)).unlink(missing_ok=True)
