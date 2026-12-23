#!/usr/bin/env python3
"""Zero Tunnel HTTPS console. Standard library, fixed actions, no shell endpoint."""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import getpass
import hashlib
import hmac
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit, parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manager as m
import operations as ops
from monitor import Monitor

SETTINGS = m.ETC / 'panel.json'
UNIT = 'poolbridge-panel.service'
WEB = Path(__file__).resolve().parent / 'web'
SESSIONS = {}
ATTEMPTS = {}
JOBS = {}
AUDIT = deque(maxlen=200)
LOCK = threading.RLock()
EXECUTOR = ThreadPoolExecutor(max_workers=1)
PBKDF_ROUNDS = 600000
REMEMBER_SECONDS = 30*24*3600


def remembered_path():
    return SETTINGS.with_name('panel-sessions.json')


def auth_stamp(settings):
    return hashlib.sha256(json.dumps([settings.get(k) for k in ('username', 'password_hash', 'path')]).encode()).hexdigest()


def read_remembered(settings):
    try:
        value = json.loads(remembered_path().read_text())
        if not isinstance(value, dict) or len(value) > 64:
            return {}
        now = time.time()
        return {key: item for key, item in value.items() if isinstance(item, dict)
                and item.get('auth') == auth_stamp(settings) and isinstance(item.get('expires'), (int, float))
                and now < item['expires'] <= now+REMEMBER_SECONDS+60 and isinstance(item.get('csrf'), str)}
    except (OSError, ValueError, TypeError):
        return {}


def save_remembered(value):
    m.atomic_bytes(remembered_path(), json.dumps(value).encode())


def revoke_sessions():
    with LOCK:
        SESSIONS.clear()
        remembered_path().unlink(missing_ok=True)


def read_settings():
    return json.loads(SETTINGS.read_text())


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), PBKDF_ROUNDS).hex()


def valid_path(value):
    value = '/' + str(value).strip('/') + '/'
    if not re.fullmatch(r'/[A-Za-z0-9_-]{8,64}/', value):
        raise ValueError('Panel path must contain 8..64 letters, numbers, _ or -')
    return value


def credentials(settings, username, password):
    if not re.fullmatch(r'[A-Za-z0-9_-]{3,32}', username):
        raise ValueError('Username must contain 3..32 letters, numbers, _ or -')
    if not 12 <= len(password) <= 256:
        raise ValueError('Use a password with 12..256 characters')
    settings.update(username=username, salt=secrets.token_hex(16))
    settings['password_hash'] = password_hash(password, settings['salt'])


def check_password(settings, username, password):
    if not isinstance(password, str) or len(password) > 256:
        return False
    digest = password_hash(password, settings['salt'])
    return hmac.compare_digest(digest, settings['password_hash']) and hmac.compare_digest(str(username).encode(), settings['username'].encode())


def save_settings(settings):
    m.ETC.mkdir(parents=True, exist_ok=True, mode=0o700)
    m.atomic_bytes(SETTINGS, json.dumps(settings, indent=2).encode())


def install(port=None, path=None, username=None, reset=False):
    created, password = not SETTINGS.exists(), None
    settings = read_settings() if not created else {'bind': '0.0.0.0', 'port': ops.free_port(preferred=port),
                                                   'path': valid_path(path or 'bridge-'+secrets.token_urlsafe(12))}
    if port and int(port) != settings['port']:
        settings['port'] = ops.free_port(preferred=port)
    if path:
        settings['path'] = valid_path(path)
    if created or reset:
        password = secrets.token_urlsafe(24) if not reset else getpass.getpass('New panel password (12+ characters): ')
        credentials(settings, username or settings.get('username', 'admin'), password)
    elif username and username != settings['username']:
        settings['username'] = username
        if not re.fullmatch(r'[A-Za-z0-9_-]{3,32}', username):
            raise ValueError('Invalid username')
    certs = m.ETC / 'panel-tls'
    if not (certs / 'server.crt').exists():
        m.run(m.CORE, 'cert', '-dir', str(certs))
    save_settings(settings)
    if reset:
        revoke_sessions()
    m.ssh_transport.write(m.ssh_transport.UNITS / UNIT, f'''[Unit]
Description=Zero Tunnel HTTPS management console
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/poolbridge/panel.py serve
Restart=always
RestartSec=3
KillMode=control-group
UMask=0077
Slice=poolbridge.slice
MemoryHigh=128M
MemoryMax=192M
[Install]
WantedBy=multi-user.target
''', 0o644)
    m.ssh_transport.start(UNIT)
    import panel_tls
    panel_tls.restore_timer()
    info(settings, password)


def info(settings=None, password=None):
    settings = settings or read_settings()
    import panel_tls
    tls_status = panel_tls.status()
    try:
        addresses = [ip for ip, _ in m.discover() if ipaddress.ip_address(ip).is_global]
        host = next((ip for ip in addresses if ':' not in ip), addresses[0] if addresses else 'SERVER_IP')
    except (OSError, ValueError, subprocess.SubprocessError):
        host = 'SERVER_IP'
    host = tls_status.get('ip', host)
    if ':' in host:
        host = '['+host+']'
    print(f"Panel URL: https://{host}:{settings['port']}{settings['path']}")
    print('Panel username:', settings['username'])
    if password:
        print('Panel password (shown once):', password)
    else:
        print('Reset password: sudo poolbridge panel reset')
    print(f"Allow TCP {settings['port']} from your management IP. TLS: {tls_status['kind']}")
    print('IP certificate: sudo poolbridge panel ssl')


def audit(action, state):
    event = {'time': time.time(), 'action': action, 'state': state}
    with LOCK:
        AUDIT.appendleft(event)
    # Fixed action names only; never log request bodies, API keys or credentials.
    try:
        with (m.ETC / 'panel-audit.jsonl').open('a') as stream:
            stream.write(json.dumps(event)+'\n')
        if (m.ETC / 'panel-audit.jsonl').stat().st_size > 1024*1024:
            (m.ETC / 'panel-audit.jsonl').replace(m.ETC / 'panel-audit.previous.jsonl')
    except OSError:
        pass


def public_config(config):
    if not config:
        return None
    import credentials as server_credentials
    return {'api_keys': server_credentials.public(config), **{key: config.get(key) for key in ('role', 'listen', 'ssh_port', 'hedioum_ports', 'hedioum_mimic', 'hedioum_server_name', 'exits', 'mappings')},
            'remotes': [{key: r.get(key) for key in ('id', 'name', 'address', 'endpoint', 'transport', 'backpack', 'reverse', 'hedioum_ports', 'hedioum_mimic', 'hedioum_server_name', 'active_exit_ids')} for r in config.get('remotes', [])]}


def services(config):
    units = [m.SERVICE, UNIT]
    if config and config['role'] == 'foreign':
        units += ['poolbridge-ssh.service'] + [f'poolbridge-backpack-client-{identifier}.service' for identifier in config.get('backpack_links', {})]
        units += ['poolbridge-ssh-key-'+k['id']+'.service' for k in config.get('api_keys', [])]
        import hedioum_transport as hd
        units += [hd.PREFIX+'server-'+hd.exit_key(e['id'])+'.service' for e in config.get('exits', []) if e['id'] in config.get('hedioum_ports', {})]
    if config and config['role'] == 'foreign':
        units += [f"poolbridge-{v['engine']}-client-{identifier}.service" for identifier,v in config.get('reverse_links', {}).items()]
    if config:
        for r in config.get('remotes', []):
            if r.get('transport') in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
                units += [f"poolbridge-{r['transport']}-server-{r['id']}.service"]
            if r.get('transport') in (*m.ssh_transport.SSH_CARRIERS, 'hedioum', 'backpack'):
                units += [f"poolbridge-backpack-server-{r['id']}.service" if r.get('transport') == 'backpack' else f"poolbridge-link-{r['id']}.service"]
                if r.get('transport') == 'hedioum':
                    units += [f"poolbridge-hedioum-link-{r['id']}.service"]
    result = subprocess.run(['systemctl', 'show', '--property=Id,ActiveState,SubState', *units], text=True, capture_output=True, timeout=8)
    statuses = []
    for block in result.stdout.strip().split('\n\n'):
        fields = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        if fields.get('Id'):
            statuses.append({'unit': fields['Id'], 'state': fields.get('ActiveState'), 'detail': fields.get('SubState')})
    return statuses


def settings_action(data):
    settings = read_settings()
    if not check_password(settings, settings['username'], data.get('current_password', '')):
        raise ValueError('Current password is incorrect')
    port = ops.number(data.get('port', settings['port']))
    path = valid_path(data.get('path', settings['path']))
    if port != settings['port']:
        ops.free_port(preferred=port)
    changed_address = port != settings['port'] or path != settings['path']
    settings.update(port=port, path=path)
    credentials(settings, data.get('username', settings['username']), data.get('password') or data['current_password'])
    save_settings(settings)
    revoke_sessions()
    subprocess.run(['systemd-run', '--unit', 'poolbridge-panel-reload-'+secrets.token_hex(4), '--on-active=3s',
                    '/usr/bin/systemctl', 'restart', UNIT], check=True, capture_output=True)
    return {'message': 'Panel settings saved. Sign in again.', 'port': port, 'path': path, 'relogin': True}


def start_job(action, data):
    allowed = {'bulk_paths', 'setup', 'add_remote', 'add_path', 'create_key', 'rename_key', 'revoke_key', 'change_protocol', 'rename_remote', 'remove_remote', 'add_mapping', 'remove_mapping', 'rename_mapping',
               'save_exits', 'hedioum_ports', 'key_info', 'check_remote', 'backpack_info', 'restart', 'repair', 'update', 'uninstall', 'backup', 'restore', 'panel_settings', 'panel_ssl', 'inspect_server', 'quick_add', 'edit_mapping',
               'xui_connect', 'xui_inventory', 'xui_apply', 'xui_remove', 'xui_recover', 'xui_disconnect'}
    if action not in allowed:
        raise ValueError('Unknown action')
    with LOCK:
        if any(job['state'] in ('queued', 'running') for job in JOBS.values()):
            raise ValueError('Another action is running; wait for it to finish')
        identifier = secrets.token_hex(8)
        if len(JOBS) >= 100:
            JOBS.pop(next(iter(JOBS)))
        JOBS[identifier] = {'id': identifier, 'action': action, 'state': 'queued', 'time': time.time(), 'stage': 'queued', 'steps': []}
    def work():
        def report(stage):
            with LOCK:
                job = JOBS[identifier]
                if job['stage'] != stage:
                    job['steps'].append({'stage': stage, 'time': time.time()})
                job['stage'] = stage
        context = ops.PROGRESS.set(report)
        with LOCK:
            JOBS[identifier]['state'] = 'running'
        audit(action, 'started')
        try:
            if action == 'panel_ssl':
                import panel_tls
                result = panel_tls.issue(data)
            else:
                result = settings_action(data) if action == 'panel_settings' else ops.execute(action, data)
            with LOCK:
                JOBS[identifier].update(state='success', stage='complete', finished=time.time(), result=result)
                # Large inventories and share links are transient UI results.
                # Keep only the most recent result for each integration action.
                if action.startswith('xui_'):
                    for old_id, old in JOBS.items():
                        if old_id != identifier and old['action'] == action and old['state'] == 'success':
                            old['result'] = {'message': 'Result expired; refresh the 3x-ui view'}
            audit(action, 'success')
        except Exception as error:
            # Do not reflect subprocess arguments/configuration or credentials.
            message = str(error)[:500] if isinstance(error, (ValueError, RuntimeError)) else 'Action failed. Inspect service logs for details.'
            with LOCK:
                JOBS[identifier].update(state='failed', finished=time.time(), error=message)
            audit(action, 'failed')
        finally:
            ops.PROGRESS.reset(context)
    EXECUTOR.submit(work)
    return identifier


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32
    slots = threading.BoundedSemaphore(24)

    def inventory(self, config):
        # OS queries stay off the HTTP request path. Return the last sample
        # immediately while a single background task refreshes it.
        if not hasattr(self, 'inventory_lock'):
            with LOCK:
                if not hasattr(self, 'inventory_lock'):
                    self.inventory_lock = threading.Lock()
                    self.inventory_pool = ThreadPoolExecutor(max_workers=1)
                    self.inventory_future = None
                    self.inventory_key = None
                    self.inventory_time = 0
                    self.inventory_value = {'services': [], 'addresses': [], 'inventory_at': None}
        key = json.dumps(public_config(config), sort_keys=True)
        def collect():
            return {'services': services(config), 'addresses': [{'ip': ip, 'interface': interface} for ip, interface in m.discover()],
                    'inventory_at': time.time()}
        with self.inventory_lock:
            if self.inventory_future and self.inventory_future.done():
                try:
                    self.inventory_value = self.inventory_future.result()
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
                self.inventory_future = None
            if self.inventory_future is None and (key != self.inventory_key or time.monotonic()-self.inventory_time > 10):
                self.inventory_key, self.inventory_time = key, time.monotonic()
                self.inventory_future = self.inventory_pool.submit(collect)
            return dict(self.inventory_value)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(15)
        if getattr(self, 'tls', None):
            import panel_tls
            # Only replace the context after a complete certificate/key pair has been validated.
            stamp = panel_tls.stamp()
            if stamp != getattr(self, 'tls_stamp', None):
                with LOCK:
                    if stamp != getattr(self, 'tls_stamp', None):
                        try:
                            self.tls = panel_tls.context()
                            self.tls_stamp = stamp
                        except (OSError, ValueError, ssl.SSLError):
                            pass  # Keep the working certificate on failed renewal/deployment.
            connection = self.tls.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        return connection, address

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = 'ZeroTunnel'

    def log_message(self, *args):
        pass

    def reply(self, status, data, content_type='application/json; charset=utf-8', cookie=None, cache='no-store', etag=None):
        body = json.dumps(data, ensure_ascii=False).encode() if content_type.startswith('application/json') else data
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', cache)
        if etag:
            self.send_header('ETag', etag)
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        self.wfile.write(body)

    def route(self):
        path = urlsplit(self.path).path
        base = self.server.settings['path']
        return path[len(base):] if path.startswith(base) else None

    def session(self):
        try:
            cookie = SimpleCookie(self.headers.get('Cookie', ''))
            identifier = cookie['pb_session'].value
        except (KeyError, ValueError):
            return None
        with LOCK:
            session = SESSIONS.get(identifier)
            if not session:
                session = read_remembered(self.server.settings).get(hashlib.sha256(identifier.encode()).hexdigest())
            if session and session.get('auth') == auth_stamp(self.server.settings) and session['expires'] > time.time() and (session.get('remember') or session['last'] > time.time()-1800):
                session['last'] = time.time()
                return session
            SESSIONS.pop(identifier, None)
        return None

    def do_GET(self):
        try:
            route = self.route()
            if route is None:
                return self.reply(404, {'error': 'Not found'})
            assets = {'': ('index.html', 'text/html; charset=utf-8'), 'app.js': ('app.js', 'text/javascript; charset=utf-8'),
                      'console-ui.js': ('console-ui.js', 'text/javascript; charset=utf-8'),
                      'xui-ui.js': ('xui-ui.js', 'text/javascript; charset=utf-8'),
                      'role-console.css': ('role-console.css', 'text/css; charset=utf-8'),
                      'style.css': ('style.css', 'text/css; charset=utf-8'),
                      'fonts/Vazir-Variable.woff2': ('fonts/Vazir-Variable.woff2', 'font/woff2')}
            if route in assets:
                filename, mime = assets[route]
                body = (WEB / filename).read_bytes()
                etag = '"'+hashlib.sha256(body).hexdigest()+'"' if route else None
                cache = 'public, max-age=31536000, immutable' if route.startswith('fonts/') else 'public, max-age=3600' if route else 'no-store'
                if etag and self.headers.get('If-None-Match') == etag:
                    return self.reply(304, b'', mime, cache=cache, etag=etag)
                return self.reply(200, body, mime, cache=cache, etag=etag)
            demo = getattr(self.server, 'demo', False)
            session = self.session()
            if not demo and not session:
                return self.reply(401, {'error': 'Sign in required'})
            if route == 'api/state':
                if demo:
                    if self.server.demo_role == 'login':
                        return self.reply(401, {'error': 'Sign in required'})
                    return self.reply(200, demo_state(self.server.demo_role))
                config = m.load() if m.CONFIG.exists() else None
                with LOCK:
                    audit_items = list(AUDIT)[:30]
                    jobs = [{key: job.get(key) for key in ('id', 'action', 'state', 'time', 'error')} for job in JOBS.values()][-20:]
                return self.reply(200, {'config': public_config(config), 'xui': __import__('xui').public() if config and config.get('role') == 'iran' else None, 'metrics': self.server.monitor.snapshot(history=urlsplit(self.path).query != 'history=0'),
                    **self.server.inventory(config),
                    'protocols': ops.CATALOG, 'csrf': session['csrf'], 'username': self.server.settings['username'],
                    'panel': {**{key: self.server.settings[key] for key in ('port', 'path')}, 'tls': __import__('panel_tls').status()}, 'version': (m.SOURCE/'VERSION').read_text().strip(),
                    'hostname': socket.gethostname(), 'audit': audit_items, 'jobs': jobs, 'time': time.time()})
            if route == 'api/history':
                try:
                    seconds = int(parse_qs(urlsplit(self.path).query).get('seconds', ['900'])[0])
                    if seconds not in (900, 3600, 21600, 86400):
                        raise ValueError('Invalid monitoring window')
                except (ValueError, TypeError):
                    return self.reply(400, {'error': 'Choose a supported monitoring window'})
                if demo:
                    rows = demo_state(self.server.demo_role)['metrics']['history']
                    rows = [dict(row, time=time.time()-seconds+(index/(len(rows)-1))*seconds) for index, row in enumerate(rows)]
                else:
                    rows = self.server.monitor.history_window(seconds)
                return self.reply(200, {'history': rows, 'window': seconds, 'time': time.time()})
            if route.startswith('api/jobs/'):
                with LOCK:
                    job = JOBS.get(route.rsplit('/', 1)[1])
                    return self.reply(200 if job else 404, job or {'error': 'Job not found'})
            if route == 'api/logs':
                if demo:
                    return self.reply(200, {'text': 'Preview mode · no server logs'})
                result = subprocess.run(['journalctl', '-u', 'poolbridge', '-u', 'poolbridge-ssh', '-u', 'poolbridge-link-*',
                                         '-u', 'poolbridge-backpack-*', '-u', 'poolbridge-rathole-*', '-u', 'poolbridge-frp-*', '-u', 'poolbridge-chisel-*', '-u', 'poolbridge-hedioum-*', '-u', 'poolbridge-update-*', '-n', '120', '--no-pager', '-o', 'short-iso'],
                                        capture_output=True, text=True, timeout=10)
                return self.reply(200, {'text': result.stdout[-60000:]})
            if route == 'api/xray':
                if demo:
                    return self.reply(200, {'text': '{"outbounds": []}'})
                output = io.StringIO()
                with redirect_stdout(output):
                    m.xray(m.load())
                return self.reply(200, {'text': output.getvalue()})
            return self.reply(404, {'error': 'Not found'})
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            self.reply(500, {'error': 'Unable to read server state'})

    def do_POST(self):
        try:
            route = self.route()
            if route is None:
                return self.reply(404, {'error': 'Not found'})
            if getattr(self.server, 'demo', False):
                return self.reply(403, {'error': 'Preview is read-only'})
            origin = self.headers.get('Origin')
            if origin != 'https://' + self.headers.get('Host', ''):
                return self.reply(403, {'error': 'Origin check failed'})
            if self.headers.get('Content-Type', '').split(';')[0] != 'application/json' or self.headers.get('Transfer-Encoding'):
                return self.reply(415, {'error': 'Use application/json'})
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 65536:
                return self.reply(413, {'error': 'Invalid request size'})
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError('Expected an object')
            if route == 'api/login':
                return self.login(data)
            session = self.session()
            if not session:
                return self.reply(401, {'error': 'Sign in required'})
            if not hmac.compare_digest(self.headers.get('X-CSRF-Token', ''), session['csrf']):
                return self.reply(403, {'error': 'CSRF check failed'})
            if route == 'api/logout':
                revoke_sessions()
                return self.reply(200, {'message': 'Signed out'}, cookie=f"pb_session=; Path={self.server.settings['path']}; Max-Age=0; Secure; HttpOnly; SameSite=Strict")
            if route == 'api/action':
                return self.reply(202, {'id': start_job(data['action'], data.get('data', {}))})
            self.reply(404, {'error': 'Not found'})
        except (ValueError, KeyError, TypeError):
            self.reply(400, {'error': 'Invalid request or another action is running'})
        except (OSError, subprocess.SubprocessError):
            self.reply(500, {'error': 'Request failed'})

    def login(self, data):
        now, ip = time.time(), self.client_address[0]
        with LOCK:
            for key in list(ATTEMPTS):
                ATTEMPTS[key] = [stamp for stamp in ATTEMPTS[key] if stamp > now-60]
                if not ATTEMPTS[key]:
                    del ATTEMPTS[key]
            if len(ATTEMPTS.get(ip, [])) >= 5 or len(ATTEMPTS) >= 1000:
                return self.reply(429, {'error': 'Too many attempts. Try again in one minute.'})
            ATTEMPTS.setdefault(ip, []).append(now)
        if not check_password(self.server.settings, data.get('username', ''), data.get('password', '')):
            audit('login', 'failed')
            return self.reply(401, {'error': 'Username or password is incorrect'})
        remember = data.get('remember') is True
        identifier, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        lifetime = REMEMBER_SECONDS if remember else 8*3600
        with LOCK:
            ATTEMPTS.pop(ip, None)
            for key in list(SESSIONS):
                if SESSIONS[key]['expires'] < now:
                    del SESSIONS[key]
            if len(SESSIONS) >= 256:
                SESSIONS.pop(next(iter(SESSIONS)))
            session = {'csrf': csrf, 'expires': now+lifetime, 'last': now, 'remember': remember, 'auth': auth_stamp(self.server.settings)}
            if remember:
                saved = read_remembered(self.server.settings)
                if len(saved) >= 64:
                    saved.pop(min(saved, key=lambda key: saved[key]['expires']))
                saved[hashlib.sha256(identifier.encode()).hexdigest()] = session
                save_remembered(saved)
            else:
                SESSIONS[identifier] = session
        audit('login', 'success')
        cookie = f"pb_session={identifier}; Path={self.server.settings['path']}; Secure; HttpOnly; SameSite=Strict"
        if remember:
            cookie += f'; Max-Age={lifetime}'
        self.reply(200, {'csrf': csrf}, cookie=cookie)


def demo_state(role="iran"):
    # Explicit preview data; never used as production telemetry.
    import math
    now = time.time()
    history = [{'time': now-(59-i)*5, 'cpu': 18+math.sin(i/7)*5, 'memory_used': 1.2e9, 'memory_total': 4e9,
                'rx_bps': (55+math.sin(i/5)*18)*1e6, 'tx_bps': (35+math.cos(i/7)*12)*1e6,
                'uptime': 126430, 'load': 0.6, 'loads': [0.6, 0.5, 0.4], 'cpu_count': 2,
                'memory_available': 2.8e9, 'swap_total': 0, 'swap_used': 0, 'memory_pressure': 0.12, 'io_pressure': 0.03,
                'managed_memory': (170+math.sin(i/9)*12)*1e6, 'managed_limit': 442e6,
                'network_errors': 0, 'network_drops': 2, 'disk_used': 12e9, 'disk_total': 80e9} for i in range(60)]
    remotes = [{'id': char*12, 'name': 'سرور اروپا', 'endpoint': '192.0.2.10:9444', 'transport': kind,
                'reverse': {'callback': '192.0.2.1:'+str(50330+i)}}
               for i, (char, kind) in enumerate(zip('abc', ('ssh', 'rathole', 'frp')))]
    result = {'demo': True, 'config': {'role': 'iran', 'remotes': remotes, 'mappings': [
        {'name': 'مسیر '+str(i+1), 'listen': '127.0.0.1:'+str(10801+i), 'remote_id': r['id'], 'exit_id': 'one'}
        for i,r in enumerate(remotes)]},
        'metrics': {'budget': {'current': 186000000, 'limit': 442000000}, 'history': history,
                    'remotes': {r['id']: {'online': True, 'checked_at': now, 'latency_ms': 68+i*11,
                    'active_connections': 15, 'exits': [{'id': 'one', 'name': 'خروجی اصلی', 'ip': '192.0.2.20'}]}
                    for i,r in enumerate(remotes)}},
        'services': [{'unit': 'poolbridge.service', 'state': 'active'}], 'protocols': ops.CATALOG, 'addresses': [],
        'version': '0.13.0', 'hostname': 'iran-gateway-01', 'username': 'admin', 'panel': {'port': 47831, 'path': '/preview/', 'tls': {'kind': 'self-signed', 'renewal': None}},
        'audit': [], 'jobs': [], 'time': now, 'csrf': ''}
    if role == 'foreign':
        result['config'] = {'role': 'foreign', 'ssh_port': 9444, 'exits': [
            {'id': 'exit-'+str(i), 'name': 'خروجی '+str(i+1), 'ip': '192.0.2.'+str(20+i)} for i in range(3)], 'api_keys': [
            {'id': 'c'*12, 'name': 'ایران · اصلی', 'ssh_port': 48291, 'created': int(now)-86400, 'last_four': 'Ab12'},
            {'id': 'd'*12, 'name': 'ایران · پشتیبان', 'ssh_port': 53291, 'created': int(now)-3600, 'last_four': 'Cd34'}]}
        result['hostname'] = 'foreign-egress-01'
        result['metrics']['remotes'] = {'local': {'online': True, 'latency_ms': 1.4, 'checked_at': now,
            'active_connections': 15, 'total_connections': 932, 'bytes_upload': 2.5e9, 'bytes_download': 8.6e9}}
    else:
        for index, value in enumerate(result['metrics']['remotes'].values()):
            value['control_tcp'] = {'ok': index != 2, 'ms': 22+index*4 if index != 2 else None}
            value['ping'] = {'method': 'ICMP', 'rtt_ms': 42.357+index*11, 'loss_percent': 0, 'checked_at': now, 'samples': 3}
            value['exits'] = [{'id': 'one', 'name': 'خروجی اصلی', 'ip': '192.0.2.20'}, {'id': 'two', 'name': 'خروجی دوم', 'ip': '192.0.2.21'}]
    result['addresses'] = [{'ip': '192.0.2.1' if role != 'foreign' else '192.0.2.20', 'interface': 'eth0'}]
    result['metrics']['latest'] = history[-1]
    result['metrics']['checks'] = {key: [{'time': now-(29-i)*30, 'online': i != 8, 'latency_ms': 68+i/2}
        for i in range(30)] for key in result['metrics']['remotes']}
    return result



def serve(demo=False, port=8765, demo_role="iran"):
    settings = {'path': '/preview/', 'port': port, 'bind': '127.0.0.1'} if demo else read_settings()
    server = Server((settings['bind'], settings['port']), Handler)
    server.settings, server.demo, server.demo_role = settings, demo, demo_role
    if not demo:
        import panel_tls
        server.tls = panel_tls.context()
        server.tls_stamp = panel_tls.stamp()
        server.monitor = Monitor(m.ETC)
        server.monitor.start()
    print(f"Zero Tunnel console listening on {settings['bind']}:{settings['port']}{settings['path']}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', nargs='?', default='info', choices=['install', 'setup', 'reset', 'info', 'serve', 'demo', 'disable', 'ssl', 'tls-deploy', 'tls-renew'])
    parser.add_argument('--port', type=int)
    parser.add_argument('--path')
    parser.add_argument('--username')
    parser.add_argument('--demo-role', choices=['iran', 'foreign', 'login'], default='iran')
    args = parser.parse_args()
    if args.command in ('install', 'setup', 'reset'):
        install(args.port, args.path, args.username, args.command == 'reset')
    elif args.command == 'info':
        info()
    elif args.command in ('serve', 'demo'):
        serve(args.command == 'demo', args.port or 8765, args.demo_role)
    elif args.command == 'disable':
        m.run('systemctl', 'disable', '--now', UNIT)
    elif args.command in ('ssl', 'tls-deploy', 'tls-renew'):
        import panel_tls
        if args.command == 'ssl':
            panel_tls.menu()
        elif args.command == 'tls-deploy':
            panel_tls.deploy()
        else:
            panel_tls.renew()


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print('Panel error:', error, file=sys.stderr)
        sys.exit(1)
