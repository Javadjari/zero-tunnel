"""Shared, non-interactive management actions for CLI and web console."""
import contextlib
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import time
import ssl
from contextvars import ContextVar

PROGRESS = ContextVar('management_progress', default=None)


def progress(stage):
    callback = PROGRESS.get()
    if callback:
        callback(stage)

CATALOG = [
    {'id': 'frp-tcp', 'name': 'FRP TCP', 'recommended': False, 'network': 'TCP / TLS', 'description': 'جریان‌های مستقل TLS روی TCP'},
    {'id': 'frp-ws', 'name': 'FRP WebSocket', 'recommended': False, 'network': 'TCP / WS + TLS', 'description': 'WebSocket معکوس با TLS تأییدشده'},
    {'id': 'chisel', 'name': 'Chisel WSS', 'recommended': False, 'network': 'TCP / WSS + SSH', 'description': 'موتور مستقل معکوس با WebSocket امن'},
    {'id': 'frp-quic', 'name': 'FRP QUIC', 'recommended': False, 'network': 'UDP / QUIC', 'description': 'QUIC معکوس؛ نیازمند دسترسی UDP'},
    {'id': 'frp-kcp', 'name': 'FRP KCP', 'recommended': False, 'network': 'UDP / KCP + TLS', 'description': 'KCP معکوس؛ نیازمند دسترسی UDP'},

    {'id': 'rathole', 'name': 'Rathole', 'recommended': False, 'network': 'TCP / Noise', 'description': 'تونل معکوس مستقل با Noise و هویت پین‌شده؛ تنظیم خودکار دو سمت از ایران'},
    {'id': 'frp', 'name': 'FRP', 'recommended': False, 'network': 'TCP / TLS / Mux', 'description': 'تونل معکوس مستقل با TLS تأییدشده و یک pool کوچک؛ بدون پنل یا مانیتورینگ اضافه'},
    {'id': 'backpack', 'name': 'BackPack', 'recommended': False, 'network': 'TCP / TCPMux', 'description': 'موتور مستقل reverse با TCP یا TCPMux؛ مدیریت دو سمت از ایران و TLS پین‌شده روی داده'},
    {'id': 'ssh', 'name': 'SSH', 'recommended': True, 'network': 'TCP / SSHv2', 'description': 'اتصال استاندارد SSH با TLS پین‌شده؛ سبک و دارای اتصال مجدد خودکار'},
    {'id': 'ssh-async', 'name': 'AsyncSSH', 'recommended': False, 'network': 'TCP / SSHv2', 'description': 'کلاینت مستقل پایتون با انتقال غیرهمزمان؛ ایران به خارج، همان پورت کنترل و کلید، بدون نیاز به UDP'},
    {'id': 'ssh-paramiko', 'name': 'Paramiko SSH', 'recommended': False, 'network': 'TCP / SSHv2', 'description': 'کلاینت مستقل SSHv2 با کانال‌های TCP؛ ایران به خارج، همان پورت کنترل و کلید، بدون نیاز به UDP'},
    {'id': 'hedioum', 'name': 'Hedioum · Mimic Pool', 'recommended': False, 'network': 'TCP / TLS or SSH mimic', 'description': 'موتور کم‌مصرف هدیوم با TLS یا SSH mimic و چند جریان روی اتصال مشترک'}]



@contextlib.contextmanager
def locked():
    import manager as m
    m.ETC.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (m.ETC / 'management.lock').open('a') as stream:
        try:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:
            pass
        except BlockingIOError:
            raise ValueError('Another management action is running; try again shortly')
        yield


def number(value):
    value = int(value)
    if not 1024 <= value <= 65535:
        raise ValueError('Port must be 1024..65535')
    return value


def label(value):
    value = str(value).strip()
    if not value or len(value) > 80 or any(ord(c) < 32 for c in value):
        raise ValueError('Use a name of 1..80 printable characters')
    return value


def free_port(protocol='tcp', preferred=None):
    kind = socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM
    candidates = ([number(preferred)] if preferred else []) + [43000 + secrets.randbelow(16000) for _ in range(100)]
    for port in candidates:
        try:
            with socket.socket(socket.AF_INET, kind) as sock:
                if protocol == 'tcp':
                    # Match Go's listener semantics: TIME_WAIT is reusable and
                    # must not be mistaken for a running listener after a switch.
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(('0.0.0.0', port))
                return port
        except OSError:
            if preferred:
                raise ValueError(f'{protocol.upper()} port {preferred} is occupied')
    raise ValueError('No free port found')


def secret_info(config):
    import manager as m
    addresses = [e['ip'] for e in config.get('exits', []) if ipaddress.ip_address(e['ip']).is_global]
    return {'ips': addresses, 'ssh_port': config.get('ssh_port'), 'api_key': config.get('token'),
            'hedioum_ports': config.get('hedioum_ports', {})}


def socks_port(config, value, ignore=None, reserved=()):
    port = number(value)
    used = {int(item['listen'].rsplit(':', 1)[1]) for item in config.get('mappings', []) if item['listen'] != ignore}
    if port in used or port in reserved:
        raise ValueError(f'SOCKS port {port} is already assigned; choose another port')
    if ignore is None or port != int(ignore.rsplit(':', 1)[1]):
        free_port(preferred=port)
    return port


def inspect_server(config, data):
    import manager as m
    if config['role'] != 'iran':
        raise ValueError('Quick setup is available on Iran only')
    address, token = server_credentials(config, data)
    remote = m.ssh_transport.connect(address, token, secrets.token_hex(6), 'ssh')
    try:
        info = m.inventory(remote)
        return {'exits': info['exits'], 'message': 'Server authenticated; choose protocols and SOCKS ports'}
    finally:
        m.ssh_transport.remove(remote['id'])


def server_credentials(config, data):
    if data.get('id'):
        remote = next((r for r in config['remotes'] if r['id'] == data['id']), None)
        if not remote or not remote.get('endpoint'):
            raise ValueError('Select a current SSH-managed foreign server')
        return remote['endpoint'], remote['token']
    return data['address'], data['token']


def quick_add(config, data):
    """Prepare every carrier, then commit once. Never expose a partly saved batch."""
    import manager as m
    if config['role'] != 'iran':
        raise ValueError('Quick setup is available on Iran only')
    paths = data.get('paths')
    if not isinstance(paths, list) or not 1 <= len(paths) <= len(CATALOG) or len(config['remotes'])+len(paths) > 64:
        raise ValueError('Choose at least one supported protocol path')
    name = label(data['name'])
    address, token = server_credentials(config, data)
    planned, ports, protocols, callbacks = [], set(), set(), set()
    for item in paths:
        protocol = item['protocol']
        if protocol not in {p['id'] for p in CATALOG} or protocol in protocols:
            raise ValueError('Choose each supported protocol at most once')
        protocols.add(protocol)
        port = socks_port(config, item['port'], reserved=ports)
        ports.add(port)
        path = {'protocol': protocol, 'port': port, 'exit_id': str(item['exit_id']),
                'name': label(item.get('name') or name[:77-len(protocol)]+' / '+protocol)}
        if protocol in ('backpack', 'rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
            import backpack_transport as bp
            callback_value = item.get('callback')
            if not isinstance(callback_value, str) or not callback_value.strip():
                raise ValueError(f'{protocol}: enter the reachable Iran IP and callback port')
            callback = bp.callback(callback_value, config.get('allow_private', False))
            _, callback_port = m.ssh_transport.endpoint(callback)
            if callback_port in callbacks:
                raise ValueError('Each reverse protocol needs a different TCP callback port')
            free_port(preferred=callback_port)
            if protocol in ('frp-quic', 'frp-kcp'): free_port('udp', preferred=callback_port)
            callbacks.add(callback_port)
            path['callback'] = callback
            if protocol == 'backpack':
                path['mode'] = bp.mode(item.get('mode', 'tcpmux'))
        planned.append(path)
    if ports & callbacks:
        raise ValueError('A SOCKS port cannot also be a reverse callback port')
    candidate, created, rows = copy.deepcopy(config), [], []
    try:
        for path in planned:
            progress('connect')
            protocol = path['protocol']
            options = {'callback': path['callback']} if 'callback' in path else None
            remote = m.ssh_transport.connect(address, token, secrets.token_hex(6), protocol,
                        backpack={**options, 'mode': path['mode']} if protocol == 'backpack' else None,
                        reverse=options if protocol in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp') else None)
            created.append(remote['id'])
            progress('verify')
            info = m.inventory(remote)
            exit_ = next((e for e in info['exits'] if e['id'] == path['exit_id']), None)
            if not exit_:
                raise ValueError('Selected foreign exit is no longer available; refresh server information')
            if protocol == 'hedioum' and exit_['id'] not in remote.get('socks_exits', {}):
                raise ValueError('Hedioum exit is unavailable; synchronize the foreign server first')
            remote['name'] = path['name']
            candidate['remotes'].append(remote)
            listen = '127.0.0.1:'+str(path['port'])
            candidate['mappings'].append({'name': path['name'], 'listen': listen, 'remote_id': remote['id'], 'exit_id': exit_['id']})
            rows.append({'name': path['name'], 'protocol': protocol, 'listen': listen, 'exit_ip': exit_['ip'],
                         'exit_name': exit_['name'], 'remote_id': remote['id']})
        progress('save')
        m.save(candidate)
    except BaseException:
        failed_cleanup = False
        for identifier in reversed(created):
            try:
                m.ssh_transport.remove(identifier)
            except Exception:
                failed_cleanup = True
        if failed_cleanup:
            raise RuntimeError('Quick setup failed; previous configuration retained, but some new carrier cleanup failed. Inspect managed service logs.') from None
        raise
    return {'message': 'All selected protocol paths and SOCKS ports are ready', 'paths': rows}


def enroll(config, address, token, name, protocol='ssh', backpack=None, reverse=None):
    import manager as m
    if config['role'] != 'iran' or len(config['remotes']) >= 64:
        raise ValueError('Only Iran servers can add up to 64 foreign connections')
    if protocol not in [p['id'] for p in CATALOG]:
        raise ValueError('Select a supported protocol')
    name = label(name)
    remote = m.ssh_transport.connect(address, token, secrets.token_hex(6), protocol, backpack=backpack, reverse=reverse)
    try:
        info = m.inventory(remote)
        remote['name'] = name
        config['remotes'].append(remote)
        m.save(config)
        return {'message': 'Foreign server connected', 'exits': info['exits']}
    except BaseException:
        m.ssh_transport.remove(remote['id'])
        raise


def execute(action, data):
    import manager as m
    with locked():
        progress('validate')
        config = m.load() if m.CONFIG.exists() else None
        if action in {'xui_connect', 'xui_inventory', 'xui_apply', 'xui_remove', 'xui_recover', 'xui_disconnect'}:
            import xui
            return xui.execute(action, config, data)
        if action == 'setup':
            if config:
                raise ValueError('Server is already configured')
            role = data.get('role')
            if role == 'iran':
                config = {'role': role, 'remotes': [], 'mappings': []}
                m.save(config)
            elif role == 'foreign':
                assigned = dict(m.discover())
                exits = []
                for item in data.get('exits', []):
                    ip = str(ipaddress.ip_address(item['ip']))
                    if ip not in assigned:
                        raise ValueError('Exit IP must be assigned to a network interface')
                    exits.append({'id': secrets.token_hex(6), 'ip': ip, 'name': label(item['name'])})
                if not exits:
                    raise ValueError('Select at least one assigned exit')
                if not (m.ETC / 'server.crt').exists():
                    m.run(m.CORE, 'cert', '-dir', str(m.ETC))
                backend = free_port(preferred=data.get('tls_port'))
                config = {'role': role, 'listen': f'127.0.0.1:{backend}', 'exits': exits,
                          'token': secrets.token_urlsafe(15), 'cert': str(m.ETC/'server.crt'),
                          'key': str(m.ETC/'server.key'), 'ssh_port': free_port(preferred=data.get('ssh_port'))}
                m.save(config)
                try:
                    m.ssh_transport.server(config)
                except BaseException:
                    m.CONFIG.unlink(missing_ok=True)
                    subprocess.run(['systemctl', 'disable', '--now', m.SERVICE], check=False)
                    raise
            else:
                raise ValueError('Choose Iran or foreign')
            return {'message': 'Server role configured'}
        if not config:
            raise ValueError('Configure the server role first')
        iran_actions = {'add_remote', 'add_path', 'inspect_server', 'quick_add', 'change_protocol', 'rename_remote',
                        'remove_remote', 'add_mapping', 'remove_mapping', 'rename_mapping', 'edit_mapping', 'check_remote', 'backpack_info'}
        if action in iran_actions and config['role'] != 'iran':
            raise ValueError('This action is available on the Iran gateway only')
        if action == 'bulk_paths':
            if config['role'] != 'iran': raise ValueError('Iran gateway required')
            operation, targets = data.get('operation'), data.get('targets')
            if not isinstance(targets, list) or not 1 <= len(targets) <= 64 or any(not isinstance(v, str) for v in targets) or len(set(targets)) != len(targets):
                raise ValueError('Select 1..64 distinct entries')
            if operation not in ('check', 'remove_remote', 'remove_mapping'):
                raise ValueError('Unknown bulk operation')
            rows = config['mappings'] if operation == 'remove_mapping' else config['remotes']
            key = 'listen' if operation == 'remove_mapping' else 'id'
            selected = [row for row in rows if row[key] in targets]
            if len(selected) != len(targets): raise ValueError('Selection changed; refresh the page')
            results = []
            if operation == 'check':
                if len(selected) > 16: raise ValueError('Select up to 16 paths per diagnostic run')
                progress('verify')
                from concurrent.futures import ThreadPoolExecutor
                from latency import route_test
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results = list(pool.map(route_test, selected))
            else:
                progress('save')
                if operation == 'remove_remote':
                    config['remotes'] = [r for r in rows if r['id'] not in targets]
                    config['mappings'] = [r for r in config['mappings'] if r['remote_id'] not in targets]
                else:
                    config['mappings'] = [r for r in rows if r['listen'] not in targets]
                m.save(config)
                for row in selected:
                    try:
                        if operation == 'remove_remote' and row.get('endpoint'): m.ssh_transport.remove(row['id'])
                        results.append({'name': row['name'], 'ok': True})
                    except Exception:
                        results.append({'name': row['name'], 'ok': False, 'error': 'Configuration removed; service cleanup needs repair'})
            return {'message': 'Group operation completed', 'results': results, 'degraded': any(not r['ok'] for r in results)}
        if action == 'inspect_server':
            return inspect_server(config, data)
        if action == 'quick_add':
            return quick_add(config, data)
        if action in ('create_key', 'rename_key', 'revoke_key'):
            import credentials
            if config['role'] != 'foreign':
                raise ValueError('Manage API keys on the foreign server')
            previous = copy.deepcopy(config)
            keys = config.setdefault('api_keys', [])
            if action == 'create_key':
                if len(keys) >= 8:
                    raise ValueError('At most eight additional API keys are supported')
                key = {'id': secrets.token_hex(6), 'name': label(data['name']),
                       'token': secrets.token_urlsafe(15), 'created': int(time.time()),
                       'ssh_port': free_port()}
                keys.append(key)
            else:
                key = credentials.entry(config, data['id'])
                if action == 'rename_key':
                    key['name'] = label(data['name'])
                else:
                    keys.remove(key)
                    config['backpack_links'] = {i: v for i, v in config.get('backpack_links', {}).items()
                                                if v.get('credential_id') != key['id']}
                    config['reverse_links'] = {i: v for i, v in config.get('reverse_links', {}).items()
                                               if v.get('credential_id') != key['id']}
            try:
                m.save(config)
                if action == 'create_key':
                    m.ssh_transport.server(credentials.view(config, key['id']))
                elif action == 'revoke_key':
                    credentials.stop_listener(key['id'])
                    import hedioum_transport as hd
                    import backpack_transport as bp
                    hd.server(config)
                    for identifier, value in previous.get('backpack_links', {}).items():
                        if value.get('credential_id') == key['id']:
                            bp.stop('client', identifier)
                    import reverse_transport as rt
                    for identifier, value in previous.get('reverse_links', {}).items():
                        if value.get('credential_id') == key['id']:
                            rt.stop(value['engine'], 'client', identifier)
            except BaseException:
                m.save(previous)
                if action == 'create_key':
                    try: credentials.stop_listener(key['id'])
                    except (OSError, subprocess.SubprocessError): pass
                else:
                    m.ssh_transport.restore(previous)
                raise
            if action == 'create_key':
                return {'message': 'Key created. Allow its TCP control port from the Iran server.',
                        'id': key['id'], 'name': key['name'], 'api_key': key['token'], 'ssh_port': key['ssh_port']}
            return {'message': 'Key revoked and its managed connections stopped' if action == 'revoke_key' else 'Key name saved'}
        if action == 'add_remote':
            return enroll(config, data['address'], data['token'], data['name'], data.get('protocol', 'ssh'), data.get('backpack'), data.get('reverse'))
        if action == 'add_path':
            if config['role'] != 'iran': raise ValueError('Add transport paths on Iran')
            remote = next(r for r in config['remotes'] if r['id'] == data['id'])
            if not remote.get('endpoint'): raise ValueError('Re-enroll legacy connections first')
            return enroll(config, remote['endpoint'], remote['token'], data.get('name', remote['name']),
                          data['protocol'], data.get('backpack'), data.get('reverse'))
        if action == 'backpack_info':
            if config['role'] != 'iran':
                raise ValueError('Inspect BackPack from the Iran panel')
            remote = next(r for r in config['remotes'] if r['id'] == data['id'])
            if remote.get('transport') != 'backpack':
                raise ValueError('Choose a BackPack connection')
            progress('verify')
            folder = m.ssh_transport.ETC/'ssh'/remote['id']
            return m.ssh_transport.control_call(folder/'client.conf', {'action': 'backpack_status', 'id': remote['id']}, timeout=20)
        if action == 'check_remote':
            if config['role'] != 'iran':
                raise ValueError('Check a registered connection on Iran')
            remote = next(r for r in config['remotes'] if r['id'] == data['id'])
            progress('verify')
            info = m.inventory(dict(remote, timeout=20))
            return {'message': 'No mapped Hedioum exits; control API responded.' if info.get('native_check') == 'idle' else 'Authenticated transport check passed. This is not a bandwidth test.'}
        if action == 'change_protocol':
            remote = next(r for r in config['remotes'] if r['id'] == data['id'])
            protocol = data['protocol']
            if protocol not in [p['id'] for p in CATALOG] or not remote.get('endpoint'):
                raise ValueError('Re-enroll legacy TLS connections with main IP and API key')
            if protocol in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp') and remote.get('transport') == protocol:
                import reverse_transport as rt
                value = data.get('reverse') or remote['reverse']
                settings = {'callback': rt.bp.callback(value['callback'], config.get('allow_private', False))}
                if settings == remote['reverse']:
                    rt.link(remote)
                    rt.sync_foreign(remote)
                    return {'message': 'Native path checked and synchronized; all SOCKS ports preserved'}
            if protocol == 'backpack' and remote.get('transport') == 'backpack':
                import backpack_transport as bp
                value = data.get('backpack') or remote['backpack']
                settings = {'callback': bp.callback(value['callback'], config.get('allow_private', False)), 'mode': bp.mode(value['mode'])}
                if settings['callback'] == remote['backpack']['callback']:
                    # The live listener owns this port. Reconfigure the same
                    # isolated pair transactionally instead of racing a second bind.
                    replacement = dict(remote, backpack=settings)
                    try:
                        progress('services')
                        bp.link(replacement)
                        bp.sync_foreign(replacement)
                        config['remotes'][config['remotes'].index(remote)] = replacement
                        m.save(config)
                    except BaseException:
                        try:
                            bp.link(remote)
                            bp.sync_foreign(remote)
                        except Exception:
                            raise RuntimeError('BackPack reconfiguration failed and recovery is incomplete; inspect managed service logs') from None
                        raise
                    return {'message': 'BackPack mode changed on both servers; local ports preserved'}
            progress('connect')
            replacement = m.ssh_transport.connect(remote['endpoint'], remote['token'], secrets.token_hex(6), protocol, backpack=data.get('backpack'), reverse=data.get('reverse'))
            try:
                progress('verify')
                m.inventory(replacement)
                replacement['name'] = remote['name']
                config['remotes'][config['remotes'].index(remote)] = replacement
                for mapping in config['mappings']:
                    if mapping['remote_id'] == remote['id']:
                        mapping['remote_id'] = replacement['id']
                progress('save')
                m.save(config)
            except BaseException:
                m.ssh_transport.remove(replacement['id'])
                raise
            m.ssh_transport.remove(remote['id'])
            return {'message': 'Transport changed; local SOCKS ports preserved'}
        if action in ('rename_remote', 'remove_remote'):
            remote = next(r for r in config['remotes'] if r['id'] == data['id'])
            if action == 'rename_remote':
                remote['name'] = label(data['name'])
            else:
                config['remotes'].remove(remote)
                config['mappings'] = [item for item in config['mappings'] if item['remote_id'] != remote['id']]
            m.save(config)
            if action == 'remove_remote' and remote.get('transport') in m.ssh_transport.MANAGED_CARRIERS:
                m.ssh_transport.remove(remote['id'])
        elif action == 'add_mapping':
            local_port = socks_port(config, data['port'])
            remote = next(r for r in config['remotes'] if r['id'] == data['remote_id'])
            exits = m.inventory(remote)['exits']
            if not any(e['id'] == data['exit_id'] for e in exits):
                raise ValueError('Exit no longer exists on foreign server')
            if remote.get('transport') == 'hedioum' and data['exit_id'] not in remote.get('socks_exits', {}):
                raise ValueError('Reselect Hedioum for this foreign server to synchronize the new exit first')
            config['mappings'].append({'name': label(data['name']), 'listen': f"127.0.0.1:{local_port}",
                                       'remote_id': remote['id'], 'exit_id': data['exit_id']})
            m.save(config)
        elif action in ('remove_mapping', 'rename_mapping', 'edit_mapping'):
            mapping = next(item for item in config['mappings'] if item['listen'] == data['listen'])
            if action == 'remove_mapping':
                config['mappings'].remove(mapping)
            else:
                mapping['name'] = label(data['name'])
                if action == 'edit_mapping':
                    mapping['listen'] = '127.0.0.1:'+str(socks_port(config, data['port'], ignore=data['listen']))
            m.save(config)
        elif action == 'save_exits':
            if config['role'] != 'foreign':
                raise ValueError('Run on foreign server')
            assigned, previous = dict(m.discover()), {e['ip']: e for e in config['exits']}
            result = []
            for item in data['exits']:
                ip = str(ipaddress.ip_address(item['ip']))
                if ip not in assigned:
                    raise ValueError('Exit IP must be assigned on this server')
                result.append({'id': previous.get(ip, {}).get('id', secrets.token_hex(6)), 'ip': ip, 'name': label(item['name'])})
            config['exits'] = result
            m.save(config)
        elif action == 'key_info':
            if config['role'] != 'foreign':
                raise ValueError('Run on foreign server')
            if len(config['token']) != 20 or not config.get('ssh_port'):
                previous = copy.deepcopy(config)
                if len(config['token']) != 20:
                    config.setdefault('legacy_tokens', []).append(config['token'])
                    config['token'] = secrets.token_urlsafe(15)
                config.setdefault('ssh_port', free_port())
                try:
                    m.save(config)
                    m.ssh_transport.server(config)
                except BaseException:
                    m.save(previous)
                    raise
            if data.get('id'):
                import credentials
                return secret_info(credentials.view(config, data['id']))
            return secret_info(config)
        elif action == 'hedioum_ports':
            import hedioum_transport as hd
            if config['role'] != 'foreign':
                raise ValueError('Configure Hedioum TCP ports on the foreign server')
            previous = copy.deepcopy(config)
            ports = data.get('ports')
            if not isinstance(ports, dict) or set(ports) != {e['id'] for e in config['exits']}:
                raise ValueError('Specify a TCP port for every current exit')
            ports = {key: number(value) for key, value in ports.items()}
            if len(set(ports.values())) != len(ports):
                raise ValueError('Each Hedioum exit needs a distinct TCP port')
            for key, port in ports.items():
                if config.get('hedioum_ports', {}).get(key) != port:
                    free_port(preferred=port)
            progress('services')
            config['hedioum_ports'] = ports
            config['hedioum_mimic'] = hd.mode({'hedioum_mimic': data.get('mimic', config.get('hedioum_mimic', 'tls'))})
            config['hedioum_server_name'] = hd.server_name(data.get('server_name', config.get('hedioum_server_name', '')))
            try:
                hd.server(config)
                m.atomic_bytes(m.CONFIG, json.dumps(config).encode())
            except BaseException:
                hd.server(previous)
                raise
            return {'message': 'Hedioum TCP ports saved. Allow them in the provider firewall, then reselect Hedioum on Iran.'}
        elif action == 'repair':
            # Rebuild only owned services; never touch an independent Hedioum
            # install, system SSH, credentials, or user mappings.
            progress('validate')
            m.run(m.CORE, 'check', '-config', str(m.CONFIG), capture_output=True)
            progress('services')
            units = [m.SERVICE]
            units += [p.name for pattern in ('poolbridge-link-*.service', 'poolbridge-hedioum-*.service',
                      'poolbridge-ssh*.service', 'poolbridge-backpack-*.service', 'poolbridge-rathole-*.service', 'poolbridge-frp-*.service', 'poolbridge-chisel-*.service') for p in m.ssh_transport.UNITS.glob(pattern)]
            m.run('systemctl', 'reset-failed', *sorted(set(units)))
            template = (m.SOURCE / 'scripts' / 'poolbridge.service').read_text()
            m.ssh_transport.write(m.ssh_transport.UNITS / m.SERVICE, template, 0o644)
            import resource_budget
            m.ssh_transport.write(m.ssh_transport.UNITS / 'poolbridge.slice', resource_budget.slice_text(), 0o644)
            m.run('systemctl', 'daemon-reload')
            # Force regeneration even when a vendor unit is active but unhealthy.
            for path in m.ssh_transport.UNITS.glob('poolbridge-hedioum-*.service'):
                if '-probe-' not in path.name:
                    m.run('systemctl', 'stop', path.name)
            m.ssh_transport.restore(config)
            progress('restart')
            m.run('systemctl', 'restart', m.SERVICE)
            time.sleep(1)
            m.run('systemctl', 'is-active', '--quiet', m.SERVICE)
            progress('verify')
            failures = []
            targets = config.get('remotes', [])
            if config['role'] == 'foreign':
                der = ssl.PEM_cert_to_DER_cert(Path(config['cert']).read_text())
                targets = [{'name': 'local API', 'address': '127.0.0.1:'+config['listen'].rsplit(':', 1)[1],
                            'token': config['token'], 'fingerprint': hashlib.sha256(der).hexdigest()}]
            for remote in targets:
                try:
                    if remote.get('transport') == 'backpack':
                        import backpack_transport as bp
                        bp.sync_foreign(remote)
                    if remote.get('transport') in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
                        import reverse_transport as rt
                        rt.sync_foreign(remote)
                    m.inventory(dict(remote, timeout=5))
                except (OSError, ValueError, subprocess.SubprocessError):
                    failures.append(remote['name'])
            if failures:
                return {'message': 'Services rebuilt; unreachable connections: '+', '.join(failures)+'. Check transport ports and service logs.', 'degraded': True}
            return {'message': 'Backend rebuilt and checked. Settings, keys, SOCKS ports and independent Hedioum preserved.'}
        elif action == 'restart':
            progress('services')
            m.ssh_transport.restore(config)
            for remote in config.get('remotes', []):
                if remote.get('transport') == 'backpack':
                    import backpack_transport as bp
                    bp.sync_foreign(remote)
                if remote.get('transport') in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'):
                    import reverse_transport as rt
                    rt.sync_foreign(remote)
            m.run('systemctl', 'reset-failed', m.SERVICE)
            m.run('systemctl', 'restart', m.SERVICE)
        elif action == 'update':
            # Run independently of panel.service so updating the panel cannot kill its installer.
            unit = 'poolbridge-update-' + secrets.token_hex(4)
            m.run('systemd-run', '--unit', unit, '--collect', '--property=Type=exec',
                  '/usr/local/bin/poolbridge', 'update')
            return {'message': 'Update started. The panel will restart; inspect the update service log.', 'unit': unit}
        elif action == 'uninstall':
            if data.get('confirmation') != 'REMOVE':
                raise ValueError('Type REMOVE to uninstall')
            args = ['/usr/local/bin/poolbridge', 'uninstall'] + (['--purge'] if data.get('purge') else [])
            m.run('systemd-run', '--unit', 'poolbridge-uninstall-' + secrets.token_hex(4), '--collect', *args)
            return {'message': 'Uninstall started; panel will go offline'}
        elif action == 'backup':
            return {'filename': 'poolbridge-config-backup.json', 'content': json.dumps(config, ensure_ascii=False, indent=2),
                    'message': 'Contains API keys. Certificates and SSH identities are not included; restore only on this installation.'}
        elif action == 'restore':
            restored = data['config']
            if not isinstance(restored, dict) or restored.get('role') != config['role']:
                raise ValueError('Restore must match the current role')
            # Only restore core data. Never accept arbitrary certificate paths or managed SSH endpoints.
            for field in ('cert', 'key', 'token', 'legacy_tokens', 'api_keys', 'listen', 'ssh_port', 'backpack_links', 'reverse_links', 'hedioum_ports', 'hedioum_mimic', 'hedioum_server_name', 'remotes'):
                if field in config:
                    restored[field] = config[field]
                else:
                    restored.pop(field, None)
            m.save(restored)
        else:
            raise ValueError('Unknown action')
        return {'message': 'Changes saved'}
