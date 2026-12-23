#!/usr/bin/env python3
"""Zero Tunnel management. Python 3.10+, standard library only."""
import argparse
import base64
import copy
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ssh_transport
import terminal_text
print = terminal_text.print

ETC = Path('/etc/poolbridge')
CONFIG = ETC / 'config.json'
CORE = '/usr/local/lib/poolbridge/poolbridge-core'
SOURCE = Path('/usr/local/lib/poolbridge/source')
SERVICE = 'poolbridge.service'


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def load():
    config = json.loads(CONFIG.read_text(encoding='utf-8'))
    mapped_exits(config)
    return config


def mapped_exits(config):
    if config.get('role') == 'iran':
        for remote in config.get('remotes', []):
            if remote.get('transport') == 'hedioum':
                remote['active_exit_ids'] = sorted({item['exit_id'] for item in config.get('mappings', []) if item['remote_id'] == remote['id']})


def save(config):
    """Validate first, atomically commit, restart, and roll back on failure."""
    mapped_exits(config)
    ETC.mkdir(mode=0o700, parents=True, exist_ok=True)
    old = CONFIG.read_bytes() if CONFIG.exists() else None
    fd, temporary = tempfile.mkstemp(dir=ETC, prefix='.config-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        run(CORE, 'check', '-config', temporary)
        os.replace(temporary, CONFIG)
        try:
            if config.get('role') == 'iran':
                import hedioum_transport as hd
                hd.reconcile(config, verify=True)
            run('systemctl', 'enable', SERVICE)
            run('systemctl', 'reset-failed', SERVICE)
            run('systemctl', 'restart', SERVICE)
            time.sleep(1)
            run('systemctl', 'is-active', '--quiet', SERVICE)
            if config.get('role') == 'foreign' and ('hedioum_ports' in config or any(k.get('hedioum_ports') for k in config.get('api_keys', []))):
                import hedioum_transport as hd
                hd.server(config)
        except (subprocess.CalledProcessError, OSError, ValueError, RuntimeError):
            if old is not None:
                atomic_bytes(CONFIG, old)
                try:
                    run('systemctl', 'reset-failed', SERVICE)
                    run('systemctl', 'restart', SERVICE)
                    if config.get('role') == 'iran':
                        import hedioum_transport as hd
                        previous = json.loads(old)
                        mapped_exits(previous)
                        hd.reconcile(previous)
                    if config.get('role') == 'foreign' and ('hedioum_ports' in config or any(k.get('hedioum_ports') for k in config.get('api_keys', []))):
                        import hedioum_transport as hd
                        hd.server(json.loads(old))
                except (subprocess.CalledProcessError, OSError, ValueError, RuntimeError):
                    raise RuntimeError('Previous configuration restored, but service restart failed. See: journalctl -u poolbridge -n 50') from None
            else:
                CONFIG.unlink(missing_ok=True)
                subprocess.run(['systemctl', 'disable', '--now', SERVICE], check=False)
            raise RuntimeError('Service failed; previous configuration restored. See: journalctl -u poolbridge -n 50')
    finally:
        Path(temporary).unlink(missing_ok=True)


def atomic_bytes(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def ask(prompt, default=None):
    value = input(terminal_text.display(f'{prompt}' + (f' [{default}]' if default is not None else '') + ': ')).strip()
    return value or default


def port(prompt, default):
    value = int(ask(prompt, default))
    if not 1024 <= value <= 65535:
        raise ValueError('Use a port between 1024 and 65535')
    return value


def discover():
    data = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show'], text=True))
    result = []
    for interface in data:
        for addr in interface.get('addr_info', []):
            ip = ipaddress.ip_address(addr['local'])
            if addr.get('scope') == 'global' and not (ip.is_loopback or ip.is_link_local or ip.is_multicast):
                result.append((str(ip), interface['ifname']))
    return sorted(set(result))


def setup():
    if CONFIG.exists():
        print('Already configured. Use the management menu to edit this server.')
        return
    print('1) Iran / ایران\n2) Foreign / خارج')
    role = ask('Server role / نقش سرور', '2')
    if role == '2':
        exits = []
        addresses = discover()
        print('Assigned addresses (NAT/public IPs absent from interfaces need provider configuration):')
        for ip, interface in addresses:
            print(f'  {ip} ({interface})')
            if ask('Enable this exit? / فعال شود؟ y/n', 'y').lower() == 'y':
                name = ask('Exit name / نام خروجی', f'exit-{len(exits)+1}')
                exits.append({'id': secrets.token_hex(6), 'name': name, 'ip': ip})
        if not exits:
            raise ValueError('No exit IP selected. Assign the server IPs in Ubuntu first.')
        listen_port = port('Foreign TLS/API port', 9443)
        if not (ETC / 'server.crt').exists():
            run(CORE, 'cert', '-dir', str(ETC))
        config = {'role': 'foreign', 'listen': f'0.0.0.0:{listen_port}',
                  'token': secrets.token_urlsafe(15), 'exits': exits,
                  'cert': str(ETC / 'server.crt'), 'key': str(ETC / 'server.key')}
        save(config)
        print(f'Allow TCP {listen_port} from the Iran server in your firewall/provider firewall.')
        pairing(config)
    elif role == '1':
        config = {'role': 'iran', 'remotes': [], 'mappings': []}
        save(config)
        add_remote(config)
    else:
        raise ValueError('Select 1 or 2')


def pairing_host(config):
    # The API listens on IPv4 by default. Never suggest a NAT/private exit as
    # the externally reachable address; ask for the provider's public address.
    default = None
    for exit_ in config.get('exits', []):
        ip = ipaddress.ip_address(exit_['ip'])
        if ip.version == 4 and ip.is_global:
            default = str(ip)
            break
    while True:
        host = ask('Foreign reachable IP or hostname (without port) / آدرس قابل دسترس خارج', default)
        if host:
            try:
                return str(ipaddress.ip_address(host.strip('[]')))
            except ValueError:
                try:
                    dns = host.encode('idna').decode('ascii').rstrip('.')
                    labels = dns.split('.')
                    if len(dns) <= 253 and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in labels):
                        return dns
                except UnicodeError:
                    pass
        print('Enter the reachable server IP or hostname, without https:// or a port. / آدرس را وارد کن؛ پورت یا https:// ننویس.')


def pairing(config, legacy=False):
    if config['role'] != 'foreign':
        raise ValueError('Pairing information is generated on the foreign server')
    if not legacy:
        previous = copy.deepcopy(config)
        candidate = copy.deepcopy(config)
        if len(candidate['token']) != 20:
            candidate.setdefault('legacy_tokens', []).append(candidate['token'])
            candidate['token'] = secrets.token_urlsafe(15)
        candidate.setdefault('ssh_port', port('Foreign SSH transport port', 9444) if not candidate.get('ssh_port') else candidate['ssh_port'])
        try:
            save(candidate)
            ssh_transport.server(candidate)
        except BaseException:
            save(previous)
            raise
        config.clear()
        config.update(candidate)
        host = pairing_host(config)
        print('\nForeign main IP / آی‌پی اصلی خارج:', host)
        print('SSH transport port:', config['ssh_port'])
        print('API key / کلید ۲۰ کاراکتری:', config['token'])
        print(f"Allow TCP {config['ssh_port']} from the Iran server. Run poolbridge on Iran and choose 2 to add this server.")
        print('Keep the API key private. Existing legacy TLS clients remain authorized.')
        return
    host = pairing_host(config)
    portnum = config['listen'].rsplit(':', 1)[1]
    address = f'[{host}]:{portnum}' if ':' in host else f'{host}:{portnum}'
    der = ssl.PEM_cert_to_DER_cert(Path(config['cert']).read_text())
    remote = {'address': address, 'token': config['token'], 'fingerprint': hashlib.sha256(der).hexdigest()}
    encoded = base64.urlsafe_b64encode(json.dumps(remote).encode()).decode()
    print('\nAPI address:', address)
    print('Certificate SHA256:', remote['fingerprint'])
    print('Secret pairing code / کد محرمانه اتصال:\nPB1.' + encoded)
    print('Copy this code privately to the Iran server. It includes the API key.')


def parse_pairing(value):
    if not value.startswith('PB1.') or len(value) > 8192:
        raise ValueError('Invalid pairing code')
    remote = json.loads(base64.b64decode(value[4:], altchars=b'-_', validate=True))
    remote = {key: remote[key] for key in ('address', 'token', 'fingerprint')}
    host, p = split_address(remote['address'])
    if not host or not 1 <= p <= 65535 or not (len(remote['token']) == 20 or 32 <= len(remote['token']) <= 256):
        raise ValueError('Invalid pairing address or key')
    if len(bytes.fromhex(remote['fingerprint'])) != 32:
        raise ValueError('Invalid certificate fingerprint')
    return remote


def split_address(address):
    host, p = address.rsplit(':', 1)
    host = host.strip('[]')
    if any(c in host for c in '\r\n/ @'):
        raise ValueError('Invalid host')
    return host, int(p)


def inventory(remote):
    if remote.get('transport') == 'hedioum':
        import hedioum_transport as hd
        if remote.get('lightweight'):
            hd.local_ready(remote)
        else:
            hd.probe(remote, remote.get('timeout', 15))
    """Pin BEFORE sending the bearer key; never trust an unverified peer."""
    host, p = split_address(remote['address'])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(host, p, context=context, timeout=remote.get('timeout', 15))
    try:
        connection.connect()
        cert = connection.sock.getpeercert(binary_form=True)
        if not secrets.compare_digest(hashlib.sha256(cert).hexdigest(), remote['fingerprint'].lower()):
            raise ValueError('Certificate fingerprint mismatch. No API key was sent.')
        # The transport also checks certificate validity dates on every data connection.
        connection.request('GET', '/v1/exits', headers={'Authorization': 'Bearer ' + remote['token']})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f'Foreign API returned HTTP {response.status}')
        payload = response.read(1024*1024 + 1)
        if len(payload) > 1024*1024:
            raise ValueError('Inventory too large')
        result = json.loads(payload)
        if remote.get('transport') == 'hedioum':
            for key in ('active_connections', 'total_connections', 'bytes_upload', 'bytes_download'):
                result[key] = None
            result['counters_available'] = False
            result['native_check'] = 'idle' if remote.get('active_exit_ids') == [] else ('manual' if remote.get('lightweight') else 'verified')
        return result
    finally:
        connection.close()


def choose(items, label):
    if not items:
        raise ValueError('No entries available')
    for i, item in enumerate(items, 1):
        print(f"{i}) {item.get('name', item.get('id'))}  {item.get('ip', item.get('address', item.get('listen', '')))}")
    index = int(ask(label)) - 1
    if not 0 <= index < len(items):
        raise ValueError('Invalid selection')
    return items[index]


def add_remote(config):
    address = ask('Foreign main IP / آی‌پی اصلی خارج (alternate port: IP:port)')
    remote = None
    try:
        if address and address.startswith('PB1.'):
            remote = parse_pairing(address)
            remote['id'] = secrets.token_hex(6)
        else:
            # Validate before prompting for the secret.
            ssh_transport.endpoint(address or '')
            token = getpass.getpass('API key / کلید ۲۰ کاراکتری: ').strip()
            choices = ['ssh','hedioum','backpack','rathole','frp','frp-tcp','frp-ws','chisel','frp-quic','frp-kcp','ssh-async','ssh-paramiko']
            from operations import CATALOG
            networks = {item['id']:item['network'] for item in CATALOG}
            for i, choice in enumerate(choices, 1): print(f'{i}) {choice} [{networks[choice]}]')
            protocol = {str(i): choice for i, choice in enumerate(choices, 1)}.get(ask('Transport', '1'))
            if not protocol:
                raise ValueError('Select a listed transport')
            backpack = {'callback': ask('Reachable Iran IP:TCP-port'), 'mode': ask('BackPack mode tcp/tcpmux', 'tcpmux')} if protocol == 'backpack' else None
            reverse = {'callback': ask('Reachable Iran IP:TCP-port')} if protocol in ('rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp') else None
            remote = ssh_transport.connect(address, token, secrets.token_hex(6), protocol, backpack=backpack, reverse=reverse)
        info = inventory(remote)
        remote['name'] = ask('Foreign server name', f"foreign-{len(config['remotes'])+1}")
        candidate = copy.deepcopy(config)
        candidate['remotes'].append(remote)
        add_mapping(candidate, remote, info)
    except BaseException:
        if remote and remote.get('transport') in ssh_transport.MANAGED_CARRIERS:
            ssh_transport.remove(remote['id'])
        raise


def add_mapping(config, remote=None, info=None):
    if remote is None:
        remote = choose(config['remotes'], 'Select foreign server')
    info = info or inventory(remote)
    print(f"Available exits: {len(info['exits'])}; active foreign connections: {info['active_connections']}")
    exit_ = choose(info['exits'], 'Select exit IP / انتخاب خروجی')
    local_port = port('Local SOCKS5 port on Iran', 10801 + len(config['mappings']))
    import operations as ops
    local_port = ops.socks_port(config, local_port)
    listen = f'127.0.0.1:{local_port}'
    if any(m['listen'] == listen for m in config['mappings']):
        raise ValueError('This local port already has a mapping')
    config['mappings'].append({'name': ask('Mapping name', exit_['name']), 'listen': listen,
                               'remote_id': remote['id'], 'exit_id': exit_['id']})
    save(config)
    print(f"Ready: SOCKS5 {listen} -> {exit_['name']} ({exit_['ip']})")


def sync_exits(config):
    previous = {e['ip']: e for e in config['exits']}
    exits = []
    for ip, interface in discover():
        old = previous.get(ip)
        if ask(f'Enable {ip} ({interface})? y/n', 'y' if old else 'n') == 'y':
            exits.append({'id': old['id'] if old else secrets.token_hex(6), 'ip': ip,
                          'name': ask('Exit name', old['name'] if old else ip)})
    config['exits'] = exits
    save(config)
    print('Saved. Existing IDs were preserved. Removed exits will stop accepting new tunnels.')


def show(config):
    # A panel edit may have happened while this terminal waited at a prompt.
    if CONFIG.exists():
        config = load()
    print('Role:', config['role'])
    if config['role'] == 'foreign':
        print('TLS/API:', config['listen'])
        for e in config['exits']:
            print(f"  {e['name']}  {e['ip']}  id={e['id']}")
    else:
        for r in config['remotes']:
            print(f"Foreign: {r['name']}  {r.get('endpoint', r['address'])}  transport={r.get('transport', 'TLS')}")
            try:
                info = inventory(r)
                print(f"  Online; active={info['active_connections']}")
                for e in info['exits']:
                    print(f"  {e['name']}  {e['ip']}  id={e['id']}")
                ids = {e['id'] for e in info['exits']}
                for m in config['mappings']:
                    if m['remote_id'] == r['id'] and m['exit_id'] not in ids:
                        print(f"  WARNING: mapping {m['name']} references a removed exit")
            except (OSError, ValueError, http.client.HTTPException) as err:
                print('  Offline/API error:', err)
        for m in config['mappings']:
            print(f"SOCKS {m['listen']} -> {m['name']} (exit={m['exit_id']})")
    subprocess.run(['systemctl', 'is-active', SERVICE], check=False)


def xray(config):
    if config['role'] != 'iran':
        raise ValueError('Run on the Iran server')
    outbounds = []
    for i, mapping in enumerate(config['mappings'], 1):
        host, p = split_address(mapping['listen'])
        outbounds.append({'tag': f'poolbridge-{i}', 'protocol': 'socks',
                          'settings': {'servers': [{'address': host, 'port': p}]}})
    print(json.dumps({'outbounds': outbounds}, indent=2))
    print('Merge these outbounds into Xray/3x-ui; route selected inbound tags with network=tcp.')
    print('If 3x-ui runs in Docker, use host networking on Linux for access to 127.0.0.1.')


def update(source=None, repo=None, ref='main'):
    if source:
        run('bash', str(Path(source).resolve() / 'install.sh'), '--update')
        return
    metadata = SOURCE / '.poolbridge-origin.json'
    if not repo and metadata.exists():
        origin = json.loads(metadata.read_text())
        if origin.get('transport') == 'github-api':
            run(sys.executable, str(SOURCE / 'bootstrap.py'), '--update',
                '--repo', origin['repo'], '--ref', origin['ref'])
            return
        repo, ref = origin['repo'], origin['ref']
    if not repo:
        raise ValueError('No remote repository configured. Use: poolbridge update --source /path/to/new/project OR --repo git@github.com:OWNER/REPO.git')
    run('bash', str(SOURCE / 'install.sh'), '--repo', repo, '--ref', ref, '--update')


def uninstall(purge=False):
    import panel_tls
    panel_tls.uninstall()
    (ETC / 'panel-sessions.json').unlink(missing_ok=True)
    subprocess.run(['systemctl', 'disable', '--now', 'poolbridge-panel.service'], check=False)
    Path('/etc/systemd/system/poolbridge-panel.service').unlink(missing_ok=True)
    ssh_transport.uninstall()
    subprocess.run(['systemctl', 'disable', '--now', SERVICE], check=False)
    Path('/etc/systemd/system/poolbridge.service').unlink(missing_ok=True)
    Path('/etc/systemd/system/poolbridge.slice').unlink(missing_ok=True)
    run('systemctl', 'daemon-reload')
    Path('/usr/local/bin/poolbridge').unlink(missing_ok=True)
    alias = Path('/usr/local/bin/zero-tunnel')
    if alias.is_symlink() and str(alias.readlink()) == '/usr/local/bin/poolbridge': alias.unlink()
    shutil.rmtree('/usr/local/lib/poolbridge', ignore_errors=True)
    if purge:
        shutil.rmtree(ETC, ignore_errors=True)
        shutil.rmtree('/var/cache/poolbridge', ignore_errors=True)
    print('Uninstalled.' + (' Configuration deleted.' if purge else ' Configuration preserved in /etc/poolbridge.'))


def keys_menu():
    import operations as ops
    import credentials
    while True:
        config = load()
        if config['role'] != 'foreign':
            raise ValueError('Manage keys on the foreign server')
        for key in credentials.public(config):
            print(f"{key['name']}  id={key['id']}  TCP={key['ssh_port']}  ends={key['last_four']}")
        choice = ask('Keys: 1=create, 2=reveal, 3=rename, 4=revoke, 0=back', '0')
        if choice == '0': return
        if choice not in ('1', '2', '3', '4'): continue
        data = {'name': ask('Iran server name')} if choice == '1' else {'id': choose(credentials.public(load()), 'Select key')['id']}
        if choice == '3': data['name'] = ask('New name')
        if choice == '4' and ask('Type REVOKE', '') != 'REVOKE': continue
        action = {'1': 'create_key', '2': 'key_info', '3': 'rename_key', '4': 'revoke_key'}[choice]
        print(json.dumps(ops.execute(action, data), ensure_ascii=False, indent=2))


def menu():
    while True:
        try:
            if not CONFIG.exists():
                setup()
                continue
            config = load()
            print('\nZero Tunnel / مدیریت تونل\n1) Status / IPs\n2) ' +
                  ('Main IP / 20-character API key\n3) Scan / rename exit IPs' if config['role'] == 'foreign' else
                   'Add foreign server\n3) Add local port / exit mapping\n4) Remove mapping\n5) Rename mapping\n6) Remove foreign server\n7) Xray outbound JSON') +
                  '\n12) Rename foreign server (Iran)\n13) API keys (Foreign)\n14) Panel / login / IP SSL certificate\n8) Restart\n9) Logs\n10) Update\n11) Uninstall\n0) Exit')
            option = ask('Select', '0')
            config = load()
            if option == '0':
                return
            if option == '1':
                show(config)
            elif option == '2':
                pairing(config) if config['role'] == 'foreign' else add_remote(config)
            elif option == '3':
                sync_exits(config) if config['role'] == 'foreign' else add_mapping(config)
            elif option == '4' and config['role'] == 'iran':
                config['mappings'].remove(choose(config['mappings'], 'Remove which mapping?'))
                save(config)
            elif option == '5' and config['role'] == 'iran':
                m = choose(config['mappings'], 'Rename which mapping?')
                import operations as ops
                ops.execute('rename_mapping', {'listen': m['listen'], 'name': ask('New name', m['name'])})
            elif option == '6' and config['role'] == 'iran':
                r = choose(config['remotes'], 'Remove which foreign server and its mappings?')
                config['remotes'].remove(r)
                config['mappings'] = [m for m in config['mappings'] if m['remote_id'] != r['id']]
                save(config)
                if r.get('transport') in ssh_transport.MANAGED_CARRIERS:
                    ssh_transport.remove(r['id'])
            elif option == '7':
                xray(config)
            elif option == '12' and config['role'] == 'iran':
                import operations as ops
                remote = choose(config['remotes'], 'Select foreign server')
                ops.execute('rename_remote', {'id': remote['id'], 'name': ask('New name')})
            elif option == '13':
                keys_menu()
            elif option == '14':
                import panel
                print('1) Panel info\n2) IP SSL certificate / automatic renewal\n3) Reset panel password\n0) Back')
                choice = ask('Select', '1')
                if choice == '1':
                    panel.info()
                elif choice == '2':
                    import panel_tls
                    panel_tls.menu()
                elif choice == '3':
                    panel.install(reset=True)
            elif option == '8':
                ssh_transport.restore(config)
                run('systemctl', 'reset-failed', SERVICE)
                run('systemctl', 'restart', SERVICE)
            elif option == '9':
                logs()
            elif option == '10':
                source = ask('New source directory (blank = configured Git repository)')
                update(source=source)
                return  # Reload the manager after an update.
            elif option == '11':
                if ask('Type REMOVE to uninstall') == 'REMOVE':
                    uninstall(purge=ask('Delete configuration and keys? y/n', 'n') == 'y')
                    return
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, http.client.HTTPException) as err:
            print('Error:', err)


def logs():
    subprocess.run(['journalctl', '-u', SERVICE, '-u', 'poolbridge-ssh', '-u', 'poolbridge-link-*',
                    '-u', 'poolbridge-hedioum-*', '-u', 'poolbridge-rathole-*', '-u', 'poolbridge-frp-*', '-u', 'poolbridge-chisel-*', '-u', 'poolbridge-backpack-*', '-n', '120', '--no-pager'], check=False)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'panel':
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            raise ValueError('Run with sudo/root')
        run(sys.executable, str(Path(__file__).resolve().parent / 'panel.py'), *sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description='Zero Tunnel manager')
    parser.add_argument('command', nargs='?', default='menu', choices=['menu', 'setup', 'status', 'pair', 'key', 'restore-transport', 'xray', 'update', 'uninstall', 'logs', 'keys'])
    parser.add_argument('--legacy', action='store_true', help='Print a legacy direct-TLS PB1 pairing code')
    parser.add_argument('--source')
    parser.add_argument('--repo')
    parser.add_argument('--ref', default='main')
    parser.add_argument('--purge', action='store_true')
    parser.add_argument('--text-mode', choices=['visual', 'logical', 'ascii'], help='Visual Persian for terminals without RTL shaping; logical for terminals with native RTL')
    args = parser.parse_args()
    terminal_text.configure(args.text_mode)
    if hasattr(os, 'geteuid') and os.geteuid() != 0:
        parser.error('Run with sudo/root')
    if args.command == 'menu': menu()
    elif args.command == 'setup': setup()
    elif args.command == 'update': update(args.source, args.repo, args.ref)
    elif args.command == 'uninstall': uninstall(args.purge)
    elif args.command == 'status': show(load())
    elif args.command in ('pair', 'key'): pairing(load(), args.legacy)
    elif args.command == 'restore-transport':
        import upgrade
        upgrade.migrate()
        ssh_transport.restore(load())
    elif args.command == 'xray': xray(load())
    elif args.command == 'logs': logs()
    elif args.command == 'keys': keys_menu()


if __name__ == '__main__':
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print('\nCancelled.')
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, http.client.HTTPException) as error:
        print(f'Error: {error}', file=sys.stderr)
        sys.exit(1)
