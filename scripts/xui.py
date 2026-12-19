"""On-demand 3x-ui 3.x provisioning. No extra process, polling or dependencies.

API contract: MHSanaei/3x-ui v3.12.0. Only a co-located panel is accepted:
127.0.0.1 SOCKS outbounds must refer to this Iran host, not another machine.
"""
import copy
import base64
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
import uuid

MAX_RESPONSE = 4 * 1024 * 1024
SUPPORTED = ('vless', 'vmess', 'trojan')


def path(name='xui.json'):
    import manager as m
    return m.ETC / name


def read():
    return json.loads(path().read_text(encoding='utf-8')) if path().exists() else {'records': []}


def write(value, name='xui.json'):
    import manager as m
    m.ETC.mkdir(parents=True, exist_ok=True, mode=0o700)
    m.atomic_bytes(path(name), json.dumps(value, ensure_ascii=False).encode())
    path(name).chmod(0o600)


def public():
    value = read()
    return {'connected': bool(value.get('connection')), 'url': value.get('connection', {}).get('url', ''),
            'pinned': bool(value.get('connection', {}).get('pin')), 'records': value.get('records', []),
            'pending': path('xui-transaction.json').exists()}


def connection(data):
    raw = str(data.get('url', '')).strip()
    if any(ord(c) < 33 for c in raw) or '\\' in raw:
        raise ValueError('Enter the complete 3x-ui panel URL without spaces')
    try:
        u = urlsplit(raw)
        port = u.port
        host = u.hostname
    except ValueError:
        raise ValueError('Invalid 3x-ui URL') from None
    if not host or u.scheme not in ('http', 'https') or u.username or u.password or u.query or u.fragment:
        raise ValueError('Use the panel base URL, without credentials, query or fragment')
    if any(part in ('.', '..') for part in u.path.split('/')) or '%' in u.path:
        raise ValueError('Use a plain panel base path without URL escapes')
    if '/panel/api' in u.path:
        raise ValueError('Enter the panel login URL, not a /panel/api endpoint')
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if u.scheme == 'http' and not loopback:
        raise ValueError('HTTP is allowed only for a literal loopback IP; use HTTPS for other addresses')
    token = str(data.get('token', '')).strip()
    if not 16 <= len(token) <= 4096 or any(ord(c) < 33 or ord(c) > 126 for c in token):
        raise ValueError('Enter a valid 3x-ui admin API token')
    pin = str(data.get('pin', '')).replace(':', '').strip().lower()
    if pin and (u.scheme != 'https' or not re.fullmatch('[0-9a-f]{64}', pin)):
        raise ValueError('Certificate SHA256 must contain 64 hexadecimal characters and needs HTTPS')
    advertised = str(data.get('public_host', '')).strip() or (host if not loopback else '')
    if advertised:
        try:
            if not ipaddress.ip_address(advertised).is_global:
                raise ValueError('Public configuration IP must be globally routable')
        except ValueError:
            if not re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', advertised) or '.' not in advertised or re.fullmatch(r'[0-9.]+', advertised):
                raise ValueError('Enter the public IP or DNS hostname used by VPN clients') from None
    return {'url': urlunsplit((u.scheme, u.netloc, u.path.rstrip('/')+'/', '', '')), 'token': token, 'pin': pin, 'public_host': advertised}


def local_addresses():
    import manager as m
    return {str(ipaddress.ip_address(ip)) for ip, _ in m.discover()} | {'127.0.0.1', '::1'}


class Client:
    def __init__(self, value):
        self.value = value
        self.url = urlsplit(value['url'])

    def request(self, route, data=None, form=False):
        """Dial a checked address; verify TLS before sending the bearer. No redirects/proxies."""
        host, port = self.url.hostname, self.url.port or (443 if self.url.scheme == 'https' else 80)
        allowed = local_addresses()
        try:
            candidates = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = {str(ipaddress.ip_address(item[4][0])) for item in candidates}
            if not addresses or not addresses <= allowed:
                raise ValueError('3x-ui must run on this Iran server; use its loopback or assigned IP')
            sock = socket.create_connection((sorted(addresses)[0], port), timeout=12)
            if self.url.scheme == 'https':
                context = ssl._create_unverified_context() if self.value.get('pin') else ssl.create_default_context()
                try:
                    sock = context.wrap_socket(sock, server_hostname=host)
                    if self.value.get('pin') and not hmac.compare_digest(hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest(), self.value['pin']):
                        raise ValueError('3x-ui certificate SHA256 does not match; API token was not sent')
                except BaseException:
                    sock.close()
                    raise
            conn = http.client.HTTPConnection(host, port, timeout=12)
            conn.sock = sock
            try:
                body = None if data is None else (urlencode(data).encode() if form else json.dumps(data).encode())
                headers = {'Authorization': 'Bearer '+self.value['token'], 'Accept': 'application/json'}
                if body is not None:
                    headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
                conn.request('GET' if data is None else 'POST', self.url.path+'panel/api/'+route, body, headers)
                response = conn.getresponse()
                if response.status in (401, 403):
                    raise ValueError('3x-ui rejected API access; use an unexpired admin token')
                if response.status != 200:
                    raise ValueError('3x-ui API returned HTTP '+str(response.status)+'; requires the 3.x API')
                raw = response.read(MAX_RESPONSE+1)
                if len(raw) > MAX_RESPONSE:
                    raise ValueError('3x-ui response exceeds the 4 MiB limit')
                result = json.loads(raw)
                if not isinstance(result, dict) or result.get('success') is not True:
                    raise ValueError('3x-ui rejected the operation; inspect its panel logs')
                return result.get('obj')
            finally:
                conn.close()
        except ssl.SSLError:
            raise ValueError('3x-ui TLS verification failed; use a trusted certificate or its verified SHA256') from None
        except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError):
            raise ValueError('3x-ui API could not be read; check local address, port and base path') from None

    def template(self):
        envelope = decoded(self.request('xray/', {}))
        if not isinstance(envelope, dict):
            raise ValueError('Unsupported 3x-ui Xray settings response')
        template = decoded(envelope.get('xraySetting'))
        if not isinstance(template, dict) or not isinstance(template.get('outbounds'), list):
            raise ValueError('Unsupported 3x-ui Xray template; no changes made')
        return template, envelope.get('outboundTestUrl', 'https://www.google.com/generate_204')

    def save_template(self, template, test_url):
        self.request('xray/update', {'xraySetting': json.dumps(template), 'outboundTestUrl': test_url}, form=True)

    def inbounds(self):
        rows = self.request('inbounds/list')
        if not isinstance(rows, list) or len(rows) > 2048:
            raise ValueError('Unsupported or excessively large 3x-ui inbound inventory')
        return rows

    def clients(self):
        rows = self.request('clients/list')
        if not isinstance(rows, list):
            raise ValueError('Client creation requires 3x-ui 3.x clients API')
        return rows


def decoded(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            raise ValueError('3x-ui returned invalid configuration JSON') from None
    return value


def public_links(value, host):
    """Only replace loopback authorities generated from a loopback API Host.

    Explicit public per-inbound hosts, ports, Reality keys and query options
    returned by 3x-ui are preserved. No hand-built transport/share-link templates.
    """
    if isinstance(value, dict):
        return {key: public_links(item, host) for key, item in value.items()}
    if isinstance(value, list):
        return [public_links(item, host) for item in value]
    if not isinstance(value, str) or not host:
        return value
    try:
        if value.startswith('vmess://'):
            raw = value[8:]
            body = json.loads(base64.b64decode(raw+'='*(-len(raw)%4)))
            if str(body.get('add', '')).strip('[]') in ('127.0.0.1', '::1', 'localhost'):
                body['add'] = host
                return 'vmess://'+base64.b64encode(json.dumps(body).encode()).decode()
        if value.startswith(('vless://', 'trojan://')):
            u = urlsplit(value)
            if u.hostname in ('127.0.0.1', '::1', 'localhost'):
                public = '['+host+']' if ':' in host else host
                authority = (u.netloc.rsplit('@', 1)[0]+'@' if '@' in u.netloc else '')+public+(':'+str(u.port) if u.port else '')
                return urlunsplit((u.scheme, authority, u.path, u.query, u.fragment))
    except (ValueError, TypeError, UnicodeError):
        pass
    return value


def inbound_clients(row):
    settings = decoded(row.get('settings', {}))
    return settings.get('clients', []) if isinstance(settings, dict) else []


def inventory(client, value):
    inbounds = client.inbounds()
    if len(inbounds) > 256 or sum(len(inbound_clients(row)) for row in inbounds) > 2000:
        raise ValueError('This lightweight integration supports up to 256 inbounds and 2000 attached clients')
    template, _ = client.template()
    # Confirm the client API exists before saving a connection. Tokens from old
    # x-ui forks are intentionally not treated as compatible admin sessions.
    client.clients()
    return {**public_value(value), 'inbounds': [
        {**{k: row.get(k) for k in ('id', 'remark', 'port', 'protocol', 'tag', 'enable', 'nodeId')},
         'clients': [{'email': c.get('email'), 'enable': c.get('enable', True)} for c in inbound_clients(row)]}
        for row in inbounds], 'outbounds': [{'tag': o.get('tag'), 'protocol': o.get('protocol')} for o in template['outbounds']]}


def public_value(value):
    return {'connected': bool(value.get('connection')), 'url': value.get('connection', {}).get('url', ''),
            'pinned': bool(value.get('connection', {}).get('pin')), 'records': value.get('records', []),
            'pending': path('xui-transaction.json').exists()}


def numeric(value, maximum, name):
    try:
        n = Decimal(str(value))
        if not n.is_finite() or not 0 <= n <= maximum:
            raise ValueError()
        return n
    except (InvalidOperation, ValueError):
        raise ValueError('Invalid '+name) from None


def target(config, data):
    mapping = next((r for r in config.get('mappings', []) if r['listen'] == data.get('listen')), None)
    if not mapping:
        raise ValueError('Choose a current PoolBridge SOCKS mapping')
    host, port = mapping['listen'].rsplit(':', 1)
    if host != '127.0.0.1':
        raise ValueError('Only a local 127.0.0.1 SOCKS mapping is supported')
    identity = '|'.join(str(mapping[k]) for k in ('listen', 'remote_id', 'exit_id'))
    tag = 'poolbridge-'+hashlib.sha256(identity.encode()).hexdigest()[:16]
    # Xray must send UDP datagrams through SOCKS5 UDP ASSOCIATE once the
    # PoolBridge UDP relay is enabled. This setting does not enable UDP by itself.
    outbound = {'tag': tag, 'protocol': 'socks', 'settings': {'servers': [{'address': host, 'port': int(port), 'udp': True}]}}
    return mapping, outbound


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def api_rule(rule):
    tags = rule.get('inboundTag', [])
    return rule.get('outboundTag') == 'api' and ('api' in tags if isinstance(tags, list) else tags == 'api')


def current_record(template, record):
    rules = template.get('routing', {}).get('rules', [])
    matches = [r for r in rules if r.get('ruleTag') == record['rule']['ruleTag']]
    if matches != [record['rule']]:
        raise ValueError('Managed routing rule was changed outside PoolBridge; reconcile it in 3x-ui first')


def journal(value):
    write(value, 'xui-transaction.json')


def recover(client):
    """Rollback only a recognizable template and a newly-created matching identity."""
    pending = path('xui-transaction.json')
    if not pending.exists():
        return {'message': 'No unfinished 3x-ui operation'}
    transaction = json.loads(pending.read_text(encoding='utf-8'))
    current, _ = client.template()
    if canonical(current) == canonical(transaction['after']):
        client.save_template(transaction['before'], transaction['test_url'])
        restored, _ = client.template()
        if canonical(restored) != canonical(transaction['before']):
            raise ValueError('3x-ui rollback could not be verified; recovery journal retained')
    elif canonical(current) != canonical(transaction['before']):
        raise ValueError('3x-ui changed concurrently; recovery will not overwrite it. Journal retained for manual reconciliation')
    created = transaction.get('created')
    if created:
        rows = client.inbounds()
        found = [c for row in rows for c in inbound_clients(row) if c.get('email', '').casefold() == created['email'].casefold()]
        records = [c for c in client.clients() if c.get('email', '').casefold() == created['email'].casefold()]
        if found or records:
            # A matching unique subId plus protocol identity is needed. Never
            # delete an unrelated user after an ambiguous response/crash.
            if any(c.get('subId') != created['subId'] or c.get('id', '') != created.get('id', '') or c.get('password', '') != created.get('password', '') for c in found):
                raise ValueError('New client identity changed; automatic deletion refused. Journal retained')
            if not found or any(c.get('subId') != created['subId'] for c in records):
                raise ValueError('New client ownership is uncertain; automatic deletion refused. Journal retained')
            client.request('clients/del/'+quote(created['email'], safe=''), {})
            if any(c.get('email', '').casefold() == created['email'].casefold() for c in client.clients()):
                raise ValueError('Client rollback not verified; recovery journal retained')
    write(transaction['store_before'])
    pending.unlink()
    return {'message': 'Previous 3x-ui settings restored; only this operation’s new client was removed'}


def mutate(config, data, client, value, remove=False):
    before, test_url = client.template()
    after = copy.deepcopy(before)
    rules = after.setdefault('routing', {}).setdefault('rules', [])
    if not isinstance(rules, list):
        raise ValueError('Unsupported 3x-ui routing rules')
    if not rules or not api_rule(rules[0]):
        raise ValueError('Initialize internal API routing by saving Xray settings once in 3x-ui, then retry')
    records = copy.deepcopy(value.get('records', []))
    for existing in records:
        current_record(before, existing)
        actual = next((o for o in before['outbounds'] if o.get('tag') == existing['outbound']['tag']), None)
        if actual != existing['outbound']:
            raise ValueError('A managed outbound changed outside PoolBridge; reconcile it in 3x-ui first')
    created = None
    if remove:
        record = next((r for r in records if r['id'] == data.get('id')), None)
        if not record:
            raise ValueError('Select a managed route')
        current_record(before, record)
        rules.remove(record['rule'])
        records.remove(record)
        result = {'message': 'Managed rule removed; the 3x-ui client was preserved'}
    else:
        mode = data.get('mode')
        if mode not in ('create', 'user', 'inbound'):
            raise ValueError('Choose create, user or inbound routing')
        rows = client.inbounds()
        inbound = next((r for r in rows if str(r['id']) == str(data.get('inbound_id'))), None)
        if not inbound or not inbound.get('enable') or inbound.get('nodeId') or not inbound.get('tag'):
            raise ValueError('Choose an enabled, local 3x-ui inbound with a tag')
        if inbound.get('protocol') not in SUPPORTED:
            raise ValueError('This version supports VLESS, VMess and Trojan inbounds')
        email = str(data.get('email', '')).strip()
        if mode != 'inbound':
            if not re.fullmatch(r'[A-Za-z0-9_@.+-]{1,80}', email) or email in ('.', '..'):
                raise ValueError('Use a unique client email/name of 1..80 Latin letters, digits or _@.+-')
            clients = inbound_clients(inbound)
            if mode == 'user':
                selected = next((c for c in clients if c.get('email') == email), None)
                if not selected:
                    raise ValueError('Select a current client on this inbound')
            else:
                if any(c.get('email', '').casefold() == email.casefold() for c in client.clients()):
                    raise ValueError('Client email/name is already used in 3x-ui')
                amount = numeric(data.get('quota_gb', 0), 1000000, 'quota')
                days = numeric(data.get('days', 0), 36500, 'expiry')
                created = {'email': email, 'subId': secrets.token_urlsafe(12), 'enable': True, 'limitIp': 0,
                           'totalGB': int(amount*1024**3), 'expiryTime': int((time.time()+float(days)*86400)*1000) if days else 0}
                if inbound['protocol'] == 'trojan':
                    created['password'] = secrets.token_urlsafe(24)
                else:
                    created['id'] = str(uuid.uuid4())
                    if inbound['protocol'] == 'vless':
                        flow = str(data.get('flow', ''))
                        stream = decoded(inbound.get('streamSettings', {}))
                        if flow not in ('', 'xtls-rprx-vision') or flow and (stream.get('network') not in ('tcp', 'raw') or stream.get('security') not in ('tls', 'reality')):
                            raise ValueError('Vision needs a VLESS TCP/RAW inbound with TLS or Reality')
                        created['flow'] = flow
        mapping, outbound = target(config, data)
        key = 'user:'+email if mode != 'inbound' else 'inbound:'+inbound['tag']
        record = next((r for r in records if r['key'] == key), None)
        if record:
            current_record(before, record)
            rules.remove(record['rule'])
            records.remove(record)
        identifier = record['id'] if record else secrets.token_hex(8)
        if len(records) >= 256:
            raise ValueError('At most 256 managed routing rules are supported')
        rule = {'type': 'field', 'ruleTag': 'poolbridge-route-'+identifier, 'outboundTag': outbound['tag']}
        if mode == 'inbound':
            rule['inboundTag'] = [inbound['tag']]
        else:
            # Xray user rules match the email globally. The UI explicitly shows
            # this scope; it also works for an identity attached to several inbounds.
            rule['user'] = [email]
        old_outbound = next((o for o in after['outbounds'] if o.get('tag') == outbound['tag']), None)
        if old_outbound and old_outbound != outbound:
            raise ValueError('Outbound tag conflicts with external changes; no configuration overwritten')
        if not old_outbound:
            after['outbounds'].append(outbound)
        rules.insert(0, rule)
        records.append({'id': identifier, 'key': key, 'email': email if mode != 'inbound' else '',
                        'inbound_id': inbound['id'], 'inbound_tag': inbound['tag'], 'mode': 'user' if mode != 'inbound' else mode,
                        'listen': mapping['listen'], 'remote_id': mapping['remote_id'], 'exit_id': mapping['exit_id'],
                        'rule': rule, 'outbound': outbound, 'created': int(time.time())})
        result = {'message': '3x-ui client, outbound and route saved' if created else '3x-ui outbound and route saved',
                  'email': email, 'listen': mapping['listen'], 'outbound_tag': outbound['tag'], 'inbound_id': inbound['id']}
    # Specific user rules must precede whole-inbound managed rules. Preserve all
    # unrelated rules in their original order, including their original objects.
    owned = {r['rule']['ruleTag'] for r in records}
    after['routing']['rules'] = ([r for r in rules if api_rule(r)]+
                                [r['rule'] for r in records if r['mode'] == 'user']+
                                [r['rule'] for r in records if r['mode'] == 'inbound']+
                                [r for r in rules if r.get('ruleTag') not in owned and not api_rule(r)])
    transaction = {'before': before, 'after': after, 'test_url': test_url, 'store_before': value, 'created': created}
    journal(transaction)
    try:
        if created:
            client.request('clients/add', {'client': created, 'inboundIds': [inbound['id']]})
        latest, _ = client.template()
        if canonical(latest) != canonical(before):
            raise ValueError('3x-ui settings changed concurrently; refresh and retry')
        client.save_template(after, test_url)
        actual, _ = client.template()
        if canonical(actual) != canonical(after):
            raise ValueError('3x-ui settings could not be verified')
        write({**value, 'records': records})
        path('xui-transaction.json').unlink()
    except Exception as error:
        try:
            recover(client)
        except Exception as recovery_error:
            # Only our fixed validation errors may reach the UI; never reflect
            # arbitrary upstream bodies or exception arguments containing secrets.
            reason = str(error) if isinstance(error, ValueError) else 'Unexpected local failure'
            recovery_reason = str(recovery_error) if isinstance(recovery_error, ValueError) else 'Recovery unavailable'
            raise RuntimeError('3x-ui operation is incomplete. '+reason+'. '+recovery_reason+'. Journal retained; use Recover') from None
        raise ValueError('3x-ui operation failed; previous settings were restored') from None
    if created:
        try:
            links = client.request('clients/links/'+quote(created['email'], safe=''))
            if len(json.dumps(links)) > 65536:
                raise ValueError('Link response too large')
            advertised = client.value.get('public_host')
            if not advertised:
                result['links_warning'] = 'Set the public VPN hostname in the API connection to get usable share links; retrieve links from 3x-ui meanwhile'
            else:
                result['links'] = public_links(links, advertised)
        except ValueError:
            result['links_warning'] = 'Route saved; get the subscription link from 3x-ui (link API unavailable)'
    return result


def execute(action, config, data):
    if not config or config.get('role') != 'iran':
        raise ValueError('3x-ui integration is available on the Iran gateway only')
    value = read()
    pending = path('xui-transaction.json').exists()
    if pending and action not in ('xui_recover', 'xui_inventory'):
        raise ValueError('Recover the unfinished 3x-ui operation first')
    if action == 'xui_connect':
        candidate = connection(data)
        if value.get('records') and candidate['url'] != value.get('connection', {}).get('url'):
            raise ValueError('Remove managed routing rules before switching to another 3x-ui panel')
        client = Client(candidate)
        inventory(client, value)  # Read-only verification; never restart the core on connect.
        write({**value, 'connection': candidate})
        return {'message': '3x-ui API verified and saved; token remains on this server'}
    if not value.get('connection'):
        raise ValueError('Connect the local 3x-ui panel first')
    client = Client(value['connection'])
    if action == 'xui_inventory':
        return inventory(client, value)
    if action == 'xui_recover':
        return recover(client)
    if action == 'xui_disconnect':
        if value.get('records'):
            raise ValueError('Remove managed routing rules before forgetting the API connection; clients are preserved')
        path().unlink(missing_ok=True)
        return {'message': 'Saved 3x-ui API token removed; 3x-ui installation preserved'}
    if action in ('xui_apply', 'xui_remove'):
        return mutate(config, data, client, value, remove=action == 'xui_remove')
    raise ValueError('Unknown 3x-ui action')
