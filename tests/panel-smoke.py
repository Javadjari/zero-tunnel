"""Authenticated HTTPS console on the actual installed systemd service."""
import http.client
import json
from pathlib import Path
import secrets
import ssl
import sys
import time
import subprocess

sys.path.insert(0, '/usr/local/lib/poolbridge')
import panel
settings = panel.read_settings()
password = secrets.token_urlsafe(24)
panel.credentials(settings, 'ciadmin', password)
panel.save_settings(settings)
subprocess.run(['systemctl', 'restart', panel.UNIT], check=True)
time.sleep(2)
address = '127.0.0.1:'+str(settings['port'])


def request(path, body=None, cookie='', csrf=''):
    # Loopback integration only: production browsers use HTTPS and verify/accept the certificate.
    connection = http.client.HTTPSConnection(address, context=ssl._create_unverified_context(), timeout=15)
    headers = {'Origin': 'https://'+address, 'Content-Type': 'application/json', 'Cookie': cookie, 'X-CSRF-Token': csrf}
    connection.request('POST' if body is not None else 'GET', settings['path']+path,
                       body=json.dumps(body) if body is not None else None, headers=headers)
    response = connection.getresponse()
    raw = response.read()
    result = response.status, dict(response.getheaders()), raw
    connection.close()
    return result


assert request('api/state')[0] == 401
assert request('api/history?seconds=3600')[0] == 401
status, headers, body = request('api/login', {'username': 'ciadmin', 'password': password})
assert status == 200, body
cookie, csrf = headers['Set-Cookie'].split(';')[0], json.loads(body)['csrf']
assert request('api/action', {'action': 'restart'}, cookie)[0] == 403
status, headers, body = request('api/state', cookie=cookie)
assert status == 200, body
state = json.loads(body)
assert state['config']['role'] == 'foreign'
# Verify the installed service also serves the Iran-only 3x-ui integration.
# Restore the exact configuration even if the request fails.
original_config = panel.m.CONFIG.read_bytes()
try:
    iran_config = json.loads(original_config)
    iran_config.update(role='iran', remotes=[], mappings=[])
    panel.m.atomic_bytes(panel.m.CONFIG, json.dumps(iran_config).encode())
    status, _, iran_body = request('api/state', cookie=cookie)
    assert status == 200, iran_body
    iran_state = json.loads(iran_body)
    assert iran_state['config']['role'] == 'iran'
    assert iran_state['xui']['connected'] is False
finally:
    panel.m.atomic_bytes(panel.m.CONFIG, original_config)
assert panel.m.load()['token'].encode() not in body
assert settings['password_hash'].encode() not in body
assert 'frame-ancestors' in headers['Content-Security-Policy']
assert request('app.js')[0] == 200
assert request('console-ui.js')[0] == 200
assert request('role-console.css')[0] == 200
assert request('api/history?seconds=3600', cookie=cookie)[0] == 200
assert request('api/history?seconds=999999', cookie=cookie)[0] == 400
status, _, body = request('api/action', {'action': 'key_info', 'data': {}}, cookie, csrf)
assert status == 202, body
job = json.loads(body)['id']
for _ in range(20):
    status, _, body = request('api/jobs/'+job, cookie=cookie)
    value = json.loads(body)
    if value['state'] in ('failed', 'success'):
        assert value['state'] == 'success', value
        assert len(value['result']['api_key']) == 20
        break
    time.sleep(0.5)
else:
    raise AssertionError('Panel action did not finish')
# Repair a broken owned core unit using the authenticated job API. Configuration
# and the independent upstream installation must remain byte-identical.
before = panel.m.CONFIG.read_bytes()
vendor = Path('/etc/hedioum/hedioum.json').read_bytes()
unit = Path('/etc/systemd/system/poolbridge.service')
unit.write_text('[Service]\nExecStart=/usr/bin/false\n')
status, _, body = request('api/action', {'action': 'repair', 'data': {}}, cookie, csrf)
assert status == 202, body
job = json.loads(body)['id']
for _ in range(120):
    _, _, body = request('api/jobs/'+job, cookie=cookie)
    value = json.loads(body)
    if value['state'] in ('failed', 'success'):
        assert value['state'] == 'success', value
        assert value['stage'] == 'complete' and value['finished'] >= value['time']
        assert any(step['stage'] == 'verify' for step in value['steps'])
        break
    time.sleep(.5)
else:
    raise AssertionError('Backend repair did not finish')
assert panel.m.CONFIG.read_bytes() == before
assert Path('/etc/hedioum/hedioum.json').read_bytes() == vendor
subprocess.run(['systemctl', 'is-active', '--quiet', 'poolbridge'], check=True)
assert '/usr/local/lib/poolbridge/poolbridge-core' in unit.read_text()
assert request('api/logout', {}, cookie, csrf)[0] == 200
assert request('api/state', cookie=cookie)[0] == 401
status, headers, body = request('api/login', {'username': 'ciadmin', 'password': password, 'remember': True})
assert status == 200 and 'Max-Age=2592000' in headers['Set-Cookie']
cookie, csrf = headers['Set-Cookie'].split(';')[0], json.loads(body)['csrf']
assert cookie.split('=', 1)[1] not in panel.remembered_path().read_text()
assert panel.remembered_path().stat().st_mode & 0o777 == 0o600
subprocess.run(['systemctl', 'restart', panel.UNIT], check=True)
time.sleep(2)
assert request('api/state', cookie=cookie)[0] == 200, 'Remembered session lost after real systemd restart'
assert request('api/logout', {}, cookie, csrf)[0] == 200
assert request('api/state', cookie=cookie)[0] == 401
print('HTTPS login, sessions, CSRF, secret redaction and real management action passed.')
