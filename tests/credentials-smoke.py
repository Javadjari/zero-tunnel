"""Named API keys: real pinned SSH, native sidecars and independent revocation."""
import json
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, '/usr/local/lib/poolbridge')
import manager as m
import operations as ops
import latency
import terminal_text
import backpack_transport as bp

original = m.load()
root_token = original['token']
keys, remotes = [], []
try:
    for name in ('Iran one', 'Iran two'):
        keys.append(ops.execute('create_key', {'name': name}))
    assert len({k['api_key'] for k in keys}) == 2
    assert all(len(k['api_key']) == 20 for k in keys)
    assert m.load()['token'] == root_token
    for key in keys:
        remote = m.ssh_transport.connect('127.0.0.1:'+str(key['ssh_port']), key['api_key'], secrets.token_hex(6))
        remotes.append(remote)
        assert m.inventory(remote)['exits']
    # A key from a different listener must fail deterministic host verification.
    try:
        m.ssh_transport.connect('127.0.0.1:'+str(keys[1]['ssh_port']), keys[0]['api_key'], secrets.token_hex(6))
    except (ValueError, subprocess.SubprocessError): pass
    else: raise AssertionError('Wrong named key accepted')
    # Scope is forced by sshd, never selected by client-supplied commands.
    folder = m.ssh_transport.ETC/'ssh'/remotes[0]['id']
    native = m.ssh_transport.control_request(folder/'client.conf', 'hedioum')
    assert native['hedioum_exits']
    snapshot = m.load()
    assert snapshot['api_keys'][0]['hedioum_ports']
    assert not snapshot.get('hedioum_ports')
    # The secondary key cannot inspect or remove another key's BackPack client.
    foreign = m.load()
    foreign['backpack_links'] = {'f'*12: {'credential_id': keys[0]['id'], 'callback': '127.0.0.1:49999', 'mode': 'tcp'}}
    for action in (bp.status_foreign, bp.remove_foreign):
        try: action(foreign, 'f'*12, key_id=keys[1]['id'])
        except ValueError: pass
        else: raise AssertionError('Cross-key management accepted')
    ops.execute('rename_key', {'id': keys[1]['id'], 'name': 'renamed Iran'})
    assert m.load()['api_keys'][1]['name'] == 'renamed Iran'
    ops.execute('revoke_key', {'id': keys[0]['id']})
    try: m.inventory(remotes[0])
    except (OSError, ValueError): pass
    else: raise AssertionError('Revoked key still authorizes API')
    assert m.inventory(remotes[1])['exits']
    assert m.load()['token'] == root_token
    assert not (m.ssh_transport.UNITS/('poolbridge-ssh-key-'+keys[0]['id']+'.service')).exists()
    assert latency.ping('127.0.0.1')['rtt_ms'] is not None
    terminal_text.MODE = 'visual'
    assert '127.0.0.1:9444' in terminal_text.display('سرور ایران 127.0.0.1:9444')
    print('Named keys: pinned SSH, isolated Hedioum provisioning, ownership, rename, revocation, original key, ICMP and Persian display passed.')
finally:
    for remote in remotes: m.ssh_transport.remove(remote['id'])
    for key in keys:
        if any(k['id'] == key['id'] for k in m.load().get('api_keys', [])):
            ops.execute('revoke_key', {'id': key['id']})
    m.save(original)
