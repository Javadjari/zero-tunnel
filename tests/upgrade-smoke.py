"""Real authenticated migration of all retired transport metadata, preserving ports."""
import copy
import json
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, '/usr/local/lib/poolbridge')
import manager as m
import operations as ops
import upgrade
from transport_fixture import iran_role

foreign = m.load()
ssh = m.ssh_transport
with iran_role(m):
    config = m.load()
    for protocol in upgrade.RETIRED:
        remote = ssh.connect('127.0.0.1:'+str(foreign['ssh_port']), foreign['token'], secrets.token_hex(6))
        remote.update(transport=protocol, name=protocol)
        if protocol == 'zero':
            remote.update(pool_addresses=[remote['address']], pool_size=4)
        else:
            remote['hysteria_port'] = 48731
        config['remotes'].append(remote)
        config['mappings'].append({'name': protocol, 'listen': '127.0.0.1:'+str(ops.free_port()), 'remote_id': remote['id'], 'exit_id': foreign['exits'][0]['id']})
    m.save(config)
    old_ids = [r['id'] for r in config['remotes']]
    old_ports = [item['listen'] for item in config['mappings']]
    upgrade.migrate()
    current = m.load()
    assert all(r['transport'] == 'ssh' and 'pool_addresses' not in r and 'hysteria_port' not in r for r in current['remotes'])
    assert [item['listen'] for item in current['mappings']] == old_ports
    assert all(item['remote_id'] not in old_ids for item in current['mappings'])
    for remote in current['remotes']:
        assert m.inventory(remote)['exits']
    for identifier in old_ids:
        assert not (ssh.UNITS/('poolbridge-link-'+identifier+'.service')).exists()
    # A failed replacement must leave the previous configuration byte-identical.
    failure = copy.deepcopy(current)
    failure['remotes'][0]['transport'] = 'zero'
    failure['remotes'][0]['endpoint'] = '127.0.0.1:'+str(ops.free_port())
    m.atomic_bytes(m.CONFIG, json.dumps(failure).encode())
    before = m.CONFIG.read_bytes()
    try:
        upgrade.migrate()
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    else:
        raise AssertionError('Offline migration was incorrectly committed')
    assert m.CONFIG.read_bytes() == before
    m.atomic_bytes(m.CONFIG, json.dumps(current).encode())
print('Retired Zero/Hysteria migrations: authenticated replacement, local ports, source exit identifiers and rollback passed.')
