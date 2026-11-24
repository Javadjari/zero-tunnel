"""One-time removal of retired transports; preserve user mappings and identities."""
import copy
import json
from pathlib import Path
import secrets
import subprocess

RETIRED = ('zero', 'hysteria2', 'hysteria2-obfs')


def clean_removed_services():
    import ssh_transport as ssh
    for path in ssh.UNITS.glob('poolbridge-hysteria*.service'):
        subprocess.run(['systemctl', 'disable', '--now', path.name], check=True, capture_output=True)
        path.unlink()
    subprocess.run(['systemctl', 'daemon-reload'], check=True)


def migrate():
    import manager as m
    import ssh_transport as ssh
    if not m.CONFIG.exists():
        return
    previous = m.load()
    candidate = copy.deepcopy(previous)
    replacements, old_ids = [], []
    try:
        for index, remote in enumerate(candidate.get('remotes', [])):
            if remote.get('transport') not in RETIRED:
                continue
            if not remote.get('endpoint'):
                raise ValueError('Retired transport has no SSH endpoint; previous installation must be retained')
            replacement = ssh.connect(remote['endpoint'], remote['token'], secrets.token_hex(6), 'ssh')
            replacements.append(replacement['id'])
            old_ids.append(remote['id'])
            replacement['name'] = remote.get('name', 'Foreign')
            candidate['remotes'][index] = replacement
            for mapping in candidate.get('mappings', []):
                if mapping['remote_id'] == remote['id']:
                    mapping['remote_id'] = replacement['id']
        candidate.pop('hysteria_ports', None)
        if candidate != previous:
            m.save(candidate)
    except BaseException:
        for identifier in replacements:
            ssh.remove(identifier)
        raise
    # Only authenticated, committed replacements may retire existing services.
    for identifier in old_ids:
        ssh.remove(identifier, keep_keys=True)
    clean_removed_services()
