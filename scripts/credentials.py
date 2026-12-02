"""Named credentials with isolated SSH listeners and native sidecars."""
import copy
import re


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{12}', value):
        raise ValueError('Invalid API key identifier')
    return value


def entry(config, key_id):
    identifier(key_id)
    key = next((k for k in config.get('api_keys', []) if k['id'] == key_id), None)
    if key is None:
        raise ValueError('API key is revoked or unavailable')
    return key


def view(config, key_id=None):
    result = copy.deepcopy(config)
    result.pop('api_keys', None)
    if key_id:
        key = entry(config, key_id)
        result.update(token=key['token'], ssh_port=key['ssh_port'], _credential_id=key_id,
                      hedioum_ports=copy.deepcopy(key.get('hedioum_ports', {})))
    return result


def profiles(config):
    return [view(config)] + [view(config, k['id']) for k in config.get('api_keys', [])]


def suffix(config):
    return '-key-'+identifier(config['_credential_id']) if config.get('_credential_id') else ''


def save_ports(config, profile):
    target = entry(config, profile['_credential_id']) if profile.get('_credential_id') else config
    target['hedioum_ports'] = copy.deepcopy(profile.get('hedioum_ports', {}))


def public(config):
    return [{k: key[k] for k in ('id', 'name', 'created', 'ssh_port')} |
            {'last_four': key['token'][-4:]} for key in config.get('api_keys', [])]


def stop_listener(key_id):
    import ssh_transport as ssh
    import subprocess
    unit = 'poolbridge-ssh-key-'+identifier(key_id)+'.service'
    subprocess.run(['systemctl', 'disable', '--now', unit], check=True, capture_output=True)
    (ssh.UNITS/unit).unlink(missing_ok=True)
    for name in ('ssh-host-key', 'ssh-authorized-keys', 'sshd_config'):
        (ssh.ETC/(name+'-key-'+key_id)).unlink(missing_ok=True)
    ssh.command('systemctl', 'daemon-reload')
