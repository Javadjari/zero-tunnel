"""Allowlisted SSH control RPC. Never executes SSH_ORIGINAL_COMMAND as a shell."""
import copy
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import manager as m
import ssh_transport as ssh
import credentials

KEY_ID = None


def metadata():
    result = subprocess.run([m.CORE, 'ssh-info', '-config', str(m.CONFIG)],
                            check=True, capture_output=True, text=True, timeout=10)
    info = json.loads(result.stdout)
    config = credentials.view(m.load(), KEY_ID)
    ports = config.get('hedioum_ports', {})
    info.update(control_version=1, capabilities=['ssh', 'hedioum', 'backpack-v1', 'reverse-v1', 'reverse-v2', 'ensure_transport'],
                hedioum_mimic=config.get('hedioum_mimic', 'tls'), hedioum_server_name=config.get('hedioum_server_name', ''),
                hedioum_exits=[dict(e, port=ports[e['id']]) for e in config.get('exits', []) if e['id'] in ports])
    return info


def ensure_transport(protocol):
    import operations as ops
    if protocol not in ('ssh', 'hedioum'):
        raise ValueError('Unsupported transport')
    with ops.locked():
        config = m.load()
        credentials.view(config, KEY_ID)
        if config.get('role') != 'foreign':
            raise ValueError('Control endpoint requires foreign role')
        if protocol == 'hedioum':
            import hedioum_transport as hd
            before = copy.deepcopy(config)
            profile = credentials.view(config, KEY_ID) if KEY_ID else config
            try:
                hd.ensure(profile)
                credentials.save_ports(config, profile)
                m.atomic_bytes(m.CONFIG, json.dumps(config).encode())
            except BaseException:
                hd.server(before)
                raise
        m.run('systemctl', 'start', m.SERVICE, capture_output=True, timeout=15)
    return metadata()


def dispatch(request):
    if isinstance(request, dict) and request.get('action') in ('reverse_apply', 'reverse_remove', 'reverse_status'):
        import reverse_transport as rt
        import operations as ops
        expected = {'action', 'id', 'engine', 'callback', 'public', 'local_port'} if request['action'] == 'reverse_apply' else {'action', 'id'}
        if set(request) != expected: raise ValueError('Invalid native control schema')
        ssh.remote_id(request['id'])
        with ops.locked():
            config = m.load()
            credentials.view(config, KEY_ID)
            if config.get('role') != 'foreign': raise ValueError('Native control requires foreign role')
            if request['action'] == 'reverse_status':
                return rt.status_foreign(config, request['id'], key_id=KEY_ID)
            if request['action'] == 'reverse_apply':
                m.run('systemctl', 'start', m.SERVICE, capture_output=True, timeout=15)
                rt.apply_foreign(config, request, key_id=KEY_ID)
            else:
                rt.remove_foreign(config, request['id'], key_id=KEY_ID)
        return metadata()
    if isinstance(request, dict) and request.get('action') in ('backpack_apply', 'backpack_remove', 'backpack_status'):
        import backpack_transport as bp
        import operations as ops
        apply = request['action'] == 'backpack_apply'
        expected = {'action', 'id', 'callback', 'mode'} if apply else {'action', 'id'}
        if set(request) != expected:
            raise ValueError('Invalid BackPack control schema')
        ssh.remote_id(request['id'])
        with ops.locked():
            config = m.load()
            credentials.view(config, KEY_ID)
            if config.get('role') != 'foreign':
                raise ValueError('BackPack control requires foreign role')
            if request['action'] == 'backpack_status':
                return bp.status_foreign(config, request['id'], key_id=KEY_ID)
            if apply:
                m.run('systemctl', 'start', m.SERVICE, capture_output=True, timeout=15)
                bp.apply_foreign(config, request['id'], request['callback'], request['mode'], key_id=KEY_ID)
            else:
                bp.remove_foreign(config, request['id'], key_id=KEY_ID)
        return metadata()
    if not isinstance(request, dict) or set(request) != {'action', 'protocol'} or request['action'] != 'ensure_transport':
        raise ValueError('Only ensure_transport with a supported protocol is allowed')
    return ensure_transport(request['protocol'])


def main():
    # Bound incomplete input even from an authenticated but broken client.
    global KEY_ID
    signal.alarm(120)
    try:
        if len(sys.argv) != 1:
            if len(sys.argv) != 3 or sys.argv[1] != '--key-id':
                raise ValueError('Invalid credential scope')
            KEY_ID = credentials.identifier(sys.argv[2])
        if os.environ.get('SSH_ORIGINAL_COMMAND') != 'poolbridge-control-v1':
            result = metadata()  # Retain the v0.2 info/forced-command contract.
        else:
            line = sys.stdin.buffer.readline(4097)
            if len(line) > 4096 or not line.endswith(b'\n'):
                raise ValueError('Expected one JSON line of at most 4096 bytes')
            result = dispatch(json.loads(line))
        print(json.dumps(result), flush=True)
    except Exception as error:
        # No tracebacks, token material, or arbitrary subprocess stderr on RPC.
        message = str(error) if isinstance(error, ValueError) else 'Foreign setup failed; inspect poolbridge transport service logs on foreign server'
        print(json.dumps({'error': message[:300]}), flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
