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


def metadata():
    result = subprocess.run([m.CORE, 'ssh-info', '-config', str(m.CONFIG)],
                            check=True, capture_output=True, text=True, timeout=10)
    info = json.loads(result.stdout)
    config = m.load()
    ports = config.get('hedioum_ports', {})
    info.update(control_version=1, capabilities=['ssh', 'hedioum', 'backpack-v1', 'ensure_transport'],
                hedioum_mimic=config.get('hedioum_mimic', 'tls'), hedioum_server_name=config.get('hedioum_server_name', ''),
                hedioum_exits=[dict(e, port=ports[e['id']]) for e in config.get('exits', []) if e['id'] in ports])
    return info


def ensure_transport(protocol):
    import operations as ops
    if protocol not in ('ssh', 'hedioum'):
        raise ValueError('Unsupported transport')
    with ops.locked():
        config = m.load()
        if config.get('role') != 'foreign':
            raise ValueError('Control endpoint requires foreign role')
        if protocol == 'hedioum':
            import hedioum_transport as hd
            before = copy.deepcopy(config)
            try:
                hd.ensure(config)
                m.atomic_bytes(m.CONFIG, json.dumps(config).encode())
            except BaseException:
                hd.server(before)
                raise
        m.run('systemctl', 'start', m.SERVICE, capture_output=True, timeout=15)
    return metadata()


def dispatch(request):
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
            if config.get('role') != 'foreign':
                raise ValueError('BackPack control requires foreign role')
            if request['action'] == 'backpack_status':
                return bp.status_foreign(config, request['id'])
            if apply:
                m.run('systemctl', 'start', m.SERVICE, capture_output=True, timeout=15)
                bp.apply_foreign(config, request['id'], request['callback'], request['mode'])
            else:
                bp.remove_foreign(config, request['id'])
        return metadata()
    if not isinstance(request, dict) or set(request) != {'action', 'protocol'} or request['action'] != 'ensure_transport':
        raise ValueError('Only ensure_transport with a supported protocol is allowed')
    return ensure_transport(request['protocol'])


def main():
    # Bound incomplete input even from an authenticated but broken client.
    signal.alarm(120)
    try:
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
