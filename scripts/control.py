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
    info.update(control_version=1, capabilities=['zero', 'hedioum', 'ensure_transport'],
                hedioum_mimic=config.get('hedioum_mimic', 'tls'), hedioum_server_name=config.get('hedioum_server_name', ''),
                hedioum_exits=[dict(e, port=ports[e['id']]) for e in config.get('exits', []) if e['id'] in ports])
    return info


def ensure_transport(protocol):
    import operations as ops
    import hysteria_transport as hy
    if protocol not in ('zero', 'ssh', 'hedioum', *hy.PROTOCOLS):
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
        if protocol in hy.PROTOCOLS:
            before = copy.deepcopy(config)
            ports = config.setdefault('hysteria_ports', {})
            if protocol not in ports:
                port = ops.free_port('udp')
                while port in ports.values():
                    port = ops.free_port('udp')
                ports[protocol] = port
            active = subprocess.run(['systemctl', 'is-active', '--quiet', f'poolbridge-{protocol}.service']).returncode == 0
            path = ssh.ETC / f'{protocol}.json'
            desired = hy.server_config(config, protocol, ports[protocol])
            try:
                matches = json.loads(path.read_text()) == desired
            except (OSError, ValueError):
                matches = False
            if config != before or not active or not matches:
                # Only sidecar metadata changes. Validate and persist without
                # restarting the TLS backend or other clients' SSH connections.
                fd, temporary = tempfile.mkstemp(dir=m.ETC, prefix='.control-')
                try:
                    with os.fdopen(fd, 'w') as stream:
                        json.dump(config, stream)
                    m.run(m.CORE, 'check', '-config', temporary, capture_output=True)
                    hy.install()
                    ssh.write(path, json.dumps(desired))
                    try:
                        hy.service(f'poolbridge-{protocol}.service', 'server', path)
                        os.replace(temporary, m.CONFIG)
                    except BaseException:
                        if protocol not in before.get('hysteria_ports', {}):
                            subprocess.run(['systemctl', 'disable', '--now', f'poolbridge-{protocol}.service'], capture_output=True)
                            (ssh.UNITS / f'poolbridge-{protocol}.service').unlink(missing_ok=True)
                        raise
                finally:
                    Path(temporary).unlink(missing_ok=True)
    return metadata()


def dispatch(request):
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
