"""Four concurrent carriers to one foreign, real egress, shared cgroup and recovery."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, '/usr/local/lib/poolbridge')
import manager as m
import operations as ops
import reverse_transport as rt
import resource_budget
from transport_fixture import iran_role
from data_path import transfer

original = json.loads(m.CONFIG.read_text())
foreign_path = m.CONFIG
foreign = m.load()
assigned = {address['local'] for interface in json.loads(subprocess.check_output(['ip', '-j', 'address', 'show', 'dev', 'lo']))
            for address in interface.get('addr_info', [])}
for ip in ('11.79.0.1', '11.79.0.2', '11.79.0.3'):
    if ip not in assigned:
        subprocess.run(['ip', 'address', 'add', ip+'/32', 'dev', 'lo'], check=True)
foreign['exits'] = [{'id': 'native-a', 'name': 'A', 'ip': '11.79.0.2'}, {'id': 'native-b', 'name': 'B', 'ip': '11.79.0.3'}]
m.save(foreign)
subprocess.run(['systemctl', 'set-property', '--runtime', 'poolbridge.slice',
                'MemoryMax='+str(resource_budget.limit()), 'MemoryHigh='+str(int(resource_budget.limit()*0.8))], check=True)
markers = []
for kind in rt.ENGINES:
    folder = Path('/etc')/kind
    folder.mkdir(exist_ok=True)
    marker = folder/'poolbridge-ci-independent.txt'
    marker.write_text('leave independent install alone\n')
    markers.append(marker)


def prop(unit, key):
    return subprocess.check_output(['systemctl', 'show', unit, '--property='+key, '--value'], text=True).strip()


try:
    with iran_role(m):
        address = '127.0.0.1:'+str(foreign['ssh_port'])
        before_inspection = m.CONFIG.read_bytes()
        found = ops.execute('inspect_server', {'address':address, 'token':foreign['token']})
        assert {e['id'] for e in found['exits']} == {'native-a','native-b'}
        assert m.CONFIG.read_bytes() == before_inspection
        paths, reserved = [], set()
        def unused():
            value = ops.free_port()
            while value in reserved: value = ops.free_port()
            reserved.add(value)
            return value
        for i, kind in enumerate(('ssh','rathole','frp','backpack')):
            path = {'protocol':kind,'port':unused(),'exit_id':foreign['exits'][i%2]['id']}
            if kind != 'ssh': path['callback'] = '127.0.0.1:'+str(unused())
            if kind == 'backpack': path['mode'] = 'tcpmux'
            paths.append(path)
        result = ops.execute('quick_add', {'name':'One foreign','address':address,'token':foreign['token'],'paths':paths})
        config = m.load();first = config['remotes'][0]
        assert len(config['remotes']) == len(config['mappings']) == len(result['paths']) == 4
        assert len({r['endpoint'] for r in config['remotes']}) == 1
        ports = [int(row['listen'].rsplit(':',1)[1]) for row in result['paths']]
        assert [row['exit_ip'] for row in result['paths']] == ['11.79.0.2','11.79.0.3','11.79.0.2','11.79.0.3']
        before_duplicate = m.CONFIG.read_bytes()
        try:
            ops.execute('add_mapping', {'remote_id':first['id'],'exit_id':'native-a','name':'duplicate','port':ports[0]})
            raise AssertionError('Expected duplicate SOCKS port rejection')
        except ValueError as error: assert 'SOCKS port' in str(error)
        assert m.CONFIG.read_bytes() == before_duplicate
        # Fail an extra path before commit: the four live paths and mappings survive.
        before = m.CONFIG.read_bytes()
        try:
            ops.execute('add_path', {'id': first['id'], 'protocol': 'rathole', 'reverse': config['remotes'][1]['reverse']})
            raise AssertionError('Expected occupied callback rejection')
        except ValueError: pass
        assert m.CONFIG.read_bytes() == before
        unit_names = [m.SERVICE, 'poolbridge.service']
        for remote in config['remotes'][1:3]:
            for role in ('server', 'client'):
                unit_names.append(rt.unit(remote['transport'], role, remote['id']))
        events = {name: prop(name, 'NRestarts') for name in unit_names}
        slice_group = Path('/sys/fs/cgroup'+prop('poolbridge.slice', 'ControlGroup'))
        before_oom = dict(line.split() for line in (slice_group/'memory.events').read_text().splitlines())['oom_kill']
        ceiling = int(prop('poolbridge.slice', 'MemoryMax'))
        assert ceiling <= 500_000_000, ceiling
        peak = 0
        deadline = time.monotonic()+245
        with ThreadPoolExecutor(max_workers=8) as pool:
            while time.monotonic() < deadline:
                futures = [pool.submit(transfer, ports[i%4], foreign['exits'][(i%4)%2]['ip'], 2*1024*1024) for i in range(8)]
                while not all(f.done() for f in futures):
                    peak = max(peak, int((slice_group/'memory.current').read_text()))
                    time.sleep(0.1)
                for future in futures: future.result()
                assert {name: prop(name, 'NRestarts') for name in unit_names} == events
        assert peak < ceiling, (peak, ceiling)
        assert dict(line.split() for line in (slice_group/'memory.events').read_text().splitlines())['oom_kill'] == before_oom
        print('245s FOUR-CARRIER soak: SSH + Rathole Noise + FRP TLS/Mux + BackPack; eight real SOCKS streams; combined cgroup peak bytes:', peak, 'ceiling:', ceiling, flush=True)
        # Recover deleted foreign clients using only Iran's management panel action.
        for remote in config['remotes'][1:3]:
            outside = rt.unit(remote['transport'], 'client', remote['id'])
            subprocess.run(['systemctl', 'stop', outside], check=True)
            (m.ssh_transport.UNITS/outside).unlink()
        result = ops.execute('repair', {})
        assert not result.get('degraded'), result
        for i, port in enumerate(ports): transfer(port, foreign['exits'][i%2]['ip'])
        # Edit a SOCKS port without changing its carrier or selected exit.
        edited = ops.free_port()
        ops.execute('edit_mapping', {'listen':'127.0.0.1:'+str(ports[0]),'name':'Edited port','port':edited})
        ports[0] = edited
        transfer(ports[0], foreign['exits'][0]['ip'])
        print('Quick setup: authenticated inspection, four atomic paths, duplicate SOCKS rejection and port editing passed.', flush=True)
        # Remove one path, leaving the other protocols' identical egress operational.
        removed = config['remotes'][1]
        ops.execute('remove_remote', {'id': removed['id']})
        assert removed['id'] not in json.loads(foreign_path.read_text()).get('reverse_links', {})
        for i in (0, 2, 3): transfer(ports[i], foreign['exits'][i%2]['ip'])
        for marker in markers: assert marker.read_text() == 'leave independent install alone\n'
        print('Native paths: Iran-only enrollment/repair/removal, rollback, multi-IP egress and simultaneous paths passed.', flush=True)
except BaseException:
    subprocess.run(['journalctl', '-u', 'poolbridge-rathole-*', '-u', 'poolbridge-frp-*', '-u', 'poolbridge-ssh*', '-n', '100', '--no-pager'])
    raise
finally:
    m.save(original)
