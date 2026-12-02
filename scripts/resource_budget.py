"""One host-wide cgroup budget, shared by every managed carrier and the panel."""
from pathlib import Path
import subprocess

MAX_BYTES = 500_000_000


def limit():
    try:
        total = int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines()
                         if line.startswith('MemTotal:'))) * 1024
        return min(MAX_BYTES, int(total * 0.45))
    except (OSError, StopIteration, ValueError):
        return MAX_BYTES


def slice_text():
    ceiling = limit()
    return ('[Unit]\nDescription=PoolBridge shared memory budget\n[Slice]\n'
            'MemoryAccounting=yes\nMemoryHigh='+str(int(ceiling * 0.8))+'\nMemoryMax='+str(ceiling)+
            '\nMemorySwapMax=0\nCPUAccounting=yes\nCPUWeight=20\nIOAccounting=yes\nIOWeight=20\nTasksMax=1024\n')


def snapshot():
    try:
        group = Path('/sys/fs/cgroup/poolbridge.slice')
        return {'current': int((group/'memory.current').read_text()), 'limit': int((group/'memory.max').read_text())}
    except (OSError, ValueError):
        pass
    try:
        result = subprocess.run(['systemctl', 'show', 'poolbridge.slice',
                                 '--property=MemoryCurrent,MemoryMax'], capture_output=True, text=True, timeout=3)
        fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        return {'current': int(fields['MemoryCurrent']), 'limit': int(fields['MemoryMax'])}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return {'current': None, 'limit': limit()}


def admit():
    state = snapshot()
    # Reserve headroom for startup and an old carrier during a safe switch.
    if state['current'] is not None and state['current'] + 48*1024*1024 > state['limit']:
        raise ValueError('Shared tunnel memory budget is nearly full; remove an unused path before adding another')
