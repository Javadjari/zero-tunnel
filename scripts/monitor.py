"""Host counters and authenticated tunnel probes. Host traffic is not billing data."""
from collections import deque
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import threading
import time


class Monitor:
    def __init__(self, directory):
        self.directory = directory
        self.lock = threading.Lock()
        self.history = deque(maxlen=90)
        self.remotes = {}
        self.previous = None
        self.stop = threading.Event()
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.pending = {}
        self.ping_cache = {}
        self.ping_lock = threading.Lock()
        self.checks = {}
        try:
            with closing(sqlite3.connect(str(directory / 'metrics.sqlite3'))) as database, database:
                database.execute('CREATE TABLE IF NOT EXISTS samples (time REAL PRIMARY KEY, payload TEXT NOT NULL)')
                rows = database.execute('SELECT payload FROM samples ORDER BY time DESC LIMIT 90').fetchall()
                self.history.extend(json.loads(row[0]) for row in reversed(rows))
        except (OSError, sqlite3.Error):
            pass

    def start(self):
        threading.Thread(target=self.loop, daemon=True).start()

    def snapshot(self, history=True):
        import resource_budget
        budget = resource_budget.snapshot()
        with self.lock:
            return {'budget': budget, 'latest': dict(self.history[-1]) if self.history else None,
                    'history': list(self.history) if history else [], 'remotes': dict(self.remotes),
                    'checks': {key: list(value) for key, value in self.checks.items()}}

    def history_window(self, seconds):
        if seconds not in (900, 3600, 21600, 86400):
            raise ValueError('Choose a supported monitoring window')
        start, bucket = time.time()-seconds, max(10, seconds//360)
        try:
            with closing(sqlite3.connect(str(self.directory / 'metrics.sqlite3'), timeout=2)) as database:
                rows = database.execute('SELECT payload FROM samples WHERE time IN '
                    '(SELECT MAX(time) FROM samples WHERE time >= ? GROUP BY CAST(time / ? AS INTEGER)) '
                    'ORDER BY time LIMIT 361', (start, bucket)).fetchall()
            return [json.loads(row[0]) for row in rows]
        except (OSError, sqlite3.Error, ValueError):
            with self.lock:
                return [dict(row) for row in self.history if row['time'] >= start]

    def sample(self):
        now = time.time()
        cpu = [int(v) for v in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
        memory = {line.split(':')[0]: int(line.split()[1])*1024 for line in Path('/proc/meminfo').read_text().splitlines() if len(line.split()) >= 2}
        rx = tx = errors = drops = 0
        interfaces = []
        for line in Path('/proc/net/dev').read_text().splitlines()[2:]:
            name, fields = line.split(':')
            if name.strip() == 'lo':
                continue
            values = fields.split()
            rx += int(values[0]); tx += int(values[8])
            errors += int(values[2])+int(values[10]); drops += int(values[3])+int(values[11])
            interfaces.append({'name': name.strip(), 'rx_bytes': int(values[0]), 'tx_bytes': int(values[8])})
        busy, total = sum(cpu) - cpu[3] - cpu[4], sum(cpu)
        result = {'time': now, 'cpu': None, 'rx_bps': 0, 'tx_bps': 0,
                  'memory_used': memory['MemTotal']-memory.get('MemAvailable', memory.get('MemFree', 0)),
                  'memory_total': memory['MemTotal'], 'uptime': float(Path('/proc/uptime').read_text().split()[0]),
                  'load': os.getloadavg()[0], 'disk_used': shutil.disk_usage('/').used,
                  'disk_total': shutil.disk_usage('/').total, 'rx_bytes': rx, 'tx_bytes': tx}
        import resource_budget
        budget = resource_budget.snapshot()
        result.update(memory_available=memory.get('MemAvailable', memory.get('MemFree', 0)),
                      swap_total=memory.get('SwapTotal', 0), swap_used=memory.get('SwapTotal', 0)-memory.get('SwapFree', 0),
                      cpu_count=os.cpu_count(), loads=list(os.getloadavg()), network_errors=errors, network_drops=drops,
                      interfaces=interfaces, managed_memory=budget['current'], managed_limit=budget['limit'])
        for kind in ('cpu', 'memory', 'io'):
            try:
                line = next(line for line in Path('/proc/pressure/'+kind).read_text().splitlines() if line.startswith('some '))
                result[kind+'_pressure'] = float(dict(item.split('=') for item in line.split()[1:])['avg10'])
            except (OSError, ValueError, KeyError, StopIteration):
                result[kind+'_pressure'] = None
        try:
            events = dict(line.split() for line in Path('/sys/fs/cgroup/poolbridge.slice/memory.events').read_text().splitlines())
            result['oom_kills'] = int(events.get('oom_kill', 0))
            result['memory_high_events'] = int(events.get('high', 0))
        except (OSError, ValueError):
            pass
        if self.previous:
            old_time, old_busy, old_total, old_rx, old_tx = self.previous
            elapsed = max(0.001, now-old_time)
            result['cpu'] = round(100*max(0, busy-old_busy)/max(1, total-old_total), 1)
            result['rx_bps'] = max(0, (rx-old_rx)*8/elapsed)
            result['tx_bps'] = max(0, (tx-old_tx)*8/elapsed)
        self.previous = (now, busy, total, rx, tx)
        return result

    def probe(self, remote):
        import manager as m
        started = time.monotonic()
        try:
            # Reuse warm native SOCKS listeners; never launch a vendor process
            # or create a transient systemd unit during periodic monitoring.
            info = m.inventory(dict(remote, timeout=5, lightweight=True))
            result = {'online': True, 'latency_ms': round((time.monotonic()-started)*1000, 2), 'checked_at': time.time(), **info}
        except Exception as error:
            message = str(error)[:450] if isinstance(error, ValueError) else 'API unreachable; inspect tunnel logs'
            result = {'online': False, 'checked_at': time.time(), 'error': message}
        if remote.get('endpoint'):
            import latency
            host, _ = m.ssh_transport.endpoint(remote['endpoint'])
            with self.ping_lock:
                cached = self.ping_cache.get(host)
                if not cached or time.time()-cached['checked_at'] > 60:
                    cached = latency.ping(host)
                    if len(self.ping_cache) >= 64: self.ping_cache.clear()
                    self.ping_cache[host] = cached
            result['ping'] = cached
            # Separate the SSH control port from data-plane authentication.
            _, port = m.ssh_transport.endpoint(remote['endpoint'])
            started = time.monotonic()
            try:
                with socket.create_connection((host, port), timeout=2):
                    result['control_tcp'] = {'ok': True, 'ms': round((time.monotonic()-started)*1000, 2)}
            except OSError as error:
                result['control_tcp'] = {'ok': False, 'error': type(error).__name__}

        return result

    def loop(self):
        import manager as m
        import hashlib
        import ssl
        while not self.stop.is_set():
            try:
                sample = self.sample()
                with self.lock:
                    self.history.append(sample)
                with closing(sqlite3.connect(str(self.directory / 'metrics.sqlite3'), timeout=2)) as database, database:
                    database.execute('INSERT OR REPLACE INTO samples VALUES (?, ?)', (sample['time'], json.dumps(sample)))
                    database.execute('DELETE FROM samples WHERE time < ?', (time.time()-7*86400,))
                if m.CONFIG.exists():
                    config = m.load()
                    remotes = config.get('remotes', [])
                    if config['role'] == 'foreign':
                        der = ssl.PEM_cert_to_DER_cert(Path(config['cert']).read_text())
                        port = config['listen'].rsplit(':', 1)[1]
                        remotes = [{'id': 'local', 'address': '127.0.0.1:'+port, 'token': config['token'], 'fingerprint': hashlib.sha256(der).hexdigest()}]
                    valid = {r['id'] for r in remotes}
                    for identifier in list(self.pending):
                        if identifier not in valid:
                            self.pending.pop(identifier).cancel()
                    with self.lock:
                        self.remotes = {key: value for key, value in self.remotes.items() if key in valid}
                        self.checks = {key: value for key, value in self.checks.items() if key in valid}
                    for remote in remotes:
                        identifier = remote['id']
                        future = self.pending.get(identifier)
                        if future and future.done():
                            with self.lock:
                                self.remotes[identifier] = future.result()
                                check = self.remotes[identifier]
                                self.checks.setdefault(identifier, deque(maxlen=60)).append({
                                    'time': check['checked_at'], 'online': check['online'], 'latency_ms': check.get('latency_ms')})
                            del self.pending[identifier]
                        checked = self.remotes.get(identifier, {}).get('checked_at', 0)
                        if identifier not in self.pending and time.time()-checked > 30:
                            self.pending[identifier] = self.pool.submit(self.probe, remote)
            except (OSError, ValueError, sqlite3.Error, KeyError, TypeError):
                pass
            self.stop.wait(10)
