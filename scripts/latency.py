"""ICMP RTT is independent of TLS/API response time and tunnel health."""
import ipaddress
import os
import re
import subprocess
import time


def ping(host):
    host = str(ipaddress.ip_address(host))
    result = {'method': 'ICMP', 'host': host, 'checked_at': time.time(),
              'rtt_ms': None, 'loss_percent': None, 'samples': 3}
    try:
        response = subprocess.run(['ping', '-n', '-c', '3', '-i', '0.2', '-W', '1', '-w', '4', host],
                                  capture_output=True, text=True, timeout=5,
                                  env={**os.environ, 'LC_ALL': 'C'})
    except (OSError, subprocess.SubprocessError):
        return dict(result, error='ICMP unavailable')
    loss = re.search(r'([\d.]+)% packet loss', response.stdout)
    if loss:
        result['loss_percent'] = float(loss.group(1))
    rtt = re.search(r'(?:rtt|round-trip).*?=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)', response.stdout)
    if rtt:
        result.update(min_ms=float(rtt[1]), rtt_ms=float(rtt[2]), max_ms=float(rtt[3]), jitter_ms=float(rtt[4]))
    else:
        result['error'] = 'No ICMP reply; this does not imply a failed tunnel'
    return result


def tcp_control(host, port):
    import socket
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=2):
            return {'ok': True, 'ms': round((time.monotonic()-started)*1000, 2)}
    except OSError as error:
        return {'ok': False, 'error': type(error).__name__}


def route_test(remote):
    """Three authenticated samples, no speed test or extra carrier process."""
    import manager as m
    import statistics
    samples = []
    for _ in range(3):
        started = time.monotonic()
        try:
            m.inventory(dict(remote, timeout=3, lightweight=True))
            samples.append(round((time.monotonic()-started)*1000, 2))
        except Exception:
            samples.append(None)
    good = [v for v in samples if v is not None]
    result = {'name': remote['name'], 'protocol': remote.get('transport', 'legacy'), 'ok': len(good)==3,
              'samples': samples, 'api_loss': round(100*(3-len(good))/3, 1),
              'ms': round(statistics.mean(good),2) if good else None,
              'jitter_ms': round(statistics.pstdev(good),2) if len(good)>1 else None}
    if remote.get('endpoint'):
        host, port = m.ssh_transport.endpoint(remote['endpoint'])
        result.update(ping=ping(host), control_tcp=tcp_control(host, port))
    return result
