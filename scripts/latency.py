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
