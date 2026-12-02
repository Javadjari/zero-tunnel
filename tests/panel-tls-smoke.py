"""Exercise the real Certbot client and atomic TLS hot reload without public CA orders."""
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, '/usr/local/lib/poolbridge')
import panel
import panel_tls as tls

# Install and execute the real pinned client on both supported Ubuntu versions.
binary = tls.client(install=True)
assert 'certbot 5.10.0' in tls.run([binary, '--version']).stdout
help_text = tls.run([binary, '--help', 'all']).stdout
assert '--ip-address' in help_text and '--preferred-profile' in help_text

settings = panel.read_settings()
core_path = Path('/etc/poolbridge/server.crt')
core_cert = core_path.read_bytes() if core_path.exists() else None
name, ip = 'poolbridge-panel-8.8.8.8', '8.8.8.8'
source = Path('/etc/poolbridge/acme/config/live') / name
source.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as folder:
    # Explicit test certificate, not a publicly issued certificate or real IP ownership claim.
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                    '-nodes', '-days', '2', '-subj', '/CN=PoolBridge CI fixture',
                    '-addext', 'subjectAltName=IP:8.8.8.8,IP:127.0.0.1',
                    '-keyout', str(source/'privkey.pem'), '-out', str(source/'fullchain.pem')],
                   check=True, capture_output=True)
    before_pid = subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', panel.UNIT]).strip()
    tls.deploy(name, ip)
    ctx = ssl.create_default_context(cafile=str(source/'fullchain.pem'))
    conn = http.client.HTTPSConnection('127.0.0.1', settings['port'], context=ctx, timeout=10)
    conn.request('GET', settings['path'])
    response = conn.getresponse()
    assert response.status == 200
    response.read()
    conn.close()
    assert before_pid == subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', panel.UNIT]).strip()
    assert (core_path.read_bytes() if core_path.exists() else None) == core_cert, 'Tunnel certificate changed'
    cert, key = tls.paths()
    assert key.stat().st_mode & 0o777 == 0o600
    before_meta = tls.metadata_path().read_bytes()
    (source/'privkey.pem').write_text('broken-key')
    try:
        tls.deploy(name, ip)
        raise AssertionError('Mismatched key was accepted')
    except ssl.SSLError:
        pass
    assert tls.metadata_path().read_bytes() == before_meta
    # Timer lifecycle is exercised, but no public renewal order is ever made.
    panel.m.atomic_bytes(panel.m.ETC/'panel-acme.json', json.dumps({'name': name, 'ip': ip}).encode())
    # Validate units without activating a fixture lineage against the public CA.
    with patch.object(tls, 'run'):
        tls.restore_timer()
    subprocess.run(['systemd-analyze', 'verify', str(panel.m.ssh_transport.UNITS/(tls.RENEW+'.service')),
                    str(panel.m.ssh_transport.UNITS/(tls.RENEW+'.timer'))], check=True, capture_output=True)
    tls.uninstall()
    assert not (panel.m.ssh_transport.UNITS/(tls.RENEW+'.timer')).exists()
    (panel.m.ETC/'panel-acme.json').unlink()
    tls.metadata_path().unlink()
    subprocess.run(['systemctl', 'restart', panel.UNIT], check=True)
    time.sleep(2)
print('Pinned Certbot IP flags, real verified HTTPS hot reload, private permissions and timer cleanup passed; no public certificate ordered.')
