#!/usr/bin/env bash
# Destructive only to PoolBridge's own installation. Intended for disposable CI runners.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" != resume ]]; then
bash install.sh --no-setup
/usr/local/lib/poolbridge/poolbridge-core cert -dir /etc/poolbridge
python3 - <<'PY'
import json, os, secrets
config = {
    'role': 'foreign', 'listen': '127.0.0.1:19443', 'token': secrets.token_urlsafe(32),
    'cert': '/etc/poolbridge/server.crt', 'key': '/etc/poolbridge/server.key',
    'exits': [{'id': 'test', 'name': 'test', 'ip': '10.0.0.2'}]
}
with open('/etc/poolbridge/config.json', 'w') as f:
    json.dump(config, f)
os.chmod('/etc/poolbridge/config.json', 0o600)
PY
systemctl start poolbridge
sleep 2
systemctl is-active --quiet poolbridge
python3 tests/ssh-smoke.py
python3 tests/credentials-smoke.py
fi
if [[ "${1:-}" == prepare ]]; then exit 0; fi
if [[ "${1:-}" != resume ]]; then
python3 tests/new-carriers-smoke.py
fi
python3 tests/reverse-smoke.py
python3 tests/backpack-smoke.py
python3 tests/upgrade-smoke.py
python3 tests/hedioum-smoke.py
python3 tests/panel-smoke.py
before="$(sha256sum /etc/poolbridge/config.json)"
poolbridge update --source "$PWD"
[[ "$before" == "$(sha256sum /etc/poolbridge/config.json)" ]]
systemctl is-active --quiet poolbridge
# A late panel-install failure must restore the running core and previous panel.
python3 - <<'PY'
from pathlib import Path
import shutil, subprocess, tempfile
old_panel = Path('/etc/poolbridge/panel.json').read_bytes()
with tempfile.TemporaryDirectory(prefix='poolbridge-rollback-') as folder:
    source = Path(folder) / 'source'
    shutil.copytree(Path.cwd(), source, ignore=shutil.ignore_patterns('.git', 'dist', '__pycache__'))
    with (source / 'scripts/panel.py').open('a') as stream:
        stream.write('\nif __name__ == "__main__":\n    raise SystemExit("simulated late panel installer failure")\n')
    result = subprocess.run(['bash', str(source / 'install.sh'), '--update', '--no-setup'])
    assert result.returncode != 0, 'Expected installer rollback'
assert Path('/etc/poolbridge/panel.json').read_bytes() == old_panel
subprocess.run(['systemctl', 'is-active', '--quiet', 'poolbridge'], check=True)
subprocess.run(['systemctl', 'is-active', '--quiet', 'poolbridge-panel'], check=True)
PY
# Occupied port: manager must restore the previous config and restart the old service.
python3 - <<'PY'
import importlib.util, socket
spec = importlib.util.spec_from_file_location('manager', '/usr/local/lib/poolbridge/manager.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
old = m.CONFIG.read_bytes()
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    new = m.load()
    new['listen'] = '127.0.0.1:' + str(listener.getsockname()[1])
    try:
        m.save(new)
    except RuntimeError:
        pass
    else:
        raise AssertionError('Expected failed service startup')
assert m.CONFIG.read_bytes() == old
PY
systemctl is-active --quiet poolbridge
poolbridge uninstall
[[ -f /etc/poolbridge/config.json ]]
[[ ! -f /etc/systemd/system/poolbridge.service ]]
[[ ! -f /etc/systemd/system/poolbridge-ssh.service ]]
[[ ! -f /etc/systemd/system/poolbridge-panel.service ]]
! compgen -G '/etc/systemd/system/poolbridge-link-*.service' >/dev/null
! compgen -G '/etc/systemd/system/poolbridge-hedioum-*.service' >/dev/null
bash install.sh --no-setup
systemctl is-active --quiet poolbridge
systemctl is-active --quiet poolbridge-ssh
systemctl is-active --quiet poolbridge-panel
python3 - <<'PY'
import sys
from unittest.mock import patch
sys.path.insert(0, '/usr/local/lib/poolbridge')
import backpack_transport as bp
import reverse_transport as rt
with patch.object(bp.urllib.request, 'urlopen', side_effect=AssertionError('Offline reinstall must use the pinned cache')):
    bp.install()
    for kind in rt.ENGINES:
        rt.install(kind)
print('BackPack pinned cache reused after uninstall/reinstall without a network download.')
print('Rathole and FRP pinned archives reused after uninstall/reinstall without a network download.')
PY
poolbridge uninstall --purge
[[ ! -e /etc/poolbridge ]]
[[ ! -e /var/cache/poolbridge ]]
