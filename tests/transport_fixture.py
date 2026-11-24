"""Two isolated server roles on one disposable Linux/systemd CI runner."""
from contextlib import contextmanager
from pathlib import Path
import secrets
import subprocess
import tempfile


@contextmanager
def iran_role(m):
    ssh = m.ssh_transport
    original = (m.ETC, m.CONFIG, m.SERVICE, ssh.ETC, m.SOURCE)
    with tempfile.TemporaryDirectory(prefix='poolbridge-ci-iran-', dir='/etc') as folder:
        root = Path(folder)
        unit = 'poolbridge-ci-iran-'+secrets.token_hex(4)+'.service'
        m.ETC, m.CONFIG, m.SERVICE, ssh.ETC = root, root/'config.json', unit, root
        ssh.write(ssh.UNITS/unit, '[Service]\nExecStart='+m.CORE+' serve -config '+str(m.CONFIG)+'\nSlice=poolbridge.slice\nMemoryMax=128M\nEnvironment=GOMEMLIMIT=64MiB\n[Install]\nWantedBy=multi-user.target\n', 0o644)
        m.SOURCE = root/'source'
        (m.SOURCE/'scripts').mkdir(parents=True)
        (m.SOURCE/'scripts'/'poolbridge.service').write_text((ssh.UNITS/unit).read_text())
        (m.SOURCE/'scripts'/'poolbridge.slice').write_bytes((original[4]/'scripts'/'poolbridge.slice').read_bytes())
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
        try:
            m.save({'role': 'iran', 'allow_private': True, 'remotes': [], 'mappings': []})
            yield
        finally:
            for path in (root/'ssh').glob('*'):
                if path.is_dir():
                    ssh.remove(path.name)
            subprocess.run(['systemctl', 'disable', '--now', unit], capture_output=True)
            (ssh.UNITS/unit).unlink(missing_ok=True)
            subprocess.run(['systemctl', 'daemon-reload'], check=True)
            m.ETC, m.CONFIG, m.SERVICE, ssh.ETC, m.SOURCE = original
