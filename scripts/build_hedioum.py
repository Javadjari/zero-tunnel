#!/usr/bin/env python3
"""Build the GPL-3.0 Hedioum component in CI, never on a low-memory VPS.

This only changes buffering and optional UDP warm-up. Auth/crypto/wire code is
left untouched. Release contains the complete modified source and build recipe.
"""
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import urllib.request

COMMIT = 'b0f237f45adff84492a894cc19097e51121c72c8'
SOURCE_SHA256 = '9069809ccbeae7d7c259f16cab2d6ff6446131f606dd2c6c90c49349a2aa7b2a'
TAG = 'hedioum-v0.11.1-pb1'


def replace(path, before, after):
    text = path.read_text()
    if text.count(before) != 1:
        raise ValueError('Pinned upstream source changed: '+str(path.name))
    path.write_text(text.replace(before, after))


def patch(source):
    replace(source/'internal/ingress/dial.go', 'c.MaxStreamWindowSize = 16 << 20', 'c.MaxStreamWindowSize = 1 << 20')
    replace(source/'internal/egress/server.go', 'yamuxCfg.MaxStreamWindowSize = 4 * 1024 * 1024', 'yamuxCfg.MaxStreamWindowSize = 1 * 1024 * 1024')
    path = source/'internal/pool/manager.go'
    replace(path, '\t"net"\n', '\t"net"\n\t"os"\n')
    replace(path, '\thm.pools[cfg.Alias] = &nodePools{',
            '\tudpMin, udpMax := udpMinConns, udpMaxConns\n\tif os.Getenv("POOLBRIDGE_TCP_ONLY") == "1" { udpMin, udpMax = 0, 0 }\n\thm.pools[cfg.Alias] = &nodePools{')
    replace(path, 'newNodePool(cfg, "udp", udpMinConns, udpMaxConns, dialer, lifecycle)',
            'newNodePool(cfg, "udp", udpMin, udpMax, dialer, lifecycle)')
    replace(path, 'if currentActive == 0 {', 'if currentActive == 0 && np.minConnections > 0 {')
    replace(source/'cmd/hedioum/main.go', 'const AppVersion = "v0.11.1"', 'const AppVersion = "v0.11.1-pb1"')


def main():
    output = Path('dist/hedioum').resolve()
    output.mkdir(parents=True, exist_ok=True)
    url = 'https://codeload.github.com/hedioum/Hedioum-Pool-Tunnel/tar.gz/'+COMMIT
    with urllib.request.urlopen(url, timeout=90) as response:
        archive = response.read(20*1024*1024+1)
    if hashlib.sha256(archive).hexdigest() != SOURCE_SHA256:
        raise ValueError('Upstream source checksum mismatch')
    with tempfile.TemporaryDirectory(prefix='poolbridge-hedioum-build-') as folder:
        source = Path(folder)/'source'
        source.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
            for member in tar.getmembers():
                parts = PurePosixPath(member.name).parts[1:]
                if not parts:
                    continue
                if '..' in parts or member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    raise ValueError('Unsafe upstream archive entry')
                target = source.joinpath(*parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(member) as stream:
                        target.write_bytes(stream.read())
        patch(source)
        env = dict(os.environ, CGO_ENABLED='0', GOMAXPROCS='2', GOGC='50', GOTOOLCHAIN='local')
        subprocess.run(['go', 'test', '-p', '2', './internal/mimic', './internal/securestream', './internal/pool', './internal/ingress', './internal/egress'], cwd=source, env=env, check=True)
        checksums = []
        for arch in ('amd64', 'arm64'):
            binary = output/('hedioum-linux-'+arch)
            subprocess.run(['go', 'build', '-p', '2', '-trimpath', '-buildvcs=false', '-ldflags=-s -w', '-o', str(binary), './cmd/hedioum'],
                           cwd=source, env=dict(env, GOOS='linux', GOARCH=arch), check=True)
            checksums.append(hashlib.sha256(binary.read_bytes()).hexdigest()+'  '+binary.name)
        # Corresponding source, GPL license and exact patch recipe travel with
        # the binary; recipients can reproduce or modify this separate component.
        (source/'POOLBRIDGE_BUILD.py').write_bytes(Path(__file__).read_bytes())
        (source/'POOLBRIDGE_BUILD.txt').write_text('Upstream commit: '+COMMIT+'\nGo 1.26.10; CGO_ENABLED=0; go build -p 2 -trimpath -buildvcs=false -ldflags="-s -w" ./cmd/hedioum\n')
        with tarfile.open(output/(TAG+'-source.tar.gz'), 'w:gz') as tar:
            tar.add(source, arcname=TAG)
        sums = '\n'.join(checksums)+'\n'
        (output/'SHA256SUMS').write_text(sums)
        print(sums, flush=True)


if __name__ == '__main__':
    main()
