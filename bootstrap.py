#!/usr/bin/env python3
"""Download Zero Tunnel from GitHub, install it, and keep updates simple."""
import argparse
import getpass
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_REPO = 'Javadjari/zero-tunnel'
TOKEN_FILE = Path('/etc/poolbridge/github-token')
MAX_DOWNLOAD = 20 * 1024 * 1024
MAX_EXTRACTED = 100 * 1024 * 1024


class GitHubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != 'https' or parsed.hostname not in {'api.github.com', 'codeload.github.com', 'github.com'}:
            raise ValueError('GitHub download redirected to an unexpected host')
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and parsed.hostname != urllib.parse.urlsplit(req.full_url).hostname:
            redirected.remove_header('Authorization')
        return redirected


def download(repo, ref, token=None):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
        raise ValueError('Repository must be owner/name')
    url = f'https://api.github.com/repos/{repo}/tarball/{urllib.parse.quote(ref, safe="")}'
    request = urllib.request.Request(url, headers={
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'ZeroTunnel-installer',
        'X-GitHub-Api-Version': '2022-11-28',
    })
    if token: request.add_header('Authorization', 'Bearer ' + token)
    opener = urllib.request.build_opener(GitHubRedirect())
    try:
        with opener.open(request, timeout=60) as response:
            data = response.read(MAX_DOWNLOAD + 1)
    except urllib.error.HTTPError as error:
        if error.code in (401, 403, 404):
            raise RuntimeError(f'GitHub HTTP {error.code}: check the token, repository access, expiry, and Contents: read permission.') from None
        raise RuntimeError(f'GitHub download failed: HTTP {error.code}') from None
    if len(data) > MAX_DOWNLOAD:
        raise ValueError('Source archive exceeds the download size limit')
    return data


def extract_source(data, destination):
    """Extract regular files only, without links, devices, or traversal paths."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    total = 0
    archive_root = None
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for index, member in enumerate(archive):
            if index >= 5000:
                raise ValueError('Too many archive entries')
            path = PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts or '\\' in member.name or not path.parts:
                raise ValueError('Unsafe archive path')
            if archive_root is None:
                archive_root = path.parts[0]
            if path.parts[0] != archive_root:
                raise ValueError('Archive must have one root directory')
            if not member.isdir() and not member.isfile():
                raise ValueError('Archive links and special files are not allowed')
            if len(path.parts) == 1:
                if not member.isdir():
                    raise ValueError('Invalid archive root')
                continue
            target = destination.joinpath(*path.parts[1:])
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += member.size
            if member.size < 0 or total > MAX_EXTRACTED:
                raise ValueError('Extracted source is too large')
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open('xb') as output:
                while True:
                    chunk = source.read(128 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
            target.chmod(0o600)
    if not (destination / 'install.sh').is_file() or not (destination / 'go.mod').is_file():
        raise ValueError('Archive does not contain Zero Tunnel source')
    return destination


def read_token():
    # The initial one-line command passes the token in process memory, never argv.
    token = globals().get('BOOTSTRAP_TOKEN') or os.environ.pop('POOLBRIDGE_GITHUB_TOKEN', '')
    if not token and TOKEN_FILE.exists():
        if stat.S_IMODE(TOKEN_FILE.stat().st_mode) & 0o077:
            raise ValueError(f'{TOKEN_FILE} must have mode 600')
        token = TOKEN_FILE.read_text().strip()
    if not token:
        token = getpass.getpass('GitHub token (this repository, Contents: read only): ').strip()
    # GitHub tokens are opaque: installation tokens may contain dots or be long.
    # Reject control/whitespace characters without assuming a prefix or alphabet.
    if not isinstance(token, str) or not 20 <= len(token) <= 8192 or any(not 33 <= ord(c) <= 126 for c in token):
        raise ValueError('Invalid GitHub token format')
    return token


def save_token(token):
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    TOKEN_FILE.parent.chmod(0o700)
    fd, temporary = tempfile.mkstemp(dir=TOKEN_FILE.parent, prefix='.github-token-')
    try:
        with os.fdopen(fd, 'w') as output:
            output.write(token + '\n')
        os.replace(temporary, TOKEN_FILE)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default=DEFAULT_REPO)
    parser.add_argument('--ref', default='main')
    parser.add_argument('--update', action='store_true')
    parser.add_argument('--no-setup', action='store_true')
    parser.add_argument('--no-save-token', action='store_true')
    args = parser.parse_args()
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        parser.error('Run on Ubuntu with sudo/root')
    os.umask(0o077)
    token = None
    print(f'Downloading {args.repo} ({args.ref}) directly from GitHub...', flush=True)
    try:
        data = download(args.repo, args.ref)
    except RuntimeError as error:
        if not any(f'HTTP {code}:' in str(error) for code in (401, 403, 404)):
            raise
        token = read_token()
        data = download(args.repo, args.ref, token)
    with tempfile.TemporaryDirectory(prefix='poolbridge-download-') as directory:
        source = extract_source(data, Path(directory) / 'source')
        (source / '.poolbridge-origin.json').write_text(json.dumps({
            'transport': 'github-api', 'repo': args.repo, 'ref': args.ref,
        }))
        command = ['bash', str(source / 'install.sh'), '--no-setup']
        if args.update:
            command.append('--update')
        child_env = dict(os.environ)
        child_env.pop('POOLBRIDGE_GITHUB_TOKEN', None)
        subprocess.run(command, check=True, env=child_env)
    if token and not args.no_save_token:
        save_token(token)
        print('Read-only GitHub token saved for updates: /etc/poolbridge/github-token (root only).')
    token = None
    globals().pop('BOOTSTRAP_TOKEN', None)
    print('Download and installation complete. Next update: sudo poolbridge update', flush=True)
    if not args.update and not args.no_setup and not Path('/etc/poolbridge/config.json').exists():
        subprocess.run(['/usr/local/bin/poolbridge', 'setup'], check=True)


if __name__ == '__main__':
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print('\nCancelled.', file=sys.stderr)
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, urllib.error.URLError, tarfile.TarError) as error:
        print(f'Error: {error}', file=sys.stderr)
        sys.exit(1)
