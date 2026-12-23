import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import urllib.request

spec = importlib.util.spec_from_file_location('bootstrap', Path(__file__).resolve().parents[1] / 'bootstrap.py')
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


def archive_bytes(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz') as archive:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(data)
            if kind == tarfile.SYMTYPE:
                info.linkname = '/etc/passwd'
            archive.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
    return output.getvalue()


class BootstrapTests(unittest.TestCase):
    def test_token_is_opaque_but_cannot_inject_headers(self):
        token = 'v1.installation/opaque+token.' + 'a' * 500 + '=='
        with patch.dict(b.os.environ, {'POOLBRIDGE_GITHUB_TOKEN': token}):
            self.assertEqual(b.read_token(), token)
        with patch.dict(b.os.environ, {'POOLBRIDGE_GITHUB_TOKEN': 'a' * 40 + '\r\nInjected: header'}):
            with self.assertRaises(ValueError):
                b.read_token()

    def test_anonymous_public_download_has_no_auth_header(self):
        from unittest.mock import MagicMock
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'archive'
        opener = MagicMock()
        opener.open.return_value = response
        with patch.object(b.urllib.request, 'build_opener', return_value=opener):
            self.assertEqual(b.download('owner/repo', 'main'), b'archive')
        request = opener.open.call_args.args[0]
        self.assertIsNone(request.get_header('Authorization'))

    def test_safe_source_extraction(self):
        data = archive_bytes([('owner-repo-sha/install.sh', b'echo hello\n', tarfile.REGTYPE),
                              ('owner-repo-sha/go.mod', b'module test\n', tarfile.REGTYPE)])
        with tempfile.TemporaryDirectory() as folder:
            source = b.extract_source(data, Path(folder) / 'source')
            self.assertEqual((source / 'install.sh').read_bytes(), b'echo hello\n')

    def test_archive_traversal_and_links_rejected(self):
        for name, kind in [('root/../../outside', tarfile.REGTYPE),
                           ('/absolute', tarfile.REGTYPE),
                           ('root/evil', tarfile.SYMTYPE),
                           ('root/evil', tarfile.LNKTYPE)]:
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as folder:
                with self.assertRaises(ValueError):
                    b.extract_source(archive_bytes([(name, b'', kind)]), folder)

    def test_auth_removed_on_cross_host_redirect(self):
        req = urllib.request.Request('https://api.github.com/repos/o/r/tarball/main',
                                     headers={'Authorization': 'Bearer secret'})
        redirected = b.GitHubRedirect().redirect_request(req, None, 302, 'Found', {}, 'https://codeload.github.com/o/r/tar.gz/main')
        self.assertIsNone(redirected.get_header('Authorization'))
        with self.assertRaises(ValueError):
            b.GitHubRedirect().redirect_request(req, None, 302, 'Found', {}, 'https://untrusted.example/file')

    def test_saved_token_is_private(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(b, 'TOKEN_FILE', Path(folder) / 'etc' / 'github-token'):
            b.save_token('a' * 40)
            self.assertEqual(b.TOKEN_FILE.read_text().strip(), 'a' * 40)
            if hasattr(__import__('os'), 'geteuid'):
                self.assertEqual(b.TOKEN_FILE.stat().st_mode & 0o777, 0o600)
                with patch.object(b.getpass, 'getpass', side_effect=AssertionError('Must not prompt during saved-token update')):
                    self.assertEqual(b.read_token(), 'a' * 40)
