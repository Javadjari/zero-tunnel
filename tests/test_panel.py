import http.client
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import panel
import operations


class PanelSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.settings = {'path': '/private-test/', 'bind': '127.0.0.1'}
        panel.credentials(cls.settings, 'admin', 'test-password-12345')
        cls.server = panel.Server(('127.0.0.1', 0), panel.Handler)
        cls.server.settings = cls.settings
        cls.address = '127.0.0.1:'+str(cls.server.server_port)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.folder.cleanup()

    def setUp(self):
        panel.SESSIONS.clear()
        panel.ATTEMPTS.clear()
        settings_patch = patch.object(panel, 'SETTINGS', Path(self.folder.name) / 'panel.json')
        settings_patch.start()
        self.addCleanup(settings_patch.stop)
        panel.remembered_path().unlink(missing_ok=True)

    def test_remembered_session_survives_restart_and_idle_without_storing_bearer(self):
        with patch.object(panel, 'audit'):
            status, headers, data = self.request('api/login', {'username': 'admin', 'password': 'test-password-12345', 'remember': True})
        self.assertEqual(status, 200)
        self.assertIn('Max-Age=2592000', headers['Set-Cookie'])
        cookie = headers['Set-Cookie'].split(';')[0]
        saved = panel.remembered_path().read_text()
        self.assertNotIn(cookie.split('=', 1)[1], saved)
        self.assertNotIn('test-password-12345', saved)
        records = json.loads(saved)
        for item in records.values():
            item['last'] = time.time()-86400
        panel.save_remembered(records)
        panel.SESSIONS.clear()  # Simulated panel process restart.
        with patch.object(panel, 'start_job', return_value='test'):
            self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': cookie, 'X-CSRF-Token': data['csrf']})[0], 202)
        self.assertEqual(self.request('api/logout', {}, {'Cookie': cookie, 'X-CSRF-Token': data['csrf']})[0], 200)
        self.assertFalse(panel.remembered_path().exists())
        self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': cookie, 'X-CSRF-Token': data['csrf']})[0], 401)

    def test_normal_login_is_browser_session_and_expires_on_idle(self):
        with patch.object(panel, 'audit'):
            status, headers, _ = self.request('api/login', {'username': 'admin', 'password': 'test-password-12345', 'remember': 'false'})
        self.assertEqual(status, 200)
        self.assertNotIn('Max-Age', headers['Set-Cookie'])
        self.assertFalse(panel.remembered_path().exists())
        for item in panel.SESSIONS.values():
            item['last'] = time.time()-1801
        self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': headers['Set-Cookie'].split(';')[0]})[0], 401)

    def test_remembered_expiry_and_credential_change_revoke_access(self):
        with patch.object(panel, 'audit'):
            _, headers, _ = self.request('api/login', {'username': 'admin', 'password': 'test-password-12345', 'remember': True})
        records = panel.read_remembered(self.settings)
        for item in records.values():
            item['expires'] = time.time()-1
        panel.save_remembered(records)
        cookie = headers['Set-Cookie'].split(';')[0]
        self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': cookie})[0], 401)
        for item in records.values():
            item['expires'] = time.time()+3600
            item['auth'] = 'old-credential-fingerprint'
        panel.save_remembered(records)
        self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': cookie})[0], 401)

    def request(self, path, body=None, headers=None):
        connection = http.client.HTTPConnection(self.address, timeout=5)
        h = {'Origin': 'https://'+self.address, 'Content-Type': 'application/json', **(headers or {})}
        connection.request('POST' if body is not None else 'GET', '/private-test/'+path,
                           body=json.dumps(body) if body is not None else None, headers=h)
        response = connection.getresponse()
        data = response.read()
        result = response.status, dict(response.getheaders()), json.loads(data)
        connection.close()
        return result

    def sign_in(self):
        with patch.object(panel, 'audit'):
            status, headers, data = self.request('api/login', {'username': 'admin', 'password': 'test-password-12345'})
        self.assertEqual(status, 200)
        self.assertIn('Secure;', headers['Set-Cookie'])
        self.assertIn('HttpOnly;', headers['Set-Cookie'])
        self.assertIn('SameSite=Strict', headers['Set-Cookie'])
        return headers['Set-Cookie'].split(';')[0], data['csrf']

    def test_unauthenticated_apis_and_path_traversal_rejected(self):
        for path in ('api/state', 'api/logs', 'api/xray', 'api/jobs/anything', '../panel.json'):
            self.assertEqual(self.request(path)[0], 401)
        self.assertEqual(self.request('api/action', {'action': 'restart'})[0], 401)

    def test_local_vazir_font_is_cacheable_and_has_no_auth_data(self):
        connection = http.client.HTTPConnection(self.address, timeout=5)
        connection.request('GET', '/private-test/fonts/Vazir-Variable.woff2')
        response = connection.getresponse()
        body, etag = response.read(), response.getheader('ETag')
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader('Content-Type'), 'font/woff2')
        self.assertIn('immutable', response.getheader('Cache-Control'))
        self.assertEqual(body[:4], b'wOF2')
        self.assertLess(len(body), 50*1024)
        connection.request('GET', '/private-test/fonts/Vazir-Variable.woff2', headers={'If-None-Match': etag})
        response = connection.getresponse()
        self.assertEqual(response.status, 304)
        self.assertEqual(response.read(), b'')
        connection.close()

    def test_csrf_and_origin_required_before_any_mutation(self):
        cookie, token = self.sign_in()
        with patch.object(panel, 'start_job') as execute:
            self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': cookie})[0], 403)
            self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': cookie, 'X-CSRF-Token': token, 'Origin': 'https://evil.example'})[0], 403)
            execute.assert_not_called()

    def test_expired_session_rejected(self):
        cookie, token = self.sign_in()
        for session in panel.SESSIONS.values():
            session['expires'] = time.time()-1
        self.assertEqual(self.request('api/action', {'action': 'restart'}, {'Cookie': cookie, 'X-CSRF-Token': token})[0], 401)

    def test_login_rate_limit(self):
        with patch.object(panel, 'audit'):
            for _ in range(5):
                self.assertEqual(self.request('api/login', {'username': 'admin', 'password': 'wrong'})[0], 401)
            self.assertEqual(self.request('api/login', {'username': 'admin', 'password': 'test-password-12345'})[0], 429)

    def test_authentication_and_redaction(self):
        self.assertNotIn('test-password-12345', json.dumps(self.settings))
        config = {'role': 'iran', 'token': 'secret', 'key': '/private', 'remotes': [
            {'id': 'a'*12, 'name': '<script>', 'token': 'remote-secret', 'fingerprint': 'pin', 'transport': 'ssh'}]}
        public = json.dumps(panel.public_config(config))
        self.assertNotIn('secret', public)
        self.assertNotIn('fingerprint', public)
        self.assertFalse(panel.check_password(self.settings, 'wrong', 'test-password-12345'))
        with self.assertRaises(ValueError):
            panel.valid_path('/../../etc/')

    def test_failed_protocol_switch_keeps_original_config(self):
        config = {'role': 'iran', 'remotes': [{'id': 'a'*12, 'endpoint': '192.0.2.1:9444', 'token': 'x'*20, 'name': 'old'}], 'mappings': []}
        replacement = {'id': 'b'*12, 'transport': 'ssh'}
        with patch.object(operations, 'locked') as lock, patch.object(panel.m, 'load', return_value=config), patch.object(panel.m.CONFIG.__class__, 'exists', return_value=True), patch.object(panel.m.ssh_transport, 'connect', return_value=replacement), patch.object(panel.m, 'inventory', side_effect=OSError('offline')), patch.object(panel.m, 'save') as save, patch.object(panel.m.ssh_transport, 'remove') as remove:
            with self.assertRaises(OSError):
                operations.execute('change_protocol', {'id': 'a'*12, 'protocol': 'ssh'})
        save.assert_not_called()
        remove.assert_called_once_with('b'*12)
        self.assertEqual(config['remotes'][0]['id'], 'a'*12)


if __name__ == '__main__':
    unittest.main()
