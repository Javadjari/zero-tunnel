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
import hysteria_transport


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

    def test_hysteria_only_allows_local_backend(self):
        config = {'listen': '0.0.0.0:9443', 'token': 'a'*20, 'cert': '/cert', 'key': '/key'}
        plain = hysteria_transport.server_config(config, 'hysteria2', 48731)
        obfs = hysteria_transport.server_config(config, 'hysteria2-obfs', 48732)
        self.assertNotIn('obfs', plain)
        self.assertEqual(obfs['obfs']['type'], 'salamander')
        self.assertEqual(plain['acl']['rules'][-1], {'outbound': 'reject'})
        self.assertIn('127.0.0.1', plain['acl']['rules'][0]['match'])

    def test_failed_protocol_switch_keeps_original_config(self):
        config = {'role': 'iran', 'remotes': [{'id': 'a'*12, 'endpoint': '192.0.2.1:9444', 'token': 'x'*20, 'name': 'old'}], 'mappings': []}
        replacement = {'id': 'b'*12, 'transport': 'hysteria2'}
        with patch.object(operations, 'locked') as lock, patch.object(panel.m, 'load', return_value=config), patch.object(panel.m.CONFIG.__class__, 'exists', return_value=True), patch.object(panel.m.ssh_transport, 'connect', return_value=replacement), patch.object(panel.m, 'inventory', side_effect=OSError('offline')), patch.object(panel.m, 'save') as save, patch.object(panel.m.ssh_transport, 'remove') as remove:
            with self.assertRaises(OSError):
                operations.execute('change_protocol', {'id': 'a'*12, 'protocol': 'hysteria2'})
        save.assert_not_called()
        remove.assert_called_once_with('b'*12)
        self.assertEqual(config['remotes'][0]['id'], 'a'*12)


if __name__ == '__main__':
    unittest.main()
