"""Certificate lifecycle checks without making public CA orders in CI."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import panel
import panel_tls as tls


class CertificateLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for target, attr, value in ((tls.m, 'ETC', self.root), (panel, 'SETTINGS', self.root/'panel.json')):
            p = patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)
        panel.SETTINGS.write_text(json.dumps({'port': 47831}))
        self.data = {'ip': '8.8.8.8', 'email': 'admin@example.com', 'agree': True}

    def test_validation_requires_public_ip_contact_and_explicit_terms(self):
        for field, value in (('ip', '127.0.0.1'), ('ip', 'domain.example'), ('ip', '10.0.0.1'), ('ip', '2606:4700:4700::1111%eth0'),
                             ('email', 'x\n--flag'), ('agree', False), ('webroot', 'relative')):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                tls.validate({**self.data, field: value})
        self.assertEqual(tls.validate({**self.data, 'ip': '2606:4700:4700::1111'})['name'],
                         'poolbridge-panel-2606-4700-4700--1111')

    def test_standalone_conflict_never_stops_existing_services(self):
        with patch.object(tls, 'locked'), patch.object(tls, 'check_port', side_effect=ValueError('busy')), patch.object(tls, 'run') as run:
            with self.assertRaises(ValueError):
                tls.issue(self.data)
            run.assert_not_called()

    def test_webroot_issue_is_scoped_and_enables_renewal_after_success(self):
        with patch.object(tls, 'locked'), patch.object(tls, 'client', return_value='/managed/certbot'), \
             patch.object(tls, 'run') as run, patch.object(tls, 'deploy') as deploy, \
             patch.object(tls, 'restore_timer') as timer, patch.object(tls, 'check_port') as port:
            tls.issue({**self.data, 'webroot': str(self.root)})
            args = [str(x) for x in run.call_args.args[0]]
            self.assertIn('--webroot', args)
            self.assertNotIn('--standalone', args)
            self.assertEqual(args[args.index('--preferred-profile')+1], 'shortlived')
            self.assertEqual(args[args.index('--ip-address')+1], '8.8.8.8')
            self.assertNotIn('--staging', args)
            self.assertIn(str(self.root/'acme/config'), args)
            port.assert_not_called()
            deploy.assert_called_once_with('poolbridge-panel-8.8.8.8', '8.8.8.8')
            timer.assert_called_once()
            request = json.loads((self.root/'panel-acme.json').read_text())
            self.assertNotIn('email', request)

    def test_failed_issuance_preserves_previous_certificate_and_request(self):
        tls.metadata_path().write_text('previous')
        (self.root/'panel-acme.json').write_text('previous-request')
        with patch.object(tls, 'locked'), patch.object(tls, 'client', return_value='/managed/certbot'), \
             patch.object(tls, 'check_port'), patch.object(tls, 'run', side_effect=ValueError('ACME failure')), \
             patch.object(tls, 'deploy') as deploy:
            with self.assertRaises(ValueError):
                tls.issue(self.data)
        self.assertEqual(tls.metadata_path().read_text(), 'previous')
        self.assertEqual((self.root/'panel-acme.json').read_text(), 'previous-request')
        deploy.assert_not_called()

    def test_deploy_rejects_mismatched_ip_and_expired_certificate_before_publication(self):
        source = self.root/'acme/config/live/poolbridge-panel-8.8.8.8'
        source.mkdir(parents=True)
        (source/'fullchain.pem').write_bytes(b'certificate')
        (source/'privkey.pem').write_bytes(b'private-key')
        tls.metadata_path().write_text('previous')
        for san, expires in ((('IP Address', '1.1.1.1'), time.time()+3600), (('IP Address', '8.8.8.8'), time.time()-1)):
            with patch.object(tls.ssl, 'SSLContext'), patch.object(tls.ssl._ssl, '_test_decode_cert',
                    return_value={'subjectAltName': [san], 'notAfter': 'date'}), patch.object(tls.ssl, 'cert_time_to_seconds', return_value=expires):
                with self.assertRaises(ValueError):
                    tls.deploy('poolbridge-panel-8.8.8.8', '8.8.8.8')
            self.assertEqual(tls.metadata_path().read_text(), 'previous')

    def test_renewal_only_uses_managed_lineage_and_fixed_deploy_hook(self):
        (self.root/'panel-acme.json').write_text(json.dumps({'name': 'poolbridge-panel-8.8.8.8', 'ip': '8.8.8.8'}))
        with patch.object(tls, 'locked'), patch.object(tls, 'client', return_value='/managed/certbot'), patch.object(tls, 'run') as run:
            tls.renew()
            args = run.call_args.args[0]
            self.assertIn('poolbridge-panel-8.8.8.8', args)
            self.assertIn('/usr/bin/python3 /usr/local/lib/poolbridge/panel.py tls-deploy', args)
            self.assertNotIn('--force-renewal', args)


if __name__ == '__main__':
    unittest.main()
