"""HTTP contract, mutation isolation, uncertain writes and rollback tests."""
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import xui


class Contract(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.handle_api()

    def do_POST(self):
        self.handle_api()

    def handle_api(self):
        s = self.server
        s.calls.append((self.command, self.path, self.headers.get('Authorization')))
        route = unquote(self.path.removeprefix('/private/panel/api/'))
        raw = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        data = (parse_qs(raw.decode()) if 'urlencoded' in self.headers.get('Content-Type', '') else json.loads(raw or '{}'))
        success, obj, status = True, None, 200
        if self.headers.get('Authorization') != 'Bearer '+s.token:
            status, success = 403, False
        elif route == 'xray/':
            s.reads += 1
            if s.conflict_at == s.reads:
                s.template['external_change'] = True
            obj = json.dumps({'xraySetting': s.template, 'outboundTestUrl': 'https://existing.example/test'})
        elif route == 'xray/update':
            s.template = json.loads(data['xraySetting'][0])
            s.test_urls.append(data['outboundTestUrl'][0])
            if s.fail_update:
                s.fail_update = False
                success = False  # The server committed but the reply reported failure.
        elif route == 'inbounds/list':
            obj = s.inbounds
        elif route == 'clients/list':
            obj = s.clients
        elif route == 'clients/add':
            c = copy.deepcopy(data['client'])
            s.inbounds[0]['settings']['clients'].append(c)
            s.clients.append({**c, 'id': 42})
            if s.fail_add:
                s.fail_add = False
                success = False
        elif route.startswith('clients/del/'):
            email = route[len('clients/del/'):]
            s.clients = [c for c in s.clients if c['email'] != email]
            s.inbounds[0]['settings']['clients'] = [c for c in s.inbounds[0]['settings']['clients'] if c['email'] != email]
        elif route.startswith('clients/links/'):
            obj = ['vless://test-uuid@127.0.0.1:443?security=reality&pbk=public#new-user']
        else:
            status, success = 404, False
        result = json.dumps({'success': success, 'msg': s.token if not success else '', 'obj': obj}).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(result)))
        self.end_headers()
        self.wfile.write(result)


class XuiIntegration(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.etc = patch.object(m, 'ETC', Path(self.folder.name));self.etc.start();self.addCleanup(self.etc.stop)
        self.local = patch.object(xui, 'local_addresses', return_value={'127.0.0.1'});self.local.start();self.addCleanup(self.local.stop)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Contract)
        self.server.daemon_threads = True
        self.server.token = 'private-test-token-123456'
        self.server.template = {'log': {'loglevel':'warning'}, 'dns': {'servers':['1.1.1.1']},
            'outbounds':[{'tag':'direct','protocol':'freedom'}], 'routing': {'domainStrategy':'AsIs', 'rules':[{'type':'field','inboundTag':['api'],'outboundTag':'api'},{'type':'field','ip':['geoip:private'],'outboundTag':'direct'}]}}
        self.original = copy.deepcopy(self.server.template)
        self.server.inbounds = [{'id':1,'tag':'inbound-443','port':443,'protocol':'vless','enable':True,'remark':'test',
            'streamSettings':{'network':'tcp','security':'reality'},'settings':{'clients':[{'id':'existing-uuid','email':'existing','subId':'old-sub'}]}}]
        self.server.clients = [{'id':1,'email':'existing','subId':'old-sub'}]
        self.server.calls=[];self.server.test_urls=[];self.server.reads=0;self.server.conflict_at=0;self.server.fail_update=False;self.server.fail_add=False
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.addCleanup(self.close_server)
        self.url = 'http://127.0.0.1:'+str(self.server.server_port)+'/private/'
        self.config = {'role':'iran','remotes':[], 'mappings':[{'listen':'127.0.0.1:10801','name':'test','remote_id':'a'*12,'exit_id':'one'}]}
        self.connection = {'url':self.url,'token':self.server.token,'public_host':'vpn.example.com'}
        self.data = {'mode':'create','email':'new-user','inbound_id':1,'listen':'127.0.0.1:10801','quota_gb':'2.5','days':1,'flow':'xtls-rprx-vision'}

    def close_server(self):
        self.server.shutdown();self.server.server_close()

    def connect(self):
        return xui.execute('xui_connect', self.config, self.connection)

    def test_connect_does_not_mutate_and_inventory_never_exposes_secrets(self):
        self.connect()
        result=xui.execute('xui_inventory',self.config,{})
        self.assertEqual(self.server.template,self.original)
        self.assertNotIn('existing-uuid',json.dumps(result))
        self.assertNotIn(self.server.token,json.dumps(xui.public()))
        self.assertEqual(result['inbounds'][0]['clients'][0]['email'],'existing')
        self.assertTrue(all(header=='Bearer '+self.server.token for _,_,header in self.server.calls))

    def test_create_client_outbound_and_rule_preserves_unrelated_settings_and_links(self):
        self.connect()
        result=xui.execute('xui_apply',self.config,self.data)
        self.assertIn('@vpn.example.com:443?',result['links'][0])
        c=self.server.inbounds[0]['settings']['clients'][-1]
        self.assertEqual(c['totalGB'],int(2.5*1024**3));self.assertEqual(c['flow'],'xtls-rprx-vision')
        self.assertEqual(self.server.template['dns'],self.original['dns'])
        self.assertEqual(self.server.template['routing']['rules'][-1],self.original['routing']['rules'][-1])
        self.assertEqual(self.server.template['routing']['rules'][0],self.original['routing']['rules'][0])
        rule=self.server.template['routing']['rules'][1]
        self.assertEqual(rule['user'],['new-user'])
        self.assertEqual(self.server.template['outbounds'][-1]['settings']['servers'][0]['port'],10801)
        self.assertEqual(self.server.test_urls,['https://existing.example/test'])
        self.assertFalse(xui.path('xui-transaction.json').exists())

    def test_retry_existing_user_updates_one_rule_and_whole_inbound_follows_users(self):
        self.connect();data={**self.data,'mode':'inbound'}
        xui.execute('xui_apply',self.config,data)
        data={**self.data,'mode':'user','email':'existing'}
        xui.execute('xui_apply',self.config,data)
        xui.execute('xui_apply',self.config,data)
        self.assertEqual(len(xui.read()['records']),2)
        rules=self.server.template['routing']['rules']
        self.assertEqual(rules[1]['user'],['existing']);self.assertEqual(rules[2]['inboundTag'],['inbound-443'])
        self.assertEqual(len(self.server.clients),1)

    def test_duplicate_email_and_missing_mapping_rejected_before_mutations(self):
        self.connect()
        for data in ({**self.data,'email':'EXISTING'},{**self.data,'listen':'127.0.0.1:9999'}):
            with self.assertRaises(ValueError):xui.execute('xui_apply',self.config,data)
        self.assertEqual(self.server.template,self.original)
        self.assertEqual(len(self.server.clients),1)
        self.assertFalse(any(route.endswith('clients/add') for _,route,_ in self.server.calls))

    def test_server_committed_but_reported_failure_is_rolled_back(self):
        self.connect();self.server.fail_update=True
        with self.assertRaisesRegex(ValueError,'restored'):xui.execute('xui_apply',self.config,self.data)
        self.assertEqual(self.server.template,self.original)
        self.assertEqual([c['email'] for c in self.server.clients],['existing'])
        self.assertEqual(xui.read()['records'],[])

    def test_partial_client_create_failure_removes_only_matching_new_identity(self):
        self.connect();self.server.fail_add=True
        with self.assertRaisesRegex(ValueError,'restored'):xui.execute('xui_apply',self.config,self.data)
        self.assertEqual([c['email'] for c in self.server.clients],['existing'])
        self.assertEqual(self.server.template,self.original)

    def test_concurrent_external_change_is_not_overwritten_and_blocks_new_writes(self):
        self.connect();self.server.conflict_at=self.server.reads+2
        with self.assertRaisesRegex(RuntimeError,'incomplete'):xui.execute('xui_apply',self.config,self.data)
        self.assertTrue(self.server.template['external_change'])
        self.assertTrue(xui.public()['pending'])
        with self.assertRaisesRegex(ValueError,'Recover'):xui.execute('xui_apply',self.config,self.data)
        self.server.template=copy.deepcopy(self.original)
        xui.execute('xui_recover',self.config,{})
        self.assertEqual([c['email'] for c in self.server.clients],['existing'])

    def test_external_managed_rule_edit_is_not_overwritten(self):
        self.connect();xui.execute('xui_apply',self.config,{**self.data,'mode':'user','email':'existing'})
        self.server.template['routing']['rules'][1]['outboundTag']='direct'
        snapshot=copy.deepcopy(self.server.template)
        with self.assertRaisesRegex(ValueError,'outside'):xui.execute('xui_apply',self.config,{**self.data,'mode':'inbound'})
        self.assertEqual(snapshot,self.server.template)

    def test_remove_preserves_client_and_unrelated_rules_then_disconnect(self):
        self.connect();xui.execute('xui_apply',self.config,self.data)
        record=xui.read()['records'][0]
        with self.assertRaises(ValueError):xui.execute('xui_disconnect',self.config,{})
        xui.execute('xui_remove',self.config,{'id':record['id']})
        self.assertEqual(len(self.server.clients),2)
        self.assertEqual(self.server.template['routing']['rules'],self.original['routing']['rules'])
        xui.execute('xui_disconnect',self.config,{})
        self.assertFalse(xui.path().exists())

    def test_foreign_role_rejected_without_network_requests(self):
        with self.assertRaisesRegex(ValueError,'Iran'):xui.execute('xui_connect',{'role':'foreign'},self.connection)
        self.assertEqual(self.server.calls,[])

    def test_http_nonloopback_url_controls_and_wrong_certificate_pin_rejected(self):
        for url in ('http://8.8.8.8/', 'https://user:pass@127.0.0.1/',self.url+'?token=bad',self.url+'../',self.url+'%2e/',self.url+'panel/api/'):
            with self.assertRaises(ValueError):xui.connection({**self.connection,'url':url})
        with self.assertRaises(ValueError):xui.connection({**self.connection,'pin':'a'*64})

    def test_resolved_remote_host_is_rejected_before_any_token_transmission(self):
        c=xui.Client({'url':'https://elsewhere.example/','token':self.server.token})
        with patch.object(xui.socket,'getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('8.8.8.8',443))]),patch.object(xui.socket,'create_connection') as dial:
            with self.assertRaisesRegex(ValueError,'this Iran'):c.inbounds()
            dial.assert_not_called()

    def test_auth_failure_does_not_reflect_upstream_token_message(self):
        with self.assertRaises(ValueError) as error:xui.execute('xui_connect',self.config,{**self.connection,'token':'wrong-token-123456789'})
        self.assertNotIn(self.server.token,str(error.exception))
        self.assertFalse(xui.path().exists())

    def test_nonfinite_quota_and_unsupported_inbounds_fail_before_client_creation(self):
        self.connect()
        for n in ('NaN','Infinity','-1'):
            with self.assertRaises(ValueError):xui.execute('xui_apply',self.config,{**self.data,'quota_gb':n})
        self.server.inbounds[0]['nodeId']=4
        with self.assertRaises(ValueError):xui.execute('xui_apply',self.config,self.data)
        self.assertEqual(len(self.server.clients),1)

    def test_pin_mismatch_never_sends_http_headers(self):
        wrapped=unittest.mock.Mock();wrapped.getpeercert.return_value=b'wrong certificate'
        context=unittest.mock.Mock();context.wrap_socket.return_value=wrapped
        c=xui.Client({'url':self.url.replace('http:','https:'),'token':self.server.token,'pin':'0'*64})
        with patch.object(xui.socket,'create_connection'),patch.object(xui.ssl,'_create_unverified_context',return_value=context),patch.object(xui.http.client,'HTTPConnection') as http:
            with self.assertRaisesRegex(ValueError,'not sent'):c.inbounds()
            http.assert_not_called();wrapped.close.assert_called_once()


if __name__=='__main__':unittest.main()
