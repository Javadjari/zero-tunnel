#!/usr/bin/env python3
"""Disposable Linux-only test against pinned official 3x-ui and its Xray binary.

No system install, real account, production DB, public listener or public CA.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import uuid
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import manager as m
import xui

URL='https://github.com/MHSanaei/3x-ui/releases/download/v3.12.0/x-ui-linux-amd64.tar.gz'
DIGEST='1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2'


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]


def exact(s,n):
    value=b''
    while len(value)<n:
        chunk=s.recv(n-len(value))
        if not chunk:raise RuntimeError('Unexpected EOF')
        value+=chunk
    return value


class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request;s.settimeout(10)
        version,n=exact(s,2);assert version==5
        exact(s,n);s.sendall(b'\x05\x00')
        head=exact(s,4);assert head[:3]==b'\x05\x01\x00'
        if head[3]==1:exact(s,4)
        elif head[3]==4:exact(s,16)
        else:exact(s,exact(s,1)[0])
        exact(s,2);s.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
        if s.recv(1024):
            s.sendall(b'POOLBRIDGE-XUI-ROUTE-VERIFIED\n')
        self.server.transfers+=1


def transfer(local_port):
    with socket.create_connection(('127.0.0.1',local_port),timeout=10) as s:
        s.sendall(b'\x05\x01\x00');assert exact(s,2)==b'\x05\x00'
        s.sendall(b'\x05\x01\x00\x01\xc0\x00\x02\x01\x00\x50')
        head=exact(s,4);assert head[1]==0
        exact(s,4 if head[3]==1 else 16);exact(s,2)
        s.sendall(b'route check')
        assert b'POOLBRIDGE-XUI-ROUTE-VERIFIED' in s.recv(1024)


with tempfile.TemporaryDirectory(prefix='poolbridge-xui-ci-') as name:
    root=Path(name);archive=root/'xui.tar.gz'
    with urllib.request.urlopen(URL,timeout=60) as response,archive.open('wb') as out:
        shutil.copyfileobj(response,out)
    assert hashlib.sha256(archive.read_bytes()).hexdigest()==DIGEST,'Official 3x-ui archive checksum mismatch'
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            target=(root/member.name).resolve()
            assert target.is_relative_to(root.resolve()) and not member.issym() and not member.islnk()
            if member.isdir():target.mkdir(parents=True,exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True,exist_ok=True)
                with tar.extractfile(member) as source,target.open('wb') as out:shutil.copyfileobj(source,out)
                target.chmod(member.mode & 0o777)
    home=root/'x-ui';binary=home/'x-ui';core=home/'bin/xray-linux-amd64'
    assert binary.exists() and core.exists()
    env={**os.environ,'XUI_DB_FOLDER':str(root/'db'),'XUI_BIN_FOLDER':str(home/'bin'),
         'XUI_LOG_FOLDER':str(root/'logs'),'XUI_ENABLE_FAIL2BAN':'false','XUI_LOG_LEVEL':'warning','GOMEMLIMIT':'64MiB'}
    api_port=port();password=secrets.token_urlsafe(24)
    def cli(*args):
        return subprocess.check_output([str(binary),'setting',*args],cwd=home,env=env,text=True,stderr=subprocess.STDOUT)
    cli('-port',str(api_port),'-listenIP','127.0.0.1','-webBasePath','/ci-private/','-username','ci-admin','-password',password)
    text=cli('-getApiToken','-tokenName','poolbridge-ci','-tokenScope','admin')
    match=re.search(r'apiToken:\s*(\S+)',text);assert match,'3x-ui CLI did not issue test token'
    token=match.group(1)
    processes=[];socks=None
    with (root/'panel.log').open('wb') as log,patch.object(m,'ETC',root/'poolbridge'),patch.object(xui,'local_addresses',return_value={'127.0.0.1'}):
        try:
            proc=subprocess.Popen([str(binary),'run'],cwd=home,env=env,stdout=log,stderr=log);processes.append(proc)
            conn=xui.connection({'url':f'http://127.0.0.1:{api_port}/ci-private/','token':token,'public_host':'vpn.example.com'})
            client=xui.Client(conn)
            deadline=time.monotonic()+60
            while True:
                try:client.inbounds();break
                except ValueError:
                    if proc.poll() is not None or time.monotonic()>deadline:raise RuntimeError('Disposable 3x-ui failed to start')
                    time.sleep(.5)
            socks=socketserver.ThreadingTCPServer(('127.0.0.1',0),Socks);socks.daemon_threads=True;socks.transfers=0
            threading.Thread(target=socks.serve_forever,daemon=True).start()
            listen='127.0.0.1:'+str(socks.server_address[1])
            config={'role':'iran','remotes':[],'mappings':[{'listen':listen,'remote_id':'a'*12,'exit_id':'ci','name':'CI'}]}
            xui.execute('xui_connect',config,conn)
            inbound_port=port()
            client.request('inbounds/add',{'enable':True,'remark':'PoolBridge CI','listen':'127.0.0.1','port':inbound_port,
                'protocol':'vless','expiryTime':0,'total':0,
                'settings':json.dumps({'clients':[{'id':str(uuid.uuid4()),'email':'untouched-ci','enable':True,'subId':'untouched-ci'}],'decryption':'none'}),
                'streamSettings':json.dumps({'network':'tcp','security':'none','tcpSettings':{'header':{'type':'none'}}}),
                'sniffing':json.dumps({'enabled':False,'destOverride':['http','tls']})})
            inbound=next(r for r in client.inbounds() if r['port']==inbound_port)
            before,_=client.template()
            result=xui.execute('xui_apply',config,{'mode':'create','email':'poolbridge-ci','inbound_id':inbound['id'],'listen':listen,'quota_gb':1,'days':1})
            after,_=client.template();assert after['dns']==before['dns'] if 'dns' in before else True
            assert result.get('links'), 'Real 3x-ui did not return usable share links'
            clients=xui.inbound_clients(next(r for r in client.inbounds() if r['id']==inbound['id']))
            identity=next(c['id'] for c in clients if c['email']=='poolbridge-ci')
            local=port()
            native={'log':{'loglevel':'error'},'inbounds':[{'listen':'127.0.0.1','port':local,'protocol':'socks','settings':{'udp':False}}],
                    'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':inbound_port,'users':[{'id':identity,'encryption':'none'}]}]},'streamSettings':{'network':'tcp','security':'none'}}]}
            cfg=root/'client.json';cfg.write_text(json.dumps(native))
            processes.append(subprocess.Popen([str(core),'run','-c',str(cfg)],cwd=home,env=env,stdout=log,stderr=log))
            deadline=time.monotonic()+25
            while True:
                try:transfer(local);break
                except (OSError,AssertionError,RuntimeError):
                    if time.monotonic()>deadline:raise
                    time.sleep(.5)
            assert socks.transfers>0
            inventory=xui.execute('xui_inventory',config,{})
            assert token not in json.dumps(inventory) and identity not in json.dumps(inventory)
            # Existing-user and whole-inbound routing use the same guarded merge.
            xui.execute('xui_apply',config,{'mode':'inbound','inbound_id':inbound['id'],'listen':listen})
            xui.execute('xui_apply',config,{'mode':'user','email':'untouched-ci','inbound_id':inbound['id'],'listen':listen})
            rules,_=client.template();assert xui.api_rule(rules['routing']['rules'][0]) and rules['routing']['rules'][1].get('user')
            for record in list(xui.read()['records']):xui.execute('xui_remove',config,{'id':record['id']})
            assert len(xui.inbound_clients(next(r for r in client.inbounds() if r['id']==inbound['id'])))==2
            xui.execute('xui_disconnect',config,{})
            print('Official 3x-ui v3.12.0: admin token, base path, client/share links, SOCKS outbound, user/inbound rules, real VLESS-to-SOCKS transfer, removal isolation and private inventory passed.')
        finally:
            for p in reversed(processes):
                p.terminate()
                try:p.wait(timeout=15)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            if socks:socks.shutdown();socks.server_close()
