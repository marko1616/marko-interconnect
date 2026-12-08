"""Isolated supervisor VM fixture; no production config, OS routes or trust changes.
prepare generates NEW secrets in a private directory; run defaults to loopback.
API is plain HTTP for a separately authorized trusted TLS terminator, or TLS with
explicit cert/key. The production GUI does NOT trust a self-signed test CA.
"""
import argparse, copy, hmac, http.server, ipaddress, json, os
from pathlib import Path
import secrets, socket, socketserver, ssl, subprocess, threading, time, urllib.parse
PROFILES=[f'{a}-{b}' for a in ('global','blacklist','whitelist') for b in ('full','proxyonly')]

def save(root,name,value):
    p=root/name
    with p.open('x',encoding='utf8') as f:
        os.chmod(p,0o600);json.dump(value,f,ensure_ascii=False,indent=2)

def pair(core):
    out=subprocess.check_output([core,'generate','wg-keypair'],text=True)
    return dict(line.split(': ',1) for line in out.splitlines() if ': ' in line)

def prepare(a):
    root=Path(a.state);root.mkdir(mode=0o700,parents=True,exist_ok=False)
    ipaddress.ip_address(a.advertise)
    assert urllib.parse.urlsplit(a.api_base).scheme=='https','API base must be HTTPS (trusted terminator required)'
    vm,peer=pair(a.core),pair(a.core);token=secrets.token_urlsafe(32);auth=secrets.token_urlsafe(32)
    device='vm-'+secrets.token_hex(8);A='a'*64;B='b'*64
    dns={'servers':[{'type':'https','tag':'bootstrap','server':'127.0.0.1','path':'/dns-query'}]}
    policy={'format_version':1,'device_id':device,'profile_key':'blacklist-full','nodes':{A:{'display_name':'VM-HK'},B:{'display_name':'VM-SG'}},'groups':{'hk-residential':{'members':[{'node':A}],'default':{'node':A}},'country-SGP':{'members':[{'node':B}],'default':{'node':B}},'proxy':{'members':[{'group':'hk-residential'},{'group':'country-SGP'}],'default':{'group':'hk-residential'}}},'rules':[{'match':{'any':[{'ip_cidr':['10.254.203.0/29']}]},'action':{'private_network':'vm-private'},'dns':'follow-route'}],'final':{'group':'proxy'},'private_networks':{'vm-private':{'prefixes':['10.254.203.0/29'],'on_unavailable':'reject'}},'dns':{'hosts':{'forward.vm.invalid':['203.0.113.81'],'private.vm.invalid':['10.254.203.6']},'bootstrap':{'type':'https','server':'127.0.0.1','path':'/dns-query'},'upstream':{'type':'https','server':'127.0.0.1','path':'/dns-query'},'fake_ip':{'ipv4_pool':'198.18.0.0/15','ipv6_pool':'fd00:198:18::/48'}}}
    dial={'format_version':1,'dns':dns,'outbounds':[{'type':'direct','tag':'direct'}]+[{'type':'socks','tag':n,'server':a.advertise,'server_port':a.port+i,'version':'5','username':'vm','password':auth} for i,n in enumerate([A,B],1)]}
    wg={'configured':True,'sing_box_config':{'log':{'level':'warn'},'dns':dns,'outbounds':[{'type':'direct','tag':'direct'}],'endpoints':[{'type':'wireguard','tag':'vm-private','system':True,'name':'wg0','address':['10.254.203.2/32'],'private_key':vm['PrivateKey'],'peers':[{'address':a.advertise,'port':a.port+3,'public_key':peer['PublicKey'],'allowed_ips':['10.254.203.0/29'],'persistent_keepalive_interval':5}]}]}}
    peer_config={'log':{'level':'warn'},'inbounds':[{'type':'socks','tag':label,'listen':a.listen,'listen_port':a.port+i,'users':[{'username':'vm','password':auth}]} for i,label in enumerate(['HK','SG'],1)],'endpoints':[{'type':'wireguard','tag':'wg-peer','system':False,'bind_interface':a.interface,'address':['10.254.203.1/32'],'listen_port':a.port+3,'private_key':peer['PrivateKey'],'peers':[{'public_key':vm['PublicKey'],'allowed_ips':['10.254.203.2/32']}]}],'outbounds':[{'type':'direct','tag':'fixture-only','bind_interface':'lo'}],'route':{'rules':[]}}
    rules=peer_config['route']['rules']
    for i,label in enumerate(['HK','SG']):
        for protocol,port,offset in [('tcp',18080,10),('udp',18081,20)]:
            rules.append({'inbound':[label],'ip_cidr':['203.0.113.81/32'],'network':protocol,'port':[port],'action':'route','outbound':'fixture-only','override_address':'127.0.0.1','override_port':a.port+offset+i})
    rules.extend([{'inbound':['wg-peer'],'ip_cidr':['10.254.203.6/32'],'network':'tcp','port':[18080],'action':'route','outbound':'fixture-only','override_address':'127.0.0.1','override_port':a.port+12},{'action':'reject'}])
    save(root,'private.json',{'token':token,'api_base':a.api_base,'listen':a.listen,'port':a.port,'device':device})
    save(root,'policy.json',policy);save(root,'dial.json',dial);save(root,'wireguard.json',wg);save(root,'peer.json',peer_config)
    # Human operator loads this privately; never print it or put it in a report.
    p=root/'connection.txt';p.write_text('marko://connect?'+urllib.parse.urlencode({'url':a.api_base,'token':token}));os.chmod(p,0o600)
    check=copy.deepcopy(wg['sing_box_config']);check['endpoints'][0]['system']=False;check['endpoints'][0].pop('name')
    for cfg in [peer_config,check]:
        r=subprocess.run([a.core,'check','-c','stdin'],input=json.dumps(cfg).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if r.returncode:raise RuntimeError('core rejected generated fixture (details withheld; inspect locally)')
    print('Prepared isolated device and NEW WG identities; secret values not printed. Confirm private-prefix/port conflicts before VM activation.')

def run(a):
    root=Path(a.state);settings=json.loads((root/'private.json').read_text());port=settings['port'];listen=settings['listen']
    policies=json.loads((root/'policy.json').read_text());dial=json.loads((root/'dial.json').read_text());wg=json.loads((root/'wireguard.json').read_text())
    def handler(label):
        class Echo(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                b=('VM-'+label+'\n').encode();self.send_response(200);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
        return Echo
    servers=[]
    def start(server):servers.append(server);threading.Thread(target=server.serve_forever,daemon=True).start()
    class API(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            if not hmac.compare_digest(self.headers.get('Authorization',''),'Bearer '+settings['token']):self.send_error(403);return
            if (root/'fail-api').exists():self.send_error(503);return
            path=urllib.parse.urlsplit(self.path).path
            if path=='/v1/profiles':v={'device_id':settings['device'],'profiles':[{'key':p,'status':'ready'} for p in PROFILES]}
            elif path=='/v1/profiles/sing-box/wireguard':v=wg
            elif path.startswith('/v1/profiles/policy/') and path.rsplit('/',1)[1] in PROFILES:v=dict(policies,profile_key=path.rsplit('/',1)[1])
            elif path.startswith('/v1/profiles/sing-box/') and path.rsplit('/',1)[1] in PROFILES:v=dial
            else:self.send_error(404);return
            b=json.dumps(v).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
    api_listen = listen if a.cert else '127.0.0.1'
    api=http.server.ThreadingHTTPServer((api_listen,port),API)
    if a.cert:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(a.cert,a.key);api.socket=ctx.wrap_socket(api.socket,server_side=True)
    start(api)
    for i,label in enumerate(['HK','SG','WG']):start(http.server.ThreadingHTTPServer(('127.0.0.1',port+10+i),handler(label)))
    for i,label in enumerate(['HK','SG']):
        def make_udp(label):
            class UDP(socketserver.BaseRequestHandler):
                def handle(self):b,s=self.request;s.sendto(('VM-'+label+':').encode()+b,self.client_address)
            return UDP
        start(socketserver.ThreadingUDPServer(('127.0.0.1',port+20+i),make_udp(label)))
    with (root/'peer.log').open('ab') as log:
        core=subprocess.Popen([a.core,'run','-c',str(root/'peer.json')],stdout=log,stderr=log)
        try:
            print('Fixture running; API auth required; outbound allowlist only; no host TUN/routes. Ctrl-C stops owned backend.',flush=True)
            while core.poll() is None:time.sleep(.25)
            raise RuntimeError('fixture core exited; inspect private peer.log')
        finally:
            core.terminate()
            try:core.wait(timeout=5)
            except subprocess.TimeoutExpired:core.kill();core.wait()
            for server in servers:server.shutdown();server.server_close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','run']);p.add_argument('--state',required=True);p.add_argument('--core',required=True);p.add_argument('--advertise',default='127.0.0.1');p.add_argument('--listen',default='127.0.0.1');p.add_argument('--interface',default='lo');p.add_argument('--port',type=int,default=28440);p.add_argument('--api-base',default='https://localhost:28440');p.add_argument('--cert');p.add_argument('--key');a=p.parse_args()
    if not 1024<=a.port<=65490:p.error('port base out of range')
    os.umask(0o077)
    if bool(a.cert) != bool(a.key):p.error('cert and key must be supplied together')
    try:
        (prepare if a.action=='prepare' else run)(a)
    except KeyboardInterrupt:
        pass
