"""Non-image loopback backend smoke; never launches the Windows ZIP.
Reads secrets only from the private prepared directory; prints pass/failure stages,
not credentials. Keeps private core logs there for local diagnosis.
"""
import json,pathlib,subprocess,socket,struct,time,urllib.request,urllib.error,os
import argparse
args=argparse.ArgumentParser();args.add_argument('--state',required=True);args.add_argument('--core',required=True);a=args.parse_args()
root=pathlib.Path(a.state);core=a.core
cfg=json.loads((root/'private.json').read_text());dial=json.loads((root/'dial.json').read_text());port=cfg['port']
assert cfg['listen']=='127.0.0.1', 'smoke is loopback-only; never activate a LAN fixture from this runner'
log=(root/'smoke.log').open('ab');server=subprocess.Popen([os.sys.executable,str(pathlib.Path(__file__).with_name('vm_fixture.py')),'run','--state',str(root),'--core',core],stdout=log,stderr=log);client=None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def exact(s,n):
 b=b''
 while len(b)<n:
  c=s.recv(n-len(b));assert c;b+=c
 return b
def sock(p,user=None,password=None,cmd=1,target='203.0.113.81',dst=18080,reject=False):
 s=socket.create_connection(('127.0.0.1',p),2);s.settimeout(6);s.sendall(b'\x05\x01'+(b'\x02' if user else b'\x00'));assert exact(s,2)==b'\x05'+(b'\x02' if user else b'\x00')
 if user:
  u=user.encode();pw=password.encode();s.sendall(b'\x01'+bytes([len(u)])+u+bytes([len(pw)])+pw);assert exact(s,2)==b'\x01\x00'
 s.sendall(bytes([5,cmd,0,1])+socket.inet_aton(target)+struct.pack('!H',dst));head=exact(s,4)
 if reject:
  assert head[1]!=0, 'fixture incorrectly allowed an unlisted destination';s.close();return None,None
 assert head[1]==0
 addr=exact(s,4 if head[3]==1 else 16);p=struct.unpack('!H',exact(s,2))[0]
 return s,(socket.inet_ntop(socket.AF_INET if head[3]==1 else socket.AF_INET6,addr),p)
def probe(s,label):
 s.sendall(b'GET / HTTP/1.0\r\nHost: fixture\r\n\r\n');b=b''
 while c:=s.recv(4096):b+=c
 assert ('VM-'+label).encode() in b;s.close()
try:
 for _ in range(50):
  try:socket.create_connection(('127.0.0.1',port+1),.2).close();break
  except OSError:time.sleep(.1)
 else:raise RuntimeError('backend not ready')
 try:opener.open('http://127.0.0.1:'+str(port)+'/v1/profiles');raise AssertionError('auth not enforced')
 except urllib.error.HTTPError as e:assert e.code==403
 for suffix in ['profiles','profiles/policy/blacklist-full','profiles/sing-box/blacklist-full','profiles/sing-box/wireguard']:
  r=opener.open(urllib.request.Request('http://127.0.0.1:'+str(port)+'/v1/'+suffix,headers={'Authorization':'Bearer '+cfg['token']}));assert r.status==200;json.load(r)
 for i,label in enumerate(['HK','SG'],1):
  node=dial['outbounds'][i];s,_=sock(port+i,node['username'],node['password']);probe(s,label)
  sock(port+i,node['username'],node['password'],target='203.0.113.82',reject=True)
  s,addr=sock(port+i,node['username'],node['password'],cmd=3,target='0.0.0.0',dst=0)
  u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.settimeout(4);packet=b'\0\0\0\1'+socket.inet_aton('203.0.113.81')+struct.pack('!H',18081)+b'ping';u.sendto(packet,addr);b=u.recv(4096);assert ('VM-'+label+':ping').encode() in b;u.close();s.close()
 # Real encrypted peer reachability, no OS interface or routing changes.
 wg=json.loads((root/'wireguard.json').read_text())['sing_box_config'];ep=wg['endpoints'][0];ep['system']=False;ep.pop('name');wg['inbounds']=[{'type':'socks','listen':'127.0.0.1','listen_port':port+30}];wg['route']={'final':ep['tag']}
 client=subprocess.Popen([core,'run','-c','stdin'],stdin=subprocess.PIPE,stdout=log,stderr=log);client.stdin.write(json.dumps(wg).encode());client.stdin.close();time.sleep(.5)
 s,_=sock(port+30,target='10.254.203.6',dst=18080);probe(s,'WG')
 sock(port+30,target='10.254.203.5',reject=True)
 (root/'fail-api').touch()
 try:opener.open(urllib.request.Request('http://127.0.0.1:'+str(port)+'/v1/profiles',headers={'Authorization':'Bearer '+cfg['token']}));raise AssertionError('fault not injected')
 except urllib.error.HTTPError as e:assert e.code==503
 (root/'fail-api').unlink()
 assert opener.open(urllib.request.Request('http://127.0.0.1:'+str(port)+'/v1/profiles',headers={'Authorization':'Bearer '+cfg['token']})).status==200
 print('PASS: isolated API auth/four shapes/503 recovery control; real core HK+SG TCP+UDP markers; real two-core WG encrypted HTTP marker; unlisted forward/WG targets rejected. No Windows/TUN/TLS test claimed.')
finally:
 for proc in [client,server]:
  if proc:
   # SIGINT lets fixture server close its owned sing-box child.
   proc.send_signal(2)
   try:proc.wait(timeout=6)
   except subprocess.TimeoutExpired:proc.kill();proc.wait()
 log.close()
