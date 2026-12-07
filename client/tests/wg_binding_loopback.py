"""Host-only actual-core WG resolver/outer-UDP test; no TUN, routes or WAN.
Initial peer sinks test resolver retry and changing outer destinations. A real
second core then completes an encrypted application roundtrip. No SSH or Windows
system interface is tested.
"""
import http.server, json, os, socket, ssl, struct, subprocess, sys, threading, time
from pathlib import Path
core = os.environ['V1_SING_BOX']; tls = Path(os.environ['V1_TEST_TLS'])
config = json.load(sys.stdin)
assert config['endpoints'][0]['bind_interface'] == 'lo'
assert config['dns']['servers'][0]['bind_interface'] == 'lo'
state = {'address': '127.0.0.1', 'queries': 0, 'fail': False}
class DoH(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        q = self.rfile.read(int(self.headers['Content-Length']))
        state['queries'] += 1
        end=12
        while q[end]: end += q[end]+1
        end += 5
        response = q[:2] + b'\x81' + (b'\x82' if state['fail'] else b'\x80') + b'\x00\x01' + (b'\x00\x00' if state['fail'] else b'\x00\x01') + b'\x00\x00\x00\x00' + q[12:end]
        # Core sends an ordinary A question with no extra records in this fixture.
        if not state['fail']:
            response += b'\xc0\x0c\x00\x01\x00\x01' + struct.pack('!IH', 1, 4) + socket.inet_aton(state['address'])
        self.send_response(200); self.send_header('Content-Type','application/dns-message'); self.send_header('Content-Length',str(len(response))); self.end_headers(); self.wfile.write(response)
http = http.server.ThreadingHTTPServer(('127.0.0.1',0), DoH)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(tls/'server.pem',tls/'server.key'); http.socket = ctx.wrap_socket(http.socket,server_side=True)
threading.Thread(target=http.serve_forever,daemon=True).start()
a=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);a.bind(('127.0.0.1',0));port=a.getsockname()[1]
b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);b.bind(('127.0.0.2',port))
for s in (a,b):s.settimeout(1)
def keys():
    values=subprocess.check_output([core,'generate','wg-keypair'],text=True).splitlines()
    return {line.split(': ',1)[0]:line.split(': ',1)[1] for line in values if ': ' in line}
x,y=keys(),keys()
ep=config['endpoints'][0];ep['system']=False;ep.pop('name',None);ep['private_key']=x['PrivateKey'];ep['domain_resolver']={'server':'bootstrap','strategy':'ipv4_only'}
ep['peers']=[{'address':'wg.test.invalid','port':port,'public_key':y['PublicKey'],'allowed_ips':['0.0.0.0/0'],'persistent_keepalive_interval':1}]
config['dns']['disable_cache']=True
config['dns']['servers'][0].update(server='127.0.0.1',server_port=http.server_address[1],tls={'enabled':True,'server_name':'localhost','certificate_path':str(tls/'ca.pem')})
reserve=socket.socket();reserve.bind(('127.0.0.1',0));front=reserve.getsockname()[1];reserve.close()
config['inbounds']=[{'type':'socks','listen':'127.0.0.1','listen_port':front}]
config['route']={'final':ep['tag']}
config['log']={'level':'warn'}
# A real SOCKS request drives the real userspace WG handshake. No mock WG stack.
p=subprocess.Popen([core,'run','-c','stdin'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
p.stdin.write(json.dumps(config).encode());p.stdin.close()
stop=threading.Event()
remote=None
def drive():
    while not stop.is_set():
        try:
            with socket.create_connection(('127.0.0.1',front),1) as s:
                s.settimeout(2);s.sendall(b'\x05\x01\x00');s.recv(2);s.sendall(b'\x05\x01\x00\x01\xc0\x00\x02\x01\x00\x50');s.recv(64)
        except OSError: pass
        stop.wait(.5)
threading.Thread(target=drive,daemon=True).start()
def packet(s,timeout):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if p.poll() is not None:raise RuntimeError(p.stderr.read().decode())
        try:
            payload,addr=s.recvfrom(2048)
            if len(payload)>=148:return addr
        except socket.timeout:pass
    raise AssertionError(f'no WG handshake, queries={state["queries"]}')
try:
    packet(a,15);first=state['queries'];state['address']='127.0.0.2'
    packet(b,80);assert state['queries']>first
    # SERVFAIL must not trigger system DNS or an unbound fallback. Restoration is
    # observed by a subsequent actual query and handshake to the old loopback IP.
    state['fail']=True;before=state['queries'];deadline=time.monotonic()+60
    while state['queries']==before and time.monotonic()<deadline: time.sleep(.2)
    assert state['queries']>before, 'no failed resolution exercised'
    state['fail']=False;state['address']='127.0.0.1'
    while True:
        try:a.recvfrom(2048)
        except socket.timeout:break
    packet(a,80)
    # Replace the packet sinks with a real userspace WG peer. Its router rejects
    # everything except loopback: no test can leak a queued probe to a WAN target.
    stop.set();a.close();b.close()
    remote_config={"log":{"level":"warn"},"endpoints":[{"type":"wireguard","tag":"peer","system":False,"address":["10.77.0.1/24"],"private_key":y['PrivateKey'],"listen_port":port,"bind_interface":"lo","peers":[{"public_key":x['PublicKey'],"allowed_ips":["0.0.0.0/0"]}]}],"outbounds":[{"type":"direct","tag":"direct","bind_interface":"lo"}],"route":{"rules":[{"ip_cidr":["192.0.2.9/32"],"action":"route","outbound":"direct","override_address":"127.0.0.1"},{"action":"reject"}]}}
    remote=subprocess.Popen([core,'run','-c','stdin'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    remote.stdin.write(json.dumps(remote_config).encode());remote.stdin.close()
    echo=socket.socket();echo.bind(('127.0.0.1',0));echo.listen();echo.settimeout(15)
    def answer():
        with echo.accept()[0] as c:
            c.settimeout(5)
            assert c.recv(4)==b'ping';c.sendall(b'pong')
    worker=threading.Thread(target=answer);worker.start()
    time.sleep(1)
    if remote.poll() is not None: raise RuntimeError(remote.stderr.read().decode())
    with socket.create_connection(('127.0.0.1',front),2) as flow:
        flow.settimeout(15);flow.sendall(b'\x05\x01\x00');assert flow.recv(2)==b'\x05\x00'
        flow.sendall(b'\x05\x01\x00\x01\xc0\x00\x02\x09'+struct.pack('!H',echo.getsockname()[1]))
        reply=flow.recv(10);assert reply[1]==0,reply
        flow.sendall(b'ping');assert flow.recv(4)==b'pong'
    worker.join(15);assert not worker.is_alive();echo.close()
    print('PASS: real bound WG outer UDP, DoH re-query/address change, resolver recovery, then encrypted two-core TCP ping/pong',flush=True)
finally:
    stop.set();p.terminate()
    try:p.wait(timeout=5)
    except subprocess.TimeoutExpired:p.kill();p.wait()
    if remote is not None:
        remote.terminate()
        try:remote.wait(timeout=5)
        except subprocess.TimeoutExpired:remote.kill();remote.wait()
    if sys.exc_info()[0] is not None:
        print("CLIENT:",p.stderr.read().decode(),file=sys.stderr)
        if remote is not None: print("PEER:",remote.stderr.read().decode(),file=sys.stderr)
    a.close();b.close();http.shutdown()
