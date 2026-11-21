"""G4 end-to-end acceptance in an isolated QEMU snapshot (no VM deployment).
Run after cargo xtask build. Uses only Python's standard library and QEMU.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
# PRISM_TEST_PORTS=n moves every port by n (two checkouts at once), as the other tests.
PORTS = int(os.environ.get("PRISM_TEST_PORTS", "0"))
SERIAL, QMP, HTTPS, HTTP = 14555 + PORTS, 14556 + PORTS, 18443 + PORTS, 18080 + PORTS

def connect(port):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            s = socket.create_connection(('127.0.0.1', port), 1)
            s.settimeout(.2)
            return s
        except OSError as e:
            last_error = e
            time.sleep(.1)
    raise RuntimeError(f'port {port} did not start: {last_error}')

def main():
    varsfile = OUT / 'ovmf-vars-g4.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), '-machine', 'q35', '-m', '1024', '-smp', '2', '-cpu', 'Nehalem',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on',
            '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0',
            '-device', 'virtio-net-pci,netdev=net0', '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off',
            '-qmp', f'tcp:127.0.0.1:{QMP},server=on,wait=off', '-display', 'none', '-no-reboot']
    log = open(OUT / 'g4-serial.log', 'wb')
    errors = open(OUT / 'g4-qemu.log', 'wb')
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    serial = None
    try:
        try: serial = connect(SERIAL)
        except Exception:
            print("QEMU exit:", process.poll(), "args:", args, flush=True)
            raise
        def pump(seconds):
            end = time.monotonic() + seconds
            data = b''
            while time.monotonic() < end:
                try:
                    b = serial.recv(65536)
                    if not b: raise RuntimeError('serial closed')
                    data += b; log.write(b); log.flush()
                except socket.timeout:
                    pass
            return data.decode(errors='replace')
        boot = pump(35)
        assert 'prism>' in boot, boot[-3000:]
        def command(cmd, seconds=2):
            serial.sendall(cmd.encode() + b'\r')
            data = pump(seconds)
            print(cmd, '\n', data[-1800:], flush=True)
            return data
        command('cluster name gateway.test')
        command('cluster local', 4)
        invite_out = command('user add alice person role:admin')
        invite_out = command('user invite alice')
        invite = re.search(r'invite for alice: ([A-Z2-9-]+)', invite_out)[1]
        listing = command('ps', 6)
        match = re.search(r'gate\s+.*?(10\.0\.2\.\d+)', listing)
        assert match, listing
        gateway = match[1]
        qmp = connect(QMP); qf = qmp.makefile('rwb')
        json.loads(qf.readline())
        def qcommand(execute, arguments=None):
            qf.write((json.dumps({'execute': execute, 'arguments': arguments or {}})+'\n').encode()); qf.flush()
            while True:
                r = json.loads(qf.readline())
                if 'return' in r: return r['return']
                if 'error' in r: raise RuntimeError(r)
        qcommand('qmp_capabilities')
        for host, guest in [(HTTPS, 443), (HTTP, 80)]:
            result = qcommand('human-monitor-command', {'command-line': f'hostfwd_add net0 tcp:127.0.0.1:{host}-{gateway}:{guest}'})
            assert not result, result
        context = ssl._create_unverified_context()
        def request(host, path='/', method='GET', body=b'', cookie='', origin=None, extra=''):
            raw = socket.create_connection(('127.0.0.1',HTTPS),15); raw.settimeout(30)
            sock = context.wrap_socket(raw, server_hostname=host)
            headers = (f'Cookie: {cookie}\r\n' if cookie else '') + (f'Origin: {origin}\r\n' if origin is not None else '') + extra
            sock.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n{headers}\r\n'.encode()+body)
            reply = http.client.HTTPResponse(sock); reply.begin(); data = reply.read(); sock.close()
            return reply.status, dict((k.lower(),v) for k,v in reversed(reply.getheaders())), data
        authhost, admin = 'auth.gateway.test', 'admin.gateway.test'
        ao, mo = 'https://'+authhost, 'https://'+admin
        status, headers, ca = request(authhost, '/ca.crt')
        assert status == 200, (status,ca)
        context = ssl.create_default_context(cadata=ca.decode())
        from urllib.parse import urlsplit, parse_qs, urlencode
        def getcookie(headers, name):
            # callback has two Set-Cookie fields; use admin before flow via request helper below
            return headers['set-cookie'].split(';')[0]
        def options(purpose, cookie='', invite=''):
            status, _, data = request(authhost, '/passkey/options?purpose='+purpose, 'POST', invite.encode(), cookie, ao)
            assert status==200,(status,data)
            return json.loads(data)
        # Software ES256 authenticator, no third-party packages. Test keys only.
        P=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
        N=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
           0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
        def add(a,b):
            if a is None:return b
            if b is None:return a
            x,y=a; u,v=b
            if x==u and (y+v)%P==0:return None
            m=((3*x*x-3)*pow(2*y,-1,P) if a==b else (v-y)*pow(u-x,-1,P))%P
            z=(m*m-x-u)%P
            return z,(m*(x-z)-y)%P
        def mul(n):
            r=None; a=G
            while n:
                if n&1:r=add(r,a)
                a=add(a,a); n>>=1
            return r
        def b64(b):return base64.urlsafe_b64encode(b).decode().rstrip('=')
        def cbor(x):
            if isinstance(x,int):
                major,n=(0,x) if x>=0 else (1,-x-1)
                return chead(major,n)
            if isinstance(x,bytes):return chead(2,len(x))+x
            if isinstance(x,str):return chead(3,len(x.encode()))+x.encode()
            if isinstance(x,dict):return chead(5,len(x))+b''.join(cbor(k)+cbor(v) for k,v in x.items())
            raise TypeError(x)
        def chead(major,n):
            if n<24:return bytes([major*32+n])
            if n<256:return bytes([major*32+24,n])
            return bytes([major*32+25])+n.to_bytes(2,'big')
        private=int.from_bytes(os.urandom(32),'big')%(N-1)+1
        x,y=mul(private); credential=os.urandom(32); count=0
        def client(o,kind,origin=ao):
            assert o['rpId']==authhost,o
            return json.dumps(dict(type='webauthn.'+kind,challenge=o['challenge'],origin=origin,crossOrigin=False),separators=(',',':')).encode()
        def register(o,invite='',cookie=''):
            ad=hashlib.sha256(authhost.encode()).digest()+b'\x45'+bytes(4)+bytes(16)+len(credential).to_bytes(2,'big')+credential+cbor({1:2,3:-7,-1:1,-2:x.to_bytes(32,'big'),-3:y.to_bytes(32,'big')})
            att=cbor({'fmt':'none','attStmt':{},'authData':ad})
            body=('test key\n'+b64(client(o,'create'))+'\n'+b64(att)+'\n'+invite).encode()
            return request(authhost,'/passkey/register','POST',body,cookie,ao)
        def assertion(o,origin=ao):
            nonlocal count
            count+=1
            cdj=client(o,'get',origin); ad=hashlib.sha256(authhost.encode()).digest()+b'\x05'+count.to_bytes(4,'big')
            z=int.from_bytes(hashlib.sha256(ad+hashlib.sha256(cdj).digest()).digest(),'big')
            k=int.from_bytes(os.urandom(32),'big')%(N-1)+1; r=mul(k)[0]%N; s=(pow(k,-1,N)*(z+r*private))%N
            def dint(n):
                b=n.to_bytes(32,'big').lstrip(b'\0'); b=(b'\0'+b) if b[0]&128 else b
                return b'\x02'+bytes([len(b)])+b
            inner=dint(r)+dint(s); sig=b'\x30'+bytes([len(inner)])+inner
            return '\n'.join(map(b64,[credential,cdj,ad,sig])).encode()
        status,h,data=register(options('enroll',invite=invite),invite)
        assert status==200,(status,data)
        signin=getcookie(h,'signin'); assert signin.startswith('__Host-prism_signin=')
        assert all(v in h['set-cookie'] for v in ['Secure','HttpOnly','SameSite=Lax','Path=/']) and 'Domain=' not in h['set-cookie']
        print('PASS: invite enrollment on signin leaf and host-only cookie',flush=True)
        assert request(authhost,'/setup')[0]==200
        assert request(authhost,'/setup/check','POST',b'WRONG',origin=ao)[0]==403
        # Add a second credential, then seal a PRF slot on the signin origin.
        credential=os.urandom(32)
        status,_,data=register(options('register',cookie=signin),cookie=signin)
        assert status==200,(status,data)
        slotbody=assertion(options('slot',cookie=signin))+b'\n'+b64(os.urandom(32)).encode()+b'\n'+b64(os.urandom(32)).encode()
        status,_,data=request(authhost,'/passkey/slot','POST',slotbody,signin,ao)
        assert status==200 and b'unlocks' in data,(status,data)
        assert 'alice' in command('cluster slots')
        wrong=assertion(options('login'),origin=mo)
        assert request(authhost,'/passkey/login','POST',wrong,origin=ao)[0]==401
        print('PASS: add passkey, PRF key slot, WebAuthn origin binding and protected setup',flush=True)

        def flow(cookie=signin, mutate=None):
            status,h,data=request(admin)
            assert status==302,(status,data)
            statecookie=getcookie(h,'flow'); authorize=urlsplit(h['location'])
            assert authorize.hostname==authhost,h
            query=parse_qs(authorize.query)
            if mutate:mutate(query)
            target=authorize.path+'?'+urlencode({k:v[0] for k,v in query.items()})
            status,h,data=request(authhost,target,cookie=cookie)
            assert status==302,(status,data)
            callback=urlsplit(h['location']); assert callback.hostname==admin
            return callback.path+'?'+callback.query,statecookie
        callback,statecookie=flow()
        assert request(admin,callback,cookie='__Host-prism_flow=forged')[0]==403
        status,h,data=request(admin,callback,cookie=statecookie)
        assert status==302,(status,data)
        admincookie=getcookie(h,'admin'); assert admincookie.startswith('__Host-prism_admin='),(h,admincookie)
        assert request(admin,'/auth',cookie=admincookie)[2]==b'ok'
        assert request(admin,cookie=admincookie)[0]==200
        def websocket(cookie):
            raw=socket.create_connection(('127.0.0.1',HTTPS),15);raw.settimeout(15)
            sock=context.wrap_socket(raw,server_hostname=admin)
            key=base64.b64encode(os.urandom(16)).decode()
            sock.sendall(f'GET /ws HTTP/1.1\r\nHost: {admin}\r\nOrigin: {mo}\r\nCookie: {cookie}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n'.encode())
            head=b''
            while b'\r\n\r\n' not in head: head+=sock.recv(4096)
            assert b'101 Switching Protocols' in head,head
            return sock
        def ws_call(sock,body):
            mask=os.urandom(4);sock.sendall(bytes([0x81,0x80|len(body)])+mask+bytes(b^mask[i%4] for i,b in enumerate(body)))
            def take(n):
                b=b''
                while len(b)<n:
                    p=sock.recv(n-len(b));assert p,'websocket closed';b+=p
                return b
            h=take(2);n=h[1]&127
            if n==126:n=int.from_bytes(take(2),'big')
            elif n==127:n=int.from_bytes(take(8),'big')
            return take(n)
        ws=websocket(admincookie)
        assert b'alice' in ws_call(ws,b'1\twhoami\t')
        assert b'gate' in ws_call(ws,b'2\tps\t')
        ws.close()

        assert request(admin,callback,cookie=statecookie)[0]==403
        print('PASS: state + PKCE callback, admin session, consumed code/flow replay refused',flush=True)
        assert request(admin,'/auth',cookie=signin.replace('signin=','admin='))[2]==b'locked'
        assert request(authhost,'/session',cookie=admincookie.replace('admin=','signin='))[2].startswith(b'\n')
        assert request(admin,'/passkey/login','POST',b'',admincookie,mo)[0]==405
        for method,path in [('POST','/logout'),('PUT','/object'),('DELETE','/object'),('PATCH','/object')]:
            for origin in [None,ao,'https://evil.gateway.test']:
                assert request(admin,path,method,b'',admincookie,origin)[0]==403
        assert request(admin,'/ws',cookie=admincookie,origin=ao,extra='Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGVzdA==\r\n')[0]==403
        assert request(authhost,'/passkey/options?purpose=login','POST')[0]==403
        badcb,badflow=flow(mutate=lambda q:q.update(code_challenge=['A'*43]))
        assert request(admin,badcb,cookie=badflow)[0]==403
        assert request(authhost,'/authorize?'+urlencode(dict(client='admin',redirect='https://evil.gateway.test/',state='A'*43,code_challenge='B'*43)),cookie=signin)[0]==400
        print('PASS: cross-client secrets, forged/missing origins, wrong PKCE, open redirect refused',flush=True)
        # A real login assertion; old parent can be ended independently.
        status,h,data=request(authhost,'/passkey/login','POST',assertion(options('login')),origin=ao)
        assert status==204,(status,data)
        second=getcookie(h,'signin')
        assert request(admin,'/logout','POST',cookie=admincookie,origin=mo)[0]==204
        assert request(authhost,'/session',cookie=signin)[2].startswith(b'alice\n')
        callback,statecookie=flow();status,h,data=request(admin,callback,cookie=statecookie);admincookie=getcookie(h,'admin')
        ws=websocket(admincookie)
        assert request(authhost,'/logout','POST',cookie=signin,origin=ao)[0]==200
        pump(11)
        assert request(admin,'/auth',cookie=admincookie)[2]==b'locked'
        assert ws.recv(1024)==b'', 'revoked websocket still open'
        ws.close()
        assert request(authhost,'/session',cookie=second)[2].startswith(b'alice\n')
        command('user kick alice');pump(3)
        assert request(authhost,'/session',cookie=second)[2].startswith(b'\n')
        print('PASS: ES256 passkey login, child logout, parent cascade and user kick',flush=True)
        # D3: each web session acts through capabilities of its own (docs/proposals/2026-11-21-webd-session-badges.md).
        alice_credential=credential
        def enroll(name, admin_role):
            nonlocal credential
            command(f'user add {name} person' + (' role:admin' if admin_role else ''))
            code=re.search(rf'invite for {name}: ([A-Z2-9-]+)', command(f'user invite {name}'))[1]
            credential=os.urandom(32)
            status,h,data=register(options('enroll',invite=code),code)
            assert status==200,(name,status,data)
            return getcookie(h,'signin')
        def admin_session(signin_cookie):
            callback,statecookie=flow(cookie=signin_cookie)
            status,h,data=request(admin,callback,cookie=statecookie)
            assert status==302,(status,data)
            return getcookie(h,'admin')
        def frames(sock, seconds):
            """Every WebSocket frame for `seconds`: (opcode, payload)."""
            got=[]; buf=b''; end=time.monotonic()+seconds
            sock.settimeout(.3)
            while time.monotonic()<end:
                try:
                    b=sock.recv(65536)
                    if not b: break
                    buf+=b
                except (socket.timeout, ssl.SSLWantReadError): pass
                while len(buf)>=2:
                    n=buf[1]&127; at=2
                    if n==126:
                        if len(buf)<4: break
                        n=int.from_bytes(buf[2:4],'big'); at=4
                    elif n==127:
                        if len(buf)<10: break
                        n=int.from_bytes(buf[2:10],'big'); at=10
                    if len(buf)<at+n: break
                    got.append((buf[0]&15, buf[at:at+n])); buf=buf[at+n:]
            sock.settimeout(15)
            return got
        def send(sock, body):
            mask=os.urandom(4); n=len(body)
            head=bytes([0x81,0x80|n]) if n<126 else bytes([0x81,0x80|126])+n.to_bytes(2,'big')
            sock.sendall(head+mask+bytes(b^mask[i%4] for i,b in enumerate(body)))
        carol_signin=enroll('carol', True)
        bob_signin=enroll('bob', False)
        credential=alice_credential
        status,h,data=request(authhost,'/passkey/login','POST',assertion(options('login')),origin=ao)
        assert status==204,(status,data)
        alice_admin=admin_session(getcookie(h,'signin'))
        carol_admin=admin_session(carol_signin)
        # bob is not an admin: a signin session, no admin session.
        status,h,data=request(admin)
        assert status==302,(status,data)
        authorize=urlsplit(h['location'])
        status,h,data=request(authhost,authorize.path+'?'+authorize.query,cookie=bob_signin)
        assert status!=302 or 'code=' not in h.get('location',''),(status,h,data)
        assert request(admin,'/auth',cookie=bob_signin.replace('signin=','admin='))[2]==b'locked'
        wa=websocket(alice_admin); wc=websocket(carol_admin)
        assert b'alice' in ws_call(wa,b'1\twhoami\t') and b'carol' in ws_call(wc,b'1\twhoami\t')
        print('PASS: D3 two admin sessions are each their own person; a non-admin gets no admin session',flush=True)
        # The same command id in both: each sees its own program's output only.
        send(wa,b'7\trun\tsleep 20')
        send(wc,b'7\trun\techo carol-private-output')
        theirs=frames(wc,6); mine=frames(wa,3)
        assert any(b'carol-private-output' in f for _,f in theirs),theirs
        assert not any(b'carol-private-output' in f for _,f in mine),mine
        assert any(b'7\tstarted' in f for _,f in mine),mine
        # stdin reaches a program only from the connection that started it.
        send(wc,b'8\tstdin\t7\tfrom carol')
        assert any(b'8\terr\tno such program' in f for _,f in frames(wc,3))
        send(wa,b'8\tstdin\t7\tfrom alice')
        assert any(b'8\tok' in f for _,f in frames(wa,3))
        print('PASS: D3 same command id in two sessions: output and input stay with their own',flush=True)
        # A field forged into procd's request through the command line: refused by webd.
        send(wa,b'9\trun\tsay forged\x00\x00\x000\x00')
        reply=frames(wa,3)
        assert any(b'9\terr\ta command line with a control character' in f for _,f in reply),reply
        assert not any(b'forged' in f and op==2 for op,f in reply),reply
        print('PASS: D3 a forged field in a command line is refused',flush=True)
        # Option (a): a session's web console programs stop when it ends. alice has a second
        # session; each session and carol start a long program.
        status,h,data=request(authhost,'/passkey/login','POST',assertion(options('login')),origin=ao)
        assert status==204,(status,data)
        alice2_admin=admin_session(getcookie(h,'signin'))
        wa2=websocket(alice2_admin)
        def start(sock, id):
            send(sock, f'{id}\trun\tsleep 600'.encode())
            for _,f in frames(sock,4):
                m=re.match(rb'%d\tstarted\t(\d+)\t' % id, f)
                if m: return int(m[1])
            raise AssertionError(f'command {id} did not start')
        a1,a2,c1=start(wa,21),start(wa2,22),start(wc,23)
        # A notice "a session ended" from anyone but authd is refused.
        send(wa,b'24\trun\tsession-end-thief')
        forged=frames(wa,5)
        assert any(b'session-end: OK refused' in f for _,f in forged),forged
        def killed(text, pid): return re.search(rf'procd: \S+:{pid} \S+ killed', text)
        wa.close(); wc.close()
        # carol's browser goes away; her session is ended at the console: webd deletes her
        # capabilities within 10 s without seeing her cookie again.
        swept=command('user kick carol', 14)
        assert re.search(r"webd: carol's session 0x[0-9a-f]+ ended: its capabilities are deleted",swept),swept[-3000:]
        assert request(admin,'/auth',cookie=carol_admin)[2]==b'locked'
        assert request(admin,'/object?id=1',cookie=carol_admin)[0]==401
        assert request(admin,'/auth',cookie=alice_admin)[2]==b'ok'
        assert request(admin,'/logout','POST',cookie=alice_admin,origin=mo)[0]==204
        assert request(admin,'/object?id=1',cookie=alice_admin)[0]==401
        print('PASS: D3 an ended session loses its capabilities, kicked while away or logged out',flush=True)
        after=swept+pump(6)
        assert killed(swept,c1),swept[-3000:]
        assert killed(after,a1),after[-3000:]
        assert not killed(after,a2),after[-3000:]
        listing=command('ps',4)
        # (ps lists running programs: alice's second session's sleep alone is left.)
        assert re.findall(r'(?m)^sleep\s+(\S+)',listing)==['alice'],listing[-2500:]
        assert 'gate' in listing,listing[-2500:]
        assert b'alice' in ws_call(wa2,b'30\twhoami\t')
        wa2.close()
        print("PASS: D3 a session's web programs stop at logout and at a kick; another session's and the workloads run on; a forged notice is refused",flush=True)
        # Internal address cannot be reached through the LAN, even with forged headers.
        web=re.search(r'webd\s+.*?(100\.64\.\d+\.\d+)',listing)
        assert web,listing
        qcommand('human-monitor-command',{'command-line':f'hostfwd_add net0 tcp:127.0.0.1:18082-{web[1]}:8080'})
        blocked=socket.create_connection(('127.0.0.1',18082),3);blocked.settimeout(2)
        blocked.sendall(b'GET / HTTP/1.1\r\nHost: admin.gateway.test\r\nX-Prism-Assertion: forged\r\n\r\n')
        try: assert not blocked.recv(1024)
        except (socket.timeout,ConnectionResetError):pass
        blocked.close()
        print('PASS: direct LAN connection to webd refused',flush=True)
    finally:
        if serial: serial.close()
        process.terminate()
        try: process.wait(5)
        except subprocess.TimeoutExpired: process.kill();process.wait()
        log.close();errors.close()

if __name__=='__main__': main()
