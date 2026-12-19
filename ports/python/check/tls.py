# `run python-check-tls`: the ssl and hashlib modules on OpenSSL: a TLS echo over loopback
# with a test certificate (Node's test fixtures: keys/agent1-*.pem, ca1-cert.pem).
import hashlib, os, socket, ssl, threading

here = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'keys')
print('python-check: tls', ssl.OPENSSL_VERSION, flush=True)
server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.load_cert_chain(os.path.join(here, 'agent1-cert.pem'), os.path.join(here, 'agent1-key.pem'))
client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
client.load_verify_locations(os.path.join(here, 'ca1-cert.pem'))
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(('127.0.0.1', 8443))
listener.listen(1)


def serve():
    raw, _ = listener.accept()
    with server.wrap_socket(raw, server_side=True) as s:
        s.sendall(s.recv(100).upper())


t = threading.Thread(target=serve)
t.start()
with client.wrap_socket(socket.create_connection(('127.0.0.1', 8443)), server_hostname='agent1') as s:
    s.sendall(b'hello over tls')
    got, version, cipher = s.recv(100), s.version(), s.cipher()[0]
t.join()
bad = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # trusts nobody: the handshake must fail
refused = False
listener2 = threading.Thread(target=lambda: [c := listener.accept()[0], _try(server, c)])


def _try(ctx, raw):
    try:
        ctx.wrap_socket(raw, server_side=True).close()
    except (ssl.SSLError, OSError):
        raw.close()


listener2.start()
try:
    bad.wrap_socket(socket.create_connection(('127.0.0.1', 8443)), server_hostname='agent1').close()
except ssl.SSLCertVerificationError:
    refused = True
listener2.join()
digest = hashlib.new('sha512_256', b'abc').hexdigest()[:16]
pbkdf = hashlib.pbkdf2_hmac('sha256', b'password', b'salt', 1000).hex()[:16]
good = got == b'HELLO OVER TLS' and version == 'TLSv1.3' and refused and digest == '53048e2681941ef9' and pbkdf == '632c2812e46d4604'
print(f'python-check: tls: {version} {cipher}; an untrusted certificate refused: {refused}', flush=True)
print('python-check: tls', 'OK' if good else f'FAILED: {(got, version, refused, digest, pbkdf)!r}', flush=True)
