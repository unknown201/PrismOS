# `run python-check-web`: http.server in a thread, urllib and http.client against it.
import http.client, http.server, json, threading, time, urllib.request


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    # One write for a reply. Unbuffered (the default) the header and the body go out as two
    # small writes, and the second waits on the first's acknowledgement: 93 a second here.
    wbufsize = -1

    def do_GET(self):
        body = json.dumps({'path': self.path, 'hello': 'PrismOS'}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(('127.0.0.1', 8080), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
first = json.load(urllib.request.urlopen('http://127.0.0.1:8080/one'))
conn = http.client.HTTPConnection('127.0.0.1', 8080)
t = time.monotonic()
n = 2000
for i in range(n):
    conn.request('GET', f'/{i}')
    last = json.loads(conn.getresponse().read())
took = time.monotonic() - t
conn.close()
server.shutdown()
good = first == {'path': '/one', 'hello': 'PrismOS'} and last['path'] == f'/{n - 1}'
print(f'python-check: web: {n} requests on one connection in {took * 1000:.0f} ms ({n / took:.0f} a second)', flush=True)
print('python-check: web', 'OK' if good else f'FAILED: {(first, last)!r}', flush=True)
