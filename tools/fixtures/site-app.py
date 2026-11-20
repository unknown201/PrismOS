"""A small request tracker behind nginx: the Python standard library only (http.server and
sqlite3), the shape of the service guest 119 runs. A stand-in for tools/test_services.py,
not that service.

GET /requests lists, POST /requests files one (JSON: title, body), POST /requests/<id>/vote
votes. The database is SQLite in WAL mode on the workload's store mount.
"""
import json
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
DB = sqlite3.connect(sys.argv[1], check_same_thread=False, isolation_level=None)
DB.execute('PRAGMA journal_mode=WAL')
DB.execute('PRAGMA synchronous=NORMAL')
DB.execute('CREATE TABLE IF NOT EXISTS requests (id INTEGER PRIMARY KEY, title TEXT, body TEXT, votes INTEGER DEFAULT 0, source TEXT)')


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def answer(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip('/') != '/requests':
            return self.answer(404, {'error': 'not found'})
        with LOCK:
            rows = DB.execute('SELECT id, title, body, votes, source FROM requests ORDER BY id DESC LIMIT 200').fetchall()
            count = DB.execute('SELECT COUNT(*) FROM requests').fetchone()[0]
        self.answer(200, {'count': count, 'requests': [dict(zip(('id', 'title', 'body', 'votes', 'source'), r)) for r in rows]})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        parts = self.path.strip('/').split('/')
        if parts == ['requests']:
            try:
                item = json.loads(body)
                title, text = str(item['title'])[:200], str(item.get('body', ''))[:100_000]
            except (ValueError, KeyError, TypeError):
                return self.answer(400, {'error': 'title and body, as JSON'})
            with LOCK:
                rowid = DB.execute('INSERT INTO requests (title, body, source) VALUES (?, ?, ?)', (title, text, self.headers.get('X-Forwarded-For', ''))).lastrowid
            return self.answer(201, {'id': rowid})
        if len(parts) == 3 and parts[0] == 'requests' and parts[2] == 'vote' and parts[1].isdigit():
            with LOCK:
                changed = DB.execute('UPDATE requests SET votes = votes + 1 WHERE id = ?', (int(parts[1]),)).rowcount
            return self.answer(200 if changed else 404, {'ok': bool(changed)})
        self.answer(404, {'error': 'not found'})


ThreadingHTTPServer.daemon_threads = True
ThreadingHTTPServer.request_queue_size = 128
server = ThreadingHTTPServer(('127.0.0.1', 8000), Handler)
print('site-app: listening on 127.0.0.1:8000', flush=True)
server.serve_forever()
