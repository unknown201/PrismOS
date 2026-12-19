# `run python-check-sqlite`: the sqlite3 module on a file in the service's home.
import os, sqlite3, time

path = os.path.join(os.getcwd(), 'check.db')
if os.path.exists(path):
    os.remove(path)
db = sqlite3.connect(path)
print('python-check: sqlite', sqlite3.sqlite_version, flush=True)
db.execute('create table t (id integer primary key, name text, n real)')
t = time.monotonic()
with db:
    db.executemany('insert into t (name, n) values (?, ?)', ((f'row {i}', i * 1.5) for i in range(20000)))
insert = time.monotonic() - t
db.execute('create index tn on t (n)')
t = time.monotonic()
count, total = db.execute('select count(*), sum(n) from t where n >= 1500').fetchone()
query = time.monotonic() - t
db.close()
db = sqlite3.connect(path)
again = db.execute('select name from t where id = 20000').fetchone()[0]
mem = sqlite3.connect(':memory:')
mem.execute('create virtual table f using fts5(body)')
mem.execute("insert into f values ('the quick brown fox'), ('a lazy dog')")
fts = mem.execute("select body from f where f match 'quick'").fetchall()
good = (count, total, again, fts) == (19000, sum(i * 1.5 for i in range(1000, 20000)), 'row 19999', [('the quick brown fox',)])
print(f'python-check: sqlite: 20000 rows inserted in {insert * 1000:.0f} ms, an indexed count in {query * 1000:.1f} ms, file {os.path.getsize(path) >> 10} KiB', flush=True)
print('python-check: sqlite', 'OK' if good else f'FAILED: {(count, total, again, fts)!r}', flush=True)
