"""SQLite WAL on a real private store mount, with independent connections."""
import os
import sqlite3
import threading
import sys

def report_error(kind, error, traceback):
    print('sqlite-check: extended error', getattr(error, 'sqlite_errorcode', None), getattr(error, 'sqlite_errorname', None), flush=True)
    sys.__excepthook__(kind, error, traceback)
sys.excepthook = report_error

os.makedirs('/config', exist_ok=True)
disk = os.statvfs('/config')
assert disk.f_blocks > 0 and 0 <= disk.f_bavail <= disk.f_blocks, disk
assert disk.f_frsize == 4096, disk
import runpy
runpy.run_path('/filemap.py', run_name='__main__')
path = '/config/sqlite-check.db'
db = sqlite3.connect(path, timeout=2)
assert db.execute('PRAGMA journal_mode=WAL').fetchone() == ('wal',)
db.execute('CREATE TABLE IF NOT EXISTS checks (value INTEGER)')
db.execute('DELETE FROM checks')
db.execute('INSERT INTO checks VALUES (11)')
db.commit()
errors = []
def worker():
    try:
        other = sqlite3.connect(path, timeout=2)
        assert other.execute('SELECT value FROM checks').fetchall() == [(11,)]
        other.execute('INSERT INTO checks VALUES (22)')
        other.commit()
        other.close()
    except BaseException as error:
        errors.append(error)
thread = threading.Thread(target=worker)
thread.start()
thread.join(5)
assert not thread.is_alive()
assert not errors, errors
assert db.execute('SELECT value FROM checks ORDER BY value').fetchall() == [(11,), (22,)]
child = os.fork()
if child == 0:
    try:
        other = sqlite3.connect(path, timeout=2)
        other.execute('INSERT INTO checks VALUES (33)')
        other.commit()
        other.close()
        os._exit(0)
    except BaseException:
        import traceback
        traceback.print_exc()
        os._exit(1)
assert os.waitpid(child, 0)[1] == 0
assert db.execute('SELECT value FROM checks ORDER BY value').fetchall() == [(11,), (22,), (33,)]
db.close()
db = sqlite3.connect(path)
assert db.execute('PRAGMA integrity_check').fetchone() == ('ok',)
db.close()
print('python-probe: SQLite WAL connections, threads, fork and integrity OK', flush=True)
