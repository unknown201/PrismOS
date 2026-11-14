"""Read-only integrity check of Frigate's database (`run frigate-live-check -B /db-check.py`).

Opens /config/frigate.db read-only (URI mode=ro: no journal, no WAL checkpoint, no write of
any kind) and prints PRAGMA quick_check and integrity_check, the table row counts, and
whether a WAL file is present. Never modifies the database. Prints one summary line:
`db-check: ok ...` or `db-check: PROBLEMS ...`.
"""
import os
import sqlite3
import sys

PATH = sys.argv[1] if len(sys.argv) > 1 else '/config/frigate.db'


def main():
    if not os.path.exists(PATH):
        print(f'db-check: no database at {PATH}', flush=True)
        return 1
    size = os.path.getsize(PATH)
    wal = PATH + '-wal'
    wal_size = os.path.getsize(wal) if os.path.exists(wal) else None
    print(f'db-check: {PATH} {size} bytes; WAL {"absent" if wal_size is None else f"{wal_size} bytes"}', flush=True)
    db = sqlite3.connect(f'file:{PATH}?mode=ro', uri=True)
    quick = db.execute('PRAGMA quick_check').fetchall()
    print(f'db-check: quick_check {quick[:10]}', flush=True)
    full = db.execute('PRAGMA integrity_check').fetchall()
    print(f'db-check: integrity_check {full[:20]}', flush=True)
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    counts = []
    for t in tables:
        try:
            query = 'SELECT count(*) FROM "' + t.replace('"', '""') + '"'
            counts.append(f'{t}={db.execute(query).fetchone()[0]}')
        except sqlite3.DatabaseError as e:
            counts.append(f'{t}=ERROR({e})')
    print(f'db-check: rows {" ".join(counts)}', flush=True)
    db.close()
    ok = quick == [('ok',)] and full == [('ok',)]
    print(f'db-check: {"ok" if ok else "PROBLEMS"} (quick_check {quick[0][0] if quick else "?"}, integrity_check {full[0][0] if full else "?"})', flush=True)
    return 0 if ok else 2


sys.exit(main())
