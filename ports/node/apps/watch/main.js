// fs.watch on the native Node: libuv's watcher on the C library's inotify, which is the
// store's change notices. `run node-watch` prints `node-watch: OK` or the checks that failed.
'use strict';
const fs = require('fs'), path = require('path'), assert = require('assert');
const { spawnSync } = require('child_process');
const work = path.resolve(process.argv[2] || 'watch-work');
let failed = 0;
const check = async (what, f) => {
  try { await f(); console.log(`node-watch: ok   ${what}`); } catch (e) { failed++; console.log(`node-watch: FAIL ${what}: ${String(e.message).split('\n')[0]}`); }
};
// The events of `watcher` until one satisfies `want`, or a second has passed.
const until = (watcher, want) => new Promise((resolve, reject) => {
  const seen = [];
  const timer = setTimeout(() => reject(new Error(`not seen; got ${JSON.stringify(seen)}`)), 2000);
  watcher.on('change', (type, name) => {
    seen.push([type, name]);
    if (want(type, name)) { clearTimeout(timer); resolve(seen); }
  });
});

(async () => {
  fs.rmSync(work, { recursive: true, force: true });
  fs.mkdirSync(path.join(work, 'sub/deeper'), { recursive: true });
  fs.writeFileSync(path.join(work, 'file.txt'), 'one');

  await check('a folder: a new file is a rename with its name', async () => {
    const w = fs.watch(work);
    const seen = until(w, (type, name) => type === 'rename' && name === 'new.txt');
    fs.writeFileSync(path.join(work, 'new.txt'), 'new');
    await seen.finally(() => w.close());
  });
  await check('a folder: a write to a file in it is a change', async () => {
    const w = fs.watch(work);
    const seen = until(w, (type, name) => type === 'change' && name === 'file.txt');
    fs.appendFileSync(path.join(work, 'file.txt'), ' two');
    await seen.finally(() => w.close());
  });
  await check('a file: a write is a change, with the file\'s name', async () => {
    const w = fs.watch(path.join(work, 'file.txt'));
    const seen = until(w, (type, name) => type === 'change' && name === 'file.txt');
    fs.appendFileSync(path.join(work, 'file.txt'), ' three');
    await seen.finally(() => w.close());
  });
  await check('a rename and a removal are renames', async () => {
    const w = fs.watch(work);
    const moved = until(w, (type, name) => type === 'rename' && name === 'moved.txt');
    fs.renameSync(path.join(work, 'new.txt'), path.join(work, 'moved.txt'));
    await moved;
    const gone = until(w, (type, name) => type === 'rename' && name === 'moved.txt');
    fs.unlinkSync(path.join(work, 'moved.txt'));
    await gone.finally(() => w.close());
  });
  await check('a change another process makes is seen', async () => {
    const w = fs.watch(work);
    const seen = until(w, (type, name) => type === 'rename' && name === 'from-child.txt');
    const r = spawnSync(process.execPath, ['-e', `require('fs').writeFileSync(${JSON.stringify(path.join(work, 'from-child.txt'))}, 'child')`]);
    assert.strictEqual(r.status, 0, String(r.stderr));
    await seen.finally(() => w.close());
  });
  await check('recursive: a file two folders down, with its path', async () => {
    const w = fs.watch(work, { recursive: true });
    const seen = until(w, (type, name) => name === path.join('sub', 'deeper', 'deep.txt'));
    // (Node walks the tree before it watches: give it a turn.)
    await new Promise(r => setTimeout(r, 200));
    fs.writeFileSync(path.join(work, 'sub/deeper/deep.txt'), 'deep');
    await seen.finally(() => w.close());
  });
  await check('fs.promises.watch: events until its signal ends it', async () => {
    const ac = new AbortController();
    const got = [];
    setTimeout(() => fs.writeFileSync(path.join(work, 'promised.txt'), 'x'), 50);
    setTimeout(() => ac.abort(), 2000);
    try {
      for await (const e of fs.promises.watch(work, { signal: ac.signal })) {
        got.push(e);
        if (e.filename === 'promised.txt') ac.abort();
      }
    } catch (e) { if (e.name !== 'AbortError') throw e; }
    assert.ok(got.some(e => e.filename === 'promised.txt'), JSON.stringify(got));
  });
  await check('a closed watcher has no more events; a path that is not there is ENOENT', async () => {
    const w = fs.watch(work);
    let after = 0;
    w.close();
    w.on('change', () => after++);
    fs.writeFileSync(path.join(work, 'late.txt'), 'late');
    await new Promise(r => setTimeout(r, 200));
    assert.strictEqual(after, 0);
    assert.throws(() => fs.watch(path.join(work, 'missing')), { code: 'ENOENT' });
  });
  fs.rmSync(work, { recursive: true, force: true });
  console.log(failed ? `node-watch: ${failed} FAILED` : 'node-watch: OK');
})();
