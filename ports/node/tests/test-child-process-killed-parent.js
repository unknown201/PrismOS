'use strict';
// A parent with twenty children on IPC channels is killed outright: every child must see
// its channel close at once and end (docs/proposals/2026-11-29-native-node.md, round
// nine). Copied into Node's test/sequential by hand for a run; not one of Node's own.
const { fork, spawn } = require('child_process');
const N = 20;
const mode = process.argv[2];
if (mode === 'child') {
  process.on('message', () => {});
  process.on('disconnect', () => { console.log('gone ' + process.argv[3]); });
  process.send('ready');
} else if (mode === 'parent') {
  let ready = 0;
  for (let i = 0; i < N; i++) {
    fork(__filename, ['child', String(i)]).on('message', () => { if (++ready === N) console.log('all ready'); });
  }
} else {
  const p = spawn(process.execPath, [__filename, 'parent'], { stdio: ['ignore', 'pipe', 'inherit'] });
  let out = '', killedAt = 0;
  const fail = setTimeout(() => {
    console.log('not ok: after 30 s the children said ' + JSON.stringify(out));
    p.kill('SIGKILL');
    process.exit(1);
  }, 30000);
  p.stdout.on('data', (d) => {
    out += d;
    if (!killedAt && out.includes('all ready')) {
      killedAt = Date.now();
      p.kill('SIGKILL');
    }
    const gone = (out.match(/^gone /gm) || []).length;
    if (gone === N) {
      clearTimeout(fail);
      const ms = Date.now() - killedAt;
      console.error(`killed parent: ${N} children saw the channel close ${ms} ms after the kill`);
      process.exit(ms < 2000 ? 0 : 1);
    }
  });
}
