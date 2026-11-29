// What services built on Node lean on, one after the other; each line says how it went.
const fs = require('fs');
const os = require('os');
const path = require('path');
const steps = [];
function step(name, fn) { steps.push([name, fn]); }
function withTimeout(p, ms) { return Promise.race([p, new Promise((_, r) => setTimeout(() => r(new Error('no answer in ' + ms + ' ms')), ms))]); }

step('fs write/read/rename/unlink in /tmp', async () => {
  const f = path.join('/tmp', 'probe-' + process.pid);
  fs.writeFileSync(f, 'abc'); fs.renameSync(f, f + '.b');
  const s = fs.readFileSync(f + '.b', 'utf8'); fs.unlinkSync(f + '.b');
  if (s !== 'abc') throw new Error('read back ' + s);
});
step('fs.promises (thread pool)', async () => { await withTimeout(fs.promises.readFile('/probe/hello.js'), 5000); });
step('os.cpus/totalmem/networkInterfaces', async () => `${os.cpus().length} cpus, ${os.totalmem() >> 20} MiB, interfaces ${Object.keys(os.networkInterfaces())}`);
step('crypto sha256 + randomBytes', async () => require('crypto').createHash('sha256').update(require('crypto').randomBytes(16)).digest('hex').length);
step('zlib gzip round trip', async () => { const z = require('zlib'); if (z.gunzipSync(z.gzipSync('x'.repeat(1000))).length !== 1000) throw new Error('mismatch'); });
step('worker_threads', () => withTimeout(new Promise((ok, bad) => {
  const { Worker } = require('worker_threads');
  const w = new Worker('require("worker_threads").parentPort.postMessage(6*7)', { eval: true });
  w.on('message', (m) => ok('worker said ' + m)); w.on('error', bad);
}), 10000));
step('child_process.spawn of node itself', () => withTimeout(new Promise((ok, bad) => {
  const c = require('child_process').spawn(process.execPath, ['-e', 'console.log("child " + (2+3))']);
  let out = ''; c.stdout.on('data', (d) => (out += d)); c.on('error', bad);
  c.on('exit', (code) => (code === 0 ? ok(out.trim()) : bad(new Error('exit ' + code + ' ' + out))));
}), 20000));
step('fs.watch (inotify)', () => withTimeout(new Promise((ok, bad) => {
  fs.mkdirSync('/tmp/watched', { recursive: true });
  const w = fs.watch('/tmp/watched', (ev, name) => { w.close(); ok(ev + ' ' + name); });
  w.on('error', bad);
  setTimeout(() => fs.writeFileSync('/tmp/watched/x', '1'), 100);
}), 5000));
step('dns.lookup localhost', () => withTimeout(require('dns').promises.lookup('localhost').then((a) => a.address), 5000));
step('unix socket server + client', () => withTimeout(new Promise((ok, bad) => {
  const net = require('net');
  const s = net.createServer((c) => c.end('pong')).listen('/tmp/probe.sock', () => {
    let got = ''; const c = net.connect('/tmp/probe.sock'); c.on('data', (d) => (got += d)); c.on('end', () => { s.close(); ok(got); }); c.on('error', bad);
  });
  s.on('error', bad);
}), 5000));
step('process.memoryUsage / resourceUsage', async () => `rss ${process.memoryUsage().rss >> 20} MiB, maxRSS ${process.resourceUsage().maxRSS}`);
step('signal handler (SIGUSR2 to self)', () => withTimeout(new Promise((ok) => { process.once('SIGUSR2', () => ok('caught')); process.kill(process.pid, 'SIGUSR2'); }), 5000));

(async () => {
  let failed = 0;
  for (const [name, fn] of steps) {
    try { const r = await fn(); console.log('node-features: OK   ' + name + (r === undefined ? '' : ': ' + r)); }
    catch (e) { failed++; console.log('node-features: FAIL ' + name + ': ' + (e && e.message)); }
  }
  console.log('node-features: done, ' + failed + ' failed of ' + steps.length);
  process.exit(0);
})();
