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
step('os.cpus/totalmem/networkInterfaces', async () => `${os.cpus().length} cpus, ${Math.round(os.totalmem() / 2 ** 20)} MiB, interfaces ${Object.keys(os.networkInterfaces())}`);
// getifaddrs over a netlink route socket: loopback as Linux shows it, and the address the
// program's connections leave from on an interface of its own (none without a network).
step('os.networkInterfaces: loopback and the address the program sends from', () => withTimeout(new Promise((ok, bad) => {
  const ifs = os.networkInterfaces();
  const lo = (ifs.lo || []).find((a) => a.family === 'IPv4');
  if (!lo || lo.address !== '127.0.0.1' || lo.netmask !== '255.0.0.0' || !lo.internal || lo.cidr !== '127.0.0.1/8') return bad(new Error('lo is ' + JSON.stringify(ifs.lo)));
  const own = Object.entries(ifs).filter(([n]) => n !== 'lo').flatMap(([n, l]) => l.map((a) => `${n} ${a.cidr} ${a.mac}`));
  const u = require('dgram').createSocket('udp4');
  u.on('error', () => { u.close(); ok(`lo 127.0.0.1/8; no route to ask (${own.join(', ') || 'no other interface'})`); });
  u.connect(9, '10.0.2.2', () => {
    const from = u.address().address; u.close();
    const addresses = Object.values(ifs).flat().map((a) => a.address);
    if (!addresses.includes(from)) return bad(new Error(`a socket sends from ${from}, the interfaces have ${addresses}`));
    ok(`lo 127.0.0.1/8; ${own.join(', ')}; a socket sends from ${from}`);
  });
}), 5000));
step('/proc/self/cgroup and the constrained memory', async () => {
  const c = fs.readFileSync('/proc/self/cgroup', 'utf8');
  if (c !== '0::/\n') throw new Error('cgroup is ' + JSON.stringify(c));
  return `"0::/", constrained memory ${process.constrainedMemory ? process.constrainedMemory() >> 20 : '?'} MiB`;
});
step('the program is a file at process.execPath', async () => {
  const st = fs.statSync(process.execPath);
  if (!st.isFile() || st.size < (1 << 20)) throw new Error(`${process.execPath}: ${st.size} bytes, file ${st.isFile()}`);
  return `${process.execPath}, ${st.size >> 20} MiB`;
});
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
// Every kind of event fs.watch reports, on a folder of a mount (/tmp here is a memory mount)
// and on one of the private tree, and a watch on a single file.
function watchRound(dir) {
  return withTimeout(new Promise((ok, bad) => {
    fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true });
    const seen = [];
    const w = fs.watch(dir, (ev, name) => seen.push(ev + ' ' + name));
    w.on('error', bad);
    setTimeout(() => {
      fs.writeFileSync(dir + '/a', '1');          // rename a (made), change a
      fs.appendFileSync(dir + '/a', '2');         // change a
      fs.renameSync(dir + '/a', dir + '/b');      // rename a, rename b
      fs.mkdirSync(dir + '/d');                   // rename d
      fs.rmdirSync(dir + '/d');                   // rename d
      fs.unlinkSync(dir + '/b');                  // rename b
    }, 100);
    setTimeout(() => {
      w.close();
      const want = ['rename a', 'change a', 'rename b', 'rename d'];
      const missing = want.filter((x) => !seen.includes(x));
      if (missing.length) return bad(new Error(`missing ${missing} in ${seen}`));
      if (seen.filter((x) => x === 'rename b').length < 2 || seen.filter((x) => x === 'rename d').length < 2) return bad(new Error(`no removal seen in ${seen}`));
      ok(`${seen.length} events: ${[...new Set(seen)].join(', ')}`);
    }, 600);
  }), 5000);
}
step('fs.watch on a mounted folder: made, changed, renamed, removed', () => watchRound('/tmp/watched2'));
step('fs.watch on a folder of the private tree', () => watchRound('/var/watched'));
step('fs.watch on one file', () => withTimeout(new Promise((ok, bad) => {
  fs.mkdirSync('/var/watched', { recursive: true }); fs.writeFileSync('/var/watched/one', 'x');
  const seen = [];
  const w = fs.watch('/var/watched/one', (ev, name) => seen.push(ev + ' ' + name));
  w.on('error', bad);
  setTimeout(() => { fs.writeFileSync('/var/watched/other', 'y'); fs.appendFileSync('/var/watched/one', 'z'); }, 100);
  setTimeout(() => {
    w.close();
    if (!seen.includes('change one') || seen.some((x) => x.includes('other'))) return bad(new Error('saw ' + seen));
    ok(seen.join(', '));
  }, 500);
}), 5000));
step('a watch nothing happens to stays quiet, and closing it ends it', () => withTimeout(new Promise((ok, bad) => {
  fs.mkdirSync('/var/quiet', { recursive: true });
  let n = 0; const w = fs.watch('/var/quiet', () => n++);
  w.on('error', bad);
  setTimeout(() => { w.close(); fs.writeFileSync('/var/quiet/late', '1'); }, 200);
  setTimeout(() => (n === 0 ? ok('0 events') : bad(new Error(n + ' events'))), 500);
}), 5000));
step('child_process: execFileSync of node itself, and a pipe to a child', async () => {
  const cp = require('child_process');
  const out = cp.execFileSync(process.execPath, ['-p', '6*7']).toString().trim();
  const piped = cp.spawnSync(process.execPath, ['-e', 'process.stdin.on("data", (d) => process.stdout.write(String(d).toUpperCase()))'], { input: 'abc' });
  if (out !== '42' || String(piped.stdout) !== 'ABC') throw new Error(`got ${out} and ${piped.stdout} (status ${piped.status})`);
  return `${out}, ${piped.stdout}`;
});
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
