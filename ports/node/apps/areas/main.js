// Small checks of the areas of Node that the port's other apps and Node's own tests (as
// chosen in tools/build_node_tests.py) do not reach: worker threads, TLS and https as
// client and server, fetch, name lookups, Intl, the inspector, --jitless on the snapshot
// build, and npm installing from tarballs in a folder with no network.
//
// One line an area: `node-areas: ok|FAIL|absent <area>: <what was seen>`, then
// `node-areas: done: ...`. `absent` is a part this build of Node was configured without
// (none since 2026-12-18: small-icu, the inspector and sqlite are in); the check says how
// its absence shows.
// /app/keys are Node's own test keys, /app/npm is npm from Node's source tree and
// /app/pkgs two packages made by tools/build_node_app.py.
'use strict';
const assert = require('assert'), fs = require('fs'), path = require('path');
const http = require('http'), https = require('https'), tls = require('tls'), dns = require('dns');
const { spawn } = require('child_process');
const { Worker } = require('worker_threads');

const count = { ok: 0, FAIL: 0, absent: 0 };
const say = (how, area, text) => { count[how]++; console.log(`node-areas: ${how} ${area}: ${text}`); };
const key = name => fs.readFileSync(`/app/keys/${name}.pem`);
const listening = server => new Promise(done => server.listen(0, '127.0.0.1', () => done(server.address().port)));
const within = (ms, promise) => Promise.race([promise, new Promise((_, no) => setTimeout(() => no(new Error(`no answer in ${ms} ms`)), ms).unref())]);

function run(args, options) {
  return new Promise((done, no) => {
    const child = spawn(process.execPath, args, options);
    let out = '', err = '';
    child.stdout.on('data', d => out += d);
    child.stderr.on('data', d => err += d);
    child.on('error', no);
    child.on('close', (code, signal) => done({ code, signal, out, err }));
  });
}

const areas = {
  async worker_threads() {
    const code = `const { parentPort, workerData } = require('worker_threads');
      const cells = new Int32Array(workerData.shared);
      let sum = 0; for (let i = 0; i < 2e6; i++) sum += i % 7;
      Atomics.add(cells, 0, 1); Atomics.notify(cells, 0);
      parentPort.on('message', m => { parentPort.postMessage({ n: workerData.n, sum, echo: m }); process.exit(workerData.n); });`;
    const shared = new SharedArrayBuffer(8);
    const answers = await Promise.all([1, 2, 3, 4].map(n => new Promise((done, no) => {
      const w = new Worker(code, { eval: true, workerData: { n, shared } });
      let answer;
      w.on('message', m => answer = m).on('error', no).on('exit', exit => done({ ...answer, exit }));
      w.postMessage({ big: 'x'.repeat(100000) });
    })));
    for (const a of answers) assert(a.exit === a.n && a.sum === answers[0].sum && a.echo.big.length === 100000, JSON.stringify(a).slice(0, 200));
    assert.strictEqual(new Int32Array(shared)[0], 4);
    const stuck = new Worker('for (;;) {}', { eval: true });
    await new Promise(done => stuck.on('online', done));
    const exit = await stuck.terminate();
    return `4 workers answered and left with their own exit codes, shared memory counted 4, a spinning worker was terminated (exit ${exit})`;
  },

  async tls() {
    const server = tls.createServer({ key: key('agent1-key'), cert: key('agent1-cert') }, socket => socket.on('data', d => socket.end(String(d).toUpperCase())));
    const port = await listening(server);
    const seen = await new Promise((done, no) => {
      const socket = tls.connect({ port, host: '127.0.0.1', ca: key('ca1-cert'), servername: 'agent1' }, () => socket.write('hello over tls'));
      let text = '';
      socket.on('data', d => text += d).on('error', no);
      socket.on('end', () => done({ text, authorized: socket.authorized, protocol: socket.getProtocol(), cipher: socket.getCipher().name }));
    });
    // The same server with no authority given must not be trusted.
    const refused = await new Promise(done => {
      const socket = tls.connect({ port, host: '127.0.0.1', servername: 'agent1' }, () => done('connected'));
      socket.on('error', e => done(e.code));
    });
    server.close();
    assert.strictEqual(seen.text, 'HELLO OVER TLS');
    assert.strictEqual(seen.authorized, true);
    assert.notStrictEqual(refused, 'connected');
    return `${seen.protocol} ${seen.cipher}, the server's certificate checked against its authority; without the authority: ${refused}`;
  },

  async https() {
    const server = https.createServer({ key: key('agent1-key'), cert: key('agent1-cert') }, (q, r) => {
      let body = '';
      q.on('data', d => body += d).on('end', () => r.end(JSON.stringify({ method: q.method, url: q.url, length: body.length })));
    });
    const port = await listening(server);
    const agent = new https.Agent({ keepAlive: true, ca: key('ca1-cert') });
    const ask = (method, body) => new Promise((done, no) => {
      const q = https.request({ port, host: '127.0.0.1', servername: 'agent1', agent, method, path: '/x' }, r => {
        let text = '';
        r.on('data', d => text += d).on('end', () => done({ status: r.statusCode, reused: q.reusedSocket, ...JSON.parse(text) }));
      });
      q.on('error', no).end(body);
    });
    const first = await ask('GET'), second = await ask('POST', 'y'.repeat(300000));
    agent.destroy();
    server.close();
    assert(first.status === 200 && first.method === 'GET' && second.length === 300000, JSON.stringify([first, second]));
    return `GET and a POST of 300000 bytes answered 200; the second request ${second.reused ? 'reused' : 'did not reuse'} the connection`;
  },

  async fetch() {
    const server = http.createServer((q, r) => {
      let body = '';
      q.on('data', d => body += d).on('end', () => { r.setHeader('content-type', 'application/json'); r.end(JSON.stringify({ method: q.method, body, agent: q.headers['user-agent'] })); });
    });
    const port = await listening(server);
    const got = await (await fetch(`http://127.0.0.1:${port}/a`)).json();
    const posted = await (await fetch(`http://127.0.0.1:${port}/b`, { method: 'POST', body: JSON.stringify({ a: 1 }) })).json();
    const refused = await fetch('http://127.0.0.1:9/').then(() => 'answered', e => e.cause?.code || e.message);
    server.closeAllConnections();
    server.close();
    assert(got.method === 'GET' && posted.body === '{"a":1}', JSON.stringify([got, posted]));
    assert.notStrictEqual(refused, 'answered');
    return `GET and POST answered (user agent ${got.agent}); a closed port: ${refused}`;
  },

  async dns() {
    const local = await dns.promises.lookup('localhost');
    assert(local.address === '127.0.0.1' || local.address === '::1', JSON.stringify(local));
    const literal = await dns.promises.lookup('192.0.2.7');
    assert.strictEqual(literal.address, '192.0.2.7');
    // Names outside the node need the test network's resolver: reported, not judged.
    const see = p => within(8000, p).then(v => JSON.stringify(v), e => e.code || e.message);
    const outside = await see(dns.promises.lookup('example.com'));
    const none = await see(dns.promises.lookup('no-such-name.invalid'));
    const resolved = await see(dns.promises.resolve4('example.com'));
    return `localhost is ${local.address}; lookup of example.com: ${outside}; of a name that does not exist: ${none}; resolve4 (c-ares, servers ${JSON.stringify(dns.getServers())}): ${resolved}`;
  },

  async intl() {
    const number = (1234567.891).toLocaleString('en-US'), german = (1234567.891).toLocaleString('de-DE');
    if (typeof Intl === 'undefined')
      return ['absent', `no Intl object (built --without-intl): 1234567.891 prints ${number}, process.versions.icu is ${process.versions.icu}`];
    assert.strictEqual(number, '1,234,567.891');
    // The time zone data is in small-icu whatever the locales: Berlin in July is UTC+2.
    const berlin = new Intl.DateTimeFormat('en-US', { timeZone: 'Europe/Berlin', hour: '2-digit', minute: '2-digit', hour12: false, timeZoneName: 'short' }).format(new Date(Date.UTC(2026, 6, 1, 12, 0)));
    assert(berlin.startsWith('14:00'), berlin);
    assert.strictEqual('ä'.normalize('NFD').length, 2);
    // (Not Intl.Segmenter: small-icu is trimmed of every break iterator, tools/icu/icu_small.json.)
    assert.deepStrictEqual(['b', 'a', 'B', 'A'].sort(new Intl.Collator('en').compare), ['a', 'A', 'b', 'B']);
    assert.strictEqual(new Intl.PluralRules('en').select(1), 'one');
    assert.strictEqual(new URL('http://bücher.example/').hostname, 'xn--bcher-kva.example');
    const full = german === '1.234.567,891';
    return `ICU ${process.versions.icu} (small-icu, locales ${Intl.NumberFormat.supportedLocalesOf(['en', 'de', 'ja']).join(',')}): en-US prints ${number}; de-DE prints ${german}${full ? '' : ' (English data only)'}; noon UTC on 1 July in Berlin is ${berlin}; NFD, collation, plural rules and an IDN host name are right; process.env.TZ is ${process.env.TZ}, the local zone is ${Intl.DateTimeFormat().resolvedOptions().timeZone}`;
  },

  async inspector() {
    let inspector;
    try {
      inspector = require('inspector');
      inspector.open(0, '127.0.0.1');
    } catch (e) {
      return ['absent', `built --without-inspector: require('inspector') says ${e.code}; process.features.inspector is ${process.features.inspector}`];
    }
    const how = inspector.url();
    assert(/^ws:\/\/127\.0\.0\.1:\d+\//.test(how), how);
    inspector.close();
    // In the same process: a session that takes a CPU profile of a loop.
    const session = new (require('inspector/promises').Session)();
    session.connect();
    await session.post('Profiler.enable');
    await session.post('Profiler.start');
    let x = 0; for (let i = 0; i < 3e6; i++) x += i % 7;
    const { profile } = await session.post('Profiler.stop');
    session.disconnect();
    assert(profile.nodes.length > 1);
    return `listening at ${how}; a session in the process took a CPU profile of a loop (${profile.nodes.length} nodes)`;
  },

  async inspector_attach() {
    if (!process.features.inspector) return ['absent', 'built --without-inspector'];
    const inspector = require('inspector');
    inspector.open(0, '127.0.0.1');
    const how = inspector.url();
    // A debugger's view, from another process: the target list over HTTP, then one
    // evaluation over the WebSocket. (The debugger is a child Node; the inspected
    // process cannot answer its own connection while it waits for the answer.)
    const client = `(async()=>{const how=process.argv[1];const list=await(await fetch('http://'+new URL(how).host+'/json/list')).json();
      const ws=new WebSocket(how);ws.onopen=()=>ws.send(JSON.stringify({id:1,method:'Runtime.evaluate',params:{expression:'6*7+process.pid*0'}}));
      ws.onmessage=m=>{const r=JSON.parse(m.data);if(r.id===1){console.log(JSON.stringify({n:list.length,title:list[0].title,value:r.result.result.value}));ws.close();}};
      ws.onerror=e=>{console.log(JSON.stringify({error:String(e.message||e.error||e.type)}));process.exit(1);};})()`;
    const child = await run(['-e', client, how]);
    inspector.close();
    assert(child.code === 0, JSON.stringify(child).slice(0, 600));
    const { n, title, value: answer } = JSON.parse(child.out);
    assert.strictEqual(answer, 42);
    const list = { length: n, 0: { title } };
    return `/json/list names ${list.length} target ("${list[0].title}"); Runtime.evaluate over the WebSocket gave ${answer}`;
  },

  async inspector_self() {
    // The process as its own debugger over the WebSocket (ended Node on 2026-12-18).
    if (!process.features.inspector) return ['absent', 'built --without-inspector'];
    const inspector = require('inspector');
    inspector.open(0, '127.0.0.1');
    const how = inspector.url();
    const answer = await within(10000, new Promise((resolve, reject) => {
      const ws = new WebSocket(how);
      ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression: '6*7' } }));
      let value;
      ws.onmessage = m => { const r = JSON.parse(m.data); if (r.id === 1) { value = r.result.result.value; ws.close(); } };
      // The closing handshake is waited for: see below.
      ws.onclose = () => resolve(value);
      ws.onerror = e => reject(new Error(`websocket: ${e.message || e.error || e.type}`));
    }));
    // inspector.close() while the client's close frame is being answered ends Node with
    // "Pure virtual function called" (the server sends two close frames and the second
    // one's write callback finds its handler deleted: src/inspector_socket.cc,
    // WsHandler::OnCloseFrameWritten; not a fault of the port).
    inspector.close();
    assert.strictEqual(answer, 42);
    return `Runtime.evaluate over a WebSocket to the process's own inspector gave ${answer}`;
  },

  async sqlite() {
    let sqlite;
    try { sqlite = require('node:sqlite'); } catch (e) { return ['absent', `built --without-sqlite: ${e.code}`]; }
    const file = path.resolve('areas.db');
    fs.rmSync(file, { force: true });
    let db = new sqlite.DatabaseSync(file);
    db.exec('create table t (k integer primary key, v text)');
    const put = db.prepare('insert into t (v) values (?)');
    db.exec('begin'); for (let i = 0; i < 200; i++) put.run(`row ${i}`); db.exec('commit');
    db.close();
    db = new sqlite.DatabaseSync(file);
    const got = db.prepare('select count(*) n, max(v) m from t').get();
    db.close();
    assert.strictEqual(got.n, 200);
    return `node:sqlite (SQLite ${process.versions.sqlite}): 200 rows written to a file in the store, read back after reopening (${fs.statSync(file).size} bytes)`;
  },

  async start() {
    // What a child Node costs from spawn to exit, and what it holds when idle.
    const times = [];
    for (let i = 0; i < 7; i++) { const t0 = process.hrtime.bigint(); const r = await run(['-e', '0']); assert.strictEqual(r.code, 0); times.push(Number(process.hrtime.bigint() - t0) / 1e6); }
    const sorted = times.slice(1).sort((a, b) => a - b);
    return `a child Node from spawn to exit: first ${times[0].toFixed(0)} ms, then ${sorted[0].toFixed(0)} to ${sorted[5].toFixed(0)} ms (median ${sorted[3].toFixed(0)}); this file is ${fs.statSync(process.execPath).size} bytes`;
  },

  async jitless() {
    const script = 'const a=[];for(let i=0;i<300000;i++)a.push(i*i%97);console.log(a.reduce((x,y)=>x+y),typeof WebAssembly,require("crypto").createHash("sha256").update("x").digest("hex").slice(0,8))';
    const plain = await run(['-e', script]), jitless = await run(['--jitless', '-e', script]);
    assert(plain.code === 0 && jitless.code === 0, JSON.stringify([plain, jitless]).slice(0, 600));
    const [sum, wasm, hash] = jitless.out.trim().split(' ');
    assert(plain.out.startsWith(`${sum} `) && plain.out.trim().endsWith(hash) && wasm === 'undefined', JSON.stringify([plain.out, jitless.out]));
    return `a child with --jitless gave the same sum and hash as one without (${sum}, ${hash}) and has no WebAssembly`;
  },

  async npm() {
    const work = path.resolve('npm-work'), project = path.join(work, 'project');
    fs.rmSync(work, { recursive: true, force: true });
    fs.mkdirSync(project, { recursive: true });
    fs.writeFileSync(path.join(project, 'package.json'), JSON.stringify({ name: 'project', version: '1.0.0', dependencies: { 'hello-local': 'file:/app/pkgs/hello-local-1.0.0.tgz', 'leaf-local': 'file:/app/pkgs/leaf-local-2.1.0.tgz' } }));
    const started = Date.now();
    const npm = await run(['/app/npm/bin/npm-cli.js', 'install', '--offline', '--no-audit', '--no-fund', '--no-update-notifier', '--cache', path.join(work, 'cache'),
      '--userconfig', path.join(work, 'userrc'), '--globalconfig', path.join(work, 'globalrc')], { cwd: project, env: { ...process.env, HOME: work } });
    if (npm.code !== 0) {
      const logs = path.join(work, 'cache', '_logs');
      const log = fs.existsSync(logs) ? fs.readdirSync(logs).map(f => fs.readFileSync(path.join(logs, f), 'utf8')).join('').split('\n').filter(l => /error|verbose stack/.test(l)).slice(0, 12).join(' | ') : 'no log';
      throw new Error(`npm install left with ${npm.code ?? npm.signal}: ${(npm.err || npm.out).trim().split('\n').slice(0, 8).join(' | ')} || ${log}`);
    }
    const said = require(path.join(project, 'node_modules', 'hello-local'))('npm');
    assert.strictEqual(said, 'hello, npm (leaf 2.1.0)');
    const lock = JSON.parse(fs.readFileSync(path.join(project, 'package-lock.json'), 'utf8'));
    return `npm ${require('/app/npm/package.json').version} installed two packages from tarballs in ${Date.now() - started} ms, wrote a lock file (${Object.keys(lock.packages).length} entries); the installed module answers "${said}"`;
  },
};

(async () => {
  const only = process.argv.slice(2);
  for (const [area, check] of Object.entries(areas)) {
    if (only.length && !only.includes(area)) continue;
    try {
      const result = await within(120000, check());
      Array.isArray(result) ? say(result[0], area, result[1]) : say('ok', area, result);
    } catch (e) {
      say('FAIL', area, (e.cause ? `cause: ${e.cause.code || ''} ${e.cause.stack || e.cause} | ` : '') + String(e.stack || e).split('\n').slice(0, 6).join(' | ').slice(0, 1500));
    }
  }
  console.log(`node-areas: done: ${count.ok} ok, ${count.FAIL} FAIL, ${count.absent} absent`);
  process.exit(0);
})();
