"""Node's own tests for the core modules, run natively: an app archive with the tests, what
they share (test/common, test/fixtures without the web-platform and snapshot trees) and
a runner that starts each test as a child Node, as Node's tools/test.py does.

    python tools/build_node_tests.py [PREFIX ...]    # default: the core modules below
    python tools/build_node_tests.py fs -- 4 30      # only test-fs-*; 4 at a time, 30 s each
    cargo xtask probe-boot --service redis --service node-probe
    python tools/test_app_compat.py --smp 4 --run "run node-tests => node-tests: done" --timeout 5400
    python tools/node_tests.py                       # the counts and the failure groups

Nothing is downloaded: the tests come from the Node source tree already under out/src.
The runner prints one line a test (`node-tests: ok|FAIL|TIMEOUT|skip <dir>/<name>`) and a
count at the end; tools/node_tests.py groups them from the serial log.
"""
import re
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_node_app import OUT, add  # noqa: E402

GROUPS = ['fs', 'net', 'http', 'stream', 'timers', 'events', 'event-emitter', 'buffer', 'crypto', 'zlib', 'child-process', 'worker', 'dns']
# Fixture trees no chosen test reads, left out for their size (32 MiB and 11 MiB).
LEFT_OUT = ('wpt/', 'snapshot/')

RUNNER = r"""// Each test of /app/tests.txt as a child Node, a few at a time, with the flags its
// `// Flags:` line names and a time limit (Node's tools/test.py does the same).
'use strict';
const { spawn } = require('child_process'), fs = require('fs'), path = require('path');
const tests = fs.readFileSync('/app/tests.txt', 'utf8').split('\n').filter(Boolean);
const jobs = Number(process.argv[2] || 4), limit = Number(process.argv[3] || 60) * 1000;
const home = process.cwd();
const count = { ok: 0, FAIL: 0, TIMEOUT: 0, skip: 0 };
let next = 0, running = 0;
const say = s => console.log('node-tests: ' + s);

function one(slot) {
  if (next >= tests.length) {
    if (running === 0 && !one.done) {
      one.done = true;
      say(`done: ${tests.length} tests, ${count.ok} ok, ${count.FAIL} FAIL, ${count.TIMEOUT} TIMEOUT, ${count.skip} skip`);
    }
    return;
  }
  const rel = tests[next++], file = '/app/test/' + rel;
  const head = fs.readFileSync(file, 'utf8').slice(0, 4000);
  const flags = [];
  for (const m of head.matchAll(/^\/\/ Flags:(.*)$/gm)) flags.push(...m[1].trim().split(/\s+/).filter(Boolean));
  const tmp = path.join(home, 'tmp' + slot);
  const started = Date.now();
  let out = '', err = '', timedOut = false, child;
  running++;
  const finish = (code, signal) => {
    if (finish.called) return;
    finish.called = true;
    clearTimeout(timer);
    running--;
    const ms = Date.now() - started;
    const what = timedOut ? 'TIMEOUT' : code === 0 ? (/^1\.\.0 # Skipped/m.test(out) ? 'skip' : 'ok') : 'FAIL';
    count[what]++;
    say(`${what} ${rel} ${ms} ms` + (what === 'FAIL' ? ` (${signal || 'exit ' + code})` : ''));
    if (what === 'skip') say('  | ' + (out.match(/^1\.\.0 # Skipped:?\s*(.*)$/m) || [])[1]);
    if (what === 'FAIL' || what === 'TIMEOUT') {
      const lines = (err + out).split('\n').map(l => l.trimEnd()).filter(Boolean);
      // The line that says what went wrong, then the first few of the rest.
      const key = lines.find(l => /Error|ERR_|errno|Assertion|not ok|Check failed|fault/.test(l));
      for (const l of [...new Set([key, ...lines.slice(0, 5)])].filter(Boolean)) say('  | ' + l.slice(0, 200));
    }
    setImmediate(one, slot);
  };
  const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch (e) {} setTimeout(finish, 2000, null, 'SIGKILL'); }, limit);
  try {
    child = spawn(process.execPath, [...flags, file], { env: { ...process.env, NODE_TEST_DIR: tmp, NODE_SKIP_FLAG_CHECK: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    err = String(e);
    return finish(-1, null);
  }
  child.stdout.on('data', d => { if (out.length < 65536) out += d; });
  child.stderr.on('data', d => { if (err.length < 65536) err += d; });
  child.on('error', e => { err += String(e); finish(-1, null); });
  child.on('close', finish);
}

say(`${tests.length} tests, ${jobs} at a time, ${limit / 1000} s each, node ${process.version} ${process.platform} ${process.arch}`);
for (let slot = 0; slot < jobs; slot++) {
  fs.rmSync(path.join(home, 'tmp' + slot), { recursive: true, force: true });
  fs.mkdirSync(path.join(home, 'tmp' + slot), { recursive: true });
  one(slot);
}
"""

SERVICE = """# Node's own tests for the core modules, natively (tools/build_node_tests.py): the runner
# starts each test as a child Node (ports/node/manifests/node.manifest.toml), which sees
# the same /app.
[program]
name = "node-tests"
kind = "service"
singleton = true
network = "dhcp"
jit = "write-execute"
# (One of the child-process tests has 80 Node processes at once. With the default budget
# the whole tree is out of memory then, the runner with it.)
memory = "3072M"

[[component]]
name = "node-tests"
binary = "node"
args = "/app/run-tests.js %ARGS%"
app = "node-tests-app.tar"
services = ["net", "store", "spawn"]
"""

def source():
    found = sorted((OUT / 'src').glob('node-v*/test'))
    if not found:
        sys.exit('build_node_tests: no Node source under out/src')
    return found[-1]


def main():
    args = sys.argv[1:]
    runner_args = ''
    if '--' in args:
        at = args.index('--')
        args, runner_args = args[:at], ' '.join(args[at + 1:])
    # --only FILE: of the chosen tests, just those the file names (folder/test-name a line).
    only = set()
    if '--only' in args:
        at = args.index('--only')
        only = set(Path(args[at + 1]).read_text().split())
        del args[at:at + 2]
    groups = args or GROUPS
    test = source()
    wanted = re.compile(r'^test-(' + '|'.join(re.escape(g) for g in groups) + r')(-.*)?\.m?js$')
    chosen = []
    target = OUT / 'sdk-programs' / 'node-tests-app.tar'
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(target, 'w', format=tarfile.GNU_FORMAT) as archive:
        add(archive, 'run-tests.js', RUNNER.encode())
        for folder in ('parallel', 'sequential'):
            for p in sorted((test / folder).iterdir()):
                if p.is_file():
                    # Every file of the folder goes in (tests require their neighbours);
                    # only the chosen ones are run.
                    add(archive, f'test/{folder}/{p.name}', p.read_bytes())
                    if wanted.match(p.name):
                        chosen.append(f'{folder}/{p.name}')
        for folder in ('common', 'fixtures'):
            for p in sorted((test / folder).rglob('*')):
                rel = p.relative_to(test / folder).as_posix()
                if p.is_file() and not p.is_symlink() and not (folder == 'fixtures' and rel.startswith(LEFT_OUT)):
                    add(archive, f'test/{folder}/{rel}', p.read_bytes(), 0o755 if rel.endswith('.sh') else 0o644)
        if only:
            chosen = [c for c in chosen if c.rsplit('.', 1)[0] in only]
        add(archive, 'tests.txt',('\n'.join(chosen) + '\n').encode())
    (OUT / 'sdk-programs' / 'node-tests.manifest.toml').write_text(SERVICE.replace(' %ARGS%', ' ' + runner_args if runner_args else ''), newline='\n')
    per = {g: sum(1 for c in chosen if re.match(rf'^\w+/test-{re.escape(g)}(-|\.)', c)) for g in groups}
    print(f'build_node_tests: {target} ({target.stat().st_size >> 20} MiB), {len(chosen)} tests: ' + ', '.join(f'{g} {n}' for g, n in per.items()))


if __name__ == '__main__':
    main()
