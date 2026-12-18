"""A workload's processes end with it (procd: a tree ends with its first process). QEMU only.

    cargo xtask build && cargo xtask sdk
    python tools/test_process_tree.py

The service `tree-svc` (tools/fixtures/tree-hold.c, built here with the SDK's compiler)
starts a child that leaves on SIGTERM, a detached child that does the same, and one that
ignores it, which starts a grandchild that ignores it too. The test starts the service, stops it, starts it again at once
(within the two seconds procd gives a tree to leave), stops it, waits four seconds and
asks for `ps`. It passes when

- the child that takes SIGTERM said so both times (the tree is asked before it is ended),
- so did the detached child (detached means it goes on after its parent's process, not
  after its workload),
- procd ended the two stubborn processes of the first run before the second run's
  processes started, and
- no `tree-hold` process is left at the end.

The fixtures go into out/sdk-programs for the run and are removed again; the volume is
made with `cargo xtask probe-boot --service redis`.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'out'
PROGRAMS = OUT / 'sdk-programs'
EXE = '.exe' if os.name == 'nt' else ''

PLAIN = '''[program]
name = "tree-hold"
services = ["spawn"]
'''
SERVICE = '''[program]
name = "{name}"
kind = "service"
singleton = true

[[component]]
name = "{name}"
binary = "tree-hold"
args = "{args}"
services = ["spawn"]
'''


def main():
    cc = OUT / f'sdk/bin/x86_64-prismos-cc{EXE}'
    assert cc.is_file(), 'no SDK: cargo xtask sdk'
    PROGRAMS.mkdir(parents=True, exist_ok=True)
    made = [PROGRAMS / 'tree-hold', PROGRAMS / 'tree-hold.manifest.toml', PROGRAMS / 'tree-svc.manifest.toml', PROGRAMS / 'tree-wait.manifest.toml']
    try:
        subprocess.run([cc, '-O1', '-Wall', '-Werror', '-o', made[0], ROOT / 'tools/fixtures/tree-hold.c'], check=True)
        made[1].write_text(PLAIN, newline='\n')
        made[2].write_text(SERVICE.format(name='tree-svc', args=''), newline='\n')
        made[3].write_text(SERVICE.format(name='tree-wait', args='wait 4'), newline='\n')
        subprocess.run(['cargo', 'xtask', 'probe-boot', '--service', 'redis'], check=True, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        command = [sys.executable, ROOT / 'tools/test_app_compat.py', '--smp', '4', '--timeout', '60']
        # (test_app_compat stops a workload once it has said its line.)
        for typed, text in (('run tree-svc', 'tree-hold: grandchild holding'), ('run tree-svc', 'tree-hold: grandchild holding'),
                            ('run tree-wait', 'tree-hold: waited'), ('ps', '(`ps -n` shows')):
            command += ['--run', f'{typed} => {text}']
        ran = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    finally:
        for path in made:
            path.unlink(missing_ok=True)
    log = (OUT / 'app-compat-serial.log').read_bytes().decode(errors='replace').replace('\r', '')
    keep = OUT / 'process-tree.log'
    keep.write_text(log, encoding='utf-8')
    for line in re.findall(r'tree-hold: .*|procd: \d+ (?:of the earlier run|had not left).*', log):
        print('  ' + line)
    failed = [l for l in ran.stdout.splitlines() if l.startswith('FAIL')]
    for l in failed:
        print('  ' + l[:300])
    polite = log.count('tree-hold: polite child left on SIGTERM')
    detached = log.count('tree-hold: detached child left on SIGTERM')
    holding = [m.start() for m in re.finditer(r'tree-hold: grandchild holding', log)]
    early = [m.start() for m in re.finditer(r'procd: \d+ of the earlier run of \S+ ended before the new one starts', log)]
    # The two stubborn processes of the first run, ended between the two runs' lines.
    between = len(holding) == 2 and len([at for at in early if holding[0] < at < holding[1]]) == 2
    # What `ps` listed last: no process of the test may be in it.
    last = log[log.rfind('PROGRAM '):]
    left = len(re.findall(r'^tree-hold\b', last, re.M))
    print(f'  left on SIGTERM: {polite} of 2, the detached child {detached} of 2; ended before the second run: {"2 of 2" if between else "not both"}; tree-hold processes at the end: {left}')
    ok = not failed and ran.returncode == 0 and polite == 2 and detached == 2 and between and left == 0 and 'PROGRAM ' in last
    print(f'process tree: {"PASS" if ok else "FAIL"} (serial log: {keep})')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
