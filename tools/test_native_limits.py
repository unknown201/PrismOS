"""Abuse tests of two bounds (security review of the native-node work): the store's change
watches (casd, finding C1) and procd's shared program images (finding P1). QEMU only.

    python tools/test_native_limits.py watch-one     one principal: watches it never reads
    python tools/test_native_limits.py watch-many    nine principals taking all they can
    python tools/test_native_limits.py images        six large programs, each with a child
    python tools/test_native_limits.py pressure      a kept image let go when memory is low

Each mode writes its fixtures into out/sdk-programs (manifests, and for the image modes
six builds of tools/fixtures/image-hold.c with the SDK's compiler), makes the test volume
(`cargo xtask probe-boot --service redis`; run `cargo xtask build` and `cargo xtask sdk`
first), boots it through tools/test_app_compat.py and removes the fixtures again. It
prints the node's free memory (`top`: "frames: N MiB free") at each step, which is what
the bound is measured by: casd and procd draw on the node's memory. A mode passes when
its programs said what the fixed tree makes them say; `--figures` only measures, for a
tree without the bounds.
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
IMAGES = 6
# The pressure mode's VM, MiB. procd lets kept images go when less than an eighth of the
# node's memory is free (the node's memory is what `top` gives as the total: the VM's less
# what the boot volume and the kernel hold), and shares images up to a sixteenth of it:
# the VM is large enough for that to take two of the test's 40 MiB images. The mode aims
# UNDER MiB below the mark.
PRESSURE_VM, UNDER = 2304, 45
# What a hog costs the node beside what it takes, what the first hog (its program's image)
# and a service started and stopped (its kept image) cost together, and the most a hog
# takes (a workload's budget), MiB: measured on 2026-12-07, used only to size the hogs.
HOG_EXTRA, SERVICE_COST, HOG_MOST = 4, 100, 195

SERVICE = '''[program]
name = "{name}"
kind = "service"
singleton = true

[[component]]
name = "{name}"
binary = "{binary}"
args = "{args}"
services = [{services}]
'''
PLAIN = '''[program]
name = "{name}"
services = ["spawn"]
'''


def fixtures(mode, hogs=(0, 0)):
    """The files of `mode` in out/sdk-programs: their paths. `hogs`: (how many, MiB each)."""
    made = []

    def write(name, text):
        path = PROGRAMS / name
        path.write_text(text, newline='\n')
        made.append(path)

    if mode.startswith('watch'):
        for n in range(1, 10 if mode == 'watch-many' else 2):
            name = f'watch-abuse-{n}'
            changes = 70 if mode == 'watch-many' else 200
            write(f'{name}.manifest.toml', SERVICE.format(name=name, binary='posix-check', args=f'watch-abuse /var/{name}/w 4096 {changes}', services='"store"'))
    else:
        cc = OUT / f'sdk/bin/x86_64-prismos-cc{EXE}'
        assert cc.is_file(), 'no SDK: cargo xtask sdk'
        for n in range(1, IMAGES + 1):
            name = f'image-hold-{n}'
            subprocess.run([cc, '-O1', '-Wall', '-Werror', f'-DNAME="{name}"', '-o', PROGRAMS / name, ROOT / 'tools/fixtures/image-hold.c'], check=True)
            made.append(PROGRAMS / name)
            write(f'{name}.manifest.toml', PLAIN.format(name=name))
            write(f'image-svc-{n}.manifest.toml', SERVICE.format(name=f'image-svc-{n}', binary=name, args='', services='"spawn"'))
            write(f'image-hog-{n}.manifest.toml', SERVICE.format(name=f'image-hog-{n}', binary='image-hold-2', args=f'spawn-hog {hogs[1]}', services='"spawn"'))
    return made


def steps(mode, hogs=(0, 0)):
    """(console command, the text that must follow it)."""
    top = ('top', 'frames:')
    if mode == 'watch-one':
        return [top, ('run watch-abuse-1', 'watch-abuse: '), top]
    if mode == 'watch-many':
        return [top] + [(f'run watch-abuse-{n}', 'watch-abuse: ') for n in range(1, 10)] + [top]
    # (The image modes run test_app_compat with --keep: a stopped workload's children end
    # with it, and these tests need them to stay, each holding its program's image.)
    if mode == 'images':
        return [top] + [(f'run image-svc-{n}', f'image-hold-{n}: child holding') for n in range(1, IMAGES + 1)] + [top]
    # pressure: a kept image; then memory is taken until it is low.
    # The hogs are all one program, started first, so that its image is among the three
    # kept before the one this is about. Then a service is started and stopped again: its
    # child ends with it, and its image is kept and in no one's use, which is what low
    # memory must let go.
    hog = [(f'run image-hog-{n}', 'image-hold-2: hog holding') for n in range(1, 1 + hogs[0])]
    return ([top] + hog[:1] + [('run image-svc-1', 'image-hold-1: child holding'), ('stop image-svc-1', 'workload image-svc-1 stopped'), top]
            + hog[1:] + [top, ('run image-svc-6', 'image-hold-6: child holding'), top])


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ''
    figures = '--figures' in sys.argv
    assert mode in ('watch-one', 'watch-many', 'images', 'pressure'), __doc__
    PROGRAMS.mkdir(parents=True, exist_ok=True)
    for old in list(PROGRAMS.glob('image-*')) + list(PROGRAMS.glob('watch-abuse-*')):
        old.unlink()
    hogs = (0, 0)
    if mode == 'pressure':
        # How much there is to take is asked of the node itself: a boot of the same
        # volume (its programs are in memory, so the fixtures are made first) with
        # nothing but `top`, then as many hogs of equal size (each within a workload's
        # budget) as bring the free memory UNDER MiB below procd's mark.
        made = fixtures(mode)
        try:
            subprocess.run(['cargo', 'xtask', 'probe-boot', '--service', 'redis'], check=True, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([sys.executable, ROOT / 'tools/test_app_compat.py', '--smp', '4', '--timeout', '120', '--memory', str(PRESSURE_VM), '--run', 'top => frames:'], cwd=ROOT, capture_output=True, text=True)
        finally:
            for path in made:
                path.unlink(missing_ok=True)
        seen = re.search(r'frames: (\d+) MiB free of (\d+) MiB', (OUT / 'app-compat-serial.log').read_bytes().decode(errors='replace'))
        assert seen, 'no `frames:` line from top'
        free, mark = int(seen[1]), int(seen[2]) // 8
        need = free - SERVICE_COST - (mark - UNDER)
        count = max(1, -(-need // (HOG_MOST + HOG_EXTRA)))
        assert count <= IMAGES, f'{need} MiB to take is more than {IMAGES} hogs can'
        hogs = (count, max(8, need // count - HOG_EXTRA))
        print(f'pressure: {free} MiB free of {seen[2]} MiB at boot, the mark is {mark} MiB: {hogs[0]} hogs of {hogs[1]} MiB')
    made = fixtures(mode, hogs)
    try:
        subprocess.run(['cargo', 'xtask', 'probe-boot', '--service', 'redis'], check=True, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        command = [sys.executable, ROOT / 'tools/test_app_compat.py', '--smp', '4', '--timeout', '240', '--memory', str(PRESSURE_VM) if mode == 'pressure' else '4096']
        if mode in ('images', 'pressure'):
            command.append('--keep')
        for typed, text in steps(mode, hogs):
            command += ['--run', f'{typed} => {text}']
        ran = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    finally:
        for path in made:
            path.unlink(missing_ok=True)
    log = (OUT / 'app-compat-serial.log').read_bytes().decode(errors='replace').replace('\r', '')
    keep = OUT / f'native-limits-{mode}.log'
    keep.write_text(log, encoding='utf-8')
    free = [int(m) for m in re.findall(r'frames: (\d+) MiB free', log)]
    said = re.findall(r'watch-abuse: .*|procd: memory is low.*|procd: shared images.*|casd: watches.*', log)
    print(f'{mode}: free memory at each `top`, MiB: {free}')
    for line in said:
        print('  ' + line)
    failed = [l for l in ran.stdout.splitlines() if l.startswith('FAIL')]
    for l in failed:
        print('  ' + l[:300])
    ok = not failed and ran.returncode == 0
    if not figures and ok:
        if mode == 'watch-one':
            ok = len(free) == 2 and free[0] - free[1] <= 8
            print(f'  the watcher that never reads cost {free[0] - free[1]} MiB (at most 8 allowed)')
        elif mode == 'watch-many':
            refused = [l for l in said if l.startswith('watch-abuse: 0 of') and 'errno 28' in l]
            ok = len(refused) == 1 and len(free) == 2 and free[0] - free[1] <= 24
            print(f'  {len(refused)} principal refused with ENOSPC (1 expected); all nine cost {free[0] - free[1]} MiB (at most 24 allowed)')
        elif mode == 'images':
            shared = [int(m) for m in re.findall(r'procd: shared images: \d+ kept, (\d+) MiB', log)]
            ok = bool(shared) and max(shared) <= 192
            print(f'  shared images held at most {max(shared, default=-1)} MiB (192 allowed)')
        else:
            ok = any(l.startswith('procd: memory is low') and 'image-hold-1 is let go' in l for l in said)
            print('  the kept image was let go when memory was low' if ok else '  no kept image was let go')
    print(f'{mode}: {"measured" if figures else "PASS" if ok else "FAIL"} (serial log: {keep})')
    sys.exit(0 if ok or figures else 1)


if __name__ == '__main__':
    main()
