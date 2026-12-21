"""What the store holds after a power cut. QEMU only.

    python tools/test_power_cut.py build                 # the writer program, staged; then:
    cargo xtask build && cargo xtask probe-boot --service redis
    python tools/test_power_cut.py files --settle --cuts 20   # records with fsync, rename then fsync, removal then folder fsync
    python tools/test_power_cut.py folder --cuts 20      # creation, rename and removal with the folder's fsync alone
    python tools/test_power_cut.py postgres --cuts 20    # rows committed in PostgreSQL (tools/build_postgres.py first)

A cut is: the machine runs on a disk of its own, a program writes and says each thing on
the console when the call that makes it durable has returned, and QEMU's process is
killed at a random moment. The next start, on what the disk holds, must show everything
that was said.

Killing QEMU alone is not a power cut: what the guest had written to its disk without a
flush is in the host's file and would survive. So the disk is watched: QEMU's
`blklogwrites` driver logs every write and every flush the guest sends. After the kill
the writes that came after the last flush are taken out of the disk again (each of their
sectors gets back what the last write before them left there, or the settled disk's): all
of them on even cuts, a random half on odd cuts (a real disk may have kept any of them).
A program that reported something durable before its flush reached the device loses it
here.

`files` (ports/cut/cut-check.c, `run cut-check`), for i = 1, 2, ...:
    A i   record i appended to a file, fsync of the file
    B i   file r-i written and fsynced under another name, renamed to r-i, fsync of the file
    C i   r-(i-1) removed, fsync of the folder
After the cut: all records 1..A are there and good; r-B is there and good, or a later
one is; no r-j with j < C is there.

`folder` (`run cut-folder`, the same program) asks only the folder's fsync:
    D i   file d-i created, fsync of the folder
    E i   d-i renamed to e-i, fsync of the folder
After the cut: every file up to e-E is there, d-D if it was said after that, and no d-
file of before E. (In the store a removal is durable when it returns, and the close of a
written file too, so this writer does neither: a creation or a rename holds here only by
the folder's fsync.)

`postgres` (`run pg-cut`): rows inserted one by one, each said when its commit returned.
After the cut PostgreSQL starts, recovers, and has every row up to the last one said,
with no gaps.

The cuts start from a settled disk (out/power-cut/settled.img: the image after one start
and a clean restart; `--settle` makes it anew). Each cut is one line; the last line is the count that passed. The write log and the console text of a cut
are under out/power-cut and are removed after a cut that passed.
"""
import argparse
import random
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu_tmp  # noqa: E402
import test_service_caps as vm  # noqa: E402

ROOT, OUT = vm.ROOT, vm.OUT
WORK = OUT / 'power-cut'
BASE = WORK / 'settled.img'
DISK = WORK / 'work.img'
DIRTY = WORK / 'work.dirty'
SECTOR = 512
FLUSH = 1


def tool(name):
    return str(vm.QEMU.parent / (name + vm.QEMU.suffix))


def build():
    """ports/cut/cut-check.c with the SDK, staged as the workload `cut-check`."""
    WORK.mkdir(parents=True, exist_ok=True)
    binary, manifest = WORK / 'cut-check', WORK / 'cut-check.manifest.toml'
    subprocess.run([str(OUT / 'sdk/bin/x86_64-prismos-cc.exe'), '-static', '-O2', '-Wall', '-o', str(binary), str(ROOT / 'ports/cut/cut-check.c')], check=True)
    manifest.write_text('# `run cut-check`: writes and says what is durable, for tools/test_power_cut.py.\n'
                        '[program]\nname = "cut-check"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "64M"\n\n'
                        '[[component]]\nname = "cut-check"\nbinary = "cut-check"\nservices = ["store"]\n', newline='\n')
    subprocess.run(['cargo', 'xtask', 'sdk-add', str(binary), str(manifest)], check=True, cwd=ROOT)
    # The same program asking only the folder (`run cut-folder`).
    (OUT / 'sdk-programs/cut-folder.manifest.toml').write_text(
        '# `run cut-folder`: creates, renames and removes with only the fsync of the folder, for tools/test_power_cut.py.\n'
        '[program]\nname = "cut-folder"\nkind = "service"\nsingleton = true\nautostart = false\nmemory = "64M"\n\n'
        '[[component]]\nname = "cut-folder"\nbinary = "cut-check"\nargs = "folder"\nservices = ["store"]\n', newline='\n')
    print('test_power_cut: cut-check staged; now `cargo xtask build` and `cargo xtask probe-boot --service redis`')


def boot(disk, log=None):
    """The machine on `disk`. With `log`: a raw disk, written, its writes and flushes logged there.
    Without: a qcow2 overlay, or a raw disk that is read and never written (`snapshot=on`)."""
    varsfile = WORK / 'ovmf-vars.fd'
    shutil.copyfile(vm.QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    drive = (f'driver=blklogwrites,file.driver=file,file.filename={disk},log.driver=file,log.filename={log},if=none,id=disk0' if log
             else f'format=raw,file={disk},if=none,id=disk0,snapshot=on' if disk.suffix == '.img' else f'format=qcow2,file={disk},if=none,id=disk0')
    args = [str(vm.QEMU), *(['-accel', 'whpx'] if vm.ACCEL == 'whpx' else ['-cpu', 'Nehalem']), '-machine', 'q35', '-m', '3072', '-smp', '2',
            '-drive', f'if=pflash,format=raw,readonly=on,file={vm.QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', drive, '-device', 'virtio-blk-pci,drive=disk0',
            # The system and the test programs start from the test volume (cargo xtask probe-boot), never written.
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / "service-probe/boot.fat"}', '-device', 'ide-hd,drive=probe-boot,bootindex=0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{vm.SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    p = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    import socket
    end = time.monotonic() + 30
    while True:
        try:
            s = socket.create_connection(('127.0.0.1', vm.SERIAL), 1)
            s.settimeout(.2)
            return p, s
        except OSError:
            if time.monotonic() > end or p.poll() is not None:
                raise RuntimeError('QEMU did not start: ' + (p.stderr.read().decode(errors='replace')[-600:] if p.poll() is not None else 'no serial port'))
            time.sleep(.1)


def settle():
    """The disk every cut starts from: the image after one start and a clean restart, so
    that what a first start stores (the test volume's files, several hundred MiB) is there."""
    first = WORK / 'first.qcow2'
    for f in (first, BASE):
        f.unlink(missing_ok=True)
    subprocess.run([tool('qemu-img'), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', str(OUT / 'prismos.img'), str(first)], check=True)
    with open(WORK / 'settle-serial.log', 'wb') as out:
        p, s = boot(first)
        try:
            sl = vm.Serial(s, out)
            sl.until(rb'prism> ', 240)
            sl.read_for(20)
            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass
            if p.poll() is None:
                p.wait(30)
        finally:
            p.kill()
            p.wait()
            s.close()
    subprocess.run([tool('qemu-img'), 'convert', '-O', 'raw', '-S', '64k', str(first), str(BASE)], check=True)
    first.unlink()
    print(f'test_power_cut: the settled disk is ready ({BASE.stat().st_size >> 20} MiB)', flush=True)


def restore(log):
    """The working disk as the settled disk again: every sector the log names, written back."""
    _, es = entries(log)
    with open(BASE, 'rb') as base, open(DISK, 'r+b') as out:
        for sector, count, _, _ in es:
            if count:
                base.seek(sector * SECTOR)
                out.seek(sector * SECTOR)
                out.write(base.read(count * SECTOR))
    DIRTY.unlink(missing_ok=True)


def entries(log):
    """The log's entries in order: (sector, sectors, flags, where its data is in the log)."""
    data = log.read_bytes()
    out, at = [], SECTOR
    while at + 32 <= len(data):
        sector, count, flags, _ = struct.unpack_from('<QQQQ', data, at)
        if count == 0 and flags == 0:
            break
        if at + SECTOR + count * SECTOR > len(data):
            # The entry QEMU was writing when it was killed: its header is there, not all of its data.
            out.append((sector, count, flags, None))
            break
        out.append((sector, count, flags, at + SECTOR))
        at += SECTOR + count * SECTOR
    return data, out


def cut_power(disk, log, rng, drop):
    """Take the writes after the last flush out of `disk` again (all, or a random half)."""
    data, es = entries(log)
    last = max((i for i, e in enumerate(es) if e[2] & FLUSH), default=-1)
    tail = [i for i in range(last + 1, len(es)) if es[i][1]]
    dropped = set(tail if drop == 'all' else [] if drop == 'none' else [i for i in tail if rng.random() < .5])
    # (An entry whose data never reached the log whole may be half on the disk: always taken out.)
    dropped |= {i for i in tail if es[i][3] is None}
    if not dropped:
        return len(es), len(tail), 0
    # Each sector a dropped write touched gets back what the last write that stays left
    # there, or what the settled disk has.
    want = {}
    for i in dropped:
        for k in range(es[i][1]):
            want[es[i][0] + k] = None
    for i, (sector, count, _, where) in enumerate(es):
        if i in dropped or where is None:
            continue
        for k in range(count):
            if sector + k in want:
                want[sector + k] = data[where + k * SECTOR:where + (k + 1) * SECTOR]
    with open(BASE, 'rb') as base, open(disk, 'r+b') as out:
        for sector, kept in sorted(want.items()):
            if kept is None:
                base.seek(sector * SECTOR)
                kept = base.read(SECTOR)
            out.seek(sector * SECTOR)
            out.write(kept)
    return len(es), len(tail), len(dropped)


FOLDER = {'run': 'run cut-folder', 'ack': rb'cut: ([DE]) (\d+)', 'done': rb'cut: verify done', 'fail': rb'cut: FAIL[^\r\n]*'}
FILES = {'run': 'run cut-check', 'ack': rb'cut: ([ABC]) (\d+)', 'done': rb'cut: verify done', 'fail': rb'cut: FAIL[^\r\n]*'}
POSTGRES = {'run': 'run pg-cut', 'ack': rb'pg-cut: (committed) (\d+)', 'done': rb'pg-cut: verify done', 'fail': rb'pg-c[a-z]*: FAIL[^\r\n]*'}


def judge_files(said, text):
    a = re.search(r'cut: have A (\d+) \(file (\d+) bytes, first bad record (\d+)\)', text)
    have = {int(i): state for i, state in re.findall(r' (\d+):(good|bad)', (re.search(r'cut: have files([^\r\n]*)', text) or [None, ''])[1])}
    problems = []
    if not a:
        return ['the program did not say what it has'], 'nothing said'
    if int(a[1]) < said.get('A', 0):
        problems.append(f'record {said["A"]} was said durable, {a[1]} records are there')
    if int(a[3]):
        problems.append(f'record {a[3]} is damaged')
    b = said.get('B', 0)
    if b and not any(i >= b and state == 'good' for i, state in have.items()):
        problems.append(f'file r-{b} was said durable; there: {have}')
    if any(state == 'bad' and i <= b for i, state in have.items()):
        problems.append(f'a file said durable is damaged: {have}')
    c = said.get('C', 0)
    if any(i < c for i in have):
        problems.append(f'the removal of r-{c - 1} was said durable; there: {sorted(have)}')
    return problems, f'{a[1]} records, files {sorted(have)}'


def judge_folder(said, text):
    line = re.search(r'cut: have files([^\r\n]*)', text)
    if not line:
        return ['the program did not say what it has'], 'nothing said'
    have = {(kind, int(i)) for kind, i in re.findall(r' ([de])(\d+)', line[1])}
    d, e = said.get('D', 0), said.get('E', 0)
    problems = []
    # Every file renamed is there under its new name; the file of a later creation said
    # under either name.
    missing = [j for j in range(1, e + 1) if ('e', j) not in have]
    if missing:
        problems.append(f'the renames up to e-{e} were said durable; not there: {len(missing)} of them, e-{missing[0]} to e-{missing[-1]}')
    if d > e and not any(i == d for _, i in have):
        problems.append(f'the creation of d-{d} was said durable')
    if any(k == 'd' and i <= e for k, i in have):
        problems.append(f'the rename to e-{e} was said durable and a d- file of before it is there')
    names = sorted(i for _, i in have)
    return problems, f'{len(have)} files, {names[0] if names else 0} to {names[-1] if names else 0}'


def judge_postgres(said, text):
    m = re.search(r'pg-cut: have max (\d+) count (\d+) recoveries (\d+)', text)
    if not m:
        return ['PostgreSQL did not start or answer after the cut'], 'nothing said'
    top, count, recoveries = int(m[1]), int(m[2]), int(m[3])
    problems = []
    if top < said.get('committed', 0):
        problems.append(f'row {said["committed"]} was committed, the last row there is {top}')
    if count != top:
        problems.append(f'{count} rows up to {top}: rows are missing in between')
    return problems, f'{count} rows up to {top}, {recoveries} recovery'


def one_cut(n, what, judge, rng, wait, keep, drop):
    disk, log, serial = DISK, WORK / f'cut-{n}.log', WORK / f'cut-{n}-serial.log'
    # (The log file must exist; QEMU grows it. The mark says the working disk is no longer the settled one.)
    log.write_bytes(b'')
    DIRTY.write_text(str(log))
    said, problems, note = {}, [], ''
    with open(serial, 'wb') as out:
        p, s = boot(disk, log)
        try:
            sl = vm.Serial(s, out)
            sl.until(rb'prism> ', 240)
            sl.read_for(2)
            at = len(sl.data)
            s.sendall(what['run'].encode() + b'\r')
            # The first thing said, then a random while longer.
            end = time.monotonic() + wait
            while not re.search(what['ack'], sl.data[at:]):
                if re.search(what['fail'], sl.data[at:]) or time.monotonic() > end:
                    raise AssertionError('nothing was said durable before the cut: ' + sl.data[at:].decode(errors='replace')[-600:])
                sl.read_for(0.2)
            sl.read_for(rng.uniform(0.5, 12))
        finally:
            p.kill()
            p.wait()
            s.close()
        # Only what arrived whole counts as said.
        for kind, i in re.findall(what['ack'] + rb'\r?\n', sl.data[at:]):
            said[kind.decode()] = max(said.get(kind.decode(), 0), int(i))
        total, tail, dropped = cut_power(disk, log, rng, drop or ('all' if n % 2 == 0 else 'half'))
        out.write(b'\n\n===== after the cut =====\n\n')
        p, s = boot(disk)
        try:
            sl = vm.Serial(s, out)
            sl.until(rb'prism> ', 240)
            sl.read_for(2)
            at = len(sl.data)
            s.sendall(what['run'].encode() + b'\r')
            end = time.monotonic() + 240
            while not re.search(what['done'], sl.data[at:]) and not re.search(what['fail'], sl.data[at:]) and time.monotonic() < end:
                sl.read_for(0.3)
            text = sl.data[at:].decode(errors='replace')
        finally:
            p.kill()
            p.wait()
            s.close()
    failed = re.search(what['fail'].decode(), text)
    problems, note = judge(said, text)
    if failed:
        problems.append(failed[0])
    ok = not problems
    print(f'cut {n:2}: {"ok  " if ok else "FAIL"} said {said}; {total} log entries, {tail} writes after the last flush, {dropped} taken out; after: {note}'
          + ('' if ok else '; ' + '; '.join(problems)), flush=True)
    restore(log)
    if ok and not keep:
        for f in (log, serial):
            f.unlink(missing_ok=True)
    return ok


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('what', choices=['build', 'files', 'folder', 'postgres'])
    parser.add_argument('--settle', action='store_true', help='make the settled disk anew (after a new image or test volume)')
    parser.add_argument('--cuts', type=int, default=20)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--first', type=int, default=1, help='number of the first cut (to go on after some)')
    parser.add_argument('--drop', choices=['all', 'half', 'none'], help='which of the writes after the last flush are taken out (default: all on even cuts, half on odd ones; none: QEMU killed and nothing more)')
    parser.add_argument('--keep', action='store_true', help='keep the disk, log and console text of cuts that passed too')
    options = parser.parse_args()
    if options.what == 'build':
        return build()
    WORK.mkdir(parents=True, exist_ok=True)
    if options.settle or not BASE.is_file():
        settle()
        DISK.unlink(missing_ok=True)
    if DIRTY.is_file() or not DISK.is_file():
        # (A run that was stopped half way left the working disk as it was.)
        shutil.copyfile(BASE, DISK)
        DIRTY.unlink(missing_ok=True)
    what, judge, wait = {'files': (FILES, judge_files, 60), 'folder': (FOLDER, judge_folder, 60), 'postgres': (POSTGRES, judge_postgres, 240)}[options.what]
    passed = 0
    for n in range(options.first, options.first + options.cuts):
        rng = random.Random(options.seed * 1000 + n)
        try:
            passed += one_cut(n, what, judge, rng, wait, options.keep, options.drop)
        except (AssertionError, RuntimeError) as e:
            print(f'cut {n:2}: FAIL {str(e)[:700]}', flush=True)
            restore(WORK / f'cut-{n}.log')
    print(f'test_power_cut: {options.what}: {passed} of {options.cuts} cuts passed', flush=True)
    return 0 if passed == options.cuts else 1


if __name__ == '__main__':
    sys.exit(main())
