"""The camera frame path, stage by stage, with the kernel's profiler around each stage.

    python tools/bench_cameras.py                         # every case, hardware acceleration
    python tools/bench_cameras.py --cases "decode;cameras 5 5 20" --label after

Boots the Frigate probe volume (cargo xtask build; cargo xtask probe-boot --frigate) in
QEMU, serves tools/fixtures/camera-bench.py and the clips in out/camera-bench/ to the guest
over its user network, and for each case runs `top prof start`, the case, `top prof stop`.
Prints each case's result line and where the CPUs' time went: by process, by function
(linuxd and the native services are symbolised from target/, FFmpeg and Python from the
runtime's binaries), by kind of kernel entry and by Linux syscall. Never deploys or uploads.

WHPX (the default) runs guest code at the host's speed, so times are comparable between
runs on this machine; `--accel tcg` is the emulator the other local tests use (slow, and
its SIMD costs are not a real CPU's).
"""
import argparse
import functools
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
SERIAL = int(os.environ.get('BENCH_SERIAL', 14855))
HTTP_PORT = 18080
STREAM_PORT = 15998
DEFAULT_CASES = 'sys;sockread 15998 16;pipe 400;decode porch_sub.mkv 0 4;detect porch_sub.mkv 5 4;detect doorbell_sub.mkv 5 4;infer 40;cameras 5 5 20'
LINUX_SYSCALLS = {0: 'read', 1: 'write', 2: 'open', 3: 'close', 4: 'stat', 5: 'fstat', 6: 'lstat', 7: 'poll', 8: 'lseek', 9: 'mmap', 10: 'mprotect',
                  11: 'munmap', 12: 'brk', 13: 'rt_sigaction', 14: 'rt_sigprocmask', 16: 'ioctl', 17: 'pread64', 18: 'pwrite64', 19: 'readv', 20: 'writev',
                  21: 'access', 22: 'pipe', 23: 'select', 24: 'sched_yield', 28: 'madvise', 32: 'dup', 33: 'dup2', 35: 'nanosleep', 39: 'getpid',
                  41: 'socket', 42: 'connect', 43: 'accept', 44: 'sendto', 45: 'recvfrom', 46: 'sendmsg', 47: 'recvmsg', 56: 'clone', 57: 'fork',
                  59: 'execve', 60: 'exit', 61: 'wait4', 62: 'kill', 72: 'fcntl', 79: 'getcwd', 89: 'readlink', 96: 'gettimeofday', 100: 'times',
                  102: 'getuid', 110: 'getppid', 186: 'gettid', 202: 'futex', 217: 'getdents64', 228: 'clock_gettime', 230: 'clock_nanosleep',
                  231: 'exit_group', 232: 'epoll_wait', 233: 'epoll_ctl', 257: 'openat', 262: 'newfstatat', 270: 'pselect6', 271: 'ppoll',
                  281: 'epoll_pwait', 288: 'accept4', 290: 'eventfd2', 291: 'epoll_create1', 293: 'pipe2', 302: 'prlimit64', 318: 'getrandom',
                  334: 'rseq', 435: 'clone3'}


# --- symbols -----------------------------------------------------------------------------

def elf_symbols(path):
    """(address, size, name) of the functions in an ELF64 file's symbol tables, sorted."""
    data = Path(path).read_bytes()
    if data[:4] != b'\x7fELF':
        return []
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', data, 0x3A)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    out = []
    for s in sections:
        if s[1] not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        strtab = sections[s[6]]
        for off in range(s[4], s[4] + s[5], 24):
            name, info, _other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, off)
            if info & 0xf != 2 or shndx == 0:
                continue
            end = data.index(b'\0', strtab[4] + name)
            out.append((value, size, data[strtab[4] + name:end].decode(errors='replace')))
    return sorted(set(out))


def demangle(name):
    """Rust's legacy mangling, enough to read: _ZN4core3fmt5write17h0123456789abcdefE -> core::fmt::write."""
    if name.startswith('_R'):
        # Rust's v0 mangling: the identifiers in order (crate, modules, item), without
        # the generic arguments' structure.
        parts, i = [], 2
        while i < len(name):
            if name[i].isdigit() and (i == 0 or not name[i - 1].isalnum() or name[i - 1].isupper() or name[i - 1] == '_'):
                j = i
                while j < len(name) and name[j].isdigit():
                    j += 1
                n = int(name[i:j])
                if name[j:j + 1] == '_':
                    j += 1
                word = name[j:j + n]
                if n and len(word) == n and re.fullmatch(r'\w+', word):
                    parts.append(word)
                    i = j + n
                    continue
            i += 1
        return '::'.join(parts) or name
    if not name.startswith('_ZN'):
        return name
    parts, i = [], 3
    while i < len(name) and name[i].isdigit():
        j = i
        while name[j].isdigit():
            j += 1
        n = int(name[i:j])
        parts.append(name[j:j + n])
        i = j + n
    if parts and re.fullmatch(r'h[0-9a-f]{16}', parts[-1]):
        parts.pop()
    text = '::'.join(parts)
    for a, b in (('$LT$', '<'), ('$GT$', '>'), ('$u20$', ' '), ('$C$', ','), ('$RF$', '&'), ('$BP$', '*'), ('$u7b$', '{'), ('$u7d$', '}'), ('..', '::')):
        text = text.replace(a, b)
    return text


class Symbols:
    def __init__(self):
        self.tables = {}
        try:
            selected = json.loads((OUT / 'frigate-runtime/selected.json').read_text())
            index = json.loads((OUT / 'frigate-runtime/index.json').read_text())
            self.runtime = {name: OUT / 'frigate-runtime/content' / index[actual]['content'] for name, actual in selected.items()}
        except OSError:
            self.runtime = {}

    def table(self, process):
        """The symbols of a process by the name the kernel has for it, and its load base."""
        if process not in self.tables:
            base, path = 0x400000, ROOT / 'target/x86_64-unknown-none/debug' / process
            if not path.exists():
                # A Linux program: the kernel keeps the last 24 bytes of its path.
                tail = process.lstrip('/')
                path = next((p for n, p in self.runtime.items() if n.endswith(tail) and '/bin/' in '/' + n), None)
                base = 0
            symbols = elf_symbols(path) if path and Path(path).exists() else []
            self.tables[process] = (base, symbols, [s[0] for s in symbols])
        return self.tables[process]

    def name(self, process, address):
        import bisect
        base, symbols, starts = self.table(process)
        if not symbols:
            return None
        # A static executable is linked where it runs; a position-independent one at `base`.
        for delta in (0, base):
            i = bisect.bisect_right(starts, address - delta) - 1
            if i >= 0 and address - delta < symbols[i][0] + max(symbols[i][1], 1):
                return demangle(symbols[i][2])
        return None


# --- the guest -----------------------------------------------------------------------------

CURRENT_CASE = ['sys']


def serve_files():
    """The guest's downloads: the fixture, the clips, the detector's model."""
    places = [ROOT / 'tools/fixtures', OUT / 'camera-bench', OUT / 'frigate-seed/config/model_cache']

    class Handler(http.server.SimpleHTTPRequestHandler):
        def do_GET(self):
            if self.path == '/case':
                body = CURRENT_CASE[0].encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                super().do_GET()

        def translate_path(self, path):
            name = Path(path.split('?')[0]).name
            return str(next((p / name for p in places if (p / name).is_file()), places[0] / '-missing-'))

        def log_message(self, format, *args):
            with open(OUT / 'bench-cameras-http.log', 'a') as log:
                log.write(format % args + '\n')

    server = http.server.ThreadingHTTPServer(('127.0.0.1', HTTP_PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def serve_stream():
    """`sockread`: 8 bytes say how many to send; they go out as fast as the guest takes them."""
    def one(conn):
        with conn:
            try:
                total, = struct.unpack('<Q', conn.recv(8, socket.MSG_WAITALL))
                pps, total = total >> 40, total & (1 << 40) - 1
                block = bytes(65536)
                if pps:
                    # Paced like a camera: 1400-byte packets, `pps` a second, in 10 ms bursts.
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    start, sent = time.perf_counter(), 0
                    while sent < total:
                        due = min(total, int((time.perf_counter() - start) * pps) * 1400)
                        while sent < due:
                            conn.sendall(block[:min(1400, total - sent)])
                            sent += 1400
                        time.sleep(0.01)
                    total = 0
                while total > 0:
                    conn.sendall(block[:min(total, len(block))])
                    total -= len(block)
                conn.shutdown(socket.SHUT_WR)
                conn.recv(16)
            except OSError:
                pass

    def accept():
        with socket.create_server(('127.0.0.1', STREAM_PORT)) as server:
            while True:
                conn, _ = server.accept()
                threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


class Guest:
    def __init__(self, options, log):
        varsfile = OUT / f'ovmf-vars-bench-{SERIAL}.fd'
        shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
        cpu = ['-accel', 'whpx'] if options.accel == 'whpx' else ['-cpu', 'Nehalem']
        args = [str(QEMU), *cpu, '-machine', 'q35', '-m', str(options.memory), '-smp', str(options.smp),
                '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
                '-drive', f'if=pflash,format=raw,file={varsfile}',
                '-drive', f'format=raw,file={Path(options.images) / "prismos.img"},if=none,id=disk0,snapshot=on',
                '-device', 'virtio-blk-pci,drive=disk0', '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
                '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
                '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={Path(options.images) / "frigate-probe/boot.fat"}',
                '-device', 'ide-hd,drive=probe-boot,bootindex=0',
                '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
        self.log = log
        self.errors = open(OUT / f'bench-cameras-{SERIAL}-qemu.log', 'wb')
        self.process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=self.errors, stderr=self.errors,
                                        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.serial = None
        deadline = time.monotonic() + 30
        while self.serial is None:
            try:
                self.serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                self.serial.settimeout(.2)
            except OSError:
                if self.process.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(.1)

    def until(self, marker, timeout=60):
        data = b''
        deadline = time.monotonic() + timeout
        while marker not in data and time.monotonic() < deadline:
            if b'Traceback (most recent call last)' in data and b'Error' in data.rsplit(b'Traceback', 1)[1]:
                raise AssertionError('the case failed:\n' + data.decode(errors='replace')[-2500:])
            try:
                chunk = self.serial.recv(65536)
                if not chunk:
                    raise RuntimeError('QEMU serial closed')
                data += chunk
                self.log.write(chunk)
                self.log.flush()
            except socket.timeout:
                pass
        if marker not in data:
            raise AssertionError('timed out waiting for %r:\n%s' % (marker, data.decode(errors='replace')[-3000:]))
        return data

    def send(self, line):
        self.serial.sendall(line.encode() + b'\r')

    def close(self):
        if self.serial:
            self.serial.close()
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)
        self.errors.close()


# --- the report ----------------------------------------------------------------------------

def report(text, symbols, top):
    """The profiler's lines of one case, as a few short tables."""
    lines = [l.split('prof: ', 1)[1].strip() for l in text.splitlines() if 'prof: ' in l]
    head = next((l for l in lines if 'samples in' in l), None)
    if not head:
        print('  (no profile)')
        return {}
    total = int(head.split()[0])
    print('  ' + head)
    procs = {}
    for l in lines:
        f = l.split()
        if f[0] == 'proc':
            name = 'idle' if f[1] == 'idle' else re.sub(r'\d+$', '', f[2].rsplit('/', 1)[-1]) or f[2]
            procs[name] = procs.get(name, 0) + int(f[-2])
    print('  CPU by process: ' + ', '.join(f'{n} {c * 100 / total:.1f}%' for n, c in sorted(procs.items(), key=lambda kv: -kv[1])[:10]))
    functions = {}
    for l in lines:
        f = l.split()
        # Another process's line can land inside a profile line on the serial console.
        if f[0] == 'hot' and len(f) > 4 and f[4].isdigit():
            process = f[2]
            short = process.rsplit('/', 1)[-1]
            where = symbols.name(process, int(f[3], 16)) or f'{int(f[3], 16):#x}'
            key = (short, where)
            functions[key] = functions.get(key, 0) + int(f[4])
    print('  hottest code (share of all samples, idle included):')
    for (process, where), n in sorted(functions.items(), key=lambda kv: -kv[1])[:top]:
        print(f'    {n * 100 / total:5.1f}%  {process:<14} {where[:110]}')
    for l in lines:
        if l.startswith('kernel time') or l.startswith('kernel linux-syscalls') or l.startswith('linux answered'):
            print('  ' + l)
    kernel = [l for l in lines if l.startswith('kernel ') and ' n=' in l and not l.startswith('kernel linux-syscalls')]
    print('  kernel entries by time: ' + '; '.join(re.sub(r' total=', ' ', l[7:]) for l in kernel[:8]))
    calls = []
    for l in lines:
        m = re.match(r'linux nr=(\d+) n=(\d+) total=(\d+) ms avg=(\d+) ns max=(\d+) us', l)
        if m:
            nr, n, ms, avg, worst = map(int, m.groups())
            calls.append(f'{LINUX_SYSCALLS.get(nr, nr)} x{n} {avg / 1000:.1f} us ({ms} ms, max {worst} us)')
    print('  Linux calls by time: ' + '; '.join(calls[:10]))
    return {'samples': total, 'idle': procs.get('idle', 0) / total}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--cases', default=DEFAULT_CASES, help='cases and their arguments, separated by ";"')
    parser.add_argument('--smp', type=int, default=8)
    parser.add_argument('--memory', type=int, default=16384)
    parser.add_argument('--accel', choices=('whpx', 'tcg'), default='whpx')
    parser.add_argument('--label', default='run')
    parser.add_argument('--images', default=str(OUT), help='a directory with prismos.img and frigate-probe/boot.fat (a kept copy of out/: the build to compare with)')
    parser.add_argument('--top', type=int, default=25, help='functions listed per case')
    parser.add_argument('--no-prof', action='store_true', help='leave the profiler off (its own cost out of the numbers)')
    options = parser.parse_args()
    serve_files()
    serve_stream()
    symbols = Symbols()
    results = []
    fetcher = f"exec(__import__('urllib.request').request.urlopen('http://10.0.2.2:{HTTP_PORT}/camera-bench.py').read())"
    with open(OUT / f'bench-cameras-{options.label}.log', 'wb') as log:
        guest = Guest(options, log)
        try:
            guest.until(b'procd: workload webd at', 300)
            guest.send('')
            guest.until(b'prism> ', 30)
            for case in [c.strip() for c in options.cases.split(';') if c.strip()]:
                name = case.split()[0]
                CURRENT_CASE[0] = case
                # The guard writes to the store: the fixture with Frigate's mounts.
                guest.send(f'run {"frigate-check" if name == "guard" else "net-check"} -c {fetcher}')
                guest.until(f'camera-bench: {name} ready'.encode(), 120)
                if not options.no_prof:
                    guest.send('top prof start')
                data = guest.until(f'camera-bench: {name} done'.encode(), 600)
                profile = b''
                if not options.no_prof:
                    guest.send('top prof stop')
                    profile = guest.until(b'prof: end', 60)
                text = data.decode(errors='replace')
                line = ' | '.join(l.split('camera-bench: ', 1)[1].strip() for l in text.splitlines()
                                  if 'camera-bench: ' in l and ' done' not in l and ' ready' not in l) or '(no result line)'
                print(f'\n== {case}\n  {line}', flush=True)
                for l in text.splitlines():
                    if 'Traceback' in l or 'Error' in l:
                        print('  ! ' + l.strip()[:200])
                summary = report(profile.decode(errors='replace'), symbols, options.top) if profile else {}
                results.append((case, line, summary))
                # The workload's own exit before the next case starts.
                time.sleep(1)
        finally:
            guest.close()
    print(f'\n{options.label}: summary')
    for case, line, summary in results:
        idle = f"  [CPUs idle {summary['idle'] * 100:.0f}%]" if summary else ''
        print(f'  {case}: {line}{idle}')


if __name__ == '__main__':
    main()
