"""Drive a PrismOS console through a sustained write to a ZFS pool, and turn the machine off.

    python tools/zfs_real_write.py <serial port on 127.0.0.1> <pool>:<dataset> <sums file> [log file] [big MiB] [small files]

The machine is already running (QEMU with its serial port on that TCP port, here or
forwarded by ssh), with the pool's disks attached and the pool on its write list. As
tools/zfs_first_write.py, everything happens in the dataset's one folder
`prismos-write-test` (the share `firstwrite`, the program `zfs-first`); nothing else of
the dataset is offered for writing. What is written there:

  big.bin        `big MiB` (2048 unless said) of random bytes: many commits, a file with
                 two levels of indirect blocks
  cut.bin        512 MiB of random bytes, then cut to 100 000 000 bytes (most of it freed)
  zeros.bin      256 MiB of zeros (nothing stored)
  many-kept/     `small files` files (2048 unless said; a power of two) cut from 2 MiB of
                 random bytes, made as `many`, copied, the original removed, the copy
                 renamed. What an earlier, unfinished run left of these is removed first.
  random.bin     the first write's file, if it is there: removed

The sums file gets one `sha256sum` line per file as PrismOS reads them back, with paths
from the dataset's root (`prismos-write-test/...`): the pool's own system checks them with
`sha256sum -c` afterwards. Then `svc poweroff`: the pool is committed and handed back.
Stops at the first thing that is not as expected, leaving the machine as it is.
"""
import re
import socket
import sys
import time

FOLDER = 'prismos-write-test'


def drive(port, target, log, big=2048, off=True, say=print, small=2048):
    """Returns {path under the folder: sha256} as PrismOS reads the files back."""
    serial = socket.create_connection(('127.0.0.1', port), 10)
    serial.settimeout(.2)

    def until(marker, timeout=30):
        data, deadline = b'', time.monotonic() + timeout
        while not re.search(marker, data) and time.monotonic() < deadline:
            try:
                chunk = serial.recv(65536)
                if not chunk:
                    break
                data += chunk
                log.write(chunk)
                log.flush()
            except socket.timeout:
                pass
        text = data.decode(errors='replace')
        if not re.search(marker, data):
            raise SystemExit(f'real-write: STOPPED, did not see {marker!r}:\n{text[-2500:]}')
        return text

    def shell(line, marker=rb'prism> ', timeout=30):
        serial.sendall(line.encode() + bytes([13]))
        return until(marker, timeout)

    def run(command, timeout=180, ok=True):
        text = shell('run zfs-first ' + command, rb'procd: \S+ zfs-first exited', timeout)
        out = text.split('started zfs-first', 1)[-1].rsplit('procd:', 1)[0]
        if ok and re.search(r'Read-only|denied|rror|No such|cannot|not permitted|can.t|No space', out):
            raise SystemExit(f'real-write: STOPPED, {command}: {out.strip()[-800:]}')
        return out

    def size(path):
        # (The console's prompt comes before the number or after it, as the two race.)
        return int(re.findall(r'^(?:prism> )?([0-9]+)\s*$', run(f'stat -c %s /w/{path}'), re.M)[-1])

    serial.sendall(bytes([13]))
    until(rb'prism> ', 180)
    time.sleep(1)
    shell(f'share define firstwrite //zfs/{target} folder {FOLDER} rw', rb'firstwrite: ')
    shell('policy allow use share:firstwrite to svc:zfs-first', rb'rule added')
    shell('policy allow write share:firstwrite to svc:zfs-first', rb'rule added|prism> ')
    before = run('ls -la /w')
    shell('', rb'prism> ', 5)
    # (The listing is coloured.)
    names = set(re.sub(chr(27) + '[[][0-9;]*m', '', before).split())
    for left in ['many', 'many-copy', 'many-kept', 'seed.bin']:
        if left in names:
            run(f'rm -r /w/{left}', timeout=1800)
    started = time.monotonic()
    run(f'dd if=/dev/urandom of=/w/big.bin bs=1048576 count={big}', timeout=3600)
    say(f'real-write: big.bin, {big} MiB, in {time.monotonic() - started:.0f} s', flush=True)
    run('dd if=/dev/urandom of=/w/cut.bin bs=1048576 count=512', timeout=1800)
    run('truncate -s 100000000 /w/cut.bin', timeout=600)
    run('dd if=/dev/zero of=/w/zeros.bin bs=1048576 count=256', timeout=1800)
    run('dd if=/dev/urandom of=/w/seed.bin bs=1024 count=2048')
    run('mkdir /w/many')
    run(f'split -b {(2048 << 10) // small} -a 4 /w/seed.bin /w/many/part-', timeout=3600)
    say(f'real-write: {small} small files made, {time.monotonic() - started:.0f} s from the start', flush=True)
    run('cp -r /w/many /w/many-copy', timeout=3600)
    run('rm -r /w/many', timeout=3600)
    run('mv /w/many-copy /w/many-kept')
    run('rm /w/seed.bin')
    if 'random.bin' in names:
        run('rm /w/random.bin')
    for path, expected in [('big.bin', big << 20), ('cut.bin', 100000000), ('zeros.bin', 256 << 20)]:
        if size(path) != expected:
            raise SystemExit(f'real-write: STOPPED, {path} is {size(path)} bytes')
    # Committed before it is read back (changes are committed within five seconds).
    time.sleep(8)
    listed = run('find /w -type f -exec sha256sum {} +', timeout=3600)
    sums = {path: digest for digest, path in re.findall(r'\b([0-9a-f]{64})\s+/w/(\S+)', listed)}
    names = set(sums)
    if not {'big.bin', 'cut.bin', 'zeros.bin'} <= names or sum(n.startswith('many-kept/part-') for n in names) != small or len(names) != small + 3:
        raise SystemExit(f'real-write: STOPPED, {len(names)} files read back, not the {small + 3} written: {sorted(names)[:8]}')
    say(f'real-write: {len(sums)} files written and read back under {target}/{FOLDER} in {time.monotonic() - started:.0f} s', flush=True)
    if off:
        text = shell('svc poweroff', rb'ZFS pool\(s\) handed back|cannot be turned off', 300)
        if 'committed and handed back' not in text:
            raise SystemExit('real-write: STOPPED, the pool was not handed back:\n' + text[-1500:])
        say('real-write: committed and handed back; the machine is turning off', flush=True)
    return sums


def main():
    port, target, sums_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    log = open(sys.argv[4] if len(sys.argv) > 4 else 'zfs-real-write-serial.log', 'ab')
    sums = drive(port, target, log, int(sys.argv[5]) if len(sys.argv) > 5 else 2048, small=int(sys.argv[6]) if len(sys.argv) > 6 else 2048)
    with open(sums_file, 'w', newline='\n') as f:
        for path in sorted(sums):
            f.write(f'{sums[path]}  {FOLDER}/{path}\n')
    print(f'real-write: sums in {sums_file}')


if __name__ == '__main__':
    main()
