"""Drive a PrismOS console through one first write to a ZFS pool, and turn the machine off.

    python tools/zfs_first_write.py <serial port on 127.0.0.1> <pool>:<dataset> [log file]

The machine is already running (QEMU with its serial port on that TCP port, here or
forwarded by ssh), with the pool's disks attached and the pool on its write list
(`opt/prism/zfs-writable`). This declares the share `firstwrite` = the dataset's one
folder `prismos-write-test`, lets the program `zfs-first` (linux/zfs-first) use it, has it
write 64 KiB of random bytes to `random.bin` there (the folder is made by the mount),
reads the file's checksum back, and turns the machine off (`svc poweroff`: the pool is
committed and handed back first). Prints `sha256 <digest>` for the caller to compare with
what the pool's own system reads afterwards. Stops at the first thing that is not as
expected, leaving the machine as it is.
"""
import re
import socket
import sys
import time


def main():
    port, target = int(sys.argv[1]), sys.argv[2]
    log = open(sys.argv[3] if len(sys.argv) > 3 else 'zfs-first-write-serial.log', 'ab')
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
            raise SystemExit(f'first-write: STOPPED, did not see {marker!r}:\n{text[-2500:]}')
        return text

    def shell(line, marker=rb'prism> ', timeout=30):
        serial.sendall(line.encode() + bytes([13]))
        return until(marker, timeout)

    def run(command, timeout=180):
        text = shell('run zfs-first ' + command, rb'procd: \S+ zfs-first exited', timeout)
        out = text.split('started zfs-first', 1)[-1].rsplit('procd:', 1)[0]
        if re.search(r'Read-only|denied|rror|No such|cannot|not permitted|can.t', out):
            raise SystemExit(f'first-write: STOPPED, {command}: {out.strip()[-800:]}')
        return out

    # A prompt (the machine may have finished booting long ago, or be booting still).
    serial.sendall(bytes([13]))
    until(rb'prism> ', 180)
    time.sleep(1)
    shell(f'share define firstwrite //zfs/{target} folder prismos-write-test rw', rb'firstwrite: //')
    shell('policy allow use share:firstwrite to svc:zfs-first', rb'rule added')
    shell('policy allow write share:firstwrite to svc:zfs-first', rb'rule added|prism> ')
    listing = run('ls -la /w')
    mounted = shell('', rb'prism> ', 5)
    run('dd if=/dev/urandom of=/w/random.bin bs=1024 count=64')
    digest = re.search(r'\b([0-9a-f]{64})\b', run('sha256sum /w/random.bin'))
    if not digest:
        raise SystemExit('first-write: STOPPED, no checksum read back')
    size = run('stat -c %s /w/random.bin').split('prism> ')[-1].split()[0]
    if size != '65536':
        raise SystemExit(f'first-write: STOPPED, the file is {size} bytes')
    print(f'first-write: {target}/prismos-write-test/random.bin written, 65536 bytes', flush=True)
    print(f'sha256 {digest[1]}', flush=True)
    # fsync is not asked for: the hand-back at power-off commits.
    text = shell('svc poweroff', rb'ZFS pool\(s\) handed back|cannot be turned off', 120)
    if 'committed and handed back' not in text:
        raise SystemExit('first-write: STOPPED, the pool was not handed back:\n' + text[-1500:])
    print('first-write: committed and handed back; the machine is turning off', flush=True)
    del listing, mounted


if __name__ == '__main__':
    main()
