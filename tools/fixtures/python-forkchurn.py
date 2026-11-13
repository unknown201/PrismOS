"""Fork while threads churn memory: every page reads back what was written.

Worker threads map multi-MiB anonymous regions, fill every page with a pattern, check
it and unmap them again (page tables emptied and pruned all the time), while the main
thread forks children that check and rewrite a buffer inherited from the parent. A
page-table entry that outlives its table (a table freed while another CPU still walks
it) or a record that parts from the page tables shows up as a mismatch here; on piper
it was Frigate's main process reading another frame's page (2026-11-12).
"""
import mmap
import os
import sys
import threading
import time

PAGE = 4096
FORKS = int(sys.argv[1]) if len(sys.argv) > 1 else 24
WORKERS = 4
errors = []
stop = threading.Event()
rounds = [0] * WORKERS


def churn(index):
    seed = index * 7919
    while not stop.is_set():
        size = (2 + (seed % 3)) << 20
        seed += 1
        region = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        tag = (index << 24) | (seed & 0xFFFFFF)
        for off in range(0, size, PAGE):
            region[off:off + 8] = (tag ^ off).to_bytes(8, 'little')
        for off in range(0, size, PAGE):
            got = int.from_bytes(region[off:off + 8], 'little')
            if got != tag ^ off:
                errors.append(f'worker {index}: page {off // PAGE} of a {size >> 20} MiB map holds {got:#x}, wrote {tag ^ off:#x}')
                stop.set()
                break
        region.close()
        # Python objects too: arenas come and go through malloc's mmap/munmap.
        junk = [bytes([index]) * 3000 for _ in range(200)]
        if any(len(j) != 3000 for j in junk):
            errors.append(f'worker {index}: object list corrupted')
        rounds[index] += 1


def main():
    keep = bytearray(8 << 20)
    for off in range(0, len(keep), PAGE):
        keep[off:off + 8] = (0xA5A5_0000_0000 | off).to_bytes(8, 'little')
    threads = [threading.Thread(target=churn, args=(i,), daemon=True) for i in range(WORKERS)]
    for t in threads:
        t.start()
    started = time.monotonic()
    for n in range(FORKS):
        pid = os.fork()
        if pid == 0:
            status = 0
            for off in range(0, len(keep), PAGE):
                if int.from_bytes(keep[off:off + 8], 'little') != 0xA5A5_0000_0000 | off:
                    status = 3
                    break
                keep[off:off + 8] = (n << 32 | off).to_bytes(8, 'little')
            if status == 0:
                for off in range(0, len(keep), PAGE):
                    if int.from_bytes(keep[off:off + 8], 'little') != n << 32 | off:
                        status = 4
                        break
            os._exit(status)
        _, status = os.waitpid(pid, 0)
        if status != 0:
            errors.append(f'fork {n}: child status {status:#x} (3: inherited page wrong, 4: own write lost)')
            break
        if errors:
            break
        # Bounded in time too (the regression's case timeout is 30 s, TCG is slow).
        if time.monotonic() - started > 12:
            break
    forks = n + 1
    stop.set()
    for t in threads:
        t.join(30)
    for off in range(0, len(keep), PAGE):
        if int.from_bytes(keep[off:off + 8], 'little') != 0xA5A5_0000_0000 | off:
            errors.append(f'parent: page {off // PAGE} changed by a child')
            break
    if errors:
        for e in errors[:5]:
            print('python-probe: fork churn FAILED:', e, flush=True)
        sys.exit(1)
    print(f'python-probe: fork while threads churn memory OK ({forks} forks, {sum(rounds)} maps checked, '
          f'{time.monotonic() - started:.0f} s)', flush=True)


main()
