"""`unlock = person` is remembered inside the store (security review 4, M5). QEMU only.

    cargo xtask build
    python tools/test_unlock_person.py

The host record is a plain file on the boot partition. A machine set to be unlocked by a
person (`svc host set unlock person`) whose record lost that line sealed the store's secret
to its TPM at the next unlock and unlocked by itself from then on. The setting is now kept
in the store too, where only an unlocked machine reaches it. Three starts of one disk (a
qcow2 overlay on out/prismos.img, removed afterwards); the key comes from the host each
time, as on the test machines, so no TPM is needed for what is checked here:

first start
- `svc host set unlock person` says that the store remembers it;

the machine is off: the line is taken out of the host record on the boot partition, as
somebody with the disk would (the overlay is edited with qemu-io)

second start
- init says that the record no longer says so and that a person still unlocks, and puts
  the line back (`svc host show`);
- `svc host set unlock tpm`, the owner's word at the console, is what changes it;

third start
- nothing is said: the machine is set to unlock itself.

Not checked here (there is no software TPM in QEMU for Windows; tools/fixtures/tpm-unlock.sh
runs the TPM path in a Linux VM): that no slot is sealed while a person unlocks, and that
the unseal is closed after its one use.
"""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_app_install as base  # noqa: E402  (boot on a disk)
import test_service_caps as vm  # noqa: E402

ROOT, OUT = vm.ROOT, vm.OUT
MAGIC = b'PrismOS host 1\n'
TOOL = lambda name: vm.QEMU.parent / (name + vm.QEMU.suffix)  # noqa: E731


def drop_line(disk, name):
    """Take `name = ...` out of the host record on `disk`'s boot partition (machine off)."""
    part = OUT / 'unlock-person-esp.raw'
    # (The boot partition is the first 129 MiB of the disk.)
    subprocess.run([TOOL('qemu-img'), 'dd', '-f', 'qcow2', '-O', 'raw', 'bs=1M', 'count=129', f'if={disk}', f'of={part}'], check=True, capture_output=True)
    data = part.read_bytes()
    at = data.find(MAGIC)
    assert at >= 0 and data.find(MAGIC, at + 1) < 0, 'the host record was not found once on the boot partition'
    end = data.index(b'\0', at)
    text = data[at:end].decode()
    assert f'{name} = ' in text, f'no {name} line in the host record:\n{text}'
    assert end - at < 4096 - at % 4096, 'the record runs past its first cluster: this edit would need its chain'
    kept = ''.join(l + '\n' for l in text.splitlines() if not l.startswith(f'{name} = '))
    block = OUT / 'unlock-person-block.bin'
    block.write_bytes(kept.encode().ljust(end - at, b'\0'))
    subprocess.run([TOOL('qemu-io'), '-f', 'qcow2', '-c', f'write -s {block.as_posix()} {at} {end - at}', disk], check=True, capture_output=True)
    part.unlink()
    block.unlink()
    return text, kept


def main():
    ok = False
    disk = OUT / 'unlock-person-disk.qcow2'
    disk.unlink(missing_ok=True)
    subprocess.run([TOOL('qemu-img'), 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', OUT / 'prismos.img', disk], check=True)
    with open(OUT / 'unlock-person-serial.log', 'wb') as log:
        p, s = base.boot(disk)

        def start():
            sl = vm.Serial(s, log)
            sl.until(rb'prism> ', 240)
            sl.read_for(3)
            return sl

        def said(sl, line, timeout=30):
            at = len(sl.data)
            sl.command(line, rb'prism> ', timeout)
            sl.read_for(0.5)
            return sl.data[at:].decode(errors='replace').replace('\r', '')

        def stop(sl):
            """Off, with the record written (a reboot request, and QEMU ends: -no-reboot)."""
            try:
                sl.command('svc reboot', rb'kernel: reboot requested', 60)
            except (OSError, RuntimeError):
                pass
            if p.poll() is None:
                try:
                    p.wait(30)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(10)
            s.close()

        try:
            sl = start()
            text = said(sl, 'svc host set unlock person')
            print('unlock-person: first start:', next((l for l in text.splitlines() if l.startswith('unlock')), text.strip()), flush=True)
            assert 'remembered in the store' in text, 'the store was not told:\n' + text
            stop(sl)

            before, after = drop_line(disk, 'unlock')
            print(f'unlock-person: machine off: the host record had {before.splitlines()[1:]}, now has {after.splitlines()[1:]}', flush=True)

            p, s = base.boot(disk)
            sl = start()
            line = next((x.decode() for x in sl.data.splitlines() if b'the host record no longer says so' in x), None)
            print('unlock-person: second start:', line, flush=True)
            assert line and 'it still is' in line, 'init did not keep the machine unlocked by a person:\n' + sl.data.decode(errors='replace')[-2000:]
            shown = said(sl, 'svc host show')
            assert any(l.split()[:3] == ['unlock', '=', 'person'] for l in shown.splitlines()), 'the line was not put back:\n' + shown
            text = said(sl, 'svc host set unlock tpm')
            print('unlock-person: the owner at the console:', next((l for l in text.splitlines() if l.startswith('unlock')), text.strip()), flush=True)
            assert 'the store no longer says' in text, text
            stop(sl)

            p, s = base.boot(disk)
            sl = start()
            assert b'the host record no longer says so' not in sl.data and b'unlock = person is remembered' not in sl.data, 'the third start still holds the machine for a person'
            shown = said(sl, 'svc host show')
            assert any(l.split()[:3] == ['unlock', '=', 'tpm'] for l in shown.splitlines()), shown
            print('unlock-person: third start: nothing said; unlock = tpm', flush=True)
            ok = True
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(10)
            disk.unlink(missing_ok=True)
    print('unlock-person: PASS' if ok else 'unlock-person: FAIL')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
