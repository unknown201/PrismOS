"""The native recorder in QEMU against a fake camera (native recorder proposal, stage R1).

    cargo xtask build
    cargo build -p prism-rec --example record
    python tools/test_recorder.py [--accel whpx|tcg] [--clip doorbell_main] [--seconds 36] [--share]

Starts tools/fixtures/fake-camera.py on this PC (a clip from out/camera-bench over RTSP
with Digest authentication), boots the image, runs `recorder-check` against it, and
compares the segments it put on the store with the ones the same code writes on the PC
from the same camera (examples/record.rs): three segments, ten seconds apart, of the PC's
sizes (as far as `store ls` prints them). With --share the segments go to a share spool
instead: tools/smb_server.py serves out/share-bench-root as //10.0.2.2:14450/bench, the
guest declares it (`share define bench-rw ... folder prismos-scratch rw`), the recorder
(rec-share) is refused until `use share:bench-rw` is allowed, then writes its
segments where its manifest's `spool` mount says, and they are read from the server's
folder here. Never deploys or uploads.
"""
import argparse
import importlib.util
import os
import re
import shutil
import socket
import subprocess
import qemu_tmp  # noqa: E402  (tools/qemu_tmp.py: QEMU with a temp folder of its own)
import sys
import time
from pathlib import Path

import dev_volume

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'out'
QEMU = Path(os.environ.get('QEMU', r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
SERIAL = int(os.environ.get('RECORDER_SERIAL', 14856))
CAMERA_PORT = int(os.environ.get('RECORDER_CAMERA_PORT', 18554))


def fake_camera(clip):
    spec = importlib.util.spec_from_file_location('fake_camera', ROOT / 'tools/fixtures/fake-camera.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    options = argparse.Namespace(bind='127.0.0.1', port=CAMERA_PORT, fps=20, user='admin', password='secret')
    path = OUT / 'camera-bench' / f'{clip}.mkv'
    assert path.exists(), f'no {path}: capture the clips first (tools/bench_cameras.py says how)'
    return module.serve(options, {clip: module.pictures(path)})


def on_this_pc(clip, seconds, work):
    """The same camera recorded by the same code here: [(pictures, bytes)] per segment."""
    exe = ROOT / 'target/debug/examples/record.exe'
    assert exe.exists(), 'cargo build -p prism-rec --example record'
    shutil.rmtree(work, ignore_errors=True)
    out = subprocess.run([str(exe), f'rtsp://admin:secret@127.0.0.1:{CAMERA_PORT}/{clip}', str(seconds), str(work)], capture_output=True, text=True, timeout=seconds + 30)
    assert out.returncode == 0, out.stdout + out.stderr
    return [(int(m[1]), int(m[2])) for m in re.finditer(r': (\d+) pictures, [\d.]+ s, (\d+) bytes', out.stdout)]


def with_frigate(options):
    """Stage R2: Frigate takes the recorder's segments. One fake camera (its main clip
    recorded natively, its sub clip decoded for detection); passes when Frigate's own
    recordings directory and API hold the segments and no record FFmpeg ran.

    `--measure native|ffmpeg` (stage R3): five fake cameras recorded by the native
    recorder or by Frigate's own FFmpeg recorders; once segments are in Frigate's
    recordings, the kernel's profiler runs for a minute and its lines go to
    out/recorder-measure-<which>.txt."""
    import importlib.util as util
    spec = util.spec_from_file_location('fake_camera', ROOT / 'tools/fixtures/fake-camera.py')
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    serve_options = argparse.Namespace(bind='127.0.0.1', port=CAMERA_PORT, fps=20, user='admin', password='secret')
    names = ('doorbell_main', 'doorbell_sub', 'porch_main', 'porch_sub') if options.measure else ('doorbell_main', 'doorbell_sub')
    clips = {name: module.pictures(OUT / 'camera-bench' / f'{name}.mkv') for name in names}
    program = {None: 'frigate-rec-check', 'native': 'frigate-rec-bench', 'ffmpeg': 'frigate-ffrec-bench'}[options.measure]
    marker = b'frigate-app: FFmpeg recorder segments in Frigate ' if options.measure == 'ffmpeg' else b'frigate-app: native recorder segments in Frigate '
    camera = module.serve(serve_options, clips)
    varsfile = OUT / 'ovmf-vars-recorder.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), *(['-accel', 'whpx'] if options.accel == 'whpx' else ['-cpu', 'Nehalem']), '-machine', 'q35', '-m', '16384', '-smp', '8',
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-drive', f'if=none,id=probe-boot,format=raw,snapshot=on,file={OUT / "frigate-probe/boot.fat"}', '-device', 'ide-hd,drive=probe-boot,bootindex=0',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot']
    with open(OUT / 'recorder-frigate-serial.log', 'wb') as log, open(OUT / 'recorder-qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        serial = None
        try:
            deadline = time.monotonic() + 30
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(.1)

            def until(marker, timeout):
                data = b''
                end = time.monotonic() + timeout
                while marker not in data and time.monotonic() < end:
                    try:
                        chunk = serial.recv(65536)
                        if not chunk:
                            raise RuntimeError('QEMU serial closed')
                        data += chunk
                        log.write(chunk)
                        log.flush()
                    except socket.timeout:
                        pass
                assert marker in data, f'no {marker!r}:' + chr(10) + chr(10).join(l for l in data.decode(errors='replace').splitlines() if 'recorder' in l or 'frigate-app' in l or 'procd' in l)[-3000:]
                return data

            until(b'procd: workload webd at', 300)
            serial.sendall(b'\r')
            until(b'prism> ', 30)
            serial.sendall(f'run {program}\r'.encode())
            data = until(marker, 900)
            data += until(b'\n', 10)
            if options.measure:
                serial.sendall(b'\r')
                until(b'prism> ', 30)
                serial.sendall(b'top prof start\r')
                until(b'prism> ', 30)
                time.sleep(60)
                serial.sendall(b'top prof stop\r')
                profile = until(b'prof: end', 90).decode(errors='replace')
                lines = [l.split('prof: ', 1)[1].rstrip() for l in profile.splitlines() if 'prof: ' in l]
                (OUT / f'recorder-measure-{options.measure}.txt').write_text(chr(10).join(lines), encoding='utf-8')
                print(chr(10).join(lines[:60]), flush=True)
            text = data.decode(errors='replace')
            for line in text.splitlines():
                if 'frigate-app: recorder' in line or 'recorderd:' in line or 'native recorder' in line:
                    print(line.strip()[:220], flush=True)
            assert 'recorder segments in Frigate OK' in text, "Frigate did not take the recorder's segments"
            if options.measure:
                return
        finally:
            if serial:
                serial.close()
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
            camera.shutdown()
    print("recorder: Frigate stored the native recorder's segments, with no record FFmpeg OK", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--accel', choices=('whpx', 'tcg'), default='whpx')
    parser.add_argument('--clip', default='doorbell_main')
    parser.add_argument('--seconds', type=int, default=36, help='how long the recorder runs (three 10 s segments need 31)')
    parser.add_argument('--smp', default='4')
    parser.add_argument('--trim', action='store_true', help='nobody takes the segments: after 100 s the spool holds the newest two and those since')
    parser.add_argument('--audio', action='store_true', help='the fake camera also sends AAC, which the segments must hold')
    parser.add_argument('--share', action='store_true', help='the spool on a declared share (rec-share) served by tools/smb_server.py on this PC')
    parser.add_argument('--decode', action='store_true', help="a detect stream's pictures from the recorder to a Linux program of its workload (rec-decode-check; pictures made up: QEMU has no decoder)")
    parser.add_argument('--frigate', action='store_true', help='Frigate with the recorder beside it (frigate-rec-check; needs cargo xtask probe-boot --frigate)')
    parser.add_argument('--measure', choices=('native', 'ffmpeg'), help='five cameras in Frigate, a minute of the profiler (needs cargo xtask probe-boot --frigate)')
    options = parser.parse_args()
    if options.frigate or options.measure:
        return with_frigate(options)
    if options.decode:
        options.clip = 'doorbell_sub'
    camera = fake_camera(options.clip)
    share_dir = None
    if options.share:
        sys.path.insert(0, str(ROOT / 'tools'))
        import smb_server
        share_root = OUT / 'share-bench-root'
        share_dir = share_root / 'prismos-scratch' / 'rec-spool'
        shutil.rmtree(share_dir, ignore_errors=True)
        (share_root / 'prismos-scratch').mkdir(parents=True, exist_ok=True)
        smb_server.Server(share_root, 'bench', '', '').start('127.0.0.1', 14450)
    stream = options.clip + ('?audio=1' if options.audio else '')
    if not options.decode:
        here = on_this_pc(stream, 25, OUT / 'rec-check-pc')
        assert len(here) >= 2, here
        print(f'recorder: on this PC: {here}', flush=True)

    varsfile = OUT / 'ovmf-vars-recorder.fd'
    shutil.copyfile(QEMU.parent / 'share/edk2-i386-vars.fd', varsfile)
    args = [str(QEMU), *(['-accel', 'whpx'] if options.accel == 'whpx' else ['-cpu', 'Nehalem']), '-machine', 'q35', '-m', '2048', '-smp', options.smp,
            '-drive', f'if=pflash,format=raw,readonly=on,file={QEMU.parent / "share/edk2-x86_64-code.fd"}',
            '-drive', f'if=pflash,format=raw,file={varsfile}',
            '-drive', f'format=raw,file={OUT / "prismos.img"},if=none,id=disk0,snapshot=on', '-device', 'virtio-blk-pci,drive=disk0',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0',
            '-fw_cfg', f'name=opt/prism/pool-key,file={OUT / "dev-pool.key"}',
            '-serial', f'tcp:127.0.0.1:{SERIAL},server=on,wait=off', '-display', 'none', '-no-reboot', *dev_volume.args(OUT)]
    # Every Linux program runs in a linuxd instance of its own (the default since the
    # 2026-11-21 design note); PRISM_LINUX_INSTANCE=0: the host's fallback, the node-wide
    # linuxd (fw_cfg opt/prism/linux-instance=0).
    if os.environ.get('PRISM_LINUX_INSTANCE') == '0':
        args += ['-fw_cfg', 'name=opt/prism/linux-instance,string=0']
    # N12: PRISM_LINUX_DECLARED=1 or 0 sets the host's opt/prism/linux-declared (unset: the
    # build's default): Linux programs reach the network and the store only as declared.
    if os.environ.get('PRISM_LINUX_DECLARED') in ('0', '1'):
        args += ['-fw_cfg', f"name=opt/prism/linux-declared,string={os.environ['PRISM_LINUX_DECLARED']}"]
    with open(OUT / 'recorder-serial.log', 'wb') as log, open(OUT / 'recorder-qemu.log', 'wb') as errors:
        process = qemu_tmp.popen(args, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        serial = None
        try:
            deadline = time.monotonic() + 30
            while serial is None:
                try:
                    serial = socket.create_connection(('127.0.0.1', SERIAL), 1)
                    serial.settimeout(.2)
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(.1)

            def until(marker, timeout):
                data = b''
                end = time.monotonic() + timeout
                while marker not in data and time.monotonic() < end:
                    try:
                        chunk = serial.recv(65536)
                        if not chunk:
                            raise RuntimeError('QEMU serial closed')
                        data += chunk
                        log.write(chunk)
                        log.flush()
                    except socket.timeout:
                        pass
                assert marker in data, f'no {marker!r}:\n' + data.decode(errors='replace')[-3000:]
                return data

            def command(line, marker=b'prism> ', timeout=30):
                serial.sendall(line.encode() + b'\r')
                return until(marker, timeout).decode(errors='replace')

            until(b'procd: workload webd at', 300 if options.accel == 'tcg' else 90)
            command('')
            if options.decode:
                # Not without the grant: the recorder component asks for gpu-detect too.
                command('run rec-decode-check', b'not allowed', 90)
                command('stop rec-decode-check', b'prism> ', 30)
                command('policy allow use service:gpu-detect to svc:rec-decode-check', b'rule added', 30)
                text = command('run rec-decode-check', b'python-probe: recorder pictures OK', 180)
                assert 'recorderd: test (detect): decoding' in text, text[-3000:]
                assert '(made-up pictures: no decoder here)' in text, text[-3000:]
                line = [l for l in text.splitlines() if 'recorder pictures OK' in l][-1]
                print('recorder: refused until use service:gpu-detect was allowed OK', flush=True)
                print(f'recorder: {line.strip()}', flush=True)
                # The recorder keeps putting `test` for rec-decode-check's principal; programs
                # of other principals, with gpu-detect of their own, must not reach it.
                command('policy allow use service:gpu-detect to svc:detect-thief', b'rule added', 30)
                text = command('run detect-thief', b'detect-steal: ', 60)
                text += until(b'\n', 5).decode(errors='replace')
                assert 'detect-steal: OK' in text, text[-3000:]
                print(f"recorder: {[l for l in text.splitlines() if 'detect-steal: OK' in l][-1].strip()}", flush=True)
                command('policy allow use service:gpu-detect to svc:detect-thief-linux', b'rule added', 30)
                text = command('run detect-thief-linux', b'python-probe: picture steal', 120)
                text += until(b'\n', 5).decode(errors='replace')
                assert 'python-probe: picture steal OK' in text, text[-3000:]
                print(f"recorder: {[l for l in text.splitlines() if 'picture steal OK' in l][-1].strip()}", flush=True)
                command('stop detect-thief-linux', b'prism> ', 30)
                command('stop rec-decode-check', b'prism> ', 30)
                print("recorder: a detect stream's pictures reach a Linux program of the workload OK", flush=True)
                return
            program = 'rec-share' if options.share else 'recorder-check'
            run = f'run {program} media=/var/{program} tag={program} {'keep=2 ' if options.trim else ''}{'share-spool ' if options.share else ''}cam=test,rtsp://admin:secret@10.0.2.2:{CAMERA_PORT}/{stream}'
            if options.share:
                command('share define bench-rw //10.0.2.2:14450/bench folder prismos-scratch rw', b'bench-rw: ', 30)
                command(run, b'workload rec-share: not allowed', 90)
                command('stop rec-share', b'stopp', 30)
                command('policy allow use share:bench-rw to svc:rec-share', b'rule added', 30)
                print('recorder: refused until use share:bench-rw was allowed OK', flush=True)
            command(run, b'recorderd: test: recording', 90)
            print('recorder: the session is up in the guest', flush=True)
            time.sleep(100 if options.trim else options.seconds)
            if options.share:
                listing = ''.join(f'{f.stat().st_size / 1024:.1f} KiB  {f.name}\n' for f in sorted(share_dir.iterdir())) if share_dir.is_dir() else ''
            else:
                listing = command('store ls /var/recorder-check/spool')
            print(listing.strip()[-900:], flush=True)
            command(f'stop {program}', b'stopp', 30)
        finally:
            if serial:
                serial.close()
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
            camera.shutdown()
    names = re.findall(r'(test@\d{14}\+0000\.(?:mp4|part))', listing)
    assert not [n for n in names if n.endswith('.part')], f'an unfinished file is visible: {names}'
    # `store ls` prints sizes to a tenth of a KiB or MiB: the PC's first two segments, so rounded.
    sizes = sorted(float(m[1]) * (1024 if m[2] == 'MiB' else 1) for m in re.finditer(r'([\d.]+) (KiB|MiB)\s+test@\d{14}\+0000\.mp4', listing))
    if options.trim:
        # Trimmed to two at 60 s; four more by 100 s. Untrimmed there would be nine or ten.
        assert 3 <= len(names) <= 7, f'{len(names)} segment(s) in a spool that keeps two: {names}'
        print(f'recorder: the spool was trimmed to its newest segments ({len(names)} left of about ten) OK', flush=True)
        return
    where = 'on the share' if options.share else 'on the store'
    assert len(names) >= 3, f'{len(names)} segment(s) {where} after {options.seconds} s: {names}'
    expect = sorted(size / 1024 for _, size in here[:2])
    assert all(any(abs(e - got) <= max(0.06, got * 0.011) for got in sizes) for e in expect), f'segment sizes {where} {sizes} KiB, on this PC {expect} KiB'
    # Names ten seconds apart (a second's rounding either way): every segment was cut at
    # the camera's key frame at 10 s.
    stamps = sorted(int(n[5:19]) for n in names)
    steps = [(b // 100 * 60 + b % 100) - (a // 100 * 60 + a % 100) for a, b in zip(stamps, stamps[1:])]
    assert all(9 <= s <= 11 for s in steps), f'segments not 10 s apart: {names}'
    print(f'recorder: {len(names)} segments {where}, 10 s apart, of the sizes this PC wrote OK', flush=True)


if __name__ == '__main__':
    main()
