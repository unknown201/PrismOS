"""Run the real application entry point with an isolated development config.

Modes: `validate` (default) runs `--validate-config`; `serve` starts the service with an
empty configuration and checks its HTTP API; `live` keeps the seeded operator
configuration (cameras on the LAN) and checks camera processing, go2rtc streams,
recordings and snapshots through the API.
"""
import os
import runpy
import sys
import threading
import time
import urllib.request
import json

os.makedirs('/config', exist_ok=True)
os.makedirs('/tmp/cache', exist_ok=True)
child = os.fork()
if child == 0:
    with open('/tmp/cache/.prism-cache-check', 'wb') as file:
        file.write(b'frame')
    os._exit(0)
assert os.waitpid(child, 0)[1] == 0
with open('/tmp/cache/.prism-cache-check', 'rb') as file:
    assert file.read() == b'frame'
os.unlink('/tmp/cache/.prism-cache-check')
print('frigate-app: recording cache shared across processes OK', flush=True)
os.environ['PRISM_LOCK_CHECK_PATH'] = '/config/.prism-lock-test'
runpy.run_path('/file-locks.py', run_name='__main__')
del os.environ['PRISM_LOCK_CHECK_PATH']
runpy.run_path('/filemap.py', run_name='__main__')
import psutil
assert os.getpid() in psutil.pids()
assert psutil.Process(os.getpid()).name()
assert len(psutil.cpu_times()) >= 7
assert 0 < psutil.virtual_memory().available <= psutil.virtual_memory().total
assert any(part.mountpoint == '/config' for part in psutil.disk_partitions(all=True))
with open('/config/.procfs-open-file-check', 'w+') as file:
    assert any(entry.path == '/config/.procfs-open-file-check' for entry in psutil.Process().open_files())
os.unlink('/config/.procfs-open-file-check')
print('frigate-app: upstream psutil process discovery OK', flush=True)
mode = sys.argv[1] if len(sys.argv) > 1 else 'validate'
if mode in ('recorder', 'ffmpeg-record'):
    # Cameras on the fake one on the PC (QEMU's user network: 10.0.2.2). `recorder`: the
    # native recorder records them (the launcher is told so, writes the recorder's file
    # and makes Frigate take segments from the spool); `ffmpeg-record`: Frigate records as
    # upstream does, for the comparison. A number after the mode: that many cameras (1).
    os.environ['FRIGATE_RTSP_PASSWORD'] = 'secret'
    if mode == 'recorder':
        os.environ['PRISM_RECORDER'] = '1'
    camera = os.environ.get('PRISM_FAKE_CAMERA', '10.0.2.2:18554')
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    # Three doorbells to two porches, as the house has H.264 and HEVC main streams.
    streams = [('porch_main', 'porch_sub') if i % 5 in (3, 4) else ('doorbell_main', 'doorbell_sub') for i in range(count)]
    cameras = ''.join(f'''  {'test' if i == 0 else f'cam{i + 1}'}:
    ffmpeg:
      inputs:
        - path: rtsp://admin:{{FRIGATE_RTSP_PASSWORD}}@{camera}/{main}
          roles:
            - record
        - path: rtsp://admin:{{FRIGATE_RTSP_PASSWORD}}@{camera}/{sub}
          roles:
            - detect
''' for i, (main, sub) in enumerate(streams))
    with open('/config/config.yml', 'w') as config:
        config.write(f'''mqtt:
  enabled: false
auth:
  enabled: false
record:
  enabled: true
  retain:
    days: 1
    mode: all
detect:
  width: 640
  height: 480
  fps: 5
cameras:
{cameras}''')
    sys.argv[1:] = [mode]
elif mode != 'live':
    with open('/config/config.yml', 'w') as config:
        config.write('mqtt:\n  enabled: false\ncameras: {}\ndetectors: {}\nauth:\n  enabled: false\n')
sys.argv = ['frigate', '--validate-config'] if mode == 'validate' else ['frigate']


def api(path, timeout=5):
    with urllib.request.urlopen('http://127.0.0.1:5001' + path, timeout=timeout) as response:
        return response.read()


def api_json(path, timeout=5):
    return json.loads(api(path, timeout).decode())


def wait_for_app():
    # The full native extension import is slow under TCG. Start the service
    # readiness budget after imports, rather than consuming it before main().
    while not hasattr(sys.modules.get('frigate.app'), 'FrigateApp'):
        time.sleep(1)


if mode == 'serve':
    def check_api():
        wait_for_app()
        ready_since = None
        for _ in range(300):
            try:
                version = api('/version', 2).decode()
                assert '0.16.2' in version, version
                stats = api_json('/stats', 2)
                if not isinstance(stats, dict) or not stats:
                    time.sleep(1)
                    continue
                config = api_json('/config', 2)
                assert config['cameras'] == {}
                ready_since = ready_since or time.monotonic()
                if time.monotonic() - ready_since >= 30:
                    print('frigate-app: upstream service HTTP API OK', flush=True)
                    return
                time.sleep(1)
            except OSError:
                ready_since = None
                time.sleep(1)
        print('frigate-app: HTTP API not available', flush=True)
    threading.Thread(target=check_api, daemon=True).start()

if mode in ('recorder', 'ffmpeg-record'):
    def check_recorder():
        # Frigate is the launcher's child here, not this process: wait for its API.
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            try:
                if '0.16.2' in api('/version', 2).decode():
                    break
            except OSError:
                pass
            time.sleep(2)
        else:
            print('frigate-app: recorder: the API never answered', flush=True)
        started = time.monotonic()
        stored = []
        # Segments are 10 s; the maintainer looks every 5 s.
        while time.monotonic() - started < 240 and len(stored) < 3 * count:
            time.sleep(5)
            stored = []
            for root, _dirs, names in os.walk('/media/frigate/recordings'):
                stored += [os.path.join(root, n) for n in names if n.endswith('.mp4')]
        cache = [n for n in os.listdir('/tmp/cache') if n.endswith('.mp4') and not n.startswith('preview_')]
        record_ffmpegs = 0
        for process in psutil.process_iter():
            try:
                if process.name() == 'ffmpeg' and any('segment' == a for a in process.cmdline()):
                    record_ffmpegs += 1
            except psutil.Error:
                pass
        rows = []
        try:
            rows = api_json('/test/recordings/summary', 10)
        except (OSError, ValueError) as error:
            print(f'frigate-app: recorder: recordings summary failed: {error!r}', flush=True)
        sizes = sorted(os.path.getsize(p) for p in stored)
        ok = len(stored) >= 3 * count and bool(rows) and (mode != 'recorder' or (not cache and record_ffmpegs == 0))
        print(f'frigate-app: recorder: {len(stored)} segment(s) in recordings (bytes {sizes[:4]}), {len(cache)} in the FFmpeg cache, '
              f'{record_ffmpegs} record FFmpeg(s), summary rows {len(rows)}', flush=True)
        which = 'native recorder' if mode == 'recorder' else 'FFmpeg recorder'
        print(f'frigate-app: {which} segments in Frigate {"OK" if ok else "INCOMPLETE"}', flush=True)
    threading.Thread(target=check_recorder, daemon=True).start()

if mode == 'live':
    def check_live():
        wait_for_app()
        started = time.monotonic()
        cameras = []
        # 1. The service answers and knows the seeded cameras.
        while time.monotonic() - started < 900:
            try:
                assert '0.16.2' in api('/version', 2).decode()
                cameras = sorted(api_json('/config', 5)['cameras'])
                if cameras:
                    break
            except (OSError, AssertionError, KeyError, ValueError):
                pass
            time.sleep(2)
        if not cameras:
            print('frigate-app: live: service API not available', flush=True)
            return
        print(f'frigate-app: live: {len(cameras)} camera(s) configured: {" ".join(cameras)}', flush=True)
        # 2. Frames flow: per-camera camera_fps and detection_fps from /stats.
        processing = {}
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            try:
                stats = api_json('/stats', 5)
                processing = {c: stats['cameras'][c] for c in cameras if c in stats.get('cameras', {})}
                flowing = [c for c, s in processing.items() if s.get('camera_fps', 0) > 0 and s.get('process_fps', 0) > 0]
                if flowing:
                    for c, s in processing.items():
                        print(f'frigate-app: live: {c}: camera_fps={s.get("camera_fps")} process_fps={s.get("process_fps")} '
                              f'detection_fps={s.get("detection_fps")} skipped_fps={s.get("skipped_fps")} ffmpeg_pid={s.get("ffmpeg_pid")} '
                              f'capture_pid={s.get("capture_pid")}', flush=True)
                    detectors = stats.get('detectors', {})
                    for name, d in detectors.items():
                        print(f'frigate-app: live: detector {name}: inference_speed={d.get("inference_speed")} ms pid={d.get("pid")}', flush=True)
                    print(f'frigate-app: live: frames flowing for {len(flowing)}/{len(cameras)} camera(s): {" ".join(flowing)}', flush=True)
                    break
            except (OSError, ValueError, KeyError) as error:
                print(f'frigate-app: live: stats not ready: {error!r}', flush=True)
            time.sleep(10)
        else:
            print(f'frigate-app: live: no camera delivered frames: {processing}', flush=True)
            return
        # 3. go2rtc restreams (live view): producers must be online for the seeded streams.
        try:
            with urllib.request.urlopen('http://127.0.0.1:1984/api/streams', timeout=5) as response:
                streams = json.load(response)
            live = [name for name, s in streams.items() if s and any(p.get('medias') for p in (s.get('producers') or []))]
            print(f'frigate-app: live: go2rtc streams: {len(streams)} configured, producers online for: {" ".join(sorted(live)) or "none"}', flush=True)
        except (OSError, ValueError) as error:
            print(f'frigate-app: live: go2rtc API failed: {error!r}', flush=True)
        # 4. Snapshots: a JPEG frame per flowing camera through the API.
        for c in flowing:
            try:
                frame = api(f'/{c}/latest.jpg', 10)
                jpeg = 'OK' if frame[:2] == b'\xff\xd8' else 'NOT JPEG'
                print(f'frigate-app: live: {c}: latest.jpg {len(frame)} bytes {jpeg}', flush=True)
            except OSError as error:
                print(f'frigate-app: live: {c}: latest.jpg failed: {error!r}', flush=True)
        # 5. nginx fronts the API and the web UI on the workload's address.
        try:
            with urllib.request.urlopen('http://127.0.0.1:5000/api/version', timeout=5) as response:
                print(f'frigate-app: live: nginx proxies the API: {response.read().decode().strip()}', flush=True)
            with urllib.request.urlopen('http://127.0.0.1:5000/', timeout=5) as response:
                page = response.read()
                print(f'frigate-app: live: web UI index {len(page)} bytes {"OK" if b"<html" in page.lower() else "NOT HTML"}', flush=True)
        except OSError as error:
            print(f'frigate-app: live: nginx failed: {error!r}', flush=True)
        # 6. Recordings: segments land in /media/frigate/recordings and the API lists them.
        deadline = time.monotonic() + 600
        recorded = []
        while time.monotonic() < deadline and not recorded:
            time.sleep(15)
            for c in flowing:
                try:
                    summary = api_json(f'/{c}/recordings/summary', 10)
                    if summary:
                        recorded.append(c)
                except (OSError, ValueError):
                    pass
        files = []
        for root, _dirs, names in os.walk('/media/frigate/recordings'):
            files += [os.path.join(root, n) for n in names if n.endswith('.mp4')]
        print(f'frigate-app: live: recordings in the API for: {" ".join(recorded) or "none"}; {len(files)} segment file(s) on the store', flush=True)
        if files:
            sample = files[0]
            print(f'frigate-app: live: sample segment {sample} {os.path.getsize(sample)} bytes', flush=True)
        # 7. Review the recording via the API's VOD/export path: list segments for the last hour.
        now = time.time()
        for c in recorded[:1]:
            try:
                segments = api_json(f'/{c}/recordings?after={now - 3600}&before={now}', 10)
                print(f'frigate-app: live: {c}: {len(segments)} recording segment(s) in the last hour', flush=True)
            except (OSError, ValueError) as error:
                print(f'frigate-app: live: {c}: recordings query failed: {error!r}', flush=True)
        verdict = 'OK' if flowing and recorded and files else 'INCOMPLETE'
        print(f'frigate-app: live cameras, streams and recordings {verdict}', flush=True)
    threading.Thread(target=check_live, daemon=True).start()

runpy.run_path('/prism-frigate.py', run_name='__main__')
