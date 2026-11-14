"""The camera frame path, one stage at a time (tools/bench_cameras.py runs it).

Each case prints one line `camera-bench: <case> key=value ...`. Clips and (when the rootfs
has no seed) the detector's model come from the host's HTTP server (HOST), into /dev/shm.

    sys        the cost of a Linux call: getppid, a 1-byte pipe round trip, poll+recv pairs
    sockread   an RTSP-shaped reader: poll, recv(4), poll, recv(1396) from a host stream
    pipe       460,800-byte frames from one process to another through a pipe
    decode     FFmpeg decoding a clip as fast as it can (-f null)
    detect     Frigate's detect command on a clip, frames read from its pipe as Frigate does
    infer      the ONNX detector on the CPU, as Frigate configures it
    cameras    N cameras at their real rate: decode, scale, pipe, reader; CPU is the result
"""
import os
import select
import socket
import struct
import subprocess
import sys
import time
import urllib.request

HOST = os.environ.get('BENCH_HOST', 'http://10.0.2.2:18080')
FFMPEG = '/usr/lib/ffmpeg/7.0/bin/ffmpeg'
FRAME = 640 * 480 * 3 // 2


def say(case, **fields):
    print(f'camera-bench: {case} ' + ' '.join(f'{k}={v:.3f}' if isinstance(v, float) else f'{k}={v}' for k, v in fields.items()), flush=True)


def fetch(name):
    path = '/dev/shm/' + name
    if not os.path.exists(path):
        try:
            with urllib.request.urlopen(f'{HOST}/{name}', timeout=30) as response, open(path + '.part', 'wb') as out:
                while chunk := response.read(1 << 20):
                    out.write(chunk)
        except Exception as error:
            raise RuntimeError(f'fetching {HOST}/{name}: {error!r}')
        os.rename(path + '.part', path)
    return path


def cpu_seconds():
    t = os.times()
    return t.user + t.system + t.children_user + t.children_system


def case_sys(n=200000):
    start = time.perf_counter()
    for _ in range(n):
        pass
    loop = (time.perf_counter() - start) / n
    start = time.perf_counter()
    for _ in range(n):
        os.getppid()
    getppid = (time.perf_counter() - start) / n - loop
    r, w = os.pipe()
    m = n // 4
    start = time.perf_counter()
    for _ in range(m):
        os.write(w, b'x')
        os.read(r, 1)
    pipe = (time.perf_counter() - start) / m - loop
    p = select.poll()
    p.register(r, select.POLLIN)
    os.write(w, b'x')
    start = time.perf_counter()
    for _ in range(m):
        p.poll(0)
    poll = (time.perf_counter() - start) / m - loop
    start = time.perf_counter()
    for _ in range(m):
        time.monotonic()
    clock = (time.perf_counter() - start) / m - loop
    say('sys', getppid_us=getppid * 1e6, pipe_write_read_us=pipe * 1e6, poll_us=poll * 1e6, clock_us=clock * 1e6)


def case_sockread(port=15998, mib=16):
    """What FFmpeg's RTSP client does per interleaved RTP packet: wait, 4 header bytes,
    wait, the payload."""
    total = int(mib) << 20
    s = socket.create_connection(('10.0.2.2', int(port)))
    s.sendall(struct.pack('<Q', total))
    p = select.poll()
    p.register(s, select.POLLIN)
    got = packets = 0
    start = time.perf_counter()
    cpu = cpu_seconds()
    while got < total:
        if not p.poll(5000):
            print(f'camera-bench: sockread nothing for 5 s after {got} bytes', flush=True)
            break
        head = s.recv(4)
        if not head:
            print(f'camera-bench: sockread end of stream after {got} bytes', flush=True)
            break
        got += len(head)
        want = min(1396, total - got)
        while want:
            p.poll(1000)
            body = s.recv(want)
            if not body:
                break
            got += len(body)
            want -= len(body)
        packets += 1
    took = time.perf_counter() - start
    say('sockread', mib=got >> 20, packets=packets, seconds=took, us_per_packet=took / max(packets, 1) * 1e6, mib_per_s=got / took / (1 << 20), cpu_s=cpu_seconds() - cpu)


def rtsp_reader(port, total, paced):
    """Read `total` bytes the way FFmpeg's RTSP client reads interleaved RTP; returns
    (packets, bytes, longest wait for a packet in seconds)."""
    s = socket.create_connection(('10.0.2.2', int(port)))
    s.sendall(struct.pack('<Q', total | paced << 40))
    p = select.poll()
    p.register(s, select.POLLIN)
    got = packets = 0
    worst = 0.0
    last = time.perf_counter()
    while got < total:
        if not p.poll(5000):
            break
        head = s.recv(4)
        if not head:
            break
        got += len(head)
        want = min(1396, total - got)
        while want:
            p.poll(5000)
            body = s.recv(want)
            if not body:
                break
            got += len(body)
            want -= len(body)
        packets += 1
        now = time.perf_counter()
        worst = max(worst, now - last)
        last = now
    s.close()
    return packets, got, worst


def case_streams(count='5', pps='400', seconds='15', port=15998):
    """`count` camera-shaped streams at `pps` 1400-byte packets a second each (400: a
    4.5 Mbit/s main stream), each read by its own process as FFmpeg reads RTSP. The CPU
    the node spends is the profile's; here: did every packet arrive, and how late."""
    count, pps, seconds = int(count), int(pps), int(seconds)
    total = pps * seconds * 1400
    pipes = []
    start = time.perf_counter()
    for _ in range(count):
        r, w = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(r)
            packets, got, worst = rtsp_reader(port, total, pps)
            os.write(w, struct.pack('<QQd', packets, got, worst))
            os._exit(0)
        os.close(w)
        pipes.append((child, r))
    results = []
    for child, r in pipes:
        data = os.read(r, 24)
        os.waitpid(child, 0)
        results.append(struct.unpack('<QQd', data) if len(data) == 24 else (0, 0, 0.0))
    took = time.perf_counter() - start
    say('streams', count=count, pps=pps, seconds=took, packets_min=min(r[0] for r in results), expected=pps * seconds,
        mib=sum(r[1] for r in results) >> 20, worst_gap_ms=max(r[2] for r in results) * 1000, behind_s=took - seconds)


def guard_load(kind, stop_fd):
    """One process of the load the camera streams run beside in Frigate: `mixed` keeps
    linuxd's other paths busy (pipes, /proc, short sleeps, eventfd through epoll), `store`
    writes recording-sized files to the store. Runs until `stop_fd` is readable; returns
    its loop count through the exit pipe."""
    n = 0
    stop = select.poll()
    stop.register(stop_fd, select.POLLIN)
    if kind == 'mixed':
        r, w = os.pipe()
        event = os.eventfd(0, os.EFD_NONBLOCK)
        ep = select.epoll()
        ep.register(event, select.EPOLLIN)
        while not stop.poll(0):
            os.write(w, b'x' * 512)
            os.read(r, 512)
            with open('/proc/self/status', 'rb') as f:
                f.read()
            os.stat('/proc/cpuinfo')
            os.eventfd_write(event, 1)
            ep.poll(0)
            os.eventfd_read(event)
            if n % 8 == 0:
                time.sleep(0.001)
            n += 1
    else:
        directory = '/tmp/cache' if os.access('/tmp/cache', os.W_OK) else '/dev/shm'
        path = f'{directory}/guard-{os.getpid()}.bin'
        block = bytes(256 << 10)
        while not stop.poll(0):
            with open(path, 'wb') as f:
                for i in range(8):
                    f.write(block)
                    if i % 4 == 3:
                        os.fsync(f.fileno())
            n += 1
        try:
            os.unlink(path)
        except OSError:
            pass
    return n


def case_guard(count='12', pps='400', seconds='15', mixed='4', store='2'):
    """The regression guard for soak 80 (2026-11-14): camera-shaped streams read beside
    linuxd's other work. Twelve readers are more than linuxd keeps bulk frames for; the
    `mixed` and `store` processes use the same supervisor threads and heap. A build whose
    socket reads contend there falls behind or lets the other work starve: both are in
    the result line (behind_s, worst_gap_ms; loops of the load per second)."""
    stop_r, stop_w = os.pipe()
    children = []
    for kind, n in (('mixed', int(mixed)), ('store', int(store))):
        for _ in range(n):
            r, w = os.pipe()
            child = os.fork()
            if child == 0:
                os.close(r)
                os.close(stop_w)
                os.write(w, struct.pack('<Q', guard_load(kind, stop_r)))
                os._exit(0)
            os.close(w)
            children.append((kind, child, r))
    time.sleep(1)
    start = time.perf_counter()
    case_streams(count, pps, seconds)
    took = time.perf_counter() - start
    os.write(stop_w, b'x')
    loops = {'mixed': 0, 'store': 0}
    for kind, child, r in children:
        data = os.read(r, 8)
        os.waitpid(child, 0)
        loops[kind] += struct.unpack('<Q', data)[0] if len(data) == 8 else 0
    say('guard', streams=count, pps=pps, mixed_loops_per_s=loops['mixed'] / took, store_files_per_s=loops['store'] / took)


def case_pipe(frames=400):
    r, w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(r)
        frame = bytes(FRAME)
        for _ in range(int(frames)):
            view = memoryview(frame)
            while view:
                view = view[os.write(w, view):]
        os._exit(0)
    os.close(w)
    buffer = bytearray(FRAME)
    start = time.perf_counter()
    done = 0
    with os.fdopen(r, 'rb', buffering=0) as source:
        while True:
            view = memoryview(buffer)
            while view:
                n = source.readinto(view)
                if not n:
                    break
                view = view[n:]
            if view:
                break
            done += 1
    took = time.perf_counter() - start
    os.waitpid(child, 0)
    say('pipe', frames=done, seconds=took, fps=done / took, mib_per_s=done * FRAME / took / (1 << 20))


def run_ffmpeg(args, read_frames=False):
    start = time.perf_counter()
    cpu = cpu_seconds()
    process = subprocess.Popen([FFMPEG, '-hide_banner', '-loglevel', 'fatal', '-nostats', '-nostdin'] + args,
                               stdout=subprocess.PIPE if read_frames else subprocess.DEVNULL, bufsize=FRAME if read_frames else -1)
    frames = 0
    if read_frames:
        # Frigate's capture thread: frame_size bytes at a time from the pipe.
        buffer = bytearray(FRAME)
        while process.stdout.readinto(buffer) == FRAME:
            frames += 1
    code = process.wait()
    return frames, time.perf_counter() - start, cpu_seconds() - cpu, code


def case_decode(clip='porch_sub.mkv', threads='0', loops='4'):
    path = fetch(clip)
    packets = int(os.environ.get('BENCH_FRAMES', '0'))
    _, took, cpu, code = run_ffmpeg(['-threads', threads, '-stream_loop', loops, '-i', path, '-an', '-f', 'null', '-'])
    say('decode', clip=clip, threads=threads, loops=int(loops) + 1, seconds=took, cpu_s=cpu, exit=code)


def case_scaled(clip='porch_sub.mkv', loops='4', pipe='0'):
    """Every frame decoded and scaled to the detect size; pipe=1 also sends each one through
    a pipe to this process (Frigate's capture path) instead of discarding it in FFmpeg.
    The difference between the two is what moving frames through linuxd costs."""
    path = fetch(clip)
    out = ['-f', 'rawvideo', '-pix_fmt', 'yuv420p', 'pipe:'] if pipe == '1' else ['-pix_fmt', 'yuv420p', '-f', 'null', '-']
    frames, took, cpu, code = run_ffmpeg(['-threads', '2', '-stream_loop', loops, '-i', path, '-an', '-vf', 'scale=640:480', '-threads', '2'] + out,
                                         read_frames=pipe == '1')
    say('scaled', clip=clip, pipe=int(pipe), frames=frames, seconds=took, cpu_s=cpu, fps=frames / took if frames else 0, exit=code)


def detect_args(path, fps, realtime=False, loops='4'):
    # frigate/ffmpeg_presets.py and config/camera/ffmpeg.py for a detect role without hwaccel.
    pre = ['-re'] if realtime else []
    return ['-threads', '2'] + pre + ['-stream_loop', loops, '-i', path, '-an', '-r', str(fps), '-vf', f'fps={fps},scale=640:480',
                                       '-threads', '2', '-f', 'rawvideo', '-pix_fmt', 'yuv420p', 'pipe:']


def case_detect(clip='porch_sub.mkv', fps='5', loops='4'):
    path = fetch(clip)
    frames, took, cpu, code = run_ffmpeg(detect_args(path, fps, loops=loops), read_frames=True)
    say('detect', clip=clip, fps=fps, frames=frames, seconds=took, out_fps=frames / took, cpu_s=cpu, cpu_ms_per_frame=cpu / max(frames, 1) * 1000, exit=code)


def case_infer(runs='40', threads='0'):
    import numpy
    import onnxruntime
    model = '/opt/prism/seed/config/model_cache/yolov9-s-320.onnx'
    if not os.path.exists(model):
        model = fetch('yolov9-s-320.onnx')
    options = onnxruntime.SessionOptions()
    if int(threads):
        options.intra_op_num_threads = int(threads)
    start = time.perf_counter()
    session = onnxruntime.InferenceSession(model, sess_options=options, providers=['CPUExecutionProvider'])
    load = time.perf_counter() - start
    name = session.get_inputs()[0].name
    tensor = numpy.random.default_rng(1).random((1, 3, 320, 320), dtype=numpy.float32)
    for _ in range(3):
        session.run(None, {name: tensor})
    cpu = cpu_seconds()
    start = time.perf_counter()
    for _ in range(int(runs)):
        session.run(None, {name: tensor})
    took = time.perf_counter() - start
    say('infer', threads=threads, runs=runs, load_s=load, ms_per_inference=took / int(runs) * 1000, cpu_ms_per_inference=(cpu_seconds() - cpu) / int(runs) * 1000)


def case_cpuinfo():
    """What a program learns about the machine's CPUs (thread pools size themselves by it)."""
    def read(path):
        try:
            with open(path) as f:
                return f.read().strip().replace(chr(10), '|')[:80]
        except OSError as error:
            return f'<{error.strerror}>'
    with open('/proc/cpuinfo') as f:
        text = f.read()
    processors = text.count('processor')
    keys = sorted({line.split(':')[0].strip() for line in text.splitlines() if ':' in line})
    say('cpuinfo', cpu_count=os.cpu_count(), affinity=len(os.sched_getaffinity(0)), proc_cpuinfo_processors=processors)
    print('camera-bench: cpuinfo keys ' + ','.join(keys), flush=True)
    for name in ('possible', 'present', 'online', 'kernel_max', 'cpu0/topology/core_id', 'cpu1/topology/core_id', 'cpu0/topology/physical_package_id',
                 'cpu1/topology/physical_package_id', 'cpu0/topology/thread_siblings_list', 'cpu1/topology/thread_siblings_list',
                 'cpu0/topology/core_siblings_list', 'cpu0/topology/core_cpus_list', 'cpu0/cache/index0/shared_cpu_list', 'cpu0/cpufreq/cpuinfo_max_freq'):
        print(f'camera-bench: cpuinfo /sys/devices/system/cpu/{name} = {read("/sys/devices/system/cpu/" + name)}', flush=True)
    import onnxruntime
    model = '/opt/prism/seed/config/model_cache/yolov9-s-320.onnx'
    if not os.path.exists(model):
        model = fetch('yolov9-s-320.onnx')
    before = read('/proc/self/status')
    session = onnxruntime.InferenceSession(model, providers=['CPUExecutionProvider'])
    with open('/proc/self/status') as f:
        threads = next((line.split()[1] for line in f if line.startswith('Threads')), '?')
    print(f'camera-bench: cpuinfo threads with a default ONNX session = {threads}', flush=True)


def case_cameras(count='5', fps='5', seconds='20', clip='porch_sub.mkv'):
    """`count` cameras at the clip's real rate for `seconds`: each an FFmpeg with Frigate's
    detect command and a reader thread taking its frames. The frames each reader got and
    the CPU the whole thing used say what a camera costs at this rate."""
    import threading
    path = fetch(clip)
    seconds = float(seconds)
    counts = [0] * int(count)
    late = [0.0] * int(count)
    processes = []

    def reader(i, process):
        buffer = bytearray(FRAME)
        last = time.perf_counter()
        while process.stdout.readinto(buffer) == FRAME:
            now = time.perf_counter()
            late[i] = max(late[i], now - last)
            last = now
            counts[i] += 1

    cpu = cpu_seconds()
    start = time.perf_counter()
    for i in range(int(count)):
        process = subprocess.Popen([FFMPEG, '-hide_banner', '-loglevel', 'error', '-nostats', '-nostdin'] + detect_args(path, fps, realtime=True, loops='-1'),
                                   stdout=subprocess.PIPE, bufsize=FRAME)
        processes.append(process)
        threading.Thread(target=reader, args=(i, process), daemon=True).start()
    time.sleep(seconds)
    took = time.perf_counter() - start
    for process in processes:
        process.kill()
    for process in processes:
        process.wait()
    used = cpu_seconds() - cpu
    say('cameras', count=count, fps=fps, clip=clip, seconds=took, frames_min=min(counts), frames_max=max(counts),
        got_fps=sum(counts) / took / int(count), worst_gap_ms=max(late) * 1000, cpu_s=used, cpus_busy=used / took)


if __name__ == '__main__':
    # The case and its arguments come from the host (procd cuts a long command line short).
    if len(sys.argv) < 2:
        with urllib.request.urlopen(HOST + '/case', timeout=30) as response:
            sys.argv += response.read().decode().split()
    case = sys.argv[1] if len(sys.argv) > 1 else 'sys'
    # Downloads and imports first, so that the profile started at `ready` is the case's own.
    if case in ('decode', 'detect', 'cameras', 'scaled'):
        fetch(next((a for a in sys.argv[2:] if a.endswith('.mkv')), 'porch_sub.mkv'))
    print(f'camera-bench: {case} ready', flush=True)
    time.sleep(1.5)
    globals()['case_' + case](*sys.argv[2:])
    print(f'camera-bench: {case} done', flush=True)
