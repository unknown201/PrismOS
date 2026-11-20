"""A camera's detect frames decoded on the node's GPU (docs/frigate-gpu.md, GPU video decode).

Frigate starts this in place of the FFmpeg that decodes a camera's detect stream:

    python3 prism_decode.py <width> <height> <fps> -- <the FFmpeg command>

FFmpeg still reads the camera, but only copies the H.264 stream out; each picture is
decoded and scaled by the card's video decoder through the `gpu-detect` service, and the
frames Frigate asked for go to standard output as that FFmpeg would have written them
(yuv420p, <width> x <height>, <fps> a second). Where that cannot be (no grant, no GPU, a
stream that is not H.264, a stream the decoder refuses), the FFmpeg command runs as it was
given.

With `--recorder <camera>` before the `--`, the pictures come from the native recorder
instead: it reads the camera's detect stream itself, has the card decode it, and leaves
each picture Frigate wants under the camera's name (docs/frigate-gpu.md, "the recorder
feeds the decoder"). No FFmpeg runs then. When no picture arrives the stream is read as
described above.

`python3 prism_decode.py --file <width> <height> <every> <h264 file>` decodes a recorded
stream to standard output, one picture in <every>: the check in tools/fixtures uses it.
"""
import ctypes
import errno
import os
import signal
import subprocess
import sys
import time

SYSCALL = 0x50524701
DECODE_OPEN = 2
DECODE = 3
DECODE_CLOSE = 4
PICTURE_GET = 5
# Frigate takes a camera for dead after 20 s without a frame: the recorder's pictures are
# given this long to start, and to come back, before FFmpeg reads the stream instead.
RECORDER_WAIT = 12.0
MAX_UNIT = 8 << 20
START = b'\x00\x00\x01'


def log(message):
    sys.stderr.write(f'prism_decode: {message}\n')
    sys.stderr.flush()


class Unavailable(RuntimeError):
    pass


class Decoder:
    """One stream on the card's decoder: access units in, pictures out."""

    def __init__(self, width, height):
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        self._libc = libc
        self.width, self.height = width, height
        self.picture = ctypes.create_string_buffer(width * height * 3 // 2)
        self.session = self._call(DECODE_OPEN)
        if self.session <= 0:
            reason = {
                errno.EACCES: 'this workload has no `gpu-detect` grant',
                errno.ENODEV: 'the node has no GPU',
                errno.ENOSYS: 'this system has no video decode service',
            }.get(-self.session, os.strerror(-self.session))
            raise Unavailable(reason)

    def _call(self, operation, *args):
        result = self._libc.syscall(ctypes.c_long(SYSCALL), ctypes.c_long(operation), *(ctypes.c_void_p(a) for a in args))
        return -ctypes.get_errno() if result < 0 else result

    def decode(self, unit, wanted):
        """0: no picture yet; 1: decoded; 2: decoded and in `self.picture`; negative: errno."""
        data = (ctypes.c_char * len(unit)).from_buffer(unit)
        picture = ctypes.addressof(self.picture) if wanted else 0
        return self._call(DECODE, self.session, ctypes.addressof(data), len(unit), picture, self.width << 16 | self.height)

    def close(self):
        self._call(DECODE_CLOSE, self.session)


class Units:
    """An Annex B stream as it arrives, cut into access units: a unit ends where a slice
    that starts a picture, or anything that is not a slice, follows a slice."""

    def __init__(self):
        self.buffer = bytearray()
        self.unit = bytearray()
        self.has_slice = False
        self.searched = 0

    def feed(self, data):
        """The units `data` completes."""
        self.buffer += data
        done = []
        while True:
            # A NAL unit is known to end where the next start code is; of the one after it
            # the first two bytes say whether it belongs to the same picture.
            start = self.buffer.find(START, 0)
            if start < 0:
                del self.buffer[:max(len(self.buffer) - 2, 0)]
                self.searched = 0
                return done
            following = self.buffer.find(START, max(start + 3, self.searched))
            if following < 0 or following + 5 > len(self.buffer):
                self.searched = max(len(self.buffer) - 2, start + 3) if following < 0 else following
                if len(self.buffer) > 2 * MAX_UNIT:
                    raise ValueError('a NAL unit larger than any picture')
                return done
            nal = self.buffer[start:following]
            while nal and nal[-1] == 0:
                nal.pop()  # the zero bytes of a four-byte start code that follows
            del self.buffer[:following]
            self.searched = 0
            self._add(nal)
            head = self.buffer[3:5]
            kind = head[0] & 31
            slice_ = kind in (1, 5)
            if self.has_slice and (not slice_ or head[1] & 0x80):
                done.append(self.unit)
                self.unit, self.has_slice = bytearray(), False

    def _add(self, nal):
        self.unit += nal
        self.has_slice |= (nal[3] & 31) in (1, 5)

    def rest(self):
        """What is left when the stream ends: its last unit."""
        start = self.buffer.find(START)
        if start >= 0 and len(self.buffer) > start + 4:
            self._add(self.buffer[start:])
        self.buffer = bytearray()
        unit, self.unit = self.unit, bytearray()
        return [unit] if self.has_slice else []


def write_all(descriptor, data):
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view):]


def from_file(width, height, every, path):
    decoder = Decoder(width, height)
    units, count, written = Units(), 0, 0
    with open(path, 'rb') as stream:
        while True:
            data = stream.read(1 << 16)
            for unit in units.feed(data) if data else units.rest():
                result = decoder.decode(unit, count % every == 0)
                if result < 0:
                    raise SystemExit(f'prism_decode: unit {count}: {os.strerror(-result)}')
                count += result > 0
                if result == 2:
                    write_all(1, decoder.picture)
                    written += 1
            if not data:
                break
    decoder.close()
    log(f'{count} pictures decoded, {written} written at {width}x{height}')


def copy_command(command):
    """The FFmpeg command that reads the same input and writes its video stream as it is."""
    at = command.index('-i')
    before = command[:at]
    # Not with the time of arrival as each packet's time: packets that arrive together
    # then carry one time, the muxer refuses all but the first ("non monotonically
    # increasing dts") and the stream that comes out has holes no decoder can use (the
    # porch camera, 2026-11-15). The camera's own times are in order.
    if '-use_wallclock_as_timestamps' in before:
        drop = before.index('-use_wallclock_as_timestamps')
        before = before[:drop] + before[drop + 2:]
    return before + command[at:at + 2] + ['-an', '-c:v', 'copy', '-bsf:v', 'h264_mp4toannexb', '-f', 'h264', 'pipe:1']


def camera(width, height, fps, command):
    def as_given(why):
        log(f'{why}; decoding with FFmpeg')
        os.execv(command[0], command)

    try:
        decoder = Decoder(width, height)
    except Unavailable as reason:
        as_given(f'GPU video decode is unavailable ({reason})')
    reader = subprocess.Popen(copy_command(command), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)

    def stop(_signum, _frame):
        reader.terminate()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    units, written, refused, due = Units(), 0, 0, time.monotonic()
    descriptor = reader.stdout.fileno()
    while True:
        try:
            data = os.read(descriptor, 1 << 18)
        except InterruptedError:
            continue
        if not data:
            break
        for unit in units.feed(data):
            now = time.monotonic()
            wanted = now >= due
            result = decoder.decode(unit, wanted)
            if result < 0:
                refused += 1
                # A stream the decoder cannot take (an interlaced one, say) is refused at
                # every picture: FFmpeg decodes it. An error now and then (a damaged
                # picture) is not that: the stream goes on at its next key picture.
                if written == 0 and refused >= 3:
                    reader.kill()
                    reader.wait()
                    decoder.close()
                    as_given(f'the decoder refuses this stream ({os.strerror(-result)})')
                log(f'a picture was not decoded ({os.strerror(-result)})')
            elif result == 2:
                try:
                    write_all(1, decoder.picture)
                except BrokenPipeError:
                    reader.kill()
                    break
                written += 1
                # The next frame is due a period after this one was; a stream that fell
                # behind does not make up for it with a burst.
                due = max(due + 1.0 / fps, now - 1.0 / fps)
    code = reader.wait()
    decoder.close()
    if written == 0 and code not in (0, -signal.SIGTERM, 255):
        # FFmpeg could not write the stream out as H.264 (the camera sends HEVC, say).
        as_given(f'no H.264 stream from the camera (FFmpeg exit {code})')
    return 0 if code in (0, -signal.SIGTERM) else 1


def from_recorder(name, width, height, fps):
    """The pictures the recorder leaves under `name`, written out as they come. Returns why
    it stopped: no picture for RECORDER_WAIT seconds, or the call failed."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    label = (ctypes.c_char * len(name)).from_buffer_copy(name)
    picture = ctypes.create_string_buffer(width * height * 3 // 2)
    sequence, written, last = 0, 0, time.monotonic()
    pause = min(0.05, 0.25 / fps)
    while True:
        result = libc.syscall(ctypes.c_long(SYSCALL), ctypes.c_long(PICTURE_GET), ctypes.c_void_p(ctypes.addressof(label)), ctypes.c_long(len(name)),
                              ctypes.c_long(sequence), ctypes.c_void_p(ctypes.addressof(picture)), ctypes.c_long(len(picture)))
        if result < 0:
            return written, os.strerror(ctypes.get_errno())
        now = time.monotonic()
        if result > 0:
            sequence, last = result, now
            try:
                write_all(1, picture)
            except BrokenPipeError:
                return written, None
            written += 1
            if written == 1:
                log(f'{name.decode()}: pictures come from the native recorder ({width}x{height})')
        elif now - last > RECORDER_WAIT:
            return written, f'no picture from the recorder for {RECORDER_WAIT:.0f} s'
        time.sleep(pause)


def main(argv):
    if argv[:1] == ['--file']:
        from_file(int(argv[1]), int(argv[2]), int(argv[3]), argv[4])
        return 0
    width, height, fps = int(argv[0]), int(argv[1]), max(float(argv[2]), 0.1)
    command = argv[argv.index('--') + 1:]
    if argv[3:4] == ['--recorder']:
        stopping = []
        signal.signal(signal.SIGTERM, lambda *_: stopping.append(1) or sys.exit(0))
        written, why = from_recorder(argv[4].encode(), width, height, fps)
        if why is None:
            return 0
        if written:
            # It worked and stopped: Frigate starts this again, and the recorder gets
            # another chance before FFmpeg does.
            log(f'{argv[4]}: {why}')
            return 1
        log(f'{argv[4]}: {why}; reading the stream with FFmpeg')
    return camera(width, height, fps, command)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
