"""GPU video decode from inside the Frigate runtime, without cameras:
`run frigate-gpu-check -B /gpu-decode.py [clip name]` (docs/frigate-gpu.md).

A recorded H.264 stream from the package host goes through frigate/prism_decode.py as a
camera's stream does: cut into access units, each decoded by the card through the
`gpu-detect` service. At the stream's own size every picture must equal FFmpeg's (the
.nv12 beside the clip); then the stream is decoded again as Frigate takes it, one picture
in four scaled to 640x480, and the time per picture is printed for both.
"""
import hashlib
import sys
import time
import urllib.request

sys.path.insert(0, '/opt/frigate/frigate')
import prism_decode

HOST = 'http://10.20.25.101/models/'
CLIP = sys.argv[1] if len(sys.argv) > 1 else 'p-high'
# The displayed size of each clip (tools: `ffprobe`), which the reference pictures have.
SIZES = {'p-baseline': (640, 480), 'p-high': (640, 480), 'b-high': (640, 480), 'long-baseline': (320, 240), 'hd-main': (1920, 1080), 'cam-garage': (2592, 1944)}


def say(text):
    print('gpu-decode: ' + text, flush=True)


def fetch(name):
    with urllib.request.urlopen(HOST + name, timeout=60) as response:
        return response.read()


def units_of(stream):
    units, cut = [], prism_decode.Units()
    # In pieces of an odd size, as a pipe delivers them.
    for at in range(0, len(stream), 4093):
        units += cut.feed(stream[at:at + 4093])
    return units + cut.rest()


def run(units, width, height, every):
    decoder = prism_decode.Decoder(width, height)
    pictures, taken, slowest, started = [], 0.0, 0.0, time.perf_counter()
    for index, unit in enumerate(units):
        t0 = time.perf_counter()
        result = decoder.decode(unit, index % every == 0)
        took = (time.perf_counter() - t0) * 1000
        if result < 0:
            raise SystemExit(f'gpu-decode: unit {index}: error {-result}')
        if result == 2:
            pictures.append((index, bytes(decoder.picture)))
            if index:
                taken += took
                slowest = max(slowest, took)
    decoder.close()
    total = (time.perf_counter() - started) * 1000
    return pictures, taken / max(len(pictures) - 1, 1), slowest, total


def nv12(picture, width, height):
    """A planar picture as FFmpeg's NV12 reference has it."""
    y, c = width * height, width * height // 4
    chroma = bytearray(2 * c)
    chroma[0::2] = picture[y:y + c]
    chroma[1::2] = picture[y + c:]
    return picture[:y] + bytes(chroma)


def main():
    width, height = SIZES[CLIP]
    stream = fetch(CLIP + '.h264')
    reference = fetch(CLIP + '.nv12')
    units = units_of(stream)
    say(f'{CLIP}: {len(stream)} bytes, {len(units)} access units, {width}x{height}')
    size = width * height * 3 // 2
    wanted = {hashlib.sha256(reference[at:at + size]).digest() for at in range(0, len(reference) - size + 1, size)}
    pictures, each, slowest, total = run(units, width, height, 1)
    # FFmpeg's pictures are in display order: with B pictures ours are found among them.
    compared = pictures[:len(wanted)] if len(wanted) < len(pictures) else pictures
    wrong = [index for index, picture in compared if hashlib.sha256(nv12(picture, width, height)).digest() not in wanted]
    say(f'{len(pictures)} pictures at {width}x{height}: {each:.2f} ms each (slowest {slowest:.2f}), {total:.0f} ms in all')
    say(f'against FFmpeg: {len(compared) - len(wrong)} of {len(compared)} identical' + (f'; different: {wrong[:8]}' if wrong else ''))
    pictures, each, slowest, total = run(units, 640, 480, 4)
    say(f'as Frigate takes them: {len(pictures)} of {len(units)} at 640x480: {each:.2f} ms each (slowest {slowest:.2f}), {total:.0f} ms in all')
    ok = not wrong and len(compared) > 0 and len(pictures) == (len(units) + 3) // 4
    say('PASS' if ok else 'FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
