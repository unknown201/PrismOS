"""A camera for tests: serves recorded clips over RTSP with Digest authentication and
interleaved RTP, paced like the camera that made them.

    python tools/fixtures/fake-camera.py [--port 8554] [--fps 20] [--user admin] [--password secret] [clip.mkv ...]

`rtsp://admin:secret@host:8554/<clip name without extension>` plays that clip from its first
picture, looping, for as long as the client stays; with `?audio=1` after the name the
camera also sends AAC (a tone, 16 kHz mono) as a second track. Each connection starts at the clip's
beginning, so two recorders see the same pictures. Needs ffmpeg and ffprobe (to turn a
clip into its pictures once, at start). Clips default to out/camera-bench/*.mkv.
"""
import argparse
import hashlib
import os
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MTU = 1400


def pictures(clip):
    """(codec, [access unit as a list of NAL units]) of a clip."""
    probe = subprocess.run(['ffprobe', '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream=codec_name', '-of', 'csv=p=0', str(clip)],
                           capture_output=True, text=True, check=True).stdout.strip().strip(',')
    codec = 'H265' if probe == 'hevc' else 'H264'
    bsf, fmt = ('hevc_mp4toannexb', 'hevc') if codec == 'H265' else ('h264_mp4toannexb', 'h264')
    with tempfile.TemporaryDirectory() as work:
        raw = os.path.join(work, 'raw.bin')
        subprocess.run(['ffmpeg', '-v', 'error', '-y', '-i', str(clip), '-c', 'copy', '-bsf:v', bsf, '-f', fmt, raw], check=True)
        sizes = subprocess.run(['ffprobe', '-v', 'error', '-f', fmt, '-show_entries', 'packet=size', '-of', 'csv=p=0', raw],
                               capture_output=True, text=True, check=True).stdout.split()
        data = Path(raw).read_bytes()
    units, at = [], 0
    for size in (int(s.strip(',')) for s in sizes if s.strip(',')):
        chunk, at = data[at:at + size], at + size
        nals, i, starts = [], 0, []
        while i + 3 <= len(chunk):
            if chunk[i:i + 3] == b'\x00\x00\x01':
                starts.append(i + 3)
                i += 3
            else:
                i += 1
        for k, s in enumerate(starts):
            end = starts[k + 1] - 3 if k + 1 < len(starts) else len(chunk)
            while end > s and chunk[end - 1] == 0:
                end -= 1
            nals.append(chunk[s:end])
        units.append(nals)
    return codec, units


AUDIO_RATE = 16000


def tone():
    """Ten seconds of a tone as AAC frames (ADTS headers removed)."""
    with tempfile.TemporaryDirectory() as work:
        path = os.path.join(work, 'tone.aac')
        subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'lavfi', '-i', f'sine=frequency=440:sample_rate={AUDIO_RATE}', '-t', '10',
                        '-ac', '1', '-c:a', 'aac', '-b:a', '32k', '-f', 'adts', path], check=True)
        data = Path(path).read_bytes()
    frames, at = [], 0
    while at + 7 <= len(data) and data[at] == 0xff and data[at + 1] & 0xf0 == 0xf0:
        size = (data[at + 3] & 3) << 11 | data[at + 4] << 3 | data[at + 5] >> 5
        header = 7 if data[at + 1] & 1 else 9
        frames.append(data[at + header:at + size])
        at += size
    assert len(frames) > 100, len(frames)
    return frames


def payloads(codec, nal):
    """A NAL unit as RTP payloads: whole, or in fragments."""
    if len(nal) <= MTU:
        return [nal]
    out = []
    if codec == 'H264':
        body = nal[1:]
        parts = [body[i:i + MTU - 2] for i in range(0, len(body), MTU - 2)]
        for i, part in enumerate(parts):
            flags = 0x80 if i == 0 else 0x40 if i == len(parts) - 1 else 0
            out.append(bytes([nal[0] & 0xe0 | 28, flags | nal[0] & 0x1f]) + part)
    else:
        body = nal[2:]
        parts = [body[i:i + MTU - 3] for i in range(0, len(body), MTU - 3)]
        for i, part in enumerate(parts):
            flags = 0x80 if i == 0 else 0x40 if i == len(parts) - 1 else 0
            out.append(bytes([nal[0] & 0x81 | 49 << 1, nal[1], flags | nal[0] >> 1 & 0x3f]) + part)
    return out


class Camera(socketserver.BaseRequestHandler):
    def reply(self, status, cseq, headers=(), body=b''):
        text = f'RTSP/1.0 {status}\r\nCSeq: {cseq}\r\n' + ''.join(f'{n}: {v}\r\n' for n, v in headers)
        if body:
            text += f'Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n'
        self.request.sendall(text.encode() + b'\r\n' + body)

    def authorized(self, method, headers):
        o = self.server.options
        line = headers.get('authorization', '')
        if not line.lower().startswith('digest '):
            return False
        fields = dict((k.strip(), v.strip().strip('"')) for k, v in (p.split('=', 1) for p in line[7:].split(',') if '=' in p))
        md5 = lambda t: hashlib.md5(t.encode()).hexdigest()
        want = md5(f"{md5(f'{o.user}:fake-camera:{o.password}')}:{self.server.nonce}:{md5(method + ':' + fields.get('uri', ''))}")
        return fields.get('username') == o.user and fields.get('response') == want

    def handle(self):
        sock = self.request
        buffer, playing, clip, audio = b'', None, None, None
        stop = threading.Event()
        try:
            while True:
                while b'\r\n\r\n' not in buffer:
                    more = sock.recv(4096)
                    if not more:
                        return
                    buffer += more
                head, buffer = buffer.split(b'\r\n\r\n', 1)
                lines = head.decode(errors='replace').split('\r\n')
                method, url = lines[0].split()[:2]
                headers = {n.strip().lower(): v.strip() for n, v in (l.split(':', 1) for l in lines[1:] if ':' in l)}
                cseq = headers.get('cseq', '0')
                if method != 'OPTIONS' and not self.authorized(method, headers):
                    self.reply('401 Unauthorized', cseq, [('WWW-Authenticate', f'Digest realm="fake-camera", nonce="{self.server.nonce}"')])
                    continue
                if method == 'OPTIONS':
                    self.reply('200 OK', cseq, [('Public', 'OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN')])
                elif method == 'DESCRIBE':
                    name = url.rstrip('/').rsplit('/', 1)[-1].split('?')[0]
                    clip = self.server.clips.get(name)
                    if clip is None:
                        print(f'fake-camera: no stream {name!r} (it serves {sorted(self.server.clips)})', flush=True)
                        self.reply('404 Not Found', cseq)
                        continue
                    sdp = f'v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=fake\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 {clip[0]}/90000\r\na=control:track1\r\n'
                    if 'audio=1' in url:
                        with self.server.lock:
                            self.server.tone = self.server.tone or tone()
                        sdp += (f'm=audio 0 RTP/AVP 97\r\na=rtpmap:97 MPEG4-GENERIC/{AUDIO_RATE}/1\r\n'
                                'a=fmtp:97 streamtype=5;profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3;config=1408\r\na=control:track2\r\n')
                    self.reply('200 OK', cseq, [('Content-Base', url.rstrip('/') + '/')], sdp.encode())
                elif method == 'SETUP':
                    second = url.rstrip('/').endswith('track2')
                    if second:
                        audio = self.server.tone
                    channels = '2-3' if second else '0-1'
                    self.reply('200 OK', cseq, [('Transport', f'RTP/AVP/TCP;unicast;interleaved={channels}'), ('Session', '12345678;timeout=20')])
                elif method == 'PLAY':
                    self.reply('200 OK', cseq, [('Session', '12345678')])
                    if playing is None and clip is not None:
                        playing = threading.Thread(target=self.play, args=(clip, stop, audio), daemon=True)
                        playing.start()
                elif method == 'TEARDOWN':
                    self.reply('200 OK', cseq)
                    return
                else:
                    self.reply('200 OK', cseq)
        except OSError:
            pass
        finally:
            stop.set()

    def play(self, clip, stop, audio=None):
        codec, units = clip
        fps = self.server.options.fps
        sequence, started, n = 0, time.monotonic(), 0
        sent = 0  # audio frames
        try:
            while not stop.is_set():
                timestamp = (90000 * n // fps) & 0xffffffff
                packets = [p for nal in units[n % len(units)] for p in payloads(codec, nal)]
                out = bytearray()
                for i, payload in enumerate(packets):
                    sequence = (sequence + 1) & 0xffff
                    rtp = struct.pack('>BBHII', 0x80, 96 | (0x80 if i == len(packets) - 1 else 0), sequence, timestamp, 0x1234) + payload
                    out += b'$\x00' + struct.pack('>H', len(rtp)) + rtp
                # The sound due by this picture's time, a frame per packet.
                while audio and sent * 1024 * fps <= n * AUDIO_RATE:
                    frame = audio[sent % len(audio)]
                    rtp = struct.pack('>BBHII', 0x80, 0x80 | 97, sent & 0xffff, (sent * 1024) & 0xffffffff, 0x5678) + struct.pack('>HH', 16, len(frame) << 3) + frame
                    out += b'$\x02' + struct.pack('>H', len(rtp)) + rtp
                    sent += 1
                self.request.sendall(out)
                n += 1
                delay = started + n / fps - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(options, clips):
    server = Server((options.bind, options.port), Camera)
    server.options, server.clips, server.nonce = options, clips, hashlib.md5(os.urandom(8)).hexdigest()
    server.tone, server.lock = None, threading.Lock()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8554)
    parser.add_argument('--fps', type=int, default=20)
    parser.add_argument('--user', default='admin')
    parser.add_argument('--password', default='secret')
    parser.add_argument('clips', nargs='*')
    options = parser.parse_args()
    paths = [Path(c) for c in options.clips] or sorted((ROOT / 'out/camera-bench').glob('*.mkv'))
    clips = {p.stem: pictures(p) for p in paths}
    for name, (codec, units) in clips.items():
        print(f'fake-camera: rtsp://{options.user}:{options.password}@{options.bind}:{options.port}/{name} ({codec}, {len(units)} pictures)', flush=True)
    serve(options, clips)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
