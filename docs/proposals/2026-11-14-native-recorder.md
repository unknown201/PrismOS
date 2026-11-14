# A native recorder for Frigate's cameras

Status: proposal, revision 1, 2026-11-14. Stage R0 (`crates/prism-rec`) is implemented; the rest is not. Written against
master 8204e60 and upstream Frigate v0.16.2. Josh asked for it on 2026-11-14 ("design and
build the native recorder, perf test it and land it").

## 1. Why

On equal hardware (2026-11-14: the i9-9900KF host, 16 vCPUs, five cameras, the same
configuration) Frigate in Docker used 0.3-0.4 of one core and PrismOS 2.7 cores, 1.6 of them
in linuxd. Recording is the largest part of that which does no computing at all. For each
camera Frigate keeps one FFmpeg that copies the main stream into 10-second MP4 files, and
then, for every one of those files:

| Step (upstream) | What it costs here |
| --- | --- |
| FFmpeg reads the RTSP stream: poll, 4 bytes, poll, the packet | most of the node's socket calls (the main streams are 3-8 Mbit/s; 1.4 million polls and receives a minute in soak 81) |
| FFmpeg writes the segment to `/tmp/cache` | a second copy of every recorded byte, in memory since 5033a8f |
| The maintainer asks every FFmpeg process for its open files (psutil) to see which segments are finished | `/proc` rebuilds, every 5 s |
| `ffprobe` on the segment for its duration | an exec per segment: a fork of Frigate's large Python process and a program start (execve averaged 0.7 s on VM 135) |
| `ffmpeg -c copy -movflags +faststart` into `/media/frigate/recordings/...` | a second exec per segment, and the third time the bytes are written |
| a row in the `recordings` table | stays as it is |

Five cameras make one segment every two seconds: one exec a second, for ever, to move bytes
that were complete when they left the camera.

## 2. What it is

`recorderd`, a native program (Rust on prism-rt, no linuxd): for each camera it holds the
RTSP session of the main stream, and writes finished, playable MP4 segments straight to
the store. Frigate keeps everything that is a decision: whether a segment is kept
(retention mode, review items), its row in the database, clean-up, the API and the UI.

```
camera --RTSP/TCP--> recorderd --one write--> /media/frigate/spool/<camera>@<start>.mp4
                                                   |  rename (no bytes move)
Frigate's maintainer: duration from the file, keep or drop, row in the database
                                                   v
                              /media/frigate/recordings/YYYY-MM-DD/HH/<camera>/MM.SS.mp4
```

Per segment: no exec, no `/proc` scan, the bytes written once.

## 3. The parts

### 3.1 RTSP and RTP (in `recorderd`)

- RTSP 1.0 over TCP with interleaved RTP (what FFmpeg's `preset-rtsp-generic` uses here):
  OPTIONS, DESCRIBE, SETUP of the video track, PLAY, a keep-alive (OPTIONS or
  GET_PARAMETER, as the camera's `Session` timeout asks), TEARDOWN. Basic and Digest (MD5)
  authentication; both camera makes use Digest.
- H.264 (RFC 6184: single NAL units, STAP-A, FU-A) and H.265 (RFC 7798: single, AP, FU).
  The porch camera's main stream is HEVC, the others H.264. Parameter sets come from the
  SDP (`sprop-parameter-sets`, `sprop-vps/sps/pps`) and from the stream.
- It reads through netd's client calls with one bulk receive per wake-up
  (`TCP_RECV_FRAME` with the readiness word, as linuxd does since 2dd1cdf), woken by the
  connection's notification: a camera costs netd calls per burst of packets, not per packet.
- A connection that ends, stalls for 10 s or answers an error is re-made with a backoff
  (1 s doubling to 30 s); the segment in progress is closed at the last complete frame.

### 3.2 Segments (in `recorderd`)

- A segment starts at a key frame and ends before the first key frame at or after 10 s
  (FFmpeg's `-f segment -segment_time 10`); a stream with no key frame for 30 s is cut
  anyway and the camera reported.
- The file is plain MP4 with the index first (`ftyp`, `moov`, `mdat`: what `+faststart`
  produces), one video track, `avc1`/`avcC` or `hvc1`/`hvcC`, sample times from the RTP
  timestamps (90 kHz), the first sample at 0 (`-reset_timestamps 1`). The whole segment is
  assembled in memory (a main stream's 10 s is 4-10 MiB; the budget is 24 MiB per camera,
  beyond which the segment is cut) and written with one store write, then renamed from
  `<name>.part` to `<name>.mp4`: a file named `.mp4` is complete.
- Names are Frigate's cache names, `<camera>@<YYYYmmddHHMMSS+0000>.mp4`, in
  `/media/frigate/spool/`, on the same store mount as the recordings so that keeping a
  segment is a rename.
- The spool is bounded by the recorder: once a minute it deletes all but a camera's newest
  30 files (five minutes). Frigate's cleanup knows only the segments it took, so a Frigate
  that stopped taking them would otherwise let the spool fill the workload's quota.
- Audio: AAC is copied when the camera sends it (`MPEG4-GENERIC`, mode AAC-hbr: a second
  `mp4a` track, frames taken from the packets as they are; Josh's choice). Nothing is
  transcoded, so a camera with another audio codec, or none, is recorded with pictures
  only. Of the house cameras, door and deck send AAC-LC at 8 kHz mono, doorbell and porch
  at 16 kHz mono, garage sends no audio. Sound and pictures are matched by arrival (the
  frames that came while a segment's pictures did are its sound), not by the cameras'
  sender reports.

### 3.3 Frigate's side (three small changes, shipped as an overlay)

`tools/build_frigate_runtime.py` already places PrismOS files over upstream's
(`prism_gpu.py`, the detector plugin). The recorder adds a patched
`frigate/record/maintainer.py` and one hook in the camera's FFmpeg command builder, both
active only when the launcher sets `PRISM_RECORDER=1`:

1. **No record FFmpeg.** Inputs whose only role is `record` start no process; an input
   that carries `record` beside `detect` loses its record output. The configuration file
   and its validation are untouched (the `record` role stays assigned, the UI shows what
   the operator wrote).
2. **Segments come from the spool.** The maintainer lists `/media/frigate/spool/*.mp4`
   instead of asking processes for their open files; the duration is read from the
   segment's own `mvhd` (a few lines of Python on the first kilobytes, since the index is
   first) instead of an `ffprobe` exec.
3. **Keeping is a rename.** `os.rename(spool, recordings/...)` replaces the remux. Dropped
   segments are unlinked as today.

Everything else in the maintainer (retention, review overlap, motion and object counts
for the row, the batch insert) runs unchanged. With `PRISM_RECORDER` unset the overlay
behaves as upstream, so the same rootfs runs either way.

### 3.4 Configuration and authority

- `recorderd` is a second component of the Frigate program's manifest, so it runs as the
  workload's own service principal (`svc:frigate`): it reaches the cameras through the
  workload's two networks and writes with the workload's store tags. It gets no authority
  the Linux side does not have, and no other program can read the recordings (ADR-018).
- It does not parse Frigate's YAML. The launcher (`linux/frigate/runtime/launch.py`),
  which already renders go2rtc's configuration from Frigate's, writes
  `/config/prism-recorder.conf`: one line per camera with its name and the record input's
  URL (credentials substituted, as for go2rtc). The file is on the workload's store, where
  config.yml with the same credentials already is. `recorderd` re-reads it when it changes.
- Segment state for people: `recorderd` writes a line per camera every 30 s to
  `/config/logs/recorderd.log` (connected since, segments, bytes, reconnects, longest gap).

## 4. What it does not do

- Detection input: the detect FFmpegs (decode, scale, raw frames into a pipe) stay. They
  read the small sub streams; their cost is decoding, which is real work.
- go2rtc's live view sessions stay (a camera then has the recorder's session where it had
  the record FFmpeg's: no more sessions than today).
- Transcoding (audio that is not AAC is left out), and recording from go2rtc's restream.
- Moving with the workload to another node: `recorderd` restarts there and reconnects.

## 5. Open questions

1. A native component beside a Linux one in one manifest, on the workload's two networks.
   What the code says (procd, master 8204e60): netd shares an interface whose MAC is
   already up (`VIF_UP` counts its users), so a second component started with the
   workload's interface specs gets the same MACs and addresses, which the camera VLAN's
   firewall already allows. A native program holds its first network at `ARG1` and one
   more at `ARG7`, but procd accepts a second network for a native program only when it is
   the internal one ("a native program has one LAN network (and the internal one); more
   come later"). Decided with the bring-up thread: `ARG7` stays the internal network's,
   and a native program's one further network of any kind gets its own slot
   (`slots::NETWORK2`, 17); `recorderd` asks each endpoint for its address and prefix and
   connects through the one whose subnet holds the camera. Run in R2: a program with a
   Linux and a native component starts both on the workload's one address
   (`linux/frigate-rec-check`).
2. Audio: answered (copy AAC when the camera sends it, 3.2).
3. Wall-clock start times: a segment's name is the time its first frame arrived here,
   as FFmpeg's `-strftime` names are.

## 6. Stages and how each is judged

| Stage | Content | Judged by |
| --- | --- | --- |
| **R0** | RTP depacketizers and the MP4 writer as a `no_std` crate (`crates/prism-rec`) with host tests: packets from the four clips in `out/camera-bench` in, segments out | `ffprobe` and a full decode of every produced segment on the PC: no errors, the frame count and duration of the source; byte-exact elementary stream |
| **R1** | `recorderd`: RTSP client on netd, spool on the store; run alone against one camera in QEMU | segments play; an hour without a gap over one frame at each cut; reconnect after the camera is unplugged |
| **R2** | The Frigate overlay and the launcher's conf file; `PRISM_RECORDER=1` in the live fixture | recordings appear in Frigate's API and UI for all five cameras; the stress and regression suites stay green |
| **R3** | Measurement and landing | `bench_cameras.py` case with paced streams: CPU per recorded stream, native against the FFmpeg path; then a VM 135 soak with `top prof`: linuxd's share, execs per minute, store bytes written per recorded byte |

## 7. Where it stands (2026-11-14)

R0 to R2 are done on the `native-recorder` branch, in the local VM against the fake camera
(`tools/fixtures/fake-camera.py`): `tools/test_recorder.py` (the service; `--audio` with
AAC), `tools/test_recorder.py --frigate` (Frigate takes the segments, no record FFmpeg),
`tools/test_vlan.py` (29 cases; `vlan-mix` is a Linux component and two native ones on
the LAN and a VLAN). The real `frigate` manifest carries `recorderd`; it records only
with `PRISM_RECORDER=1` in `/config/prism.env`.

R3, first measurement (`tools/test_recorder.py --measure native|ffmpeg`): five fake
cameras in Frigate (three 2560x1920 H.264 and two 5120x1552 HEVC main streams recorded,
their sub streams decoded for detection), WHPX, 8 CPUs, a minute of `top prof` once
segments are in Frigate's recordings:

| | FFmpeg recorders | native recorder |
|---|---|---|
| linuxd | 0.45 cores | 0.15 cores |
| netd | 0.20 cores | 0.17 cores |
| casd | 0.03 cores | 0.01 cores |
| recorderd | | 0.01 cores |
| Frigate's processes without the detector's | 0.39 cores | 0.28 cores |
| all of the above | 1.09 cores | 0.63 cores |
| time in the kernel | 4.7% | 2.8% |

The detector's process is left out of the sum: it took 0.65 cores in the FFmpeg run and
1.21 in the native one (ONNX Runtime's threads, which spin while they wait), which made
the two runs' totals equal (1.74 and 1.84 cores busy). Why it differed is not known from
these runs; the soak on the Frigate VM, where detection speed and frame rates are
visible, has to show whether it is the measurement or an effect of the recorder. An
earlier FFmpeg run in the same session lost 39% of its timer ticks (the PC was busy) and
was thrown away. Still to do: that soak, with the real cameras.
