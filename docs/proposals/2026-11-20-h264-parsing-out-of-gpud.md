# H.264 parsing out of gpud (audit F8, review D1)

Status: design note for what is built on branch `sec2-video-parse` (2026-11-21). It
replaces the 2026-11-20 proposal, which put the parser in a helper process per session
under detectd; why the parser goes to the client instead is in "Where the parser goes".

## What happens today

GPU video decode for Frigate's detect streams and the native recorder's:

1. The client hands an H.264 access unit (Annex B bytes, as the camera sent them) on:
   Frigate's `prism_decode` through linuxd (`user/linuxd/src/detect.rs`), the recorder
   (`user/recorderd`) directly, each in a frame, with `detect::DECODE`.
2. detectd forwards it unchanged to gpud (`gpu::NVDEC_PICTURE`).
3. gpud (`user/gpud/src/chan.rs`, `nvdec_unit`) splits the unit into NAL units, parses SPS,
   PPS and slice headers with `prism-h264`, keeps the session's parameter sets and DPB,
   builds the engine's picture setup (`nvdec::h264_pic_setup`), copies the slice data into
   DMA buffers and starts the decoder.

Bytes from the LAN (a camera, or anything that can talk RTSP to Frigate) are parsed bit by
bit inside gpud, the process that holds the GPU's BARs, its DMA memory and every client's
sessions. The buffer sizes gpud allocates come from the stream's SPS.

## Where the parser goes

**Into the client of the decode session**: the program's own linuxd instance (Frigate's
decoder runs in it) and the native recorder. Both already hold the stream's bytes (the
recorder depacketizes RTSP itself), neither holds any GPU capability (a linuxd instance has
the program's gpu-detect and GPU buffer permits, badged, no DERIVE; the recorder its
gpu-detect permit), and a parser fault there ends that program's own decoding and nothing
else's. In the default mode (every Linux program in an instance of its own) the parser
runs in a process exactly as trusted as the program that owns the stream.

The proposal's helper process per session would add a hop per picture (client, detectd,
helper, detectd, gpud: an IPC round trip and a copy of the unit more) for containment the
client already gives. This way costs nothing per picture: the client still sends one
request with one frame; it parses before it sends, and gpud parses nothing. A unit before
the stream's first key picture is not sent at all (today it goes to gpud to be dropped).

In the host's fallback (`linux-instance=0`, the node-wide linuxd) the parser runs in the
node-wide linuxd, which already runs every Linux program's system calls; since D2 it holds
no capability beyond what procd gave it for each program.

## What gpud accepts instead

`gpu::NVDEC_PICTURE` takes, in the frame, a **picture record** (`prism_h264::wire`):

| Bytes | What | gpud |
|---|---|---|
| 0..64 | header: magic `NVD2`, width and height in macroblocks, surfaces, the target surface, the shown size and crop, slice count, stream length | every field checked (below) |
| 64..64+0x300 | the engine's `nvdec_h264_pic_s` (0x2FC bytes) | every field that addresses memory or sizes work **overwritten** with gpud's own value; the reference entries' surface indexes checked |
| then | slice offsets, `slice_count + 1` u32s | each in the stream, increasing, the last the end sequence's |
| then | slice data, `stream_len` bytes (each slice behind `00 00 01`, then the 16-byte end sequence) | its length within the record and the session's data buffer |

Checks (`prism_h264::wire::check`, run by gpud on every record):

- width and height in macroblocks 1..=256 (4096 pixels) each: the session's buffers are
  sized from them, so they bound what a stream makes gpud allocate (today an SPS could ask
  for any size);
- surfaces 2..=17 (the target and up to 16 references), the target below it;
- the shown size and crop inside the coded picture, even;
- slice count 1..=1023, stream length within the session's data buffer
  (`max(width x height, 256 KiB)`) and within the record, offsets increasing and inside the
  stream, the end sequence where the last offset says;
- in the picture setup, gpud writes: stream length, slice count, width and height, the
  surface format, both pitches, the mbhist and history sizes (computed from the size), the
  current picture's surface and co-located index (the target), frame-only (no field or
  MBAFF bits) and 4:2:0. Each of the 16 reference entries' surface and co-located indexes
  must be below the surfaces. The rest (QP, weights, flags) is the engine's to interpret
  and addresses no memory.

gpud keeps only the session's buffers (chosen by the checked size), its fences and picture
count; no SPS, PPS or DPB, and no H.264 parsing is called. The engine still parses the
slice data (CABAC/CAVLC) in hardware, which is what the hardware is for; gpud bounds where
it reads and writes.

The client keeps the parameter sets, the DPB and the picture order counts
(`prism_h264::client::Stream`). If gpud refuses or fails a picture, the client waits for
the next key picture, as gpud did.

## Performance

Per picture: the same IPC (one request, one frame), the same number of copies of the
slice data (client: unit to frame; gpud: frame to DMA). The parsing work moves from gpud to
the client: gpud's CPU per picture goes down by it, the client's (linuxd instance,
recorderd) up by it. Units before the first key picture no longer cost a round trip. No
switch: the safe way is not slower.

Measured on the build host (release, one core): the client's parse and record for a
picture of 30 KB takes 18 us, of 150 KB 49 us (mostly the copy of the slice data, which
gpud made before); gpud's check takes 0.1 us whatever the size (it reads the header,
offsets and setup, not the slice data). Five cameras at 20 pictures a second of 150 KB
move about 5 ms of CPU a second from gpud to the clients.

## Tests

- `cargo test -p prism-h264`: the robustness sweep (random streams, every truncation and
  single-byte change of a real SPS, PPS and IDR slice) runs through the client parser
  (`client::Stream::unit`) as well as every entry point; none may panic. The record check
  is tested with every field out of range (each refused) and records cut short. On a
  genuine stream gpud's overwrites leave the parser's picture setup byte for byte (gpud
  decodes what it decoded before); hostile records between a good client's pictures leave
  what is checked of those unchanged (gpud keeps no stream state a record can reach).
- The clips test (`tests/clips.rs`, camera recordings not in the repository) builds records
  with the client and checks them as gpud does.
- QEMU has no decoder: the end-to-end decode is checked on VM 136 (see the report for what
  to measure).
