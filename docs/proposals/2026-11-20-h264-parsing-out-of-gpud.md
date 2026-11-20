# H.264 parsing out of gpud (audit F8)

Status: proposal, 2026-11-20. Nothing here is built yet except the host robustness test
(`crates/prism-h264/tests/robustness.rs`).

## What happens today

GPU video decode for Frigate's detect streams runs this path:

1. Frigate's `prism_decode` (in the Linux program) hands an H.264 access unit (Annex B
   bytes, as the camera sent them) to linuxd (`user/linuxd/src/detect.rs`).
2. linuxd passes it to detectd (`detect::DECODE`), which forwards it unchanged to gpud
   (`gpu::NVDEC_PICTURE`, `user/detectd/src/main.rs`).
3. gpud (`user/gpud/src/chan.rs`, `nvdec_unit`) splits the unit into NAL units, parses
   SPS, PPS and slice headers with `prism-h264`, keeps the session's parameter sets and
   DPB, builds the NVDEC picture setup (`nvdec::h264_pic_setup`), copies the slice data
   into DMA buffers and starts the engine.

So bytes from the LAN (a camera, or anything that can talk RTSP to Frigate) are parsed,
bit by bit, inside gpud: the one process that holds the GPU's BARs, its DMA memory and
every client's sessions. A parser bug there (a panic, an out-of-range index, an arithmetic
overflow that sizes a copy) takes the GPU away from every client (the detector, the LLM)
or worse, corrupts DMA state. gpud should take only structures it can check cheaply.

## Proposal

### Where the parser moves

**detectd**, in a decode helper per session. detectd already sits between the clients and
gpud, owns the decode sessions' life (`DECODE_OPEN` / `DECODE_CLOSE`) and runs as its own
service principal with no hardware capabilities. Each `DECODE_OPEN` starts (or takes from
a small pool) a helper process, `h264-session`, holding only: its session's endpoint to
detectd, a frame for the access units, and a frame for its output. The helper runs
`prism-h264` (the parameter sets, slice headers, the DPB and picture order counts, and
`h264_pic_setup`), and produces one **validated picture** per access unit. A crash or a
runaway in one helper ends one camera's GPU decode; detectd answers that client ENODEV
(Frigate's fallback is FFmpeg on the CPU) and nothing else notices.

A helper per session rather than a thread in detectd: the parser's state is per stream
anyway, a fault is contained by the kernel, and detectd's own memory never holds a
camera's bytes.

### What gpud accepts instead

`gpu::NVDEC_PICTURE` (version 2) takes a fixed structure and a frame:

| Field | gpud checks |
|---|---|
| `pic_setup`: `nvdec::PIC_SETUP_BYTES` (0x2FC) bytes, the engine's `nvdec_h264_pic_s` | the fields that address memory or size work: surface index and every DPB entry's surface `< SURFACES` and allocated for this session; picture size (in macroblocks) equal to the size fixed at `NVDEC_OPEN` (the surfaces were sized for it); `stream_len` and `slice_count` within the slice buffer and `MAX_SLICES`; the rest (flags, QP, weights) is the engine's to interpret and cannot address memory |
| slice data: start-code-prefixed slices, `stream_len` bytes, in the frame | `stream_len` within the frame and the session's slice buffer; the 16-byte end sequence present |
| slice offsets: `slice_count` u32s | each `< stream_len`, increasing |
| output: surface to display, size to scale to | surface allocated; scaled size within the output frame |

gpud keeps the session's surfaces, DMA buffers and fences; it no longer keeps SPS, PPS or a
DPB, and links no H.264 code. The picture size and profile are fixed at `NVDEC_OPEN`
(width, height, chroma format, max references: the helper reads them from the first SPS);
a stream that changes them closes and reopens its session.

What remains untrusted inside gpud is the slice data itself: the engine parses it (CABAC
or CAVLC) in hardware, which is what the hardware is for; gpud bounds where the engine
reads and writes, which is what the checks above are.

### Steps

1. `prism-h264`: a `Picture` builder that returns the setup, the slice blob and offsets
   (most of it is `nvdec_unit` today), host-tested against the clips.
2. `h264-session` helper and detectd's pool; `NVDEC_PICTURE` v2 in gpud with the checks
   above and a host test of the checks (every out-of-range field refused).
3. Remove the parser from gpud; v1 refused.

## Tests

- **Now:** `cargo test -p prism-h264 --test robustness`: random streams with start codes
  and the unit types the parser acts on, every truncation of a real-looking SPS, PPS and
  IDR slice, and single-byte changes of them go through every entry point gpud and detect
  use (`nal_units`, `rbsp`, `access_units`, `starts_picture`, `slice_pps_id`,
  `Sps::parse`, `Pps::parse`, `SliceHeader::parse`, `nvdec::sizes`, `slice_data`,
  `h264_pic_setup`); none may panic. It found none.
- **Fuzzing:** a `cargo fuzz` target (`crates/prism-h264/fuzz/fuzz_targets/access_unit.rs`,
  libFuzzer, nightly) running the same entry points on one input split into NAL units,
  seeded with the access units of `out/nvdec/clips/*.h264` (the camera recordings, not in
  the repository) and with the robustness test's units; run for an hour per change to the
  parser, crashes kept as regression inputs under `crates/prism-h264/tests/corpus/`. Also
  under `-Zsanitizer=address` for the copies sized from stream values.
- **gpud v2 checks:** a host test feeding `NVDEC_PICTURE` v2 structures with each field
  out of range (surface, DPB entries, sizes, offsets, lengths) to the validator, expecting
  a refusal and no state change.
