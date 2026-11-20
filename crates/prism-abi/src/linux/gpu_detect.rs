//! PrismOS extension: object detection on the node's GPU for a Linux program whose
//! manifest asks for `gpu-detect` (docs/frigate-gpu.md). Not a CUDA or NVIDIA device ABI:
//! the program sends a frame and receives the model's output, nothing else.
//! `syscall(SYSCALL, operation, ...)` returns a nonnegative result or a negative errno.
pub const SYSCALL: u64 = 0x5052_4701;
/// args: output address, output capacity (>= INFO_BYTES).
pub const INFO: u64 = 0;
/// args: frame address, frame bytes, output address, output bytes (both exactly as INFO
/// says). Returns the microseconds the card took.
pub const RUN: u64 = 1;
/// Eleven little-endian u64 words: version, frame bytes ([H][W][C], one byte per value),
/// output bytes (f32), the model's input shape [1, C, H, W], the output's shape (four
/// words, zero padded).
pub const INFO_BYTES: usize = 88;
/// Video decode on the node's GPU for the program's own H.264 streams. DECODE_OPEN
/// returns a session (a positive number), which belongs to the process that opened it.
pub const DECODE_OPEN: u64 = 2;
/// args: session; address and bytes of one access unit (Annex B: a picture's NAL units with
/// any parameter sets before them); address for the picture, or 0 when it is not wanted
/// (it is decoded all the same: later pictures refer to it); its width << 16 | height,
/// both even. The picture is planar 4:2:0 (Y, U, V), width * height * 3 / 2 bytes, scaled
/// to that size. Returns 0: no picture in the unit, or the stream has not reached an IDR
/// picture; 1: decoded; 2: decoded and written.
pub const DECODE: u64 = 3;
/// args: session.
pub const DECODE_CLOSE: u64 = 4;
/// The latest picture another program of the same owner left under a name (the native
/// recorder decoding a camera's detect stream: `detect::PICTURE_PUT`). args: address and
/// bytes of the name; the sequence number the caller already has (0: none); address and
/// bytes for the picture (planar 4:2:0; exactly its width * height * 3 / 2). Returns the
/// sequence number of the picture written, 0 when there is none newer (or none at all),
/// -EMSGSIZE when the picture is not of that size.
pub const PICTURE_GET: u64 = 5;
/// The largest access unit, in bytes.
pub const DECODE_MAX_UNIT: usize = 8 << 20;
/// Sessions a process may hold.
pub const DECODE_MAX_SESSIONS: usize = 8;
