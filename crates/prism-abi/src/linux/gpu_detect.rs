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
