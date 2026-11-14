//! The native GPU object detector's model side (docs/frigate-gpu.md): read an ONNX
//! detection model and plan it as kernel launches for `gpud`'s compute path.
//!
//! No device code here: the crate builds for the host (tests, the `plan` example that
//! feeds the reference check in `tools/check_detector.py`) and for PrismOS services.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod onnx;
pub mod plan;
