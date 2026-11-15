//! RM objects over the GSP RPC (stage G3): `GSP_RM_ALLOC`, `GSP_RM_CONTROL` and `FREE`, the
//! classes and handles `gpud` uses, and the subdevice controls that describe the chip
//! (engine table, context buffer sizes). Layouts follow nouveau's `rm/r535/nvrm/*.h` for
//! the 535 series.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::dma::{get32, put32};
use crate::gsp::Gsp;

pub const FN_FREE: u32 = 10;
pub const FN_GSP_RM_CONTROL: u32 = 76;
pub const FN_GSP_RM_ALLOC: u32 = 103;

// Classes.
pub const NV01_ROOT: u32 = 0x0000;
pub const NV01_DEVICE_0: u32 = 0x0080;
pub const NV20_SUBDEVICE_0: u32 = 0x2080;
pub const FERMI_VASPACE_A: u32 = 0x90f1;
pub const TURING_CHANNEL_GPFIFO_A: u32 = 0xc46f;
pub const TURING_A: u32 = 0xc597;
pub const TURING_COMPUTE_A: u32 = 0xc5c0;
pub const TURING_DMA_COPY_A: u32 = 0xc5b5;
/// The Turing video decoder (clc4b0.h; its methods are those of open-gpu-doc's clc5b0.h).
pub const NVC4B0_VIDEO_DECODER: u32 = 0xc4b0;
pub const NV2080_ENGINE_TYPE_COPY0: u32 = 9;
/// cl2080_notification.h (535): NVDEC0 is the old BSP engine.
pub const NV2080_ENGINE_TYPE_NVDEC0: u32 = 0x13;

// Handles (nouveau's choices; the RM only needs them unique per client).
pub use crate::handles::{H_CLIENT, H_DEVICE, H_SUBDEVICE, H_VASPACE, H_THREED, H_COMPUTE, H_CE, H_NVDEC, h_chan};

// Controls.
pub const NV2080_CTRL_CMD_FIFO_GET_DEVICE_INFO_TABLE: u32 = 0x2080_1112;
pub const NV0080_CTRL_CMD_GPU_GET_CLASSLIST_V2: u32 = 0x0080_0292;
pub const NV2080_CTRL_CMD_INTERNAL_GET_CONSTRUCTED_FALCON_INFO: u32 = 0x2080_0a42;
pub const NV2080_CTRL_CMD_CE_GET_FAULT_METHOD_BUFFER_SIZE: u32 = 0x2080_2a08;
pub const NV2080_CTRL_CMD_INTERNAL_STATIC_KGR_GET_CONTEXT_BUFFERS_INFO: u32 = 0x2080_0a32;
pub const NV2080_CTRL_CMD_GPU_PROMOTE_CTX: u32 = 0x2080_012b;
pub const NV90F1_CTRL_CMD_VASPACE_COPY_SERVER_RESERVED_PDES: u32 = 0x90f1_0106;
pub const NVA06F_CTRL_CMD_GPFIFO_SCHEDULE: u32 = 0xa06f_0103;
pub const NVA06F_CTRL_CMD_BIND: u32 = 0xa06f_0104;
pub const NVC36F_CTRL_CMD_GPFIFO_GET_WORK_SUBMIT_TOKEN: u32 = 0xc36f_0108;

/// RM engine types (`RM_ENGINE_TYPE_*`) and the NV2080 engine type of the graphics engine.
pub const RM_ENGINE_TYPE_GR0: u32 = 1;
pub const RM_ENGINE_TYPE_NVDEC0: u32 = 0x1d;
pub const NV2080_ENGINE_TYPE_GRAPHICS: u32 = 1;

/// One row of the FIFO device info table.
pub struct Engine {
    pub name: String,
    pub eng_desc: u32,
    pub rm_type: u32,
    pub runlist: u32,
}

/// What `NV2080_CTRL_CMD_INTERNAL_STATIC_KGR_GET_CONTEXT_BUFFERS_INFO` says about GR engine
/// 0: (size, alignment) per `NV0080_CTRL_FIFO_GET_ENGINE_CONTEXT_PROPERTIES_ENGINE_ID_*`.
pub type CtxInfo = [(u32, u32); 25];

impl Gsp {
    /// `GSP_RM_ALLOC`: allocate `class` as `h_object` under `h_parent`. Returns the
    /// parameters as the RM filled them in.
    pub fn rm_alloc(&mut self, h_client: u32, h_parent: u32, h_object: u32, class: u32, params: &[u8]) -> Result<Vec<u8>, String> {
        let mut p = vec![0u8; 32 + params.len()];
        put32(&mut p, 0, h_client);
        put32(&mut p, 4, h_parent);
        put32(&mut p, 8, h_object);
        put32(&mut p, 12, class);
        put32(&mut p, 20, params.len() as u32);
        p[32..].copy_from_slice(params);
        self.cmdq_push(FN_GSP_RM_ALLOC, &p, false)?;
        let r = self.poll(FN_GSP_RM_ALLOC, 10_000_000)?;
        if r.len() < 32 {
            return Err(alloc::format!("RM_ALLOC class {class:#x}: short reply ({} bytes)", r.len()));
        }
        let status = get32(&r, 16);
        if status != 0 {
            return Err(alloc::format!("RM_ALLOC class {class:#x} object {h_object:#x} under {h_parent:#x}: status {status:#x}"));
        }
        Ok(r[32..].to_vec())
    }

    /// `GSP_RM_CONTROL`: run `cmd` on `h_object`. Returns the parameters as filled in.
    pub fn rm_ctrl(&mut self, h_client: u32, h_object: u32, cmd: u32, params: &[u8]) -> Result<Vec<u8>, String> {
        let mut p = vec![0u8; 24 + params.len()];
        put32(&mut p, 0, h_client);
        put32(&mut p, 4, h_object);
        put32(&mut p, 8, cmd);
        put32(&mut p, 16, params.len() as u32);
        p[24..].copy_from_slice(params);
        self.cmdq_push(FN_GSP_RM_CONTROL, &p, false)?;
        let r = self.poll(FN_GSP_RM_CONTROL, 10_000_000)?;
        if r.len() < 24 {
            return Err(alloc::format!("RM_CONTROL {cmd:#x}: short reply ({} bytes)", r.len()));
        }
        let status = get32(&r, 12);
        if status != 0 {
            return Err(alloc::format!("RM_CONTROL {cmd:#x} on {h_object:#x}: status {status:#x}"));
        }
        Ok(r[24..].to_vec())
    }

    /// `FREE`: release `h_object` (and what hangs under it).
    pub fn rm_free(&mut self, h_client: u32, h_object: u32) -> Result<(), String> {
        let mut p = vec![0u8; 16];
        put32(&mut p, 0, h_client);
        put32(&mut p, 8, h_object);
        self.cmdq_push(FN_FREE, &p, false)?;
        let r = self.poll(FN_FREE, 10_000_000)?;
        if r.len() < 16 {
            return Err(alloc::format!("FREE {h_object:#x}: short acknowledgement"));
        }
        let status = get32(&r, 12);
        if status != 0 {
            return Err(alloc::format!("FREE {h_object:#x}: status {status:#x}"));
        }
        Ok(())
    }

    /// The engines the FIFO knows, through the RM's internal subdevice.
    pub fn engines(&mut self) -> Result<Vec<Engine>, String> {
        let (c, sd) = (self.info.h_client, self.info.h_subdevice);
        let t = self.rm_ctrl(c, sd, NV2080_CTRL_CMD_FIFO_GET_DEVICE_INFO_TABLE, &[0u8; 3212])?;
        if t.len() < 3212 {
            return Err(String::from("device info table: short reply"));
        }
        let n = get32(&t, 4).min(32) as usize;
        Ok((0..n)
            .map(|i| {
                let e = 12 + i * 100;
                let name = &t[e + 84..e + 100];
                let end = name.iter().position(|&b| b == 0).unwrap_or(16);
                Engine { name: String::from_utf8_lossy(&name[..end]).into_owned(), eng_desc: get32(&t, e), rm_type: get32(&t, e + 8), runlist: get32(&t, e + 12) }
            })
            .collect())
    }

    /// Bytes the copy engines want for a channel's fault method buffer.
    pub fn mthdbuf_size(&mut self) -> Result<u32, String> {
        let (c, sd) = (self.info.h_client, self.info.h_subdevice);
        let r = self.rm_ctrl(c, sd, NV2080_CTRL_CMD_CE_GET_FAULT_METHOD_BUFFER_SIZE, &[0u8; 4])?;
        Ok(get32(&r, 0))
    }

    /// GR engine 0's context buffer sizes.
    pub fn ctx_info(&mut self) -> Result<CtxInfo, String> {
        let (c, sd) = (self.info.h_client, self.info.h_subdevice);
        let r = self.rm_ctrl(c, sd, NV2080_CTRL_CMD_INTERNAL_STATIC_KGR_GET_CONTEXT_BUFFERS_INFO, &[0u8; 1600])?;
        if r.len() < 1600 {
            return Err(String::from("context buffers info: short reply"));
        }
        let mut info = [(0u32, 0u32); 25];
        for (i, e) in info.iter_mut().enumerate() {
            *e = (get32(&r, i * 8), get32(&r, i * 8 + 4));
        }
        Ok(info)
    }
}
