//! RM handles and private channel identities. Each broker lane owns a USERD page
//! group: eight channel indices per page, leaving page zero to the native channel.
pub const H_CLIENT: u32 = 0xc1d0_0000;
pub const H_DEVICE: u32 = 0xde1d_0000;
pub const H_SUBDEVICE: u32 = 0x5d1d_0000;
pub const H_VASPACE: u32 = 0x90f1_0000;
pub const H_THREED: u32 = 0x9700_0000;
pub const H_COMPUTE: u32 = 0x5c00_0000;
pub const H_CE: u32 = 0xce00_0000;
pub const H_NVDEC: u32 = 0xdec0_0000;
pub fn h_chan(chid: u32) -> u32 {
    0xf1f0_0000 | chid
}

pub const PRIVATE_SPACES: u32 = crate::broker::MAX_CONTEXTS;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Private {
    pub chid: u32,
    pub vaspace: u32,
    pub compute: u32,
    pub copy: u32,
}
impl Private {
    pub fn for_space(space: u32) -> Option<Self> {
        if space >= PRIVATE_SPACES {
            return None;
        }
        let chid = (space + 1) * 8;
        Some(Self {
            chid,
            vaspace: H_VASPACE + chid,
            compute: H_COMPUTE + chid,
            copy: H_CE + chid,
        })
    }
}
