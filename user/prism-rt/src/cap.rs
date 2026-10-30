//! Capability operations.

use prism_abi::{CapSlot, ObjectKind, Result, Rights, Syscall};

use crate::sys::*;

/// Copy `src` from our table into `target`'s table (0 = ours) at `dst` (0 = any free
/// slot), keeping only `rights`. Returns the destination slot.
pub fn copy(target: CapSlot, src: CapSlot, dst: CapSlot, rights: Rights) -> Result<CapSlot> {
    check(syscall4(Syscall::CapCopy, target as u64, src as u64, dst as u64, rights.bits() as u64))
        .map(|v| v as CapSlot)
}

/// Like `copy` but also sets a new badge (requires DERIVE on the source).
pub fn mint(target: CapSlot, src: CapSlot, dst: CapSlot, rights: Rights, badge: u64) -> Result<CapSlot> {
    check(syscall5(
        Syscall::CapMint,
        target as u64,
        src as u64,
        dst as u64,
        rights.bits() as u64,
        badge,
    ))
    .map(|v| v as CapSlot)
}

pub fn delete(slot: CapSlot) -> Result<()> {
    check(syscall1(Syscall::CapDelete, slot as u64)).map(|_| ())
}

pub fn identify(slot: CapSlot) -> Result<(ObjectKind, Rights)> {
    let v = check(syscall1(Syscall::CapIdentify, slot as u64))?;
    Ok((
        ObjectKind::from_u32((v & 0xFF) as u32),
        Rights::from_bits_truncate((v >> 8) as u32),
    ))
}
