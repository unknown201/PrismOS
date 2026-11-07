//! Checked allocation arithmetic, shared by GPU physical and virtual memory.
use alloc::rc::Rc;
use alloc::string::String;
use core::cell::Cell;

pub const PAGE: u64 = 4096;
pub const ADDRESS_LIMIT: u64 = 1 << 49;

pub fn align_up(value: u64, align: u64) -> Result<u64, String> {
    if !align.is_power_of_two() {
        return Err(String::from("invalid GPU memory alignment"));
    }
    value
        .checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or_else(|| String::from("GPU memory alignment overflow"))
}

pub fn page_bytes(bytes: u64) -> Result<u64, String> {
    if bytes == 0 {
        return Err(String::from("empty GPU allocation"));
    }
    align_up(bytes, PAGE)
}

/// Turing's copy offsets and copy semaphore use a 17-bit upper address word.
/// Validate the entire byte range before splitting; never silently mask high bits.
pub fn dma_address(address: u64, bytes: u64) -> Result<[u32; 2], String> {
    if address >= ADDRESS_LIMIT
        || address
            .checked_add(bytes)
            .is_none_or(|end| end > ADDRESS_LIMIT)
    {
        return Err(String::from(
            "GPU transfer address exceeds the driver address width",
        ));
    }
    Ok([(address >> 32) as u32, address as u32])
}

/// Bounded bump allocator over a firmware-reported usable VRAM region. Every
/// allocation owns whole pages; invalid inputs never change its cursor.
#[derive(Clone)]
pub struct Vram {
    next: Rc<Cell<u64>>,
    end: u64,
    pub base: u64,
}
impl Vram {
    pub fn new(base: u64, end: u64) -> Result<Self, String> {
        if base >= end || end > ADDRESS_LIMIT || !(base | end).is_multiple_of(PAGE) {
            return Err(String::from("invalid usable VRAM region"));
        }
        Ok(Self {
            next: Rc::new(Cell::new(base)),
            end,
            base,
        })
    }

    pub fn available(&self) -> u64 {
        self.end - self.next.get()
    }
    pub fn used(&self) -> u64 {
        self.next.get() - self.base
    }

    pub fn alloc(&mut self, bytes: u64, align: u64) -> Result<u64, String> {
        if !align.is_power_of_two() {
            return Err(String::from("invalid VRAM alignment"));
        }
        let size = page_bytes(bytes)?;
        let start = align_up(self.next.get(), align.max(PAGE))?;
        let end = start
            .checked_add(size)
            .filter(|end| *end <= self.end)
            .ok_or_else(|| {
                alloc::format!(
                    "VRAM exhausted: {size:#x} bytes wanted at {start:#x}, region ends {:#x}",
                    self.end
                )
            })?;
        self.next.set(end);
        Ok(start)
    }
}
