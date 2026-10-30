//! Framebuffer text console for kernel messages. The user-facing console lives in the
//! `console` service; the kernel keeps this for boot and panic output.

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use noto_sans_mono_bitmap::{FontWeight, RasterHeight, RasterizedChar, get_raster, get_raster_width};
use spin::Mutex;

use crate::boot::{Framebuffer, PixelFormat};

const FONT_HEIGHT: RasterHeight = RasterHeight::Size16;
const FONT_WEIGHT: FontWeight = FontWeight::Regular;
const LINE_SPACING: usize = 2;
const MARGIN: usize = 4;

pub struct FbConsole {
    fb: Framebuffer,
    x: usize,
    y: usize,
    char_w: usize,
    char_h: usize,
}

static CONSOLE: Mutex<Option<FbConsole>> = Mutex::new(None);
/// The kernel draws on the framebuffer only until user space (the console service) owns
/// it; panics turn it back on.
static ENABLED: AtomicBool = AtomicBool::new(true);

pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

pub fn init(fb: Framebuffer) {
    let mut c = FbConsole {
        fb,
        x: MARGIN,
        y: MARGIN,
        char_w: get_raster_width(FONT_WEIGHT, FONT_HEIGHT),
        char_h: FONT_HEIGHT.val() + LINE_SPACING,
    };
    c.clear();
    *CONSOLE.lock() = Some(c);
}

pub fn with_console<R>(f: impl FnOnce(&mut FbConsole) -> R) -> Option<R> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut guard = CONSOLE.lock();
        guard.as_mut().map(f)
    })
}

pub fn force_unlock() {
    // SAFETY: panic path only; see serial::force_unlock.
    unsafe { CONSOLE.force_unlock() };
}

impl FbConsole {
    fn buffer(&mut self) -> &mut [u8] {
        // SAFETY: the bootloader mapped `len` bytes at `base` as writable memory for us.
        unsafe { core::slice::from_raw_parts_mut(self.fb.base.as_mut_ptr::<u8>(), self.fb.len) }
    }

    pub fn clear(&mut self) {
        self.buffer().fill(0);
        self.x = MARGIN;
        self.y = MARGIN;
    }

    fn put_pixel(&mut self, x: usize, y: usize, intensity: u8) {
        let bpp = self.fb.bytes_per_pixel;
        let off = (y * self.fb.stride + x) * bpp;
        let color: [u8; 4] = match self.fb.format {
            PixelFormat::Rgb | PixelFormat::Bgr => {
                // Soft amber-on-black: easy on VNC compression, legible on the framebuffer.
                let r = intensity;
                let g = (intensity as u32 * 200 / 255) as u8;
                let b = (intensity as u32 * 120 / 255) as u8;
                if self.fb.format == PixelFormat::Rgb { [r, g, b, 0] } else { [b, g, r, 0] }
            }
            PixelFormat::Gray | PixelFormat::Unknown => [intensity, 0, 0, 0],
        };
        let buf = self.buffer();
        if off + bpp <= buf.len() {
            buf[off..off + bpp].copy_from_slice(&color[..bpp]);
        }
    }

    fn newline(&mut self) {
        self.x = MARGIN;
        self.y += self.char_h;
        if self.y + self.char_h + MARGIN > self.fb.height {
            self.scroll();
        }
    }

    fn scroll(&mut self) {
        let row_bytes = self.fb.stride * self.fb.bytes_per_pixel;
        let shift = self.char_h * row_bytes;
        let buf = self.buffer();
        let len = buf.len();
        buf.copy_within(shift..len, 0);
        buf[len - shift..].fill(0);
        self.y -= self.char_h;
    }

    fn draw_char(&mut self, ch: RasterizedChar) {
        if self.x + ch.width() + MARGIN > self.fb.width {
            self.newline();
        }
        for (dy, row) in ch.raster().iter().enumerate() {
            for (dx, &v) in row.iter().enumerate() {
                self.put_pixel(self.x + dx, self.y + dy, v);
            }
        }
        self.x += ch.width();
    }

    pub fn write_char(&mut self, c: char) {
        match c {
            '\n' => self.newline(),
            '\r' => self.x = MARGIN,
            '\t' => {
                let w = self.char_w * 4;
                self.x = (self.x / w + 1) * w;
            }
            c => {
                let r = get_raster(c, FONT_WEIGHT, FONT_HEIGHT)
                    .unwrap_or_else(|| get_raster('\u{FFFD}', FONT_WEIGHT, FONT_HEIGHT).unwrap());
                self.draw_char(r);
            }
        }
    }
}

impl fmt::Write for FbConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            self.write_char(c);
        }
        Ok(())
    }
}
