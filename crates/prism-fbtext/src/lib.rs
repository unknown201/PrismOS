//! Framebuffer text renderer: a scrolling monospace terminal over a linear framebuffer.

#![no_std]

use core::fmt;

use noto_sans_mono_bitmap::{FontWeight, RasterHeight, RasterizedChar, get_raster, get_raster_width};

const FONT_HEIGHT: RasterHeight = RasterHeight::Size16;
const FONT_WEIGHT: FontWeight = FontWeight::Regular;
const LINE_SPACING: usize = 2;
const MARGIN: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Rgb,
    Bgr,
    Gray,
}

impl PixelFormat {
    pub fn from_abi(v: u32) -> Option<Self> {
        match v {
            1 => Some(PixelFormat::Rgb),
            2 => Some(PixelFormat::Bgr),
            3 => Some(PixelFormat::Gray),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub width: usize,
    pub height: usize,
    /// In pixels.
    pub stride: usize,
    pub bytes_per_pixel: usize,
    pub format: PixelFormat,
}

pub struct TextRenderer<'a> {
    buf: &'a mut [u8],
    geo: Geometry,
    x: usize,
    y: usize,
    char_w: usize,
    char_h: usize,
    /// Foreground as (r, g, b).
    pub color: (u8, u8, u8),
}

impl<'a> TextRenderer<'a> {
    pub fn new(buf: &'a mut [u8], geo: Geometry) -> Self {
        let mut t = TextRenderer {
            buf,
            geo,
            x: MARGIN,
            y: MARGIN,
            char_w: get_raster_width(FONT_WEIGHT, FONT_HEIGHT),
            char_h: FONT_HEIGHT.val() + LINE_SPACING,
            color: (255, 200, 120),
        };
        t.clear();
        t
    }

    pub fn clear(&mut self) {
        self.buf.fill(0);
        self.x = MARGIN;
        self.y = MARGIN;
    }

    pub fn columns(&self) -> usize {
        (self.geo.width - 2 * MARGIN) / self.char_w
    }

    pub fn rows(&self) -> usize {
        (self.geo.height - 2 * MARGIN) / self.char_h
    }

    fn put_pixel(&mut self, x: usize, y: usize, intensity: u8) {
        if x >= self.geo.width || y >= self.geo.height {
            return;
        }
        let bpp = self.geo.bytes_per_pixel;
        let off = (y * self.geo.stride + x) * bpp;
        let scale = |c: u8| ((c as u32 * intensity as u32) / 255) as u8;
        let (r, g, b) = (scale(self.color.0), scale(self.color.1), scale(self.color.2));
        let px: [u8; 4] = match self.geo.format {
            PixelFormat::Rgb => [r, g, b, 0],
            PixelFormat::Bgr => [b, g, r, 0],
            PixelFormat::Gray => [intensity, 0, 0, 0],
        };
        if off + bpp <= self.buf.len() {
            self.buf[off..off + bpp].copy_from_slice(&px[..bpp]);
        }
    }

    fn newline(&mut self) {
        self.x = MARGIN;
        self.y += self.char_h;
        if self.y + self.char_h + MARGIN > self.geo.height {
            self.scroll();
        }
    }

    fn scroll(&mut self) {
        let row_bytes = self.geo.stride * self.geo.bytes_per_pixel;
        let shift = self.char_h * row_bytes;
        let len = self.buf.len();
        self.buf.copy_within(shift..len, 0);
        self.buf[len - shift..].fill(0);
        self.y -= self.char_h;
    }

    fn draw_char(&mut self, ch: RasterizedChar) {
        if self.x + ch.width() + MARGIN > self.geo.width {
            self.newline();
        }
        for (dy, row) in ch.raster().iter().enumerate() {
            for (dx, &v) in row.iter().enumerate() {
                if v != 0 {
                    self.put_pixel(self.x + dx, self.y + dy, v);
                }
            }
        }
        self.x += ch.width();
    }

    fn erase_cell(&mut self) {
        for dy in 0..self.char_h {
            for dx in 0..self.char_w {
                let x = self.x + dx;
                let y = self.y + dy;
                let bpp = self.geo.bytes_per_pixel;
                let off = (y * self.geo.stride + x) * bpp;
                if off + bpp <= self.buf.len() {
                    self.buf[off..off + bpp].fill(0);
                }
            }
        }
    }

    pub fn write_char(&mut self, c: char) {
        match c {
            '\n' => self.newline(),
            '\r' => self.x = MARGIN,
            '\t' => {
                let w = self.char_w * 4;
                self.x = ((self.x - MARGIN) / w + 1) * w + MARGIN;
            }
            '\u{8}' | '\u{7f}' => {
                if self.x >= MARGIN + self.char_w {
                    self.x -= self.char_w;
                    self.erase_cell();
                }
            }
            c => {
                let r = get_raster(c, FONT_WEIGHT, FONT_HEIGHT)
                    .unwrap_or_else(|| get_raster('?', FONT_WEIGHT, FONT_HEIGHT).unwrap());
                self.draw_char(r);
            }
        }
    }
}

impl fmt::Write for TextRenderer<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            self.write_char(c);
        }
        Ok(())
    }
}
