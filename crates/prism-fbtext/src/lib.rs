//! Framebuffer text renderer: a scrolling monospace terminal over a linear framebuffer.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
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

impl TextRenderer<'_> {
    /// Make the screen show the characters of `want` (rows of `columns()` cells, as
    /// `TextGrid::copy_to` gives them): only the cells that differ from `shown`, which
    /// is brought up to date, are drawn. Nothing is read from the framebuffer.
    pub fn show(&mut self, want: &[u8], shown: &mut [u8]) {
        let cols = self.columns();
        for (i, (&w, s)) in want.iter().zip(shown.iter_mut()).enumerate() {
            if w == *s {
                continue;
            }
            *s = w;
            self.x = MARGIN + (i % cols) * self.char_w;
            self.y = MARGIN + (i / cols) * self.char_h;
            self.erase_cell();
            if w != b' ' && w != 0 {
                let r = get_raster(w as char, FONT_WEIGHT, FONT_HEIGHT).unwrap_or_else(|| get_raster('?', FONT_WEIGHT, FONT_HEIGHT).unwrap());
                self.draw_char(r);
            }
        }
    }
}

/// The text of a scrolling terminal as characters, apart from any screen: written at
/// memory speed, and shown by `TextRenderer::show` whenever there is time. (Scrolling
/// the pixels themselves read the whole framebuffer back for every line: 130 ms a line
/// at 1280x800 under QEMU, in the console service, above every program.)
pub struct TextGrid {
    cols: usize,
    rows: usize,
    /// Row `r` on screen is row `(top + r) % rows` here.
    cells: Vec<u8>,
    top: usize,
    x: usize,
    y: usize,
}

impl TextGrid {
    pub fn new(cols: usize, rows: usize) -> TextGrid {
        let (cols, rows) = (cols.max(1), rows.max(1));
        TextGrid { cols, rows, cells: alloc::vec![b' '; cols * rows], top: 0, x: 0, y: 0 }
    }

    pub fn clear(&mut self) {
        self.cells.fill(b' ');
        (self.top, self.x, self.y) = (0, 0, 0);
    }

    fn at(&mut self, x: usize, y: usize) -> &mut u8 {
        let row = (self.top + y) % self.rows;
        &mut self.cells[row * self.cols + x]
    }

    fn newline(&mut self) {
        self.x = 0;
        self.y += 1;
        if self.y == self.rows {
            // The top row becomes the new, empty last one.
            self.y -= 1;
            for x in 0..self.cols {
                *self.at(x, 0) = b' ';
            }
            self.top = (self.top + 1) % self.rows;
        }
    }

    pub fn write_byte(&mut self, b: u8) {
        match b {
            10 => self.newline(),
            13 => self.x = 0,
            9 => self.x = (self.x / 4 + 1) * 4,
            8 | 0x7f => {
                if self.x >= 1 {
                    self.x = self.x.min(self.cols) - 1;
                    *self.at(self.x, self.y) = b' ';
                }
            }
            b => {
                if self.x >= self.cols {
                    self.newline();
                }
                *self.at(self.x, self.y) = b;
                self.x += 1;
            }
        }
    }

    /// The screen's rows from the top, `cols * rows` cells.
    pub fn copy_to(&self, out: &mut [u8]) {
        let split = self.top * self.cols;
        let tail = self.cells.len() - split;
        out[..tail].copy_from_slice(&self.cells[split..]);
        out[tail..].copy_from_slice(&self.cells[..split]);
    }

    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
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
