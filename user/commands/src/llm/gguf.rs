//! GGUF: the model file format llama.cpp uses (version 3). A header, metadata key/values
//! (the architecture's hyperparameters and the tokenizer's vocabulary), the tensor table
//! (name, dimensions, quantisation type, offset), then the tensor data from an aligned
//! offset. The parser works on the start of the file only; the data streams past it.

use alloc::string::String;
use alloc::vec::Vec;

pub const GGML_F32: u32 = 0;
pub const GGML_F16: u32 = 1;
pub const GGML_Q8_0: u32 = 8;

#[derive(Clone, Debug)]
pub enum Value {
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    F32(f32),
    Bool(bool),
    Str(String),
    Arr(Vec<Value>),
    U64(u64),
    I64(i64),
    F64(f64),
}

impl Value {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::U8(v) => Some(*v as u64),
            Value::U16(v) => Some(*v as u64),
            Value::U32(v) => Some(*v as u64),
            Value::U64(v) => Some(*v),
            Value::I8(v) => Some(*v as u64),
            Value::I16(v) => Some(*v as u64),
            Value::I32(v) => Some(*v as u64),
            Value::I64(v) => Some(*v as u64),
            _ => None,
        }
    }
    pub fn as_f32(&self) -> Option<f32> {
        match self {
            Value::F32(v) => Some(*v),
            Value::F64(v) => Some(*v as f32),
            other => other.as_u64().map(|v| v as f32),
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Tensor {
    pub name: String,
    pub dims: Vec<u64>,
    pub ty: u32,
    /// Offset from the start of the tensor data.
    pub offset: u64,
}

impl Tensor {
    pub fn elements(&self) -> u64 {
        self.dims.iter().product()
    }
    /// Bytes on disk for this tensor's type.
    pub fn bytes(&self) -> u64 {
        type_bytes(self.ty, self.elements())
    }
}

pub fn type_bytes(ty: u32, elements: u64) -> u64 {
    match ty {
        GGML_F32 => elements * 4,
        GGML_F16 => elements * 2,
        GGML_Q8_0 => elements / 32 * 34,
        2 | 3 => elements / 32 * if ty == 2 { 18 } else { 20 }, // Q4_0, Q4_1
        14 => elements / 256 * 210,                            // Q6_K
        _ => 0,
    }
}

pub fn type_name(ty: u32) -> &'static str {
    match ty {
        GGML_F32 => "F32",
        GGML_F16 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        GGML_Q8_0 => "Q8_0",
        14 => "Q6_K",
        _ => "?",
    }
}

pub struct Gguf {
    pub kv: Vec<(String, Value)>,
    pub tensors: Vec<Tensor>,
    pub alignment: u64,
    /// Where the tensor data starts in the file.
    pub data_offset: u64,
}

struct Cursor<'a> {
    b: &'a [u8],
    p: usize,
}

/// `Err(None)` = more bytes needed; `Err(Some(msg))` = malformed.
type R<T> = Result<T, Option<String>>;

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if self.p + n > self.b.len() {
            return Err(None);
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn string(&mut self) -> R<String> {
        let n = self.u64()? as usize;
        if n > 1 << 24 {
            return Err(Some(String::from("string too long")));
        }
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
    fn value(&mut self, ty: u32) -> R<Value> {
        Ok(match ty {
            0 => Value::U8(self.take(1)?[0]),
            1 => Value::I8(self.take(1)?[0] as i8),
            2 => Value::U16(u16::from_le_bytes(self.take(2)?.try_into().unwrap())),
            3 => Value::I16(i16::from_le_bytes(self.take(2)?.try_into().unwrap())),
            4 => Value::U32(self.u32()?),
            5 => Value::I32(self.u32()? as i32),
            6 => Value::F32(f32::from_bits(self.u32()?)),
            7 => Value::Bool(self.take(1)?[0] != 0),
            8 => Value::Str(self.string()?),
            9 => {
                let et = self.u32()?;
                let n = self.u64()? as usize;
                if n > 1 << 26 {
                    return Err(Some(String::from("array too long")));
                }
                let mut v = Vec::with_capacity(n.min(1 << 20));
                for _ in 0..n {
                    v.push(self.value(et)?);
                }
                Value::Arr(v)
            }
            10 => Value::U64(self.u64()?),
            11 => Value::I64(self.u64()? as i64),
            12 => Value::F64(f64::from_bits(self.u64()?)),
            other => return Err(Some(alloc::format!("metadata value type {other}"))),
        })
    }
}

/// Parse the header, metadata and tensor table from the first `b` bytes of the file.
/// `Err(None)` means `b` is too short so far.
pub fn parse(b: &[u8]) -> Result<Gguf, Option<String>> {
    let mut c = Cursor { b, p: 0 };
    if c.take(4)? != b"GGUF" {
        return Err(Some(String::from("not a GGUF file")));
    }
    let version = c.u32()?;
    if !(2..=3).contains(&version) {
        return Err(Some(alloc::format!("GGUF version {version}")));
    }
    let n_tensors = c.u64()? as usize;
    let n_kv = c.u64()? as usize;
    if n_tensors > 1 << 16 || n_kv > 1 << 16 {
        return Err(Some(String::from("absurd counts")));
    }
    let mut kv = Vec::with_capacity(n_kv);
    for _ in 0..n_kv {
        let key = c.string()?;
        let ty = c.u32()?;
        let v = c.value(ty)?;
        kv.push((key, v));
    }
    let mut tensors = Vec::with_capacity(n_tensors);
    for _ in 0..n_tensors {
        let name = c.string()?;
        let nd = c.u32()? as usize;
        if nd > 4 {
            return Err(Some(alloc::format!("tensor {name} has {nd} dimensions")));
        }
        let mut dims = Vec::with_capacity(nd);
        for _ in 0..nd {
            dims.push(c.u64()?);
        }
        let ty = c.u32()?;
        let offset = c.u64()?;
        tensors.push(Tensor { name, dims, ty, offset });
    }
    let alignment = kv.iter().find(|(k, _)| k == "general.alignment").and_then(|(_, v)| v.as_u64()).unwrap_or(32);
    let data_offset = (c.p as u64).div_ceil(alignment) * alignment;
    Ok(Gguf { kv, tensors, alignment, data_offset })
}

impl Gguf {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.kv.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn u32(&self, key: &str) -> Option<u32> {
        self.get(key).and_then(|v| v.as_u64()).map(|v| v as u32)
    }
    pub fn f32(&self, key: &str) -> Option<f32> {
        self.get(key).and_then(|v| v.as_f32())
    }
    pub fn str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str())
    }
    pub fn arr(&self, key: &str) -> Option<&[Value]> {
        match self.get(key) {
            Some(Value::Arr(v)) => Some(v),
            _ => None,
        }
    }
    pub fn tensor(&self, name: &str) -> Option<&Tensor> {
        self.tensors.iter().find(|t| t.name == name)
    }
    /// Bytes of tensor data (end of the last tensor).
    pub fn data_bytes(&self) -> u64 {
        self.tensors.iter().map(|t| t.offset + t.bytes()).max().unwrap_or(0)
    }
}
