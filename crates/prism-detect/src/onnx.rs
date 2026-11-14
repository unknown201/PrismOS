//! A reader for the part of ONNX a detection model uses: the protobuf wire format, the
//! graph's nodes with their attributes, and initializers as raw little-endian tensors.
//!
//! The file is untrusted (a model a workload supplies). Every length is checked against the
//! slice it indexes and nothing is allocated from a length field alone; errors are text.
//! Field numbers are those of `onnx.proto3` (ONNX IR version 3 and later).

use alloc::string::String;
use alloc::vec::Vec;

pub type Result<T> = core::result::Result<T, String>;

fn err<T>(s: &str) -> Result<T> {
    Err(String::from(s))
}

/// One field of a protobuf message.
#[derive(Clone, Copy)]
enum Value<'a> {
    Varint(u64),
    Fixed32(u32),
    Fixed64,
    Bytes(&'a [u8]),
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let Some((&c, rest)) = self.b.split_first() else { return err("truncated varint") };
            self.b = rest;
            v |= ((c & 0x7F) as u64) << (7 * i);
            if c & 0x80 == 0 {
                return Ok(v);
            }
        }
        err("varint longer than ten bytes")
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8]> {
        if n > self.b.len() as u64 {
            return err("field longer than its message");
        }
        let (a, rest) = self.b.split_at(n as usize);
        self.b = rest;
        Ok(a)
    }

    /// The next field: (field number, value), or None at the end of the message.
    fn field(&mut self) -> Result<Option<(u32, Value<'a>)>> {
        if self.b.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let number = (key >> 3) as u32;
        let v = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                self.take(8)?;
                Value::Fixed64
            }
            2 => {
                let n = self.varint()?;
                Value::Bytes(self.take(n)?)
            }
            5 => Value::Fixed32(u32::from_le_bytes(self.take(4)?.try_into().unwrap())),
            _ => return err("unsupported protobuf wire type"),
        };
        Ok(Some((number, v)))
    }
}

fn text(b: &[u8]) -> Result<&str> {
    core::str::from_utf8(b).map_err(|_| String::from("name is not UTF-8"))
}

/// Repeated int64, packed or not, appended to `out` (bounded by the bytes that carry them).
fn ints(v: Value, out: &mut Vec<i64>) -> Result<()> {
    match v {
        Value::Varint(x) => out.push(x as i64),
        Value::Bytes(b) => {
            let mut r = Reader { b };
            while !r.b.is_empty() {
                out.push(r.varint()? as i64);
            }
        }
        _ => return err("integer list with the wrong wire type"),
    }
    Ok(())
}

pub const FLOAT: i32 = 1;
pub const INT64: i32 = 7;

/// An initializer or a tensor attribute. `raw` is little-endian elements.
#[derive(Clone, Debug, Default)]
pub struct Tensor<'a> {
    pub name: &'a str,
    pub dims: Vec<i64>,
    pub data_type: i32,
    pub raw: &'a [u8],
}

impl Tensor<'_> {
    pub fn elements(&self) -> Result<usize> {
        let mut n = 1usize;
        for &d in &self.dims {
            if d < 0 {
                return err("negative tensor dimension");
            }
            n = n.checked_mul(d as usize).ok_or("tensor size overflows")?;
        }
        Ok(n)
    }

    pub fn floats(&self) -> Result<Vec<f32>> {
        if self.data_type != FLOAT || self.raw.len() != self.elements()?.checked_mul(4).ok_or("tensor size overflows")? {
            return Err(alloc::format!("tensor {} is not raw float32 of its declared size", self.name));
        }
        Ok(self.raw.chunks_exact(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect())
    }

    pub fn int64s(&self) -> Result<Vec<i64>> {
        if self.data_type != INT64 || self.raw.len() != self.elements()?.checked_mul(8).ok_or("tensor size overflows")? {
            return Err(alloc::format!("tensor {} is not raw int64 of its declared size", self.name));
        }
        Ok(self.raw.chunks_exact(8).map(|c| i64::from_le_bytes(c.try_into().unwrap())).collect())
    }
}

fn tensor<'a>(b: &'a [u8]) -> Result<Tensor<'a>> {
    let mut t = Tensor::default();
    let mut r = Reader { b };
    let mut typed_data = false;
    while let Some((n, v)) = r.field()? {
        match (n, v) {
            (1, v) => ints(v, &mut t.dims)?,
            (2, Value::Varint(x)) => t.data_type = x as i32,
            (8, Value::Bytes(s)) => t.name = text(s)?,
            (9, Value::Bytes(s)) => t.raw = s,
            // float_data, int32_data, int64_data, double_data, uint64_data, external data.
            (4 | 5 | 7 | 10 | 11 | 13, _) => typed_data = true,
            (14, Value::Varint(x)) if x != 0 => typed_data = true,
            _ => {}
        }
    }
    if typed_data && t.raw.is_empty() {
        return Err(alloc::format!("tensor {}: only raw_data tensors are supported", t.name));
    }
    Ok(t)
}

#[derive(Clone, Debug)]
pub enum Attr<'a> {
    Int(i64),
    Float(f32),
    Str(&'a str),
    Ints(Vec<i64>),
    Other,
}

#[derive(Clone, Debug)]
pub struct Node<'a> {
    pub op: &'a str,
    pub name: &'a str,
    pub inputs: Vec<&'a str>,
    pub outputs: Vec<&'a str>,
    pub attrs: Vec<(&'a str, Attr<'a>)>,
}

impl<'a> Node<'a> {
    pub fn int(&self, name: &str, default: i64) -> Result<i64> {
        match self.attrs.iter().find(|a| a.0 == name) {
            None => Ok(default),
            Some((_, Attr::Int(v))) => Ok(*v),
            Some(_) => Err(alloc::format!("{}: attribute {name} is not an integer", self.op)),
        }
    }

    pub fn ints(&self, name: &str) -> Result<Option<&[i64]>> {
        match self.attrs.iter().find(|a| a.0 == name) {
            None => Ok(None),
            Some((_, Attr::Ints(v))) => Ok(Some(v)),
            Some(_) => Err(alloc::format!("{}: attribute {name} is not an integer list", self.op)),
        }
    }

    pub fn str(&self, name: &str, default: &'a str) -> Result<&'a str> {
        match self.attrs.iter().find(|a| a.0 == name) {
            None => Ok(default),
            Some((_, Attr::Str(v))) => Ok(v),
            Some(_) => Err(alloc::format!("{}: attribute {name} is not a string", self.op)),
        }
    }
}

fn attribute<'a>(b: &'a [u8]) -> Result<(&'a str, Attr<'a>)> {
    let mut r = Reader { b };
    let (mut name, mut value, mut list) = ("", Attr::Other, Vec::new());
    let mut has_list = false;
    while let Some((n, v)) = r.field()? {
        match (n, v) {
            (1, Value::Bytes(s)) => name = text(s)?,
            (2, Value::Fixed32(x)) => value = Attr::Float(f32::from_bits(x)),
            (3, Value::Varint(x)) => value = Attr::Int(x as i64),
            (4, Value::Bytes(s)) => value = Attr::Str(text(s)?),
            (8, v) => {
                has_list = true;
                ints(v, &mut list)?
            }
            // type = INTS with no elements is an empty list.
            (20, Value::Varint(7)) => has_list = true,
            _ => {}
        }
    }
    Ok((name, if has_list { Attr::Ints(list) } else { value }))
}

fn node<'a>(b: &'a [u8]) -> Result<Node<'a>> {
    let mut n = Node { op: "", name: "", inputs: Vec::new(), outputs: Vec::new(), attrs: Vec::new() };
    let mut r = Reader { b };
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (1, Value::Bytes(s)) => n.inputs.push(text(s)?),
            (2, Value::Bytes(s)) => n.outputs.push(text(s)?),
            (3, Value::Bytes(s)) => n.name = text(s)?,
            (4, Value::Bytes(s)) => n.op = text(s)?,
            (5, Value::Bytes(s)) => n.attrs.push(attribute(s)?),
            (7, Value::Bytes(s)) if !s.is_empty() && s != b"ai.onnx" => return Err(alloc::format!("operator domain {} is not supported", text(s)?)),
            _ => {}
        }
    }
    Ok(n)
}

/// A graph input or output: its name and static shape.
#[derive(Clone, Debug)]
pub struct ValueInfo<'a> {
    pub name: &'a str,
    pub elem_type: i32,
    pub dims: Vec<i64>,
}

fn value_info<'a>(b: &'a [u8]) -> Result<ValueInfo<'a>> {
    let mut out = ValueInfo { name: "", elem_type: 0, dims: Vec::new() };
    let mut r = Reader { b };
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (1, Value::Bytes(s)) => out.name = text(s)?,
            (2, Value::Bytes(ty)) => {
                let mut r = Reader { b: ty };
                while let Some((f, v)) = r.field()? {
                    let (1, Value::Bytes(tt)) = (f, v) else { continue };
                    let mut r = Reader { b: tt };
                    while let Some((f, v)) = r.field()? {
                        match (f, v) {
                            (1, Value::Varint(x)) => out.elem_type = x as i32,
                            (2, Value::Bytes(shape)) => {
                                let mut r = Reader { b: shape };
                                while let Some((f, v)) = r.field()? {
                                    let (1, Value::Bytes(dim)) = (f, v) else { continue };
                                    let mut r = Reader { b: dim };
                                    // A symbolic dimension (dim_param) stays -1.
                                    let mut d = -1;
                                    while let Some((f, v)) = r.field()? {
                                        if let (1, Value::Varint(x)) = (f, v) {
                                            d = x as i64;
                                        }
                                    }
                                    out.dims.push(d);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

#[derive(Debug, Default)]
pub struct Model<'a> {
    pub opset: i64,
    pub nodes: Vec<Node<'a>>,
    pub initializers: Vec<Tensor<'a>>,
    pub inputs: Vec<ValueInfo<'a>>,
    pub outputs: Vec<ValueInfo<'a>>,
}

/// Most nodes and initializers a model may have: a detection model has hundreds.
pub const MAX_ITEMS: usize = 1 << 16;

pub fn parse(bytes: &[u8]) -> Result<Model<'_>> {
    let mut m = Model::default();
    let mut graph = None;
    let mut r = Reader { b: bytes };
    while let Some((f, v)) = r.field()? {
        match (f, v) {
            (7, Value::Bytes(g)) => graph = Some(g),
            (8, Value::Bytes(o)) => {
                let (mut domain, mut version) = (&b""[..], 0);
                let mut r = Reader { b: o };
                while let Some((f, v)) = r.field()? {
                    match (f, v) {
                        (1, Value::Bytes(s)) => domain = s,
                        (2, Value::Varint(x)) => version = x as i64,
                        _ => {}
                    }
                }
                if domain.is_empty() || domain == b"ai.onnx" {
                    m.opset = version;
                }
            }
            _ => {}
        }
    }
    let mut r = Reader { b: graph.ok_or("no graph in the model")? };
    while let Some((f, v)) = r.field()? {
        let Value::Bytes(s) = v else { continue };
        match f {
            1 => m.nodes.push(node(s)?),
            5 => m.initializers.push(tensor(s)?),
            11 => m.inputs.push(value_info(s)?),
            12 => m.outputs.push(value_info(s)?),
            15 => return err("sparse initializers are not supported"),
            _ => {}
        }
        if m.nodes.len() > MAX_ITEMS || m.initializers.len() > MAX_ITEMS {
            return err("model has too many nodes or initializers");
        }
    }
    Ok(m)
}
