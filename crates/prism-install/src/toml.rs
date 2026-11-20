//! The TOML subset install manifests use: comments, `[table]`, `[[array-of-tables]]`, and
//! `key = value` with strings (basic and literal), integers, booleans and arrays of those
//! (arrays may span lines and end with a comma). Nothing else (no inline tables, dotted keys,
//! dates or floats).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<Value>),
}

impl Value {
    pub fn str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }
    pub fn strs(&self) -> Option<Vec<String>> {
        match self {
            Value::Array(a) => a.iter().map(|v| v.str().map(|s| s.to_string())).collect(),
            _ => None,
        }
    }
}

/// One table as written: its name, whether it is a `[[...]]` entry, its first line, its keys.
pub struct Table {
    pub name: String,
    pub array: bool,
    pub line: usize,
    pub keys: Vec<(String, Value)>,
}

impl Table {
    pub fn header(&self) -> String {
        if self.array { format!("[[{}]]", self.name) } else { format!("[{}]", self.name) }
    }
}

pub fn parse(text: &str) -> Result<Vec<Table>, String> {
    let mut tables = alloc::vec![Table { name: String::new(), array: false, line: 0, keys: Vec::new() }];
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let no = i + 1;
        let line = strip_comment(lines[i]).trim();
        i += 1;
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[[") {
            let name = rest.strip_suffix("]]").ok_or_else(|| format!("line {no}: unclosed [[table]]"))?.trim();
            check_key(name, no)?;
            tables.push(Table { name: name.to_string(), array: true, line: no, keys: Vec::new() });
        } else if let Some(rest) = line.strip_prefix('[') {
            let name = rest.strip_suffix(']').ok_or_else(|| format!("line {no}: unclosed [table]"))?.trim();
            check_key(name, no)?;
            if tables.iter().any(|t| !t.array && t.name == name) {
                return Err(format!("line {no}: [{name}] twice"));
            }
            tables.push(Table { name: name.to_string(), array: false, line: no, keys: Vec::new() });
        } else {
            let (k, v) = line.split_once('=').ok_or_else(|| format!("line {no}: expected key = value"))?;
            let k = k.trim();
            check_key(k, no)?;
            // An array may continue over the following lines until its brackets balance.
            let mut v = String::from(v.trim());
            while v.starts_with('[') && !balanced(&v) {
                let next = lines.get(i).ok_or_else(|| format!("line {no}: unclosed array"))?;
                v.push(' ');
                v.push_str(strip_comment(next).trim());
                i += 1;
            }
            let mut p = Parser { s: v.as_bytes(), at: 0, line: no };
            let value = p.value()?;
            p.ws();
            if p.at != p.s.len() {
                return Err(format!("line {no}: unexpected text after the value"));
            }
            let t = tables.last_mut().unwrap();
            if t.keys.iter().any(|(have, _)| have == k) {
                return Err(format!("line {no}: {k} twice"));
            }
            t.keys.push((k.to_string(), value));
        }
    }
    if tables[0].keys.is_empty() {
        tables.remove(0);
    }
    Ok(tables)
}

fn check_key(k: &str, no: usize) -> Result<(), String> {
    if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        Ok(())
    } else {
        Err(format!("line {no}: bad name {k:?}"))
    }
}

/// The line without a `#` comment (a `#` inside a string stays).
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' => return &line[..i],
            None => {}
        }
    }
    line
}

fn balanced(v: &str) -> bool {
    let mut depth = 0i32;
    let mut quote = None;
    let mut escaped = false;
    for c in v.chars() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            },
        }
    }
    depth <= 0
}

struct Parser<'a> {
    s: &'a [u8],
    at: usize,
    line: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.at < self.s.len() && (self.s[self.at] == b' ' || self.s[self.at] == b'\t') {
            self.at += 1;
        }
    }

    fn err(&self, what: &str) -> String {
        format!("line {}: {what}", self.line)
    }

    fn value(&mut self) -> Result<Value, String> {
        self.ws();
        match self.s.get(self.at) {
            Some(b'"') => self.basic(),
            Some(b'\'') => {
                let start = self.at + 1;
                let end = self.s[start..].iter().position(|&b| b == b'\'').ok_or_else(|| self.err("unclosed string"))? + start;
                self.at = end + 1;
                Ok(Value::Str(String::from_utf8_lossy(&self.s[start..end]).into_owned()))
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.ws();
                    match self.s.get(self.at) {
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Value::Array(items));
                        }
                        None => return Err(self.err("unclosed array")),
                        _ => {}
                    }
                    items.push(self.value()?);
                    self.ws();
                    match self.s.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b']') => {}
                        _ => return Err(self.err("expected , or ] in the array")),
                    }
                }
            }
            Some(_) => {
                let start = self.at;
                while self.at < self.s.len() && !matches!(self.s[self.at], b',' | b']' | b' ' | b'\t') {
                    self.at += 1;
                }
                let word = core::str::from_utf8(&self.s[start..self.at]).map_err(|_| self.err("bad value"))?;
                match word {
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    w => w.replace('_', "").parse::<i64>().map(Value::Int).map_err(|_| self.err(&format!("bad value {w:?}"))),
                }
            }
            None => Err(self.err("missing value")),
        }
    }

    fn basic(&mut self) -> Result<Value, String> {
        self.at += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.s.get(self.at).ok_or_else(|| self.err("unclosed string"))?;
            self.at += 1;
            match b {
                b'"' => return String::from_utf8(out).map(Value::Str).map_err(|_| self.err("string is not UTF-8")),
                b'\\' => {
                    let e = *self.s.get(self.at).ok_or_else(|| self.err("unclosed string"))?;
                    self.at += 1;
                    out.push(match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'"' => b'"',
                        b'\\' => b'\\',
                        _ => return Err(self.err("unknown escape")),
                    });
                }
                _ => out.push(b),
            }
        }
    }
}
