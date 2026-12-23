//! Typed values, as used in XML attributes and in the resource table.

use didik_core::{Reader, Result};

/// A typed value. Strings are indices into the pool of the same file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value {
    /// Undefined, or explicitly empty when true.
    Null(bool),
    /// A resource identifier, for example `0x7f010001`.
    Reference(u32),
    /// A theme attribute identifier.
    Attribute(u32),
    /// String index.
    String(u32),
    /// A floating point number.
    Float(f32),
    /// A length and its unit, still packed.
    Dimension(u32),
    /// A percentage, still packed.
    Fraction(u32),
    /// A number written in decimal.
    Int(i32),
    /// A number written in hexadecimal.
    Hex(u32),
    /// A truth value.
    Bool(bool),
    /// A color. The first number is the type code, which tells how it was
    /// written in the source.
    Color(u8, u32),
    /// A type code this crate does not know, with the raw data.
    Other(u8, u32),
}

impl Value {
    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self> {
        r.skip(3)?;
        let kind = r.u8()?;
        Ok(Self::new(kind, r.u32()?))
    }

    pub(super) fn new(kind: u8, data: u32) -> Self {
        match kind {
            0x00 => Value::Null(data == 1),
            0x01 | 0x07 => Value::Reference(data),
            0x02 | 0x08 => Value::Attribute(data),
            0x03 => Value::String(data),
            0x04 => Value::Float(f32::from_bits(data)),
            0x05 => Value::Dimension(data),
            0x06 => Value::Fraction(data),
            0x10 => Value::Int(data as i32),
            0x11 => Value::Hex(data),
            0x12 => Value::Bool(data != 0),
            0x1c..=0x1f => Value::Color(kind, data),
            _ => Value::Other(kind, data),
        }
    }

    /// The value as an integer, for the types Android accepts as one.
    pub fn as_int(&self) -> Option<i64> {
        match *self {
            Value::Int(v) => Some(v.into()),
            Value::Hex(v) | Value::Color(_, v) => Some(v.into()),
            Value::Bool(v) => Some(v.into()),
            _ => None,
        }
    }

    /// Text for values that need no lookup. `None` for strings, references and
    /// theme attributes.
    pub fn plain_text(&self) -> Option<String> {
        Some(match *self {
            Value::Null(false) => "@null".to_owned(),
            Value::Null(true) => "@empty".to_owned(),
            Value::Reference(_) | Value::Attribute(_) | Value::String(_) => return None,
            Value::Float(v) => v.to_string(),
            Value::Dimension(v) => {
                const UNITS: [&str; 6] = ["px", "dp", "sp", "pt", "in", "mm"];
                let unit = UNITS.get((v & 0xf) as usize).unwrap_or(&"?");
                format!("{}{unit}", rounded(complex(v)))
            }
            Value::Fraction(v) => {
                let unit = match v & 0xf {
                    0 => "%",
                    1 => "%p",
                    _ => "?",
                };
                format!("{}{unit}", rounded(complex(v) * 100.0))
            }
            Value::Int(v) => v.to_string(),
            Value::Hex(v) => format!("{v:#x}"),
            Value::Bool(v) => v.to_string(),
            Value::Color(kind, v) => match kind {
                0x1c => format!("#{v:08x}"),
                0x1d => format!("#{:06x}", v & 0xff_ffff),
                // Written with one digit per channel, stored with both.
                0x1e => format!("#{}", short(v, 4)),
                _ => format!("#{}", short(v, 3)),
            },
            Value::Other(kind, v) => format!("(type {kind:#04x}) {v:#x}"),
        })
    }
}

/// The number in a packed length or percentage: a signed 24-bit mantissa and
/// one of four positions for its binary point.
fn complex(v: u32) -> f32 {
    let shift = [0, 7, 15, 23][(v >> 4 & 3) as usize];
    let mantissa = (v as i32 >> 8) as f32;
    mantissa / (1u32 << shift) as f32
}

/// The packed form holds six to seven digits; more would be noise.
fn rounded(v: f32) -> f64 {
    (f64::from(v) * 1e4).round() / 1e4
}

fn short(v: u32, digits: u32) -> String {
    (0..digits)
        .rev()
        .map(|i| format!("{:x}", v >> (i * 8) & 0xf))
        .collect()
}
