//! Encoded constants and annotations.

use super::fits;
use didik_core::{Error, Reader, Result, Span};

/// Arrays and annotations nested deeper than this are refused.
const MAX_DEPTH: u32 = 32;
/// Constants decoded from one array or annotation before giving up.
pub(super) const MAX_VALUES: u32 = 1 << 20;

/// A constant. Indices point into the tables of the DEX file.
#[derive(Debug, Clone, PartialEq)]
#[allow(missing_docs)]
pub enum Value {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    /// Prototype index.
    MethodType(u32),
    /// Method handle index.
    MethodHandle(u32),
    /// String index.
    String(u32),
    /// Type index.
    Type(u32),
    /// Field index.
    Field(u32),
    /// Method index.
    Method(u32),
    /// Field index of the enum constant.
    Enum(u32),
    Array(Vec<Value>),
    Annotation(Annotation),
    Null,
    Boolean(bool),
}

/// An annotation: its type and named values.
#[derive(Debug, Clone, PartialEq)]
pub struct Annotation {
    /// Type index of the annotation interface.
    pub ty: u32,
    /// Pairs of string index and value.
    pub elements: Vec<(u32, Value)>,
}

/// An annotation attached to something, with its visibility.
#[derive(Debug, Clone, PartialEq)]
pub struct AnnotationItem {
    /// 0 build time, 1 visible at run time, 2 used by the system.
    pub visibility: u8,
    /// The annotation.
    pub annotation: Annotation,
    /// Where it is stored.
    pub span: Span,
}

/// Offsets of the annotation sets of a class and its members.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnnotationsDirectory {
    /// Set for the class itself, or 0.
    pub class: u32,
    /// Field index and set offset.
    pub fields: Vec<(u32, u32)>,
    /// Method index and set offset.
    pub methods: Vec<(u32, u32)>,
    /// Method index and set reference list offset.
    pub parameters: Vec<(u32, u32)>,
}

impl AnnotationsDirectory {
    pub(super) fn read(mut r: Reader<'_>) -> Result<Self> {
        let class = r.u32()?;
        let counts = [r.u32()?, r.u32()?, r.u32()?];
        let mut lists = [Vec::new(), Vec::new(), Vec::new()];
        for (list, count) in lists.iter_mut().zip(counts) {
            fits(&r, count, 8)?;
            for _ in 0..count {
                list.push((r.u32()?, r.u32()?));
            }
        }
        let [fields, methods, parameters] = lists;
        Ok(Self {
            class,
            fields,
            methods,
            parameters,
        })
    }
}

impl AnnotationItem {
    /// `left` is shared by a whole set, whose entries may all point at the
    /// same large annotation.
    pub(super) fn read(mut r: Reader<'_>, left: &mut u32) -> Result<Self> {
        let offset = r.offset();
        let visibility = r.u8()?;
        let annotation = Annotation::read(&mut r, 0, left)?;
        Ok(Self {
            visibility,
            annotation,
            span: Span {
                offset,
                len: r.offset() - offset,
            },
        })
    }
}

fn spend(r: &Reader<'_>, left: &mut u32, count: u32) -> Result<()> {
    *left = left
        .checked_sub(count)
        .ok_or_else(|| Error::limit(r.offset(), format!("more than {MAX_VALUES} constants")))?;
    Ok(())
}

impl Annotation {
    fn read(r: &mut Reader<'_>, depth: u32, left: &mut u32) -> Result<Self> {
        let ty = r.uleb(32)? as u32;
        let count = r.uleb(32)? as u32;
        fits(r, count, 2)?;
        spend(r, left, count)?;
        let mut elements = Vec::with_capacity(count as usize);
        for _ in 0..count {
            elements.push((r.uleb(32)? as u32, Value::read(r, depth + 1, left)?));
        }
        Ok(Self { ty, elements })
    }
}

impl Value {
    pub(super) fn read_array(r: &mut Reader<'_>) -> Result<Vec<Self>> {
        let mut left = MAX_VALUES;
        Self::array(r, 0, &mut left)
    }

    fn array(r: &mut Reader<'_>, depth: u32, left: &mut u32) -> Result<Vec<Self>> {
        let count = r.uleb(32)? as u32;
        fits(r, count, 1)?;
        spend(r, left, count)?;
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            out.push(Self::read(r, depth + 1, left)?);
        }
        Ok(out)
    }

    fn read(r: &mut Reader<'_>, depth: u32, left: &mut u32) -> Result<Self> {
        let at = r.offset();
        if depth > MAX_DEPTH {
            return Err(Error::limit(at, "constants nested too deeply"));
        }
        let head = r.u8()?;
        let (kind, arg) = (head & 0x1f, usize::from(head >> 5));
        let bad = || Error::malformed(at, format!("constant type {kind:#04x} of size {arg}"));
        // Numbers are stored without their redundant high bytes. Integers are
        // sign extended, floating point numbers are filled at the low end.
        let mut raw = [0u8; 8];
        let mut size = 0;
        if !matches!(kind, 0x1c..=0x1f) {
            size = arg + 1;
            raw[..size].copy_from_slice(r.take(size)?);
        }
        let unsigned = u64::from_le_bytes(raw);
        let shift = 64 - 8 * size as u32;
        let signed = || (unsigned << shift) as i64 >> shift;
        let limit = |max: usize| if size <= max { Ok(()) } else { Err(bad()) };
        let index = || limit(4).map(|()| unsigned as u32);
        Ok(match kind {
            0x00 => limit(1).map(|()| Value::Byte(signed() as i8))?,
            0x02 => limit(2).map(|()| Value::Short(signed() as i16))?,
            0x03 => limit(2).map(|()| Value::Char(unsigned as u16))?,
            0x04 => limit(4).map(|()| Value::Int(signed() as i32))?,
            0x06 => Value::Long(signed()),
            0x10 => limit(4).map(|()| {
                let bits = (unsigned << shift) >> 32;
                Value::Float(f32::from_bits(bits as u32))
            })?,
            0x11 => Value::Double(f64::from_bits(unsigned << shift)),
            0x15 => Value::MethodType(index()?),
            0x16 => Value::MethodHandle(index()?),
            0x17 => Value::String(index()?),
            0x18 => Value::Type(index()?),
            0x19 => Value::Field(index()?),
            0x1a => Value::Method(index()?),
            0x1b => Value::Enum(index()?),
            0x1c if arg == 0 => Value::Array(Self::array(r, depth, left)?),
            0x1d if arg == 0 => Value::Annotation(Annotation::read(r, depth, left)?),
            0x1e if arg == 0 => Value::Null,
            0x1f if arg <= 1 => Value::Boolean(arg == 1),
            _ => return Err(bad()),
        })
    }
}
