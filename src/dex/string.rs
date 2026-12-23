//! Strings in MUTF-8, the modified UTF-8 that DEX files use.

use didik_core::{Error, Reader, Result, Span};
use std::borrow::Cow;

/// A string as stored: its declared length and where its bytes start.
///
/// Decoding is left to the caller, because a crafted file can point a million
/// identifiers at one very long string.
#[derive(Debug, Clone, Copy)]
pub struct DexString<'a> {
    /// Offset of the string data item.
    pub offset: u32,
    /// Declared length in UTF-16 code units.
    pub utf16_len: u32,
    data_offset: u64,
    rest: &'a [u8],
}

impl<'a> DexString<'a> {
    pub(super) fn read(data: &'a [u8], offset: u32) -> Result<Self> {
        let mut r = Reader::new(data);
        r.seek(offset.into())?;
        let utf16_len = r.uleb(32)? as u32;
        let data_offset = r.offset();
        let rest = r.take(r.remaining())?;
        Ok(Self {
            offset,
            utf16_len,
            data_offset,
            rest,
        })
    }

    /// The encoded bytes up to, not including, the terminating zero.
    pub fn bytes(&self) -> &'a [u8] {
        let end = self.rest.iter().position(|&b| b == 0);
        &self.rest[..end.unwrap_or(self.rest.len())]
    }

    /// The string data item, from its length to the terminating zero.
    pub fn span(&self) -> Span {
        let head = self.data_offset - u64::from(self.offset);
        let tail = (self.bytes().len() + 1).min(self.rest.len());
        Span {
            offset: self.offset.into(),
            len: head + tail as u64,
        }
    }

    /// True when the encoded bytes are exactly `other`. Does not read further
    /// than `other` is long.
    pub fn is(&self, other: &[u8]) -> bool {
        self.rest.starts_with(other) && self.rest.get(other.len()) == Some(&0)
    }

    /// The exact UTF-16 code units, checked against the declared length.
    pub fn units(&self) -> Result<Vec<u16>> {
        let mut units = Vec::new();
        let mut decoder = Decoder::new(self);
        for unit in &mut decoder {
            units.push(unit?);
        }
        if units.len() as u64 != u64::from(self.utf16_len) {
            return Err(Error::malformed(
                self.offset.into(),
                format!(
                    "string declares {} UTF-16 units and holds {}",
                    self.utf16_len,
                    units.len()
                ),
            ));
        }
        Ok(units)
    }

    /// The text. Unpaired surrogates and undecodable bytes become U+FFFD.
    pub fn text(&self) -> Cow<'a, str> {
        let bytes = self.bytes();
        // Plain UTF-8 needs no conversion: MUTF-8 differs only for NUL and for
        // characters outside the BMP, neither of which is valid UTF-8 here.
        match std::str::from_utf8(bytes) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => Cow::Owned(self.lossy(usize::MAX)),
        }
    }

    /// At most `max` characters of the text, with `...` appended when cut.
    pub fn prefix(&self, max: usize) -> String {
        self.lossy(max)
    }

    fn lossy(&self, max: usize) -> String {
        lossy(Decoder::new(self), max)
    }
}

/// Decodes bytes that are either UTF-8 or MUTF-8. Resource files hold both.
pub(crate) fn decode_loose(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => {
            let decoder = Decoder {
                rest: bytes,
                offset: 0,
                loose: true,
                failed: false,
            };
            Cow::Owned(lossy(decoder, usize::MAX))
        }
    }
}

fn lossy(decoder: Decoder<'_>, max: usize) -> String {
    let mut bad = false;
    let units = decoder.map_while(|u| {
        bad = u.is_err();
        u.ok()
    });
    let mut out = String::new();
    let mut cut = false;
    for (n, c) in char::decode_utf16(units).enumerate() {
        if n == max {
            cut = true;
            break;
        }
        out.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    if cut {
        out.push_str("...");
    } else if bad {
        out.push(char::REPLACEMENT_CHARACTER);
    }
    out
}

struct Decoder<'a> {
    rest: &'a [u8],
    offset: u64,
    /// Accept the end of the data in place of the terminating zero.
    loose: bool,
    failed: bool,
}

impl<'a> Decoder<'a> {
    fn new(s: &DexString<'a>) -> Self {
        Self {
            rest: s.rest,
            offset: s.data_offset,
            loose: false,
            failed: false,
        }
    }
}

impl Iterator for Decoder<'_> {
    type Item = Result<u16>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let tail = |i: usize| match self.rest.get(i) {
            Some(&b) if b & 0xc0 == 0x80 => Some(u16::from(b & 0x3f)),
            _ => None,
        };
        let decoded = match self.rest.first() {
            Some(0) => return None,
            None if self.loose => return None,
            Some(&b @ 1..=0x7f) => Some((u16::from(b), 1)),
            Some(&b @ 0xc0..=0xdf) => tail(1).map(|x| (u16::from(b & 0x1f) << 6 | x, 2)),
            Some(&b @ 0xe0..=0xef) => tail(1)
                .zip(tail(2))
                .map(|(x, y)| (u16::from(b & 0x0f) << 12 | x << 6 | y, 3)),
            _ => None,
        };
        Some(match decoded {
            Some((unit, used)) => {
                self.rest = &self.rest[used..];
                self.offset += used as u64;
                Ok(unit)
            }
            None => {
                self.failed = true;
                Err(Error::malformed(
                    self.offset,
                    "invalid or unterminated MUTF-8 string",
                ))
            }
        })
    }
}

/// Encodes text the way DEX files store it, without the terminating zero.
pub fn encode(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for unit in text.encode_utf16() {
        match unit {
            1..=0x7f => out.push(unit as u8),
            0 | 0x80..=0x7ff => {
                out.push(0xc0 | (unit >> 6) as u8);
                out.push(0x80 | (unit & 0x3f) as u8);
            }
            _ => {
                out.push(0xe0 | (unit >> 12) as u8);
                out.push(0x80 | (unit >> 6 & 0x3f) as u8);
                out.push(0x80 | (unit & 0x3f) as u8);
            }
        }
    }
    out
}
