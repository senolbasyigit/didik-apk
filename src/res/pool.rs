//! String pools.

use super::{Chunk, span_of};
use crate::dex::fits;
use didik_core::{Error, Reader, Result, Span};
use std::borrow::Cow;

const UTF8: u32 = 0x100;

/// A table of strings, decoded on demand.
#[derive(Debug, Clone)]
pub struct Pool<'a> {
    chunk: Reader<'a>,
    count: u32,
    offsets: u32,
    start: u32,
    utf8: bool,
}

impl<'a> Pool<'a> {
    /// A pool without strings.
    pub(super) fn empty() -> Self {
        Self {
            chunk: Reader::new(&[]),
            count: 0,
            offsets: 0,
            start: 0,
            utf8: true,
        }
    }

    pub(super) fn read(chunk: Chunk, mut r: Reader<'a>) -> Result<Self> {
        let whole = r.clone();
        let count = r.u32()?;
        r.skip(4)?;
        let flags = r.u32()?;
        let start = r.u32()?;
        r.seek(chunk.header_size.into())?;
        fits(&r, count, 4)?;
        Ok(Self {
            chunk: whole,
            count,
            offsets: chunk.header_size.into(),
            start,
            utf8: flags & UTF8 != 0,
        })
    }

    /// Number of strings.
    pub fn len(&self) -> u32 {
        self.count
    }

    /// True when there are no strings.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The whole pool.
    pub fn span(&self) -> Span {
        span_of(&self.chunk)
    }

    /// The string at `index` with the bytes it is stored in.
    pub fn get(&self, index: u32) -> Result<(Cow<'a, str>, Span)> {
        self.get_prefix(index, usize::MAX)
    }

    /// Like [`Pool::get`], but reads at most `max` bytes of the string and
    /// adds `...` when there are more. A crafted file can refer to one long
    /// string from many places.
    pub fn get_prefix(&self, index: u32, max: usize) -> Result<(Cow<'a, str>, Span)> {
        let mut r = self.chunk.clone();
        if index >= self.count {
            return Err(Error::malformed(
                r.offset(),
                format!("string {index} of {}", self.count),
            ));
        }
        r.seek(u64::from(self.offsets) + u64::from(index) * 4)?;
        let offset = r.u32()?;
        r.seek(u64::from(self.start) + u64::from(offset))?;
        let at = r.offset();
        let bytes = if self.utf8 {
            length8(&mut r)?;
            let mut len = length8(&mut r)?;
            // Old writers dropped the top bits of the length. The platform
            // looks for the terminator in the same steps.
            while len < r.remaining() && r.peek(len + 1).is_some_and(|b| b[len] != 0) {
                len += 0x8000;
            }
            r.take(len.min(r.remaining()))?
        } else {
            let mut len = usize::from(r.u16()?);
            if len & 0x8000 != 0 {
                len = (len & 0x7fff) << 16 | usize::from(r.u16()?);
            }
            r.take(len * 2)?
        };
        let span = Span {
            offset: at,
            len: r.offset() - at,
        };
        let shown = &bytes[..bytes.len().min(max)];
        let mut text = if self.utf8 {
            crate::dex::decode_loose(shown)
        } else {
            let units = shown.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c));
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect::<String>()
                .into()
        };
        if shown.len() < bytes.len() {
            text.to_mut().push_str("...");
        }
        Ok((text, span))
    }
}

fn length8(r: &mut Reader<'_>) -> Result<usize> {
    let first = usize::from(r.u8()?);
    if first & 0x80 == 0 {
        return Ok(first);
    }
    Ok((first & 0x7f) << 8 | usize::from(r.u8()?))
}
