//! Compiled resources: binary XML and the resource table.
//!
//! Both are built from the same chunks, so they share string pools and typed
//! values. Offsets are absolute in the slice given to `parse`.

mod attrs;
mod config;
mod pool;
mod table;
mod value;
mod xml;

pub use attrs::{attribute_name, flag_names};
pub use config::Config;
pub use pool::Pool;
pub use table::{Content, Package, Resource, Table};
pub use value::Value;
pub(crate) use xml::reference;
pub use xml::{ANDROID, Attribute, Element, Node, Xml};

use didik_core::{Error, Reader, Result, Span};

/// The start of every structure in a compiled resource file.
#[derive(Debug, Clone, Copy)]
struct Chunk {
    kind: u16,
    header_size: u16,
    size: u32,
}

impl Chunk {
    /// Reads the chunk at the position of `r` and returns a reader over all of
    /// it, positioned behind the common header. `r` moves past the chunk.
    fn read<'a>(r: &mut Reader<'a>) -> Result<(Chunk, Reader<'a>)> {
        let at = r.offset();
        let start = r.position() as u64;
        let mut head = r.clone();
        let chunk = Chunk {
            kind: head.u16()?,
            header_size: head.u16()?,
            size: head.u32()?,
        };
        if chunk.header_size < 8 || u32::from(chunk.header_size) > chunk.size {
            return Err(Error::malformed(
                at,
                format!(
                    "chunk of {} bytes with a header of {}",
                    chunk.size, chunk.header_size
                ),
            ));
        }
        let mut body = r.sub(start, chunk.size.into())?;
        r.skip(chunk.size.into())?;
        body.skip(8)?;
        Ok((chunk, body))
    }
}

fn span_of(r: &Reader<'_>) -> Span {
    Span {
        offset: r.offset() - r.position() as u64,
        len: r.bytes().len() as u64,
    }
}
