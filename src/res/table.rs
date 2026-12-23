//! The resource table, `resources.arsc`.

use super::{Chunk, Config, Pool, Value, span_of, xml::reference};
use crate::dex::fits;
use didik_core::text::safe;
use didik_core::{Error, Reader, Result, Span};
use std::collections::{HashMap, HashSet};

/// References followed before a chain is given up.
const MAX_HOPS: usize = 20;
/// Configurations kept per type. Real apps stay below a few hundred, and every
/// lookup has to visit all of them.
const MAX_CONFIGS: usize = 1024;
/// Bytes of a resource name or string that are put into text.
const MAX_STRING: usize = 4096;

/// A parsed resource table.
#[derive(Debug, Clone)]
pub struct Table<'a> {
    /// String values of all packages.
    pub strings: Pool<'a>,
    /// Packages. Apps have one, dynamic features and libraries add more.
    pub packages: Vec<Package<'a>>,
    /// Contradictions that did not stop parsing.
    pub problems: Vec<Error>,
}

/// The resources of one package.
#[derive(Debug, Clone)]
pub struct Package<'a> {
    /// The first byte of its resource identifiers, 0x7f for apps.
    pub id: u32,
    /// Package name.
    pub name: String,
    type_names: Pool<'a>,
    key_names: Pool<'a>,
    /// Values by type identifier, one block for each configuration.
    types: HashMap<u8, Vec<Block<'a>>>,
    span: Span,
}

#[derive(Debug, Clone)]
struct Block<'a> {
    config: Config,
    chunk: Reader<'a>,
    flags: u8,
    count: u32,
    header: u16,
    entries: u32,
}

const SPARSE: u8 = 1;
const OFFSETS_16: u8 = 2;

/// One value of a resource for one configuration.
#[derive(Debug, Clone)]
pub struct Resource {
    /// When this value is used.
    pub config: Config,
    /// The value.
    pub content: Content,
    /// Where the entry is.
    pub span: Span,
}

/// What a resource entry holds.
#[derive(Debug, Clone, PartialEq)]
pub enum Content {
    /// A single value.
    Value(Value),
    /// A style, array, plural or attribute definition.
    Map {
        /// The style this one extends, or 0.
        parent: u32,
        /// Identifiers and values.
        items: Vec<(u32, Value)>,
    },
}

impl<'a> Table<'a> {
    /// Parses a resource table. Fails when it does not start like one; later
    /// damage is reported in [`Table::problems`].
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let (chunk, mut body) = Chunk::read(&mut r)?;
        if chunk.kind != 2 {
            let text = format!("chunk type {}, expected a resource table", chunk.kind);
            return Err(Error::malformed(0, text));
        }
        let declared = body.u32()?;
        let mut table = Self {
            strings: Pool::empty(),
            packages: Vec::new(),
            problems: Vec::new(),
        };
        body.seek(chunk.header_size.into())?;
        while !body.is_empty() {
            let step = Chunk::read(&mut body).and_then(|(c, b)| table.chunk(c, b));
            if let Err(e) = step {
                table.problems.push(e);
                break;
            }
        }
        if declared as usize != table.packages.len() {
            let text = format!(
                "{declared} packages declared, {} read",
                table.packages.len()
            );
            table.problems.push(Error::malformed(8, text));
        }
        Ok(table)
    }

    fn chunk(&mut self, chunk: Chunk, r: Reader<'a>) -> Result<()> {
        match chunk.kind {
            0x0001 => self.strings = Pool::read(chunk, r)?,
            0x0200 => {
                let package = Package::read(chunk, r, &mut self.problems)?;
                self.packages.push(package);
            }
            kind => {
                let text = format!("chunk of unknown type {kind:#06x} skipped");
                self.problems
                    .push(Error::unsupported(span_of(&r).offset, text));
            }
        }
        Ok(())
    }

    fn package(&self, id: u32) -> impl Iterator<Item = &Package<'a>> {
        let own = id >> 24;
        self.packages.iter().filter(move |p| p.id == own)
    }

    /// Every value of a resource, in file order.
    pub fn values(&self, id: u32) -> Vec<Resource> {
        let mut out = Vec::new();
        for package in self.package(id).take(8) {
            for block in package.blocks(id) {
                // A broken entry is as good as a missing one here.
                if let Ok(Some(resource)) = block.get(id & 0xffff) {
                    out.push(resource);
                }
            }
        }
        out
    }

    /// The name of a resource, for example `string/app_name`.
    pub fn name(&self, id: u32) -> Option<String> {
        for package in self.package(id).take(8) {
            for block in package.blocks(id) {
                if let Some(key) = block.key(id & 0xffff) {
                    let kind = package.type_name((id >> 16) as u8)?;
                    let (key, _) = package.key_names.get_prefix(key, MAX_STRING).ok()?;
                    return Some(format!("{kind}/{}", safe(&key)));
                }
            }
        }
        None
    }

    /// The value a device without special settings would use: the default
    /// configuration when there is one, otherwise the first.
    fn default_value(&self, id: u32) -> Option<(Value, Span)> {
        let mut first = None;
        for r in self.values(id) {
            let Content::Value(v) = r.content else {
                continue;
            };
            if r.config.is_default() {
                return Some((v, r.span));
            }
            first.get_or_insert((v, r.span));
        }
        first
    }

    /// Follows references until something else is found, using the default
    /// configuration at every step. The span is where the final value is.
    /// `None` when a reference leads out of this table or in a circle.
    pub fn resolve(&self, id: u32) -> Option<(Value, Span)> {
        let mut id = id;
        for _ in 0..MAX_HOPS {
            match self.default_value(id)? {
                (Value::Reference(next), _) => id = next,
                found => return Some(found),
            }
        }
        None
    }

    /// Like [`Table::resolve`] for all configurations: the values a device
    /// could end up with, references followed.
    pub fn resolve_all(&self, id: u32) -> Vec<(Config, Value, Span)> {
        let mut out = Vec::new();
        for r in self.values(id) {
            let Content::Value(v) = r.content else {
                continue;
            };
            match v {
                Value::Reference(next) => {
                    if let Some((v, span)) = self.resolve(next) {
                        out.push((r.config, v, span));
                    }
                }
                v => out.push((r.config, v, r.span)),
            }
        }
        out
    }

    /// The text of a string value.
    pub fn string(&self, index: u32) -> Option<String> {
        let (text, _) = self.strings.get_prefix(index, MAX_STRING).ok()?;
        Some(text.into_owned())
    }

    /// A value as text, with references as names.
    pub fn value_text(&self, value: Value) -> String {
        match value {
            Value::String(i) => self.string(i).unwrap_or_else(|| format!("string@{i}")),
            Value::Reference(id) => reference('@', id, Some(self)),
            Value::Attribute(id) => reference('?', id, Some(self)),
            v => v.plain_text().unwrap_or_default(),
        }
    }
}

impl<'a> Package<'a> {
    fn read(chunk: Chunk, mut r: Reader<'a>, problems: &mut Vec<Error>) -> Result<Self> {
        let whole = r.clone();
        let id = r.u32()?;
        let name: [u8; 256] = r.array()?;
        let units = name.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c));
        let name = char::decode_utf16(units.take_while(|&u| u != 0))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        let type_strings = r.u32()?;
        r.skip(4)?;
        let key_strings = r.u32()?;
        let pool = |offset: u32| -> Result<Pool<'a>> {
            if offset == 0 {
                return Ok(Pool::empty());
            }
            let mut at = whole.clone();
            at.seek(offset.into())?;
            let (chunk, body) = Chunk::read(&mut at)?;
            match chunk.kind {
                1 => Pool::read(chunk, body),
                _ => Err(Error::malformed(span_of(&body).offset, "not a string pool")),
            }
        };
        let mut package = Self {
            id,
            name,
            type_names: pool(type_strings)?,
            key_names: pool(key_strings)?,
            types: HashMap::new(),
            span: span_of(&whole),
        };
        let mut skipped = HashSet::new();
        r.seek(chunk.header_size.into())?;
        while !r.is_empty() {
            let (chunk, body) = match Chunk::read(&mut r) {
                Ok(next) => next,
                Err(e) => {
                    problems.push(e);
                    break;
                }
            };
            let at = span_of(&body).offset;
            match chunk.kind {
                // Name pools were read above. Type specifications only say
                // which configurations matter to a value.
                0x0001 | 0x0202 => {}
                0x0201 => {
                    let (kind, block) = Block::read(chunk, body)?;
                    let blocks = package.types.entry(kind).or_default();
                    if blocks.len() < MAX_CONFIGS {
                        blocks.push(block);
                    } else if skipped.insert(u32::from(kind)) {
                        let text = format!("type {kind}: only {MAX_CONFIGS} configurations read");
                        problems.push(Error::limit(at, text));
                    }
                }
                // Libraries, overlays and staged identifiers: none of them
                // changes the values of the app itself.
                0x0203..=0x0206 => {}
                kind => {
                    if skipped.insert(u32::from(kind) << 8) {
                        let text = format!("chunk of unknown type {kind:#06x} skipped");
                        problems.push(Error::unsupported(at, text));
                    }
                }
            }
        }
        Ok(package)
    }

    /// The part of the file that belongs to this package.
    pub fn span(&self) -> Span {
        self.span
    }

    fn blocks(&self, id: u32) -> &[Block<'a>] {
        self.types
            .get(&((id >> 16) as u8))
            .map_or(&[], Vec::as_slice)
    }

    /// The name of a type such as `string` or `layout`.
    pub fn type_name(&self, kind: u8) -> Option<String> {
        let index = u32::from(kind).checked_sub(1)?;
        let (name, _) = self.type_names.get_prefix(index, MAX_STRING).ok()?;
        Some(safe(&name))
    }

    /// The identifiers of all resources, in order. An identifier appears once
    /// even when it has several values.
    pub fn resource_ids(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for (kind, blocks) in &self.types {
            let mut entries: Vec<u32> = blocks.iter().flat_map(Block::entries).collect();
            entries.sort_unstable();
            entries.dedup();
            let base = self.id << 24 | u32::from(*kind) << 16;
            out.extend(entries.into_iter().map(|e| base | e));
        }
        out.sort_unstable();
        out
    }
}

impl<'a> Block<'a> {
    fn read(chunk: Chunk, mut r: Reader<'a>) -> Result<(u8, Self)> {
        let whole = r.clone();
        let (kind, flags) = (r.u8()?, r.u8()?);
        r.skip(2)?;
        let count = r.u32()?;
        let entries = r.u32()?;
        let config = Config::read(&mut r)?;
        r.seek(chunk.header_size.into())?;
        let size = if flags & (SPARSE | OFFSETS_16) == OFFSETS_16 {
            2
        } else {
            4
        };
        fits(&r, count, size)?;
        Ok((
            kind,
            Self {
                config,
                chunk: whole,
                flags,
                count,
                header: chunk.header_size,
                entries,
            },
        ))
    }

    fn slot(&self, i: u32, size: u64) -> Result<Reader<'a>> {
        let mut r = self.chunk.clone();
        r.seek(u64::from(self.header) + u64::from(i) * size)?;
        Ok(r)
    }

    /// Offset of an entry from the start of the entries.
    fn offset(&self, entry: u32) -> Result<Option<u64>> {
        if self.flags & SPARSE != 0 {
            // Sorted pairs of index and offset.
            let (mut low, mut high) = (0, self.count);
            while low < high {
                let middle = low + (high - low) / 2;
                let mut r = self.slot(middle, 4)?;
                let (index, offset) = (u32::from(r.u16()?), r.u16()?);
                match index.cmp(&entry) {
                    std::cmp::Ordering::Equal => return Ok(Some(u64::from(offset) * 4)),
                    std::cmp::Ordering::Less => low = middle + 1,
                    std::cmp::Ordering::Greater => high = middle,
                }
            }
            return Ok(None);
        }
        if entry >= self.count {
            return Ok(None);
        }
        if self.flags & OFFSETS_16 != 0 {
            let offset = self.slot(entry, 2)?.u16()?;
            return Ok((offset != u16::MAX).then_some(u64::from(offset) * 4));
        }
        let offset = self.slot(entry, 4)?.u32()?;
        Ok((offset != u32::MAX).then_some(offset.into()))
    }

    /// Indices of the entries that have a value here.
    fn entries(&self) -> impl Iterator<Item = u32> + '_ {
        let sparse = self.flags & SPARSE != 0;
        (0..self.count).filter_map(move |i| {
            if sparse {
                return self.slot(i, 4).ok()?.u16().ok().map(u32::from);
            }
            self.offset(i).ok()?.map(|_| i)
        })
    }

    /// Name index and flags of an entry, and a reader behind them.
    fn head(&self, entry: u32) -> Result<Option<(Reader<'a>, u32, u16)>> {
        let Some(offset) = self.offset(entry)? else {
            return Ok(None);
        };
        let mut r = self.chunk.clone();
        r.seek(u64::from(self.entries) + offset)?;
        // Compact entries put a 16-bit key where others have their size.
        let (first, flags) = (r.u16()?, r.u16()?);
        if flags & COMPACT != 0 {
            return Ok(Some((r, first.into(), flags)));
        }
        let key = r.u32()?;
        Ok(Some((r, key, flags)))
    }

    fn key(&self, entry: u32) -> Option<u32> {
        Some(self.head(entry).ok()??.1)
    }

    fn get(&self, entry: u32) -> Result<Option<Resource>> {
        let Some((mut r, _, flags)) = self.head(entry)? else {
            return Ok(None);
        };
        let start = r.offset() - if flags & COMPACT != 0 { 4 } else { 8 };
        let content = if flags & COMPACT != 0 {
            Content::Value(Value::new((flags >> 8) as u8, r.u32()?))
        } else if flags & COMPLEX != 0 {
            let parent = r.u32()?;
            let count = r.u32()?;
            fits(&r, count, 12)?;
            let mut items = Vec::with_capacity(count as usize);
            for _ in 0..count {
                items.push((r.u32()?, Value::read(&mut r)?));
            }
            Content::Map { parent, items }
        } else {
            Content::Value(Value::read(&mut r)?)
        };
        Ok(Some(Resource {
            config: self.config.clone(),
            content,
            span: Span {
                offset: start,
                len: r.offset() - start,
            },
        }))
    }
}

const COMPLEX: u16 = 1;
const COMPACT: u16 = 8;
