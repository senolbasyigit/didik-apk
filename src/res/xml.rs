//! Compiled XML, the form in which an APK stores its manifest and layouts.

use super::{Chunk, Pool, Table, Value, attribute_name, flag_names, span_of};
use didik_core::text::safe;
use didik_core::{Error, Reader, Result, Span};
use std::fmt::Write;

/// The namespace of attributes defined by the platform.
pub const ANDROID: &str = "http://schemas.android.com/apk/res/android";

/// Bytes of a string that are put into text.
const MAX_STRING: usize = 1 << 16;

/// A parsed document. Strings are indices into [`Xml::strings`].
#[derive(Debug, Clone)]
pub struct Xml<'a> {
    /// Names, namespaces and values.
    pub strings: Pool<'a>,
    /// Resource identifiers of attribute names: entry `n` belongs to string
    /// `n`. Android looks attributes up by this number, not by name.
    pub resource_ids: Vec<u32>,
    /// Elements and text in document order.
    pub nodes: Vec<Node>,
    /// Contradictions that did not stop parsing.
    pub problems: Vec<Error>,
}

/// Part of a document.
#[derive(Debug, Clone)]
pub enum Node {
    /// An element with its attributes.
    Element(Element),
    /// Character data, as a string index.
    Text {
        /// The string.
        data: u32,
        /// The chunk.
        span: Span,
        /// Number of enclosing elements.
        depth: usize,
    },
}

/// An element.
#[derive(Debug, Clone)]
pub struct Element {
    /// Namespace.
    pub ns: Option<u32>,
    /// Name.
    pub name: u32,
    /// Attributes in file order.
    pub attributes: Vec<Attribute>,
    /// Namespaces declared on this element, as prefix and address.
    pub namespaces: Vec<(Option<u32>, u32)>,
    /// Index in [`Xml::nodes`] of the enclosing element.
    pub parent: Option<usize>,
    /// Index in [`Xml::nodes`] of the first node behind this element.
    pub end: usize,
    /// Number of enclosing elements.
    pub depth: usize,
    /// Line in the source file, as recorded by the compiler.
    pub line: u32,
    /// The chunk of the start tag, attributes included.
    pub span: Span,
}

/// An attribute.
#[derive(Debug, Clone, Copy)]
pub struct Attribute {
    /// Namespace.
    pub ns: Option<u32>,
    /// Name.
    pub name: u32,
    /// Resource identifier of the name, or 0.
    pub id: u32,
    /// Value as written in the source, when the compiler kept it.
    pub raw: Option<u32>,
    /// The compiled value.
    pub value: Value,
    /// The encoded attribute.
    pub span: Span,
}

fn optional(v: u32) -> Option<u32> {
    (v != u32::MAX).then_some(v)
}

impl<'a> Xml<'a> {
    /// Parses a compiled document. Fails when there is no string pool to name
    /// anything with; later damage ends the document early and is reported in
    /// [`Xml::problems`].
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let mut problems = Vec::new();
        let mut r = Reader::new(data);
        let mut head = r.clone();
        let (kind, header) = (head.u16()?, head.u16()?);
        let size = head.u32()?;
        if data.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'<') {
            return Err(Error::unsupported(0, "XML in text form"));
        }
        if header < 8 {
            return Err(Error::malformed(2, "not compiled XML"));
        }
        // The platform reads documents whose type field is wrong, and some
        // apps count on tools being stricter.
        if kind != 3 {
            problems.push(Error::malformed(
                0,
                format!("chunk type {kind}, expected 3"),
            ));
        }
        if u64::from(size) != data.len() as u64 {
            let text = format!("document of {size} bytes in a file of {}", data.len());
            problems.push(Error::malformed(4, text));
        }
        r.skip(header.into())?;
        let mut parser = Parser {
            xml: Self {
                strings: Pool::empty(),
                resource_ids: Vec::new(),
                nodes: Vec::new(),
                problems,
            },
            open: Vec::new(),
            pending: Vec::new(),
            has_strings: false,
        };
        while !r.is_empty() {
            let step = Chunk::read(&mut r).and_then(|(c, body)| parser.chunk(c, body));
            if let Err(e) = step {
                if !parser.has_strings {
                    return Err(e);
                }
                parser.xml.problems.push(e);
                break;
            }
        }
        if !parser.has_strings {
            return Err(Error::malformed(0, "no string pool"));
        }
        if !parser.open.is_empty() {
            let count = parser.open.len();
            let e = Error::malformed(r.offset(), format!("{count} elements are not closed"));
            parser.xml.problems.push(e);
        }
        while parser.close().is_some() {}
        Ok(parser.xml)
    }

    /// A string, or a placeholder when the index is wrong. At most 64 KiB.
    pub fn string(&self, index: u32) -> String {
        match self.strings.get_prefix(index, MAX_STRING) {
            Ok((s, _)) => s.into_owned(),
            Err(_) => format!("string@{index}"),
        }
    }

    /// True when the string at `index` is exactly `text`.
    pub fn is(&self, index: u32, text: &str) -> bool {
        // Long enough to tell `text` from something longer in both encodings.
        let max = (text.len() + 1) * 2;
        let found = self.strings.get_prefix(index, max);
        found.is_ok_and(|(s, _)| s == text)
    }

    /// The element at `node`.
    pub fn element(&self, node: usize) -> Option<&Element> {
        match self.nodes.get(node)? {
            Node::Element(e) => Some(e),
            Node::Text { .. } => None,
        }
    }

    /// The first element.
    pub fn root(&self) -> Option<usize> {
        (0..self.nodes.len()).find(|&i| self.element(i).is_some())
    }

    /// The elements directly inside `node`.
    pub fn children(&self, node: usize) -> impl Iterator<Item = (usize, &Element)> + '_ {
        let end = self.element(node).map_or(0, |e| e.end);
        let mut next = node + 1;
        std::iter::from_fn(move || {
            while next < end {
                let i = next;
                match self.element(i) {
                    Some(e) => {
                        next = e.end.max(i + 1);
                        return Some((i, e));
                    }
                    None => next += 1,
                }
            }
            None
        })
    }

    /// The elements called `name` directly inside `node`.
    pub fn children_named<'s>(
        &'s self,
        node: usize,
        name: &'s str,
    ) -> impl Iterator<Item = (usize, &'s Element)> + 's {
        self.children(node).filter(|(_, e)| self.is(e.name, name))
    }

    /// The attribute with a resource identifier.
    pub fn attribute<'e>(&self, element: &'e Element, id: u32) -> Option<&'e Attribute> {
        element.attributes.iter().find(|a| a.id == id)
    }

    /// The attribute with a name and no namespace, such as `package`.
    pub fn plain_attribute<'e>(&self, element: &'e Element, name: &str) -> Option<&'e Attribute> {
        let mut plain = element.attributes.iter().filter(|a| a.ns.is_none());
        plain.find(|a| self.is(a.name, name))
    }

    /// Name and value of an attribute, as in XML source.
    fn attribute_text(&self, a: &Attribute, table: Option<&Table<'_>>) -> (String, String) {
        let mut name = self.string(a.name);
        // Shrinkers may blank out names, since the platform does not use them.
        if let (true, Some(known)) = (name.is_empty(), attribute_name(a.id)) {
            name = known.to_owned();
        }
        let value = match a.value {
            Value::String(s) => self.string(s),
            v => {
                let flags = v.as_int().and_then(|n| flag_names(a.id, n));
                flags.unwrap_or_else(|| self.value_text(v, table))
            }
        };
        (name, value)
    }

    /// A value as text, with references turned into names when `table` has
    /// them.
    pub fn value_text(&self, value: Value, table: Option<&Table<'_>>) -> String {
        match value {
            Value::String(s) => self.string(s),
            Value::Reference(id) => reference('@', id, table),
            Value::Attribute(id) => reference('?', id, table),
            v => v.plain_text().unwrap_or_default(),
        }
    }

    /// The document as XML source. With `offsets`, a comment behind every start
    /// tag says where its bytes are. Stops after about `max` bytes and returns
    /// whether something was left out for that reason. End tags of elements
    /// that are open at that point still follow, which can double the size.
    ///
    /// The text has been made safe for a terminal: control and invisible
    /// characters appear as escapes such as `\u{1b}`.
    pub fn to_text(&self, table: Option<&Table<'_>>, offsets: bool, max: usize) -> (String, bool) {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        let mut open: Vec<(usize, String)> = Vec::new();
        let mut prefixes: Vec<(u32, String)> = Vec::new();
        let close = |out: &mut String, open: &mut Vec<(usize, String)>, at: usize| {
            while let Some((_, name)) = open.pop_if(|(end, _)| *end <= at) {
                let _ = writeln!(out, "{}</{name}>", indent(open.len()));
            }
        };
        let mut cut = false;
        for (i, node) in self.nodes.iter().enumerate() {
            close(&mut out, &mut open, i);
            if out.len() > max {
                cut = true;
                break;
            }
            let e = match node {
                Node::Text { data, .. } => {
                    let _ = writeln!(
                        out,
                        "{}{}",
                        indent(open.len()),
                        escaped(&self.string(*data))
                    );
                    continue;
                }
                Node::Element(e) => e,
            };
            let mut lines = Vec::new();
            for &(prefix, uri) in &e.namespaces {
                let prefix = safe(&prefix.map(|p| self.string(p)).unwrap_or_default());
                let colon = if prefix.is_empty() { "" } else { ":" };
                let uri_text = escaped(&self.string(uri));
                lines.push(format!("xmlns{colon}{prefix}=\"{uri_text}\""));
                if prefixes.len() < MAX_PREFIXES {
                    prefixes.push((uri, prefix));
                }
            }
            let qualified = |ns: Option<u32>, name: &str| {
                let known = ns.map(|ns| {
                    let known = prefixes.iter().rev().find(|(uri, _)| *uri == ns);
                    known.map_or_else(|| safe(&self.string(ns)), |(_, p)| p.clone())
                });
                match known {
                    Some(p) if !p.is_empty() => format!("{p}:{}", safe(name)),
                    _ => safe(name),
                }
            };
            let name = qualified(e.ns, &self.string(e.name));
            let mut size = 0;
            for a in &e.attributes {
                let (name, value) = self.attribute_text(a, table);
                let line = format!("{}=\"{}\"", qualified(a.ns, &name), escaped(&value));
                size += line.len();
                lines.push(line);
                if size > max {
                    cut = true;
                    break;
                }
            }
            let _ = write!(out, "{}<{name}", indent(open.len()));
            let short = lines.iter().map(|l| l.len() + 1).sum::<usize>() <= 90;
            for line in &lines {
                if short || lines.len() == 1 {
                    let _ = write!(out, " {line}");
                } else {
                    let _ = write!(out, "\n{}{line}", indent(open.len() + 2));
                }
            }
            let empty = e.end <= i + 1;
            out.push_str(if empty { " />" } else { ">" });
            if offsets {
                let _ = write!(out, " <!-- {:#x}+{} -->", e.span.offset, e.span.len);
            }
            out.push('\n');
            if !empty {
                open.push((e.end, name));
            }
        }
        close(&mut out, &mut open, usize::MAX);
        (out, cut)
    }
}

/// Prefixes that are remembered. Real documents declare a handful.
const MAX_PREFIXES: usize = 64;

fn indent(depth: usize) -> String {
    // Real documents are not deeper than this, crafted ones can be.
    "    ".repeat(depth.min(32))
}

fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in safe(text).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn reference(sign: char, id: u32, table: Option<&Table<'_>>) -> String {
    if id == 0 {
        return "@null".to_owned();
    }
    match table.and_then(|t| t.name(id)) {
        Some(name) => format!("{sign}{name}"),
        None if id >> 24 == 1 => match attribute_name(id) {
            Some(name) => format!("{sign}android:attr/{name}"),
            None => format!("{sign}android:{id:#010x}"),
        },
        None => format!("{sign}{id:#010x}"),
    }
}

struct Parser<'a> {
    xml: Xml<'a>,
    /// Elements that are not closed yet.
    open: Vec<usize>,
    /// Namespaces declared since the last start tag.
    pending: Vec<(Option<u32>, u32)>,
    has_strings: bool,
}

impl<'a> Parser<'a> {
    fn chunk(&mut self, chunk: Chunk, mut r: Reader<'a>) -> Result<()> {
        let span = span_of(&r);
        match chunk.kind {
            0x0001 => {
                // Only the first pool counts for the platform as well.
                if !self.has_strings {
                    self.xml.strings = Pool::read(chunk, r)?;
                    self.has_strings = true;
                }
                return Ok(());
            }
            0x0180 => {
                r.seek(chunk.header_size.into())?;
                while r.remaining() >= 4 {
                    self.xml.resource_ids.push(r.u32()?);
                }
                return Ok(());
            }
            0x0100..=0x0104 => {}
            kind => {
                let text = format!("chunk of unknown type {kind:#06x} skipped");
                self.note(Error::unsupported(span.offset, text));
                return Ok(());
            }
        }
        let line = r.u32()?;
        r.seek(chunk.header_size.into())?;
        match chunk.kind {
            0x0100 => {
                let prefix = optional(r.u32()?);
                let uri = r.u32()?;
                self.pending.push((prefix, uri));
            }
            0x0101 => {}
            0x0102 => self.start(r, line, span)?,
            0x0103 => {
                r.skip(4)?;
                let name = r.u32()?;
                match self.close() {
                    Some(open) if open == name => {}
                    _ => self.note(Error::malformed(
                        span.offset,
                        "end tag without its start tag",
                    )),
                }
            }
            _ => {
                let data = r.u32()?;
                let depth = self.open.len();
                self.xml.nodes.push(Node::Text { data, span, depth });
            }
        }
        Ok(())
    }

    fn note(&mut self, e: Error) {
        if self.xml.problems.len() < 100 {
            self.xml.problems.push(e);
        }
    }

    fn start(&mut self, mut r: Reader<'a>, line: u32, span: Span) -> Result<()> {
        let base = r.position() as u64;
        let ns = optional(r.u32()?);
        let name = r.u32()?;
        let (start, size, count) = (r.u16()?, r.u16()?, r.u16()?);
        if count > 0 && size < 20 {
            return Err(Error::malformed(
                span.offset,
                format!("attributes of {size} bytes"),
            ));
        }
        let mut attributes = Vec::new();
        for i in 0..u64::from(count) {
            let mut a = r.sub(base + u64::from(start) + i * u64::from(size), size.into())?;
            let span = span_of(&a);
            let ns = optional(a.u32()?);
            let name = a.u32()?;
            let id = self.xml.resource_ids.get(name as usize);
            attributes.push(Attribute {
                ns,
                name,
                id: id.copied().unwrap_or(0),
                raw: optional(a.u32()?),
                value: Value::read(&mut a)?,
                span,
            });
        }
        let parent = self.open.last().copied();
        self.open.push(self.xml.nodes.len());
        self.xml.nodes.push(Node::Element(Element {
            ns,
            name,
            attributes,
            namespaces: std::mem::take(&mut self.pending),
            parent,
            end: 0,
            depth: self.open.len() - 1,
            line,
            span,
        }));
        Ok(())
    }

    /// Closes the innermost element and returns its name.
    fn close(&mut self) -> Option<u32> {
        let i = self.open.pop()?;
        let end = self.xml.nodes.len();
        match &mut self.xml.nodes[i] {
            Node::Element(e) => {
                e.end = end;
                Some(e.name)
            }
            Node::Text { .. } => None,
        }
    }
}
