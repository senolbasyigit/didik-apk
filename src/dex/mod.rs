//! A read-only model of a DEX file.
//!
//! [`Dex`] borrows the bytes and decodes on demand. Tables are reached by
//! index, as in the format itself, so nothing is resolved that is not asked
//! for. Offsets are absolute in the slice given to [`Dex::parse`].

mod code;
mod debug;
mod insn;
mod smali;
mod string;
mod value;
mod walk;

pub use code::{Catch, Code, Handler, Try};
pub use debug::{DebugInfo, Local, Position};
pub use insn::{Flow, Format, Index, Insn, Instructions, OPCODES, Op, Payload, Regs};
pub use smali::{Holder, access_flags};
pub(crate) use string::decode_loose;
pub use string::{DexString, encode as encode_mutf8};
pub use value::{Annotation, AnnotationItem, AnnotationsDirectory, Value};
pub use walk::{Bodies, Body, Budget, MAX_PROBLEMS};

use didik_core::hash;
use didik_core::{Error, Reader, Result, Span};

/// The index that means "none".
pub const NO_INDEX: u32 = 0xffff_ffff;

/// Names longer than this are cut when they are put into a description.
pub const MAX_NAME: usize = 2048;

/// A table in the file: where it starts and how many items it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Table {
    /// Offset of the first item.
    pub offset: u32,
    /// Number of items.
    pub count: u32,
}

/// The header of one logical DEX file.
#[derive(Debug, Clone)]
pub struct Header {
    /// The header itself.
    pub span: Span,
    /// Format version, for example 35 or 39.
    pub version: u16,
    /// Stored Adler-32 of everything after this field.
    pub checksum: u32,
    /// Stored SHA-1 of everything after this field.
    pub signature: [u8; 20],
    /// Declared size of this logical file.
    pub file_size: u32,
    /// Offset of the map list, or 0.
    pub map_off: u32,
    /// Size of the whole container, for version 41 and later.
    pub container_size: Option<u32>,
}

/// One entry of the map list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapItem {
    /// Type code, for example 0x2001 for code items.
    pub kind: u16,
    /// Number of items.
    pub count: u32,
    /// Offset of the first item.
    pub offset: u32,
}

/// A method prototype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proto {
    /// String index of the short form, for example `VLI`.
    pub shorty: u32,
    /// Type index of the return type.
    pub return_type: u32,
    /// Offset of the parameter type list, or 0.
    pub parameters_off: u32,
}

/// A reference to a field, defined here or elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldId {
    /// Type index of the class that holds the field.
    pub class: u32,
    /// Type index of the field's type.
    pub ty: u32,
    /// String index of the name.
    pub name: u32,
}

/// A reference to a method, defined here or elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodId {
    /// Type index of the class that holds the method.
    pub class: u32,
    /// Prototype index.
    pub proto: u32,
    /// String index of the name.
    pub name: u32,
}

/// A class defined in this file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassDef {
    /// Position in the class table.
    pub index: u32,
    /// Offset of the 32-byte definition.
    pub offset: u32,
    /// Type index of the class.
    pub ty: u32,
    /// Access flags.
    pub access: u32,
    /// Type index of the superclass.
    pub superclass: Option<u32>,
    /// Offset of the interface type list, or 0.
    pub interfaces_off: u32,
    /// String index of the source file name.
    pub source_file: Option<u32>,
    /// Offset of the annotations directory, or 0.
    pub annotations_off: u32,
    /// Offset of the class data, or 0 for a class without members.
    pub class_data_off: u32,
    /// Offset of the initial values of static fields, or 0.
    pub static_values_off: u32,
}

impl ClassDef {
    /// The class definition item.
    pub fn span(&self) -> Span {
        span(self.offset, 32)
    }
}

/// A field or method defined by a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    /// Index into the field or method table.
    pub id: u32,
    /// Access flags.
    pub access: u32,
    /// Offset of the code item. Always 0 for fields, and for methods that are
    /// abstract or native.
    pub code_off: u32,
    /// Offset of the encoded member.
    pub offset: u32,
    /// Length of the encoded member.
    pub len: u32,
}

impl Member {
    /// The encoded member.
    pub fn span(&self) -> Span {
        span(self.offset, self.len)
    }
}

/// The members of a class.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassData {
    /// Static fields.
    pub static_fields: Vec<Member>,
    /// Instance fields.
    pub instance_fields: Vec<Member>,
    /// Constructors, static and private methods.
    pub direct_methods: Vec<Member>,
    /// All other methods.
    pub virtual_methods: Vec<Member>,
}

impl ClassData {
    /// Direct methods followed by virtual ones.
    pub fn methods(&self) -> impl Iterator<Item = &Member> {
        self.direct_methods.iter().chain(&self.virtual_methods)
    }
    /// Static fields followed by instance ones.
    pub fn fields(&self) -> impl Iterator<Item = &Member> {
        self.static_fields.iter().chain(&self.instance_fields)
    }
}

/// A method handle constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodHandle {
    /// 0 to 3 access a field, 4 and up call a method.
    pub kind: u16,
    /// Field or method index, depending on the kind.
    pub member: u32,
}

impl MethodHandle {
    /// The name used for the kind in smali and in the format documentation.
    pub fn kind_name(&self) -> &'static str {
        const NAMES: [&str; 9] = [
            "static-put",
            "static-get",
            "instance-put",
            "instance-get",
            "invoke-static",
            "invoke-instance",
            "invoke-constructor",
            "invoke-direct",
            "invoke-interface",
        ];
        NAMES
            .get(usize::from(self.kind))
            .copied()
            .unwrap_or("unknown")
    }
    /// True when `member` is a field index.
    pub fn is_field(&self) -> bool {
        self.kind < 4
    }
}

pub(crate) fn span(offset: u32, len: u32) -> Span {
    Span {
        offset: offset.into(),
        len: len.into(),
    }
}

/// One logical DEX file.
#[derive(Debug, Clone)]
pub struct Dex<'a> {
    data: &'a [u8],
    /// The header.
    pub header: Header,
    /// String identifiers.
    pub strings: Table,
    /// Type identifiers.
    pub types: Table,
    /// Prototypes.
    pub protos: Table,
    /// Field references.
    pub fields: Table,
    /// Method references.
    pub methods: Table,
    /// Class definitions.
    pub classes: Table,
    /// Call sites, used by `invoke-custom`.
    pub call_sites: Table,
    /// Method handles.
    pub method_handles: Table,
    /// The map list.
    pub map: Vec<MapItem>,
    /// Contradictions that did not stop parsing. Tables that run past the end
    /// of the file are cut to what is there and reported here.
    pub problems: Vec<Error>,
}

/// True when the bytes start like a DEX file.
pub fn is_dex(data: &[u8]) -> bool {
    data.len() >= 8
        && data.starts_with(b"dex\n")
        && data[4..7].iter().all(u8::is_ascii_digit)
        && data[7] == 0
}

impl<'a> Dex<'a> {
    /// Parses the first, and before version 41 only, DEX file in `data`.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        Self::parse_at(data, 0)
    }

    /// Parses every logical DEX file in `data`. Version 41 allows several in
    /// one container.
    pub fn parse_all(data: &'a [u8]) -> Result<Vec<Self>> {
        let mut out = vec![Self::parse_at(data, 0)?];
        let mut next = u64::from(out[0].header.file_size);
        while out[0].header.container_size.is_some() && next < data.len() as u64 {
            let dex = Self::parse_at(data, next as u32)?;
            if dex.header.container_size.is_none() {
                return Err(Error::malformed(
                    next,
                    "a container may only hold files of version 41 or later",
                ));
            }
            next += u64::from(dex.header.file_size);
            out.push(dex);
        }
        Ok(out)
    }

    fn parse_at(data: &'a [u8], start: u32) -> Result<Self> {
        if data.len() as u64 > u64::from(u32::MAX) {
            return Err(Error::unsupported(0, "a DEX file of 4 GiB or more"));
        }
        let at = u64::from(start);
        let mut r = Reader::new(data);
        r.seek(at)?;
        if !is_dex(&data[start as usize..]) {
            return Err(Error::malformed(at, "not a DEX file: wrong magic"));
        }
        let magic = r.take(8)?;
        let version = magic[4..7]
            .iter()
            .fold(0, |v, d| v * 10 + u16::from(d - b'0'));
        if !(35..=41).contains(&version) {
            return Err(Error::unsupported(at, format!("DEX version {version:03}")));
        }
        let mut problems = Vec::new();
        let checksum = r.u32()?;
        let signature = r.array()?;
        let file_size = r.u32()?;
        let header_size = r.u32()?;
        let expected = if version >= 41 { 0x78 } else { 0x70 };
        if header_size < expected {
            return Err(Error::malformed(
                at + 36,
                format!("header size {header_size:#x}, expected {expected:#x}"),
            ));
        }
        match r.u32()? {
            0x1234_5678 => {}
            0x7856_3412 => return Err(Error::unsupported(at + 40, "a big-endian DEX file")),
            tag => {
                return Err(Error::malformed(at + 40, format!("endian tag {tag:#x}")));
            }
        }
        let link = r.u32()?;
        if link != 0 {
            problems.push(Error::unsupported(at + 44, "a link section, not read"));
        }
        r.skip(4)?;
        let map_off = r.u32()?;
        let mut table = |name: &str, item: u32| -> Result<Table> {
            let here = r.offset();
            let (count, offset) = (r.u32()?, r.u32()?);
            Ok(clamp(
                data,
                Table { offset, count },
                item,
                name,
                here,
                &mut problems,
            ))
        };
        let strings = table("string", 4)?;
        let types = table("type", 4)?;
        let protos = table("prototype", 12)?;
        let fields = table("field", 8)?;
        let methods = table("method", 8)?;
        let classes = table("class", 32)?;
        let mut container_size = None;
        if version >= 41 {
            r.skip(8)?;
            let here = r.offset();
            let (size, own) = (r.u32()?, r.u32()?);
            if own != start {
                return Err(Error::malformed(
                    here + 4,
                    format!("header says it is at {own:#x}"),
                ));
            }
            if u64::from(size) != data.len() as u64 {
                problems.push(Error::malformed(
                    here,
                    format!(
                        "container size {size}, but {} bytes are present",
                        data.len()
                    ),
                ));
            }
            container_size = Some(size);
        }
        if file_size < header_size || u64::from(file_size) > data.len() as u64 - at {
            problems.push(Error::malformed(
                at + 32,
                format!(
                    "file size {file_size}, but {} bytes are present",
                    data.len() as u64 - at
                ),
            ));
            if file_size < header_size && container_size.is_some() {
                return Err(problems.swap_remove(problems.len() - 1));
            }
        } else if container_size.is_none() && u64::from(file_size) < data.len() as u64 {
            problems.push(Error::malformed(
                file_size.into(),
                format!(
                    "{} bytes after the end of the DEX file",
                    data.len() as u64 - u64::from(file_size)
                ),
            ));
        }
        let mut dex = Self {
            data,
            header: Header {
                span: span(start, header_size),
                version,
                checksum,
                signature,
                file_size,
                map_off,
                container_size,
            },
            strings,
            types,
            protos,
            fields,
            methods,
            classes,
            call_sites: Table::default(),
            method_handles: Table::default(),
            map: Vec::new(),
            problems,
        };
        dex.read_map();
        Ok(dex)
    }

    fn read_map(&mut self) {
        let off = self.header.map_off;
        if off == 0 {
            return;
        }
        let read = || -> Result<Vec<MapItem>> {
            let mut r = self.at(off)?;
            let count = r.u32()?;
            fits(&r, count, 12)?;
            (0..count)
                .map(|_| {
                    let kind = r.u16()?;
                    r.skip(2)?;
                    Ok(MapItem {
                        kind,
                        count: r.u32()?,
                        offset: r.u32()?,
                    })
                })
                .collect()
        };
        match read() {
            Ok(map) => self.map = map,
            Err(e) => self.problems.push(e),
        }
        for (kind, size, name) in [(7, 4, "call site"), (8, 8, "method handle")] {
            if let Some(m) = self.map.iter().find(|m| m.kind == kind) {
                let table = Table {
                    offset: m.offset,
                    count: m.count,
                };
                let table = clamp(self.data, table, size, name, off.into(), &mut self.problems);
                match kind {
                    7 => self.call_sites = table,
                    _ => self.method_handles = table,
                }
            }
        }
    }

    /// The bytes this file was parsed from.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The Adler-32 of the file as it is, to compare with the header.
    pub fn computed_checksum(&self) -> u32 {
        hash::adler32(self.body(12))
    }

    /// The SHA-1 of the file as it is, to compare with the header.
    pub fn computed_signature(&self) -> [u8; 20] {
        hash::sha1(self.body(32))
    }

    fn body(&self, skip: usize) -> &'a [u8] {
        let start = self.header.span.offset as usize;
        let end = start
            .saturating_add(self.header.file_size as usize)
            .min(self.data.len());
        self.data.get(start + skip..end).unwrap_or(&[])
    }

    fn at(&self, offset: u32) -> Result<Reader<'a>> {
        let mut r = Reader::new(self.data);
        r.seek(offset.into())?;
        Ok(r)
    }

    fn item(&self, table: Table, index: u32, size: u32, what: &str) -> Result<Reader<'a>> {
        if index >= table.count {
            return Err(Error::malformed(
                table.offset.into(),
                format!("{what} index {index} of {}", table.count),
            ));
        }
        // Tables were checked to lie inside the file.
        self.at(table.offset + index * size)
    }

    /// The string at `index`.
    pub fn string(&self, index: u32) -> Result<DexString<'a>> {
        let offset = self.item(self.strings, index, 4, "string")?.u32()?;
        DexString::read(self.data, offset)
    }

    /// The descriptor of the type at `index`, for example `Ljava/lang/String;`.
    pub fn descriptor(&self, index: u32) -> Result<DexString<'a>> {
        let string = self.item(self.types, index, 4, "type")?.u32()?;
        self.string(string)
    }

    /// The prototype at `index`.
    pub fn proto(&self, index: u32) -> Result<Proto> {
        let mut r = self.item(self.protos, index, 12, "prototype")?;
        Ok(Proto {
            shorty: r.u32()?,
            return_type: r.u32()?,
            parameters_off: r.u32()?,
        })
    }

    /// The type indices of a type list, such as parameters or interfaces.
    /// Offset 0 is an empty list.
    pub fn type_list(&self, offset: u32) -> Result<Vec<u32>> {
        if offset == 0 {
            return Ok(Vec::new());
        }
        let mut r = self.at(offset)?;
        let count = r.u32()?;
        fits(&r, count, 2)?;
        (0..count).map(|_| r.u16().map(u32::from)).collect()
    }

    /// The field reference at `index`.
    pub fn field(&self, index: u32) -> Result<FieldId> {
        let mut r = self.item(self.fields, index, 8, "field")?;
        Ok(FieldId {
            class: r.u16()?.into(),
            ty: r.u16()?.into(),
            name: r.u32()?,
        })
    }

    /// The method reference at `index`.
    pub fn method(&self, index: u32) -> Result<MethodId> {
        let mut r = self.item(self.methods, index, 8, "method")?;
        Ok(MethodId {
            class: r.u16()?.into(),
            proto: r.u16()?.into(),
            name: r.u32()?,
        })
    }

    /// The class definition at `index`.
    pub fn class(&self, index: u32) -> Result<ClassDef> {
        let mut r = self.item(self.classes, index, 32, "class")?;
        let optional = |v: u32| (v != NO_INDEX).then_some(v);
        Ok(ClassDef {
            index,
            offset: r.offset() as u32,
            ty: r.u32()?,
            access: r.u32()?,
            superclass: optional(r.u32()?),
            interfaces_off: r.u32()?,
            source_file: optional(r.u32()?),
            annotations_off: r.u32()?,
            class_data_off: r.u32()?,
            static_values_off: r.u32()?,
        })
    }

    /// Every class definition, in file order.
    pub fn class_defs(&self) -> impl Iterator<Item = ClassDef> + '_ {
        (0..self.classes.count).filter_map(|i| self.class(i).ok())
    }

    /// Finds a class by `com.example.Name` or `Lcom/example/Name;`.
    pub fn find_class(&self, name: &str) -> Option<ClassDef> {
        let wanted = string::encode(&to_descriptor(name));
        self.class_defs()
            .find(|c| self.descriptor(c.ty).is_ok_and(|d| d.is(&wanted)))
    }

    /// The members of a class.
    pub fn class_data(&self, class: &ClassDef) -> Result<ClassData> {
        if class.class_data_off == 0 {
            return Ok(ClassData::default());
        }
        let mut r = self.at(class.class_data_off)?;
        let mut counts = [0u32; 4];
        for c in &mut counts {
            *c = r.uleb(32)? as u32;
        }
        let mut members = |count: u32, method: bool| -> Result<Vec<Member>> {
            fits(&r, count, if method { 3 } else { 2 })?;
            let mut out = Vec::with_capacity(count as usize);
            let mut id = 0u32;
            for _ in 0..count {
                let offset = r.offset();
                id = id
                    .checked_add(r.uleb(32)? as u32)
                    .ok_or_else(|| Error::malformed(offset, "member index overflows"))?;
                let access = r.uleb(32)? as u32;
                let code_off = if method { r.uleb(32)? as u32 } else { 0 };
                out.push(Member {
                    id,
                    access,
                    code_off,
                    offset: offset as u32,
                    len: (r.offset() - offset) as u32,
                });
            }
            Ok(out)
        };
        Ok(ClassData {
            static_fields: members(counts[0], false)?,
            instance_fields: members(counts[1], false)?,
            direct_methods: members(counts[2], true)?,
            virtual_methods: members(counts[3], true)?,
        })
    }

    /// The code of a method, or `None` when it is abstract or native.
    pub fn code(&self, member: &Member) -> Result<Option<Code<'a>>> {
        if member.code_off == 0 {
            return Ok(None);
        }
        self.code_and_cost(member.code_off).0.map(Some)
    }

    /// Reads a code item and says how many bytes were looked at, also when it
    /// turns out to be broken.
    fn code_and_cost(&self, offset: u32) -> (Result<Code<'a>>, u64) {
        match self.at(offset) {
            Ok(mut r) => {
                let code = Code::read(&mut r);
                (code, r.offset() - u64::from(offset))
            }
            Err(e) => (Err(e), 0),
        }
    }

    /// Debug information of a code item, or `None` when there is none.
    ///
    /// `method` supplies the types of the parameters.
    pub fn debug_info(
        &self,
        code: &Code<'_>,
        method: u32,
        is_static: bool,
    ) -> Result<Option<DebugInfo>> {
        if code.debug_info_off == 0 {
            return Ok(None);
        }
        let mut r = self.at(code.debug_info_off)?;
        self.debug_info_at(&mut r, code, method, is_static)
            .map(Some)
    }

    fn debug_info_at(
        &self,
        r: &mut Reader<'_>,
        code: &Code<'_>,
        method: u32,
        is_static: bool,
    ) -> Result<DebugInfo> {
        let id = self.method(method)?;
        let params = self.type_list(self.proto(id.proto)?.parameters_off)?;
        let params = params
            .into_iter()
            .map(|ty| {
                let wide = self.descriptor(ty).is_ok_and(|d| d.is(b"J") || d.is(b"D"));
                (ty, wide)
            })
            .collect::<Vec<_>>();
        let this = (!is_static).then_some(id.class);
        DebugInfo::read(r, code, this, &params)
    }

    /// The method handle at `index`.
    pub fn method_handle(&self, index: u32) -> Result<MethodHandle> {
        let mut r = self.item(self.method_handles, index, 8, "method handle")?;
        let kind = r.u16()?;
        r.skip(2)?;
        Ok(MethodHandle {
            kind,
            member: r.u16()?.into(),
        })
    }

    /// The arguments of the call site at `index`: a method handle, a name, a
    /// method type, then extra arguments for the bootstrap method.
    pub fn call_site(&self, index: u32) -> Result<Vec<Value>> {
        Value::read_array(&mut self.at(self.call_site_offset(index)?)?)
    }

    /// Where the arguments of a call site are stored.
    pub fn call_site_offset(&self, index: u32) -> Result<u32> {
        self.item(self.call_sites, index, 4, "call site")?.u32()
    }

    /// Initial values of the static fields of a class, in field order. Fields
    /// without an entry start as zero or null.
    pub fn static_values(&self, class: &ClassDef) -> Result<Vec<Value>> {
        if class.static_values_off == 0 {
            return Ok(Vec::new());
        }
        Value::read_array(&mut self.at(class.static_values_off)?)
    }

    /// Where the annotations of a class and its members are.
    pub fn annotations(&self, class: &ClassDef) -> Result<AnnotationsDirectory> {
        if class.annotations_off == 0 {
            return Ok(AnnotationsDirectory::default());
        }
        AnnotationsDirectory::read(self.at(class.annotations_off)?)
    }

    /// The annotations in an annotation set. Offset 0 is an empty set.
    pub fn annotation_set(&self, offset: u32) -> Result<Vec<AnnotationItem>> {
        if offset == 0 {
            return Ok(Vec::new());
        }
        let mut r = self.at(offset)?;
        let count = r.u32()?;
        fits(&r, count, 4)?;
        let mut left = value::MAX_VALUES;
        (0..count)
            .map(|_| AnnotationItem::read(self.at(r.u32()?)?, &mut left))
            .collect()
    }

    /// Annotation set offsets for each parameter, from a set reference list.
    pub fn annotation_set_refs(&self, offset: u32) -> Result<Vec<u32>> {
        if offset == 0 {
            return Ok(Vec::new());
        }
        let mut r = self.at(offset)?;
        let count = r.u32()?;
        fits(&r, count, 4)?;
        (0..count).map(|_| r.u32()).collect()
    }
}

/// `com.example.Name` as a type descriptor. Descriptors are returned as is.
pub fn to_descriptor(name: &str) -> String {
    if name.starts_with('[') || (name.starts_with('L') && name.ends_with(';')) {
        name.to_owned()
    } else {
        format!("L{};", name.replace('.', "/"))
    }
}

/// A type descriptor as Java source would write it: `int[]`, `com.example.Name`.
pub fn to_java(descriptor: &str) -> String {
    let element = descriptor.trim_start_matches('[');
    let depth = descriptor.len() - element.len();
    let mut out = match element {
        "V" => "void".to_owned(),
        "Z" => "boolean".to_owned(),
        "B" => "byte".to_owned(),
        "S" => "short".to_owned(),
        "C" => "char".to_owned(),
        "I" => "int".to_owned(),
        "J" => "long".to_owned(),
        "F" => "float".to_owned(),
        "D" => "double".to_owned(),
        _ => element
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(element)
            .replace('/', "."),
    };
    // The format allows 255 dimensions; anything deeper is not a real type.
    for _ in 0..depth.min(255) {
        out.push_str("[]");
    }
    out
}

/// Checks that `count` items of at least `size` bytes can still follow.
pub(crate) fn fits(r: &Reader<'_>, count: u32, size: u64) -> Result<()> {
    if u64::from(count) * size > r.remaining() as u64 {
        return Err(Error::malformed(
            r.offset(),
            format!("{count} items do not fit in {} bytes", r.remaining()),
        ));
    }
    Ok(())
}

fn clamp(
    data: &[u8],
    mut table: Table,
    item: u32,
    name: &str,
    declared_at: u64,
    problems: &mut Vec<Error>,
) -> Table {
    if table.count == 0 {
        return Table::default();
    }
    let room = (data.len() as u64).saturating_sub(table.offset.into()) / u64::from(item);
    if u64::from(table.count) > room {
        problems.push(Error::malformed(
            declared_at,
            format!(
                "{} {name} entries declared, only {room} fit in the file",
                table.count
            ),
        ));
        table.count = room as u32;
    }
    table
}
