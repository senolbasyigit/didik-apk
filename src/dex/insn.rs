//! The Dalvik instruction decoder.

use didik_core::{Error, Reader, Result, Span};

/// How the operands of an instruction are packed. The names are the ones used
/// by the format documentation: code units, registers, kind of extra data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Format {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
}

impl Format {
    /// Length in 16-bit code units.
    pub fn units(self) -> u32 {
        use Format::*;
        match self {
            F10x | F12x | F11n | F11x | F10t => 1,
            F20t | F22x | F21t | F21s | F21h | F21c | F23x | F22b | F22t | F22s | F22c => 2,
            F30t | F32x | F31i | F31t | F31c | F35c | F3rc => 3,
            F45cc | F4rcc => 4,
            F51l => 5,
        }
    }
}

/// Which table the index of an instruction points into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Index {
    /// The instruction has no index.
    None,
    /// A string.
    String,
    /// A type.
    Type,
    /// A field.
    Field,
    /// A method.
    Method,
    /// A method, with a prototype as a second index.
    Polymorphic,
    /// A call site.
    CallSite,
    /// A method handle.
    MethodHandle,
    /// A prototype.
    Proto,
}

/// Where execution can continue after an instruction. Exceptions are separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flow {
    /// Only at the next instruction.
    Next,
    /// Only at the target.
    Goto,
    /// At the target or the next instruction.
    Branch,
    /// At a case of the payload table or the next instruction.
    Switch,
    /// Nowhere: the method returns.
    Return,
    /// Nowhere: an exception is thrown.
    Throw,
}

/// The static description of an opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op {
    /// The mnemonic, for example `invoke-virtual`.
    pub name: &'static str,
    /// Operand layout.
    pub format: Format,
    /// Meaning of the index.
    pub index: Index,
}

macro_rules! opcodes {
    ($($code:literal $name:literal $format:ident $($index:ident)?;)*) => {{
        let mut table: [Option<Op>; 256] = [None; 256];
        $(
            assert!(table[$code].is_none());
            table[$code] = Some(Op {
                name: $name,
                format: Format::$format,
                index: opcodes!(@ $($index)?),
            });
        )*
        table
    }};
    (@) => { Index::None };
    (@ $index:ident) => { Index::$index };
}

/// Every documented opcode. Unused values are `None`.
pub static OPCODES: [Option<Op>; 256] = opcodes! {
    0x00 "nop" F10x;
    0x01 "move" F12x;
    0x02 "move/from16" F22x;
    0x03 "move/16" F32x;
    0x04 "move-wide" F12x;
    0x05 "move-wide/from16" F22x;
    0x06 "move-wide/16" F32x;
    0x07 "move-object" F12x;
    0x08 "move-object/from16" F22x;
    0x09 "move-object/16" F32x;
    0x0a "move-result" F11x;
    0x0b "move-result-wide" F11x;
    0x0c "move-result-object" F11x;
    0x0d "move-exception" F11x;
    0x0e "return-void" F10x;
    0x0f "return" F11x;
    0x10 "return-wide" F11x;
    0x11 "return-object" F11x;
    0x12 "const/4" F11n;
    0x13 "const/16" F21s;
    0x14 "const" F31i;
    0x15 "const/high16" F21h;
    0x16 "const-wide/16" F21s;
    0x17 "const-wide/32" F31i;
    0x18 "const-wide" F51l;
    0x19 "const-wide/high16" F21h;
    0x1a "const-string" F21c String;
    0x1b "const-string/jumbo" F31c String;
    0x1c "const-class" F21c Type;
    0x1d "monitor-enter" F11x;
    0x1e "monitor-exit" F11x;
    0x1f "check-cast" F21c Type;
    0x20 "instance-of" F22c Type;
    0x21 "array-length" F12x;
    0x22 "new-instance" F21c Type;
    0x23 "new-array" F22c Type;
    0x24 "filled-new-array" F35c Type;
    0x25 "filled-new-array/range" F3rc Type;
    0x26 "fill-array-data" F31t;
    0x27 "throw" F11x;
    0x28 "goto" F10t;
    0x29 "goto/16" F20t;
    0x2a "goto/32" F30t;
    0x2b "packed-switch" F31t;
    0x2c "sparse-switch" F31t;
    0x2d "cmpl-float" F23x;
    0x2e "cmpg-float" F23x;
    0x2f "cmpl-double" F23x;
    0x30 "cmpg-double" F23x;
    0x31 "cmp-long" F23x;
    0x32 "if-eq" F22t;
    0x33 "if-ne" F22t;
    0x34 "if-lt" F22t;
    0x35 "if-ge" F22t;
    0x36 "if-gt" F22t;
    0x37 "if-le" F22t;
    0x38 "if-eqz" F21t;
    0x39 "if-nez" F21t;
    0x3a "if-ltz" F21t;
    0x3b "if-gez" F21t;
    0x3c "if-gtz" F21t;
    0x3d "if-lez" F21t;
    0x44 "aget" F23x;
    0x45 "aget-wide" F23x;
    0x46 "aget-object" F23x;
    0x47 "aget-boolean" F23x;
    0x48 "aget-byte" F23x;
    0x49 "aget-char" F23x;
    0x4a "aget-short" F23x;
    0x4b "aput" F23x;
    0x4c "aput-wide" F23x;
    0x4d "aput-object" F23x;
    0x4e "aput-boolean" F23x;
    0x4f "aput-byte" F23x;
    0x50 "aput-char" F23x;
    0x51 "aput-short" F23x;
    0x52 "iget" F22c Field;
    0x53 "iget-wide" F22c Field;
    0x54 "iget-object" F22c Field;
    0x55 "iget-boolean" F22c Field;
    0x56 "iget-byte" F22c Field;
    0x57 "iget-char" F22c Field;
    0x58 "iget-short" F22c Field;
    0x59 "iput" F22c Field;
    0x5a "iput-wide" F22c Field;
    0x5b "iput-object" F22c Field;
    0x5c "iput-boolean" F22c Field;
    0x5d "iput-byte" F22c Field;
    0x5e "iput-char" F22c Field;
    0x5f "iput-short" F22c Field;
    0x60 "sget" F21c Field;
    0x61 "sget-wide" F21c Field;
    0x62 "sget-object" F21c Field;
    0x63 "sget-boolean" F21c Field;
    0x64 "sget-byte" F21c Field;
    0x65 "sget-char" F21c Field;
    0x66 "sget-short" F21c Field;
    0x67 "sput" F21c Field;
    0x68 "sput-wide" F21c Field;
    0x69 "sput-object" F21c Field;
    0x6a "sput-boolean" F21c Field;
    0x6b "sput-byte" F21c Field;
    0x6c "sput-char" F21c Field;
    0x6d "sput-short" F21c Field;
    0x6e "invoke-virtual" F35c Method;
    0x6f "invoke-super" F35c Method;
    0x70 "invoke-direct" F35c Method;
    0x71 "invoke-static" F35c Method;
    0x72 "invoke-interface" F35c Method;
    0x74 "invoke-virtual/range" F3rc Method;
    0x75 "invoke-super/range" F3rc Method;
    0x76 "invoke-direct/range" F3rc Method;
    0x77 "invoke-static/range" F3rc Method;
    0x78 "invoke-interface/range" F3rc Method;
    0x7b "neg-int" F12x;
    0x7c "not-int" F12x;
    0x7d "neg-long" F12x;
    0x7e "not-long" F12x;
    0x7f "neg-float" F12x;
    0x80 "neg-double" F12x;
    0x81 "int-to-long" F12x;
    0x82 "int-to-float" F12x;
    0x83 "int-to-double" F12x;
    0x84 "long-to-int" F12x;
    0x85 "long-to-float" F12x;
    0x86 "long-to-double" F12x;
    0x87 "float-to-int" F12x;
    0x88 "float-to-long" F12x;
    0x89 "float-to-double" F12x;
    0x8a "double-to-int" F12x;
    0x8b "double-to-long" F12x;
    0x8c "double-to-float" F12x;
    0x8d "int-to-byte" F12x;
    0x8e "int-to-char" F12x;
    0x8f "int-to-short" F12x;
    0x90 "add-int" F23x;
    0x91 "sub-int" F23x;
    0x92 "mul-int" F23x;
    0x93 "div-int" F23x;
    0x94 "rem-int" F23x;
    0x95 "and-int" F23x;
    0x96 "or-int" F23x;
    0x97 "xor-int" F23x;
    0x98 "shl-int" F23x;
    0x99 "shr-int" F23x;
    0x9a "ushr-int" F23x;
    0x9b "add-long" F23x;
    0x9c "sub-long" F23x;
    0x9d "mul-long" F23x;
    0x9e "div-long" F23x;
    0x9f "rem-long" F23x;
    0xa0 "and-long" F23x;
    0xa1 "or-long" F23x;
    0xa2 "xor-long" F23x;
    0xa3 "shl-long" F23x;
    0xa4 "shr-long" F23x;
    0xa5 "ushr-long" F23x;
    0xa6 "add-float" F23x;
    0xa7 "sub-float" F23x;
    0xa8 "mul-float" F23x;
    0xa9 "div-float" F23x;
    0xaa "rem-float" F23x;
    0xab "add-double" F23x;
    0xac "sub-double" F23x;
    0xad "mul-double" F23x;
    0xae "div-double" F23x;
    0xaf "rem-double" F23x;
    0xb0 "add-int/2addr" F12x;
    0xb1 "sub-int/2addr" F12x;
    0xb2 "mul-int/2addr" F12x;
    0xb3 "div-int/2addr" F12x;
    0xb4 "rem-int/2addr" F12x;
    0xb5 "and-int/2addr" F12x;
    0xb6 "or-int/2addr" F12x;
    0xb7 "xor-int/2addr" F12x;
    0xb8 "shl-int/2addr" F12x;
    0xb9 "shr-int/2addr" F12x;
    0xba "ushr-int/2addr" F12x;
    0xbb "add-long/2addr" F12x;
    0xbc "sub-long/2addr" F12x;
    0xbd "mul-long/2addr" F12x;
    0xbe "div-long/2addr" F12x;
    0xbf "rem-long/2addr" F12x;
    0xc0 "and-long/2addr" F12x;
    0xc1 "or-long/2addr" F12x;
    0xc2 "xor-long/2addr" F12x;
    0xc3 "shl-long/2addr" F12x;
    0xc4 "shr-long/2addr" F12x;
    0xc5 "ushr-long/2addr" F12x;
    0xc6 "add-float/2addr" F12x;
    0xc7 "sub-float/2addr" F12x;
    0xc8 "mul-float/2addr" F12x;
    0xc9 "div-float/2addr" F12x;
    0xca "rem-float/2addr" F12x;
    0xcb "add-double/2addr" F12x;
    0xcc "sub-double/2addr" F12x;
    0xcd "mul-double/2addr" F12x;
    0xce "div-double/2addr" F12x;
    0xcf "rem-double/2addr" F12x;
    0xd0 "add-int/lit16" F22s;
    0xd1 "rsub-int" F22s;
    0xd2 "mul-int/lit16" F22s;
    0xd3 "div-int/lit16" F22s;
    0xd4 "rem-int/lit16" F22s;
    0xd5 "and-int/lit16" F22s;
    0xd6 "or-int/lit16" F22s;
    0xd7 "xor-int/lit16" F22s;
    0xd8 "add-int/lit8" F22b;
    0xd9 "rsub-int/lit8" F22b;
    0xda "mul-int/lit8" F22b;
    0xdb "div-int/lit8" F22b;
    0xdc "rem-int/lit8" F22b;
    0xdd "and-int/lit8" F22b;
    0xde "or-int/lit8" F22b;
    0xdf "xor-int/lit8" F22b;
    0xe0 "shl-int/lit8" F22b;
    0xe1 "shr-int/lit8" F22b;
    0xe2 "ushr-int/lit8" F22b;
    0xfa "invoke-polymorphic" F45cc Polymorphic;
    0xfb "invoke-polymorphic/range" F4rcc Polymorphic;
    0xfc "invoke-custom" F35c CallSite;
    0xfd "invoke-custom/range" F3rc CallSite;
    0xfe "const-method-handle" F21c MethodHandle;
    0xff "const-method-type" F21c Proto;
};

/// The registers an instruction names, in the order of its text form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Regs {
    /// Up to five registers.
    List {
        /// How many of `items` are used.
        len: u8,
        /// Register numbers.
        items: [u16; 5],
    },
    /// Consecutive registers.
    Range {
        /// The first register.
        start: u16,
        /// How many.
        count: u8,
    },
}

impl Regs {
    fn list(regs: &[u16]) -> Self {
        let mut items = [0; 5];
        items[..regs.len()].copy_from_slice(regs);
        Regs::List {
            len: regs.len() as u8,
            items,
        }
    }
    /// Number of registers.
    pub fn len(&self) -> usize {
        match *self {
            Regs::List { len, .. } => len.into(),
            Regs::Range { count, .. } => count.into(),
        }
    }
    /// True when the instruction names no register.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// The register at a position.
    pub fn get(&self, i: usize) -> Option<u16> {
        if i >= self.len() {
            return None;
        }
        match *self {
            Regs::List { items, .. } => items.get(i).copied(),
            Regs::Range { start, .. } => start.checked_add(i as u16),
        }
    }
    /// All registers. A range that runs past 65535 is cut there.
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        (0..self.len()).map_while(|i| self.get(i))
    }
}

/// A data table stored between instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    /// Cases with consecutive keys, for `packed-switch`.
    PackedSwitch {
        /// Key of the first case.
        first_key: i32,
        /// Four bytes per case: a branch offset.
        targets: &'a [u8],
    },
    /// Cases with sorted keys, for `sparse-switch`.
    SparseSwitch {
        /// Four bytes per case: the key.
        keys: &'a [u8],
        /// Four bytes per case: a branch offset.
        targets: &'a [u8],
    },
    /// Contents for `fill-array-data`.
    FillArray {
        /// Bytes per element.
        width: u16,
        /// The elements, little endian.
        data: &'a [u8],
    },
}

fn word(bytes: &[u8], i: usize) -> i32 {
    let at = i * 4;
    bytes
        .get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, i32::from_le_bytes)
}

impl<'a> Payload<'a> {
    /// Switch cases as key and branch offset. The offset counts from the
    /// switch instruction, not from the table.
    pub fn cases(&self) -> impl Iterator<Item = (i32, i32)> + use<'a> {
        let this = *self;
        let count = match this {
            Payload::PackedSwitch { targets, .. } | Payload::SparseSwitch { targets, .. } => {
                targets.len() / 4
            }
            Payload::FillArray { .. } => 0,
        };
        (0..count).map(move |i| match this {
            Payload::PackedSwitch { first_key, targets } => {
                (first_key.wrapping_add(i as i32), word(targets, i))
            }
            Payload::SparseSwitch { keys, targets } => (word(keys, i), word(targets, i)),
            Payload::FillArray { .. } => (0, 0),
        })
    }
    /// Array elements, sign extended. Empty for switches.
    pub fn elements(&self) -> impl Iterator<Item = i64> + use<'a> {
        let (width, data) = match *self {
            Payload::FillArray { width, data } if width > 0 => (usize::from(width), data),
            _ => (1, &[][..]),
        };
        data.chunks_exact(width).map(move |c| {
            let mut wide = [if c[width - 1] & 0x80 != 0 { 0xff } else { 0 }; 8];
            let n = width.min(8);
            wide[..n].copy_from_slice(&c[..n]);
            i64::from_le_bytes(wide)
        })
    }
}

/// A decoded instruction or payload table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn<'a> {
    /// Position in the method, in code units.
    pub address: u32,
    /// Absolute offset in the file.
    pub offset: u32,
    /// Length in code units.
    pub units: u32,
    /// The opcode byte. 0 for payload tables.
    pub opcode: u8,
    /// Description of the opcode.
    pub op: &'static Op,
    /// Registers.
    pub regs: Regs,
    /// The constant, with `high16` constants already shifted into place.
    pub literal: Option<i64>,
    /// Branch or payload distance in code units, from this instruction.
    pub branch: Option<i32>,
    /// Index into the table named by [`Op::index`].
    pub index: Option<u32>,
    /// Prototype index of `invoke-polymorphic`.
    pub proto: Option<u32>,
    /// Set when this is a payload table instead of an instruction.
    pub payload: Option<Payload<'a>>,
}

impl Insn<'_> {
    /// Where the instruction is in the file.
    pub fn span(&self) -> Span {
        Span {
            offset: self.offset.into(),
            len: u64::from(self.units) * 2,
        }
    }
    /// The address a branch leads to, or where the payload is. `None` without
    /// a branch and when the distance leads outside the address range.
    pub fn target(&self) -> Option<u32> {
        self.address.checked_add_signed(self.branch?)
    }
    /// Where execution can continue.
    pub fn flow(&self) -> Flow {
        match self.opcode {
            0x0e..=0x11 => Flow::Return,
            0x27 => Flow::Throw,
            0x28..=0x2a => Flow::Goto,
            0x2b | 0x2c => Flow::Switch,
            0x32..=0x3d => Flow::Branch,
            _ => Flow::Next,
        }
    }
    /// The mnemonic, or the name of the payload table.
    pub fn name(&self) -> &'static str {
        match self.payload {
            None => self.op.name,
            Some(Payload::PackedSwitch { .. }) => "packed-switch-payload",
            Some(Payload::SparseSwitch { .. }) => "sparse-switch-payload",
            Some(Payload::FillArray { .. }) => "array-payload",
        }
    }
}

static NOP: Op = Op {
    name: "nop",
    format: Format::F10x,
    index: Index::None,
};

/// Decodes instructions in order. Stops after the first error, because the
/// length of an unknown instruction is unknown too.
#[derive(Debug, Clone)]
pub struct Instructions<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> Instructions<'a> {
    /// Decodes `insns`, whose first byte is at absolute offset `base`.
    pub fn new(insns: &'a [u8], base: u32) -> Self {
        Self {
            reader: Reader::new(insns).with_base(base.into()),
            failed: false,
        }
    }

    /// Continues at a code unit address, for example a branch target or a
    /// payload table.
    pub fn seek(&mut self, address: u32) -> Result<()> {
        self.failed = false;
        self.reader.seek(u64::from(address) * 2)
    }

    fn decode(&mut self) -> Result<Insn<'a>> {
        let r = &mut self.reader;
        let start = r.position();
        let offset = r.offset();
        let first = r.u16()?;
        let [low, high] = first.to_le_bytes();
        let mut insn = Insn {
            address: (start / 2) as u32,
            offset: offset as u32,
            units: 1,
            opcode: low,
            op: &NOP,
            regs: Regs::list(&[]),
            literal: None,
            branch: None,
            index: None,
            proto: None,
            payload: None,
        };
        if low == 0 && high != 0 {
            insn.payload = Some(payload(r, first)?);
        } else {
            insn.op = OPCODES[usize::from(low)]
                .as_ref()
                .ok_or_else(|| Error::malformed(offset, format!("unused opcode {low:#04x}")))?;
            operands(r, &mut insn, high)?;
        }
        insn.units = ((r.position() - start) / 2) as u32;
        Ok(insn)
    }
}

fn payload<'a>(r: &mut Reader<'a>, ident: u16) -> Result<Payload<'a>> {
    let at = r.offset() - 2;
    let bytes = |r: &mut Reader<'a>, count: u64, width: u64| {
        let n = usize::try_from(count * width).unwrap_or(usize::MAX);
        r.take(n)
    };
    match ident {
        0x0100 => {
            let count = r.u16()?;
            Ok(Payload::PackedSwitch {
                first_key: r.i32()?,
                targets: bytes(r, count.into(), 4)?,
            })
        }
        0x0200 => {
            let count = r.u16()?;
            Ok(Payload::SparseSwitch {
                keys: bytes(r, count.into(), 4)?,
                targets: bytes(r, count.into(), 4)?,
            })
        }
        0x0300 => {
            let width = r.u16()?;
            let count = r.u32()?;
            let data = bytes(r, count.into(), width.into())?;
            if data.len() % 2 != 0 {
                r.skip(1)?;
            }
            Ok(Payload::FillArray { width, data })
        }
        _ => Err(Error::malformed(
            at,
            format!("unknown payload table {ident:#06x}"),
        )),
    }
}

fn operands(r: &mut Reader<'_>, insn: &mut Insn<'_>, aa: u8) -> Result<()> {
    use Format::*;
    let low = u16::from(aa & 0xf);
    let high = u16::from(aa >> 4);
    let aa16 = u16::from(aa);
    match insn.op.format {
        F10x => {}
        F12x => insn.regs = Regs::list(&[low, high]),
        F11n => {
            insn.regs = Regs::list(&[low]);
            insn.literal = Some(i64::from(aa as i8 >> 4));
        }
        F11x => insn.regs = Regs::list(&[aa16]),
        F10t => insn.branch = Some((aa as i8).into()),
        F20t => insn.branch = Some(r.i16()?.into()),
        F22x => insn.regs = Regs::list(&[aa16, r.u16()?]),
        F21t => {
            insn.regs = Regs::list(&[aa16]);
            insn.branch = Some(r.i16()?.into());
        }
        F21s => {
            insn.regs = Regs::list(&[aa16]);
            insn.literal = Some(r.i16()?.into());
        }
        F21h => {
            insn.regs = Regs::list(&[aa16]);
            // The only wide user of this format is const-wide/high16.
            let shift = if insn.opcode == 0x19 { 48 } else { 16 };
            insn.literal = Some(i64::from(r.i16()?) << shift);
        }
        F21c => {
            insn.regs = Regs::list(&[aa16]);
            insn.index = Some(r.u16()?.into());
        }
        F23x => {
            let [b, c] = r.array()?;
            insn.regs = Regs::list(&[aa16, b.into(), c.into()]);
        }
        F22b => {
            let [b, c] = r.array()?;
            insn.regs = Regs::list(&[aa16, b.into()]);
            insn.literal = Some((c as i8).into());
        }
        F22t => {
            insn.regs = Regs::list(&[low, high]);
            insn.branch = Some(r.i16()?.into());
        }
        F22s => {
            insn.regs = Regs::list(&[low, high]);
            insn.literal = Some(r.i16()?.into());
        }
        F22c => {
            insn.regs = Regs::list(&[low, high]);
            insn.index = Some(r.u16()?.into());
        }
        F30t => insn.branch = Some(r.i32()?),
        F32x => insn.regs = Regs::list(&[r.u16()?, r.u16()?]),
        F31i => {
            insn.regs = Regs::list(&[aa16]);
            insn.literal = Some(r.i32()?.into());
        }
        F31t => {
            insn.regs = Regs::list(&[aa16]);
            insn.branch = Some(r.i32()?);
        }
        F31c => {
            insn.regs = Regs::list(&[aa16]);
            insn.index = Some(r.u32()?);
        }
        F35c | F45cc => {
            insn.index = Some(r.u16()?.into());
            let packed = r.u16()?;
            let regs = [
                packed & 0xf,
                packed >> 4 & 0xf,
                packed >> 8 & 0xf,
                packed >> 12,
                low,
            ];
            let regs = regs.get(..usize::from(high)).ok_or_else(|| {
                Error::malformed(
                    insn.offset.into(),
                    format!("{high} registers in a list of 5"),
                )
            })?;
            insn.regs = Regs::list(regs);
            if insn.op.format == F45cc {
                insn.proto = Some(r.u16()?.into());
            }
        }
        F3rc | F4rcc => {
            insn.index = Some(r.u16()?.into());
            insn.regs = Regs::Range {
                start: r.u16()?,
                count: aa,
            };
            if insn.op.format == F4rcc {
                insn.proto = Some(r.u16()?.into());
            }
        }
        F51l => {
            insn.regs = Regs::list(&[aa16]);
            insn.literal = Some(r.i64()?);
        }
    }
    Ok(())
}

impl<'a> Iterator for Instructions<'a> {
    type Item = Result<Insn<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let insn = self.decode();
        self.failed = insn.is_err();
        Some(insn)
    }
}
