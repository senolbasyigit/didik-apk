//! Prints a DEX file in the layout of `dexdump -d` from the Android build
//! tools, so that the two can be compared line by line:
//!
//! ```text
//! dexdump -d classes.dex | sed 's/#\(float\|double\) [^ ]* //' > a
//! cargo run --release --example dexdump classes.dex > b
//! diff a b
//! ```
//!
//! The `#float` and `#double` reading of a constant is left out: the hex value
//! next to it says the same. Error offsets and warnings go to standard error.

use didik_apk::dex::{
    ClassDef, Code, Dex, Format, Holder, Index, Insn, Member, Value, encode_mutf8,
};
use std::fmt::Write as _;
use std::io::Write as _;

type Res<T> = didik_core::Result<T>;

fn main() {
    let path = std::env::args().nth(1).expect("usage: dexdump FILE");
    let data = std::fs::read(&path).expect("readable file");
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut index = 0;
    for dex in Dex::parse_all(&data).expect("a DEX file") {
        for problem in &dex.problems {
            eprintln!("{problem}");
        }
        for class in dex.class_defs() {
            let text = class_text(&dex, &class, index).expect("a readable class");
            // dexdump writes strings the way they are stored.
            out.write_all(&encode_mutf8(&text)).expect("output");
            index += 1;
        }
        let text = handles_text(&dex).expect("readable method handles");
        out.write_all(&encode_mutf8(&text)).expect("output");
    }
}

fn name(dex: &Dex, i: u32) -> Res<String> {
    Ok(dex.string(i)?.text().into_owned())
}

fn ty(dex: &Dex, i: u32) -> Res<String> {
    Ok(dex.descriptor(i)?.text().into_owned())
}

fn proto(dex: &Dex, i: u32) -> Res<String> {
    let p = dex.proto(i)?;
    let mut out = String::from("(");
    for t in dex.type_list(p.parameters_off)? {
        out += &ty(dex, t)?;
    }
    Ok(out + ")" + &ty(dex, p.return_type)?)
}

fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out += "\\\"",
            '\\' => out += "\\\\",
            '\n' => out += "\\n",
            '\r' => out += "\\r",
            '\t' => out += "\\t",
            '\x08' => out += "\\b",
            '\x0c' => out += "\\f",
            '\x01'..='\x1f' | '\x7f' => {
                let _ = write!(out, "\\{:03o}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out + "\""
}

/// C's `%g`.
fn general(v: f64) -> String {
    if v == 0.0 || !v.is_finite() {
        return v.to_string().to_lowercase();
    }
    let digits = format!("{v:.5e}");
    let (mantissa, exponent) = digits.split_once('e').expect("an exponent");
    let exponent: i32 = exponent.parse().expect("a number");
    let trim = |s: &str| match s.contains('.') {
        true => s.trim_end_matches('0').trim_end_matches('.').to_owned(),
        false => s.to_owned(),
    };
    if (-4..6).contains(&exponent) {
        return trim(&format!("{v:.*}", (5 - exponent) as usize));
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{}e{sign}{:02}", trim(mantissa), exponent.abs())
}

fn dotted(descriptor: &str) -> String {
    let d = descriptor.strip_prefix('L').unwrap_or(descriptor);
    d.strip_suffix(';').unwrap_or(d).replace('/', ".")
}

fn flags(flags: u32, holder: Holder) -> String {
    // dexdump words two flags differently and has no keyword order of its own.
    let words = didik_apk::dex::access_flags(flags, holder)
        .replace("strictfp", "strict")
        .replace("declared-synchronized", "declared_synchronized");
    format!("{flags:#06x} ({})", words.to_uppercase())
}

fn handles_text(dex: &Dex) -> Res<String> {
    let mut o = String::new();
    for i in 0..dex.method_handles.count {
        let h = dex.method_handle(i)?;
        let m = dex.method(h.member)?;
        let _ = writeln!(o, "Method handle #{i}:");
        let _ = writeln!(o, "  type        : {}", h.kind_name());
        let (class, name) = (ty(dex, m.class)?, name(dex, m.name)?);
        let _ = writeln!(o, "  target      : {class} {name}");
        let _ = writeln!(o, "  target_type : {}", proto(dex, m.proto)?);
    }
    for i in 0..dex.call_sites.count {
        let at = dex.call_site_offset(i)?;
        let _ = writeln!(o, "Call site #{i}: // offset {at}");
        for (n, v) in dex.call_site(i)?.iter().enumerate() {
            let text = match v {
                Value::MethodHandle(i) => format!("{i} (MethodHandle)"),
                Value::MethodType(i) => format!("{} (MethodType)", proto(dex, *i)?),
                Value::String(i) => {
                    let text = quoted(&name(dex, *i)?);
                    format!("{} (String)", &text[1..text.len() - 1])
                }
                Value::Int(v) => format!("{v} (int)"),
                other => format!("{other:?}"),
            };
            let _ = writeln!(o, "  link_argument[{n}] : {text}");
        }
    }
    Ok(o)
}

fn class_text(dex: &Dex, class: &ClassDef, index: usize) -> Res<String> {
    let mut o = String::new();
    let own = ty(dex, class.ty)?;
    let _ = writeln!(o, "Class #{index}            -");
    let _ = writeln!(o, "  Class descriptor  : '{own}'");
    let _ = writeln!(
        o,
        "  Access flags      : {}",
        flags(class.access, Holder::Class)
    );
    if let Some(s) = class.superclass {
        let _ = writeln!(o, "  Superclass        : '{}'", ty(dex, s)?);
    }
    let _ = writeln!(o, "  Interfaces        -");
    for (i, t) in dex.type_list(class.interfaces_off)?.iter().enumerate() {
        let _ = writeln!(o, "    #{i}              : '{}'", ty(dex, *t)?);
    }
    let data = dex.class_data(class)?;
    let values = dex.static_values(class)?;
    for (title, fields, values) in [
        ("  Static fields     -", &data.static_fields, &values[..]),
        ("  Instance fields   -", &data.instance_fields, &[]),
    ] {
        let _ = writeln!(o, "{title}");
        for (i, f) in fields.iter().enumerate() {
            let id = dex.field(f.id)?;
            let _ = writeln!(o, "    #{i}              : (in {own})");
            let _ = writeln!(o, "      name          : '{}'", name(dex, id.name)?);
            let _ = writeln!(o, "      type          : '{}'", ty(dex, id.ty)?);
            let _ = writeln!(
                o,
                "      access        : {}",
                flags(f.access, Holder::Field)
            );
            if let Some(v) = values.get(i) {
                let text = match v {
                    Value::String(i) => quoted(&name(dex, *i)?),
                    Value::Float(v) => general((*v).into()),
                    Value::Double(v) => general(*v),
                    Value::Byte(v) => v.to_string(),
                    Value::Short(v) => v.to_string(),
                    Value::Char(v) => v.to_string(),
                    Value::Long(v) => v.to_string(),
                    other => dex.value_text(other),
                };
                let _ = writeln!(o, "      value         : {text}");
            }
        }
    }
    for (title, methods) in [
        ("  Direct methods    -", &data.direct_methods),
        ("  Virtual methods   -", &data.virtual_methods),
    ] {
        let _ = writeln!(o, "{title}");
        for (i, m) in methods.iter().enumerate() {
            method_text(&mut o, dex, &own, i, m)?;
        }
    }
    let source = match class.source_file {
        Some(s) => format!("{s} ({})", name(dex, s)?),
        None => "-1 (unknown)".into(),
    };
    let _ = writeln!(o, "  source_file_idx   : {source}\n");
    Ok(o)
}

fn method_text(o: &mut String, dex: &Dex, own: &str, i: usize, m: &Member) -> Res<()> {
    let id = dex.method(m.id)?;
    let (name, proto) = (name(dex, id.name)?, proto(dex, id.proto)?);
    let _ = writeln!(o, "    #{i}              : (in {own})");
    let _ = writeln!(o, "      name          : '{name}'");
    let _ = writeln!(o, "      type          : '{proto}'");
    let _ = writeln!(
        o,
        "      access        : {}",
        flags(m.access, Holder::Method)
    );
    let Some(code) = dex.code(m)? else {
        let _ = writeln!(o, "      code          : (none)\n");
        return Ok(());
    };
    let _ = writeln!(o, "      code          -");
    let _ = writeln!(o, "      registers     : {}", code.registers);
    let _ = writeln!(o, "      ins           : {}", code.ins);
    let _ = writeln!(o, "      outs          : {}", code.outs);
    let units = code.units();
    let _ = writeln!(o, "      insns size    : {units} 16-bit code units");
    let at = code.offset;
    let own = dotted(own);
    let _ = writeln!(o, "{at:06x}: {:38} |[{at:06x}] {own}.{name}:{proto}", "");
    let (mut total, mut last) = (0, 0);
    for insn in code.instructions() {
        let insn = insn?;
        total += insn.units;
        last = insn.address;
        insn_text(o, dex, &code, &insn)?;
    }
    assert_eq!(total, units, "instruction lengths do not add up");
    if code.tries.is_empty() {
        let _ = writeln!(o, "      catches       : (none)");
    } else {
        let _ = writeln!(o, "      catches       : {}", code.tries.len());
    }
    for t in &code.tries {
        let _ = writeln!(o, "        {:#06x} - {:#06x}", t.start, t.end());
        let h = &code.handlers[t.handler];
        for c in &h.catches {
            let _ = writeln!(o, "          {} -> {:#06x}", ty(dex, c.ty)?, c.address);
        }
        if let Some(a) = h.catch_all {
            let _ = writeln!(o, "          <any> -> {a:#06x}");
        }
    }
    let debug = dex.debug_info(&code, m.id, m.access & 8 != 0)?;
    let debug = debug.unwrap_or_default();
    let _ = writeln!(o, "      positions     :");
    // dexdump does not list lines that start inside the final instruction or
    // table. Shared line tables can have such entries.
    for p in debug.positions.iter().filter(|p| p.address <= last) {
        let _ = writeln!(o, "        {:#06x} line={}", p.address, p.line);
    }
    let _ = writeln!(o, "      locals        :");
    for l in &debug.locals {
        let name = match l.name {
            _ if l.is_this => "this".into(),
            Some(n) => dex.string(n)?.text().into_owned(),
            None => "(null)".into(),
        };
        let ty = l.ty.map_or(Ok("(null)".into()), |t| ty(dex, t))?;
        let _ = write!(o, "        {:#06x} - {:#06x} ", l.start, l.end);
        let _ = write!(o, "reg={} {name} {ty}", l.register);
        if let Some(s) = l.signature {
            let _ = write!(o, " {}", dex.string(s)?.text());
        }
        o.push('\n');
    }
    o.push('\n');
    Ok(())
}

fn insn_text(o: &mut String, dex: &Dex, code: &Code, insn: &Insn) -> Res<()> {
    let start = insn.address as usize * 2;
    let raw = &code.insns[start..start + insn.units as usize * 2];
    let mut hex = String::new();
    for pair in raw.chunks(2).take(7) {
        let _ = write!(hex, "{:02x}{:02x} ", pair[0], pair[1]);
    }
    if insn.units > 7 {
        hex.push_str("... ");
    }
    let _ = write!(o, "{:06x}: {hex:39}|{:04x}: ", insn.offset, insn.address);
    if let Some(p) = &insn.payload {
        let name = match p {
            didik_apk::dex::Payload::PackedSwitch { .. } => "packed-switch",
            didik_apk::dex::Payload::SparseSwitch { .. } => "sparse-switch",
            didik_apk::dex::Payload::FillArray { .. } => "array",
        };
        let _ = writeln!(o, "{name}-data ({} units)", insn.units);
        return Ok(());
    }
    if insn.opcode == 0 {
        o.push_str("nop // spacer\n");
        return Ok(());
    }
    o.push_str(insn.op.name);
    let mut regs: Vec<_> = insn.regs.iter().map(|r| format!("v{r}")).collect();
    let braces = matches!(
        insn.op.format,
        Format::F35c | Format::F3rc | Format::F45cc | Format::F4rcc
    );
    if braces {
        regs = vec![format!("{{{}}}", regs.join(", "))];
    }
    let mut note = String::new();
    if let Some(v) = insn.literal {
        let (text, bits) = match insn.op.format {
            Format::F31i => (None, format!("{:08x}", v as u32)),
            Format::F51l => (None, format!("{v:016x}")),
            Format::F11n => (Some(format!("#int {v}")), format!("{:x}", v as u8)),
            Format::F21h if insn.opcode == 0x19 => {
                (Some(format!("#long {v}")), format!("{:x}", v as u64 >> 48))
            }
            Format::F21h => (Some(format!("#int {v}")), format!("{:x}", v as u32 >> 16)),
            Format::F22b => (Some(format!("#int {v}")), format!("{:02x}", v as u8)),
            Format::F22s => (Some(format!("#int {v}")), format!("{:04x}", v as u16)),
            _ => (Some(format!("#int {v}")), format!("{:x}", v as u16)),
        };
        note = format!("#{bits}");
        match text {
            Some(t) => regs.push(t),
            None => regs.push(String::new()),
        }
    }
    if let Some(b) = insn.branch {
        let to = insn.address.wrapping_add_signed(b);
        let sign = if b < 0 { '-' } else { '+' };
        if insn.op.format == Format::F31t {
            regs.push(format!("{to:08x}"));
            note = format!("{sign}{:08x}", b.unsigned_abs());
        } else {
            regs.push(format!("{to:04x}"));
            note = format!("{sign}{:04x}", b.unsigned_abs());
        }
    }
    if let Some(i) = insn.index {
        let method = |i| -> Res<String> {
            let m = dex.method(i)?;
            let class = ty(dex, m.class)?;
            let (name, proto) = (name(dex, m.name)?, proto(dex, m.proto)?);
            Ok(format!("{class}.{name}:{proto}"))
        };
        let (text, kind) = match insn.op.index {
            Index::String => (quoted(&name(dex, i)?), "string"),
            Index::Type => (ty(dex, i)?, "type"),
            Index::Field => {
                let f = dex.field(i)?;
                let class = ty(dex, f.class)?;
                let (name, ty) = (name(dex, f.name)?, ty(dex, f.ty)?);
                (format!("{class}.{name}:{ty}"), "field")
            }
            Index::Method | Index::Polymorphic => (method(i)?, "method"),
            Index::Proto => (proto(dex, i)?, "proto"),
            Index::MethodHandle => (dex.method_handle_name(i), "method_handle"),
            Index::CallSite => (String::new(), "call_site"),
            Index::None => unreachable!("an index without a table"),
        };
        note = format!("{kind}@{i:04x}");
        if insn.op.index == Index::CallSite {
            regs.push(std::mem::take(&mut note));
        } else {
            regs.push(text);
        }
        if insn.op.format == Format::F31c {
            note = format!("{kind}@{i:08x}");
        }
        if let Some(p) = insn.proto {
            regs.push(proto(dex, p)?);
            let _ = write!(note, ", proto@{p:04x}");
        }
    }
    if !regs.is_empty() {
        let _ = write!(o, " {}", regs.join(", ").trim_end());
    }
    if !note.is_empty() {
        let _ = write!(o, " // {note}");
    }
    o.push('\n');
    Ok(())
}
