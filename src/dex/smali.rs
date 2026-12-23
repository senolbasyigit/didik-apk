//! Text for people: names, constants, instructions and whole classes.
//!
//! Everything returned here has passed through [`didik_core::text::safe`] and
//! can go to a terminal. Indices that lead nowhere become placeholders such as
//! `type@17` instead of errors, so one bad reference does not hide the rest.

use super::{
    Annotation, AnnotationItem, Budget, ClassDef, Code, DebugInfo, Dex, Index, Insn, MAX_NAME,
    Member, Payload, Regs, Value,
};
use didik_core::text::safe;
use std::fmt::Write;

/// The format allows at most 255 words of arguments.
const MAX_PARAMETERS: usize = 255;
/// Elements of an array table shown in a listing.
const MAX_ELEMENTS: usize = 64;
/// Bytes of text after which a constant is cut. Nested arrays of long names
/// would otherwise multiply.
const MAX_CONSTANT: usize = 1 << 16;

/// What a set of access flags belongs to. The same bit means different things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Holder {
    Class,
    Field,
    Method,
}

/// Access flags as keywords, for example `public static final`.
pub fn access_flags(flags: u32, holder: Holder) -> String {
    use Holder::*;
    const NAMES: [(u32, &str, [bool; 3]); 20] = [
        (0x1, "public", [true, true, true]),
        (0x2, "private", [true, true, true]),
        (0x4, "protected", [true, true, true]),
        (0x8, "static", [true, true, true]),
        (0x10, "final", [true, true, true]),
        (0x20, "synchronized", [false, false, true]),
        (0x40, "volatile", [false, true, false]),
        (0x40, "bridge", [false, false, true]),
        (0x80, "transient", [false, true, false]),
        (0x80, "varargs", [false, false, true]),
        (0x100, "native", [false, false, true]),
        (0x200, "interface", [true, false, false]),
        (0x400, "abstract", [true, false, true]),
        (0x800, "strictfp", [false, false, true]),
        (0x1000, "synthetic", [true, true, true]),
        (0x2000, "annotation", [true, false, false]),
        (0x4000, "enum", [true, true, false]),
        (0x8000, "mandated", [false, false, false]),
        (0x1_0000, "constructor", [false, false, true]),
        (0x2_0000, "declared-synchronized", [false, false, true]),
    ];
    let column = match holder {
        Class => 0,
        Field => 1,
        Method => 2,
    };
    let mut out = String::new();
    for (bit, name, applies) in NAMES {
        if flags & bit != 0 && applies[column] {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(name);
        }
    }
    out
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", safe(text).replace('"', "\\\""))
}

/// Text that stops growing at a limit.
struct Out {
    text: String,
    max: usize,
    cut: bool,
    budget: Budget,
}

impl Out {
    /// Methods can share tables, so the work has a limit of its own.
    fn spend(&mut self, bytes: u64) {
        self.cut |= !self.budget.spend(bytes);
    }

    fn line(&mut self, line: &str) {
        if self.cut || self.text.len() + line.len() >= self.max {
            self.cut = true;
            return;
        }
        self.text.push_str(line);
        self.text.push('\n');
    }
}

impl Dex<'_> {
    /// A type descriptor, cut when very long.
    pub fn type_name(&self, index: u32) -> String {
        match self.descriptor(index) {
            Ok(s) => safe(&s.prefix(MAX_NAME)),
            Err(_) => format!("type@{index}"),
        }
    }

    /// A string used as a name, without quotes.
    pub fn name(&self, index: u32) -> String {
        match self.string(index) {
            Ok(s) => safe(&s.prefix(MAX_NAME)),
            Err(_) => format!("string@{index}"),
        }
    }

    /// A string constant in quotes.
    pub fn quoted_string(&self, index: u32) -> String {
        match self.string(index) {
            Ok(s) => quoted(&s.prefix(MAX_NAME)),
            Err(_) => format!("string@{index}"),
        }
    }

    /// Parameters and return type, for example `(ILjava/lang/String;)V`.
    pub fn proto_name(&self, index: u32) -> String {
        let read = || {
            let proto = self.proto(index)?;
            Ok::<_, didik_core::Error>((self.type_list(proto.parameters_off)?, proto.return_type))
        };
        let Ok((parameters, returns)) = read() else {
            return format!("proto@{index}");
        };
        let mut out = String::from("(");
        for &ty in parameters.iter().take(MAX_PARAMETERS) {
            out.push_str(&self.type_name(ty));
        }
        if parameters.len() > MAX_PARAMETERS {
            out.push_str("...");
        }
        out.push(')');
        out.push_str(&self.type_name(returns));
        out
    }

    /// A field as `Lpackage/Class;->name:Type`.
    pub fn field_name(&self, index: u32) -> String {
        match self.field(index) {
            Ok(f) => format!(
                "{}->{}:{}",
                self.type_name(f.class),
                self.name(f.name),
                self.type_name(f.ty)
            ),
            Err(_) => format!("field@{index}"),
        }
    }

    /// A method as `Lpackage/Class;->name(Parameters)Return`.
    pub fn method_name(&self, index: u32) -> String {
        match self.method(index) {
            Ok(m) => format!(
                "{}->{}{}",
                self.type_name(m.class),
                self.name(m.name),
                self.proto_name(m.proto)
            ),
            Err(_) => format!("method@{index}"),
        }
    }

    /// A method handle as `invoke-static@Lpackage/Class;->name()V`.
    pub fn method_handle_name(&self, index: u32) -> String {
        match self.method_handle(index) {
            Ok(h) if h.is_field() => format!("{}@{}", h.kind_name(), self.field_name(h.member)),
            Ok(h) => format!("{}@{}", h.kind_name(), self.method_name(h.member)),
            Err(_) => format!("method_handle@{index}"),
        }
    }

    /// A call site as the arguments of its bootstrap method.
    pub fn call_site_name(&self, index: u32) -> String {
        match self.call_site(index) {
            Ok(values) => format!("call_site@{index}({})", self.values_text(&values)),
            Err(_) => format!("call_site@{index}"),
        }
    }

    /// A constant.
    pub fn value_text(&self, value: &Value) -> String {
        match value {
            Value::Byte(v) => format!("{v}t"),
            Value::Short(v) => format!("{v}s"),
            Value::Char(v) => match char::from_u32((*v).into()) {
                Some(c) => format!("'{}'", safe(&c.to_string()).replace('\'', "\\'")),
                None => format!("'\\u{v:04x}'"),
            },
            Value::Int(v) => v.to_string(),
            Value::Long(v) => format!("{v}L"),
            Value::Float(v) => format!("{v:?}f"),
            Value::Double(v) => format!("{v:?}"),
            Value::MethodType(i) => self.proto_name(*i),
            Value::MethodHandle(i) => self.method_handle_name(*i),
            Value::String(i) => self.quoted_string(*i),
            Value::Type(i) => self.type_name(*i),
            Value::Field(i) => self.field_name(*i),
            Value::Method(i) => self.method_name(*i),
            Value::Enum(i) => format!(".enum {}", self.field_name(*i)),
            Value::Array(v) => format!("{{{}}}", self.values_text(v)),
            Value::Annotation(a) => self.annotation_text(a),
            Value::Null => "null".to_owned(),
            Value::Boolean(v) => v.to_string(),
        }
    }

    fn values_text(&self, values: &[Value]) -> String {
        let mut out = String::new();
        for (i, v) in values.iter().enumerate() {
            if i == MAX_ELEMENTS || out.len() > MAX_CONSTANT {
                let _ = write!(out, ", ... {} in total", values.len());
                break;
            }
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&self.value_text(v));
        }
        out
    }

    /// An annotation as `Lpackage/Name;(key = value)`.
    pub fn annotation_text(&self, a: &Annotation) -> String {
        let mut out = self.type_name(a.ty);
        out.push('(');
        for (i, (name, value)) in a.elements.iter().enumerate() {
            if i == MAX_ELEMENTS || out.len() > MAX_CONSTANT {
                let _ = write!(out, ", ... {} in total", a.elements.len());
                break;
            }
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{} = {}", self.name(*name), self.value_text(value));
        }
        out.push(')');
        out
    }

    /// One instruction in smali style. Branch targets are code unit addresses
    /// in the method. Registers that hold arguments are named `p0` and up.
    pub fn insn_text(&self, code: &Code<'_>, insn: &Insn<'_>) -> String {
        let mut out = String::from(insn.name());
        let reg = |r| register(code, r);
        if let Some(payload) = &insn.payload {
            self.payload_text(&mut out, payload);
            return out;
        }
        let braces = matches!(
            insn.op.index,
            Index::Method | Index::Polymorphic | Index::CallSite
        ) || matches!(insn.opcode, 0x24 | 0x25);
        let mut operands = Vec::new();
        match insn.regs {
            Regs::Range { start, count } if count > 0 => {
                let end = start.saturating_add(u16::from(count) - 1);
                operands.push(format!("{{{} .. {}}}", reg(start), reg(end)));
            }
            _ if braces => {
                let list: Vec<_> = insn.regs.iter().map(reg).collect();
                operands.push(format!("{{{}}}", list.join(", ")));
            }
            _ => operands.extend(insn.regs.iter().map(reg)),
        }
        if let Some(v) = insn.literal {
            let sign = if v < 0 { "-" } else { "" };
            operands.push(format!("{sign}{:#x}", v.unsigned_abs()));
        }
        if insn.branch.is_some() {
            operands.push(match insn.target() {
                Some(t) => format!("{t:04x}"),
                None => "outside".to_owned(),
            });
        }
        if let Some(i) = insn.index {
            operands.push(match insn.op.index {
                Index::String => self.quoted_string(i),
                Index::Type => self.type_name(i),
                Index::Field => self.field_name(i),
                Index::Method | Index::Polymorphic => self.method_name(i),
                Index::CallSite => self.call_site_name(i),
                Index::MethodHandle => self.method_handle_name(i),
                Index::Proto => self.proto_name(i),
                Index::None => i.to_string(),
            });
        }
        if let Some(i) = insn.proto {
            operands.push(self.proto_name(i));
        }
        if !operands.is_empty() {
            out.push(' ');
            out.push_str(&operands.join(", "));
        }
        if let 0x2b | 0x2c = insn.opcode {
            self.cases_text(&mut out, code, insn);
        }
        out
    }

    fn cases_text(&self, out: &mut String, code: &Code<'_>, insn: &Insn<'_>) {
        let mut at = code.instructions();
        let table = insn.target().and_then(|t| {
            at.seek(t).ok()?;
            at.next()?.ok()?.payload
        });
        let Some(table) = table else {
            out.push_str("  # no table at the target");
            return;
        };
        out.push_str("  #");
        for (i, (key, branch)) in table.cases().enumerate() {
            out.push_str(if i == 0 { " " } else { ", " });
            match insn.address.checked_add_signed(branch) {
                Some(to) => {
                    let _ = write!(out, "{key} -> {to:04x}");
                }
                None => {
                    let _ = write!(out, "{key} -> outside");
                }
            }
        }
    }

    fn payload_text(&self, out: &mut String, payload: &Payload<'_>) {
        match payload {
            Payload::FillArray { width, data } => {
                let count = data.len() / usize::from(*width).max(1);
                let _ = write!(out, " {count} x {width} bytes:");
                for (i, v) in payload.elements().take(MAX_ELEMENTS).enumerate() {
                    let _ = write!(out, "{} {v}", if i == 0 { "" } else { "," });
                }
                if count > MAX_ELEMENTS {
                    out.push_str(", ...");
                }
            }
            _ => {
                let _ = write!(out, " {} cases", payload.cases().count());
            }
        }
    }

    /// A whole class in smali style with file offsets. Returns at most about
    /// `max` bytes and whether something was left out for that reason.
    pub fn class_text(&self, class: &ClassDef, max: usize) -> (String, bool) {
        let mut out = Out {
            text: String::new(),
            max,
            cut: false,
            budget: Budget::for_len(self.data.len()),
        };
        let flags = spaced(access_flags(class.access, Holder::Class));
        out.line(&format!(
            ".class {flags}{}  # {:#x}+32",
            self.type_name(class.ty),
            class.offset
        ));
        if let Some(ty) = class.superclass {
            out.line(&format!(".super {}", self.type_name(ty)));
        }
        if let Some(file) = class.source_file {
            out.line(&format!(".source {}", self.quoted_string(file)));
        }
        match self.type_list(class.interfaces_off) {
            Ok(list) => {
                for ty in list {
                    if out.cut {
                        break;
                    }
                    out.line(&format!(".implements {}", self.type_name(ty)));
                }
            }
            Err(e) => out.line(&format!("# interfaces: {e}")),
        }
        let notes = self.annotations(class).unwrap_or_else(|e| {
            out.line(&format!("# annotations: {e}"));
            Default::default()
        });
        self.annotations_text(&mut out, "", notes.class);
        let data = match self.class_data(class) {
            Ok(data) => data,
            Err(e) => {
                out.line(&format!("# members: {e}"));
                return (out.text, out.cut);
            }
        };
        let values = self.static_values(class).unwrap_or_else(|e| {
            out.line(&format!("# initial values: {e}"));
            Vec::new()
        });
        let find = |list: &[(u32, u32)], id: u32| {
            // Sorted by index, as the format requires.
            let i = list.binary_search_by_key(&id, |x| x.0).ok()?;
            Some(list[i].1)
        };
        for (i, field) in data.fields().enumerate() {
            if out.cut {
                break;
            }
            if i == 0 {
                out.line("");
            }
            let name = match self.field(field.id) {
                Ok(f) => format!("{}:{}", self.name(f.name), self.type_name(f.ty)),
                Err(_) => format!("field@{}", field.id),
            };
            let value = values
                .get(i)
                .filter(|_| i < data.static_fields.len())
                .map(|v| format!(" = {}", self.value_text(v)))
                .unwrap_or_default();
            let flags = spaced(access_flags(field.access, Holder::Field));
            out.line(&format!(
                ".field {flags}{name}{value}  # {:#x}+{}",
                field.offset, field.len
            ));
            self.annotations_text(&mut out, "    ", find(&notes.fields, field.id).unwrap_or(0));
        }
        for method in data.methods() {
            if out.cut {
                break;
            }
            out.line("");
            let set = find(&notes.methods, method.id).unwrap_or(0);
            self.method_text(&mut out, method, set);
        }
        (out.text, out.cut)
    }

    fn annotations_text(&self, out: &mut Out, indent: &str, set: u32) {
        match self.annotation_set(set) {
            Ok(items) => {
                for AnnotationItem {
                    visibility,
                    annotation,
                    ..
                } in items
                {
                    if out.cut {
                        break;
                    }
                    let kind = match visibility {
                        0 => "build",
                        1 => "runtime",
                        _ => "system",
                    };
                    let text = self.annotation_text(&annotation);
                    out.line(&format!("{indent}.annotation {kind} {text}"));
                }
            }
            Err(e) => out.line(&format!("{indent}# annotations: {e}")),
        }
    }

    fn method_text(&self, out: &mut Out, method: &Member, annotations: u32) {
        let name = match self.method(method.id) {
            Ok(m) => format!("{}{}", self.name(m.name), self.proto_name(m.proto)),
            Err(_) => format!("method@{}", method.id),
        };
        let flags = spaced(access_flags(method.access, Holder::Method));
        out.line(&format!(
            ".method {flags}{name}  # {:#x}+{}",
            method.offset, method.len
        ));
        self.annotations_text(out, "    ", annotations);
        if method.code_off != 0 {
            let (code, read) = self.code_and_cost(method.code_off);
            out.spend(read);
            match code {
                Ok(code) => self.code_text(out, method, &code),
                Err(e) => out.line(&format!("    # code: {e}")),
            }
        }
        out.line(".end method");
    }

    fn code_text(&self, out: &mut Out, method: &Member, code: &Code<'_>) {
        out.line(&format!(
            "    .registers {}  # code at {:#x}+{}",
            code.registers, code.offset, code.len
        ));
        let mut debug = DebugInfo::default();
        if code.debug_info_off != 0 {
            let read = self.at(code.debug_info_off).and_then(|mut r| {
                let info = self.debug_info_at(&mut r, code, method.id, method.access & 8 != 0);
                out.spend(r.offset() - u64::from(code.debug_info_off));
                info
            });
            match read {
                Ok(info) => debug = info,
                Err(e) => out.line(&format!("    # debug information: {e}")),
            }
        }
        for (i, name) in debug.parameters.iter().enumerate() {
            if let Some(name) = name {
                out.line(&format!("    .param {i}, {}", self.quoted_string(*name)));
            }
        }
        let mut locals: Vec<_> = debug.locals.iter().filter(|l| l.start > 0).collect();
        locals.sort_by_key(|l| (l.start, l.register));
        let mut locals = locals.into_iter().peekable();
        let mut lines = debug.positions.iter().peekable();
        for insn in code.instructions() {
            if out.cut {
                return;
            }
            let insn = match insn {
                Ok(insn) => insn,
                Err(e) => {
                    out.line(&format!("    # {e}"));
                    break;
                }
            };
            while let Some(p) = lines.next_if(|p| p.address <= insn.address) {
                out.line(&format!("    .line {}", p.line));
            }
            while let Some(l) = locals.next_if(|l| l.start <= insn.address) {
                let name = l.name.map_or("null".into(), |n| self.quoted_string(n));
                let ty = l.ty.map_or("?".into(), |t| self.type_name(t));
                let reg = register(code, l.register);
                out.line(&format!("    .local {reg}, {name}:{ty}"));
            }
            out.line(&format!(
                "    {:06x} {:04x}: {}",
                insn.offset,
                insn.address,
                self.insn_text(code, &insn)
            ));
        }
        for t in &code.tries {
            let Some(handler) = code.handlers.get(t.handler) else {
                continue;
            };
            let range = format!("{{{:04x} .. {:04x}}}", t.start, t.end());
            for c in &handler.catches {
                if out.cut {
                    return;
                }
                let ty = self.type_name(c.ty);
                out.line(&format!("    .catch {ty} {range} {:04x}", c.address));
            }
            if let Some(address) = handler.catch_all {
                out.line(&format!("    .catchall {range} {address:04x}"));
            }
        }
    }
}

fn register(code: &Code<'_>, r: u16) -> String {
    match r.checked_sub(code.first_argument()) {
        Some(p) if r < code.registers => format!("p{p}"),
        _ => format!("v{r}"),
    }
}

fn spaced(mut flags: String) -> String {
    if !flags.is_empty() {
        flags.push(' ');
    }
    flags
}
