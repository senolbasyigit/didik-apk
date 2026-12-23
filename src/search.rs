//! Finding strings, methods, fields and types, and the code that uses them.

use crate::dex::{Budget, ClassDef, Dex, Index, Value, encode_mutf8};
use didik_core::Span;
use std::collections::HashMap;

/// What to look for and how much to keep.
#[derive(Debug, Clone, Copy)]
pub struct Query<'q> {
    /// The text. Any part of a string or name matches.
    pub text: &'q str,
    /// Treat ASCII letters of both cases as equal.
    pub ignore_case: bool,
    /// Matches kept.
    pub max_hits: usize,
    /// Uses kept for each match.
    pub max_uses: usize,
}

/// The kinds of things that can be found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum What {
    String,
    Type,
    Field,
    Method,
}

impl What {
    /// A label.
    pub fn label(self) -> &'static str {
        match self {
            What::String => "string",
            What::Type => "type",
            What::Field => "field",
            What::Method => "method",
        }
    }
}

/// Something that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// What it is.
    pub what: What,
    /// Index in its table.
    pub index: u32,
    /// The string as it is, or the full name of anything else, which is
    /// already safe to print.
    pub text: String,
    /// The string data, or the entry in the table of names.
    pub at: Span,
    /// Where it is used, in the order of the classes.
    pub uses: Vec<Use>,
    /// Number of uses, including those that were not kept.
    pub total_uses: u64,
}

/// A place that uses something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Use {
    /// The method whose code it is in, or the static field it initializes.
    pub by: String,
    /// The instruction, or `None` for the initial value of a field.
    pub address: Option<u32>,
    /// Mnemonic of the instruction, or `initial value`.
    pub how: &'static str,
    /// The instruction, or the class definition for initial values.
    pub at: Span,
}

/// The result of a search.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// Matches in table order.
    pub hits: Vec<Hit>,
    /// Matches that were not kept.
    pub more_hits: u64,
    /// What could not be searched.
    pub warnings: Vec<String>,
}

fn contains(haystack: &[u8], needle: &[u8], ignore_case: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    let mut windows = haystack.windows(needle.len());
    match ignore_case {
        true => windows.any(|w| w.eq_ignore_ascii_case(needle)),
        false => {
            let first = needle[0];
            windows.any(|w| w[0] == first && w == needle)
        }
    }
}

/// Characters of a class or member name that are compared.
const MAX_NAME: usize = 512;

/// Searches the strings of a DEX file. Names of classes and members are
/// strings too and can match.
pub fn strings(dex: &Dex<'_>, query: &Query<'_>) -> Found {
    let mut found = Found::default();
    let needle = encode_mutf8(query.text);
    let mut budget = Budget::for_len(dex.data().len());
    for index in 0..dex.strings.count {
        let Ok(s) = dex.string(index) else {
            continue;
        };
        let bytes = s.bytes();
        if !budget.spend(bytes.len() as u64) {
            let text = format!("strings overlap too much, searched the first {index}");
            found.warnings.push(text);
            break;
        }
        if contains(bytes, &needle, query.ignore_case) {
            let (text, at) = (|| s.prefix(4096), s.span());
            found.keep(query, What::String, index, at, text);
        }
    }
    found.uses(dex, query);
    found
}

/// Searches types, fields and methods by name. Both `com.example.Name.member`
/// and `Lcom/example/Name;->member` match.
pub fn names(dex: &Dex<'_>, query: &Query<'_>) -> Found {
    let mut found = Found::default();
    let part = |r: didik_core::Result<crate::dex::DexString<'_>>| {
        r.map_or(String::new(), |s| s.prefix(MAX_NAME))
    };
    let matches = |class: &str, member: &str| {
        let smali = format!("{class}->{member}");
        let java = format!("{}.{member}", crate::dex::to_java(class));
        [smali, java]
            .iter()
            .any(|n| contains(n.as_bytes(), query.text.as_bytes(), query.ignore_case))
    };
    let entry = |table: crate::dex::Table, index: u32, size: u32| Span {
        offset: u64::from(table.offset) + u64::from(index) * u64::from(size),
        len: size.into(),
    };
    for i in 0..dex.types.count {
        let name = part(dex.descriptor(i));
        let java = crate::dex::to_java(&name);
        if [&name, &java]
            .iter()
            .any(|n| contains(n.as_bytes(), query.text.as_bytes(), query.ignore_case))
        {
            let at = entry(dex.types, i, 4);
            found.keep(query, What::Type, i, at, || dex.type_name(i));
        }
    }
    for i in 0..dex.fields.count {
        let Ok(f) = dex.field(i) else { continue };
        if matches(&part(dex.descriptor(f.class)), &part(dex.string(f.name))) {
            let at = entry(dex.fields, i, 8);
            found.keep(query, What::Field, i, at, || dex.field_name(i));
        }
    }
    for i in 0..dex.methods.count {
        let Ok(m) = dex.method(i) else { continue };
        if matches(&part(dex.descriptor(m.class)), &part(dex.string(m.name))) {
            let at = entry(dex.methods, i, 8);
            found.keep(query, What::Method, i, at, || dex.method_name(i));
        }
    }
    found.uses(dex, query);
    found
}

impl Found {
    fn keep(
        &mut self,
        query: &Query<'_>,
        what: What,
        index: u32,
        at: Span,
        text: impl FnOnce() -> String,
    ) {
        if self.hits.len() >= query.max_hits {
            self.more_hits += 1;
            return;
        }
        self.hits.push(Hit {
            what,
            index,
            text: text(),
            at,
            uses: Vec::new(),
            total_uses: 0,
        });
    }

    /// Goes through all code once and assigns the uses.
    fn uses(&mut self, dex: &Dex<'_>, query: &Query<'_>) {
        if self.hits.is_empty() {
            return;
        }
        let known: HashMap<_, _> = self
            .hits
            .iter()
            .enumerate()
            .map(|(i, h)| ((h.what, h.index), i))
            .collect();
        let mut bodies = dex.bodies();
        let mut undecoded = 0u64;
        for body in &mut bodies {
            for insn in body.code.instructions() {
                let Ok(insn) = insn else {
                    undecoded += 1;
                    break;
                };
                let what = match insn.op.index {
                    Index::String => What::String,
                    Index::Type => What::Type,
                    Index::Field => What::Field,
                    Index::Method | Index::Polymorphic => What::Method,
                    _ => continue,
                };
                let Some(&hit) = insn.index.and_then(|i| known.get(&(what, i))) else {
                    continue;
                };
                self.hits[hit].add(query, || Use {
                    by: dex.method_name(body.method.id),
                    address: Some(insn.address),
                    how: insn.op.name,
                    at: insn.span(),
                });
            }
        }
        for e in &bodies.problems {
            self.warnings.push(e.to_string());
        }
        if bodies.more_problems > 0 {
            let text = format!("{} more unreadable methods", bodies.more_problems);
            self.warnings.push(text);
        }
        if undecoded > 0 {
            let text = format!("the code of {undecoded} methods could not be decoded to the end");
            self.warnings.push(text);
        }
        let mut budget = Budget::for_len(dex.data().len());
        for class in dex.class_defs().filter(|c| c.static_values_off != 0) {
            self.initial_values(dex, &class, query, &known, &mut budget);
            if budget.exhausted() {
                let text = "initial values overlap too much to read all of them";
                self.warnings.push(text.to_owned());
                break;
            }
        }
    }

    fn initial_values(
        &mut self,
        dex: &Dex<'_>,
        class: &ClassDef,
        query: &Query<'_>,
        known: &HashMap<(What, u32), usize>,
        budget: &mut Budget,
    ) {
        let (Ok(values), Ok(data)) = (dex.static_values(class), dex.class_data(class)) else {
            return;
        };
        let members = data.fields().count() + data.methods().count();
        budget.spend((values.len() + 3 * members) as u64 + 1);
        for (value, field) in values.iter().zip(&data.static_fields) {
            let key = match value {
                Value::String(i) => (What::String, *i),
                Value::Type(i) => (What::Type, *i),
                _ => continue,
            };
            let Some(&hit) = known.get(&key) else {
                continue;
            };
            self.hits[hit].add(query, || Use {
                by: dex.field_name(field.id),
                address: None,
                how: "initial value",
                at: class.span(),
            });
        }
    }
}

impl Hit {
    fn add(&mut self, query: &Query<'_>, by: impl FnOnce() -> Use) {
        self.total_uses += 1;
        if self.uses.len() < query.max_uses {
            self.uses.push(by());
        }
    }
}
