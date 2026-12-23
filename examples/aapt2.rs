//! Prints compiled resources in the layout of `aapt2 dump`, to compare the two:
//!
//! ```text
//! aapt2 dump xmltree --file AndroidManifest.xml app.apk > a
//! cargo run --release --example aapt2 xmltree app.apk AndroidManifest.xml > b
//!
//! aapt2 dump resources app.apk > a
//! cargo run --release --example aapt2 resources app.apk > b
//! ```
//!
//! Attribute definitions are shown without their type and items.

use didik_apk::res::{Content, Node, Table, Value, Xml};
use didik_zip::Archive;
use std::fmt::Write as _;
use std::io::Write as _;

const LIMIT: usize = 256 << 20;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let text = match args[..] {
        ["xmltree", apk, file] => xmltree(&member(apk, file)),
        ["resources", apk] => resources(&member(apk, "resources.arsc")),
        _ => panic!("usage: aapt2 xmltree APK FILE | aapt2 resources APK"),
    };
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).expect("output");
}

fn member(apk: &str, name: &str) -> Vec<u8> {
    let data = std::fs::read(apk).expect("readable file");
    let zip = Archive::parse(&data).expect("an archive");
    let entry = zip.by_name(name).next().expect("no such entry");
    zip.read(entry, LIMIT).expect("readable entry")
}

fn number(v: Value) -> Option<String> {
    Some(match v {
        Value::Hex(v) => format!("{v:#010x}"),
        Value::Dimension(_) | Value::Fraction(_) => {
            let text = v.plain_text()?;
            let digits = text.trim_end_matches(|c: char| !c.is_ascii_digit());
            let value: f64 = digits.parse().ok()?;
            format!("{value:.6}{}", &text[digits.len()..])
        }
        Value::Float(v) => format!("{v:.6}").trim_end_matches('0').to_owned(),
        // aapt2 writes all colors with eight digits.
        Value::Color(_, v) => format!("#{v:08x}"),
        _ => return v.plain_text(),
    })
}

fn xmltree(data: &[u8]) -> String {
    let xml = Xml::parse(data).expect("compiled XML");
    for problem in &xml.problems {
        eprintln!("{problem}");
    }
    let mut out = String::new();
    // Every declared namespace indents what follows, as in aapt2.
    let mut spaces = 0;
    for node in &xml.nodes {
        let e = match node {
            Node::Element(e) => e,
            Node::Text { data, depth, .. } => {
                let pad = " ".repeat(2 * (spaces + depth) + 2 * depth);
                let _ = writeln!(out, "{pad}T: '{}'", xml.string(*data));
                continue;
            }
        };
        let mut pad = " ".repeat(4 * e.depth + 2 * spaces);
        for &(prefix, uri) in &e.namespaces {
            let prefix = prefix.map(|p| xml.string(p)).unwrap_or_default();
            let uri = xml.string(uri);
            let _ = writeln!(out, "{pad}N: {prefix}={uri} (line={})", e.line);
            spaces += 1;
            pad.push_str("  ");
        }
        let name = |ns: Option<u32>, name: u32| match ns {
            Some(ns) => format!("{}:{}", xml.string(ns), xml.string(name)),
            None => xml.string(name),
        };
        let _ = writeln!(out, "{pad}E: {} (line={})", name(e.ns, e.name), e.line);
        for a in &e.attributes {
            let _ = write!(out, "{pad}  A: {}", name(a.ns, a.name));
            if a.id != 0 {
                let _ = write!(out, "({:#010x})", a.id);
            }
            let text = match a.value {
                Value::String(s) => format!("\"{}\"", xml.string(s)),
                Value::Reference(id) => format!("@{id:#010x}"),
                Value::Attribute(id) => format!("?{id:#010x}"),
                v => number(v).expect("a plain value"),
            };
            let _ = write!(out, "={text}");
            if let Some(raw) = a.raw.filter(|r| !xml.is(*r, "")) {
                let _ = write!(out, " (Raw: \"{}\")", xml.string(raw));
            }
            out.push('\n');
        }
    }
    out
}

fn resources(data: &[u8]) -> String {
    let table = Table::parse(data).expect("a resource table");
    for problem in &table.problems {
        eprintln!("{problem}");
    }
    let mut out = String::from("Binary APK\n");
    let reference = |sign: char, id: u32| match table.name(id) {
        _ if id == 0 => "@null".to_owned(),
        Some(name) => format!("{sign}{name}"),
        None => format!("{sign}{id:#010x}"),
    };
    let text = |v: Value| match v {
        Value::String(i) => format!("\"{}\"", table.string(i).unwrap_or_default()),
        Value::Reference(id) => reference('@', id),
        Value::Attribute(id) => reference('?', id),
        v => number(v).expect("a plain value"),
    };
    for package in &table.packages {
        let _ = writeln!(out, "Package name={} id={:02x}", package.name, package.id);
        for id in package.resource_ids() {
            let name = table.name(id).expect("a name");
            let _ = writeln!(out, "    resource {id:#010x} {name}");
            for r in table.values(id) {
                let _ = write!(out, "      ({}) ", r.config);
                match r.content {
                    Content::Value(v) => {
                        let _ = writeln!(out, "{}", text(v));
                    }
                    Content::Map { parent, items } => {
                        let _ = writeln!(out, "map size={} parent={parent:#010x}", items.len());
                        for (key, value) in items {
                            let _ = writeln!(out, "        {key:#010x}={}", text(value));
                        }
                    }
                }
            }
        }
    }
    out
}
