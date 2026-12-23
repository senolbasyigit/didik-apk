//! Text and JSON for the command line.

use didik_apk::apk::{Overview, Place, fingerprint};
use didik_apk::dex::{ClassDef, Dex, Holder, Member, access_flags, to_java};
use didik_apk::manifest::{Component, Filter, Manifest, Setting};
use didik_apk::network::Scope;
use didik_apk::permissions::explain;
use didik_apk::search::{Found, Query, What};
use didik_apk::sign::{Signer, algorithm_name};
use didik_core::hash::hex;
use didik_core::text::{safe, table};
use didik_core::{Json, Span};
use std::collections::HashSet;
use std::fmt::Write;

/// Search results of one DEX file.
pub type CodeHits = (String, Found);

pub fn json_header() -> Json {
    Json::object()
        .with("tool", "didik-apk")
        .with("version", env!("CARGO_PKG_VERSION"))
        .with("schema", 1u8)
}

fn place(file: &str, span: Span) -> Place {
    match file.is_empty() {
        true => Place::outer(span),
        false => Place::inside(file, span),
    }
}

fn place_json(p: &Place) -> Json {
    Json::object()
        .with("file", p.file.clone())
        .with("offset", p.span.offset)
        .with("length", p.span.len)
}

fn at(span: Span) -> String {
    format!("{:#x}+{}", span.offset, span.len)
}

fn indented(text: &str) -> String {
    let lines = text.lines().map(|l| format!("  {l}\n"));
    lines.collect()
}

/// Rows in one table, and characters in a cell. Crafted files can repeat one
/// long name many times, and aligning the columns multiplies that.
const MAX_ROWS: usize = 5000;
const MAX_CELL: usize = 200;

fn rows_text(header: &[&str], rows: &[Vec<String>]) -> String {
    let shown: Vec<Vec<String>> = rows
        .iter()
        .take(MAX_ROWS)
        .map(|r| r.iter().map(|c| shortened(c)).collect())
        .collect();
    let mut out = table(header, &shown);
    if rows.len() > MAX_ROWS {
        let _ = writeln!(out, "and {} more, see --json", rows.len() - MAX_ROWS);
    }
    out
}

fn shortened(cell: &str) -> String {
    match cell.char_indices().nth(MAX_CELL) {
        Some((end, _)) => format!("{}...", &cell[..end]),
        None => cell.to_owned(),
    }
}

/// Links in the JSON output, over all filters.
const MAX_LINKS: usize = 10_000;

fn short(permission: &str) -> &str {
    let short = permission.strip_prefix("android.permission.");
    short.unwrap_or(permission)
}

pub fn overview_text(o: &Overview, all: bool) -> String {
    let mut out = String::new();
    if let Some(m) = &o.manifest {
        app(&mut out, m);
        permissions(&mut out, m);
        components(&mut out, m, all);
        links(&mut out, m);
        network(&mut out, o);
    }
    code(&mut out, o);
    signing(&mut out, o);
    let _ = writeln!(out, "\nFindings: {}", o.findings.len());
    for f in &o.findings {
        let _ = writeln!(out, "  {}: {}", f.id, safe(&f.message));
        let places: Vec<_> = f.at.iter().map(ToString::to_string).collect();
        if !places.is_empty() {
            let _ = writeln!(out, "      {}", places.join(", "));
        }
    }
    if !o.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings: {}", o.warnings.len());
        for w in &o.warnings {
            let _ = writeln!(out, "  {}", safe(w));
        }
    }
    out
}

fn app(out: &mut String, m: &Manifest) {
    let mut rows = Vec::new();
    let mut row = |name: &str, value: String, span: Option<Span>| {
        let place = span.map_or("not set".into(), at);
        rows.push(vec![name.to_owned(), value, place]);
    };
    if let Some(v) = &m.package {
        row("Package", v.value.clone(), Some(v.at));
    }
    if let Some(v) = &m.split {
        row("Split", v.value.clone(), Some(v.at));
    }
    if let Some(v) = &m.label {
        row("Name", v.value.clone(), Some(v.at));
    }
    if let Some(v) = &m.version_name {
        row("Version", v.value.clone(), Some(v.at));
    }
    if let Some(v) = &m.version_code {
        row("Version code", v.value.to_string(), Some(v.at));
    }
    row("Lowest API level", m.min_sdk.to_string(), m.min_sdk_at);
    row(
        "Target API level",
        m.target_sdk.to_string(),
        m.target_sdk_at,
    );
    let onoff = |s: &Setting| {
        let mut text = if s.value { "yes" } else { "no" }.to_owned();
        for (when, value) in &s.varies {
            let when = if when.is_empty() { "default" } else { when };
            let _ = write!(text, ", {when}: {}", if *value { "yes" } else { "no" });
        }
        text
    };
    row("Debuggable", onoff(&m.debuggable), m.debuggable.at);
    row("In backups", onoff(&m.allow_backup), m.allow_backup.at);
    match &m.network_config {
        Some(config) => row(
            "Cleartext traffic",
            "see network rules".into(),
            Some(config.at),
        ),
        None => row("Cleartext traffic", onoff(&m.cleartext), m.cleartext.at),
    }
    out.push_str(&rows_text(&["AndroidManifest.xml", "", "WHERE"], &rows));
}

fn permissions(out: &mut String, m: &Manifest) {
    let _ = writeln!(out, "\nPermissions: {}", m.requested.len());
    let own: HashSet<&str> = m.defined.iter().map(|d| d.name.as_str()).collect();
    let rows: Vec<_> = m
        .requested
        .iter()
        .map(|p| {
            let known = explain(&p.name);
            let own = own.contains(p.name.as_str());
            let mut meaning = match known {
                Some(k) => k.meaning.to_owned(),
                None if own => "Defined by this app".to_owned(),
                None => String::new(),
            };
            if let Some(max) = p.max_sdk {
                let _ = write!(meaning, " (up to API level {max})");
            }
            if p.since_23 {
                meaning.push_str(" (from API level 23)");
            }
            vec![
                short(&p.name).to_owned(),
                known.map_or("-", |k| k.grant.label()).to_owned(),
                meaning,
                at(p.at),
            ]
        })
        .collect();
    if !rows.is_empty() {
        out.push_str(&indented(&rows_text(
            &["NAME", "GRANTED", "ALLOWS", "WHERE"],
            &rows,
        )));
    }
}

fn guard(c: &Component) -> String {
    let mut parts = Vec::new();
    match (&c.permission, &c.read_permission, &c.write_permission) {
        (None, None, None) => {}
        (_, Some(r), Some(w)) if r != w => {
            parts.push(format!("read {}, write {}", short(r), short(w)));
        }
        (_, Some(r), None) => parts.push(format!("read {}", short(r))),
        (None, None, Some(w)) => parts.push(format!("write {}", short(w))),
        (Some(p), ..) | (None, Some(p), _) => parts.push(short(p).to_owned()),
    }
    if parts.is_empty() {
        parts.push("-".into());
    }
    if c.grants_uri {
        parts.push("can grant single items".into());
    }
    parts.join("; ")
}

fn components(out: &mut String, m: &Manifest, all: bool) {
    let total = m.components.len();
    let open = m.components.iter().filter(|c| c.exported.value).count();
    let _ = writeln!(out, "\nOpen to other apps: {open} of {total} components");
    let rows: Vec<_> = m
        .components
        .iter()
        .filter(|c| all || c.exported.value)
        .map(|c| {
            let mut why = c.reason.text().to_owned();
            if c.is_launcher() {
                why.push_str("; app launcher");
            }
            if !c.enabled {
                why.push_str("; switched off");
            }
            let mut row = vec![c.kind.label().to_owned(), c.name.clone(), guard(c), why];
            if all {
                row.insert(2, if c.exported.value { "yes" } else { "no" }.to_owned());
            }
            row.push(at(c.exported.at.unwrap_or(c.at)));
            row
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    let header: &[&str] = match all {
        true => &["KIND", "NAME", "OPEN", "PERMISSION NEEDED", "WHY", "WHERE"],
        false => &["KIND", "NAME", "PERMISSION NEEDED", "WHY", "WHERE"],
    };
    out.push_str(&indented(&rows_text(header, &rows)));
}

fn browsable(m: &Manifest) -> impl Iterator<Item = (&Component, &Filter)> {
    let filters = m
        .components
        .iter()
        .flat_map(|c| c.filters.iter().map(move |f| (c, f)));
    filters.filter(|(_, f)| f.is_browsable())
}

fn links(out: &mut String, m: &Manifest) {
    let mut rows = Vec::new();
    let mut omitted = 0;
    for (c, f) in browsable(m) {
        let (links, more) = f.links();
        omitted += more;
        if rows.len() >= MAX_ROWS {
            omitted += links.len();
            continue;
        }
        for link in links {
            let verify = if f.auto_verify { "autoVerify" } else { "-" };
            rows.push(vec![link, verify.to_owned(), c.name.clone(), at(f.at)]);
        }
    }
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nLinks from a browser: {}", rows.len() + omitted);
    out.push_str(&indented(&rows_text(
        &["LINK", "VERIFIED", "OPENS", "WHERE"],
        &rows,
    )));
    if omitted > 0 {
        let _ = writeln!(out, "  and {omitted} more combinations");
    }
}

fn hosts(scope: &Scope) -> String {
    match scope {
        Scope::Base => "all other hosts".into(),
        Scope::Debug => "when debuggable".into(),
        Scope::Domains(list) => {
            let names = list.iter().map(|(n, below)| match below {
                true => format!("{n} and below"),
                false => n.clone(),
            });
            names.collect::<Vec<_>>().join(", ")
        }
    }
}

fn network(out: &mut String, o: &Overview) {
    let Some((file, rules)) = &o.network else {
        return;
    };
    let _ = writeln!(out, "\nNetwork rules: {}", safe(file));
    let rows: Vec<_> = rules
        .iter()
        .map(|r| {
            let trust: Vec<_> = r.trust.iter().map(|a| a.source.as_str()).collect();
            let pins = match &r.pins_expire {
                Some(day) => format!("{} until {day}", r.pins),
                None => r.pins.to_string(),
            };
            vec![
                hosts(&r.scope),
                if r.cleartext { "yes" } else { "no" }.to_owned(),
                if trust.is_empty() {
                    "default".into()
                } else {
                    trust.join(", ")
                },
                pins,
                at(r.at),
            ]
        })
        .collect();
    let header = ["HOSTS", "CLEARTEXT", "TRUSTS", "PINS", "WHERE"];
    out.push_str(&indented(&rows_text(&header, &rows)));
}

fn code(out: &mut String, o: &Overview) {
    if !o.dex.is_empty() {
        let _ = writeln!(out, "\nCode:");
        let rows: Vec<_> = o
            .dex
            .iter()
            .map(|d| {
                vec![
                    d.file.clone(),
                    format!("{:03}", d.version),
                    d.classes.to_string(),
                    d.methods.to_string(),
                    d.strings.to_string(),
                    at(d.at),
                ]
            })
            .collect();
        let header = [
            "FILE",
            "VERSION",
            "CLASSES",
            "METHODS USED",
            "STRINGS",
            "DATA",
        ];
        out.push_str(&indented(&rows_text(&header, &rows)));
    }
    if o.libraries.is_empty() {
        return;
    }
    let mut abis: Vec<&str> = o.libraries.iter().map(|l| l.abi.as_str()).collect();
    abis.sort_unstable();
    abis.dedup();
    let _ = writeln!(out, "\nNative libraries:");
    for abi in abis {
        let own: Vec<_> = o.libraries.iter().filter(|l| l.abi == abi).collect();
        let size = own.iter().fold(0u64, |n, l| n.saturating_add(l.size));
        let _ = writeln!(
            out,
            "  {}: {} {}, {size} bytes",
            safe(abi),
            own.len(),
            if own.len() == 1 { "file" } else { "files" }
        );
        let rows: Vec<_> = own
            .iter()
            .map(|l| {
                let how = if l.compressed { "compressed" } else { "stored" };
                let data = l.at.map_or("-".into(), at);
                vec![l.name.clone(), l.size.to_string(), how.to_owned(), data]
            })
            .collect();
        out.push_str(&indented(&indented(&rows_text(
            &["NAME", "SIZE", "", "DATA"],
            &rows,
        ))));
    }
}

fn signing(out: &mut String, o: &Overview) {
    let versions = o.signing.versions();
    let versions = match versions.is_empty() {
        true => "none".to_owned(),
        false => versions.join(", "),
    };
    let _ = writeln!(out, "\nSignatures (found, not validated): {versions}");
    for (version, c, place) in o.signing.certificates() {
        let _ = writeln!(out, "  {version}  {}", safe(&c.subject));
        let _ = writeln!(out, "      SHA-256 {}  {place}", hex(&c.sha256));
    }
}

fn setting_json(s: &Setting) -> Json {
    let mut varies = Json::object();
    for (when, value) in &s.varies {
        varies = varies.with(when, *value);
    }
    Json::object()
        .with("value", s.value)
        .with("set", s.at.is_some())
        .with("varies", varies)
        .with("at", s.at.map(|a| place_json(&Place::manifest(a))))
}

fn manifest_json(m: &Manifest) -> Json {
    let spot = |span: Span| place_json(&Place::manifest(span));
    let text = |f: &Option<didik_apk::manifest::Fact<String>>| {
        f.as_ref().map(|f| {
            Json::object()
                .with("value", f.value.as_str())
                .with("at", spot(f.at))
        })
    };
    let sdk =
        |value: i64, at: Option<Span>| Json::object().with("value", value).with("at", at.map(spot));
    let code = m.version_code.as_ref();
    let requested = m.requested.iter().map(|p| {
        let known = explain(&p.name);
        Json::object()
            .with("name", p.name.as_str())
            .with("granted", known.map(|k| k.grant.label()))
            .with("allows", known.map(|k| k.meaning))
            .with("max_sdk", p.max_sdk)
            .with("since_sdk_23", p.since_23)
            .with("at", spot(p.at))
    });
    let defined = m.defined.iter().map(|p| {
        Json::object()
            .with("name", p.name.as_str())
            .with("protection_level", p.level)
            .with("at", spot(p.at))
    });
    let mut links_left = MAX_LINKS;
    let components = m.components.iter().map(|c| {
        let filters = c.filters.iter().map(|f| {
            let (mut links, mut more) = f.links();
            more += links.len().saturating_sub(links_left);
            links.truncate(links_left);
            links_left -= links.len();
            Json::object()
                .with("actions", f.actions.clone())
                .with("categories", f.categories.clone())
                .with("types", f.types.clone())
                .with("browsable", f.is_browsable())
                .with("auto_verify", f.auto_verify)
                .with("links", links)
                .with("links_omitted", more)
                .with("uri_groups", f.has_uri_groups)
                .with("at", spot(f.at))
        });
        Json::object()
            .with("kind", c.kind.label())
            .with("name", c.name.as_str())
            .with("exported", setting_json(&c.exported))
            .with("reason", c.reason.text())
            .with("launcher", c.is_launcher())
            .with("enabled", c.enabled)
            .with("permission", c.permission.clone())
            .with("read_permission", c.read_permission.clone())
            .with("write_permission", c.write_permission.clone())
            .with("grants_uri_permissions", c.grants_uri)
            .with("authorities", c.authorities.clone())
            .with("target_activity", c.target.clone())
            .with("process", c.process.clone())
            .with("filters", filters.collect::<Json>())
            .with("at", spot(c.at))
    });
    Json::object()
        .with("package", text(&m.package))
        .with("split", text(&m.split))
        .with("label", text(&m.label))
        .with("version_name", text(&m.version_name))
        .with(
            "version_code",
            code.map(|f| Json::object().with("value", f.value).with("at", spot(f.at))),
        )
        .with("min_sdk", sdk(m.min_sdk, m.min_sdk_at))
        .with("target_sdk", sdk(m.target_sdk, m.target_sdk_at))
        .with("shared_user", text(&m.shared_user))
        .with("debuggable", setting_json(&m.debuggable))
        .with("test_only", setting_json(&m.test_only))
        .with("allow_backup", setting_json(&m.allow_backup))
        .with("cleartext_traffic", setting_json(&m.cleartext))
        .with("permissions", requested.collect::<Json>())
        .with("defined_permissions", defined.collect::<Json>())
        .with("components", components.collect::<Json>())
}

fn signers_json(signers: &[Signer], file: &str) -> Json {
    let one = |s: &Signer| {
        let certificates = s.certificates.iter().map(|c| certificate_json(c, file));
        let algorithms = s.algorithms.iter().map(|&a| algorithm_name(a));
        Json::object()
            .with("certificates", certificates.collect::<Json>())
            .with("algorithms", algorithms.collect::<Json>())
            .with("min_sdk", s.sdk.map(|s| s.0))
            .with("max_sdk", s.sdk.map(|s| s.1))
            .with("rotation_history", s.history)
            .with("at", place_json(&place(file, s.at)))
    };
    signers.iter().map(one).collect()
}

fn certificate_json(c: &didik_apk::sign::Certificate, file: &str) -> Json {
    Json::object()
        .with("sha256", hex(&c.sha256))
        .with("subject", c.subject.as_str())
        .with("issuer", c.issuer.as_str())
        .with("not_before", c.not_before.as_str())
        .with("not_after", c.not_after.as_str())
        .with("at", place_json(&place(file, c.at)))
}

fn part_name(id: u32) -> Option<&'static str> {
    match id {
        0x70e1_c89f => Some("signature scheme v3.2"),
        id => didik_zip::apk::part_name(id),
    }
}

pub fn overview_json(o: &Overview, data: &[u8]) -> Json {
    let network = o.network.as_ref().map(|(file, rules)| {
        let rules = rules.iter().map(|r| {
            let trust = r.trust.iter().map(|a| {
                Json::object()
                    .with("source", a.source.as_str())
                    .with("override_pins", a.override_pins)
                    .with("at", place_json(&Place::inside(file, a.at)))
            });
            let domains = match &r.scope {
                Scope::Domains(list) => list
                    .iter()
                    .map(|(n, below)| {
                        Json::object()
                            .with("name", n.as_str())
                            .with("subdomains", *below)
                    })
                    .collect(),
                _ => Json::Null,
            };
            Json::object()
                .with(
                    "scope",
                    match r.scope {
                        Scope::Base => "base",
                        Scope::Debug => "debug",
                        Scope::Domains(_) => "domains",
                    },
                )
                .with("domains", domains)
                .with("cleartext", r.cleartext)
                .with("trust", trust.collect::<Json>())
                .with("pins", r.pins)
                .with("pins_expire", r.pins_expire.clone())
                .with("at", place_json(&Place::inside(file, r.at)))
        });
        Json::object()
            .with("file", file.as_str())
            .with("rules", rules.collect::<Json>())
    });
    let dex = o.dex.iter().map(|d| {
        Json::object()
            .with("file", d.file.as_str())
            .with("offset", d.offset)
            .with("dex_version", d.version)
            .with("classes", d.classes)
            .with("methods", d.methods)
            .with("fields", d.fields)
            .with("strings", d.strings)
            .with("checksum_ok", d.checksum_ok)
            .with("signature_ok", d.signature_ok)
            .with("at", place_json(&Place::outer(d.at)))
    });
    let loose = o.loose_dex.iter().map(|(name, at)| {
        Json::object()
            .with("file", name.as_str())
            .with("at", at.map(|a| place_json(&Place::outer(a))))
    });
    let libraries = o.libraries.iter().map(|l| {
        Json::object()
            .with("abi", l.abi.as_str())
            .with("name", l.name.as_str())
            .with("size", l.size)
            .with("compressed", l.compressed)
            .with("at", l.at.map(|a| place_json(&Place::outer(a))))
    });
    let s = &o.signing;
    let v1 = s.v1.iter().map(|j| {
        let certificates = j.certificates.iter().map(|c| certificate_json(c, &j.file));
        Json::object()
            .with("file", j.file.as_str())
            .with("claims", j.claims.clone())
            .with("certificates", certificates.collect::<Json>())
    });
    let parts = s.parts.iter().map(|&(id, span)| {
        Json::object()
            .with("id", format!("{id:#010x}"))
            .with("name", part_name(id))
            .with("at", place_json(&Place::outer(span)))
    });
    let signing = Json::object()
        .with("validated", false)
        .with("versions", s.versions())
        .with("v1", v1.collect::<Json>())
        .with("v2", signers_json(&s.v2, ""))
        .with("v3", signers_json(&s.v3, ""))
        .with("v3.1", signers_json(&s.v31, ""))
        .with("v3.2", signers_json(&s.v32, ""))
        .with("v4", signers_json(s.v4.as_slice(), ".idsig"))
        .with("block_parts", parts.collect::<Json>());
    let findings = o.findings.iter().map(|f| {
        Json::object()
            .with("id", f.id)
            .with("message", f.message.as_str())
            .with("at", f.at.iter().map(place_json).collect::<Json>())
    });
    json_header()
        .with("size", data.len())
        .with("sha256", fingerprint(data))
        .with("manifest", o.manifest.as_ref().map(manifest_json))
        .with("network_rules", network)
        .with("dex", dex.collect::<Json>())
        .with("other_dex", loose.collect::<Json>())
        .with("libraries", libraries.collect::<Json>())
        .with("signing", signing)
        .with("findings", findings.collect::<Json>())
        .with("warnings", o.warnings.clone())
}

pub fn classes_text(file: &str, dex: &Dex<'_>) -> String {
    let mut out = String::new();
    for c in dex.class_defs() {
        let flags = access_flags(c.access, Holder::Class);
        let space = if flags.is_empty() { "" } else { " " };
        let name = to_java(&dex.type_name(c.ty));
        let place = safe(&place(file, c.span()).to_string());
        let _ = writeln!(out, "{place}  {flags}{space}{name}");
    }
    out
}

pub fn class_json(file: &str, dex: &Dex<'_>, c: &ClassDef) -> Json {
    Json::object()
        .with("name", to_java(&dex.type_name(c.ty)))
        .with("access", access_flags(c.access, Holder::Class))
        .with(
            "superclass",
            c.superclass.map(|s| to_java(&dex.type_name(s))),
        )
        .with("source_file", c.source_file.map(|s| dex.name(s)))
        .with("at", place_json(&place(file, c.span())))
}

pub fn class_members_json(file: &str, dex: &Dex<'_>, c: &ClassDef) -> Json {
    let spot = |span| place_json(&place(file, span));
    let data = dex.class_data(c).unwrap_or_default();
    let interfaces = dex.type_list(c.interfaces_off).unwrap_or_default();
    let interfaces = interfaces.iter().map(|&t| to_java(&dex.type_name(t)));
    let fields = data.fields().map(|f: &Member| {
        Json::object()
            .with("name", dex.field_name(f.id))
            .with("access", access_flags(f.access, Holder::Field))
            .with("at", spot(f.span()))
    });
    let methods = data.methods().map(|m| {
        let code = dex.code(m).ok().flatten();
        Json::object()
            .with("name", dex.method_name(m.id))
            .with("access", access_flags(m.access, Holder::Method))
            .with("at", spot(m.span()))
            .with("code", code.map(|c| spot(c.span())))
    });
    json_header()
        .with("class", class_json(file, dex, c))
        .with("interfaces", interfaces.collect::<Json>())
        .with("fields", fields.collect::<Json>())
        .with("methods", methods.collect::<Json>())
}

fn hit_text(what: What, text: &str) -> String {
    match what {
        What::String => format!("\"{}\"", safe(text)),
        // Names were made safe when they were put together.
        _ => text.to_owned(),
    }
}

pub fn hits_text(all: &[CodeHits]) -> String {
    let mut out = String::new();
    let mut more = 0;
    for (file, found) in all {
        more += found.more_hits;
        for h in &found.hits {
            let at = safe(&place(file, h.at).to_string());
            let _ = writeln!(
                out,
                "{at}  {} {}",
                h.what.label(),
                hit_text(h.what, &h.text)
            );
            for u in &h.uses {
                let at = safe(&place(file, u.at).to_string());
                let _ = match u.address {
                    Some(a) => writeln!(out, "    {at}  {}  at {a:04x}, {}", u.by, u.how),
                    None => writeln!(out, "    {at}  {}  {}", u.by, u.how),
                };
            }
            let hidden = h.total_uses - h.uses.len() as u64;
            if hidden > 0 {
                let _ = writeln!(out, "    and {hidden} more uses");
            } else if h.uses.is_empty() {
                out.push_str("    not used by any instruction\n");
            }
        }
    }
    let hits: usize = all.iter().map(|(_, f)| f.hits.len()).sum();
    let _ = writeln!(
        out,
        "{hits} {}",
        if hits == 1 { "match" } else { "matches" }
    );
    if more > 0 {
        let _ = writeln!(out, "{more} more matches not shown, see --limit");
    }
    out
}

pub fn hits_json(all: &[CodeHits], query: &Query<'_>, warnings: Vec<String>) -> Json {
    let mut list = Vec::new();
    let mut more = 0;
    for (file, found) in all {
        more += found.more_hits;
        for h in &found.hits {
            let uses = h.uses.iter().map(|u| {
                Json::object()
                    .with("by", u.by.as_str())
                    .with("address", u.address)
                    .with("how", u.how)
                    .with("at", place_json(&place(file, u.at)))
            });
            list.push(
                Json::object()
                    .with("kind", h.what.label())
                    .with("text", h.text.as_str())
                    .with("at", place_json(&place(file, h.at)))
                    .with("uses", uses.collect::<Json>())
                    .with("total_uses", h.total_uses),
            );
        }
    }
    json_header()
        .with("query", query.text)
        .with("matches", Json::Array(list))
        .with("more_matches", more)
        .with("warnings", warnings)
}
