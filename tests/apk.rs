use didik_apk::apk::{Apk, Overview};
use didik_apk::manifest::{Manifest, Oddity, Reason};
use didik_apk::network::{self, Scope};
use didik_apk::res::{Table, Value, Xml};
use didik_apk::search::{self, Query};
use didik_apk::sign;
use didik_core::hash::hex;
use didik_core::mutate::storm;

const HARBOR: &[u8] = include_bytes!("data/harbor.apk");
const IDSIG: &[u8] = include_bytes!("data/harbor.apk.idsig");
const PLAIN: &[u8] = include_bytes!("data/table-plain.arsc");
const SPARSE: &[u8] = include_bytes!("data/table-sparse.arsc");
const COMPACT: &[u8] = include_bytes!("data/table-compact.arsc");

fn harbor() -> Overview {
    Apk::parse(HARBOR).unwrap().overview(Some(IDSIG))
}

fn file(name: &str) -> Vec<u8> {
    let mut warnings = Vec::new();
    let apk = Apk::parse(HARBOR).unwrap();
    apk.read(name, 1 << 20, &mut warnings).unwrap()
}

fn ids(o: &Overview) -> Vec<&str> {
    o.findings.iter().map(|f| f.id).collect()
}

/// Writes compiled XML. An attribute with an identifier belongs to the
/// `android` namespace.
struct Builder {
    strings: Vec<String>,
    ids: Vec<u32>,
    body: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Data<'s> {
    Text(&'s str),
    Int(u32),
    Bool(bool),
    Ref(u32),
}
use Data::{Bool, Int, Ref, Text};

type Attr<'s> = (u32, &'s str, Data<'s>);

const NAME: u32 = 0x0101_0003;
const EXPORTED: u32 = 0x0101_0010;
const TARGET: u32 = 0x0101_0270;
const ANDROID: &str = "http://schemas.android.com/apk/res/android";

fn put(out: &mut Vec<u8>, words: &[u32]) {
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
}

impl Builder {
    /// `attributes` names every attribute with an identifier. They have to
    /// come first in the string pool.
    fn new(attributes: &[(u32, &str)]) -> Self {
        Self {
            strings: attributes.iter().map(|a| a.1.to_owned()).collect(),
            ids: attributes.iter().map(|a| a.0).collect(),
            body: Vec::new(),
        }
    }

    fn string(&mut self, text: &str) -> u32 {
        let from = self.ids.len();
        let known = self.strings[from..].iter().position(|s| s == text);
        let index = known.map_or(self.strings.len(), |i| i + from);
        if known.is_none() {
            self.strings.push(text.to_owned());
        }
        index as u32
    }

    fn open(&mut self, name: &str, attributes: &[Attr<'_>]) -> &mut Self {
        let name = self.string(name);
        let mut list = Vec::new();
        for &(id, name, data) in attributes {
            let (ns, name) = match self.ids.iter().position(|&i| i == id) {
                Some(i) => (self.string(ANDROID), i as u32),
                None => (u32::MAX, self.string(name)),
            };
            let (raw, kind, value) = match data {
                Text(s) => {
                    let s = self.string(s);
                    (s, 3, s)
                }
                Int(n) => (u32::MAX, 0x10, n),
                Bool(b) => (u32::MAX, 0x12, if b { u32::MAX } else { 0 }),
                Ref(id) => (u32::MAX, 1, id),
            };
            put(&mut list, &[ns, name, raw, 8 | kind << 24, value]);
        }
        let size = 36 + list.len() as u32;
        put(&mut self.body, &[0x0010_0102, size, 1, u32::MAX]);
        put(&mut self.body, &[u32::MAX, name, 20 << 16 | 20]);
        put(&mut self.body, &[attributes.len() as u32, 0]);
        self.body.extend_from_slice(&list);
        self
    }

    fn close(&mut self, name: &str) -> &mut Self {
        let name = self.string(name);
        put(&mut self.body, &[0x0010_0103, 24, 1, u32::MAX]);
        put(&mut self.body, &[u32::MAX, name]);
        self
    }

    fn leaf(&mut self, name: &str, attributes: &[Attr<'_>]) -> &mut Self {
        self.open(name, attributes).close(name)
    }

    fn build(&self) -> Vec<u8> {
        let (mut offsets, mut data) = (Vec::new(), Vec::new());
        for s in &self.strings {
            put(&mut offsets, &[data.len() as u32]);
            data.extend_from_slice(&[s.len() as u8, s.len() as u8]);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        }
        data.resize(data.len().next_multiple_of(4), 0);
        let start = 28 + offsets.len() as u32;
        let count = self.strings.len() as u32;
        let mut out = Vec::new();
        put(&mut out, &[0x0008_0003, 0]);
        put(&mut out, &[0x001c_0001, start + data.len() as u32]);
        put(&mut out, &[count, 0, 1 << 8, start, 0]);
        out.extend(offsets);
        out.extend(data);
        put(&mut out, &[0x0008_0180, 8 + 4 * self.ids.len() as u32]);
        put(&mut out, &self.ids);
        out.extend_from_slice(&self.body);
        let size = out.len() as u32;
        out[4..8].copy_from_slice(&size.to_le_bytes());
        out
    }
}

/// One component of each kind, with and without filter, for a target.
fn defaults(target: u32) -> Manifest {
    let mut b = Builder::new(&[(NAME, "name"), (TARGET, "targetSdkVersion")]);
    b.open("manifest", &[(0, "package", Text("org.example.harbor"))]);
    b.leaf("uses-sdk", &[(TARGET, "", Int(target))]);
    b.open("application", &[]);
    for kind in ["activity", "service", "receiver", "provider"] {
        b.leaf(kind, &[(NAME, "", Text(".Plain"))]);
        b.open(kind, &[(NAME, "", Text("Filtered"))]);
        b.leaf("intent-filter", &[]).close(kind);
    }
    b.close("application").close("manifest");
    let data = b.build();
    let xml = Xml::parse(&data).unwrap();
    assert!(xml.problems.is_empty(), "{:?}", xml.problems);
    Manifest::read(&xml, None)
}

#[test]
fn components_without_exported_follow_the_platform_defaults() {
    for target in [16, 17, 30, 31] {
        let m = defaults(target);
        assert_eq!(m.components.len(), 8);
        for (i, c) in m.components.iter().enumerate() {
            let (expected, reason) = match (i / 2, i % 2) {
                (3, _) if target < 17 => (true, Reason::OldProvider),
                (3, _) => (false, Reason::NewProvider),
                (_, 1) => (true, Reason::HasFilter),
                _ => (false, Reason::NoFilter),
            };
            assert_eq!(c.exported.value, expected, "{target} {} {i}", c.name);
            assert_eq!(c.reason, reason);
        }
        assert_eq!(m.components[0].name, "org.example.harbor.Plain");
        assert_eq!(m.components[1].name, "org.example.harbor.Filtered");
        assert_eq!(m.cleartext.value, target < 28);
        assert!(m.allow_backup.value && !m.debuggable.value);
    }
}

#[test]
fn target_defaults_to_the_lowest_version() {
    let mut b = Builder::new(&[(0x0101_020c, "minSdkVersion")]);
    b.open("manifest", &[]);
    b.leaf("uses-sdk", &[(0x0101_020c, "", Int(19))]);
    b.close("manifest");
    let data = b.build();
    let m = Manifest::read(&Xml::parse(&data).unwrap(), None);
    assert_eq!((m.min_sdk, m.target_sdk), (19, 19));
    assert!(m.target_sdk_at.is_none());
}

#[test]
fn attributes_count_by_identifier_not_by_name() {
    // The first says "exported" but is `debuggable`; the second is an
    // android: attribute without identifier.
    let mut b = Builder::new(&[(0x0101_000f, "exported"), (NAME, "name"), (0, "debuggable")]);
    b.open("manifest", &[(0, "package", Text("a.b"))]);
    b.open("application", &[(0x0101_000f, "", Bool(true))]);
    b.leaf("activity", &[(NAME, "", Text(".A")), (0, "", Bool(true))]);
    b.close("application").close("manifest");
    let data = b.build();
    let m = Manifest::read(&Xml::parse(&data).unwrap(), None);
    assert!(m.debuggable.value);
    assert!(!m.components[0].exported.value);
    let other = m.oddities.iter().any(|o| {
        matches!(o, Oddity::OtherName { shown, real, .. }
            if shown == "exported" && *real == "debuggable")
    });
    assert!(other, "{:?}", m.oddities);
}

#[test]
fn unresolved_references_keep_the_default() {
    let mut b = Builder::new(&[(NAME, "name"), (EXPORTED, "exported")]);
    b.open("manifest", &[(0, "package", Text("a.b"))]);
    b.open("application", &[]);
    b.leaf(
        "service",
        &[(NAME, "", Text(".S")), (EXPORTED, "", Ref(0x7f01_0001))],
    );
    b.close("application").close("manifest");
    let data = b.build();
    let m = Manifest::read(&Xml::parse(&data).unwrap(), None);
    assert!(!m.components[0].exported.value);
    assert!(m.components[0].exported.at.is_some());
}

#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let mut b = Builder::new(&[(NAME, "name")]);
    for _ in 0..100_000 {
        b.open("a", &[]);
    }
    let data = b.build();
    let xml = Xml::parse(&data).unwrap();
    let (text, cut) = xml.to_text(None, false, 1 << 20);
    assert!(cut && text.len() < 3 << 20);
    Manifest::read(&xml, None);
    network::read(&xml, None, 30);
}

#[test]
fn harbor_manifest() {
    let o = harbor();
    assert!(o.warnings.is_empty(), "{:?}", o.warnings);
    let m = o.manifest.unwrap();
    assert_eq!(m.package.unwrap().value, "org.example.harbor");
    assert_eq!(m.label.unwrap().value, "Harbor");
    assert_eq!(m.version_name.unwrap().value, "1.4.2");
    assert_eq!(m.version_code.unwrap().value, 142);
    assert_eq!((m.min_sdk, m.target_sdk), (23, 30));
    assert_eq!(m.requested.len(), 5);
    assert_eq!(m.requested[2].max_sdk, Some(28));
    assert_eq!(m.defined[1].level, 0x12);
    let open: Vec<_> = m.components.iter().map(|c| c.is_open()).collect();
    assert_eq!(open, [true, true, false, false, true, true]);
    assert!(m.components[0].is_launcher());
    assert_eq!(m.components[4].exported.varies, [("v31".into(), false)]);
    let (links, more) = m.components[1].filters[0].links();
    let expected = [
        "https://harbor.example.org/berth/*",
        "https://www.harbor.example.org/berth/*",
    ];
    assert_eq!(
        (links.as_slice(), more),
        (&expected.map(String::from)[..], 0)
    );
    // Spans point at what they claim to describe.
    let data = file("AndroidManifest.xml");
    let at = m.target_sdk_at.unwrap().offset as usize;
    assert_eq!(data[at + 16..at + 20], 30u32.to_le_bytes());
}

#[test]
fn harbor_network_rules() {
    let (path, rules) = harbor().network.unwrap();
    assert_eq!(path, "res/xml/network.xml");
    let first = Scope::Domains(vec![
        ("buoys.example.org".into(), true),
        ("localhost".into(), false),
    ]);
    assert_eq!(rules[0].scope, first);
    assert!(rules[0].cleartext && !rules[1].cleartext);
    assert_eq!(rules[1].pins, 1);
    assert_eq!(rules[1].pins_expire.as_deref(), Some("2030-01-01"));
    let user = &rules[1].trust[1];
    assert!(user.source == "user" && user.override_pins);
}

#[test]
fn harbor_signatures() {
    let o = harbor();
    assert_eq!(o.signing.versions(), ["v1", "v2", "v3", "v4"]);
    let certificates = o.signing.certificates();
    assert_eq!(certificates.len(), 4);
    for (_, c, _) in &certificates {
        // As printed by `apksigner verify --print-certs`.
        let known = "678ea784a068ad95994b947b19077423b92b52765ef7c52864875e0fb99fe1fd";
        assert_eq!(hex(&c.sha256), known);
        assert_eq!(c.subject, "CN=Harbor, O=Example Shipping, C=TR");
        assert_eq!(c.subject, c.issuer);
    }
    assert_eq!(o.signing.v1[0].claims.as_deref(), Some("2, 3"));
}

#[test]
fn harbor_findings() {
    let expected = [
        "debuggable",
        "backup",
        "open-permission",
        "cleartext-domain",
        "user-certificates",
        "exported-varies",
        "exported",
        "exported",
        "exported",
        "weak-guard",
    ];
    assert_eq!(ids(&harbor()), expected);
}

#[test]
fn a_removed_signing_block_is_noticed() {
    // Renaming the parts leaves the archive intact but hides v2 and v3.
    let mut data = HARBOR.to_vec();
    for id in [0x7109_871a_u32, 0xf053_68c0] {
        let id = id.to_le_bytes();
        let at = data.windows(4).rposition(|w| w == id).unwrap();
        data[at] ^= 0xff;
    }
    let o = Apk::parse(&data).unwrap().overview(None);
    assert_eq!(o.signing.versions(), ["v1"]);
    let found = ids(&o);
    assert_eq!(
        found.iter().filter(|&&i| i == "signature-removed").count(),
        2
    );
    assert!(found.contains(&"v1-only"));
}

#[test]
fn resource_tables_in_every_encoding() {
    let parsed: Vec<_> = [PLAIN, SPARSE, COMPACT]
        .iter()
        .map(|data| {
            let table = Table::parse(data).unwrap();
            assert!(table.problems.is_empty(), "{:?}", table.problems);
            let mut out = Vec::new();
            for id in table.packages.iter().flat_map(|p| p.resource_ids()) {
                for (config, value, _) in table.resolve_all(id) {
                    let text = table.value_text(value);
                    out.push((table.name(id).unwrap(), config.to_string(), text));
                }
            }
            out
        })
        .collect();
    assert!(parsed[0].len() > 45);
    assert_eq!(parsed[0], parsed[1]);
    assert_eq!(parsed[0], parsed[2]);
    let has = |name: &str, config: &str, text: &str| {
        parsed[0]
            .iter()
            .any(|(n, c, t)| n.ends_with(name) && c == config && t.contains(text))
    };
    assert!(has("string/app_name", "tr", "Liman"));
    assert!(has("string/berth_31", "tr", "Otuz bir"));
    assert!(has("dimen/gap", "", "12.5dp"));
    assert!(has("fraction/share", "", "65%"));
}

#[test]
fn references_that_lead_in_circles_end() {
    // Turn @integer/berths into a reference to itself.
    let table = Table::parse(PLAIN).unwrap();
    let ids: Vec<_> = table
        .packages
        .iter()
        .flat_map(|p| p.resource_ids())
        .collect();
    let id = ids
        .into_iter()
        .find(|&i| table.name(i).unwrap().ends_with("integer/berths"))
        .unwrap();
    let (value, span) = table.resolve(id).unwrap();
    assert!(matches!(value, Value::Int(..)) || value.as_int() == Some(64));
    let mut data = PLAIN.to_vec();
    let range = span.offset as usize..(span.offset + span.len) as usize;
    let end = range.end;
    assert_eq!(data[end - 4..end], 64u32.to_le_bytes());
    data[end - 5] = 1;
    data[end - 4..end].copy_from_slice(&id.to_le_bytes());
    let table = Table::parse(&data).unwrap();
    let _ = table.resolve(id);
    let _ = table.resolve_all(id);
}

#[test]
fn strings_lead_to_the_code_that_uses_them() {
    let data = file("classes.dex");
    let dex = didik_apk::dex::Dex::parse(&data).unwrap();
    let query = |text, ignore_case| Query {
        text,
        ignore_case,
        max_hits: 10,
        max_uses: 10,
    };
    let found = search::strings(&dex, &query("sync http", false));
    assert_eq!(found.hits.len(), 1);
    let used = &found.hits[0].uses[0];
    assert!(used.by.contains("SyncService;->onStartCommand("));
    let at = used.at.offset as usize;
    assert_eq!(data[at], 0x1a);
    assert_eq!(
        u32::from(u16::from_le_bytes([data[at + 2], data[at + 3]])),
        found.hits[0].index
    );
    assert!(
        search::strings(&dex, &query("SYNC HTTP", false))
            .hits
            .is_empty()
    );
    assert_eq!(
        search::strings(&dex, &query("SYNC HTTP", true)).hits.len(),
        1
    );
    for name in ["Landroid/util/Log;->i", "android.util.Log.i"] {
        let found = search::names(&dex, &query(name, false));
        assert_eq!(found.hits.len(), 1, "{name}");
        assert_eq!(found.hits[0].total_uses, 2);
    }
    let few = Query {
        max_hits: 2,
        ..query("", false)
    };
    let found = search::strings(&dex, &few);
    assert_eq!(found.hits.len(), 2);
    assert_eq!(found.more_hits, u64::from(dex.strings.count) - 2);
}

#[test]
fn other_forms_of_apps_are_named() {
    for data in [&b""[..], b"PK", b"not an archive at all"] {
        assert!(Apk::parse(data).is_err());
    }
}

#[test]
fn damaged_archives() {
    let query = Query {
        text: "a",
        ignore_case: true,
        max_hits: 20,
        max_uses: 20,
    };
    storm(&[HARBOR], 1500, |data| {
        let Ok(apk) = Apk::parse(data) else { return };
        let mut warnings = Vec::new();
        let _ = apk.overview(Some(data));
        let _ = apk.xml_text("AndroidManifest.xml", true, 1 << 16, &mut warnings);
        for name in apk.dex_files() {
            let Some(data) = apk.read(&name, 1 << 20, &mut warnings) else {
                continue;
            };
            for dex in didik_apk::dex::Dex::parse_all(&data).unwrap_or_default() {
                search::strings(&dex, &query);
                search::names(&dex, &query);
            }
        }
    });
}

#[test]
fn damaged_code_is_searched() {
    let query = Query {
        text: "a",
        ignore_case: true,
        max_hits: 50,
        max_uses: 5,
    };
    storm(&[&file("classes.dex")], 1500, |data| {
        if let Ok(dex) = didik_apk::dex::Dex::parse(data) {
            search::strings(&dex, &query);
            search::names(&dex, &query);
        }
    });
}

#[test]
fn damaged_xml_and_tables() {
    let table = Table::parse(PLAIN).unwrap();
    let seeds = [file("AndroidManifest.xml"), file("res/xml/network.xml")];
    let seeds: Vec<&[u8]> = seeds.iter().map(Vec::as_slice).collect();
    storm(&seeds, 3000, |data| {
        if let Ok(xml) = Xml::parse(data) {
            let _ = xml.to_text(Some(&table), true, 1 << 16);
            Manifest::read(&xml, Some(&table));
            network::read(&xml, Some(&table), 27);
        }
    });
    storm(&[PLAIN, SPARSE, COMPACT], 1500, |data| {
        let Ok(table) = Table::parse(data) else {
            return;
        };
        for id in table
            .packages
            .iter()
            .flat_map(|p| p.resource_ids())
            .take(200)
        {
            let _ = (table.name(id), table.resolve(id));
            for (config, value, _) in table.resolve_all(id) {
                let _ = (config.to_string(), table.value_text(value));
            }
        }
    });
}

#[test]
fn damaged_signatures() {
    let apk = Apk::parse(HARBOR).unwrap();
    let parts = apk.zip.signing_block().unwrap().parts;
    let part = |id: u32| {
        let part = parts.iter().find(|p| p.0 == id).unwrap();
        apk.zip.bytes(part.1).unwrap()
    };
    let v1 = file("META-INF/HARBOR.EC");
    storm(
        &[part(0x7109_871a), part(0xf053_68c0), IDSIG, &v1],
        3000,
        |data| {
            let _ = sign::block(data, 0, false);
            let _ = sign::block(data, 0, true);
            let _ = sign::idsig(data);
            let _ = sign::pkcs7(data);
        },
    );
}

/// An archive with one stored file.
fn archive(name: &str, data: &[u8]) -> Vec<u8> {
    let (crc, size) = (didik_core::hash::crc32(data), data.len() as u32);
    let mut common = Vec::new();
    put(&mut common, &[0, 0, crc, size, size, name.len() as u32]);
    let mut out = b"PK\x03\x04\x14\0".to_vec();
    out.extend_from_slice(&common);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);
    let start = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02\x14\0\x14\0");
    out.extend_from_slice(&common);
    out.extend_from_slice(&[0; 14]);
    out.extend_from_slice(name.as_bytes());
    let size = out.len() as u32 - start;
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    put(&mut out, &[size, start]);
    out.extend_from_slice(&[0; 2]);
    out
}

#[test]
fn repeated_long_names_do_not_multiply_in_the_output() {
    const SCHEME: u32 = 0x0101_0027;
    const HOST: u32 = 0x0101_0028;
    let long = "x".repeat(120);
    let hosts: Vec<String> = (0..16).map(|i| format!("{i}{long}")).collect();
    let mut b = Builder::new(&[(NAME, "name"), (SCHEME, "scheme"), (HOST, "host")]);
    b.open("manifest", &[(0, "package", Text("a.b"))]);
    for _ in 0..5000 {
        b.leaf("uses-permission", &[(NAME, "", Text(&long))]);
    }
    b.open("application", &[]);
    b.open("activity", &[(NAME, "", Text(&long))]);
    for _ in 0..1000 {
        b.open("intent-filter", &[]);
        b.leaf("action", &[(NAME, "", Text("android.intent.action.VIEW"))]);
        let category = "android.intent.category.BROWSABLE";
        b.leaf("category", &[(NAME, "", Text(category))]);
        for h in &hosts {
            b.leaf("data", &[(SCHEME, "", Text(h)), (HOST, "", Text(h))]);
        }
        b.close("intent-filter");
    }
    b.close("activity").close("application").close("manifest");
    let data = archive("AndroidManifest.xml", &b.build());
    let path = concat!(env!("CARGO_TARGET_TMPDIR"), "/repeated.apk");
    std::fs::write(path, &data).unwrap();
    for option in ["--all", "--json", "--manifest"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_didik-apk"))
            .args([path, option])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{option}");
        assert!(
            out.stdout.len() < 32 << 20,
            "{option}: {}",
            out.stdout.len()
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(option == "--manifest" || text.contains("only the first 20000 elements"));
    }
}
