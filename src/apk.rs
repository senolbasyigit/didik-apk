//! An APK as a whole: which files it has and what they say together.

use crate::dex::Dex;
use crate::findings::{Finding, findings};
use crate::manifest::Manifest;
use crate::network::{self, Rule};
use crate::res::{Table, Value, Xml};
use crate::sign::{self, Certificate, Signer};
use didik_core::text::safe;
use didik_core::{Error, Result, Span, hash};
use didik_zip::{Archive, Entry};
use std::fmt;

/// Most bytes unpacked from one entry.
pub const MAX_FILE: usize = 256 << 20;
/// Most bytes of a manifest or another compiled XML file.
const MAX_XML: usize = 32 << 20;
/// DEX files that are looked at.
const MAX_DEX: usize = 500;
/// Native libraries that are listed.
const MAX_LIBRARIES: usize = 10_000;

// Parts of the signing block.
const V2: u32 = 0x7109_871a;
const V3: u32 = 0xf053_68c0;
const V31: u32 = 0x1b93_ad61;
const V32: u32 = 0x70e1_c89f;

const MANIFEST: &str = "AndroidManifest.xml";
const RESOURCES: &str = "resources.arsc";

/// Where something is: a file inside the APK, or the APK itself, and the
/// bytes in it. Offsets inside a file count from its unpacked contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Name of the file in the APK. `None` for the APK itself.
    pub file: Option<String>,
    /// The bytes.
    pub span: Span,
}

impl Place {
    /// A place in a file of the APK.
    pub fn inside(file: &str, span: Span) -> Self {
        Self {
            file: Some(file.to_owned()),
            span,
        }
    }
    /// A place in the APK itself.
    pub fn outer(span: Span) -> Self {
        Self { file: None, span }
    }
    /// A place in the manifest.
    pub fn manifest(span: Span) -> Self {
        Self::inside(MANIFEST, span)
    }
}

/// `classes.dex:0x1a4+16`, or `0x1a4+16` for the APK itself.
impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{}:", safe(file))?;
        }
        write!(f, "{:#x}+{}", self.span.offset, self.span.len)
    }
}

/// Numbers about a DEX file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexSummary {
    /// File name in the APK.
    pub file: String,
    /// The compressed or stored data in the APK.
    pub at: Span,
    /// Where the logical file starts. Always 0 before version 41.
    pub offset: u64,
    /// Format version.
    pub version: u16,
    /// Classes defined.
    pub classes: u32,
    /// Methods referenced, defined or not.
    pub methods: u32,
    /// Fields referenced, defined or not.
    pub fields: u32,
    /// Strings.
    pub strings: u32,
    /// Whether the checksum in the header is right.
    pub checksum_ok: bool,
    /// Whether the SHA-1 in the header is right.
    pub signature_ok: bool,
}

/// A native library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    /// The folder below `lib`, for example `arm64-v8a`.
    pub abi: String,
    /// File name.
    pub name: String,
    /// Unpacked size.
    pub size: u64,
    /// Stored compressed, so it has to be unpacked at installation.
    pub compressed: bool,
    /// The data in the APK.
    pub at: Option<Span>,
}

/// A version 1 signature: one signature file in `META-INF`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JarSigner {
    /// Name of the file with the certificates.
    pub file: String,
    /// Certificates of the signers. Offsets are inside that file. Empty when
    /// it could not be read.
    pub certificates: Vec<Certificate>,
    /// Other signature versions that the signer says are present, such as
    /// `2, 3`. Removing those is then visible to Android 7 and later.
    pub claims: Option<String>,
}

/// All signatures. They are read, not validated: a valid looking entry here
/// does not mean that Android would accept the APK.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signing {
    /// Version 1, the JAR signature.
    pub v1: Vec<JarSigner>,
    /// Version 2.
    pub v2: Vec<Signer>,
    /// Version 3.
    pub v3: Vec<Signer>,
    /// Version 3.1.
    pub v31: Vec<Signer>,
    /// Version 3.2.
    pub v32: Vec<Signer>,
    /// Version 4, from the separate `.idsig` file.
    pub v4: Option<Signer>,
    /// Identifiers and places of all parts of the signing block.
    pub parts: Vec<(u32, Span)>,
}

impl Signing {
    /// Names of the versions that are present, readable or not.
    pub fn versions(&self) -> Vec<&'static str> {
        let part = |id: u32| self.parts.iter().any(|p| p.0 == id);
        [
            (!self.v1.is_empty(), "v1"),
            (part(V2), "v2"),
            (part(V3), "v3"),
            (part(V31), "v3.1"),
            (part(V32), "v3.2"),
            (self.v4.is_some(), "v4"),
        ]
        .into_iter()
        .filter_map(|(present, name)| present.then_some(name))
        .collect()
    }

    /// Every signer certificate with its scheme and place, best scheme first.
    pub fn certificates(&self) -> Vec<(&'static str, &Certificate, Place)> {
        let mut out = Vec::new();
        for (name, signers) in [
            ("v3.2", &self.v32),
            ("v3.1", &self.v31),
            ("v3", &self.v3),
            ("v2", &self.v2),
        ] {
            for c in signers.iter().filter_map(|s| s.certificates.first()) {
                out.push((name, c, Place::outer(c.at)));
            }
        }
        for signer in &self.v1 {
            for c in &signer.certificates {
                out.push(("v1", c, Place::inside(&signer.file, c.at)));
            }
        }
        if let Some(c) = self.v4.as_ref().and_then(|s| s.certificates.first()) {
            out.push(("v4", c, Place::inside(".idsig", c.at)));
        }
        out
    }
}

/// Everything about an APK except its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overview {
    /// The manifest, when it could be read.
    pub manifest: Option<Manifest>,
    /// The network security configuration: its file and rules.
    pub network: Option<(String, Vec<Rule>)>,
    /// DEX files in the order Android loads them, then all others.
    pub dex: Vec<DexSummary>,
    /// DEX files that Android does not load by itself.
    pub loose_dex: Vec<(String, Option<Span>)>,
    /// Native libraries.
    pub libraries: Vec<Library>,
    /// Signatures.
    pub signing: Signing,
    /// Facts worth a second look.
    pub findings: Vec<Finding>,
    /// What was skipped or could only be read in part.
    pub warnings: Vec<String>,
}

/// An opened APK.
#[derive(Debug, Clone)]
pub struct Apk<'a> {
    /// The archive.
    pub zip: Archive<'a>,
}

impl<'a> Apk<'a> {
    /// Opens an APK. Fails for files that are no archive, and for archives
    /// that hold an app in another form.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let zip = Archive::parse(data)?;
        let has = |name: &str| zip.by_name(name).next().is_some();
        if !has(MANIFEST) {
            let inner = zip.entries().iter().find(|e| e.name.ends_with(".apk"));
            if has("BundleConfig.pb") {
                return Err(Error::unsupported(
                    0,
                    "an app bundle (.aab), whose manifest has another format; build an APK from it first",
                ));
            }
            if let Some(e) = inner {
                return Err(Error::unsupported(
                    e.central.offset,
                    format!("an archive of APKs; unpack it and open {}", e.name),
                ));
            }
        }
        Ok(Self { zip })
    }

    /// The contents of a file. Damage that Android may tolerate is reported in
    /// `warnings` and does not stop reading. `None` when there is no such file
    /// or nothing of it can be read.
    pub fn read(&self, name: &str, max: usize, warnings: &mut Vec<String>) -> Option<Vec<u8>> {
        let mut found = self.zip.by_name(name);
        let entry = found.next()?;
        let more = found.count();
        if more > 0 {
            warnings.push(format!(
                "{name}: {} entries with this name, the first was read",
                more + 1
            ));
        }
        self.unpack(entry, max, warnings)
    }

    fn unpack(&self, entry: &Entry<'_>, max: usize, warnings: &mut Vec<String>) -> Option<Vec<u8>> {
        let error = match self.zip.read(entry, max) {
            Ok(data) => return Some(data),
            Err(e) => e,
        };
        match self.zip.decode(entry, max) {
            Ok(decoded) => {
                warnings.push(format!("{}: read in spite of {error}", entry.name));
                Some(decoded.data)
            }
            Err(_) => {
                warnings.push(format!("{}: {error}", entry.name));
                None
            }
        }
    }

    /// Names of the DEX files Android loads: `classes.dex`, `classes2.dex` and
    /// so on until a number is missing.
    pub fn dex_files(&self) -> Vec<String> {
        let mut out = Vec::new();
        let names: std::collections::HashSet<&str> = self
            .zip
            .entries()
            .iter()
            .map(|e| e.name.as_ref())
            .filter(|n| n.starts_with("classes") && n.ends_with(".dex"))
            .collect();
        for i in 1..=MAX_DEX {
            let name = match i {
                1 => "classes.dex".to_owned(),
                i => format!("classes{i}.dex"),
            };
            if !names.contains(name.as_str()) {
                break;
            }
            out.push(name);
        }
        out
    }

    /// Reads everything except the code. `idsig` is the content of the file
    /// with the version 4 signature, when there is one next to the APK.
    pub fn overview(&self, idsig: Option<&[u8]>) -> Overview {
        let mut warnings: Vec<String> = Vec::new();
        for w in self.zip.warnings().iter().take(20) {
            warnings.push(format!("archive: {} ({})", w.message, place(w.span)));
        }
        let mut out = Overview {
            manifest: None,
            network: None,
            dex: Vec::new(),
            loose_dex: Vec::new(),
            libraries: Vec::new(),
            signing: Signing::default(),
            findings: Vec::new(),
            warnings,
        };
        self.manifest(&mut out);
        self.code(&mut out);
        self.libraries(&mut out);
        self.signing(&mut out, idsig);
        out.findings = findings(&out);
        out
    }

    /// Runs `with` on the resource table, when there is a readable one.
    fn with_table<T>(
        &self,
        warnings: &mut Vec<String>,
        with: impl FnOnce(Option<&Table<'_>>, &mut Vec<String>) -> T,
    ) -> T {
        let Some(data) = self.read(RESOURCES, MAX_FILE, warnings) else {
            return with(None, warnings);
        };
        match Table::parse(&data) {
            Ok(table) => {
                let problems = table.problems.iter().take(20);
                warnings.extend(problems.map(|e| format!("{RESOURCES}: {e}")));
                with(Some(&table), warnings)
            }
            Err(e) => {
                warnings.push(format!("{RESOURCES}: {e}"));
                with(None, warnings)
            }
        }
    }

    fn manifest(&self, out: &mut Overview) {
        let warnings = &mut out.warnings;
        let Some(data) = self.read(MANIFEST, MAX_XML, warnings) else {
            warnings.push(format!(
                "{MANIFEST}: not read, so nothing about it is known"
            ));
            return;
        };
        let xml = match Xml::parse(&data) {
            Ok(xml) => xml,
            Err(e) => {
                warnings.push(format!("{MANIFEST}: {e}"));
                return;
            }
        };
        let problems = xml.problems.iter().take(20);
        warnings.extend(problems.map(|e| format!("{MANIFEST}: {e}")));
        let (manifest, network) = self.with_table(warnings, |table, warnings| {
            let manifest = Manifest::read(&xml, table);
            let problems = manifest.problems.iter().take(20);
            warnings.extend(problems.map(|e| format!("{MANIFEST}: {e}")));
            let network = manifest.network_config.as_ref().and_then(|config| {
                self.network(config.value, table, manifest.target_sdk, warnings)
            });
            (manifest, network)
        });
        out.manifest = Some(manifest);
        out.network = network;
    }

    fn network(
        &self,
        id: u32,
        table: Option<&Table<'_>>,
        target_sdk: i64,
        warnings: &mut Vec<String>,
    ) -> Option<(String, Vec<Rule>)> {
        let path = table.and_then(|t| match t.resolve(id)?.0 {
            Value::String(i) => t.string(i),
            _ => None,
        });
        let Some(path) = path else {
            let text = format!("network security configuration {id:#010x} is not in the resources");
            warnings.push(text);
            return None;
        };
        let Some(data) = self.read(&path, MAX_XML, warnings) else {
            warnings.push(format!("{path}: network security configuration not read"));
            return None;
        };
        let xml = match Xml::parse(&data) {
            Ok(xml) => xml,
            Err(e) => {
                warnings.push(format!("{path}: {e}"));
                return None;
            }
        };
        let (rules, cut) = network::read(&xml, table, target_sdk);
        if cut {
            warnings.push(format!(
                "{path}: only the first {} rules were read",
                rules.len()
            ));
        }
        Some((path, rules))
    }

    /// The manifest or another compiled XML file as text, see [`Xml::to_text`].
    /// The flag says whether the text was cut at about `max` bytes.
    pub fn xml_text(
        &self,
        name: &str,
        offsets: bool,
        max: usize,
        warnings: &mut Vec<String>,
    ) -> Result<(String, bool)> {
        let missing = || Error::malformed(0, format!("{name} is missing or not readable"));
        let data = self.read(name, MAX_XML, warnings).ok_or_else(missing)?;
        let xml = Xml::parse(&data)?;
        let problems = xml.problems.iter().take(20);
        warnings.extend(problems.map(|e| format!("{name}: {e}")));
        Ok(self.with_table(warnings, |table, _| xml.to_text(table, offsets, max)))
    }

    fn code(&self, out: &mut Overview) {
        let loaded = self.dex_files();
        for name in &loaded {
            let at = self.zip.by_name(name).next().and_then(|e| e.data);
            let Some(data) = self.read(name, MAX_FILE, &mut out.warnings) else {
                continue;
            };
            let files = match Dex::parse_all(&data) {
                Ok(files) => files,
                Err(e) => {
                    out.warnings.push(format!("{name}: {e}"));
                    continue;
                }
            };
            for dex in files.iter().take(MAX_DEX) {
                let problems = dex.problems.iter().take(20);
                out.warnings
                    .extend(problems.map(|e| format!("{name}: {e}")));
                out.dex.push(DexSummary {
                    file: name.clone(),
                    at: at.unwrap_or(Span { offset: 0, len: 0 }),
                    offset: dex.header.span.offset,
                    version: dex.header.version,
                    classes: dex.classes.count,
                    methods: dex.methods.count,
                    fields: dex.fields.count,
                    strings: dex.strings.count,
                    checksum_ok: dex.computed_checksum() == dex.header.checksum,
                    signature_ok: dex.computed_signature() == dex.header.signature,
                });
            }
        }
        let loaded: std::collections::HashSet<_> = loaded.iter().map(String::as_str).collect();
        for e in self.zip.entries() {
            if e.name.ends_with(".dex") && !loaded.contains(e.name.as_ref()) {
                if out.loose_dex.len() == MAX_DEX {
                    let text = format!("only the first {MAX_DEX} other DEX files are listed");
                    out.warnings.push(text);
                    break;
                }
                out.loose_dex.push((e.name.to_string(), e.data));
            }
        }
    }

    fn libraries(&self, out: &mut Overview) {
        for e in self.zip.entries() {
            let mut parts = e.name.split('/');
            let (Some("lib"), Some(abi), Some(name), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            if out.libraries.len() == MAX_LIBRARIES {
                let text = format!("only the first {MAX_LIBRARIES} native libraries are listed");
                out.warnings.push(text);
                break;
            }
            out.libraries.push(Library {
                abi: abi.to_owned(),
                name: name.to_owned(),
                size: e.size,
                compressed: e.method != 0,
                at: e.data,
            });
        }
    }

    fn signing(&self, out: &mut Overview, idsig: Option<&[u8]>) {
        let warnings = &mut out.warnings;
        for e in self.zip.entries() {
            if out.signing.v1.len() == 32 {
                break;
            }
            let Some(stem) = signature_file(&e.name) else {
                continue;
            };
            let Some(data) = self.unpack(e, 1 << 20, warnings) else {
                continue;
            };
            let certificates = match sign::pkcs7(&data) {
                Ok(certificates) => certificates,
                Err(error) => {
                    warnings.push(format!("{}: {error}", e.name));
                    Vec::new()
                }
            };
            let claims = self
                .read(&format!("{stem}.SF"), 16 << 20, warnings)
                .and_then(|sf| header(&sf, "X-Android-APK-Signed"));
            out.signing.v1.push(JarSigner {
                file: e.name.to_string(),
                certificates,
                claims,
            });
        }
        if let Some(block) = self.zip.signing_block() {
            if !block.complete {
                let text = "signing block: the parts do not fill it, the rest was not read";
                warnings.push(text.to_owned());
            }
            for (id, span) in block.parts {
                out.signing.parts.push((id, span));
                let (list, ranges) = match id {
                    V2 => (&mut out.signing.v2, false),
                    V3 => (&mut out.signing.v3, true),
                    V31 => (&mut out.signing.v31, true),
                    V32 => (&mut out.signing.v32, true),
                    _ => continue,
                };
                if !list.is_empty() {
                    continue;
                }
                let data = self.zip.bytes(span).unwrap_or_default();
                match sign::block(data, span.offset, ranges) {
                    Ok(signers) => *list = signers,
                    Err(e) => warnings.push(format!("signature block {id:#010x}: {e}")),
                }
            }
        }
        if let Some(data) = idsig {
            match sign::idsig(data) {
                Ok(signer) => out.signing.v4 = Some(signer),
                Err(e) => warnings.push(format!("idsig file: {e}")),
            }
        }
    }
}

fn place(span: Span) -> Place {
    Place::outer(span)
}

/// The name without extension, for the files that hold a version 1 signature.
fn signature_file(name: &str) -> Option<&str> {
    let (stem, extension) = name.rsplit_once('.')?;
    let file = stem.strip_prefix("META-INF/")?;
    let known = ["RSA", "DSA", "EC"]
        .iter()
        .any(|e| extension.eq_ignore_ascii_case(e));
    (known && !file.contains('/')).then_some(stem)
}

/// A header in the main section of a signature file.
fn header(data: &[u8], name: &str) -> Option<String> {
    let start = String::from_utf8_lossy(&data[..data.len().min(4096)]);
    let mut lines = start.lines().take_while(|l| !l.is_empty());
    lines.find_map(|l| {
        let value = l.strip_prefix(name)?.strip_prefix(':')?;
        Some(value.trim().to_owned())
    })
}

/// SHA-256 of a whole file, as lowercase hexadecimal.
pub fn fingerprint(data: &[u8]) -> String {
    hash::hex(&hash::sha256(data))
}
