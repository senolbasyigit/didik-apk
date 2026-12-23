//! What a manifest declares, with the platform's default rules applied.

use crate::res::{ANDROID, Attribute, Element, Table, Value, Xml, attribute_name};
use didik_core::{Error, Span};

/// Resource identifiers of the attributes that are read here. Android finds
/// attributes by these numbers, so their names are not trusted.
mod id {
    pub const LABEL: u32 = 0x0101_0001;
    pub const NAME: u32 = 0x0101_0003;
    pub const PERMISSION: u32 = 0x0101_0006;
    pub const READ_PERMISSION: u32 = 0x0101_0007;
    pub const WRITE_PERMISSION: u32 = 0x0101_0008;
    pub const PROTECTION_LEVEL: u32 = 0x0101_0009;
    pub const SHARED_USER_ID: u32 = 0x0101_000b;
    pub const ENABLED: u32 = 0x0101_000e;
    pub const DEBUGGABLE: u32 = 0x0101_000f;
    pub const EXPORTED: u32 = 0x0101_0010;
    pub const PROCESS: u32 = 0x0101_0011;
    pub const AUTHORITIES: u32 = 0x0101_0018;
    pub const GRANT_URI: u32 = 0x0101_001b;
    pub const MIME_TYPE: u32 = 0x0101_0026;
    pub const SCHEME: u32 = 0x0101_0027;
    pub const HOST: u32 = 0x0101_0028;
    pub const PORT: u32 = 0x0101_0029;
    pub const PATH: u32 = 0x0101_002a;
    pub const PATH_PREFIX: u32 = 0x0101_002b;
    pub const PATH_PATTERN: u32 = 0x0101_002c;
    pub const TARGET_ACTIVITY: u32 = 0x0101_0202;
    pub const MIN_SDK: u32 = 0x0101_020c;
    pub const VERSION_CODE: u32 = 0x0101_021b;
    pub const VERSION_NAME: u32 = 0x0101_021c;
    pub const TARGET_SDK: u32 = 0x0101_0270;
    pub const MAX_SDK: u32 = 0x0101_0271;
    pub const TEST_ONLY: u32 = 0x0101_0272;
    pub const ALLOW_BACKUP: u32 = 0x0101_0280;
    pub const CLEARTEXT: u32 = 0x0101_04ec;
    pub const AUTO_VERIFY: u32 = 0x0101_04ee;
    pub const NETWORK_CONFIG: u32 = 0x0101_0527;
    pub const VERSION_CODE_MAJOR: u32 = 0x0101_0576;
    pub const PATH_ADVANCED: u32 = 0x0101_0620;
    pub const PATH_SUFFIX: u32 = 0x0101_061e;
}

/// Elements looked at before the rest is left out. Large apps have a few
/// thousand.
const MAX_ELEMENTS: usize = 100_000;
/// Bytes kept of a name or value.
const MAX_TEXT: usize = 1024;
/// Links listed for one intent filter.
const MAX_LINKS: usize = 256;

/// Something the manifest says, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact<T> {
    /// The value, with references resolved.
    pub value: T,
    /// The attribute or element in the manifest.
    pub at: Span,
}

/// A switch that has a default when it is not set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The value that applies.
    pub value: bool,
    /// The attribute, or `None` when the default applies.
    pub at: Option<Span>,
    /// Values for other device configurations, when the attribute refers to a
    /// resource that has several. Qualifiers such as `v31`, then the value.
    pub varies: Vec<(String, bool)>,
}

impl Setting {
    fn default(value: bool) -> Self {
        Self {
            value,
            at: None,
            varies: Vec::new(),
        }
    }
}

/// A permission the app asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requested {
    /// Full name.
    pub name: String,
    /// Only requested up to this API level.
    pub max_sdk: Option<i64>,
    /// Requested with `uses-permission-sdk-23`, so not before Android 6.
    pub since_23: bool,
    /// The element.
    pub at: Span,
}

/// A permission the app defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Defined {
    /// Full name.
    pub name: String,
    /// The lower four bits say who gets it: 0 every app, 1 the user is asked,
    /// 2 apps with the same signature. The rest are flags.
    pub level: u32,
    /// The element.
    pub at: Span,
}

/// The kinds of components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Kind {
    Activity,
    ActivityAlias,
    Service,
    Receiver,
    Provider,
}

impl Kind {
    /// The element name.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Activity => "activity",
            Kind::ActivityAlias => "activity-alias",
            Kind::Service => "service",
            Kind::Receiver => "receiver",
            Kind::Provider => "provider",
        }
    }
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "activity" => Kind::Activity,
            "activity-alias" => Kind::ActivityAlias,
            "service" => Kind::Service,
            "receiver" => Kind::Receiver,
            "provider" => Kind::Provider,
            _ => return None,
        })
    }
}

/// Why a component is or is not reachable by other apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// `android:exported` says so.
    Attribute,
    /// Not set, and there is an intent filter.
    HasFilter,
    /// Not set, and there is no intent filter.
    NoFilter,
    /// Not set on a provider in an app that targets API level 16 or lower.
    OldProvider,
    /// Not set on a provider in an app that targets API level 17 or higher.
    NewProvider,
}

impl Reason {
    /// A short explanation.
    pub fn text(self) -> &'static str {
        match self {
            Reason::Attribute => "set in the manifest",
            Reason::HasFilter => "not set, on by default because of an intent filter",
            Reason::NoFilter => "not set, off by default without an intent filter",
            Reason::OldProvider => "not set, on by default below target API level 17",
            Reason::NewProvider => "not set, off by default since target API level 17",
        }
    }
}

/// An activity, service, receiver or provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// What it is.
    pub kind: Kind,
    /// Full class name.
    pub name: String,
    /// Whether other apps can reach it.
    pub exported: Setting,
    /// Where the value of `exported` comes from.
    pub reason: Reason,
    /// False when it or the whole app is switched off in the manifest. The app
    /// can switch it on later.
    pub enabled: bool,
    /// Permission a caller needs. Falls back to that of the application.
    pub permission: Option<String>,
    /// Permission for reading from a provider.
    pub read_permission: Option<String>,
    /// Permission for writing to a provider.
    pub write_permission: Option<String>,
    /// The provider can hand out access to single items.
    pub grants_uri: bool,
    /// Authorities of a provider.
    pub authorities: Option<String>,
    /// The activity behind an alias.
    pub target: Option<String>,
    /// Process, when it is not the default one.
    pub process: Option<String>,
    /// What it responds to.
    pub filters: Vec<Filter>,
    /// The element.
    pub at: Span,
}

impl Component {
    /// True for the entry in the app launcher.
    pub fn is_launcher(&self) -> bool {
        self.filters.iter().any(|f| {
            f.has_action("android.intent.action.MAIN")
                && ["LAUNCHER", "LEANBACK_LAUNCHER"].iter().any(|c| {
                    let name = format!("android.intent.category.{c}");
                    f.categories.contains(&name)
                })
        })
    }
    /// Exported, and no permission stands in the way.
    pub fn is_open(&self) -> bool {
        self.exported.value
            && self.enabled
            && self.permission.is_none()
            && (self.kind != Kind::Provider
                || self.read_permission.is_none()
                || self.write_permission.is_none())
    }
}

/// An intent filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Actions.
    pub actions: Vec<String>,
    /// Categories.
    pub categories: Vec<String>,
    /// Schemes from all data elements.
    pub schemes: Vec<String>,
    /// Hosts with their port, from all data elements.
    pub hosts: Vec<String>,
    /// Paths from all data elements. `*` stands for anything.
    pub paths: Vec<String>,
    /// MIME types from all data elements.
    pub types: Vec<String>,
    /// The system checks that the app may open links for the hosts.
    pub auto_verify: bool,
    /// Contains groups of further URI conditions, which are not listed.
    pub has_uri_groups: bool,
    /// The element.
    pub at: Span,
}

impl Filter {
    fn has_action(&self, name: &str) -> bool {
        self.actions.iter().any(|a| a == name)
    }

    /// True when links from a browser can lead here.
    pub fn is_browsable(&self) -> bool {
        let category = "android.intent.category.BROWSABLE";
        self.has_action("android.intent.action.VIEW")
            && self.categories.iter().any(|c| c == category)
            && !self.schemes.is_empty()
    }

    /// Links that match: every scheme with every host and path. That is how
    /// Android reads several data elements in one filter, even when the author
    /// meant them as pairs. Also returns how many were left out.
    pub fn links(&self) -> (Vec<String>, usize) {
        let mut out = Vec::new();
        let any = [String::new()];
        let hosts = if self.hosts.is_empty() {
            &any[..]
        } else {
            &self.hosts
        };
        let paths = match self.hosts.is_empty() || self.paths.is_empty() {
            true => &any[..],
            false => &self.paths,
        };
        let total = self
            .schemes
            .len()
            .saturating_mul(hosts.len())
            .saturating_mul(paths.len());
        'all: for scheme in &self.schemes {
            for host in hosts {
                for path in paths {
                    if out.len() == MAX_LINKS {
                        break 'all;
                    }
                    out.push(match host.is_empty() {
                        true => format!("{scheme}:*"),
                        false if path.is_empty() => format!("{scheme}://{host}"),
                        false => format!("{scheme}://{host}{path}"),
                    });
                }
            }
        }
        let shown = out.len();
        (out, total - shown)
    }
}

/// Something about an attribute that readers can get wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Oddity {
    /// The name says one thing, the identifier Android goes by another.
    OtherName {
        /// Name in the file.
        shown: String,
        /// Name that belongs to the identifier.
        real: &'static str,
        /// The attribute.
        at: Span,
    },
    /// An `android:` attribute without identifier. Android ignores it.
    Ignored {
        /// Name in the file.
        shown: String,
        /// The attribute.
        at: Span,
    },
}

/// Everything read from a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Package name.
    pub package: Option<Fact<String>>,
    /// Version code, with the major part in the upper 32 bits.
    pub version_code: Option<Fact<i64>>,
    /// Version name.
    pub version_name: Option<Fact<String>>,
    /// Name of the split, for a part of an app.
    pub split: Option<Fact<String>>,
    /// Shares a user with other apps of the same signer.
    pub shared_user: Option<Fact<String>>,
    /// Lowest API level. 1 when not set.
    pub min_sdk: i64,
    /// Where [`Manifest::min_sdk`] is set.
    pub min_sdk_at: Option<Span>,
    /// API level whose behavior the app is made for. The lowest one when not
    /// set.
    pub target_sdk: i64,
    /// Where [`Manifest::target_sdk`] is set.
    pub target_sdk_at: Option<Span>,
    /// App name.
    pub label: Option<Fact<String>>,
    /// A debugger can attach.
    pub debuggable: Setting,
    /// Can only be installed for testing.
    pub test_only: Setting,
    /// App data is included in backups.
    pub allow_backup: Setting,
    /// Unencrypted traffic is allowed. The network security configuration has
    /// the last word when there is one.
    pub cleartext: Setting,
    /// Resource identifier of the network security configuration.
    pub network_config: Option<Fact<u32>>,
    /// Requested permissions.
    pub requested: Vec<Requested>,
    /// Permissions the app defines.
    pub defined: Vec<Defined>,
    /// Activities, services, receivers and providers.
    pub components: Vec<Component>,
    /// Attributes that mislead.
    pub oddities: Vec<Oddity>,
    /// What was left out or contradictory.
    pub problems: Vec<Error>,
}

/// Release names stand for a version that is not final. The platform treats
/// them as newer than every number.
const CODENAME: i64 = 10_000;

struct Scope<'x, 'a> {
    xml: &'x Xml<'a>,
    table: Option<&'x Table<'x>>,
}

impl Scope<'_, '_> {
    fn text_of(&self, v: Value) -> Option<String> {
        let text = match v {
            Value::String(i) => return Some(self.pool(i)),
            Value::Reference(0) => return None,
            Value::Reference(id) => {
                let table = self.table?;
                match table.resolve(id) {
                    Some((v, _)) => table.value_text(v),
                    None => crate::res::reference('@', id, self.table),
                }
            }
            v => v.plain_text()?,
        };
        Some(cut(text))
    }

    fn pool(&self, i: u32) -> String {
        match self.xml.strings.get_prefix(i, MAX_TEXT) {
            Ok((s, _)) => s.into_owned(),
            Err(_) => format!("string@{i}"),
        }
    }

    fn text(&self, e: &Element, id: u32) -> Option<Fact<String>> {
        let a = self.xml.attribute(e, id)?;
        let value = self.text_of(a.value)?;
        Some(Fact { value, at: a.span })
    }

    fn string(&self, e: &Element, id: u32) -> Option<String> {
        self.text(e, id).map(|f| f.value)
    }

    fn plain(&self, e: &Element, name: &str) -> Option<Fact<String>> {
        let a = self.xml.plain_attribute(e, name)?;
        let value = self.text_of(a.value)?;
        Some(Fact { value, at: a.span })
    }

    fn resolved(&self, v: Value) -> Option<Value> {
        match v {
            Value::Reference(id) => Some(self.table?.resolve(id)?.0),
            v => Some(v),
        }
    }

    fn int(&self, e: &Element, id: u32) -> Option<Fact<i64>> {
        let a = self.xml.attribute(e, id)?;
        let value = self.resolved(a.value)?.as_int()?;
        Some(Fact { value, at: a.span })
    }

    fn sdk(&self, e: &Element, id: u32) -> Option<Fact<i64>> {
        let a = self.xml.attribute(e, id)?;
        let value = match self.resolved(a.value)?.as_int() {
            Some(n) => n,
            None => self.text_of(a.value)?.parse().unwrap_or(CODENAME),
        };
        Some(Fact { value, at: a.span })
    }

    fn truth(&self, v: Value, from_table: bool) -> Option<bool> {
        match v {
            Value::String(i) => {
                let text = match from_table {
                    true => self.table?.string(i)?,
                    false => self.pool(i),
                };
                match text.as_str() {
                    "true" | "TRUE" | "True" => Some(true),
                    "false" | "FALSE" | "False" => Some(false),
                    _ => None,
                }
            }
            v => v.as_int().map(|n| n != 0),
        }
    }

    /// A switch. Values that make no sense leave the default in place, as they
    /// do on a device.
    fn setting(&self, e: &Element, id: u32, default: bool) -> Setting {
        let Some(a) = self.xml.attribute(e, id) else {
            return Setting::default(default);
        };
        let mut out = Setting {
            value: default,
            at: Some(a.span),
            varies: Vec::new(),
        };
        let Value::Reference(id) = a.value else {
            out.value = self.truth(a.value, false).unwrap_or(default);
            return out;
        };
        let Some(table) = self.table else {
            return out;
        };
        if let Some((v, _)) = table.resolve(id) {
            out.value = self.truth(v, true).unwrap_or(default);
        }
        for (config, v, _) in table.resolve_all(id) {
            let v = self.truth(v, true).unwrap_or(default);
            if v != out.value && out.varies.len() < 32 {
                out.varies.push((config.to_string(), v));
            }
        }
        out
    }
}

fn cut(mut text: String) -> String {
    if text.len() > MAX_TEXT {
        let end = text.floor_char_boundary(MAX_TEXT);
        text.truncate(end);
        text.push_str("...");
    }
    text
}

/// `.Name` and `Name` are short for a class in the app's package.
fn full_name(package: &str, name: String) -> String {
    match name.find('.') {
        Some(0) => format!("{package}{name}"),
        Some(_) => name,
        None => format!("{package}.{name}"),
    }
}

impl Manifest {
    /// Reads a manifest. `table` resolves references to resources; without it
    /// values that are references count as not set.
    pub fn read(xml: &Xml<'_>, table: Option<&Table<'_>>) -> Self {
        let scope = Scope { xml, table };
        let off = Setting::default(false);
        let mut out = Self {
            package: None,
            version_code: None,
            version_name: None,
            split: None,
            shared_user: None,
            min_sdk: 1,
            min_sdk_at: None,
            target_sdk: 1,
            target_sdk_at: None,
            label: None,
            debuggable: off.clone(),
            test_only: off,
            allow_backup: Setting::default(true),
            cleartext: Setting::default(true),
            network_config: None,
            requested: Vec::new(),
            defined: Vec::new(),
            components: Vec::new(),
            oddities: Vec::new(),
            problems: Vec::new(),
        };
        let Some(root) = xml.root() else {
            out.problems
                .push(Error::malformed(0, "the manifest is empty"));
            return out;
        };
        out.oddities = oddities(xml);
        if let Some(e) = xml.element(root) {
            out.package = scope.plain(e, "package");
            out.split = scope.plain(e, "split");
            out.version_code = scope.int(e, id::VERSION_CODE);
            if let Some(major) = scope.int(e, id::VERSION_CODE_MAJOR) {
                let low = out.version_code.as_ref().map_or(0, |v| v.value);
                out.version_code = Some(Fact {
                    value: i64::from(major.value as i32) << 32 | low & 0xffff_ffff,
                    at: major.at,
                });
            }
            out.version_name = scope.text(e, id::VERSION_NAME);
            out.shared_user = scope.text(e, id::SHARED_USER_ID);
        }
        let mut left = MAX_ELEMENTS;
        let mut application = None;
        for (i, e) in xml.children(root) {
            if left == 0 {
                break;
            }
            left -= 1;
            let name = scope.pool(e.name);
            match name.as_str() {
                "uses-sdk" => {
                    if let Some(v) = scope.sdk(e, id::MIN_SDK) {
                        (out.min_sdk, out.min_sdk_at) = (v.value, Some(v.at));
                    }
                    let target = scope.sdk(e, id::TARGET_SDK);
                    out.target_sdk = target.as_ref().map_or(out.min_sdk, |v| v.value);
                    out.target_sdk_at = target.map(|v| v.at);
                }
                "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m" => {
                    if let Some(permission) = scope.string(e, id::NAME) {
                        out.requested.push(Requested {
                            name: permission,
                            max_sdk: scope.int(e, id::MAX_SDK).map(|v| v.value),
                            since_23: name != "uses-permission",
                            at: e.span,
                        });
                    }
                }
                "permission" => {
                    if let Some(name) = scope.string(e, id::NAME) {
                        let level = scope.int(e, id::PROTECTION_LEVEL);
                        out.defined.push(Defined {
                            name,
                            level: level.map_or(0, |v| v.value as u32),
                            at: e.span,
                        });
                    }
                }
                "application" if application.is_none() => application = Some((i, e)),
                "application" => out.problems.push(Error::malformed(
                    e.span.offset,
                    "a second application element, ignored as Android does",
                )),
                _ => {}
            }
        }
        if let Some((node, e)) = application {
            out.application(&scope, node, e, &mut left);
        }
        if left == 0 {
            let text = format!("only the first {MAX_ELEMENTS} elements of the manifest were read");
            out.problems.push(Error::limit(0, text));
        }
        out
    }

    fn application(&mut self, scope: &Scope<'_, '_>, node: usize, e: &Element, left: &mut usize) {
        self.label = scope.text(e, id::LABEL);
        self.debuggable = scope.setting(e, id::DEBUGGABLE, false);
        self.test_only = scope.setting(e, id::TEST_ONLY, false);
        self.allow_backup = scope.setting(e, id::ALLOW_BACKUP, true);
        self.cleartext = scope.setting(e, id::CLEARTEXT, self.target_sdk < 28);
        let config = scope.xml.attribute(e, id::NETWORK_CONFIG);
        self.network_config = config.and_then(|a| match a.value {
            Value::Reference(value) => Some(Fact { value, at: a.span }),
            _ => None,
        });
        let enabled = scope.setting(e, id::ENABLED, true).value;
        let permission = scope.string(e, id::PERMISSION).filter(|p| !p.is_empty());
        let package = self.package.as_ref().map_or("", |p| &p.value).to_owned();
        for (node, e) in scope.xml.children(node) {
            if *left == 0 {
                return;
            }
            *left -= 1;
            let Some(kind) = Kind::from_name(&scope.pool(e.name)) else {
                continue;
            };
            let Some(name) = scope.string(e, id::NAME) else {
                let text = format!("{} without a name", kind.label());
                self.problems.push(Error::malformed(e.span.offset, text));
                continue;
            };
            let mut filters = Vec::new();
            for (node, e) in scope.xml.children_named(node, "intent-filter") {
                if *left == 0 {
                    break;
                }
                filters.push(filter(scope, node, e, left));
            }
            let (default, why) = match kind {
                Kind::Provider if self.target_sdk < 17 => (true, Reason::OldProvider),
                Kind::Provider => (false, Reason::NewProvider),
                _ if filters.is_empty() => (false, Reason::NoFilter),
                _ => (true, Reason::HasFilter),
            };
            let exported = scope.setting(e, id::EXPORTED, default);
            let own = |id| scope.string(e, id);
            // An empty permission on a component lifts that of the application.
            let guard = match own(id::PERMISSION) {
                Some(p) => Some(p).filter(|p| !p.is_empty()),
                None => permission.clone(),
            };
            let target = own(id::TARGET_ACTIVITY).map(|t| full_name(&package, t));
            self.components.push(Component {
                kind,
                name: full_name(&package, name),
                reason: match exported.at {
                    Some(_) => Reason::Attribute,
                    None => why,
                },
                exported,
                enabled: enabled && scope.setting(e, id::ENABLED, true).value,
                read_permission: own(id::READ_PERMISSION).or_else(|| guard.clone()),
                write_permission: own(id::WRITE_PERMISSION).or_else(|| guard.clone()),
                permission: guard,
                grants_uri: kind == Kind::Provider && scope.setting(e, id::GRANT_URI, false).value,
                authorities: own(id::AUTHORITIES),
                target,
                process: own(id::PROCESS),
                filters,
                at: e.span,
            });
        }
    }
}

fn filter(scope: &Scope<'_, '_>, node: usize, e: &Element, left: &mut usize) -> Filter {
    let mut out = Filter {
        actions: Vec::new(),
        categories: Vec::new(),
        schemes: Vec::new(),
        hosts: Vec::new(),
        paths: Vec::new(),
        types: Vec::new(),
        auto_verify: scope.setting(e, id::AUTO_VERIFY, false).value,
        has_uri_groups: false,
        at: e.span,
    };
    for (_, e) in scope.xml.children(node) {
        if *left == 0 {
            break;
        }
        *left -= 1;
        let own = |id| scope.string(e, id);
        match scope.pool(e.name).as_str() {
            "action" => out.actions.extend(own(id::NAME)),
            "category" => out.categories.extend(own(id::NAME)),
            "uri-relative-filter-group" => out.has_uri_groups = true,
            "data" => {
                add(&mut out.schemes, own(id::SCHEME));
                add(&mut out.types, own(id::MIME_TYPE));
                let host = own(id::HOST).map(|h| match own(id::PORT) {
                    Some(port) => format!("{h}:{port}"),
                    None => h,
                });
                add(&mut out.hosts, host);
                add(&mut out.paths, own(id::PATH));
                add(&mut out.paths, own(id::PATH_PREFIX).map(|p| p + "*"));
                add(
                    &mut out.paths,
                    own(id::PATH_SUFFIX).map(|p| format!("/*{p}")),
                );
                // Patterns have a syntax of their own and stay as they are.
                let patterns = own(id::PATH_PATTERN)
                    .into_iter()
                    .chain(own(id::PATH_ADVANCED));
                for pattern in patterns {
                    add(&mut out.paths, Some(format!("/(pattern {pattern})")));
                }
            }
            _ => {}
        }
    }
    out
}

fn add(list: &mut Vec<String>, value: Option<String>) {
    let Some(value) = value else {
        return;
    };
    // Looking for duplicates in a long crafted list would be slow.
    if list.len() > 1000 || !list.contains(&value) {
        list.push(value);
    }
}

fn oddities(xml: &Xml<'_>) -> Vec<Oddity> {
    let mut out = Vec::new();
    let elements = (0..xml.nodes.len()).filter_map(|i| xml.element(i));
    for a in elements.flat_map(|e| &e.attributes) {
        if out.len() == 100 {
            break;
        }
        out.extend(oddity(xml, a));
    }
    out
}

fn oddity(xml: &Xml<'_>, a: &Attribute) -> Option<Oddity> {
    let shown = |max| Some(xml.strings.get_prefix(a.name, max).ok()?.0.into_owned());
    let at = a.span;
    if a.id == 0 {
        let platform = a.ns.is_some_and(|ns| xml.is(ns, ANDROID));
        return platform
            .then_some(())
            .and_then(|()| shown(MAX_TEXT))
            .map(|shown| Oddity::Ignored { shown, at });
    }
    let real = attribute_name(a.id)?;
    if xml.is(a.name, real) || xml.is(a.name, "") {
        return None;
    }
    let shown = shown(MAX_TEXT)?;
    Some(Oddity::OtherName { shown, real, at })
}
