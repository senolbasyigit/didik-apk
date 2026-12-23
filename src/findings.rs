//! Facts that deserve a second look, stated without judgement.
//!
//! Most of them have good reasons in some apps. They are here because they
//! change who can reach the app or its data.

use crate::apk::{Overview, Place};
use crate::manifest::{Component, Kind, Manifest, Oddity, Reason, Setting};
use crate::network::Scope;
use didik_core::Span;

/// A fact and the bytes it is based on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// A stable identifier, for example `debuggable`.
    pub id: &'static str,
    /// The fact. Contains text from the APK.
    pub message: String,
    /// Where it comes from. Empty when it is about something that is missing.
    pub at: Vec<Place>,
}

/// Findings kept of one kind.
const PER_KIND: usize = 200;

struct List(Vec<Finding>);

impl List {
    fn add(&mut self, id: &'static str, at: Vec<Place>, message: impl Into<String>) {
        self.0.push(Finding {
            id,
            message: message.into(),
            at,
        });
    }
}

/// Collects the findings of an overview.
pub(crate) fn findings(o: &Overview) -> Vec<Finding> {
    let mut out = List(Vec::new());
    if let Some(m) = &o.manifest {
        application(&mut out, m);
        network(&mut out, m, o);
        components(&mut out, m);
        oddities(&mut out, m);
    }
    signing(&mut out, o);
    code(&mut out, o);
    out.0
}

fn application(out: &mut List, m: &Manifest) {
    let at = |s: &Setting| s.at.map(Place::manifest).into_iter().collect::<Vec<_>>();
    let origin = |s: &Setting| match s.at {
        Some(_) => "set in the manifest",
        None => "not set, this is the default",
    };
    if m.debuggable.value {
        let text = "Debugging is on: anyone with access to the device over ADB can attach a debugger and read the app's data";
        out.add("debuggable", at(&m.debuggable), text);
    }
    if m.test_only.value {
        let text = "Marked as test only: it installs only with a special option";
        out.add("test-only", at(&m.test_only), text);
    }
    if m.allow_backup.value {
        let origin = origin(&m.allow_backup);
        let text = format!("The app's data is included in backups ({origin})");
        out.add("backup", at(&m.allow_backup), text);
    }
    if let Some(user) = &m.shared_user {
        let text = format!(
            "Shares its user, and with it data and permissions, with other apps of the same signer: {}",
            user.value
        );
        out.add("shared-user", vec![Place::manifest(user.at)], text);
    }
    for p in m
        .defined
        .iter()
        .filter(|p| p.level & 0xf < 2)
        .take(PER_KIND)
    {
        let who = match p.level & 0xf {
            0 => "any app that asks for it",
            _ => "any app the user allows it",
        };
        let text = format!("Defines the permission {}, which {who} gets", p.name);
        out.add("open-permission", vec![Place::manifest(p.at)], text);
    }
}

fn network(out: &mut List, m: &Manifest, o: &Overview) {
    let Some((file, rules)) = &o.network else {
        // Without a configuration the attribute decides.
        if m.network_config.is_none() {
            if m.cleartext.value {
                let (at, origin) = match m.cleartext.at {
                    Some(at) => (vec![Place::manifest(at)], "set in the manifest"),
                    None => (
                        m.target_sdk_at.map(Place::manifest).into_iter().collect(),
                        "not set, on by default below target API level 28",
                    ),
                };
                let text = format!("Unencrypted traffic to every host is allowed ({origin})");
                out.add("cleartext", at, text);
            }
            user_certificates(out, m);
        }
        return;
    };
    let place = |span: Span| Place::inside(file, span);
    let base = rules.iter().find(|r| r.scope == Scope::Base);
    match base {
        Some(r) if r.cleartext => {
            let text = "Unencrypted traffic is allowed to every host without a rule of its own";
            out.add(
                "cleartext",
                vec![place(r.cleartext_at.unwrap_or(r.at))],
                text,
            );
        }
        None if m.target_sdk < 28 => {
            let text = "Unencrypted traffic is allowed to every host without a rule of its own (the default below target API level 28)";
            let at = m.target_sdk_at.map(Place::manifest);
            out.add("cleartext", at.into_iter().collect(), text);
        }
        _ => {}
    }
    if base.is_none_or(|r| r.trust.is_empty()) {
        user_certificates(out, m);
    }
    for r in rules.iter().take(PER_KIND) {
        let hosts = match &r.scope {
            Scope::Base => "every host without a rule of its own".to_owned(),
            Scope::Debug if m.debuggable.value => "every host, because debugging is on".to_owned(),
            // Without debugging these rules do nothing.
            Scope::Debug => continue,
            Scope::Domains(list) => {
                let shown = list.iter().take(20).map(|(name, below)| match below {
                    true => format!("{name} and below"),
                    false => name.clone(),
                });
                let mut text = shown.collect::<Vec<_>>().join(", ");
                if list.len() > 20 {
                    text.push_str(&format!(" and {} more", list.len() - 20));
                }
                text
            }
        };
        if r.cleartext && matches!(r.scope, Scope::Domains(_)) {
            let text = format!("Unencrypted traffic is allowed to {hosts}");
            out.add(
                "cleartext-domain",
                vec![place(r.cleartext_at.unwrap_or(r.at))],
                text,
            );
        }
        for a in r.trust.iter().filter(|a| a.source == "user") {
            let pins = match a.override_pins {
                true => ", even for hosts with pinned keys",
                false => "",
            };
            let text = format!("Certificates installed by the user are trusted for {hosts}{pins}");
            out.add("user-certificates", vec![place(a.at)], text);
        }
    }
}

fn user_certificates(out: &mut List, m: &Manifest) {
    if m.target_sdk < 24 {
        let text = "Certificates installed by the user are trusted (the default below target API level 24)";
        let at = m.target_sdk_at.map(Place::manifest);
        out.add("user-certificates", at.into_iter().collect(), text);
    }
}

fn components(out: &mut List, m: &Manifest) {
    let place = |c: &Component| vec![Place::manifest(c.exported.at.unwrap_or(c.at))];
    let mut missing = 0;
    for c in &m.components {
        let kind = c.kind.label();
        if c.reason == Reason::HasFilter && m.target_sdk >= 31 {
            missing += 1;
            if missing <= PER_KIND {
                let text = format!(
                    "{kind} {} has an intent filter but does not set exported: Android 12 and later refuse to install the app",
                    c.name
                );
                out.add("exported-missing", vec![Place::manifest(c.at)], text);
            }
        }
        for (when, value) in &c.exported.varies {
            let when = if when.is_empty() { "default" } else { when };
            let what = if *value { "is" } else { "is not" };
            let text = format!(
                "{kind} {} {what} exported on devices matching {when}",
                c.name
            );
            out.add("exported-varies", place(c), text);
        }
    }
    let open = m
        .components
        .iter()
        .filter(|c| c.is_open() && !c.is_launcher());
    for c in open.take(PER_KIND) {
        let what = match c.kind {
            Kind::Activity | Kind::ActivityAlias => "can be opened by any app",
            Kind::Service => "can be started or bound by any app",
            Kind::Receiver => "takes broadcasts from any app",
            Kind::Provider => match (&c.read_permission, &c.write_permission) {
                (None, None) => "can be read and written by any app",
                (None, _) => "can be read by any app",
                _ => "can be written by any app",
            },
        };
        let text = format!("{} {} {what} ({})", c.kind.label(), c.name, c.reason.text());
        out.add("exported", place(c), text);
    }
    let guarded = m
        .components
        .iter()
        .filter(|c| c.exported.value && c.enabled);
    for c in guarded.take(PER_KIND) {
        let weak = m.defined.iter().take(1000).find(|p| {
            p.level & 0xf < 2
                && [&c.permission, &c.read_permission, &c.write_permission]
                    .into_iter()
                    .any(|own| own.as_ref() == Some(&p.name))
        });
        if let Some(p) = weak {
            let text = format!(
                "{} {} is protected by {}, which other apps can get",
                c.kind.label(),
                c.name,
                p.name
            );
            let at = vec![Place::manifest(c.at), Place::manifest(p.at)];
            out.add("weak-guard", at, text);
        }
    }
    let web = |s: &String| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https");
    let links = m
        .components
        .iter()
        .flat_map(|c| c.filters.iter().map(move |f| (c, f)));
    let unverified = links.filter(|(_, f)| {
        f.is_browsable() && !f.auto_verify && !f.hosts.is_empty() && f.schemes.iter().any(web)
    });
    for (c, f) in unverified.take(PER_KIND) {
        let hosts: Vec<_> = f.hosts.iter().take(10).cloned().collect();
        let text = format!(
            "{} {} opens web links for {} without autoVerify: ownership of the hosts is not checked",
            c.kind.label(),
            c.name,
            hosts.join(", ")
        );
        out.add("unverified-links", vec![Place::manifest(f.at)], text);
    }
}

fn oddities(out: &mut List, m: &Manifest) {
    for o in &m.oddities {
        match o {
            Oddity::OtherName { shown, real, at } => {
                let text = format!(
                    "An attribute named {shown} carries the identifier of {real}, which is what Android goes by"
                );
                out.add("attribute-name", vec![Place::manifest(*at)], text);
            }
            Oddity::Ignored { shown, at } => {
                let text = format!(
                    "The attribute android:{shown} has no identifier, so Android ignores it"
                );
                out.add("attribute-ignored", vec![Place::manifest(*at)], text);
            }
        }
    }
}

fn signing(out: &mut List, o: &Overview) {
    let s = &o.signing;
    let versions = s.versions();
    let target = o.manifest.as_ref().map_or(0, |m| m.target_sdk);
    if versions.is_empty() {
        out.add(
            "unsigned",
            Vec::new(),
            "No signature was found: Android does not install the APK as it is",
        );
    } else if versions == ["v1"] && target >= 30 {
        out.add(
            "v1-only",
            Vec::new(),
            "Only a version 1 signature: Android 11 and later refuse it for apps that target API level 30 or higher",
        );
    }
    for signer in &s.v1 {
        for version in signer.claims.iter().flat_map(|c| c.split(',')) {
            let gone = match version.trim() {
                "2" => s.v2.is_empty(),
                "3" => s.v3.is_empty(),
                _ => false,
            };
            if gone {
                let text = format!(
                    "The version 1 signature says that version {} is present too, but it is not",
                    version.trim()
                );
                let span = signer.certificates.first().map(|c| c.at);
                let at = span.map(|s| Place::inside(&signer.file, s));
                out.add("signature-removed", at.into_iter().collect(), text);
            }
        }
    }
    let debug = s.certificates().into_iter().find(|(_, c, _)| {
        let mut parts = c.subject.split(", ");
        parts.any(|p| p == "CN=Android Debug")
    });
    if let Some((_, _, at)) = debug {
        let text = "Signed with a debug key, as created by the development tools";
        out.add("debug-key", vec![at], text);
    }
}

fn code(out: &mut List, o: &Overview) {
    for (name, at) in o.loose_dex.iter().take(PER_KIND) {
        let at = at.map(Place::outer).into_iter().collect();
        let text = format!("{name} holds code that Android does not load by itself");
        out.add("other-dex", at, text);
    }
    for d in &o.dex {
        if !d.checksum_ok || !d.signature_ok {
            let what = match (d.checksum_ok, d.signature_ok) {
                (false, false) => "checksum and SHA-1 are",
                (false, true) => "checksum is",
                _ => "SHA-1 is",
            };
            let at = Span {
                offset: d.offset + 8,
                len: 24,
            };
            let text = format!(
                "The {what} wrong in the header of {}: it was changed after it was built",
                d.file
            );
            out.add("dex-changed", vec![Place::inside(&d.file, at)], text);
        }
    }
}
