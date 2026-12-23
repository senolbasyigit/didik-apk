//! The network security configuration: which hosts may be reached without
//! encryption, and whose certificates are trusted.

use crate::res::{Element, Table, Value, Xml};
use didik_core::Span;

/// Settings of `base-config`, a `domain-config` or `debug-overrides`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Which of the three it is.
    pub scope: Scope,
    /// Unencrypted traffic is allowed. Inherited values are filled in.
    pub cleartext: bool,
    /// The attribute, or `None` when the value is inherited or the default.
    pub cleartext_at: Option<Span>,
    /// Trusted certificate sources: `system`, `user` or a resource. Empty when
    /// inherited or the default.
    pub trust: Vec<Anchor>,
    /// Number of pinned keys.
    pub pins: usize,
    /// Day after which the pins no longer count.
    pub pins_expire: Option<String>,
    /// The element.
    pub at: Span,
}

/// Where a rule applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every host without a rule of its own.
    Base,
    /// These hosts. True includes everything below them.
    Domains(Vec<(String, bool)>),
    /// Every connection of a debuggable app.
    Debug,
}

/// A source of trusted certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// `system`, `user` or a resource name.
    pub source: String,
    /// Certificates from here are accepted even when others are pinned.
    pub override_pins: bool,
    /// The element.
    pub at: Span,
}

/// Rules kept, and entries kept inside each.
const MAX_ITEMS: usize = 1000;
const MAX_TEXT: usize = 512;

fn text(xml: &Xml<'_>, table: Option<&Table<'_>>, e: &Element, name: &str) -> Option<String> {
    let a = xml.plain_attribute(e, name)?;
    let text = match a.value {
        Value::String(i) => xml.strings.get_prefix(i, MAX_TEXT).ok()?.0.into_owned(),
        v => xml.value_text(v, table),
    };
    Some(crate::cut(text, MAX_TEXT))
}

fn flag(xml: &Xml<'_>, table: Option<&Table<'_>>, e: &Element, name: &str) -> Option<bool> {
    let a = xml.plain_attribute(e, name)?;
    match a.value {
        Value::Reference(id) => table?.resolve(id)?.0.as_int().map(|n| n != 0),
        Value::String(i) => Some(xml.is(i, "true")),
        v => v.as_int().map(|n| n != 0),
    }
}

/// Reads a configuration. `target_sdk` decides the defaults: unencrypted
/// traffic is allowed below API level 28.
///
/// Returns the rules in file order, and whether some were left out.
pub fn read(xml: &Xml<'_>, table: Option<&Table<'_>>, target_sdk: i64) -> (Vec<Rule>, bool) {
    let mut out = Vec::new();
    let Some(root) = xml.root() else {
        return (out, false);
    };
    let default = target_sdk < 28;
    // The base applies to domains even when it is written after them.
    let base = xml
        .children_named(root, "base-config")
        .find_map(|(_, e)| flag(xml, table, e, "cleartextTrafficPermitted"))
        .unwrap_or(default);
    let mut inherited = vec![(xml.nodes.len(), base)];
    let mut node = root + 1;
    while let Some(next) = xml.nodes.get(node).map(|_| node) {
        node += 1;
        while inherited.len() > 1 && inherited.last().is_some_and(|i| i.0 <= next) {
            inherited.pop();
        }
        let Some(e) = xml.element(next) else {
            continue;
        };
        let scope = match xml.string(e.name).as_str() {
            "base-config" => Scope::Base,
            "debug-overrides" => Scope::Debug,
            "domain-config" => Scope::Domains(domains(xml, table, next)),
            _ => continue,
        };
        if out.len() == MAX_ITEMS {
            return (out, true);
        }
        let own = flag(xml, table, e, "cleartextTrafficPermitted");
        let parent = inherited.last().map_or(base, |i| i.1);
        let cleartext = own.unwrap_or(parent);
        if matches!(scope, Scope::Domains(_)) {
            inherited.push((e.end, cleartext));
        }
        let cleartext_at = own.and(xml.plain_attribute(e, "cleartextTrafficPermitted"));
        let mut rule = Rule {
            scope,
            cleartext,
            cleartext_at: cleartext_at.map(|a| a.span),
            trust: Vec::new(),
            pins: 0,
            pins_expire: None,
            at: e.span,
        };
        for (anchors, _) in xml.children_named(next, "trust-anchors") {
            for (_, e) in xml.children_named(anchors, "certificates").take(MAX_ITEMS) {
                rule.trust.push(Anchor {
                    source: text(xml, table, e, "src").unwrap_or_default(),
                    override_pins: flag(xml, table, e, "overridePins") == Some(true),
                    at: e.span,
                });
            }
        }
        for (set, e) in xml.children_named(next, "pin-set") {
            rule.pins += xml.children_named(set, "pin").count();
            rule.pins_expire = text(xml, table, e, "expiration");
        }
        out.push(rule);
    }
    (out, false)
}

fn domains(xml: &Xml<'_>, table: Option<&Table<'_>>, node: usize) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for (i, e) in xml.children_named(node, "domain").take(MAX_ITEMS) {
        let name = xml.nodes[i + 1..e.end.max(i + 1)]
            .iter()
            .find_map(|n| match n {
                crate::res::Node::Text { data, .. } => {
                    let (text, _) = xml.strings.get_prefix(*data, MAX_TEXT).ok()?;
                    Some(text.trim().to_owned())
                }
                crate::res::Node::Element(_) => None,
            });
        let below = flag(xml, table, e, "includeSubdomains") == Some(true);
        out.push((name.unwrap_or_default(), below));
    }
    out
}
