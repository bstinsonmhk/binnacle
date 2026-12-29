//! The canonical form of a seed.
//!
//! The same content always gives the same text: a fixed order, no comments, and no
//! setting that says what the default is. It is what the hash is made from and what an
//! export will give.

use std::fmt::{Display, Write as _};

use hickory_proto::rr::Name;

use super::{DEFAULT_TTL, Data, Entry, FORMAT_VERSION, Parts, Zone, is_home_only};
use crate::{
    block::Format,
    config::CacheConfig,
    pipeline::{BlockedAnswer, BlockedForm},
    zone::reverse,
};

/// Text with indentation. Writing to a `String` cannot fail.
struct Page(String);

impl Page {
    fn line(&mut self, indent: usize, text: impl Display) {
        let _ = writeln!(self.0, "{:indent$}{text}", "");
    }

    fn note(&mut self, indent: usize, note: Option<&String>) {
        if let Some(note) = note {
            self.line(indent, format_args!("note: {}", scalar(note)));
        }
    }
}

/// Writes parts that are sorted already.
pub fn canonical(parts: &Parts) -> String {
    let mut page = Page(String::new());
    page.line(0, format_args!("version: {FORMAT_VERSION}"));
    if !parts.zones.is_empty() {
        page.line(0, "zones:");
    }
    for zone in &parts.zones {
        write_zone(&mut page, zone);
    }
    if !parts.reverse.is_empty() {
        page.line(0, "reverse:");
    }
    for reverse in &parts.reverse {
        let network = scalar(&reverse.network.to_string());
        page.line(2, format_args!("- network: {network}"));
        page.note(4, reverse.note.as_ref());
    }
    for (key, rules) in [
        ("allow:", &parts.allow),
        ("private_answers:", &parts.private_answers),
    ] {
        if !rules.is_empty() {
            page.line(0, key);
        }
        for allow in rules {
            let name = scalar(&allow.rule.to_string());
            page.line(2, format_args!("- name: {name}"));
            page.note(4, allow.note.as_ref());
        }
    }
    if !parts.blocklists.is_empty() {
        page.line(0, "blocklists:");
    }
    for list in &parts.blocklists {
        page.line(
            2,
            format_args!("- url: {}", scalar(list.source.url.as_str())),
        );
        match list.source.format {
            Format::Auto => {}
            Format::Hosts => page.line(4, "format: hosts"),
            Format::Domains => page.line(4, "format: domains"),
        }
        page.note(4, list.note.as_ref());
    }
    write_settings(&mut page, parts);
    page.0
}

fn write_settings(page: &mut Page, parts: &Parts) {
    let default = BlockedAnswer::default();
    let response = parts.blocking.response.filter(|it| *it != default.form);
    let ttl = parts.blocking.ttl.filter(|it| *it != default.ttl);
    if response.is_some() || ttl.is_some() {
        page.line(0, "blocking:");
    }
    match response {
        Some(BlockedForm::NullAddress) => page.line(2, "response: null-address"),
        Some(BlockedForm::NxDomain) => page.line(2, "response: nxdomain"),
        None => {}
    }
    if let Some(ttl) = ttl {
        page.line(2, format_args!("ttl: {ttl}"));
    }

    let default = CacheConfig::default();
    let resolver = parts.resolver;
    let serve_stale = resolver.serve_stale.filter(|it| *it != default.serve_stale);
    let prefetch = resolver.prefetch.filter(|it| *it != default.prefetch);
    if serve_stale.is_some() || prefetch.is_some() {
        page.line(0, "resolver:");
    }
    if let Some(time) = serve_stale {
        page.line(2, format_args!("serve_stale: {}s", time.as_secs()));
    }
    if let Some(prefetch) = prefetch {
        page.line(2, format_args!("prefetch: {prefetch}"));
    }
}

fn write_zone(page: &mut Page, zone: &Zone) {
    page.line(2, format_args!("- name: {}", name(&zone.name)));
    // It is always on there, and cannot be turned off.
    if zone.lockdown && !reverse::is_private(&zone.name) {
        page.line(4, "lockdown: true");
    }
    if !zone.lockdown && zone.whole_names != is_home_only(&zone.name) {
        page.line(4, format_args!("whole_names: {}", zone.whole_names));
    }
    if zone.ttl != DEFAULT_TTL {
        page.line(4, format_args!("ttl: {}", zone.ttl));
    }
    page.note(4, zone.note.as_ref());
    if !zone.entries.is_empty() {
        page.line(4, "records:");
    }
    for entry in &zone.entries {
        write_entry(page, zone, entry);
    }
}

fn write_entry(page: &mut Page, zone: &Zone, entry: &Entry) {
    page.line(6, format_args!("- name: {}", name(&entry.name)));
    page.line(8, format_args!("type: {}", entry.data.record_type()));
    match &entry.data {
        Data::A(values) => write_values(page, values.iter().map(ToString::to_string)),
        Data::Aaaa(values) => write_values(page, values.iter().map(ToString::to_string)),
        Data::Cname(target) => page.line(8, format_args!("value: {}", name(target))),
        Data::Txt(values) => write_values(page, values.iter().cloned()),
        Data::Ptr(values) => write_values(page, values.iter().map(plain_name)),
        Data::Srv(values) => {
            page.line(8, "value:");
            for srv in values {
                page.line(10, format_args!("- target: {}", name(&srv.target)));
                page.line(12, format_args!("port: {}", srv.port));
                for (key, value) in [("priority", srv.priority), ("weight", srv.weight)] {
                    if value != 0 {
                        page.line(12, format_args!("{key}: {value}"));
                    }
                }
            }
        }
    }
    if let Some(ttl) = entry.ttl.filter(|ttl| *ttl != zone.ttl) {
        page.line(8, format_args!("ttl: {ttl}"));
    }
    if !entry.ptr {
        page.line(8, "ptr: false");
    }
    page.note(8, entry.note.as_ref());
}

fn write_values(page: &mut Page, values: impl ExactSizeIterator<Item = String>) {
    if values.len() == 1 {
        for value in values {
            page.line(8, format_args!("value: {}", scalar(&value)));
        }
        return;
    }
    page.line(8, "value:");
    for value in values {
        page.line(10, format_args!("- {}", scalar(&value)));
    }
}

/// A name as people write it, without the dot at the end.
pub fn plain_name(name: &Name) -> String {
    let text = name.to_ascii();
    text.strip_suffix('.').unwrap_or(&text).to_owned()
}

fn name(name: &Name) -> String {
    scalar(&plain_name(name))
}

/// Text without quotes if every YAML program reads it as this text, and otherwise in
/// double quotes.
fn scalar(text: &str) -> String {
    let plain = text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/'))
        && !is_word_with_a_meaning(text);
    // An IPv4 address is no number, because it has three dots.
    if plain || text.parse::<std::net::Ipv4Addr>().is_ok() {
        return text.to_owned();
    }
    let mut quoted = String::from("\"");
    for c in text.chars() {
        let _ = match c {
            '"' | '\\' => write!(quoted, "\\{c}"),
            '\n' => write!(quoted, "\\n"),
            '\t' => write!(quoted, "\\t"),
            ' '..='~' => write!(quoted, "{c}"),
            _ if c.is_alphanumeric() => write!(quoted, "{c}"),
            // Line separators, byte order marks and others that YAML treats specially.
            _ => write!(quoted, "\\U{:08X}", u32::from(c)),
        };
    }
    quoted.push('"');
    quoted
}

fn is_word_with_a_meaning(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["null", "true", "false", "yes", "no", "on", "off", "y", "n"].contains(&lower.as_str())
}
