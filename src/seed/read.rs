//! From the tree of a file to its meaning, and all the ways in which it can be wrong.
//!
//! Reading goes on after an error, so that one attempt shows them all.

use std::{collections::HashMap, fmt::Display, net::IpAddr, str::FromStr, time::Duration};

use hickory_proto::rr::{LowerName, Name, RecordType};
use ipnet::IpNet;

use super::{
    Allow, Blocking, Blocklist, DEFAULT_TTL, Data, Entry, Errors, FORMAT_VERSION, Parts, Resolver,
    Reverse, Srv, Zone, is_home_only, shown,
    write::plain_name,
    yaml::{Key, Node, Value},
};
use crate::{
    block::{AllowRule, Source},
    pipeline::BlockedForm,
    zone::{MAX_ALIASES, Zones, reverse},
};

/// The longest TTL: a day. The cache keeps nothing for longer either.
const MAX_TTL: u32 = 86_400;

/// The most characters in a note.
const MAX_NOTE: usize = 1000;

/// The most bytes in one text of a TXT record.
const MAX_TEXT: usize = 4096;

/// The most bytes in all texts of one name, which have to fit in one message.
const MAX_TEXTS: usize = 32 * 1024;

/// The most values of one entry.
const MAX_VALUES: usize = 100;

/// The most networks under `reverse`, each of which can become 128 zones, and the most
/// blocklists, each of which is downloaded on its own.
const MAX_FEW: usize = 100;

/// The most names that a reverse lookup of one address can return, like the most values
/// of an entry. More would make a small question expensive, and with many more the
/// answer does not even fit into TCP.
const MAX_NAMES: usize = 100;

/// The longest name as text.
const MAX_NAME: usize = 253;

/// The longest time that `serve_stale` accepts.
const MAX_TIME: Duration = Duration::from_secs(30 * 86_400);

/// Keys of later milestones. Accepting them now would suggest that they do something.
const RESERVED: [(&str, &str); 1] = [("forward", "forwarding to other resolvers")];

/// Reads the whole file. `None` if it is too broken to say more about it.
pub fn read(root: Node, errors: &mut Errors) -> Option<Parts> {
    let mut parts = Parts::default();
    let mut top = Fields::new(root, "the file", errors)?;
    // First, because everything else depends on it.
    let version = top.take("version");
    match version.map(|node| (node.line, text(node))) {
        None => errors.add(1, "\"version: 1\" is missing"),
        Some((_, Ok(version))) if version == FORMAT_VERSION.to_string() => {}
        Some((line, version)) => {
            let version = version.unwrap_or_default();
            errors.add(
                line,
                format!(
                    "this Binnacle reads version {FORMAT_VERSION} only, not {}",
                    shown(&version)
                ),
            );
            return None;
        }
    }
    for (key, purpose) in RESERVED {
        if let Some(node) = top.take(key) {
            errors.add(
                node.line,
                format!("{key:?} is reserved for {purpose}, which does not exist yet"),
            );
        }
    }

    let mut zones = Vec::new();
    for node in top.list("zones", errors) {
        zones.extend(zone(node, errors));
    }
    let mut seen = Seen::default();
    for node in top.short_list("reverse", errors) {
        let line = node.line;
        if let Some(reverse) = reverse_network(node, errors) {
            let network = reverse.network.to_string();
            seen.check(line, network.clone(), &network, errors);
            parts.reverse.push(reverse);
        }
    }
    parts.allow = rules(top.list("allow", errors), errors, allow);
    let exempt = top.list("private_answers", errors);
    parts.private_answers = rules(exempt, errors, private_answer);
    let mut seen = Seen::default();
    for node in top.short_list("blocklists", errors) {
        let line = node.line;
        if let Some(list) = blocklist(node, errors) {
            // Not the URL, which may contain a token.
            seen.check(line, list.source.url.to_string(), "this list", errors);
            parts.blocklists.push(list);
        }
    }
    if let Some(fields) = top.map("blocking", errors) {
        parts.blocking = blocking(fields, errors);
    }
    if let Some(fields) = top.map("resolver", errors) {
        parts.resolver = resolver(fields, errors);
    }
    top.finish(errors);

    let aliases = check_zones(&zones, errors);
    let mut lines = Vec::new();
    for located in zones {
        parts.zones.push(located.zone);
        lines.push(located.lines);
    }
    // Aliases can lead through wildcards and several zones, and not every address has
    // generated names, so the real thing has to say.
    let busy = busy_addresses(&parts.zones, &lines);
    if errors.is_empty() && !(aliases.is_empty() && busy.is_empty()) {
        let built = Zones::build(&parts.zones, &parts.reverse, 0);
        for (line, name) in aliases {
            if built.is_endless(&name) {
                let message = format!(
                    "the alias {} leads in a circle, or through more than {MAX_ALIASES} others",
                    plain_name(&name)
                );
                errors.add(line, message);
            }
        }
        for (line, address) in busy {
            let names = built.names_of(address);
            if names > MAX_NAMES {
                let message = format!(
                    "{address} has {names} names, and a reverse lookup can return {MAX_NAMES} at \
                     most; add \"ptr: false\" to the records whose names it need not return"
                );
                errors.add(line, message);
            }
        }
    }
    Some(parts)
}

/// Addresses that may have more than [`MAX_NAMES`] names, with the line of the first
/// one too many.
fn busy_addresses(zones: &[Zone], lines: &[Vec<usize>]) -> Vec<(usize, IpAddr)> {
    let mut names: HashMap<IpAddr, usize> = HashMap::new();
    let mut busy = Vec::new();
    for (zone, lines) in zones.iter().zip(lines) {
        for (entry, line) in zone
            .entries
            .iter()
            .zip(lines)
            .filter(|(entry, _)| entry.ptr)
        {
            let addresses: Vec<IpAddr> = match &entry.data {
                Data::A(all) => all.iter().copied().map(IpAddr::from).collect(),
                Data::Aaaa(all) => all.iter().copied().map(IpAddr::from).collect(),
                _ => continue,
            };
            for address in addresses {
                let count = names.entry(address).or_default();
                *count += 1;
                if *count == MAX_NAMES + 1 {
                    busy.push((*line, address));
                }
            }
        }
    }
    busy
}

/// Keys that must be different, with the line of the first.
#[derive(Default)]
struct Seen(HashMap<String, usize>);

impl Seen {
    fn check(&mut self, line: usize, key: String, what: &str, errors: &mut Errors) {
        if let Some(first) = self.0.get(&key) {
            errors.add(line, format!("{what} is in line {first} already"));
        } else {
            self.0.insert(key, line);
        }
    }
}

/// The fields of a mapping that have not been looked at yet.
struct Fields {
    line: usize,
    what: &'static str,
    left: Vec<(Key, Node)>,
    known: Vec<&'static str>,
}

impl Fields {
    fn new(node: Node, what: &'static str, errors: &mut Errors) -> Option<Self> {
        let Value::Map(left) = node.value else {
            let message = format!("{what} has to be written as \"key: value\"");
            errors.add(node.line, message);
            return None;
        };
        Some(Self {
            line: node.line,
            what,
            left,
            known: Vec::new(),
        })
    }

    fn take(&mut self, key: &'static str) -> Option<Node> {
        self.known.push(key);
        let place = self.left.iter().position(|(found, _)| found.text == key)?;
        Some(self.left.swap_remove(place).1)
    }

    /// Takes a field and reads its text. A field that is there but wrong is an error,
    /// and then `None` as well.
    fn read<T>(
        &mut self,
        key: &'static str,
        errors: &mut Errors,
        read: impl FnOnce(&str) -> Result<T, String>,
    ) -> Option<T> {
        let node = self.take(key)?;
        let line = node.line;
        text(node)
            .and_then(|text| read(&text))
            .map_err(|reason| errors.add(line, format!("{key}: {reason}")))
            .ok()
    }

    /// The same for a field that has to be there.
    fn need<T>(
        &mut self,
        key: &'static str,
        errors: &mut Errors,
        read: impl FnOnce(&str) -> Result<T, String>,
    ) -> Option<T> {
        self.demand(key, errors);
        self.read(key, errors, read)
    }

    /// Reports a missing field.
    fn demand(&self, key: &str, errors: &mut Errors) {
        if !self.left.iter().any(|(found, _)| found.text == key) {
            errors.add(self.line, format!("{} needs {key:?}", self.what));
        }
    }

    fn list(&mut self, key: &'static str, errors: &mut Errors) -> Vec<Node> {
        match self.take(key) {
            None => Vec::new(),
            Some(Node {
                value: Value::List(items),
                ..
            }) => items,
            Some(node) => {
                let message = format!("{key} has to be a list; leave it out if it is empty");
                errors.add(node.line, message);
                Vec::new()
            }
        }
    }

    /// A list of at most [`MAX_FEW`] entries.
    fn short_list(&mut self, key: &'static str, errors: &mut Errors) -> Vec<Node> {
        let mut items = self.list(key, errors);
        if let Some(first) = items.get(MAX_FEW) {
            errors.add(
                first.line,
                format!("{key} can have {MAX_FEW} entries at most"),
            );
            items.truncate(MAX_FEW);
        }
        items
    }

    fn map(&mut self, key: &'static str, errors: &mut Errors) -> Option<Self> {
        let node = self.take(key)?;
        Self::new(node, key, errors)
    }

    fn note(&mut self, errors: &mut Errors) -> Option<String> {
        self.read("note", errors, |note| {
            if note.chars().count() > MAX_NOTE {
                return Err(format!("at most {MAX_NOTE} characters"));
            }
            printable(note)
        })
    }

    /// Reports every field that nobody asked for.
    fn finish(mut self, errors: &mut Errors) {
        self.known.sort_unstable();
        for (key, _) in &self.left {
            let message = format!(
                "{} has no key {}; there are: {}",
                self.what,
                shown(&key.text),
                self.known.join(", ")
            );
            errors.add(key.line, message);
        }
    }
}

fn text(node: Node) -> Result<String, String> {
    match node.value {
        Value::Text(text) => Ok(text),
        Value::Empty => Err("a value is missing; if it is text, put it in quotes".to_owned()),
        Value::List(_) | Value::Map(_) => Err("this has to be a single value".to_owned()),
    }
}

/// Text that can be shown and written out again.
fn printable(text: &str) -> Result<String, String> {
    if text.is_empty() {
        return Err("it is empty".to_owned());
    }
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err("it contains a control character".to_owned());
    }
    Ok(text.to_owned())
}

fn switch(text: &str) -> Result<bool, String> {
    match text {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{} has to be true or false", shown(text))),
    }
}

fn number<T: FromStr + PartialOrd + Display>(min: T, max: T, text: &str) -> Result<T, String> {
    // A sign or a leading zero can mean something else to other programs.
    let plain = text.bytes().all(|byte| byte.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    text.parse()
        .ok()
        .filter(|number| plain && *number >= min && *number <= max)
        .ok_or_else(|| {
            let shown = shown(text);
            format!("{shown} has to be a whole number from {min} to {max}")
        })
}

fn ttl(text: &str) -> Result<u32, String> {
    number(0, MAX_TTL, text)
}

/// Reads a time such as `24h`.
fn time(text: &str) -> Result<Duration, String> {
    [("s", 1), ("m", 60), ("h", 3600), ("d", 86_400)]
        .into_iter()
        .find_map(|(unit, seconds)| {
            let count: u64 = number(0, u64::MAX, text.strip_suffix(unit)?).ok()?;
            Some(Duration::from_secs(count.checked_mul(seconds)?))
        })
        .filter(|time| *time <= MAX_TIME)
        .ok_or_else(|| {
            let days = MAX_TIME.as_secs() / 86_400;
            let shown = shown(text);
            format!("{shown} has to be a time such as 90s, 30m, 24h or 7d, at most {days}d")
        })
}

/// Reads a full name, in plain letters or as an international one. Keeps the case of
/// plain letters.
fn name(text: &str) -> Result<Name, String> {
    let wrong = |reason: &str| Err(format!("{} is not a name: {reason}", shown(text)));
    let whole = text.strip_suffix('.').unwrap_or(text);
    // Before decoding, which takes time that grows with the square of the length of a
    // label. No label gets shorter by it.
    if whole.split('.').any(|label| label.chars().count() > 63) {
        return wrong("a part between two dots has more than 63 characters");
    }
    if whole.chars().count() > MAX_NAME {
        return wrong("it is longer than 253 characters");
    }
    let ascii = if whole.is_ascii() {
        whole.to_owned()
    } else {
        // A backslash would start an escape.
        match Name::from_utf8(whole) {
            Ok(name) if !whole.contains('\\') => plain_name(&name),
            _ => return wrong("it is not a valid international name"),
        }
    };
    if ascii.len() > MAX_NAME {
        return wrong("it is longer than 253 characters");
    }
    for label in ascii.split('.') {
        if label.is_empty() {
            return wrong("a part is empty");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return wrong("only letters, digits, \"-\" and \"_\" are possible between the dots");
        }
    }
    let last = ascii.rsplit('.').next().unwrap_or_default();
    if last.bytes().all(|byte| byte.is_ascii_digit()) {
        return wrong("it looks like an address");
    }
    absolute(&ascii)
}

/// Reads the name of an entry, whose first label can be `*`.
fn owner(text: &str) -> Result<Name, String> {
    let Some(parent) = text.strip_prefix("*.") else {
        return name(text);
    };
    let whole = format!("*.{}", plain_name(&name(parent)?));
    if whole.len() > MAX_NAME {
        return Err(format!("{} is longer than 253 characters", shown(text)));
    }
    absolute(&whole)
}

fn absolute(ascii: &str) -> Result<Name, String> {
    let mut name = Name::from_ascii(ascii)
        .map_err(|error| format!("{} is not a name: {error}", shown(ascii)))?;
    name.set_fqdn(true);
    Ok(name)
}

/// A zone and where it and its entries are.
struct Located {
    line: usize,
    zone: Zone,
    /// One for each entry.
    lines: Vec<usize>,
}

fn zone(node: Node, errors: &mut Errors) -> Option<Located> {
    let line = node.line;
    let mut fields = Fields::new(node, "a zone", errors)?;
    let name = fields.need("name", errors, |text| {
        let name = name(text)?;
        match too_wide(&name) {
            Some(reason) => Err(reason.to_owned()),
            None => Ok(name),
        }
    });
    let lockdown = fields.read("lockdown", errors, switch);
    let whole_names = fields.read("whole_names", errors, switch);
    let ttl = fields.read("ttl", errors, ttl).unwrap_or(DEFAULT_TTL);
    let note = fields.note(errors);
    let mut entries = Vec::new();
    let mut lines = Vec::new();
    for node in fields.list("records", errors) {
        let line = node.line;
        if let Some(entry) = entry(node, errors) {
            entries.push(entry);
            lines.push(line);
        }
    }
    fields.finish(errors);
    let name = name?;
    // Otherwise questions about private addresses would go out.
    let private = reverse::is_private(&name);
    if private && lockdown == Some(false) {
        let message = "lockdown is always on in the reverse zones of private networks, because \
                       public DNS knows nothing about them";
        errors.add(line, message);
    }
    let lockdown = lockdown.unwrap_or(private);
    if lockdown && whole_names == Some(false) {
        let message = "\"whole_names: false\" contradicts lockdown, in which nothing is looked \
                       up publicly";
        errors.add(line, message);
    }
    Some(Located {
        line,
        zone: Zone {
            lockdown,
            whole_names: lockdown || whole_names.unwrap_or_else(|| is_home_only(&name)),
            name,
            ttl,
            note,
            entries,
        },
        lines,
    })
}

/// Why a zone would take in names that belong to others. With lockdown, a zone `com`
/// would cut off half of the Internet.
fn too_wide(name: &Name) -> Option<&'static str> {
    if name.num_labels() == 1 {
        return (!is_home_only(name)).then_some(
            "a zone needs at least two parts, such as home.arpa, unless it is one of the names \
             that exist only at home: corp, home, internal, intranet, lan, local, localdomain, \
             private, test",
        );
    }
    let arpa = |zone: &str| Name::from_ascii(zone).is_ok_and(|zone| zone.zone_of(name));
    // As for "reverse": a prefix of 8 or 32 bits, unless it is a private network.
    let wide = (arpa("in-addr.arpa.") && name.num_labels() < 3)
        || (arpa("ip6.arpa.") && name.num_labels() < 10 && !reverse::is_private(name));
    wide.then_some("a reverse zone cannot be larger than /8 for IPv4 and /32 for IPv6")
}

fn entry(node: Node, errors: &mut Errors) -> Option<Entry> {
    let line = node.line;
    let mut fields = Fields::new(node, "a record", errors)?;
    let name = fields.need("name", errors, owner);
    let ttl = fields.read("ttl", errors, ttl);
    let kind = fields.need("type", errors, |text| match text {
        "A" => Ok(RecordType::A),
        "AAAA" => Ok(RecordType::AAAA),
        "CNAME" => Ok(RecordType::CNAME),
        "TXT" => Ok(RecordType::TXT),
        "SRV" => Ok(RecordType::SRV),
        "PTR" => Ok(RecordType::PTR),
        _ => Err(format!(
            "{} has to be A, AAAA, CNAME, TXT, SRV or PTR",
            shown(text)
        )),
    });
    let ptr = fields.read("ptr", errors, switch);
    let note = fields.note(errors);
    fields.demand("value", errors);
    let data = fields
        .take("value")
        .zip(kind)
        .and_then(|(value, kind)| data(value, kind, errors));
    fields.finish(errors);
    let (name, data) = (name?, data?);

    let kind = data.record_type();
    let is_address = matches!(kind, RecordType::A | RecordType::AAAA);
    if ptr.is_some() && (!is_address || name.is_wildcard()) {
        let message = "\"ptr\" is only for A and AAAA records without a wildcard";
        errors.add(line, message);
    }
    if name.is_wildcard() && matches!(kind, RecordType::SRV | RecordType::PTR) {
        errors.add(line, format!("a wildcard cannot be of type {kind}"));
    } else if kind == RecordType::SRV
        && (name.num_labels() < 3 || !name.iter().take(2).all(|label| label.starts_with(b"_")))
    {
        let message = "the name of an SRV record begins with service and protocol, such as \
                       _smb._tcp.nas.home.arpa";
        errors.add(line, message);
    }
    Some(Entry {
        name,
        ttl,
        data,
        ptr: ptr.unwrap_or(true),
        note,
    })
}

fn data(node: Node, kind: RecordType, errors: &mut Errors) -> Option<Data> {
    let line = node.line;
    let values = match node.value {
        Value::List(values) => values,
        value => vec![Node { line, value }],
    };
    if values.is_empty() || values.len() > MAX_VALUES {
        errors.add(line, format!("value: from 1 to {MAX_VALUES} are possible"));
        return None;
    }
    if kind == RecordType::CNAME && values.len() > 1 {
        errors.add(line, "value: an alias has only one target");
        return None;
    }
    Some(match kind {
        RecordType::A => Data::A(all(values, errors, |value| {
            let error = |_| format!("{} is not an IPv4 address", shown(value));
            value.parse().map_err(error)
        })?),
        RecordType::AAAA => Data::Aaaa(all(values, errors, |value| {
            let error = |_| format!("{} is not an IPv6 address", shown(value));
            value.parse().map_err(error)
        })?),
        RecordType::CNAME => Data::Cname(all(values, errors, name)?.pop()?),
        RecordType::PTR => Data::Ptr(all(values, errors, name)?),
        RecordType::SRV => Data::Srv(sorted(values, errors, srv)?),
        _ => {
            let texts = all(values, errors, |value| {
                if value.len() > MAX_TEXT {
                    return Err(format!("at most {MAX_TEXT} bytes"));
                }
                printable(value)
            })?;
            if texts.iter().map(String::len).sum::<usize>() > MAX_TEXTS {
                let message = format!("value: at most {MAX_TEXTS} bytes for one name");
                errors.add(line, message);
                return None;
            }
            Data::Txt(texts)
        }
    })
}

/// Reads every value from its text.
fn all<T: Ord>(
    values: Vec<Node>,
    errors: &mut Errors,
    read: impl Fn(&str) -> Result<T, String>,
) -> Option<Vec<T>> {
    sorted(values, errors, |node, errors| {
        let line = node.line;
        text(node)
            .and_then(|text| read(&text))
            .map_err(|reason| errors.add(line, format!("value: {reason}")))
            .ok()
    })
}

/// Reads every value, and refuses one that is there twice. `None` if any is wrong.
fn sorted<T: Ord>(
    values: Vec<Node>,
    errors: &mut Errors,
    read: impl Fn(Node, &mut Errors) -> Option<T>,
) -> Option<Vec<T>> {
    let count = values.len();
    let mut good = Vec::with_capacity(count);
    for node in values {
        let line = node.line;
        if let Some(value) = read(node, errors) {
            if good.contains(&value) {
                errors.add(line, "value: this one is there twice");
            } else {
                good.push(value);
            }
        }
    }
    good.sort();
    (good.len() == count).then_some(good)
}

fn srv(node: Node, errors: &mut Errors) -> Option<Srv> {
    let mut fields = Fields::new(node, "the value of an SRV record", errors)?;
    let any = |text: &str| number(0, u16::MAX, text);
    let target = fields.need("target", errors, name);
    let port = fields.need("port", errors, |text| number(1, u16::MAX, text));
    let priority = fields.read("priority", errors, any).unwrap_or(0);
    let weight = fields.read("weight", errors, any).unwrap_or(0);
    fields.finish(errors);
    Some(Srv {
        priority,
        weight,
        port: port?,
        target: target?,
    })
}

fn reverse_network(node: Node, errors: &mut Errors) -> Option<Reverse> {
    let mut fields = Fields::new(node, "an entry of \"reverse\"", errors)?;
    let network = fields.need("network", errors, |text| {
        let shown = shown(text);
        let network: IpNet = text.parse().map_err(|_| {
            format!("{shown} has to be a network such as 2001:db8:1::/48 or 203.0.113.0/24")
        })?;
        if network != network.trunc() {
            return Err(format!("{shown} has to be written {}", network.trunc()));
        }
        let least = reverse::shortest_prefix(network);
        if network.prefix_len() < least {
            return Err(format!("{shown} is too large; it can be /{least} at most"));
        }
        Ok(network)
    });
    let note = fields.note(errors);
    fields.finish(errors);
    network.map(|network| Reverse { network, note })
}

/// Reads a list of names that must all be different.
fn rules(
    nodes: Vec<Node>,
    errors: &mut Errors,
    read: fn(Node, &mut Errors) -> Option<Allow>,
) -> Vec<Allow> {
    let mut seen = Seen::default();
    let mut found = Vec::new();
    for node in nodes {
        let line = node.line;
        if let Some(allow) = read(node, errors) {
            let rule = allow.rule.to_string();
            seen.check(line, rule.clone(), &rule, errors);
            found.push(allow);
        }
    }
    found
}

fn allow(node: Node, errors: &mut Errors) -> Option<Allow> {
    rule(node, "an entry of \"allow\"", errors, |_| Ok(()))
}

fn private_answer(node: Node, errors: &mut Errors) -> Option<Allow> {
    rule(node, "an entry of \"private_answers\"", errors, |text| {
        let name = name(text.strip_prefix("*.").unwrap_or(text))?;
        // Otherwise one entry would switch the protection off for everybody in "com".
        match too_wide(&name) {
            Some(reason) => Err(reason.replacen("a zone", "it", 1)),
            None => Ok(()),
        }
    })
}

fn rule(
    node: Node,
    what: &'static str,
    errors: &mut Errors,
    check: impl FnOnce(&str) -> Result<(), String>,
) -> Option<Allow> {
    let mut fields = Fields::new(node, what, errors)?;
    let rule = fields.need("name", errors, |text| {
        check(text)?;
        AllowRule::from_str(text).map_err(|error| format!("{}: {error}", shown(text)))
    });
    let note = fields.note(errors);
    fields.finish(errors);
    rule.map(|rule| Allow { rule, note })
}

fn blocklist(node: Node, errors: &mut Errors) -> Option<Blocklist> {
    let mut fields = Fields::new(node, "a blocklist", errors)?;
    let format = fields.read("format", errors, |text| match text {
        "auto" | "hosts" | "domains" => Ok(text.to_owned()),
        _ => Err(format!("{} has to be auto, hosts or domains", shown(text))),
    });
    let format = format.unwrap_or_else(|| "auto".to_owned());
    // The message must not repeat the URL, which may contain a token.
    let source = fields.need("url", errors, |url| {
        Source::from_str(&format!("{format}={url}")).map_err(|_| {
            "it has to be a URL without a user name or password, such as \
             https://example.com/list.txt"
                .to_owned()
        })
    });
    let note = fields.note(errors);
    fields.finish(errors);
    source.map(|source| Blocklist { source, note })
}

fn blocking(mut fields: Fields, errors: &mut Errors) -> Blocking {
    let response = fields.read("response", errors, |text| match text {
        "null-address" => Ok(BlockedForm::NullAddress),
        "nxdomain" => Ok(BlockedForm::NxDomain),
        _ => Err(format!(
            "{} has to be null-address or nxdomain",
            shown(text)
        )),
    });
    let ttl = fields.read("ttl", errors, ttl);
    fields.finish(errors);
    Blocking { response, ttl }
}

fn resolver(mut fields: Fields, errors: &mut Errors) -> Resolver {
    fields.read("mode", errors, |text| match text {
        "recursive" => Ok(()),
        _ => Err(format!(
            "{} has to be recursive, which is all there is so far",
            shown(text)
        )),
    });
    let serve_stale = fields.read("serve_stale", errors, time);
    let prefetch = fields.read("prefetch", errors, switch);
    fields.finish(errors);
    Resolver {
        serve_stale,
        prefetch,
    }
}

/// Checks everything that takes more than one entry to see. Returns the aliases and
/// their lines.
fn check_zones(zones: &[Located], errors: &mut Errors) -> Vec<(usize, Name)> {
    let mut known: HashMap<LowerName, usize> = HashMap::new();
    for located in zones {
        let name = LowerName::new(&located.zone.name);
        if let Some(first) = known.get(&name) {
            let name = plain_name(&located.zone.name);
            let message = format!("the zone {name} is in line {first} already");
            errors.add(located.line, message);
        } else {
            known.insert(name, located.line);
        }
    }

    let mut aliases = Vec::new();
    // For each name the types it has, with their lines.
    let mut types: HashMap<LowerName, Vec<(RecordType, usize)>> = HashMap::new();
    for located in zones {
        let zone = &located.zone.name;
        for (entry, line) in located.zone.entries.iter().zip(&located.lines) {
            let line = *line;
            if let Some(message) = misplaced(&entry.name, zone, &known) {
                errors.add(line, message);
                continue;
            }
            let kind = entry.data.record_type();
            let others = types.entry(LowerName::new(&entry.name)).or_default();
            if let Some(message) = conflict(&entry.name, kind, others) {
                errors.add(line, message);
                continue;
            }
            others.push((kind, line));
            if kind == RecordType::CNAME {
                aliases.push((line, entry.name.clone()));
                if entry.name == *zone {
                    let message = "the name of the zone itself cannot be an alias (CNAME); use A \
                                   and AAAA";
                    errors.add(line, message);
                }
            }
        }
    }
    aliases
}

/// What is wrong if a name has these types already.
fn conflict(name: &Name, kind: RecordType, others: &[(RecordType, usize)]) -> Option<String> {
    let shown = plain_name(name);
    if let Some((_, first)) = others.iter().find(|(other, _)| *other == kind) {
        return Some(format!(
            "{shown} has type {kind} in line {first} already; one entry holds all values, as in \
             \"value: [one, two]\""
        ));
    }
    // If there is an alias, it is alone, or this has been reported already.
    let (other, first) = others.first()?;
    (kind == RecordType::CNAME || *other == RecordType::CNAME).then(|| {
        format!(
            "{shown} cannot have type {kind} here and type {other} in line {first}: an alias \
             (CNAME) has to be the only record of its name"
        )
    })
}

/// What is wrong if this is not the zone that an entry belongs to.
fn misplaced(name: &Name, zone: &Name, zones: &HashMap<LowerName, usize>) -> Option<String> {
    let shown = plain_name(name);
    if !zone.zone_of(name) {
        let zone = plain_name(zone);
        return Some(format!(
            "{shown} is not in the zone {zone}; names are written in full, such as \
             nas.{zone}"
        ));
    }
    let mut closest = LowerName::new(name);
    while !zones.contains_key(&closest) && !closest.is_root() {
        closest = closest.base_name();
    }
    let closest = Name::from(&closest);
    (closest != *zone).then(|| {
        let closest = plain_name(&closest);
        format!("{shown} belongs to the zone {closest}, which is in this file too")
    })
}
