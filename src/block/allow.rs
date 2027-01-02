//! Names that are never blocked.

use std::{collections::HashMap, fmt, str::FromStr, sync::Arc};

use hickory_proto::rr::LowerName;

use super::name::WireName;

/// One allowed name: `example.com` for just that name, or `*.example.com` for
/// the name and everything under it. Two are equal if they match the same names, however
/// those are written.
#[derive(Clone, Debug)]
pub struct AllowRule {
    /// The name as on the wire.
    name: Box<[u8]>,
    /// Whether names under it are allowed too.
    subdomains: bool,
    /// How the rule is written, in lower case and without a dot at the end.
    text: Arc<str>,
}

impl PartialEq for AllowRule {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.subdomains == other.subdomains
    }
}

impl Eq for AllowRule {}

/// Text that is not an [`AllowRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("it has to be a domain name, such as example.com, or *.example.com to include subdomains")]
pub struct InvalidRule;

impl FromStr for AllowRule {
    type Err = InvalidRule;

    fn from_str(text: &str) -> Result<Self, InvalidRule> {
        let (name, subdomains) = match text.strip_prefix("*.") {
            Some(name) => (name, true),
            None => (text, false),
        };
        let wire = WireName::from_text(name.as_bytes()).map_err(|_| InvalidRule)?;
        let name = name.strip_suffix('.').unwrap_or(name).to_lowercase();
        let star = if subdomains { "*." } else { "" };
        Ok(Self {
            name: wire.as_bytes().into(),
            subdomains,
            text: format!("{star}{name}").into(),
        })
    }
}

impl fmt::Display for AllowRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// All allowed names.
#[derive(Debug, Default)]
pub struct AllowRules {
    exact: HashMap<Box<[u8]>, Arc<str>>,
    subdomains: HashMap<Box<[u8]>, Arc<str>>,
}

impl FromIterator<AllowRule> for AllowRules {
    fn from_iter<T: IntoIterator<Item = AllowRule>>(rules: T) -> Self {
        let mut all = Self::default();
        for rule in rules {
            let map = if rule.subdomains {
                &mut all.subdomains
            } else {
                &mut all.exact
            };
            map.insert(rule.name, rule.text);
        }
        all
    }
}

impl AllowRules {
    /// The rule that allows this name, if there is one. An exact rule comes first,
    /// and then the one with the longest name.
    pub fn find(&self, name: &LowerName) -> Option<Arc<str>> {
        if self.exact.is_empty() && self.subdomains.is_empty() {
            return None;
        }
        let name = WireName::from(name);
        self.exact
            .get(name.as_bytes())
            .or_else(|| (0..name.labels()).find_map(|skip| self.subdomains.get(name.parent(skip))))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(rules: &[&str], name: &str) -> Option<String> {
        let rules: AllowRules = rules.iter().map(|rule| rule.parse().unwrap()).collect();
        rules
            .find(&name.parse().unwrap())
            .map(|rule| rule.to_string())
    }

    #[test]
    fn rules_are_exact_unless_they_begin_with_a_star() {
        for (rule, name, allowed) in [
            ("example.com", "example.com.", true),
            ("Example.COM.", "EXAMPLE.com.", true),
            ("example.com", "www.example.com.", false),
            ("*.example.com", "example.com.", true),
            ("*.example.com", "a.b.example.com.", true),
            ("*.example.com", "notexample.com.", false),
            ("*.example.com", "com.", false),
            ("münchen.example", "xn--mnchen-3ya.example.", true),
        ] {
            assert_eq!(found(&[rule], name).is_some(), allowed, "{rule} {name}");
        }
        assert_eq!(found(&[], "example.com."), None);
    }

    #[test]
    fn the_closest_rule_is_the_one_named() {
        let rules = ["*.com", "*.Example.com.", "www.example.com"];
        for (name, rule) in [
            ("www.example.com.", "www.example.com"),
            ("ads.example.com.", "*.example.com"),
            ("other.com.", "*.com"),
        ] {
            assert_eq!(found(&rules, name).as_deref(), Some(rule));
        }
    }

    #[test]
    fn a_rule_that_could_mean_something_else_is_refused() {
        for text in [
            "",
            "*",
            "*.",
            ".",
            "*example.com",
            "ads.*.example.com",
            "*.*.example.com",
            "https://example.com/",
            "192.0.2.1",
        ] {
            assert_eq!(text.parse::<AllowRule>(), Err(InvalidRule), "{text:?}");
        }
    }
}
