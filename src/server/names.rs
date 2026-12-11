//! Tunnel name rules: a tunnel is always served on `<name>.<DOMAIN>`.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NameError {
    #[error(
        "Tunnel name must be a DNS label: lowercase letters, digits and '-', 1-63 chars, not starting or ending with '-'"
    )]
    Invalid,

    #[error("Tunnel name \"{0}\" is reserved")]
    Reserved(String),
}

/// Checks `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
pub fn is_valid_label(name: &str) -> bool {
    let bytes = name.as_bytes();
    let allowed = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-';

    (1..=63).contains(&bytes.len())
        && bytes.iter().all(allowed)
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

/// Domain-aware name rules shared by the API and the legacy import.
#[derive(Debug, Clone)]
pub struct NameRules {
    domain: String,
    reserved: Option<String>,
}

impl NameRules {
    /// `panel_domain`'s label is reserved when it lives directly under `domain`.
    pub fn new(domain: &str, panel_domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            reserved: label_under(panel_domain, domain).map(str::to_owned),
        }
    }

    pub fn validate(&self, name: &str) -> Result<(), NameError> {
        if !is_valid_label(name) {
            return Err(NameError::Invalid);
        }
        if self.reserved.as_deref() == Some(name) {
            return Err(NameError::Reserved(name.to_owned()));
        }
        Ok(())
    }

    pub fn domain_of(&self, name: &str) -> String {
        format!("{name}.{}", self.domain)
    }

    /// Maps a request host (`<name>.<DOMAIN>`) back to the tunnel name.
    pub fn name_of<'a>(&self, host: &'a str) -> Option<&'a str> {
        label_under(host, &self.domain)
    }
}

/// Returns `label` if `host` is exactly `<label>.<domain>` with a single label.
fn label_under<'a>(host: &'a str, domain: &str) -> Option<&'a str> {
    let label = host.strip_suffix(domain)?.strip_suffix('.')?;
    (!label.is_empty() && !label.contains('.')).then_some(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_labels() {
        for name in ["a", "wls", "debica-open", "0", "a1-b2", &"a".repeat(63)] {
            assert!(is_valid_label(name), "{name}");
        }
    }

    #[test]
    fn invalid_labels() {
        for name in [
            "",
            "-a",
            "a-",
            "A",
            "a.b",
            "a_b",
            "a b",
            "ą",
            "127.0.0.1:5173",
            "https://cfl.fkmtime.com",
            "x@example.com",
            &"a".repeat(64),
        ] {
            assert!(!is_valid_label(name), "{name:?}");
        }
    }

    #[test]
    fn panel_label_is_reserved() {
        let rules = NameRules::new("fkmtime.com", "panel.fkmtime.com");
        assert_eq!(
            rules.validate("panel"),
            Err(NameError::Reserved("panel".into()))
        );
        assert_eq!(rules.validate("wls"), Ok(()));
        assert_eq!(rules.validate("Bad"), Err(NameError::Invalid));
    }

    #[test]
    fn panel_outside_domain_reserves_nothing() {
        let rules = NameRules::new("fkmtime.com", "fkmtime.com");
        assert_eq!(rules.validate("panel"), Ok(()));
        let rules = NameRules::new("fkmtime.com", "panel.other.com");
        assert_eq!(rules.validate("panel"), Ok(()));
    }

    #[test]
    fn host_to_name() {
        let rules = NameRules::new("fkmtime.com", "panel.fkmtime.com");
        assert_eq!(rules.name_of("wls.fkmtime.com"), Some("wls"));
        assert_eq!(rules.name_of("a.b.fkmtime.com"), None);
        assert_eq!(rules.name_of("fkmtime.com"), None);
        assert_eq!(rules.name_of("xfkmtime.com"), None);
        assert_eq!(rules.name_of("wls.other.com"), None);
        assert_eq!(rules.domain_of("wls"), "wls.fkmtime.com");
    }
}
