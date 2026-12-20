//! vault-gate's shared model. Every other crate builds on these types and traits; see
//! docs/DESIGN.md for what each one means.

pub mod audit;
pub mod catalogue;
pub mod challenge;
pub mod config;
pub mod error;
pub mod fsio;
pub mod ids;
pub mod plan;
pub mod plugin;
pub mod policy;
pub mod posture;
pub mod request;
pub mod store;

pub use error::{Error, Result};

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse a duration such as `90s`, `15m`, `24h`, `7d`, or a bare number of seconds.
pub fn parse_duration(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(Error::Invalid("empty duration".into()));
    }
    let (num, mult) = match s.char_indices().last() {
        Some((i, 's')) => (&s[..i], 1),
        Some((i, 'm')) => (&s[..i], 60),
        Some((i, 'h')) => (&s[..i], 3600),
        Some((i, 'd')) => (&s[..i], 86_400),
        _ => (s, 1),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| Error::Invalid(format!("not a duration: {s}")))?;
    n.checked_mul(mult)
        .ok_or_else(|| Error::Invalid(format!("duration too large: {s}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("24h").unwrap(), 86_400);
        assert_eq!(parse_duration("7d").unwrap(), 604_800);
        assert_eq!(parse_duration("42").unwrap(), 42);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("h").is_err());
        assert!(parse_duration("5w").is_err());
    }
}
