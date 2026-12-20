//! Unified diffs of the files tighten and policy changes rewrite.

/// A unified diff of `old` and `new` labelled `name`; empty when they are equal.
pub fn unified(old: &str, new: &str, name: &str) -> String {
    if old == new {
        return String::new();
    }
    similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(2)
        .header(name, &format!("{name} (new)"))
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diffs() {
        assert_eq!(unified("a\n", "a\n", "x"), "");
        let d = unified("a\nb\nc\n", "a\nB\nc\n", "x.toml");
        assert!(d.starts_with("--- x.toml\n+++ x.toml (new)\n"));
        assert!(d.contains("-b\n+B\n"));
    }
}
