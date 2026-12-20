//! The words of a notification. Only the client, the operation and the link: never arguments,
//! reasons or secret values, which a `Notice` does not carry in the first place.

use gate_core::plugin::Notice;

use crate::util::clean;

/// The one-line message for a notice.
pub fn message(n: &Notice) -> String {
    message_with(n, |s| s.to_string())
}

/// The message with `escape` applied to the client and operation names, for a channel that reads
/// markup in text. The link and the fixed words are left as they are.
pub fn message_with(n: &Notice, escape: impl Fn(&str) -> String) -> String {
    let url = clean(&n.url);
    let (op, client) = (clean(&n.operation), clean(&n.client));
    let known = !op.is_empty() && !client.is_empty();
    let (op, client) = (escape(&op), escape(&client));
    match (n.event.as_str(), known) {
        ("new", true) => format!("vault-gate: {client} asks to run {op}. Approve or reject: {url}"),
        ("new", false) => format!("vault-gate: a request is waiting: {url}"),
        ("test", _) => format!("vault-gate: test notification. Approval pages open at {url}"),
        ("approved", true) => format!("vault-gate: {op} for {client} was approved: {url}"),
        ("rejected", true) => format!("vault-gate: {op} for {client} was rejected: {url}"),
        ("done", true) => format!("vault-gate: {op} for {client} is done: {url}"),
        ("failed", true) => format!("vault-gate: {op} for {client} failed: {url}"),
        ("approved", false) => format!("vault-gate: a request was approved: {url}"),
        ("rejected", false) => format!("vault-gate: a request was rejected: {url}"),
        ("done", false) => format!("vault-gate: a request is done: {url}"),
        ("failed", false) => format!("vault-gate: a request failed: {url}"),
        (other, _) => format!("vault-gate: request update ({}): {url}", clean(other)),
    }
}

/// A short subject line for channels that have one.
pub fn title(n: &Notice) -> String {
    match n.event.as_str() {
        "new" => "vault-gate: approval needed".into(),
        "test" => "vault-gate: test".into(),
        other => format!("vault-gate: request {}", clean(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(event: &str, op: &str, client: &str) -> Notice {
        Notice {
            request_id: "r1".into(),
            operation: op.into(),
            client: client.into(),
            url: "https://gate.example.com/r/r1".into(),
            event: event.into(),
        }
    }

    #[test]
    fn new_with_operation() {
        assert_eq!(
            message(&notice("new", "read-backup-key", "alice-laptop")),
            "vault-gate: alice-laptop asks to run read-backup-key. Approve or reject: https://gate.example.com/r/r1"
        );
    }

    #[test]
    fn new_without_operation() {
        assert_eq!(
            message(&notice("new", "", "")),
            "vault-gate: a request is waiting: https://gate.example.com/r/r1"
        );
        // A half-known notice does not leak the half it has.
        assert_eq!(
            message(&notice("new", "op", "")),
            "vault-gate: a request is waiting: https://gate.example.com/r/r1"
        );
    }

    #[test]
    fn other_events() {
        assert!(message(&notice("approved", "op", "bob")).contains("op for bob was approved"));
        assert!(message(&notice("rejected", "op", "bob")).contains("was rejected"));
        assert!(message(&notice("done", "op", "bob")).contains("is done"));
        assert!(message(&notice("failed", "op", "bob")).contains("failed"));
        assert!(message(&notice("failed", "", "")).contains("a request failed"));
        assert!(message(&notice("test", "", "")).contains("test notification"));
        assert!(message(&notice("weird\nevent", "", "")).contains("weird event"));
    }

    #[test]
    fn newlines_do_not_survive() {
        let m = message(&notice("new", "a\nb", "c\rd"));
        assert!(!m.contains('\n') && !m.contains('\r'));
    }
}
