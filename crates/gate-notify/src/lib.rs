//! Notification channels for vault-gate: one `Channel` per `[[notify]]` entry, a dispatcher
//! that never blocks the caller, the one retry policy every failure goes through, and the message
//! for `vault-gate notify test`. See docs/NOTIFICATIONS.md.

mod channel;
mod http;
mod mail;
mod retry;
mod status;
mod text;
mod util;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use gate_core::config::Config;
use gate_core::plugin::{Notice, Secrets};

pub use channel::Channel;
pub use gate_core::{Error, Result};
pub use status::failures;

/// One channel per `[[notify]]` entry, with every option checked now: a missing or unknown
/// option, a bad port or address, a webhook that is not https. Secrets are read at send time
/// through `secrets`, so a locked store does not stop the service starting. Making the senders
/// removes no status record: a service started with a candidate configuration that is then
/// undone must not take the status of the channels that stay. [`retire`] does that, for a
/// committed configuration.
pub fn notifiers(cfg: &Config, secrets: Arc<dyn Secrets>) -> Result<Vec<Arc<Channel>>> {
    let dir = cfg.paths.notify_status();
    let proxy = cfg.outbound_proxy()?;
    let list = cfg
        .notify
        .iter()
        .enumerate()
        .map(|(i, n)| {
            Channel::new(n, proxy.as_deref(), secrets.clone())
                .map(|c| Arc::new(c.with_status(dir.clone())))
                .map_err(|e| match e {
                    Error::Invalid(m) => Error::Invalid(format!("[[notify]] #{}: {m}", i + 1)),
                    other => other,
                })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(list)
}

/// Remove the status records of channels `cfg` does not configure. Called once a configuration
/// is committed (setup and tighten, when their run is kept), never by a process that only reads
/// one.
pub fn retire(cfg: &Config) {
    let keep: Vec<String> = cfg.notify.iter().map(status::identity).collect();
    status::retain(
        &cfg.paths.notify_status(),
        &keep.iter().map(String::as_str).collect::<Vec<_>>(),
    );
}

/// The time, and a way to wait: the system's, or a test's.
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
    fn sleep(&self, d: Duration);
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Send `notice` on every channel from background threads and return at once. Each channel gets
/// its own thread and `deliver`.
pub fn dispatch(list: &[Arc<Channel>], notice: Notice) {
    for c in list {
        let c = c.clone();
        let notice = notice.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("notify-{}", c.kind()))
            .spawn(move || drop(deliver(&c, &notice, &SystemClock)));
        if let Err(e) = spawned {
            eprintln!("vault-gate: notify: cannot start a sender thread: {e}");
        }
    }
}

/// Send once; when that fails, `retry::decide` says from the failure's cause whether a retry can
/// help and after how long (by `clock`), and the one retry is made. The final outcome is
/// recorded, a failure is logged, and the outcome is returned.
pub fn deliver(c: &Channel, notice: &Notice, clock: &dyn Clock) -> Result<()> {
    let id = util::clean(&notice.request_id);
    let outcome = match c.attempt(notice) {
        Ok(()) => Ok(()),
        Err(first) => match retry::decide(c.kind(), &first.cause, clock.now()) {
            Err(why) => {
                eprintln!(
                    "vault-gate: notify {}: failed for request {id} and not retried ({why}): {}",
                    c.kind(),
                    first.error
                );
                Err(first.error)
            }
            Ok(wait) => {
                clock.sleep(wait);
                c.attempt(notice).map_err(|second| {
                    eprintln!(
                        "vault-gate: notify {}: failed twice for request {id}: {}; {}",
                        c.kind(),
                        first.error,
                        second.error
                    );
                    second.error
                })
            }
        },
    };
    c.record(&outcome);
    outcome
}

/// Send one test notice through `c`, once, and return what happened. The link is the approval
/// page address. Each test has its own request id: a Matrix homeserver answers a repeated
/// transaction id with the first event instead of posting again, so a fixed id made every test
/// after the first report "sent" and show nothing in the room.
pub fn test_message(c: &Channel, public_url: &str) -> Result<()> {
    let outcome = c.send(&Notice {
        request_id: format!("test-{}", gate_core::ids::random_hex(6)),
        operation: "notify test".into(),
        client: "vault-gate".into(),
        url: public_url.to_string(),
        event: "test".into(),
    });
    c.record(&outcome);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use gate_core::config::{Notify, SecretRef};

    struct NoSecrets;

    impl Secrets for NoSecrets {
        fn resolve(&self, _: &SecretRef) -> Result<String> {
            Err(Error::NotFound("no secrets here".into()))
        }
    }

    fn ntfy(topic: &str) -> Notify {
        Notify {
            kind: "ntfy".into(),
            options: [("topic".to_string(), topic.to_string())].into(),
            credentials: None,
            include_operation: true,
        }
    }

    /// A service started with a candidate configuration (another channel) makes its senders and
    /// leaves the status of the configuration that stays; only a committed configuration's
    /// `retire` removes the status of channels it does not have.
    #[test]
    fn only_a_committed_configuration_retires_channel_status() {
        let d = std::env::temp_dir().join(format!(
            "vg-notify-retire-{}",
            gate_core::ids::random_hex(6)
        ));
        let mut kept = Config::default();
        kept.paths.state_dir = d.clone();
        kept.notify = vec![ntfy("kept")];
        let dir = kept.paths.notify_status();
        let id = status::identity(&kept.notify[0]);
        status::record(&dir, &id, "ntfy", &Err(Error::Backend("down".into())));
        let mut candidate = kept.clone();
        candidate.notify = vec![ntfy("candidate")];
        let senders = notifiers(&candidate, Arc::new(NoSecrets)).unwrap();
        assert_eq!(senders.len(), 1);
        assert_eq!(failures(&kept).len(), 1, "the candidate took the status");
        // The candidate is undone; the kept configuration's channel still shows its failure.
        retire(&kept);
        assert_eq!(failures(&kept).len(), 1);
        // Committed: a channel the configuration no longer has loses its status.
        retire(&candidate);
        assert!(failures(&kept).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
