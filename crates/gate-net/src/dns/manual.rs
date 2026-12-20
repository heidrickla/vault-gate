//! Manual: vault-gate prints the record to add and waits until the zone's authoritative servers
//! serve it, or the user presses Enter in the terminal. Records are read from public DNS, so the
//! DNS pin works too; CAA records cannot be written.

use std::io::{BufRead, IsTerminal};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};

use super::resolve::Resolver;
use super::{norm, unsupported, wire};

type Check = dyn Fn(&str, &str) -> bool + Send + Sync;

pub(crate) struct Manual {
    resolver: Resolver,
    check: Box<Check>,
    /// One message per line the user typed; started on first use.
    confirm: Mutex<Option<Receiver<()>>>,
    max_wait: Duration,
    poll: Duration,
}

impl Manual {
    pub fn new() -> Self {
        let resolver = Resolver::system();
        let r = resolver.clone();
        Self {
            resolver,
            check: Box::new(move |name, value| r.visible(name, wire::TXT, value).unwrap_or(false)),
            confirm: Mutex::new(None),
            max_wait: Duration::from_secs(3600),
            poll: Duration::from_secs(15),
        }
    }

    fn confirmations(&self) -> Option<std::sync::MutexGuard<'_, Option<Receiver<()>>>> {
        let mut g = self.confirm.lock().ok()?;
        if g.is_none() && std::io::stdin().is_terminal() {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                for line in std::io::stdin().lock().lines() {
                    if line.is_err() || tx.send(()).is_err() {
                        break;
                    }
                }
            });
            *g = Some(rx);
        }
        Some(g)
    }
}

impl DnsProvider for Manual {
    fn name(&self) -> &'static str {
        "manual"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let name = norm(fqdn);
        eprintln!(
            "vault-gate: add this DNS record, then press Enter (or wait; vault-gate checks the zone's nameservers every {} s):\n  {name}. 60 IN TXT \"{value}\"",
            self.poll.as_secs()
        );
        let deadline = Instant::now() + self.max_wait;
        let guard = self.confirmations();
        loop {
            if (self.check)(&name, value) {
                return Ok(value.to_string());
            }
            match guard.as_ref().and_then(|g| g.as_ref()) {
                Some(rx) => {
                    if rx.recv_timeout(self.poll).is_ok() {
                        return Ok(value.to_string());
                    }
                }
                None => std::thread::sleep(self.poll),
            }
            if Instant::now() >= deadline {
                return Err(Error::Backend(format!(
                    "manual: the TXT record at {name} did not appear within {} minutes",
                    self.max_wait.as_secs() / 60
                )));
            }
        }
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        eprintln!(
            "vault-gate: the certificate is issued; you can delete {}. TXT \"{id}\"",
            norm(fqdn)
        );
        Ok(())
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        Err(Error::Invalid(format!(
            "{}; add these records at {} by hand: {}",
            unsupported("manual", "setting CAA records"),
            norm(fqdn),
            values.join(" | ")
        )))
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        self.resolver.lookup(&norm(fqdn), wire::type_code(rtype)?)
    }

    fn check(&self, _zone_hint: &str) -> Result<String> {
        Ok("manual: records are added by hand; vault-gate prints each one".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn manual(
        check: impl Fn(&str, &str) -> bool + Send + Sync + 'static,
    ) -> (Manual, mpsc::Sender<()>) {
        let (tx, rx) = mpsc::channel();
        let m = Manual {
            resolver: Resolver::system(),
            check: Box::new(check),
            confirm: Mutex::new(Some(rx)),
            max_wait: Duration::from_millis(300),
            poll: Duration::from_millis(20),
        };
        (m, tx)
    }

    #[test]
    fn waits_for_the_record_or_the_user() {
        // The record appears on the third check.
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let (m, _tx) = manual(move |name, value| {
            assert_eq!((name, value), ("_acme-challenge.gate.example.com", "v"));
            n2.fetch_add(1, Ordering::SeqCst) >= 2
        });
        assert_eq!(
            m.set_txt("_acme-challenge.gate.example.com.", "v").unwrap(),
            "v"
        );
        assert_eq!(n.load(Ordering::SeqCst), 3);

        // The user presses Enter.
        let (m, tx) = manual(|_, _| false);
        tx.send(()).unwrap();
        m.set_txt("_acme-challenge.gate.example.com", "v").unwrap();

        // Neither: it gives up.
        let (m, _tx) = manual(|_, _| false);
        assert!(m.set_txt("_acme-challenge.gate.example.com", "v").is_err());

        assert!(
            m.set_caa("gate.example.com", &["0 issue \";\"".into()])
                .unwrap_err()
                .to_string()
                .contains("not supported by manual")
        );
        m.clear_txt("_acme-challenge.gate.example.com", "v")
            .unwrap();
    }
}
