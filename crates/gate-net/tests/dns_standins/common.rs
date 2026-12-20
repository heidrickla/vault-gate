//! Checks every provider has to pass, run against each stand-in through the `DnsProvider` trait.

use gate_core::plugin::DnsProvider;

use crate::harness::*;

pub const V1: &str = "value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa";
pub const V2: &str = "value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb";

pub fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// dns-01 for `gate.example.com` and `*.gate.example.com` puts two values on one name; a name
/// is cleared one value at a time, and clearing what is not there is not an error.
/// `values` reads the stand-in's TXT values (unquoted) at a name.
pub fn txt_flow(
    p: &dyn DnsProvider,
    name: &str,
    values: &dyn Fn(&str) -> Vec<String>,
    repeat_clear_ok: bool,
) {
    let id1 = p.set_txt(name, V1).unwrap();
    let id2 = p.set_txt(name, V2).unwrap();
    assert_eq!(
        values(name),
        sorted(vec![V1.into(), V2.into()]),
        "both values are served"
    );
    assert_eq!(
        sorted(p.records(name, "TXT").unwrap()),
        sorted(vec![V1.into(), V2.into()]),
        "records reads them back"
    );
    p.clear_txt(name, &id1).unwrap();
    assert_eq!(
        values(name),
        vec![V2.to_string()],
        "clearing one leaves the other"
    );
    if repeat_clear_ok {
        p.clear_txt(name, &id1).unwrap();
        assert_eq!(
            values(name),
            vec![V2.to_string()],
            "clearing twice changes nothing more"
        );
    }
    p.clear_txt(name, &id2).unwrap();
    assert!(values(name).is_empty(), "{:?}", values(name));
    // A value with characters that need quoting survives the round trip.
    let odd = "a\"b\\c d;e";
    let id = p.set_txt(name, odd).unwrap();
    assert_eq!(values(name), vec![odd.to_string()]);
    p.clear_txt(name, &id).unwrap();
    assert!(values(name).is_empty());
}

/// Writing and replacing the CAA set at `name`: a pin to an account, grown, shrunk and cleared.
/// `caa` reads the stand-in's set at the name, `ever_empty` says whether the name was ever left
/// with no CAA record between two states that had some.
pub fn caa_flow(
    p: &dyn DnsProvider,
    name: &str,
    caa: &dyn Fn(&str) -> Vec<String>,
    ever_empty: &dyn Fn() -> bool,
    reset: &dyn Fn(),
    no_write_when_unchanged: Option<&dyn Fn() -> usize>,
) {
    let pin = "0 issue \"letsencrypt.org; accounturi=https://acme.example/acct/1; validationmethods=dns-01\"".to_string();
    let wild = "0 issuewild \";\"".to_string();
    let pin2 =
        "0 issue \"ca.example; accounturi=https://ca.example/acct/9; validationmethods=dns-01\""
            .to_string();
    let step = |wanted: &[String]| {
        reset();
        p.set_caa(name, wanted).unwrap();
        assert_eq!(sorted(caa(name)), sorted(wanted.to_vec()));
        assert_eq!(
            sorted(p.records(name, "CAA").unwrap()),
            sorted(wanted.to_vec()),
            "records reads the set back"
        );
        assert!(
            !ever_empty(),
            "the name was left without CAA records during a change to {wanted:?}"
        );
    };
    step(&[pin.clone(), wild.clone()]);
    // The same set again, in another order, changes nothing (where records are written one at a
    // time there is no write at all).
    let before = no_write_when_unchanged.map(|w| w());
    step(&[wild.clone(), pin.clone()]);
    if let (Some(w), Some(b)) = (no_write_when_unchanged, before) {
        assert_eq!(w(), b, "an unchanged CAA set was written again");
    }
    // Another account at another CA replaces the pin; the wildcard record stays.
    step(&[pin2.clone(), wild.clone()]);
    // A smaller set, then a larger one.
    step(std::slice::from_ref(&pin2));
    step(&[pin.clone(), pin2.clone(), wild.clone()]);
    // None at all, and again.
    reset();
    p.set_caa(name, &[]).unwrap();
    assert!(caa(name).is_empty());
    p.set_caa(name, &[]).unwrap();
    reset();
    // A malformed record is refused, and the set stays as it was.
    step(std::slice::from_ref(&pin2));
    assert!(p.set_caa(name, &["issue letsencrypt.org".into()]).is_err());
    assert!(
        p.set_caa(name, &["0 issue \"ok\"".into(), "bogus".into()])
            .is_err()
    );
    assert_eq!(caa(name), vec![pin2.clone()]);
}

/// Every way the API can fail, on every call: an error, never a success, and never a credential
/// in the message. `fail` installs (or clears) the stand-in's fault.
pub fn fault_flow(
    p: &dyn DnsProvider,
    fail: &dyn Fn(Option<Fault>),
    secrets: &[&str],
    zone_name: &str,
) {
    let txt = format!("_acme-challenge.{zone_name}");
    for (label, f) in faults() {
        fail(Some(f));
        for (call, r) in [
            ("set_txt", p.set_txt(&txt, V1).map(|_| ())),
            ("clear_txt", p.clear_txt(&txt, "1234")),
            (
                "set_caa",
                p.set_caa(zone_name, &["0 issue \"ca.example\"".into()]),
            ),
            ("records", p.records(zone_name, "CAA").map(|_| ())),
            ("check", p.check(zone_name).map(|_| ())),
        ] {
            match r {
                Err(e) => assert_no_secret(&e.to_string(), secrets, &format!("{label}/{call}")),
                Ok(()) => {
                    // A reply that is not an error and not what the API sends can still be taken
                    // for success only by calls that need nothing from it: deleting, here.
                    assert!(
                        call == "clear_txt" || (call == "set_caa" && label.starts_with("a body")),
                        "{label}/{call} succeeded"
                    );
                }
            }
        }
    }
    fail(None);
}
