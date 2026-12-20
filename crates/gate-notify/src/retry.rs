//! Why one attempt failed, kept as the transport reported it, and the one policy that decides
//! from that whether the single retry is made and after how long. Every channel's failure goes
//! through `decide`; nothing before it turns a failure into a wait.

use std::io;
use std::time::{Duration, SystemTime};

use gate_core::Error;

/// The wait before a retry when the failure gives no better idea.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(2);

/// The longest wait a server may ask for; a failure that asks for more is not retried.
pub const MAX_WAIT: Duration = Duration::from_secs(30);

/// Pushover asks that a request that met a server error wait 5 seconds before it is repeated.
const PUSHOVER_MIN_WAIT: Duration = Duration::from_secs(5);

/// A failed attempt: the text to report (with every credential removed) and its cause.
#[derive(Debug)]
pub struct Fail {
    pub error: Error,
    pub cause: Cause,
}

impl Fail {
    /// A failure on this machine: the credential lookup, the message or the request.
    pub fn local(error: Error) -> Self {
        Self {
            error,
            cause: Cause::Local,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// The HTTP server answered with a status that is not 2xx.
    Http {
        status: u16,
        retry_after: Option<RetryAfter>,
    },
    /// The SMTP server answered with a negative reply: 4yz is transient, 5yz permanent.
    Smtp { transient: bool },
    /// The connection failed before there was an answer.
    Connection(Conn),
    /// The credential lookup, or building the message or the request, failed.
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conn {
    Refused,
    /// Reset, aborted or closed in the middle of the exchange.
    Reset,
    TimedOut,
    /// The TLS handshake or the server's certificate failed.
    Tls,
    /// Anything else: a name that does not resolve, a protocol error.
    Other,
}

/// A `Retry-After` value (RFC 9110, section 10.2.3): a number of seconds, or an HTTP date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryAfter {
    Seconds(u64),
    At(SystemTime),
}

impl RetryAfter {
    /// The header's value, or `None` when it is neither form.
    pub fn parse(v: &str) -> Option<Self> {
        let v = v.trim();
        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
            // Digits that overflow are a wait longer than any cap.
            return Some(Self::Seconds(v.parse().unwrap_or(u64::MAX)));
        }
        httpdate::parse_http_date(v).ok().map(Self::At)
    }

    /// How long from `now`; a date already past asks for no wait.
    pub fn wait(&self, now: SystemTime) -> Duration {
        match self {
            Self::Seconds(s) => Duration::from_secs(*s),
            Self::At(t) => t.duration_since(now).unwrap_or(Duration::ZERO),
        }
    }
}

/// The cause of an I/O error from a connection: the TLS error inside it, or its kind.
pub fn io_cause(e: &io::Error) -> Conn {
    if e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) {
        return Conn::Tls;
    }
    match e.kind() {
        io::ErrorKind::ConnectionRefused => Conn::Refused,
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::UnexpectedEof => Conn::Reset,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Conn::TimedOut,
        _ => Conn::Other,
    }
}

/// The cause of a failed SMTP exchange.
pub fn smtp_cause(e: &lettre::transport::smtp::Error) -> Cause {
    if e.is_transient() || e.is_permanent() {
        return Cause::Smtp {
            transient: e.is_transient(),
        };
    }
    if e.is_tls() {
        return Cause::Connection(Conn::Tls);
    }
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        if let Some(io) = s.downcast_ref::<io::Error>() {
            return Cause::Connection(io_cause(io));
        }
        if s.is::<rustls::Error>() {
            return Cause::Connection(Conn::Tls);
        }
        source = s.source();
    }
    if e.is_client() {
        Cause::Local
    } else {
        Cause::Connection(Conn::Other)
    }
}

/// The cause of a failed HTTP exchange that got no answer.
pub fn ureq_cause(e: &ureq::Error) -> Cause {
    Cause::Connection(match e {
        ureq::Error::Io(io) => io_cause(io),
        ureq::Error::Timeout(_) => Conn::TimedOut,
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) | ureq::Error::Pem(_) => Conn::Tls,
        _ => Conn::Other,
    })
}

/// The one retry policy. `Ok(wait)` retries after `wait`; `Err(why)` does not. Only a failure
/// classified as transient is retried: a refused, reset or timed-out connection, a 429, a 5xx
/// and an SMTP 4yz reply. A TLS or certificate failure, any other 4xx, a redirect, an SMTP 5yz
/// reply and a local failure answer the same again. A server's `Retry-After` (on a 429 or a 5xx,
/// in seconds or as a date, measured from `now`) sets the wait, up to `MAX_WAIT`. Pushover's own
/// rules: its 429 is the monthly quota, and a repeat waits at least 5 seconds.
pub fn decide(kind: &str, cause: &Cause, now: SystemTime) -> std::result::Result<Duration, String> {
    let wait = match cause {
        Cause::Http { status: 429, .. } if kind == "pushover" => {
            return Err("Pushover's 429 means the monthly quota is used up".into());
        }
        Cause::Http {
            status,
            retry_after,
        } if *status == 429 || (500..600).contains(status) => match retry_after {
            Some(r) => r.wait(now),
            None => DEFAULT_WAIT,
        },
        Cause::Http { .. } => return Err("the server would answer the same again".into()),
        Cause::Smtp { transient: true } => DEFAULT_WAIT,
        Cause::Smtp { transient: false } => {
            return Err("the mail server's reply is permanent".into());
        }
        Cause::Connection(Conn::Refused | Conn::Reset | Conn::TimedOut) => DEFAULT_WAIT,
        Cause::Connection(Conn::Tls) => {
            return Err("a TLS or certificate failure would happen again".into());
        }
        Cause::Connection(Conn::Other) => {
            return Err("the connection failed in a way a retry does not fix".into());
        }
        Cause::Local => return Err("the failure is on this machine".into()),
    };
    if wait > MAX_WAIT {
        return Err(format!(
            "the server asked for a wait of {} s, more than the {} s vault-gate waits",
            wait.as_secs(),
            MAX_WAIT.as_secs()
        ));
    }
    Ok(if kind == "pushover" {
        wait.max(PUSHOVER_MIN_WAIT)
    } else {
        wait
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: Duration = Duration::from_secs(1_766_000_000);

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + T0
    }

    fn http(status: u16, retry_after: Option<&str>) -> Cause {
        Cause::Http {
            status,
            retry_after: retry_after.and_then(RetryAfter::parse),
        }
    }

    #[test]
    fn retry_after_is_read_as_seconds_and_as_each_http_date_form() {
        assert_eq!(RetryAfter::parse(" 7 "), Some(RetryAfter::Seconds(7)));
        let at = now() + Duration::from_secs(7);
        for v in [
            httpdate::fmt_http_date(at),
            // RFC 9110 says a recipient accepts the obsolete forms too.
            "Saturday, 20-Dec-25 19:33:27 GMT".into(),
            "Sat Dec 20 19:33:27 2025".into(),
        ] {
            let r = RetryAfter::parse(&v).unwrap_or_else(|| panic!("{v}"));
            assert!(matches!(r, RetryAfter::At(_)), "{v}");
        }
        assert_eq!(
            RetryAfter::parse(&httpdate::fmt_http_date(at))
                .unwrap()
                .wait(now()),
            Duration::from_secs(7)
        );
        // A date already past asks for no wait; nonsense is no value at all.
        let past = httpdate::fmt_http_date(now() - Duration::from_secs(60));
        assert_eq!(
            RetryAfter::parse(&past).unwrap().wait(now()),
            Duration::ZERO
        );
        for v in ["", "soon", "-1", "1.5", "7s"] {
            assert_eq!(RetryAfter::parse(v), None, "{v:?}");
        }
        assert_eq!(
            RetryAfter::parse("99999999999999999999999"),
            Some(RetryAfter::Seconds(u64::MAX))
        );
    }

    #[test]
    fn a_server_delay_is_kept_in_both_forms_and_capped() {
        let date = |s: u64| httpdate::fmt_http_date(now() + Duration::from_secs(s));
        for status in [429, 503] {
            assert_eq!(
                decide("slack", &http(status, Some("7")), now()),
                Ok(Duration::from_secs(7))
            );
            assert_eq!(
                decide("slack", &http(status, Some(&date(9))), now()),
                Ok(Duration::from_secs(9))
            );
            assert!(decide("slack", &http(status, Some(&date(120))), now()).is_err());
            assert!(decide("slack", &http(status, Some("31")), now()).is_err());
            assert_eq!(
                decide("slack", &http(status, Some("garbage")), now()),
                Ok(DEFAULT_WAIT)
            );
        }
        // The same date read later is a shorter wait: the clock is the one passed in.
        assert_eq!(
            decide(
                "slack",
                &http(429, Some(&date(9))),
                now() + Duration::from_secs(4)
            ),
            Ok(Duration::from_secs(5))
        );
    }

    #[test]
    fn only_a_transient_failure_is_retried() {
        let retried = [
            http(500, None),
            http(502, None),
            http(429, None),
            Cause::Smtp { transient: true },
            Cause::Connection(Conn::Refused),
            Cause::Connection(Conn::Reset),
            Cause::Connection(Conn::TimedOut),
        ];
        for c in &retried {
            assert_eq!(decide("webhook", c, now()), Ok(DEFAULT_WAIT), "{c:?}");
        }
        let not = [
            http(301, None),
            http(400, None),
            http(401, None),
            http(404, None),
            Cause::Smtp { transient: false },
            Cause::Connection(Conn::Tls),
            Cause::Connection(Conn::Other),
            Cause::Local,
        ];
        for c in &not {
            assert!(decide("webhook", c, now()).is_err(), "{c:?}");
        }
    }

    #[test]
    fn pushover_follows_its_own_rules() {
        assert!(decide("pushover", &http(429, Some("1")), now()).is_err());
        assert_eq!(
            decide("pushover", &http(503, Some("1")), now()),
            Ok(Duration::from_secs(5))
        );
        assert_eq!(
            decide("pushover", &Cause::Connection(Conn::Refused), now()),
            Ok(Duration::from_secs(5))
        );
    }

    #[test]
    fn io_errors_are_classified_by_kind_and_by_the_tls_error_inside() {
        use io::ErrorKind as K;
        let k = |kind| io_cause(&io::Error::from(kind));
        assert_eq!(k(K::ConnectionRefused), Conn::Refused);
        assert_eq!(k(K::ConnectionReset), Conn::Reset);
        assert_eq!(k(K::UnexpectedEof), Conn::Reset);
        assert_eq!(k(K::TimedOut), Conn::TimedOut);
        assert_eq!(k(K::PermissionDenied), Conn::Other);
        let tls = io::Error::new(
            K::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert_eq!(io_cause(&tls), Conn::Tls);
        assert_eq!(
            ureq_cause(&ureq::Error::Timeout(ureq::Timeout::Global)),
            Cause::Connection(Conn::TimedOut)
        );
        assert_eq!(
            ureq_cause(&ureq::Error::HostNotFound),
            Cause::Connection(Conn::Other)
        );
    }
}
