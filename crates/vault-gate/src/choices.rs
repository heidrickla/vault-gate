//! The lists the wizard, tighten and the docs offer: certificate authorities, DNS providers,
//! notification channels and reverse proxies, each with what it needs from the user.

/// An ACME certificate authority by its config name.
pub struct AcmeCa {
    pub name: &'static str,
    pub label: &'static str,
    /// Needs external account binding (a key id and an HMAC key from the CA's dashboard).
    pub eab: bool,
}

pub const ACME_CAS: &[AcmeCa] = &[
    AcmeCa {
        name: "letsencrypt",
        label: "Let's Encrypt",
        eab: false,
    },
    AcmeCa {
        name: "zerossl",
        label: "ZeroSSL (needs an EAB key from the ZeroSSL dashboard)",
        eab: true,
    },
    AcmeCa {
        name: "buypass",
        label: "Buypass Go SSL",
        eab: false,
    },
    AcmeCa {
        name: "google",
        label: "Google Trust Services (needs an EAB key from Google Cloud)",
        eab: true,
    },
];

pub fn acme_ca(name: &str) -> Option<&'static AcmeCa> {
    ACME_CAS.iter().find(|c| c.name == name)
}

/// Whether a directory name or URL needs external account binding.
pub fn acme_needs_eab(directory: &str) -> bool {
    acme_ca(directory.trim_end_matches("-staging")).is_some_and(|c| c.eab)
}

/// A DNS provider: its config name, what credential to store in the vault, and its options.
pub struct DnsChoice {
    pub name: &'static str,
    pub label: &'static str,
    /// What the vault item holds; empty when no credential is needed.
    pub credential: &'static str,
    /// Options as (key, description, required).
    pub options: &'static [(&'static str, &'static str, bool)],
}

pub const DNS_PROVIDERS: &[DnsChoice] = &[
    DnsChoice {
        name: "cloudflare",
        label: "Cloudflare",
        credential: "an API token with Zone.DNS edit on the zone",
        options: &[],
    },
    DnsChoice {
        name: "route53",
        label: "Amazon Route 53",
        credential: "an IAM access key as <access key id>:<secret>, allowed to change one hosted zone",
        options: &[
            (
                "hosted_zone_id",
                "the hosted zone id (found by name when empty)",
                false,
            ),
            ("region", "the AWS region, us-east-1 by default", false),
        ],
    },
    DnsChoice {
        name: "digitalocean",
        label: "DigitalOcean",
        credential: "a personal access token with the domain scopes",
        options: &[],
    },
    DnsChoice {
        name: "hetzner",
        label: "Hetzner DNS",
        credential: "a DNS console API token",
        options: &[],
    },
    DnsChoice {
        name: "desec",
        label: "deSEC",
        credential: "a deSEC token",
        options: &[],
    },
    DnsChoice {
        name: "gandi",
        label: "Gandi LiveDNS",
        credential: "a personal access token with LiveDNS rights",
        options: &[],
    },
    DnsChoice {
        name: "porkbun",
        label: "Porkbun",
        credential: "the API key and secret as <api key>:<secret>",
        options: &[],
    },
    DnsChoice {
        name: "duckdns",
        label: "Duck DNS (TXT records only)",
        credential: "the Duck DNS token",
        options: &[("domain", "the duckdns.org subdomain", true)],
    },
    DnsChoice {
        name: "rfc2136",
        label: "RFC 2136 dynamic update (BIND, Knot, PowerDNS, Technitium)",
        credential: "the TSIG key's base64 secret",
        options: &[
            ("server", "the primary server as host:port", true),
            ("key_name", "the TSIG key's name", true),
            (
                "zone",
                "the zone to update (found from the name when empty)",
                false,
            ),
        ],
    },
    DnsChoice {
        name: "acme-dns",
        label: "acme-dns (registers once, then you add one CNAME)",
        credential: "",
        options: &[("server", "the acme-dns server URL", true)],
    },
    DnsChoice {
        name: "manual",
        label: "Manual (vault-gate prints each TXT record and waits for you)",
        credential: "",
        options: &[],
    },
];

pub fn dns_provider(name: &str) -> Option<&'static DnsChoice> {
    DNS_PROVIDERS.iter().find(|p| p.name == name)
}

/// A notification channel: config kind, what credential (if any), and its options.
pub struct NotifyChoice {
    pub kind: &'static str,
    pub label: &'static str,
    pub credential: &'static str,
    pub credential_required: bool,
    pub options: &'static [(&'static str, &'static str, bool)],
}

pub const NOTIFY_KINDS: &[NotifyChoice] = &[
    NotifyChoice {
        kind: "ntfy",
        label: "ntfy (self-hosted or ntfy.sh)",
        credential: "an access token, or user:password",
        credential_required: false,
        options: &[
            ("url", "the ntfy server, https://ntfy.sh by default", false),
            ("topic", "the topic approvers subscribe to", true),
        ],
    },
    NotifyChoice {
        kind: "gotify",
        label: "Gotify",
        credential: "the application token",
        credential_required: true,
        options: &[("url", "the Gotify server URL", true)],
    },
    NotifyChoice {
        kind: "pushover",
        label: "Pushover",
        credential: "the application API token",
        credential_required: true,
        options: &[("user", "your user or group key", true)],
    },
    NotifyChoice {
        kind: "email",
        label: "Email over SMTP",
        credential: "the SMTP password",
        credential_required: false,
        options: &[
            ("smtp_host", "the SMTP server", true),
            ("smtp_port", "587 by default", false),
            ("security", "starttls (default), tls or none", false),
            ("from", "the sender address", true),
            ("to", "recipients, separated by commas", true),
            ("username", "the SMTP user name", false),
        ],
    },
    NotifyChoice {
        kind: "matrix",
        label: "Matrix",
        credential: "the bot account's access token",
        credential_required: true,
        options: &[
            ("homeserver", "the homeserver URL", true),
            ("room", "the room id, such as !abc:example.com", true),
        ],
    },
    NotifyChoice {
        kind: "discord",
        label: "Discord webhook",
        credential: "the webhook URL (it contains a secret)",
        credential_required: true,
        options: &[],
    },
    NotifyChoice {
        kind: "slack",
        label: "Slack incoming webhook",
        credential: "the webhook URL (it contains a secret)",
        credential_required: true,
        options: &[],
    },
    NotifyChoice {
        kind: "webhook",
        label: "Generic webhook (JSON POST)",
        credential: "a header value or signing key",
        credential_required: false,
        options: &[
            ("url", "where to POST", true),
            ("header", "a header name to carry the credential", false),
        ],
    },
];

pub fn notify_kind(kind: &str) -> Option<&'static NotifyChoice> {
    NOTIFY_KINDS.iter().find(|n| n.kind == kind)
}

/// A reverse proxy with its example configuration from deploy/.
pub struct ProxyChoice {
    pub name: &'static str,
    pub label: &'static str,
    pub example_path: &'static str,
    pub example: &'static str,
}

pub const PROXIES: &[ProxyChoice] = &[
    ProxyChoice {
        name: "caddy",
        label: "Caddy",
        example_path: "deploy/caddy/Caddyfile",
        example: include_str!("../../../deploy/caddy/Caddyfile"),
    },
    ProxyChoice {
        name: "nginx",
        label: "nginx",
        example_path: "deploy/nginx/vault-gate.conf",
        example: include_str!("../../../deploy/nginx/vault-gate.conf"),
    },
    ProxyChoice {
        name: "traefik",
        label: "Traefik",
        example_path: "deploy/traefik/vault-gate.yml",
        example: include_str!("../../../deploy/traefik/vault-gate.yml"),
    },
];

pub fn proxy(name: &str) -> Option<&'static ProxyChoice> {
    PROXIES.iter().find(|p| p.name == name)
}

/// The proxy example with the public host and the local port filled in.
pub fn proxy_snippet(p: &ProxyChoice, host: &str, port: u16) -> String {
    p.example
        .replace("gate.example.com", host)
        .replace("127.0.0.1:8443", &format!("127.0.0.1:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_ca_is_known_to_core() {
        for ca in ACME_CAS {
            assert!(
                gate_core::config::acme_directory_url(ca.name).is_some(),
                "{}",
                ca.name
            );
        }
        assert!(acme_needs_eab("zerossl"));
        assert!(acme_needs_eab("google-staging"));
        assert!(!acme_needs_eab("letsencrypt"));
        assert!(!acme_needs_eab(
            "https://ca.example.com/acme/acme/directory"
        ));
    }

    #[test]
    fn providers_match_the_design_list() {
        let names: Vec<_> = DNS_PROVIDERS.iter().map(|p| p.name).collect();
        assert_eq!(
            names,
            [
                "cloudflare",
                "route53",
                "digitalocean",
                "hetzner",
                "desec",
                "gandi",
                "porkbun",
                "duckdns",
                "rfc2136",
                "acme-dns",
                "manual"
            ]
        );
        let kinds: Vec<_> = NOTIFY_KINDS.iter().map(|n| n.kind).collect();
        assert_eq!(
            kinds,
            [
                "ntfy", "gotify", "pushover", "email", "matrix", "discord", "slack", "webhook"
            ]
        );
    }

    #[test]
    fn proxy_snippets_name_the_host_and_port() {
        for p in PROXIES {
            let s = proxy_snippet(p, "approve.example.org", 9443);
            assert!(s.contains("approve.example.org"), "{}", p.name);
            assert!(s.contains("127.0.0.1:9443"), "{}", p.name);
        }
    }
}
