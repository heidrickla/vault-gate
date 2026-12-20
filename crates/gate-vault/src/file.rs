//! The `file` backend: a TOML file of items, mode 0600. For testing and first steps.
//!
//! ```toml
//! [item."github"]
//! password = "..."
//! username = "alice"
//! notes = "..."
//! uri = "https://github.com"
//! fields = { api_key = "..." }
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;

use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{ItemInfo, SecretBackend};
use gate_core::{Error, Result};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::unlock::read_private_file;

const MAX_FILE_BYTES: u64 = 4 << 20;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Doc {
    item: BTreeMap<String, Item>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Item {
    password: Option<String>,
    username: Option<String>,
    notes: Option<String>,
    uri: Option<String>,
    totp: Option<String>,
    fields: BTreeMap<String, String>,
}

impl Item {
    fn field_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, v) in [
            ("password", &self.password),
            ("username", &self.username),
            ("notes", &self.notes),
            ("uri", &self.uri),
            ("totp", &self.totp),
        ] {
            if v.is_some() {
                out.push(name.to_string());
            }
        }
        out.extend(self.fields.keys().cloned());
        out
    }

    fn get(&self, field: &str) -> Option<&String> {
        match field {
            "password" => self.password.as_ref(),
            "username" => self.username.as_ref(),
            "notes" => self.notes.as_ref(),
            "uri" => self.uri.as_ref(),
            "totp" => self.totp.as_ref(),
            other => self.fields.get(other),
        }
    }
}

pub struct FileBackend {
    path: PathBuf,
}

impl FileBackend {
    pub fn new(cfg: &Config) -> Self {
        Self {
            path: cfg.secrets.file.clone(),
        }
    }

    fn load(&self) -> Result<Doc> {
        let raw = read_private_file(&self.path, MAX_FILE_BYTES).map_err(|e| match e {
            Error::NotFound(_) => Error::NotFound(format!(
                "the secrets file {} does not exist; create it (mode 0600) or choose another backend",
                self.path.display()
            )),
            other => other,
        })?;
        let text = Zeroizing::new(
            String::from_utf8(raw.to_vec())
                .map_err(|_| Error::Invalid(format!("{} is not UTF-8", self.path.display())))?,
        );
        // The parse error's message can quote the line it failed on, which may hold a value, so
        // only its position is reported.
        toml::from_str(&text).map_err(|e| {
            let at = e
                .span()
                .map(|s| {
                    let line = text.get(..s.start).unwrap_or("").lines().count().max(1);
                    format!(" near line {line}")
                })
                .unwrap_or_default();
            Error::Invalid(format!(
                "{} is not a valid secrets file{at}",
                self.path.display()
            ))
        })
    }
}

impl SecretBackend for FileBackend {
    fn name(&self) -> &'static str {
        "file"
    }

    fn get(&self, r: &SecretRef) -> Result<String> {
        let doc = self.load()?;
        let item = doc
            .item
            .get(&r.item)
            .ok_or_else(|| Error::NotFound(format!("no item named {:?}", r.item)))?;
        item.get(&r.field)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("item {:?} has no field {:?}", r.item, r.field)))
    }

    fn list(&self) -> Result<Vec<ItemInfo>> {
        let doc = self.load()?;
        Ok(doc
            .item
            .iter()
            .map(|(name, item)| ItemInfo {
                name: name.clone(),
                fields: item.field_names(),
            })
            .collect())
    }

    fn check(&self) -> Result<String> {
        let n = self.list()?.len();
        Ok(format!("file {}: {n} items", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const SAMPLE: &str = r#"
[item."github"]
password = "gh-secret-value"
username = "alice"
fields = { api_key = "k-123456" }

[item."notes only"]
notes = "line one"
"#;

    fn backend(text: &str, mode: u32) -> (tempfile::TempDir, FileBackend) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("secrets.toml");
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut cfg = Config::default();
        cfg.secrets.file = p;
        (d, FileBackend::new(&cfg))
    }

    fn r(item: &str, field: &str) -> SecretRef {
        SecretRef {
            item: item.into(),
            field: field.into(),
        }
    }

    #[test]
    fn reads_fields_and_lists_names() {
        let (_d, b) = backend(SAMPLE, 0o600);
        assert_eq!(b.get(&r("github", "password")).unwrap(), "gh-secret-value");
        assert_eq!(b.get(&r("github", "username")).unwrap(), "alice");
        assert_eq!(b.get(&r("github", "api_key")).unwrap(), "k-123456");
        assert_eq!(b.get(&r("notes only", "notes")).unwrap(), "line one");
        assert!(matches!(
            b.get(&r("github", "notes")),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            b.get(&r("gitlab", "password")),
            Err(Error::NotFound(_))
        ));
        let list = b.list().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "github");
        assert_eq!(list[0].fields, vec!["password", "username", "api_key"]);
        assert_eq!(b.check().unwrap().split(": ").last().unwrap(), "2 items");
    }

    #[test]
    fn refuses_a_file_others_can_read() {
        for mode in [0o644, 0o640, 0o604, 0o620] {
            let (_d, b) = backend(SAMPLE, mode);
            let e = b.get(&r("github", "password")).unwrap_err();
            assert!(matches!(e, Error::Refused(_)), "{mode:o}");
            assert!(e.to_string().contains("0600"));
            assert!(b.check().is_err());
        }
    }

    #[test]
    fn parse_errors_do_not_quote_values() {
        let (_d, b) = backend("[item.\"x\"]\npassword = \"leaky-value\nbroken", 0o600);
        let e = b.get(&r("x", "password")).unwrap_err().to_string();
        assert!(!e.contains("leaky-value"), "{e}");
        assert!(e.contains("not a valid secrets file"));
    }

    #[test]
    fn missing_file_says_what_to_do() {
        let mut cfg = Config::default();
        cfg.secrets.file = "/nonexistent/vault-gate/secrets.toml".into();
        let e = FileBackend::new(&cfg).check().unwrap_err().to_string();
        assert!(e.contains("create it"), "{e}");
    }
}
