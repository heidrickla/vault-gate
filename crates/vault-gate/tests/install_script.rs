//! Runs deploy/install.sh against mocked downloads (packaging/test-install-mock.sh): the digest
//! must be bound to the downloaded archive, and the download directory must go on every exit path.

use std::path::PathBuf;
use std::process::Command;

#[test]
fn install_script_binds_the_digest_and_cleans_up() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scratch = tempfile::tempdir().expect("scratch dir");
    let out = Command::new("sh")
        .arg(repo.join("packaging/test-install-mock.sh"))
        .arg(repo.join("deploy/install.sh"))
        .arg(scratch.path())
        .output()
        .expect("run sh");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "install.sh mock test failed:\n{text}");
    assert!(
        text.contains("ALL PASSED") || text.contains("skip:"),
        "{text}"
    );
}
