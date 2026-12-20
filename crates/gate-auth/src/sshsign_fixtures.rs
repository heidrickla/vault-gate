//! Generated with ssh-keygen -Y sign -n vault-gate over the signing text of the fixed claim in
//! `signatures_from_ssh_keygen_verify`, with throwaway keys whose private halves were deleted.

pub const ED25519_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAa+hbCJjUrOWBTb2BFGJNkCpj1QxkRuadgBBEr9DbsV alice@example.com";
pub const ED25519_SIG: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgBr6FsImNSs5YFNvYEUYk2QKmPV\nDGRG5p2AEESv0NuxUAAAAKdmF1bHQtZ2F0ZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gt\nZWQyNTUxOQAAAEB3AbjpcaiJqAKAIXUWydF1GL8EjMTqfoBwt6rPj/S9JO2hjVblCkpVbW\nQsOn1Rm8hTGcMUyjPQNE32oZqbdEkC\n-----END SSH SIGNATURE-----";
pub const ECDSA_PUB: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJTAY7yMhCOtwsF5Fu1efd1svVE6GwyCE9LF9PRbt9N1FeO1ACuSnSxJQK3bVr3NklS0sGKVvlARTkGZiesbRao= bob@example.com";
pub const ECDSA_SIG: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAE\nEElMBjvIyEI63CwXkW7V593Wy9UTobDIIT0sX09Fu303UV47UAK5KdLElArdtWvc2SVLSw\nYpW+UBFOQZmJ6xtFqgAAAAp2YXVsdC1nYXRlAAAAAAAAAAZzaGE1MTIAAABkAAAAE2VjZH\nNhLXNoYTItbmlzdHAyNTYAAABJAAAAIQC0rj7gMk7sTndYbsOSRK+5Yu94RTh2Z4dTk2zq\nKoZVnQAAACAsNYEltePz98wZHgTLbQXmjLMGGdTaNxgbXWes3eb/+g==\n-----END SSH SIGNATURE-----";
