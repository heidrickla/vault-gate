use std::fmt;

/// One error type for the whole workspace. Messages are written for the person reading the
/// log or the CLI output: what failed and, where it helps, what to do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Backend(String),
}

impl Error {
    pub fn io(path: impl fmt::Display, e: impl fmt::Display) -> Self {
        Error::Io(format!("{path}: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, Error>;
