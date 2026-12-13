/// Errors returned across the FFI boundary. Messages are for logs, not for
/// people; apps map variants to their own wording.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum ChainError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("storage failure: {0}")]
    Storage(String),
    #[error("not found: {0}")]
    NotFound(String),
    /// A device credential failed verification: bad signature, wrong account
    /// key, or a mismatch between the certificate and the MLS leaf. Clients
    /// must refuse the commit or welcome that carried it.
    #[error("untrusted device: {0}")]
    UntrustedDevice(String),
}

pub type Result<T> = std::result::Result<T, ChainError>;

pub(crate) fn invalid(e: impl std::fmt::Display) -> ChainError {
    ChainError::Invalid(e.to_string())
}

pub(crate) fn crypto(e: impl std::fmt::Display) -> ChainError {
    ChainError::Crypto(e.to_string())
}

pub(crate) fn storage(e: impl std::fmt::Display) -> ChainError {
    ChainError::Storage(e.to_string())
}
