//! Error types for Sovereign
//!
//! This module defines the error types used throughout the crate.
//! Errors are categorized by their source and type.

use thiserror::Error;

/// Result type alias using Sovereign's Error type
pub type Result<T> = core::result::Result<T, Error>;

/// Error type for Sovereign operations
#[derive(Debug, Error)]
#[error(transparent)]
pub struct Error {
    #[from]
    inner: ErrorKind,
}

impl Error {
    /// Create a new error with the given kind
    pub fn new(kind: ErrorKind) -> Self {
        Self { inner: kind }
    }

    /// Get the error kind
    pub fn kind(&self) -> &ErrorKind {
        &self.inner
    }
}

/// Categories of errors that can occur in Sovereign
#[derive(Debug, Error)]
pub enum ErrorKind {
    /// Cryptographic operation failed
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Invalid signature
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// Key error
    #[error("key error: {0}")]
    Key(String),

    /// DID operation failed
    #[error("DID error: {0}")]
    DID(String),

    /// Credential operation failed
    #[error("credential error: {0}")]
    Credential(String),

    /// Presentation verification failed
    #[error("presentation error: {0}")]
    Presentation(String),

    /// Proof generation failed
    #[error("proof error: {0}")]
    Proof(String),

    /// Circuit error
    #[error("circuit error: {0}")]
    Circuit(String),

    /// Revocation error
    #[error("revocation error: {0}")]
    Revocation(String),

    /// Accumulator error
    #[error("accumulator error: {0}")]
    Accumulator(String),

    /// Serialization error
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Deserialization error
    #[error("deserialization error: {0}")]
    Deserialization(String),

    /// Validation error
    #[error("validation error: {0}")]
    Validation(String),

    /// Storage error
    #[error("storage error: {0}")]
    Storage(String),

    /// Network error
    #[error("network error: {0}")]
    Network(String),

    /// Not found
    #[error("not found: {0}")]
    NotFound(String),

    /// Permission denied
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Invalid state
    #[error("invalid state: {0}")]
    InvalidState(String),

    /// Recovery error
    #[error("recovery error: {0}")]
    Recovery(String),

    /// Commitment error
    #[error("commitment error: {0}")]
    Commitment(String),

    /// Randomness error
    #[error("randomness error: {0}")]
    Randomness(String),

    /// Group error
    #[error("group error: {0}")]
    Group(String),

    /// Proof verification failed
    #[error("proof verification failed: {0}")]
    ProofVerification(String),

    /// IO error
    #[cfg(feature = "std")]
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON error
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Bincode error
    #[error("bincode error: {0}")]
    Bincode(#[from] bincode::Error),
}

#[cfg(feature = "std")]
impl ErrorKind {
    /// Add context to an error
    pub fn context<C: core::fmt::Display>(self, ctx: C) -> Error {
        Error::new(match &self {
            ErrorKind::Crypto(s) => ErrorKind::Crypto(format!("{}: {}", ctx, s)),
            ErrorKind::InvalidSignature(s) => ErrorKind::InvalidSignature(format!("{}: {}", ctx, s)),
            ErrorKind::Key(s) => ErrorKind::Key(format!("{}: {}", ctx, s)),
            ErrorKind::DID(s) => ErrorKind::DID(format!("{}: {}", ctx, s)),
            ErrorKind::Credential(s) => ErrorKind::Credential(format!("{}: {}", ctx, s)),
            ErrorKind::Presentation(s) => ErrorKind::Presentation(format!("{}: {}", ctx, s)),
            ErrorKind::Proof(s) => ErrorKind::Proof(format!("{}: {}", ctx, s)),
            ErrorKind::Circuit(s) => ErrorKind::Circuit(format!("{}: {}", ctx, s)),
            ErrorKind::Revocation(s) => ErrorKind::Revocation(format!("{}: {}", ctx, s)),
            ErrorKind::Accumulator(s) => ErrorKind::Accumulator(format!("{}: {}", ctx, s)),
            ErrorKind::Serialization(s) => ErrorKind::Serialization(format!("{}: {}", ctx, s)),
            ErrorKind::Deserialization(s) => ErrorKind::Deserialization(format!("{}: {}", ctx, s)),
            ErrorKind::Validation(s) => ErrorKind::Validation(format!("{}: {}", ctx, s)),
            ErrorKind::Storage(s) => ErrorKind::Storage(format!("{}: {}", ctx, s)),
            ErrorKind::Network(s) => ErrorKind::Network(format!("{}: {}", ctx, s)),
            ErrorKind::NotFound(s) => ErrorKind::NotFound(format!("{}: {}", ctx, s)),
            ErrorKind::PermissionDenied(s) => ErrorKind::PermissionDenied(format!("{}: {}", ctx, s)),
            ErrorKind::InvalidState(s) => ErrorKind::InvalidState(format!("{}: {}", ctx, s)),
            ErrorKind::Recovery(s) => ErrorKind::Recovery(format!("{}: {}", ctx, s)),
            ErrorKind::Commitment(s) => ErrorKind::Commitment(format!("{}: {}", ctx, s)),
            ErrorKind::Randomness(s) => ErrorKind::Randomness(format!("{}: {}", ctx, s)),
            ErrorKind::Group(s) => ErrorKind::Group(format!("{}: {}", ctx, s)),
            ErrorKind::ProofVerification(s) => ErrorKind::ProofVerification(format!("{}: {}", ctx, s)),
            ErrorKind::Io(e) => ErrorKind::Io(std::io::Error::new(e.kind(), format!("{}: {}", ctx, e))),
            ErrorKind::Json(e) => ErrorKind::Json(serde_json::from_str::<serde_json::Value>(&e.to_string()).map_err(|_| e.clone()).unwrap_err()),
            ErrorKind::Bincode(e) => ErrorKind::Bincode(bincode::Error::new(bincode::error::ErrorKind::Custom(format!("{}: {}", ctx, e)))),
        })
    }
}

#[cfg(feature = "std")]
impl Error {
    /// Add context to an error
    pub fn context<C: core::fmt::Display>(self, ctx: C) -> Error {
        self.inner.context(ctx)
    }
}
