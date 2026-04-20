//! Sovereign - Decentralized Identity with Zero-Knowledge Proofs
//!
//! This crate provides a complete implementation of ZK-based decentralized identity,
//! including W3C-compliant DIDs, BBS+ signatures, CL signatures, zk-SNARK circuits,
//! and verifiable presentations with selective disclosure.
//!
//! # Architecture Overview
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                    Sovereign Identity Layer                      │
//! ├─────────────────────────────────────────────────────────────────┤
//! │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐          │
//! │  │     DID      │  │  Credential  │  │ Presentation │          │
//! │  │   Methods    │  │  Issuance    │  │  Generation  │          │
//! │  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘          │
//! │         │                 │                 │                   │
//! │  ┌──────┴─────────────────┴─────────────────┴───────┐            │
//! │  │           Zero-Knowledge Proof Engine          │            │
//! │  ├─────────────┬─────────────────┬─────────────────┤            │
//! │  │ BBS+ Signs  │  CL Signatures  │  zk-SNARKs      │            │
//! │  └─────────────┴─────────────────┴─────────────────┘            │
//! │                                                               │
//! │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐          │
//! │  │  Revocation  │  │  Accumulators│  │   Social     │          │
//! │  │   Registry   │  │              │  │   Recovery   │          │
//! │  └──────────────┘  └──────────────┘  └──────────────┘          │
//! └─────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Key Features
//!
//! - **W3C DIDs**: Fully compliant decentralized identifiers
//! - **BBS+ Signatures**: Short group signatures for selective disclosure
//! - **CL Signatures**: Anonymous credentials with zero-knowledge proofs
//! - **zk-SNARK Circuits**: Efficient verification of complex predicates
//! - **Revocation**: Cryptographic accumulators for privacy-preserving revocation
//! - **Social Recovery**: Threshold secret sharing for identity recovery
//!
//! # Usage Example
//!
//! ```rust,no_run
//! use sovereign::prelude::*;
//!
//! // Generate a new identity
//! let mut identity = Identity::new("keygen".as_bytes())?;
//! let did = identity.did_document()?;
//!
//! // Issue a credential
//! let issuer = Identity::new("issuer-keygen".as_bytes())?;
//! let credential = issuer.issue_credential(&[
//!     Attribute::new("name", "Alice"),
//!     Attribute::new("age", 25u32),
//!     Attribute::new("country", "US"),
//! ])?;
//!
//! // Create a zero-knowledge presentation
//! let presentation = identity.create_presentation(
//!     &credential,
//!     vec!["name", "age"], // Only disclose name and age
//! )?;
//!
//! // Verify without revealing sensitive data
//! assert!(presentation.verify().is_ok());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs, unreachable_pub, unused_imports)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod prelude;

#[cfg(feature = "std")]
pub mod error;

pub mod utils;
pub mod crypto;
pub mod scalar;
pub mod curve;
pub mod fields;

pub mod did;
pub mod credentials;
pub mod presentations;
pub mod revocation;
pub mod recovery;

pub mod zk {
    //! Zero-Knowledge Proof Primitives
    //!
    //! This module contains the cryptographic building blocks for ZK proofs:
    //! - BBS+ signature schemes
    //! - CL signature schemes
    //! - zk-SNARK circuits and proof generation

    pub mod bbs;
    pub mod cl;
    pub mod snark;
    pub mod circuits;
    pub mod proofs;
}

pub mod identity;
pub mod accumulator;
pub mod presentation;
pub mod verifiable;

// Re-exports for convenience
pub use did::{DIDDocument, DIDMethod, DIDResolver};
pub use credentials::{Credential, CredentialSchema, Attribute};
pub use presentations::{Presentation, PresentationBuilder};
pub use revocation::{RevocationRegistry, RevocationList};
pub use recovery::{SocialRecovery, Share};
pub use identity::Identity;
pub use accumulator::Accumulator;
pub use verifiable::{VerifiableCredential, VerifiablePresentation};
