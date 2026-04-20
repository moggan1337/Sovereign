//! Prelude - Common imports for Sovereign
//!
//! This module re-exports the most commonly used types and traits from the crate.
//! Import this module for convenient access to the public API.

pub use crate::error::{Error, Result};
pub use crate::identity::Identity;
pub use crate::did::{DIDDocument, DID, DIDMethod, DIDResolver, DIDURL};
pub use crate::credentials::{Credential, CredentialSchema, Attribute, Claim};
pub use crate::presentations::{Presentation, PresentationBuilder, PresentationClaims};
pub use crate::revocation::{RevocationRegistry, RevocationList, RevocationEntry};
pub use crate::recovery::{SocialRecovery, Share, RecoveryThreshold};
pub use crate::verifiable::{VerifiableCredential, VerifiablePresentation, VerificationResult};
pub use crate::accumulator::Accumulator;
pub use crate::zk::bbs::{BBSPublicKey, BBSPrivateKey, BBSSignature};
pub use crate::zk::cl::{CLPublicKey, CLPrivateKey, CLSignature};
pub use crate::zk::snark::{Proof, VerifyingKey, ProvingKey, Circuit};
pub use crate::zk::proofs::{ProofChallenge, ProofResponse};

#[cfg(feature = "std")]
pub use crate::error::{ErrorKind, Context};

// Feature-gated exports
#[cfg(feature = "circom")]
pub use crate::zk::circuits::CircomCircuit;
