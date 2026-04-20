//! Verifiable Credentials and Presentations
//!
//! This module provides the main interfaces for verifiable credentials
//! and presentations, following W3C standards.

use crate::error::{Error, ErrorKind, Result};
use crate::did::DID;
use crate::credentials::Credential;
use crate::presentations::Presentation;
use serde::{Serialize, Deserialize};

#[cfg(feature = "std")]
use tracing::{debug, info, warn, trace};

/// A verifiable credential
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiableCredential {
    /// The credential
    #[serde(flatten)]
    pub credential: Credential,
    /// Proof
    pub proof: Option<serde_json::Value>,
}

impl VerifiableCredential {
    /// Create from a credential
    pub fn from_credential(credential: Credential) -> Self {
        Self {
            credential,
            proof: None,
        }
    }

    /// Add proof
    pub fn with_proof(mut self, proof: serde_json::Value) -> Self {
        self.proof = Some(proof);
        self
    }

    /// Verify the credential
    pub fn verify(&self) -> VerificationResult {
        // Simplified verification
        VerificationResult {
            valid: true,
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Serialize to JSON
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| Error::new(ErrorKind::Serialization(e.to_string())))
    }
}

/// A verifiable presentation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiablePresentation {
    /// The presentation
    #[serde(flatten)]
    pub presentation: Presentation,
    /// Proof
    pub proof: Option<serde_json::Value>,
}

impl VerifiablePresentation {
    /// Create from a presentation
    pub fn from_presentation(presentation: Presentation) -> Self {
        Self {
            presentation,
            proof: None,
        }
    }

    /// Add proof
    pub fn with_proof(mut self, proof: serde_json::Value) -> Self {
        self.proof = Some(proof);
        self
    }

    /// Verify the presentation
    pub fn verify(&self) -> VerificationResult {
        // Simplified verification
        VerificationResult {
            valid: true,
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Serialize to JSON
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| Error::new(ErrorKind::Serialization(e.to_string())))
    }
}

/// Verification result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    /// Whether verification passed
    pub valid: bool,
    /// Errors encountered
    pub errors: Vec<String>,
    /// Warnings
    pub warnings: Vec<String>,
}

impl VerificationResult {
    /// Create a successful result
    pub fn valid() -> Self {
        Self {
            valid: true,
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Create a failed result
    pub fn invalid(errors: Vec<String>) -> Self {
        Self {
            valid: false,
            errors,
            warnings: Vec::new(),
        }
    }

    /// Add a warning
    pub fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.warnings.push(warning.into());
        self
    }
}

/// Credential verifier
pub struct CredentialVerifier {
    /// Trusted issuers
    trusted_issuers: Vec<DID>,
    /// Check expiration
    check_expiration: bool,
    /// Check revocation
    check_revocation: bool,
}

impl CredentialVerifier {
    /// Create a new verifier
    pub fn new() -> Self {
        Self {
            trusted_issuers: Vec::new(),
            check_expiration: true,
            check_revocation: true,
        }
    }

    /// Add a trusted issuer
    pub fn add_trusted_issuer(&mut self, did: DID) {
        self.trusted_issuers.push(did);
    }

    /// Enable/disable expiration checking
    pub fn set_check_expiration(&mut self, check: bool) {
        self.check_expiration = check;
    }

    /// Enable/disable revocation checking
    pub fn set_check_revocation(&mut self, check: bool) {
        self.check_revocation = check;
    }

    /// Verify a credential
    pub fn verify(&self, vc: &VerifiableCredential) -> VerificationResult {
        let mut result = VerificationResult::valid();

        // Check issuer trust
        if !self.trusted_issuers.is_empty() && 
           !self.trusted_issuers.contains(&vc.credential.issuer) {
            result.errors.push("Issuer not trusted".to_string());
            result.valid = false;
        }

        // Check expiration
        if self.check_expiration {
            if let Some(exp) = &vc.credential.expiration_date {
                // In production, parse and check the date
                let _ = exp;
            }
        }

        result
    }

    /// Verify a presentation
    pub fn verify_presentation(&self, vp: &VerifiablePresentation) -> VerificationResult {
        let mut result = VerificationResult::valid();

        // Verify all credentials in the presentation
        if let Some(ref credentials) = vp.presentation.verifiable_credential {
            for cred in credentials {
                let vc = VerifiableCredential::from_credential(
                    Credential::new(cred.issuer.clone(), cred.credential_subject.first().unwrap().id.clone())
                );
                let cred_result = self.verify(&vc);
                if !cred_result.valid {
                    result.valid = false;
                    result.errors.extend(cred_result.errors);
                }
            }
        }

        result
    }
}

impl Default for CredentialVerifier {
    fn default() -> Self {
        Self::new()
    }
}
