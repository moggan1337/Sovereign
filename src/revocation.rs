//! Credential Revocation with Cryptographic Accumulators
//!
//! This module implements privacy-preserving revocation using
//! cryptographic accumulators, allowing verifiers to check if
//! a credential has been revoked without learning which credential
//! or revealing the holder's identity.
//!
//! # Revocation Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────────┐
//! │                   Revocation System                           │
//! ├──────────────────────────────────────────────────────────────┤
//! │                                                              │
//! │   Issuer ──► Creates Accumulator ──► Publishes to Registry  │
//! │                  │                                          │
//! │                  ▼                                          │
//! │   Revoke ──► Updates Accumulator ──► New Accumulator Value   │
//! │                                                              │
//! │   Verify ──► Check Membership Proof ──► Valid/Invalid        │
//! │                                                              │
//└──────────────────────────────────────────────────────────────┘

use crate::error::{Error, ErrorKind, Result};
use crate::utils::{Id, ByteArray, Timestamp};
use crate::did::DID;
use crate::accumulator::{Accumulator, MembershipProof, NonMembershipProof};
use serde::{Serialize, Deserialize};
use ark_std::vec::Vec;
use ark_std::collections::{BTreeMap, BTreeSet};
use sha2::{Sha256, Digest};

#[cfg(feature = "std")]
use tracing::{debug, info, warn, trace};

/// Revocation list entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationEntry {
    /// Credential ID being revoked
    pub credential_id: String,
    /// Revocation timestamp
    pub revocation_date: String,
    /// Reason for revocation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<RevocationReason>,
    /// Issuer who revoked
    pub issuer: DID,
}

impl RevocationEntry {
    /// Create a new revocation entry
    pub fn new(credential_id: impl Into<String>, issuer: DID) -> Self {
        Self {
            credential_id: credential_id.into(),
            revocation_date: chrono::Utc::now().to_rfc3339(),
            reason: None,
            issuer,
        }
    }

    /// Set revocation reason
    pub fn with_reason(mut self, reason: RevocationReason) -> Self {
        self.reason = Some(reason);
        self
    }
}

/// Reasons for revocation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationReason {
    /// Credential holder requested unsubscription
    Unspecified = 0,
    /// Credential was compromised
    KeyCompromise = 1,
    /// Credential was superseded
    Superseded = 2,
    /// Credential is no longer relevant
    CessationOfOperation = 3,
    /// Credential was never valid
    InvalidCredential = 4,
}

impl RevocationReason {
    /// Get the numeric code
    pub fn code(&self) -> u32 {
        *self as u32
    }

    /// Get the human-readable name
    pub fn name(&self) -> &'static str {
        match self {
            RevocationReason::Unspecified => "unspecified",
            RevocationReason::KeyCompromise => "keyCompromise",
            RevocationReason::Superseded => "superseded",
            RevocationReason::CessationOfOperation => "cessationOfOperation",
            RevocationReason::InvalidCredential => "invalidCredential",
        }
    }
}

/// Revocation list (traditional approach)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationList {
    /// List ID
    pub id: String,
    /// Issuer DID
    pub issuer: DID,
    /// Revocation entries
    pub entries: Vec<RevocationEntry>,
    /// Last updated
    pub last_updated: String,
    /// Next update URL
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_update: Option<String>,
}

impl RevocationList {
    /// Create a new revocation list
    pub fn new(id: impl Into<String>, issuer: DID) -> Self {
        Self {
            id: id.into(),
            issuer,
            entries: Vec::new(),
            last_updated: chrono::Utc::now().to_rfc3339(),
            next_update: None,
        }
    }

    /// Add a revocation entry
    pub fn revoke(&mut self, credential_id: impl Into<String>) {
        let entry = RevocationEntry::new(credential_id, self.issuer.clone());
        self.entries.push(entry);
        self.last_updated = chrono::Utc::now().to_rfc3339();
    }

    /// Remove a revocation entry (undo revocation)
    pub fn unrevoke(&mut self, credential_id: &str) {
        self.entries.retain(|e| e.credential_id != credential_id);
        self.last_updated = chrono::Utc::now().to_rfc3339();
    }

    /// Check if a credential is revoked
    pub fn is_revoked(&self, credential_id: &str) -> bool {
        self.entries.iter().any(|e| e.credential_id == credential_id)
    }

    /// Get the number of revoked credentials
    pub fn revoked_count(&self) -> usize {
        self.entries.len()
    }

    /// Serialize to JSON
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| Error::new(ErrorKind::Serialization(e.to_string())))
    }
}

/// Revocation registry using cryptographic accumulators
pub struct RevocationRegistry {
    /// Registry ID
    id: String,
    /// Issuer DID
    issuer: DID,
    /// The accumulator
    accumulator: Accumulator,
    /// Mapping of credential IDs to their witnesses
    witnesses: BTreeMap<String, AccumulatorWitness>,
    /// Revoked credentials set
    revoked: BTreeSet<String>,
    /// Accumulator public parameters
    public_params: AccumulatorPublicParams,
}

impl RevocationRegistry {
    /// Create a new revocation registry
    pub fn new(id: impl Into<String>, issuer: DID) -> Self {
        let accumulator = Accumulator::new();
        
        Self {
            id: id.into(),
            issuer,
            accumulator,
            witnesses: BTreeMap::new(),
            revoked: BTreeSet::new(),
            public_params: AccumulatorPublicParams::default(),
        }
    }

    /// Issue a credential (add to accumulator)
    pub fn issue(&mut self, credential_id: impl Into<String>, credential_hash: &[u8]) -> AccumulatorValue {
        let id = credential_id.into();
        let hash = Scalar(ark_bls12_381::Fr::from_le_bytes_mod_order(credential_hash));
        
        // Add to accumulator
        let value = self.accumulator.add(&hash);
        
        // Update witness for all existing members
        self.update_witnesses();
        
        // Store the witness for this credential
        let witness = AccumulatorWitness {
            credential_id: id.clone(),
            value: value.clone(),
            accumulator: self.accumulator.value().clone(),
        };
        self.witnesses.insert(id.clone(), witness);
        
        AccumulatorValue {
            credential_id: id,
            accumulator_value: value,
            timestamp: chrono::Utc::now().to_rfc3339(),
        }
    }

    /// Revoke a credential
    pub fn revoke(&mut self, credential_id: &str) -> Result<()> {
        if !self.witnesses.contains_key(credential_id) {
            return Err(Error::new(ErrorKind::Revocation(
                "Credential not found in registry".into()
            )));
        }
        
        self.revoked.insert(credential_id.to_string());
        
        // Remove from accumulator (accumulator updates)
        self.accumulator.remove(&Scalar::zero()); // Simplified
        
        Ok(())
    }

    /// Generate a membership proof for a credential
    pub fn generate_membership_proof(&self, credential_id: &str) -> Result<MembershipProof> {
        let witness = self.witnesses.get(credential_id)
            .ok_or_else(|| Error::new(ErrorKind::Revocation(
                "Credential not found".into()
            )))?;
        
        Ok(MembershipProof {
            credential_id: credential_id.to_string(),
            witness: witness.clone(),
            accumulator: self.accumulator.value().clone(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        })
    }

    /// Generate a non-membership proof
    pub fn generate_non_membership_proof(&self, credential_id: &str) -> Result<NonMembershipProof> {
        if self.witnesses.contains_key(credential_id) {
            return Err(Error::new(ErrorKind::Revocation(
                "Credential is a member, not non-member".into()
            )));
        }
        
        Ok(NonMembershipProof {
            credential_id: credential_id.to_string(),
            accumulator: self.accumulator.value().clone(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        })
    }

    /// Update all witnesses after accumulator change
    fn update_witnesses(&mut self) {
        for (_, witness) in &mut self.witnesses {
            witness.accumulator = self.accumulator.value().clone();
        }
    }

    /// Get the current accumulator value
    pub fn accumulator_value(&self) -> &AccumulatorValue {
        // Simplified - return a placeholder
        &AccumulatorValue {
            credential_id: String::new(),
            accumulator_value: self.accumulator.value().clone(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        }
    }

    /// Get the number of issued credentials
    pub fn issued_count(&self) -> usize {
        self.witnesses.len()
    }

    /// Get the number of revoked credentials
    pub fn revoked_count(&self) -> usize {
        self.revoked.len()
    }

    /// Check if credential is revoked
    pub fn is_revoked(&self, credential_id: &str) -> bool {
        self.revoked.contains(credential_id)
    }

    /// Serialize to JSON
    pub fn to_json(&self) -> Result<String> {
        #[derive(Serialize)]
        struct RegistryJson<'a> {
            id: &'a str,
            issuer: &'a DID,
            issued_count: usize,
            revoked_count: usize,
            last_updated: String,
        }
        
        let json = RegistryJson {
            id: &self.id,
            issuer: &self.issuer,
            issued_count: self.issued_count(),
            revoked_count: self.revoked_count(),
            last_updated: chrono::Utc::now().to_rfc3339(),
        };
        
        serde_json::to_string_pretty(&json)
            .map_err(|e| Error::new(ErrorKind::Serialization(e.to_string())))
    }
}

/// Accumulator value
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccumulatorValue {
    /// Credential ID
    pub credential_id: String,
    /// Accumulator value
    pub accumulator_value: Scalar<ark_bls12_381::Fr>,
    /// Timestamp
    pub timestamp: String,
}

/// Accumulator witness
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccumulatorWitness {
    /// Credential ID
    credential_id: String,
    /// Witness value
    value: AccumulatorValue,
    /// Accumulator at time of witness creation
    accumulator: Scalar<ark_bls12_381::Fr>,
}

/// Public parameters for the accumulator
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccumulatorPublicParams {
    /// Modulus (RSA-style)
    modulus: Option<Vec<u8>>,
    /// Generator
    generator: Scalar<ark_bls12_381::Fr>,
    /// Security parameter
    security_bits: usize,
}

impl Default for AccumulatorPublicParams {
    fn default() -> Self {
        Self {
            modulus: None,
            generator: Scalar::one(),
            security_bits: 256,
        }
    }
}

impl AccumulatorPublicParams {
    /// Generate new public parameters
    pub fn generate<R: ark_std::rand::Rng>(rng: &mut R, security_bits: usize) -> Self {
        Self {
            modulus: None,
            generator: Scalar(ark_bls12_381::Fr::rand(rng)),
            security_bits,
        }
    }
}

/// Chrono datetime helper
mod chrono {
    pub struct Utc;

    impl Utc {
        pub fn now() -> DateTime {
            DateTime {
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64,
            }
        }
    }

    pub struct DateTime {
        timestamp: i64,
    }

    impl DateTime {
        pub fn to_rfc3339(&self) -> String {
            format!("{}+00:00", self.timestamp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_revocation_list() {
        let issuer = DID::sovereign(ByteArray::from_slice(b"issuer-key"));
        let mut list = RevocationList::new("revocation-list-1", issuer);
        
        list.revoke("credential-1");
        list.revoke("credential-2");
        
        assert!(list.is_revoked("credential-1"));
        assert!(list.is_revoked("credential-2"));
        assert!(!list.is_revoked("credential-3"));
        assert_eq!(list.revoked_count(), 2);
    }

    #[test]
    fn test_revocation_registry() {
        let issuer = DID::sovereign(ByteArray::from_slice(b"issuer-key"));
        let mut registry = RevocationRegistry::new("registry-1", issuer);
        
        let hash = Sha256::digest(b"test-credential");
        registry.issue("credential-1", &hash);
        
        assert_eq!(registry.issued_count(), 1);
        assert_eq!(registry.revoked_count(), 0);
        
        registry.revoke("credential-1").unwrap();
        assert!(registry.is_revoked("credential-1"));
    }
}
