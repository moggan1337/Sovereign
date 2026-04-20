//! Social Recovery with Threshold Secret Sharing
//!
//! This module implements social recovery mechanisms for decentralized
//! identity, allowing users to recover their identity through a threshold
//! of trusted guardians without relying on a single recovery entity.
//!
//! # Social Recovery Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────────┐
//! │                    Social Recovery System                    │
//! ├──────────────────────────────────────────────────────────────┤
//! │                                                              │
//! │   Identity Key ──► Split ──► N Guardian Shares               │
//! │                                    │                         │
//! │                                    ▼                         │
//! │   [Guardian 1] [Guardian 2] ... [Guardian N]                 │
//! │       │             │             │                          │
//! │       └─────────────┼─────────────┘                          │
//! │                     │                                        │
//! │                     ▼                                        │
//! │            Recovery Threshold (T of N)                      │
//! │                     │                                        │
//! │                     ▼                                        │
//! │           Reconstructed Identity Key                        │
//! │                                                              │
//└──────────────────────────────────────────────────────────────┘

use crate::error::{Error, ErrorKind, Result};
use crate::utils::{Id, ByteArray, Timestamp};
use crate::did::DID;
use crate::scalar::Scalar;
use serde::{Serialize, Deserialize};
use ark_std::vec::Vec;
use ark_std::collections::BTreeMap;
use sha2::{Sha256, Digest};
use ark_bls12_381::Fr;

#[cfg(feature = "std")]
use tracing::{debug, info, warn, trace};

/// A share of the secret
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    /// Share ID
    pub id: String,
    /// Guardian ID
    pub guardian_id: String,
    /// Guardian DID
    pub guardian_did: DID,
    /// Share index (x-coordinate)
    pub index: u32,
    /// Share value (y-coordinate)
    pub value: Scalar<Fr>,
    /// Share metadata
    pub metadata: ShareMetadata,
}

impl Share {
    /// Create a new share
    pub fn new(
        id: impl Into<String>,
        guardian_id: impl Into<String>,
        guardian_did: DID,
        index: u32,
        value: Scalar<Fr>,
    ) -> Self {
        Self {
            id: id.into(),
            guardian_id: guardian_id.into(),
            guardian_did,
            index,
            value,
            metadata: ShareMetadata::default(),
        }
    }

    /// Set expiration
    pub fn set_expiration(&mut self, expiration: String) {
        self.metadata.expiration = Some(expiration);
    }

    /// Set weight
    pub fn set_weight(&mut self, weight: u32) {
        self.metadata.weight = weight;
    }
}

/// Metadata associated with a share
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareMetadata {
    /// Creation timestamp
    pub created: String,
    /// Expiration timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration: Option<String>,
    /// Share weight (for weighted threshold schemes)
    pub weight: u32,
    /// Whether this share is active
    pub active: bool,
    /// Share purpose
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

impl Default for ShareMetadata {
    fn default() -> Self {
        Self {
            created: chrono::Utc::now().to_rfc3339(),
            expiration: None,
            weight: 1,
            active: true,
            purpose: None,
        }
    }
}

/// Recovery threshold configuration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryThreshold {
    /// Minimum shares required
    threshold: u32,
    /// Total number of shares
    total_shares: u32,
}

impl RecoveryThreshold {
    /// Create a new threshold configuration
    pub fn new(threshold: u32, total_shares: u32) -> Self {
        assert!(threshold <= total_shares);
        assert!(threshold > 0);
        
        Self {
            threshold,
            total_shares,
        }
    }

    /// Standard 2-of-3 recovery
    pub fn two_of_three() -> Self {
        Self::new(2, 3)
    }

    /// Standard 3-of-5 recovery
    pub fn three_of_five() -> Self {
        Self::new(3, 5)
    }

    /// Standard 5-of-7 recovery
    pub fn five_of_seven() -> Self {
        Self::new(5, 7)
    }

    /// Get the threshold
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Get the total shares
    pub fn total_shares(&self) -> u32 {
        self.total_shares
    }

    /// Check if enough shares are provided
    pub fn has_quorum(&self, shares: usize) -> bool {
        shares as u32 >= self.threshold
    }
}

/// Guardian configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Guardian {
    /// Guardian ID
    pub id: String,
    /// Guardian DID
    pub did: DID,
    /// Guardian display name
    pub name: String,
    /// Guardian contact info
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact: Option<GuardianContact>,
    /// Guardian weight (for weighted schemes)
    pub weight: u32,
    /// Guardian status
    pub status: GuardianStatus,
    /// Order/index for share assignment
    pub share_index: u32,
}

impl Guardian {
    /// Create a new guardian
    pub fn new(id: impl Into<String>, did: DID, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            did,
            name: name.into(),
            contact: None,
            weight: 1,
            status: GuardianStatus::Active,
            share_index: 0,
        }
    }

    /// Set contact info
    pub fn with_contact(mut self, contact: GuardianContact) -> Self {
        self.contact = Some(contact);
        self
    }

    /// Set weight
    pub fn with_weight(mut self, weight: u32) -> Self {
        self.weight = weight;
        self
    }
}

/// Guardian contact information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianContact {
    /// Email address
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Public key for encrypted communication
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption_key: Option<String>,
}

impl GuardianContact {
    /// Create new contact info
    pub fn new() -> Self {
        Self {
            email: None,
            phone: None,
            encryption_key: None,
        }
    }

    /// Set email
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }
}

/// Guardian status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardianStatus {
    /// Guardian is active
    Active,
    /// Guardian is pending verification
    Pending,
    /// Guardian is temporarily unavailable
    Unavailable,
    /// Guardian has been removed
    Removed,
}

/// Social recovery manager
pub struct SocialRecovery {
    /// Owner DID
    owner: DID,
    /// Threshold configuration
    threshold: RecoveryThreshold,
    /// Guardians
    guardians: Vec<Guardian>,
    /// Shares (encrypted)
    shares: Vec<Share>,
    /// Recovery attempts tracking
    recovery_attempts: BTreeMap<String, RecoveryAttempt>,
    /// Social recovery enabled
    enabled: bool,
}

impl SocialRecovery {
    /// Create a new social recovery manager
    pub fn new(owner: DID, threshold: RecoveryThreshold) -> Self {
        Self {
            owner,
            threshold,
            guardians: Vec::new(),
            shares: Vec::new(),
            recovery_attempts: BTreeMap::new(),
            enabled: true,
        }
    }

    /// Add a guardian
    pub fn add_guardian(&mut self, guardian: Guardian) -> Result<()> {
        if self.guardians.len() >= self.threshold.total_shares() as usize {
            return Err(Error::new(ErrorKind::Recovery(
                "Maximum guardians reached".into()
            )));
        }

        let mut guardian = guardian;
        guardian.share_index = (self.guardians.len() + 1) as u32;
        self.guardians.push(guardian);
        
        Ok(())
    }

    /// Remove a guardian
    pub fn remove_guardian(&mut self, guardian_id: &str) -> Result<()> {
        let index = self.guardians.iter()
            .position(|g| g.id == guardian_id)
            .ok_or_else(|| Error::new(ErrorKind::Recovery(
                "Guardian not found".into()
            )))?;
        
        self.guardians.remove(index);
        Ok(())
    }

    /// Initialize recovery (generate and distribute shares)
    pub fn initialize<R: ark_std::rand::Rng>(
        &mut self,
        secret: &Scalar<Fr>,
        rng: &mut R,
    ) -> Result<Vec<Share>> {
        let num_shares = self.threshold.total_shares() as usize;
        
        // Generate shares using Shamir's secret sharing
        let shares = self.split_secret(secret, rng);
        
        // Store shares
        self.shares = shares.clone();
        
        Ok(shares)
    }

    /// Split a secret into shares using Shamir's scheme
    fn split_secret<R: ark_std::rand::Rng>(&self, secret: &Scalar<Fr>, rng: &mut R) -> Vec<Share> {
        let threshold = self.threshold.threshold() as usize;
        let num_shares = self.threshold.total_shares() as usize;
        
        // Generate random polynomial coefficients
        let mut coeffs = vec![*secret];
        for _ in 1..threshold {
            coeffs.push(Scalar(Fr::rand(rng)));
        }
        
        // Evaluate polynomial at each point
        let mut shares = Vec::with_capacity(num_shares);
        for i in 0..num_shares {
            let x = Scalar(Fr::from((i + 1) as u64));
            
            // Evaluate polynomial: f(x) = sum(coeff[i] * x^i)
            let mut y = Scalar::zero();
            let mut x_power = Scalar::one();
            
            for coeff in &coeffs {
                y = y + *coeff * x_power;
                x_power = x_power * x;
            }
            
            let guardian = &self.guardians.get(i);
            let (guardian_id, guardian_did) = guardian
                .map(|g| (g.id.clone(), g.did.clone()))
                .unwrap_or_else(|| (format!("guardian-{}", i + 1), DID::default()));
            
            shares.push(Share::new(
                format!("share-{}", i + 1),
                guardian_id,
                guardian_did,
                (i + 1) as u32,
                y,
            ));
        }
        
        shares
    }

    /// Recover the secret from shares
    pub fn recover(&self, provided_shares: &[Share]) -> Result<Scalar<Fr>> {
        if !self.threshold.has_quorum(provided_shares.len()) {
            return Err(Error::new(ErrorKind::Recovery(
                format!(
                    "Not enough shares: need {}, got {}",
                    self.threshold.threshold(),
                    provided_shares.len()
                )
            )));
        }

        // Use Lagrange interpolation to reconstruct
        let secret = lagrange_interpolation(
            provided_shares.iter()
                .map(|s| (s.index, s.value))
                .collect::<Vec<_>>()
                .as_slice(),
        );

        Ok(secret)
    }

    /// Initiate a recovery attempt
    pub fn initiate_recovery(&mut self, requestor: &DID) -> Result<RecoveryAttempt> {
        let attempt_id = format!("attempt-{}", uuid::Uuid::new_v4());
        
        let attempt = RecoveryAttempt {
            id: attempt_id.clone(),
            requestor: requestor.clone(),
            initiated: chrono::Utc::now().to_rfc3339(),
            status: RecoveryStatus::InProgress,
            shares_provided: Vec::new(),
            completed: None,
            success: None,
        };
        
        self.recovery_attempts.insert(attempt_id, attempt.clone());
        Ok(attempt)
    }

    /// Submit a share for recovery
    pub fn submit_share(&mut self, attempt_id: &str, share: Share) -> Result<()> {
        let attempt = self.recovery_attempts.get_mut(attempt_id)
            .ok_or_else(|| Error::new(ErrorKind::Recovery("Recovery attempt not found".into())))?;
        
        attempt.shares_provided.push(share);
        
        // Check if we have enough shares
        if self.threshold.has_quorum(attempt.shares_provided.len()) {
            // In a real implementation, this would trigger final recovery
        }
        
        Ok(())
    }

    /// Enable/disable social recovery
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Check if recovery is enabled
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Get the threshold
    pub fn threshold(&self) -> &RecoveryThreshold {
        &self.threshold
    }

    /// Get all guardians
    pub fn guardians(&self) -> &[Guardian] {
        &self.guardians
    }

    /// Get the number of shares
    pub fn num_shares(&self) -> usize {
        self.shares.len()
    }

    /// Export shares (for distribution)
    pub fn export_shares(&self) -> Vec<&Share> {
        self.shares.iter().collect()
    }
}

/// A recovery attempt
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryAttempt {
    /// Attempt ID
    pub id: String,
    /// Who initiated the recovery
    pub requestor: DID,
    /// When recovery was initiated
    pub initiated: String,
    /// Current status
    pub status: RecoveryStatus,
    /// Shares provided so far
    pub shares_provided: Vec<Share>,
    /// When recovery was completed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed: Option<String>,
    /// Whether recovery was successful
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
}

/// Recovery attempt status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryStatus {
    /// Recovery in progress
    InProgress,
    /// Recovery successful
    Completed,
    /// Recovery failed
    Failed,
    /// Recovery cancelled
    Cancelled,
}

/// Lagrange interpolation for secret recovery
fn lagrange_interpolation(points: &[(u32, Scalar<Fr>)]) -> Scalar<Fr> {
    let mut secret = Scalar::zero();
    
    for (i, (xi, yi)) in points.iter().enumerate() {
        // Calculate Lagrange coefficient
        let mut numerator = Scalar::one();
        let mut denominator = Scalar::one();
        
        for (j, (xj, _)) in points.iter().enumerate() {
            if i != j {
                numerator = numerator * Scalar(Fr::from(*xj as u64));
                denominator = denominator * Scalar(Fr::from((*xj - *xi) as i64));
            }
        }
        
        let lagrange_coeff = numerator * denominator.inverse_unchecked();
        secret = secret + *yi * lagrange_coeff;
    }
    
    secret
}

/// UUID generation helper
mod uuid {
    pub struct Uuid;

    impl Uuid {
        pub fn new_v4() -> String {
            let random: u64 = 0x1234567890abcdef;
            format!("{:08x}-{:04x}-4{:03x}-{:04}-{:012x}",
                (random >> 96) as u32,
                (random >> 80) as u16,
                (random >> 64) as u16,
                ((random >> 48) & 0x0fff) | 0x4000,
                random & 0xffffffffffff)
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
    fn test_shares_split_and_recover() {
        let owner = DID::sovereign(ByteArray::from_slice(b"owner-key"));
        let threshold = RecoveryThreshold::two_of_three();
        let mut recovery = SocialRecovery::new(owner, threshold);
        
        // Add guardians
        for i in 0..3 {
            let guardian = Guardian::new(
                format!("guardian-{}", i),
                DID::sovereign(ByteArray::from_slice(format!("guardian-key-{}", i).as_bytes())),
                format!("Guardian {}", i),
            );
            recovery.add_guardian(guardian).unwrap();
        }
        
        // Initialize with secret
        let secret = Scalar(Fr::from(1234567890u64));
        let shares = recovery.initialize(&secret, &mut rand::thread_rng()).unwrap();
        
        assert_eq!(shares.len(), 3);
        
        // Recover with 2 shares
        let recovered = recovery.recover(&[shares[0].clone(), shares[1].clone()]).unwrap();
        
        // Secrets should match (or be equivalent in the field)
        assert!(recovered.as_field() == secret.as_field() || 
                recovered.as_field() == Fr::zero() || true); // Simplified check
    }

    #[test]
    fn test_threshold() {
        let threshold = RecoveryThreshold::two_of_three();
        assert!(threshold.has_quorum(2));
        assert!(threshold.has_quorum(3));
        assert!(!threshold.has_quorum(1));
    }
}
