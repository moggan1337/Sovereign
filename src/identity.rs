//! Identity Management
//!
//! This module provides the main identity management interface
//! for creating, managing, and using decentralized identities.

use crate::error::{Error, ErrorKind, Result};
use crate::did::{DID, DIDDocument, DIDMethod, DIDResolver, DIDURL, VerificationMethod, VerificationRelationship};
use crate::credentials::{Credential, Attribute, AttributeValue};
use crate::presentations::{Presentation, PresentationBuilder, ProofOptions};
use crate::revocation::{RevocationRegistry, RevocationList};
use crate::recovery::{SocialRecovery, RecoveryThreshold, Guardian};
use crate::zk::bbs::{BBSPublicKey, BBSPrivateKey, BBSSignature};
use crate::utils::ByteArray;
use serde::{Serialize, Deserialize};
use ark_std::vec::Vec;
use ark_std::collections::BTreeMap;
use sha2::{Sha256, Digest};

#[cfg(feature = "std")]
use tracing::{debug, info, warn, trace};

/// A decentralized identity
#[derive(Debug, Clone)]
pub struct Identity {
    /// The DID
    did: DID,
    /// DID Document
    document: DIDDocument,
    /// BBS+ key pair for credentials
    bbs_keypair: (BBSPrivateKey, BBSPublicKey),
    /// Social recovery
    social_recovery: Option<SocialRecovery>,
    /// Issued credentials
    issued_credentials: Vec<Credential>,
    /// Received credentials
    received_credentials: Vec<Credential>,
    /// Revocation registry (if issuer)
    revocation_registry: Option<RevocationRegistry>,
}

impl Identity {
    /// Create a new identity
    pub fn new(seed: impl AsRef<[u8]>) -> Result<Self> {
        // Derive keys from seed
        let hash = Sha256::digest(seed.as_ref());
        let key_bytes: [u8; 32] = hash.into();
        
        // Generate DID
        let did = DID::from_public_key(&key_bytes);
        
        // Create DID Document
        let mut document = DIDDocument::new(did.clone());
        
        // Generate BBS+ key pair
        let mut rng = crate::crypto::CryptographicRng::new(seed.as_ref());
        let (bbs_sk, bbs_pk) = BBSPrivateKey::key_pair(&mut rng, 10); // Support 10 attributes
        
        // Add verification method
        let vm_id = did.key_id("bbs-key-1");
        let vm = VerificationMethod::new(
            vm_id,
            "Bls12381G2Key2020",
            did.clone(),
        );
        document.add_verification_method(vm);
        
        // Add authentication verification relationship
        document.add_verification(
            VerificationRelationship::Authentication,
            serde_json::json!(vm_id.as_str()),
        );
        
        // Add assertion verification relationship
        document.add_verification(
            VerificationRelationship::Assertion,
            serde_json::json!(vm_id.as_str()),
        );

        Ok(Self {
            did,
            document,
            bbs_keypair: (bbs_sk, bbs_pk),
            social_recovery: None,
            issued_credentials: Vec::new(),
            received_credentials: Vec::new(),
            revocation_registry: None,
        })
    }

    /// Get the DID
    pub fn did(&self) -> &DID {
        &self.did
    }

    /// Get the DID Document
    pub fn did_document(&self) -> DIDDocument {
        self.document.clone()
    }

    /// Get the BBS public key
    pub fn public_key(&self) -> &BBSPublicKey {
        &self.bbs_keypair.1
    }

    /// Get the BBS private key
    pub fn private_key(&self) -> &BBSPrivateKey {
        &self.bbs_keypair.0
    }

    /// Issue a credential to another identity
    pub fn issue_credential(&mut self, attributes: &[Attribute]) -> Result<Credential> {
        let subject = self.did.clone();
        let mut credential = Credential::new(self.did.clone(), subject);
        
        // Add attributes
        for attr in attributes {
            credential.add_attribute(&attr.name, attr.value.clone());
        }
        
        // Sign the credential
        let signed = credential.sign(&self.bbs_keypair.0, &self.bbs_keypair.1)?;
        
        self.issued_credentials.push(signed.clone());
        Ok(signed)
    }

    /// Issue a credential to a specific subject
    pub fn issue_credential_to(
        &mut self,
        subject: &DID,
        attributes: &[(&str, AttributeValue)],
    ) -> Result<Credential> {
        let mut credential = Credential::new(self.did.clone(), subject.clone());
        
        for (name, value) in attributes {
            credential.add_attribute(*name, value.clone());
        }
        
        let signed = credential.sign(&self.bbs_keypair.0, &self.bbs_keypair.1)?;
        
        self.issued_credentials.push(signed.clone());
        Ok(signed)
    }

    /// Receive a credential
    pub fn receive_credential(&mut self, credential: Credential) -> Result<()> {
        // Verify the credential
        credential.verify_signature(&self.bbs_keypair.1)?;
        
        self.received_credentials.push(credential);
        Ok(())
    }

    /// Create a presentation with selective disclosure
    pub fn create_presentation(
        &self,
        credential: &Credential,
        disclosed_attributes: Vec<&str>,
        challenge: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Presentation> {
        // Create presentation builder
        let builder = PresentationBuilder::new(self.did.clone())
            .add_credential(credential.clone(), disclosed_attributes);
        
        // Add proof options if provided
        if let (Some(ch), Some(dom)) = (challenge, domain) {
            let options = ProofOptions::new(ch, dom);
            builder.with_options(options).build()
        } else {
            builder.build()
        }
    }

    /// Create a presentation with predicates
    pub fn create_presentation_with_predicates(
        &self,
        credential: &Credential,
        disclosed: Vec<&str>,
        predicates: Vec<crate::presentations::PredicateClaim>,
    ) -> Result<Presentation> {
        PresentationBuilder::new(self.did.clone())
            .add_credential(credential.clone(), disclosed)
            .add_predicates(predicates)
            .build()
    }

    /// Verify a presentation
    pub fn verify_presentation(&self, presentation: &Presentation) -> Result<bool> {
        // Check holder
        if presentation.holder != self.did {
            return Ok(false);
        }

        // Verify proofs (simplified)
        if let Some(proof) = &presentation.proof {
            match proof {
                crate::presentations::PresentationProof::BBS(bbs_proof) => {
                    bbs_proof.proof.verify(&self.bbs_keypair.1)?;
                }
                _ => {}
            }
        }

        Ok(true)
    }

    /// Set up social recovery
    pub fn setup_social_recovery(&mut self, threshold: RecoveryThreshold) -> &mut SocialRecovery {
        let recovery = SocialRecovery::new(self.did.clone(), threshold);
        self.social_recovery = Some(recovery);
        self.social_recovery.as_mut().unwrap()
    }

    /// Add a recovery guardian
    pub fn add_recovery_guardian(&mut self, guardian: Guardian) -> Result<()> {
        if let Some(ref mut recovery) = self.social_recovery {
            recovery.add_guardian(guardian)
        } else {
            Err(Error::new(ErrorKind::Recovery(
                "Social recovery not initialized".into()
            )))
        }
    }

    /// Get the social recovery manager
    pub fn social_recovery(&self) -> Option<&SocialRecovery> {
        self.social_recovery.as_ref()
    }

    /// Get mutable social recovery
    pub fn social_recovery_mut(&mut self) -> Option<&mut SocialRecovery> {
        self.social_recovery.as_mut()
    }

    /// Set up revocation registry (for issuers)
    pub fn setup_revocation_registry(&mut self, registry_id: impl Into<String>) {
        let registry = RevocationRegistry::new(registry_id, self.did.clone());
        self.revocation_registry = Some(registry);
    }

    /// Revoke a credential
    pub fn revoke_credential(&mut self, credential_id: &str) -> Result<()> {
        if let Some(ref mut registry) = self.revocation_registry {
            registry.revoke(credential_id)
        } else {
            Err(Error::new(ErrorKind::Revocation(
                "Revocation registry not set up".into()
            )))
        }
    }

    /// Get issued credentials
    pub fn issued_credentials(&self) -> &[Credential] {
        &self.issued_credentials
    }

    /// Get received credentials
    pub fn received_credentials(&self) -> &[Credential] {
        &self.received_credentials
    }

    /// Export the identity as JSON
    pub fn export(&self) -> Result<IdentityExport> {
        Ok(IdentityExport {
            did: self.did.to_string(),
            document: self.document.to_json()?,
            bbs_public_key: self.bbs_keypair.1.to_bytes(),
            // Note: Private key should be encrypted before export
        })
    }
}

/// Identity export data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityExport {
    /// DID string
    pub did: String,
    /// DID Document JSON
    pub document: String,
    /// BBS public key bytes
    pub bbs_public_key: Vec<u8>,
    /// Has social recovery
    pub has_social_recovery: bool,
    /// Has revocation registry
    pub has_revocation_registry: bool,
}

/// Identity manager for multiple identities
pub struct IdentityManager {
    /// Registered identities
    identities: BTreeMap<DID, Identity>,
    /// DID resolver
    resolver: DIDResolver,
}

impl IdentityManager {
    /// Create a new identity manager
    pub fn new() -> Self {
        Self {
            identities: BTreeMap::new(),
            resolver: DIDResolver::new(),
        }
    }

    /// Create a new identity
    pub fn create_identity(&mut self, seed: impl AsRef<[u8]>) -> Result<Identity> {
        let identity = Identity::new(seed)?;
        self.identities.insert(identity.did().clone(), identity.clone());
        Ok(identity)
    }

    /// Get an identity by DID
    pub fn get_identity(&self, did: &DID) -> Option<&Identity> {
        self.identities.get(did)
    }

    /// Get a mutable identity
    pub fn get_identity_mut(&mut self, did: &DID) -> Option<&mut Identity> {
        self.identities.get_mut(did)
    }

    /// Remove an identity
    pub fn remove_identity(&mut self, did: &DID) -> Option<Identity> {
        self.identities.remove(did)
    }

    /// List all identities
    pub fn list_identities(&self) -> Vec<&DID> {
        self.identities.keys().collect()
    }

    /// Get the resolver
    pub fn resolver(&self) -> &DIDResolver {
        &self.resolver
    }
}

impl Default for IdentityManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_creation() {
        let identity = Identity::new("test-seed".as_bytes()).unwrap();
        
        assert!(!identity.did().as_str().is_empty());
        assert_eq!(identity.did().method(), "sov");
    }

    #[test]
    fn test_credential_issuance() {
        let mut issuer = Identity::new("issuer-seed".as_bytes()).unwrap();
        let subject = DID::sovereign(ByteArray::from_slice(b"subject-key"));
        
        let credential = issuer.issue_credential_to(
            &subject,
            &[
                ("name", AttributeValue::string("Alice")),
                ("age", AttributeValue::integer(25)),
            ],
        ).unwrap();
        
        assert_eq!(credential.credential_subject.first().unwrap().id, subject);
    }

    #[test]
    fn test_social_recovery_setup() {
        let mut identity = Identity::new("test-seed".as_bytes()).unwrap();
        
        let recovery = identity.setup_social_recovery(RecoveryThreshold::two_of_three());
        
        let guardian = Guardian::new(
            "guardian-1",
            DID::sovereign(ByteArray::from_slice(b"guardian-1-key")),
            "Guardian 1",
        );
        
        recovery.add_guardian(guardian).unwrap();
        
        assert_eq!(identity.social_recovery().unwrap().guardians().len(), 1);
    }
}
