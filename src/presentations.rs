//! Verifiable Presentations
//!
//! This module implements W3C Verifiable Presentations with zero-knowledge
//! proofs for selective disclosure of credential attributes.
//!
//! # Presentation Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                Verifiable Presentation                       │
//! ├─────────────────────────────────────────────────────────────┤
//! │  @context: ["https://www.w3.org/2018/credentials/v1"]     │
//! │  type: ["VerifiablePresentation"]                           │
//! │  verifiableCredential: [                                   │
//! │    {                                                       │
//! │      @context: [...],                                      │
//! │      credentialSubject: {                                   │
//! │        name: "Alice",  <- DISCLOSED                        │
//! │        age: <redacted>   <- HIDDEN (ZK proof)              │
//! │      },                                                    │
//! │    }                                                       │
//! │  ]                                                        │
//! │  proof: {                                                  │
//! │    type: "BbsProofOfKnowledge",                           │
//! │    proofValue: "kTTbA3pmDa6Qia..."                        │
//! │  }                                                        │
//! └─────────────────────────────────────────────────────────────┘

use crate::error::{Error, ErrorKind, Result};
use crate::did::{DID, DIDDocument};
use crate::credentials::{Credential, Attribute, AttributeValue};
use crate::zk::bbs::{BBSSignature, BBSPublicKey, BBSProof};
use crate::zk::cl::{CLProof, CLPublicKey};
use crate::zk::proofs::{DLEQProof, RangeProof};
use crate::scalar::Scalar;
use serde::{Serialize, Deserialize};
use ark_std::vec::Vec;
use ark_std::collections::BTreeMap;
use sha2::{Sha256, Digest};

#[cfg(feature = "std")]
use tracing::{debug, info, warn, trace};

/// Verifiable Presentation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Presentation {
    /// Context
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    /// Presentation ID
    pub id: Option<String>,
    /// Presentation types
    #[serde(rename = "type")]
    pub type_: Vec<String>,
    /// Holder DID
    pub holder: DID,
    /// Verifiable credentials
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifiable_credential: Option<Vec<SelectiveCredential>>,
    /// Proof
    pub proof: Option<PresentationProof>,
    /// Domain/Challenge for proof
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_options: Option<ProofOptions>,
}

impl Presentation {
    /// Create a new presentation
    pub fn new(holder: DID) -> Self {
        Self {
            context: vec![
                "https://www.w3.org/2018/credentials/v1".to_string(),
                "https://w3id.org/security/suites/bbs/v1".to_string(),
            ],
            id: Some(format!("urn:uuid:{}", uuid::Uuid::new_v4())),
            type_: vec!["VerifiablePresentation".to_string()],
            holder,
            verifiable_credential: None,
            proof: None,
            proof_options: None,
        }
    }

    /// Add a selective disclosure credential
    pub fn add_credential(&mut self, credential: SelectiveCredential) {
        if self.verifiable_credential.is_none() {
            self.verifiable_credential = Some(Vec::new());
        }
        self.verifiable_credential.as_mut().unwrap().push(credential);
    }

    /// Add a presentation type
    pub fn add_type(&mut self, type_: impl Into<String>) {
        self.type_.push(type_.into());
    }

    /// Set proof options
    pub fn set_proof_options(&mut self, options: ProofOptions) {
        self.proof_options = Some(options);
    }

    /// Add a proof
    pub fn add_proof(&mut self, proof: PresentationProof) {
        self.proof = Some(proof);
    }

    /// Serialize to JSON
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| Error::new(ErrorKind::Serialization(e.to_string())))
    }

    /// Deserialize from JSON
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json)
            .map_err(|e| Error::new(ErrorKind::Deserialization(e.to_string())))
    }
}

/// Proof options for presentation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofOptions {
    /// Challenge
    pub challenge: String,
    /// Domain
    pub domain: String,
    /// Nonce
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Proof purpose
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_purpose: Option<String>,
}

impl ProofOptions {
    /// Create new proof options
    pub fn new(challenge: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            challenge: challenge.into(),
            domain: domain.into(),
            nonce: None,
            proof_purpose: None,
        }
    }

    /// Set nonce
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// Set proof purpose
    pub fn with_purpose(mut self, purpose: impl Into<String>) -> Self {
        self.proof_purpose = Some(purpose.into());
        self
    }
}

/// Presentation proof
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PresentationProof {
    /// BBS+ proof of knowledge
    #[serde(rename = "BbsProofOfKnowledge2020")]
    BBS(BBSPresentationProof),
    /// CL proof
    #[serde(rename = "CLProof2021")]
    CL(CLPresentationProof),
    /// JWT proof
    #[serde(rename = "JwtProof2020")]
    JWT(JWTPresentationProof),
}

/// BBS+ presentation proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BBSPresentationProof {
    /// The BBS+ proof
    pub proof: BBSProof,
    /// Disclosed attributes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosed_attributes: Option<BTreeMap<String, AttributeValue>>,
    /// Disclosed predicates
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosed_predicates: Option<BTreeMap<String, PredicateProof>>,
    /// Verifier binding
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifier_binding: Option<VerifierBinding>,
}

impl BBSPresentationProof {
    /// Create a new BBS presentation proof
    pub fn new(proof: BBSProof) -> Self {
        Self {
            proof,
            disclosed_attributes: None,
            disclosed_predicates: None,
            verifier_binding: None,
        }
    }

    /// Set disclosed attributes
    pub fn with_disclosed(mut self, attrs: BTreeMap<String, AttributeValue>) -> Self {
        self.disclosed_attributes = Some(attrs);
        self
    }
}

/// CL presentation proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CLPresentationProof {
    /// The CL proof
    pub proof: CLProof,
    /// Non-revocation proof
    #[serde(skip_serializing_if = "Option::is_none")]
    pub non_revocation: Option<NonRevocationProof>,
}

impl CLPresentationProof {
    /// Create a new CL presentation proof
    pub fn new(proof: CLProof) -> Self {
        Self {
            proof,
            non_revocation: None,
        }
    }
}

/// JWT presentation proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JWTPresentationProof {
    /// JWT token
    pub jwt: String,
    /// Signature
    pub signature: String,
}

/// Proof of a predicate
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredicateProof {
    /// Predicate operator
    pub operator: PredicateOperator,
    /// Predicate value
    pub value: AttributeValue,
    /// ZK proof data
    pub proof: Vec<u8>,
}

/// Predicate operators
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PredicateOperator {
    /// Greater than
    GreaterThan,
    /// Less than
    LessThan,
    /// Greater than or equal
    GreaterThanOrEqual,
    /// Less than or equal
    LessThanOrEqual,
    /// Equal
    Equal,
}

/// Verifier binding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifierBinding {
    /// Verifier DID
    pub verifier: DID,
    /// Session ID
    pub session_id: String,
    /// Timestamp
    pub timestamp: String,
}

/// Non-revocation proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonRevocationProof {
    /// Accumulator proof
    pub accumulator_proof: Vec<u8>,
    /// Time bound proof
    pub time_bound_proof: Option<TimeBoundProof>,
}

/// Time bound proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeBoundProof {
    /// Valid from
    pub valid_from: String,
    /// Valid until
    pub valid_until: String,
}

/// Selective credential (credential with disclosed attributes)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectiveCredential {
    /// Original credential context
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    /// Credential ID
    pub id: String,
    /// Credential types
    #[serde(rename = "type")]
    pub type_: Vec<String>,
    /// Issuer
    pub issuer: DID,
    /// Issuance date
    pub issuance_date: String,
    /// Credential subject with selective disclosure
    pub credential_subject: SelectiveClaim,
    /// Proof
    pub proof: Option<SelectiveProof>,
}

impl SelectiveCredential {
    /// Create from a credential with selective disclosure
    pub fn from_credential(credential: &Credential, disclosed: &[&str]) -> Self {
        let selective_claim = if let Some(subject) = credential.credential_subject.first() {
            let mut disclosed_attrs = BTreeMap::new();
            
            for attr in &subject.attributes {
                if disclosed.contains(&attr.name.as_str()) {
                    disclosed_attrs.insert(attr.name.clone(), attr.value.clone());
                }
            }
            
            SelectiveClaim {
                id: subject.id.clone(),
                disclosed_attributes: Some(disclosed_attrs),
            }
        } else {
            SelectiveClaim {
                id: DID::default(),
                disclosed_attributes: None,
            }
        };

        Self {
            context: credential.context.clone(),
            id: credential.id.clone(),
            type_: credential.type_.clone(),
            issuer: credential.issuer.clone(),
            issuance_date: credential.issuance_date.clone(),
            credential_subject: selective_claim,
            proof: None,
        }
    }
}

/// Selective claim
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectiveClaim {
    /// Subject ID
    pub id: DID,
    /// Disclosed attributes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosed_attributes: Option<BTreeMap<String, AttributeValue>>,
}

impl SelectiveClaim {
    /// Create a new selective claim
    pub fn new(id: DID) -> Self {
        Self {
            id,
            disclosed_attributes: None,
        }
    }

    /// Add a disclosed attribute
    pub fn disclose(&mut self, name: String, value: AttributeValue) {
        if self.disclosed_attributes.is_none() {
            self.disclosed_attributes = Some(BTreeMap::new());
        }
        self.disclosed_attributes.as_mut().unwrap().insert(name, value);
    }
}

/// Selective proof
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SelectiveProof {
    /// BBS+ selective proof
    #[serde(rename = "BbsSelectiveProof2020")]
    BBS(SelectiveProofData),
}

/// Selective proof data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectiveProofData {
    /// Proof value
    pub proof_value: String,
    /// Disclosed indices
    pub disclosed_indices: Vec<usize>,
}

/// Presentation builder for creating presentations
pub struct PresentationBuilder {
    holder: DID,
    credentials: Vec<(Credential, Vec<String>)>, // (credential, disclosed attributes)
    predicates: Vec<PredicateClaim>,
    options: Option<ProofOptions>,
}

impl PresentationBuilder {
    /// Create a new presentation builder
    pub fn new(holder: DID) -> Self {
        Self {
            holder,
            credentials: Vec::new(),
            predicates: Vec::new(),
            options: None,
        }
    }

    /// Add a credential with selective disclosure
    pub fn add_credential(mut self, credential: Credential, disclosed: Vec<&str>) -> Self {
        self.credentials.push((credential, disclosed));
        self
    }

    /// Add a predicate claim
    pub fn add_predicate(mut self, predicate: PredicateClaim) -> Self {
        self.predicates.push(predicate);
        self
    }

    /// Set proof options
    pub fn with_options(mut self, options: ProofOptions) -> Self {
        self.options = Some(options);
        self
    }

    /// Build the presentation
    pub fn build(self) -> Result<Presentation> {
        let mut presentation = Presentation::new(self.holder.clone());

        // Add selective credentials
        for (credential, disclosed) in &self.credentials {
            let selective = SelectiveCredential::from_credential(credential, disclosed);
            presentation.add_credential(selective);
        }

        // Set proof options if provided
        if let Some(options) = self.options {
            presentation.set_proof_options(options);
        }

        Ok(presentation)
    }
}

/// A claim based on a predicate
#[derive(Debug, Clone)]
pub struct PredicateClaim {
    /// Credential reference
    pub credential_id: String,
    /// Attribute name
    pub attribute: String,
    /// Predicate operator
    pub operator: PredicateOperator,
    /// Target value
    pub value: AttributeValue,
}

impl PredicateClaim {
    /// Create a new predicate claim
    pub fn new(
        credential_id: impl Into<String>,
        attribute: impl Into<String>,
        operator: PredicateOperator,
        value: AttributeValue,
    ) -> Self {
        Self {
            credential_id: credential_id.into(),
            attribute: attribute.into(),
            operator,
            value,
        }
    }

    /// Create a greater-than claim
    pub fn gt(credential_id: impl Into<String>, attribute: impl Into<String>, value: i64) -> Self {
        Self::new(credential_id, attribute, PredicateOperator::GreaterThan, AttributeValue::integer(value))
    }

    /// Create a less-than claim
    pub fn lt(credential_id: impl Into<String>, attribute: impl Into<String>, value: i64) -> Self {
        Self::new(credential_id, attribute, PredicateOperator::LessThan, AttributeValue::integer(value))
    }

    /// Create a greater-than-or-equal claim
    pub fn gte(credential_id: impl Into<String>, attribute: impl Into<String>, value: i64) -> Self {
        Self::new(credential_id, attribute, PredicateOperator::GreaterThanOrEqual, AttributeValue::integer(value))
    }

    /// Create a less-than-or-equal claim
    pub fn lte(credential_id: impl Into<String>, attribute: impl Into<String>, value: i64) -> Self {
        Self::new(credential_id, attribute, PredicateOperator::LessThanOrEqual, AttributeValue::integer(value))
    }
}

/// Presentation claims (extracted from presentation)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresentationClaims {
    /// Disclosed attributes
    pub attributes: BTreeMap<String, AttributeValue>,
    /// Verified predicates
    pub predicates: Vec<VerifiedPredicate>,
    /// Issuer DIDs
    pub issuers: Vec<DID>,
    /// Presentation time
    pub timestamp: String,
}

/// A verified predicate
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedPredicate {
    /// Attribute name
    pub attribute: String,
    /// Operator
    pub operator: PredicateOperator,
    /// Value
    pub value: AttributeValue,
}

impl VerifiedPredicate {
    /// Create a new verified predicate
    pub fn new(attribute: String, operator: PredicateOperator, value: AttributeValue) -> Self {
        Self { attribute, operator, value }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_presentation_creation() {
        let holder = DID::sovereign(ByteArray::from_slice(b"holder-key"));
        let presentation = Presentation::new(holder);
        
        assert!(presentation.id.is_some());
        assert_eq!(presentation.type_.len(), 1);
    }

    #[test]
    fn test_selective_credential() {
        let issuer = DID::sovereign(ByteArray::from_slice(b"issuer-key"));
        let subject = DID::sovereign(ByteArray::from_slice(b"subject-key"));
        
        let mut credential = Credential::new(issuer, subject);
        credential.add_attribute("name", AttributeValue::string("Alice"));
        credential.add_attribute("age", AttributeValue::integer(25));
        credential.add_attribute("country", AttributeValue::string("US"));
        
        let selective = SelectiveCredential::from_credential(&credential, &["name", "age"]);
        
        let attrs = selective.credential_subject.disclosed_attributes.as_ref().unwrap();
        assert!(attrs.contains_key("name"));
        assert!(attrs.contains_key("age"));
        assert!(!attrs.contains_key("country"));
    }
}
