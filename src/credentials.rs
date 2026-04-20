//! Verifiable Credentials
//!
//! This module implements W3C Verifiable Credentials with zero-knowledge
//! proofs for selective disclosure and privacy-preserving verification.
//!
//! # Credential Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                    Verifiable Credential                     │
//! ├─────────────────────────────────────────────────────────────┤
//! │  @context: ["https://www.w3.org/2018/credentials/v1"]     │
//! │  type: ["VerifiableCredential", "UniversityDegree"]        │
//! │  issuer: did:sov:123456789abcdefghijk                      │
//! │  credentialSubject: {                                      │
//! │    id: did:sov:987654321abcdefg                            │
//! │    degree: { name: "Bachelor", type: "Engineering" }       │
//! │    gpa: 3.8                                               │
//! │  }                                                        │
//! │  proof: {                                                  │
//! │    type: "BbsBlsSignature2020",                           │
//! │    proofValue: "kTTbA3pmDa6Qia/J..."                       │
//! │  }                                                        │
//! └─────────────────────────────────────────────────────────────┘

use crate::error::{Error, ErrorKind, Result};
use crate::did::{DID, DIDDocument, DIDURL};
use crate::utils::{Id, ByteArray, Timestamp};
use crate::scalar::Scalar;
use crate::zk::bbs::{BBSSignature, BBSPublicKey, BBSPrivateKey};
use crate::zk::cl::{CLSignature, CLPublicKey, CLIssuer, CredentialPredicate};
use serde::{Serialize, Deserialize};
use ark_std::vec::Vec;
use ark_std::collections::BTreeMap;
use sha2::{Sha256, Digest};

#[cfg(feature = "std")]
use tracing::{debug, info, warn, trace};

/// Credential schema defining attribute types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSchema {
    /// Schema ID
    pub id: String,
    /// Schema type
    pub type_: String,
    /// Attribute definitions
    pub attributes: Vec<AttributeDefinition>,
    /// Version
    pub version: String,
    /// Issuer DID
    pub issuer: DID,
}

impl CredentialSchema {
    /// Create a new schema
    pub fn new(id: impl Into<String>, type_: impl Into<String>, issuer: DID) -> Self {
        Self {
            id: id.into(),
            type_: type_.into(),
            attributes: Vec::new(),
            version: "1.0".to_string(),
            issuer,
        }
    }

    /// Add an attribute definition
    pub fn add_attribute(&mut self, attr: AttributeDefinition) {
        self.attributes.push(attr);
    }

    /// Get attribute by name
    pub fn get_attribute(&self, name: &str) -> Option<&AttributeDefinition> {
        self.attributes.iter().find(|a| a.name == name)
    }
}

/// Definition of a credential attribute
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributeDefinition {
    /// Attribute name
    pub name: String,
    /// Attribute type
    pub type_: AttributeType,
    /// Whether the attribute is required
    pub required: bool,
    /// Description
    pub description: Option<String>,
}

impl AttributeDefinition {
    /// Create a new attribute definition
    pub fn new(name: impl Into<String>, type_: AttributeType) -> Self {
        Self {
            name: name.into(),
            type_,
            required: false,
            description: None,
        }
    }

    /// Mark as required
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// Add description
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }
}

/// Types of credential attributes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttributeType {
    /// String attribute
    String,
    /// Integer attribute
    Integer,
    /// Boolean attribute
    Boolean,
    /// Date attribute (ISO 8601)
    Date,
    /// DateTime attribute
    DateTime,
    /// Number/Float attribute
    Number,
    /// JSON object attribute
    Json,
    /// Base64 encoded binary
    Binary,
}

impl AttributeType {
    /// Get the JSON schema type
    pub fn json_type(&self) -> &str {
        match self {
            AttributeType::String | AttributeType::Date | AttributeType::DateTime => "string",
            AttributeType::Integer => "integer",
            AttributeType::Boolean => "boolean",
            AttributeType::Number => "number",
            AttributeType::Json | AttributeType::Binary => "string",
        }
    }
}

/// A credential attribute value
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttributeValue {
    /// String value
    String(String),
    /// Integer value
    Integer(i64),
    /// Unsigned integer
    UnsignedInteger(u64),
    /// Boolean value
    Boolean(bool),
    /// Float value
    Float(f64),
    /// JSON value
    Json(serde_json::Value),
    /// Binary value (base64)
    Binary(ByteArray),
}

impl AttributeValue {
    /// Create a new string attribute
    pub fn string(s: impl Into<String>) -> Self {
        Self::String(s.into())
    }

    /// Create a new integer attribute
    pub fn integer(i: impl Into<i64>) -> Self {
        Self::Integer(i.into())
    }

    /// Create a new unsigned integer attribute
    pub fn unsigned_integer(i: impl Into<u64>) -> Self {
        Self::UnsignedInteger(i.into())
    }

    /// Create a new boolean attribute
    pub fn boolean(b: bool) -> Self {
        Self::Boolean(b)
    }

    /// Create a new float attribute
    pub fn float(f: f64) -> Self {
        Self::Float(f)
    }

    /// Convert to scalar for ZK operations
    pub fn to_scalar(&self) -> Scalar<ark_bls12_381::Fr> {
        match self {
            AttributeValue::String(s) => {
                let hash = Sha256::digest(s.as_bytes());
                let bytes: [u8; 32] = hash.into();
                Scalar(ark_bls12_381::Fr::from_le_bytes_mod_order(&bytes))
            }
            AttributeValue::Integer(i) => Scalar(ark_bls12_381::Fr::from(*i)),
            AttributeValue::UnsignedInteger(i) => Scalar(ark_bls12_381::Fr::from(*i)),
            AttributeValue::Boolean(b) => Scalar(ark_bls12_381::Fr::from(*b as u64)),
            AttributeValue::Float(f) => Scalar(ark_bls12_381::Fr::from_f64(*f)),
            AttributeValue::Json(j) => {
                let s = serde_json::to_string(j).unwrap_or_default();
                let hash = Sha256::digest(s.as_bytes());
                let bytes: [u8; 32] = hash.into();
                Scalar(ark_bls12_381::Fr::from_le_bytes_mod_order(&bytes))
            }
            AttributeValue::Binary(b) => {
                let hash = Sha256::digest(b.as_bytes());
                let bytes: [u8; 32] = hash.into();
                Scalar(ark_bls12_381::Fr::from_le_bytes_mod_order(&bytes))
            }
        }
    }

    /// Convert to JSON value
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            AttributeValue::String(s) => serde_json::json!(s),
            AttributeValue::Integer(i) => serde_json::json!(i),
            AttributeValue::UnsignedInteger(i) => serde_json::json!(i),
            AttributeValue::Boolean(b) => serde_json::json!(b),
            AttributeValue::Float(f) => serde_json::json!(f),
            AttributeValue::Json(j) => j.clone(),
            AttributeValue::Binary(b) => serde_json::json!(b.to_hex()),
        }
    }
}

/// An attribute in a credential
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attribute {
    /// Attribute name
    pub name: String,
    /// Attribute value
    pub value: AttributeValue,
}

impl Attribute {
    /// Create a new attribute
    pub fn new(name: impl Into<String>, value: AttributeValue) -> Self {
        Self {
            name: name.into(),
            value,
        }
    }

    /// Create a string attribute
    pub fn string(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(name, AttributeValue::string(value))
    }

    /// Create an integer attribute
    pub fn integer(name: impl Into<String>, value: impl Into<i64>) -> Self {
        Self::new(name, AttributeValue::integer(value))
    }

    /// Create a boolean attribute
    pub fn boolean(name: impl Into<String>, value: bool) -> Self {
        Self::new(name, AttributeValue::boolean(value))
    }

    /// Convert to scalar for ZK proof operations
    pub fn to_scalar(&self) -> Scalar<ark_bls12_381::Fr> {
        self.value.to_scalar()
    }
}

/// A claim in a credential
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    /// Subject ID
    pub id: DID,
    /// Attributes
    pub attributes: Vec<Attribute>,
}

impl Claim {
    /// Create a new claim
    pub fn new(id: DID) -> Self {
        Self {
            id,
            attributes: Vec::new(),
        }
    }

    /// Add an attribute
    pub fn add_attribute(&mut self, attr: Attribute) {
        self.attributes.push(attr);
    }

    /// Get attribute by name
    pub fn get(&self, name: &str) -> Option<&AttributeValue> {
        self.attributes.iter()
            .find(|a| a.name == name)
            .map(|a| &a.value)
    }
}

/// Verifiable Credential
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    /// Context
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    /// Credential ID
    pub id: String,
    /// Credential types
    #[serde(rename = "type")]
    pub type_: Vec<String>,
    /// Issuer DID
    pub issuer: DID,
    /// Issuance timestamp
    pub issuance_date: String,
    /// Expiration timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    /// Credential status
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<CredentialStatus>,
    /// Credential subject (claims)
    pub credential_subject: Vec<Claim>,
    /// Credential schema
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_schema: Option<CredentialSchema>,
    /// Proof
    pub proof: Option<CredentialProof>,
}

impl Credential {
    /// Create a new credential
    pub fn new(issuer: DID, subject: DID) -> Self {
        Self {
            context: vec![
                "https://www.w3.org/2018/credentials/v1".to_string(),
                "https://w3id.org/security/suites/bbs/v1".to_string(),
            ],
            id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            type_: vec!["VerifiableCredential".to_string()],
            issuer,
            issuance_date: chrono::Utc::now().to_rfc3339(),
            expiration_date: None,
            credential_status: None,
            credential_subject: vec![Claim::new(subject)],
            credential_schema: None,
            proof: None,
        }
    }

    /// Add a credential type
    pub fn add_type(&mut self, type_: impl Into<String>) {
        self.type_.push(type_.into());
    }

    /// Add an attribute to the subject
    pub fn add_attribute(&mut self, name: impl Into<String>, value: AttributeValue) {
        if let Some(subject) = self.credential_subject.first_mut() {
            subject.add_attribute(Attribute::new(name, value));
        }
    }

    /// Set expiration date
    pub fn set_expiration(&mut self, date: impl Into<String>) {
        self.expiration_date = Some(date.into());
    }

    /// Set credential status
    pub fn set_status(&mut self, status: CredentialStatus) {
        self.credential_status = Some(status);
    }

    /// Set schema
    pub fn set_schema(&mut self, schema: CredentialSchema) {
        self.credential_schema = Some(schema);
    }

    /// Add a proof
    pub fn add_proof(&mut self, proof: CredentialProof) {
        self.proof = Some(proof);
    }

    /// Sign the credential with BBS+ signature
    pub fn sign(&self, private_key: &BBSPrivateKey, public_key: &BBSPublicKey) -> Result<Self> {
        // Extract message scalars from attributes
        let messages: Vec<_> = self.credential_subject.first()
            .map(|s| s.attributes.iter().map(|a| a.to_scalar()).collect())
            .unwrap_or_default();

        let signature = private_key.sign(public_key, &messages)?;

        let mut signed = self.clone();
        signed.proof = Some(CredentialProof::BBS(BBSProofData {
            signature,
            public_key_index: 0,
        }));

        Ok(signed)
    }

    /// Verify the credential signature
    pub fn verify_signature(&self, public_key: &BBSPublicKey) -> Result<bool> {
        if let Some(proof) = &self.proof {
            if let CredentialProof::BBS(bbs_data) = proof {
                let messages: Vec<_> = self.credential_subject.first()
                    .map(|s| s.attributes.iter().map(|a| a.to_scalar()).collect())
                    .unwrap_or_default();

                return bbs_data.signature.verify(public_key, &messages);
            }
        }
        Ok(false)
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

/// Credential proof
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum CredentialProof {
    /// BBS+ signature proof
    #[serde(rename = "BbsBlsSignature2020")]
    BBS(BBSProofData),
    /// CL signature proof
    #[serde(rename = "CLSignature2021")]
    CL(CLProofData),
    /// JSON Web Token proof
    #[serde(rename = "JwtProof2020")]
    JWT(JWTProofData),
}

/// BBS+ proof data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BBSProofData {
    /// The BBS+ signature
    pub signature: BBSSignature,
    /// Index of the public key used
    pub public_key_index: usize,
}

/// CL signature proof data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CLProofData {
    /// The CL signature
    pub signature: CLSignature,
    /// Issuer public key
    pub issuer_public_key: CLPublicKey,
}

/// JWT proof data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JWTProofData {
    /// JWT token
    pub jwt: String,
    /// Proof value
    pub proof_value: String,
}

/// Credential status information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialStatus {
    /// Status ID
    pub id: String,
    /// Status type
    #[serde(rename = "type")]
    pub type_: String,
    /// Revocation registry URL
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_registry: Option<String>,
}

impl CredentialStatus {
    /// Create a new credential status
    pub fn new(id: impl Into<String>, type_: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            type_: type_.into(),
            revocation_registry: None,
        }
    }

    /// Set revocation registry
    pub fn with_registry(mut self, registry: impl Into<String>) -> Self {
        self.revocation_registry = Some(registry.into());
        self
    }
}

/// UUID generation helper
mod uuid {
    use std::time::{SystemTime, UNIX_EPOCH};

    pub struct Uuid;

    impl Uuid {
        pub fn new_v4() -> String {
            // Simplified UUID v4 generation
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let random: u64 = (timestamp as u64) ^ 0x1234567890abcdef;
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
    fn test_credential_creation() {
        let issuer = DID::sovereign(ByteArray::from_slice(b"issuer-key"));
        let subject = DID::sovereign(ByteArray::from_slice(b"subject-key"));
        
        let mut credential = Credential::new(issuer, subject);
        credential.add_attribute("name", AttributeValue::string("Alice"));
        credential.add_attribute("age", AttributeValue::integer(25));
        
        assert_eq!(credential.type_.len(), 1);
        assert_eq!(credential.context.len(), 2);
    }

    #[test]
    fn test_attribute_serialization() {
        let attr = Attribute::integer("age", 25);
        let json = serde_json::to_string(&attr).unwrap();
        assert!(json.contains("25"));
    }
}
