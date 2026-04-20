//! Decentralized Identifiers (DIDs) per W3C specification
//!
//! This module implements W3C-compliant DIDs for Sovereign, supporting
//! multiple DID methods and resolution.
//!
//! # DID Architecture
//!
//! ```text
//! did:sov:123456789abcdefghi
//! └───┬──┘└─┬───────────────┘
//!     │    │
//!     │    └── Identifier
//!     │
//!     └── Method
//! ```

use crate::error::{Error, ErrorKind, Result};
use crate::utils::{Id, ByteArray, Timestamp};
use serde::{Serialize, Deserialize};
use ark_std::vec::Vec;
use ark_std::collections::BTreeMap;
use sha2::{Sha256, Digest};
use core::fmt;

#[cfg(feature = "std")]
use tracing::{debug, info, warn};

/// A W3C-compliant Decentralized Identifier
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DID {
    method: String,
    method_specific_id: String,
}

impl DID {
    /// Create a new DID
    pub fn new(method: impl Into<String>, method_specific_id: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            method_specific_id: method_specific_id.into(),
        }
    }

    /// Parse a DID from a string
    pub fn parse(s: &str) -> Result<Self> {
        if !s.starts_with("did:") {
            return Err(Error::new(ErrorKind::DID("DID must start with 'did:'".into())));
        }

        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() < 3 {
            return Err(Error::new(ErrorKind::DID("Invalid DID format".into())));
        }

        let method = parts[1].to_lowercase();
        if method.is_empty() {
            return Err(Error::new(ErrorKind::DID("Method name cannot be empty".into())));
        }

        let method_specific_id = parts[2..].join(":");
        if method_specific_id.is_empty() {
            return Err(Error::new(ErrorKind::DID("Method-specific ID cannot be empty".into())));
        }

        Ok(Self { method, method_specific_id })
    }

    /// Create a Sovereign DID
    pub fn sovereign(id: ByteArray) -> Self {
        let hash = Sha256::digest(id.as_bytes());
        Self {
            method: "sov".to_string(),
            method_specific_id: hex::encode(hash),
        }
    }

    /// Get the method name
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Get the method-specific identifier
    pub fn method_specific_id(&self) -> &str {
        &self.method_specific_id
    }

    /// Get the full DID string
    pub fn as_str(&self) -> String {
        format!("did:{}:{}", self.method, self.method_specific_id)
    }

    /// Generate a unique ID from public key
    pub fn from_public_key(pk: &[u8]) -> Self {
        let hash = Sha256::digest(pk);
        Self {
            method: "sov".to_string(),
            method_specific_id: hex::encode(hash),
        }
    }

    /// Create a key ID URL
    pub fn key_id(&self, key_alias: &str) -> DIDURL {
        DIDURL::new(self, Some(key_alias), None)
    }

    /// Create a service endpoint URL
    pub fn service_id(&self, service_alias: &str) -> DIDURL {
        DIDURL::new(self, Some(service_alias), None)
    }
}

impl Default for DID {
    fn default() -> Self {
        Self {
            method: "sov".to_string(),
            method_specific_id: "000000000000000000000000000000000".to_string(),
        }
    }
}

impl fmt::Display for DID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// A DID URL (path, query, fragment)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DIDURL {
    did: DID,
    path: Option<String>,
    query: Option<String>,
    fragment: Option<String>,
}

impl DIDURL {
    /// Create a new DIDURL
    pub fn new(
        did: &DID,
        fragment: Option<&str>,
        query: Option<&str>,
    ) -> Self {
        Self {
            did: did.clone(),
            path: None,
            query: query.map(String::from),
            fragment: fragment.map(String::from),
        }
    }

    /// Parse from string
    pub fn parse(s: &str) -> Result<Self> {
        // Find fragment
        let (without_fragment, fragment) = match s.find('#') {
            Some(idx) => (&s[..idx], Some(&s[idx+1..])),
            None => (s, None),
        };

        // Find query
        let (without_query, query) = match without_fragment.find('?') {
            Some(idx) => (&without_fragment[..idx], Some(&without_fragment[idx+1..])),
            None => (without_fragment, None),
        };

        // Find DID
        let (did_str, path) = match without_query.find('/') {
            Some(idx) => (&without_query[..idx], Some(&without_query[idx..])),
            None => (without_query, None),
        };

        let did = DID::parse(did_str)?;

        Ok(Self {
            did,
            path: path.map(String::from),
            query: query.map(String::from),
            fragment: fragment.map(String::from),
        })
    }

    /// Get the DID part
    pub fn did(&self) -> &DID {
        &self.did
    }

    /// Get the fragment
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    /// Get the query
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Get the path
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Get as string
    pub fn as_str(&self) -> String {
        let mut s = self.did.to_string();
        if let Some(ref path) = self.path {
            s.push_str(path);
        }
        if let Some(ref query) = self.query {
            s.push('?');
            s.push_str(query);
        }
        if let Some(ref fragment) = self.fragment {
            s.push('#');
            s.push_str(fragment);
        }
        s
    }
}

impl fmt::Display for DIDURL {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Verification relationship type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationRelationship {
    /// Authentication - proving control of the DID
    Authentication,
    /// Assertion - asserting claims
    Assertion,
    /// Key agreement - encrypting/deriving keys
    KeyAgreement,
    /// Capability invocation - invoking capabilities
    CapabilityInvocation,
    /// Capability delegation - delegating capabilities
    CapabilityDelegation,
}

impl VerificationRelationship {
    /// Get the property name in DID Document
    pub fn property_name(&self) -> &str {
        match self {
            VerificationRelationship::Authentication => "authentication",
            VerificationRelationship::Assertion => "assertionMethod",
            VerificationRelationship::KeyAgreement => "keyAgreement",
            VerificationRelationship::CapabilityInvocation => "capabilityInvocation",
            VerificationRelationship::CapabilityDelegation => "capabilityDelegation",
        }
    }
}

/// A public key in a DID Document
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationMethod {
    /// Unique identifier
    pub id: DIDURL,
    /// Key type
    pub type_: String,
    /// Controller
    pub controller: DID,
    /// Public key material (base58-encoded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_jwk: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_multibase: Option<String>,
}

impl VerificationMethod {
    /// Create a new verification method
    pub fn new(
        id: DIDURL,
        type_: impl Into<String>,
        controller: DID,
    ) -> Self {
        Self {
            id,
            type_: type_.into(),
            controller,
            public_key_jwk: None,
            public_key_multibase: None,
        }
    }

    /// Create a JSON Web Key representation
    pub fn to_jwk(&self) -> serde_json::Value {
        serde_json::json!({
            "kty": "OKP",
            "crv": "Bls12381G2",
            "x": self.public_key_multibase.as_deref().unwrap_or(""),
        })
    }
}

/// Service endpoint in DID Document
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEndpoint {
    /// Unique identifier
    pub id: DIDURL,
    /// Service type
    pub type_: String,
    /// Endpoint URL
    pub service_endpoint: String,
}

impl ServiceEndpoint {
    /// Create a new service endpoint
    pub fn new(id: DIDURL, type_: impl Into<String>, endpoint: impl Into<String>) -> Self {
        Self {
            id,
            type_: type_.into(),
            service_endpoint: endpoint.into(),
        }
    }
}

/// W3C-compliant DID Document
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DIDDocument {
    /// DID Document context
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    
    /// Decentralized Identifier
    pub id: DID,
    
    /// Controller(s)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub also_known_as: Option<Vec<String>>,
    
    /// Verification methods
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub verification_method: Vec<VerificationMethod>,
    
    /// Authentication
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub authentication: Vec<serde_json::Value>,
    
    /// Assertion method
    #[serde(rename = "assertionMethod", skip_serializing_if = "Vec::is_empty", default)]
    pub assertion_method: Vec<serde_json::Value>,
    
    /// Key agreement
    #[serde(rename = "keyAgreement", skip_serializing_if = "Vec::is_empty", default)]
    pub key_agreement: Vec<serde_json::Value>,
    
    /// Capability invocation
    #[serde(rename = "capabilityInvocation", skip_serializing_if = "Vec::is_empty", default)]
    pub capability_invocation: Vec<serde_json::Value>,
    
    /// Capability delegation
    #[serde(rename = "capabilityDelegation", skip_serializing_if = "Vec::is_empty", default)]
    pub capability_delegation: Vec<serde_json::Value>,
    
    /// Service endpoints
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub service: Vec<ServiceEndpoint>,
    
    /// Created timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    
    /// Updated timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    
    /// Version ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    
    /// Metadata
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<DIDDocumentMetadata>,
}

impl DIDDocument {
    /// Create a new DID Document
    pub fn new(id: DID) -> Self {
        Self {
            context: vec![
                "https://www.w3.org/ns/did/v1".to_string(),
                "https://w3id.org/security/suites/bls12381-2020/v1".to_string(),
            ],
            id,
            also_known_as: None,
            verification_method: Vec::new(),
            authentication: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            service: Vec::new(),
            created: None,
            updated: None,
            version_id: None,
            metadata: None,
        }
    }

    /// Add a verification method
    pub fn add_verification_method(&mut self, method: VerificationMethod) {
        self.verification_method.push(method);
    }

    /// Add a service endpoint
    pub fn add_service(&mut self, service: ServiceEndpoint) {
        self.service.push(service);
    }

    /// Add a verification relationship
    pub fn add_verification(
        &mut self,
        relationship: VerificationRelationship,
        method_ref: serde_json::Value,
    ) {
        let property = relationship.property_name();
        match property {
            "authentication" => self.authentication.push(method_ref),
            "assertionMethod" => self.assertion_method.push(method_ref),
            "keyAgreement" => self.key_agreement.push(method_ref),
            "capabilityInvocation" => self.capability_invocation.push(method_ref),
            "capabilityDelegation" => self.capability_delegation.push(method_ref),
            _ => {}
        }
    }

    /// Get verification methods for a relationship
    pub fn verification_methods(&self, relationship: &VerificationRelationship) -> Vec<&VerificationMethod> {
        let refs = match relationship {
            VerificationRelationship::Authentication => &self.authentication,
            VerificationRelationship::Assertion => &self.assertion_method,
            VerificationRelationship::KeyAgreement => &self.key_agreement,
            VerificationRelationship::CapabilityInvocation => &self.capability_invocation,
            VerificationRelationship::CapabilityDelegation => &self.capability_delegation,
        };

        refs.iter()
            .filter_map(|ref_| {
                if let serde_json::Value::String(s) = ref_ {
                    self.verification_method.iter()
                        .find(|m| m.id.as_str() == *s)
                } else {
                    None
                }
            })
            .collect()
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

/// Metadata about the DID Document
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DIDDocumentMetadata {
    /// Deactivated status
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deactivated: Option<bool>,
    /// Created timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// Updated timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    /// Next update URL
    #[serde(rename = "nextUpdate", skip_serializing_if = "Option::is_none")]
    pub next_update: Option<String>,
    /// Version ID
    #[serde(rename = "versionId", skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    /// Next version ID
    #[serde(rename = "nextVersionId", skip_serializing_if = "Option::is_none")]
    pub next_version_id: Option<String>,
    /// Equivalent DID
    #[serde(rename = "equivalentId", skip_serializing_if = "Option::is_none")]
    pub equivalent_id: Option<Vec<String>>,
    /// Canonical DID
    #[serde(rename = "canonicalId", skip_serializing_if = "Option::is_none")]
    pub canonical_id: Option<String>,
}

/// DID Method trait for implementing new DID methods
pub trait DIDMethod: Send + Sync {
    /// Get the method name
    fn name(&self) -> &str;

    /// Create a new DID
    fn create(&self, seed: Option<&[u8]>) -> Result<DID>;

    /// Resolve a DID to its document
    fn resolve(&self, did: &DID) -> Result<(DIDDocument, DIDDocumentMetadata)>;

    /// Update a DID Document
    fn update(&self, did: &DID, document: &DIDDocument) -> Result<()>;

    /// Deactivate a DID
    fn deactivate(&self, did: &DID) -> Result<()>;
}

/// DID Resolver for looking up DIDs across methods
pub struct DIDResolver {
    methods: BTreeMap<String, Box<dyn DIDMethod>>,
}

impl DIDResolver {
    /// Create a new DID resolver
    pub fn new() -> Self {
        Self {
            methods: BTreeMap::new(),
        }
    }

    /// Register a DID method
    pub fn register(&mut self, method: Box<dyn DIDMethod>) {
        let name = method.name().to_string();
        self.methods.insert(name, method);
    }

    /// Resolve a DID
    pub fn resolve(&self, did: &DID) -> Result<(DIDDocument, DIDDocumentMetadata)> {
        let method = self.methods.get(did.method())
            .ok_or_else(|| Error::new(ErrorKind::DID(format!("Unknown DID method: {}", did.method()))))?;
        
        method.resolve(did)
    }

    /// Resolve a DID URL
    pub fn resolve_url(&self, url: &DIDURL) -> Result<(DIDDocument, DIDDocumentMetadata, VerificationMethod)> {
        let (document, metadata) = self.resolve(url.did())?;
        
        let method = document.verification_method.iter()
            .find(|m| m.id.as_str() == url.as_str())
            .ok_or_else(|| Error::new(ErrorKind::DID("Verification method not found".into())))?;
        
        Ok((document, metadata, method.clone()))
    }
}

impl Default for DIDResolver {
    fn default() -> Self {
        Self::new()
    }
}

pub mod hex {
    pub use crate::utils::hex::*;
}
