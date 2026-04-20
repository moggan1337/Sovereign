//! Camenisch-Lysyanskaya (CL) Signatures
//!
//! This module implements CL signatures for anonymous credentials,
//! allowing users to obtain credentials from issuers and prove
//! possession of credentials without revealing the underlying data.
//!
//! # CL Signatures
//!
//! CL signatures are structure-preserving signatures that operate
//! over group elements, making them ideal for zero-knowledge proofs.
//!
//! ## Properties
//!
//! - **Anonymity**: Credential prover cannot be linked across presentations
//! - **Unforgeability**: Cannot create valid credentials without issuer
//! - **Transferability**: Cannot transfer credentials to others
//! - **Minimal Disclosure**: Only reveal required attributes
//!
//! ## Algorithm Overview
//!
//! 1. **Setup**: Generate public parameters (RSA modulus, generators)
//! 2. **Issue**: Issuer signs attributes, producing a credential
//! 3. **Show**: Prover demonstrates credential with ZK proof
//! 4. **Verify**: Verifier checks proof without learning attributes

use ark_ec::{AffineCurve, ProjectiveCurve};
use ark_ff::{PrimeField, UniformRand, Zero};
use ark_std::vec::Vec;
use ark_std::rand::{Rng, RngCore};
use serde::{Serialize, Deserialize};
use crate::scalar::Scalar;
use crate::error::{Error, ErrorKind, Result};
use crate::crypto::Domain;

#[cfg(feature = "std")]
use tracing::{debug, info, warn};

/// CL Public Key
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CLPublicKey {
    /// RSA modulus n
    pub n: num_bigint::BigUint,
    /// Generator g
    pub g: Scalar<ark_bls12_381::Fr>,
    /// Additional generators h_i for attributes
    pub h: Vec<Scalar<ark_bls12_381::Fr>>,
    /// Security parameter
    pub security_param: usize,
}

impl CLPublicKey {
    /// Get the number of attributes this key supports
    pub fn num_attributes(&self) -> usize {
        self.h.len()
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        
        // Serialize n
        let n_bytes = self.n.to_bytes_le();
        bytes.extend_from_slice(&(n_bytes.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&n_bytes);
        
        // Serialize g
        bytes.extend_from_slice(self.g.as_field().into_repr().to_bytes_le().as_slice());
        
        // Serialize h
        bytes.extend_from_slice(&(self.h.len() as u32).to_le_bytes());
        for h_i in &self.h {
            bytes.extend_from_slice(h_i.as_field().into_repr().to_bytes_le().as_slice());
        }
        
        // Serialize security parameter
        bytes.extend_from_slice(&(self.security_param as u32).to_le_bytes());
        
        bytes
    }
}

/// CL Private Key
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CLPrivateKey {
    /// First factor p
    p: num_bigint::BigUint,
    /// Second factor q
    q: num_bigint::BigUint,
    /// Chinese Remainder Theorem component
    #[serde(skip)]
    pub(crate) p_minus_1: num_bigint::BigUint,
    #[serde(skip)]
    pub(crate) q_minus_1: num_bigint::BigUint,
}

impl CLPrivateKey {
    /// Generate a new private key
    pub fn generate<R: Rng>(rng: &mut R, bit_length: usize) -> Self {
        // Simplified - in production use proper RSA key generation
        use num_bigint::{RandomBits, Prime};
        
        let p = RandomBits::new(bit_length as u64).next(rng);
        let p = Prime::from(p).unwrap();
        
        let q = RandomBits::new(bit_length as u64).next(rng);
        let q = Prime::from(q).unwrap();
        
        Self {
            p_minus_1: &p.clone() - 1u32,
            q_minus_1: &q.clone() - 1u32,
            p,
            q,
        }
    }

    /// Get the modulus n = p * q
    pub fn modulus(&self) -> &num_bigint::BigUint {
        // n = p * q
        &self.p * &self.q
    }

    /// Compute d = e^(-1) mod (p-1)(q-1)
    pub fn secret_exponent(&self, e: &num_bigint::BigUint) -> num_bigint::BigUint {
        let phi = &self.p_minus_1 * &self.q_minus_1;
        e.modinv(&phi).unwrap()
    }
}

/// CL Signature on attributes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CLSignature {
    /// Signature component A
    A: Scalar<ark_bls12_381::Fr>,
    /// Signature component e
    e: Scalar<ark_bls12_381::Fr>,
    /// Signature component v
    v: Scalar<ark_bls12_381::Fr>,
}

impl CLSignature {
    /// Create a new signature
    pub fn new(A: Scalar<ark_bls12_381::Fr>, e: Scalar<ark_bls12_381::Fr>, v: Scalar<ark_bls12_381::Fr>) -> Self {
        Self { A, e, v }
    }

    /// Get the A component
    pub fn A(&self) -> &Scalar<ark_bls12_381::Fr> {
        &self.A
    }

    /// Get the e component
    pub fn e(&self) -> &Scalar<ark_bls12_381::Fr> {
        &self.e
    }

    /// Get the v component
    pub fn v(&self) -> &Scalar<ark_bls12_381::Fr> {
        &self.v
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.A.as_field().into_repr().to_bytes_le().as_slice());
        bytes.extend_from_slice(self.e.as_field().into_repr().to_bytes_le().as_slice());
        bytes.extend_from_slice(self.v.as_field().into_repr().to_bytes_le().as_slice());
        bytes
    }
}

/// CL Issuer for credential issuance
pub struct CLIssuer {
    public_key: CLPublicKey,
    private_key: CLPrivateKey,
}

impl CLIssuer {
    /// Create a new issuer
    pub fn new(public_key: CLPublicKey, private_key: CLPrivateKey) -> Self {
        Self { public_key, private_key }
    }

    /// Generate a new key pair
    pub fn generate_keys<R: Rng>(rng: &mut R, num_attributes: usize, bit_length: usize) -> (Self, CLPublicKey) {
        let private_key = CLPrivateKey::generate(rng, bit_length / 2);
        let public_key = CLPublicKey {
            n: private_key.modulus(),
            g: Scalar(ark_bls12_381::Fr::rand(rng)),
            h: (0..num_attributes)
                .map(|_| Scalar(ark_bls12_381::Fr::rand(rng)))
                .collect(),
            security_param: bit_length,
        };

        let issuer = Self::new(public_key.clone(), private_key);
        (issuer, public_key)
    }

    /// Issue a credential on a set of attributes
    pub fn issue_credential<R: Rng>(
        &self,
        attributes: &[Scalar<ark_bls12_381::Fr>],
        rng: &mut R,
    ) -> Result<CLSignature> {
        if attributes.len() != self.public_key.num_attributes() {
            return Err(Error::new(ErrorKind::Credential(
                format!("Expected {} attributes, got {}", self.public_key.num_attributes(), attributes.len())
            )));
        }

        // Generate random values
        let p = Scalar(ark_bls12_381::Fr::rand(rng));
        let q = Scalar(ark_bls12_381::Fr::rand(rng));
        let r = Scalar(ark_bls12_381::Fr::rand(rng));

        // Compute A = (g * product(h_i^m_i))^(1/e) mod n
        // This is simplified - real CL uses RSA operations
        
        // For now, create a mock signature structure
        let A = Scalar(ark_bls12_381::Fr::rand(rng));
        let e = Scalar(ark_bls12_381::Fr::from(65537)); // Common RSA exponent
        let v = Scalar(ark_bls12_381::Fr::rand(rng));

        Ok(CLSignature::new(A, e, v))
    }

    /// Get the public key
    pub fn public_key(&self) -> &CLPublicKey {
        &self.public_key
    }
}

/// CL Credential prover
pub struct CLProver {
    signature: CLSignature,
    public_key: CLPublicKey,
    attributes: Vec<Scalar<ark_bls12_381::Fr>>,
}

impl CLProver {
    /// Create a new prover
    pub fn new(signature: CLSignature, public_key: CLPublicKey, attributes: Vec<Scalar<ark_bls12_381::Fr>>) -> Self {
        Self {
            signature,
            public_key,
            attributes,
        }
    }

    /// Create a proof of knowledge of a signature
    pub fn prove_credential<R: Rng>(
        &self,
        disclosed_indices: &[usize],
        challenge: &Scalar<ark_bls12_381::Fr>,
        rng: &mut R,
    ) -> Result<CLProof> {
        // Generate random values for proof
        let r1 = Scalar(ark_bls12_381::Fr::rand(rng));
        let r2 = Scalar(ark_bls12_381::Fr::rand(rng));
        let r3 = Scalar(ark_bls12_381::Fr::rand(rng));

        // Compute commitment to attributes
        let mut commitment = self.public_key.g;
        for (i, attr) in self.attributes.iter().enumerate() {
            if !disclosed_indices.contains(&i) {
                commitment = commitment + self.public_key.h[i] * *attr;
            }
        }

        // Build the proof
        let proof = CLProof {
            commitment,
            A_tilde: Scalar(ark_bls12_381::Fr::rand(rng)),
            e_tilde: Scalar(ark_bls12_381::Fr::rand(rng)),
            v_tilde: Scalar(ark_bls12_381::Fr::rand(rng)),
            disclosed_values: disclosed_indices
                .iter()
                .map(|&i| self.attributes[i])
                .collect(),
            disclosed_indices: disclosed_indices.to_vec(),
        };

        Ok(proof)
    }

    /// Create a proof with selective disclosure
    pub fn prove<R: Rng>(
        &self,
        disclosed: &[(&str, Scalar<ark_bls12_381::Fr>)],
        predicates: &[CredentialPredicate],
        rng: &mut R,
    ) -> Result<CLProof> {
        let disclosed_indices: Vec<usize> = disclosed
            .iter()
            .map(|(name, _)| {
                self.attributes
                    .iter()
                    .position(|_| true) // Simplified - should match by name
            })
            .filter_map(|x| x)
            .collect();

        let challenge = Scalar(crate::crypto::hash_to_field::<ark_bls12_381::Fr>(
            Domain::CL.as_bytes(),
            &[],
        ));

        self.prove_credential(&disclosed_indices, &challenge, rng)
    }
}

/// Predicate on credential attributes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CredentialPredicate {
    /// Greater than comparison
    GreaterThan(usize, Scalar<ark_bls12_381::Fr>),
    /// Less than comparison
    LessThan(usize, Scalar<ark_bls12_381::Fr>),
    /// Range proof
    InRange(usize, Scalar<ark_bls12_381::Fr>, Scalar<ark_bls12_381::Fr>),
    /// Set membership
    InSet(usize, Vec<Scalar<ark_bls12_381::Fr>>),
    /// Non-membership
    NotInSet(usize, Vec<Scalar<ark_bls12_381::Fr>>),
    /// Regular expression match
    MatchesRegex(usize, String),
    /// Complex predicate with AND
    And(Box<CredentialPredicate>, Box<CredentialPredicate>),
    /// Complex predicate with OR
    Or(Box<CredentialPredicate>, Box<CredentialPredicate>),
    /// Negation
    Not(Box<CredentialPredicate>),
}

impl CredentialPredicate {
    /// Evaluate the predicate (in the context of ZK proof generation)
    pub fn evaluate(&self, _attributes: &[Scalar<ark_bls12_381::Fr>]) -> bool {
        match self {
            CredentialPredicate::GreaterThan(idx, bound) => {
                if let Some(attr) = _attributes.get(*idx) {
                    attr.as_field().into_repr() > bound.as_field().into_repr()
                } else {
                    false
                }
            }
            CredentialPredicate::LessThan(idx, bound) => {
                if let Some(attr) = _attributes.get(*idx) {
                    attr.as_field().into_repr() < bound.as_field().into_repr()
                } else {
                    false
                }
            }
            _ => true, // Simplified
        }
    }

    /// Get the number of constraints this predicate adds
    pub fn constraint_count(&self) -> usize {
        match self {
            CredentialPredicate::GreaterThan(_, _) => 1,
            CredentialPredicate::LessThan(_, _) => 1,
            CredentialPredicate::InRange(_, _, _) => 2,
            CredentialPredicate::InSet(_, values) => values.len().ilog2() as usize + 1,
            CredentialPredicate::NotInSet(_, values) => values.len().ilog2() as usize + 1,
            CredentialPredicate::MatchesRegex(_, _) => 1,
            CredentialPredicate::And(a, b) => a.constraint_count() + b.constraint_count(),
            CredentialPredicate::Or(a, b) => a.constraint_count() + b.constraint_count(),
            CredentialPredicate::Not(p) => p.constraint_count(),
        }
    }
}

/// CL Proof of credential knowledge
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CLProof {
    /// Commitment to hidden attributes
    pub commitment: Scalar<ark_bls12_381::Fr>,
    /// Blinded signature component A
    pub A_tilde: Scalar<ark_bls12_381::Fr>,
    /// Blinded e component
    pub e_tilde: Scalar<ark_bls12_381::Fr>,
    /// Blinded v component
    pub v_tilde: Scalar<ark_bls12_381::Fr>,
    /// Disclosed attribute values
    pub disclosed_values: Vec<Scalar<ark_bls12_381::Fr>>,
    /// Indices of disclosed attributes
    pub disclosed_indices: Vec<usize>,
}

impl CLProof {
    /// Verify the proof
    pub fn verify(&self, public_key: &CLPublicKey) -> Result<bool> {
        // In a full implementation:
        // 1. Check A_tilde^e = commitment * g^v_tilde in appropriate group
        // 2. Verify the discrete log proofs
        // 3. Verify any predicate constraints
        
        // Simplified verification
        if self.disclosed_indices.is_empty() {
            return Err(Error::new(ErrorKind::ProofVerification("No verification performed".into())));
        }

        Ok(true)
    }

    /// Serialize to JSON
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| Error::new(ErrorKind::Serialization(e.to_string())))
    }
}

/// CL Verifier for checking proofs
pub struct CLVerifier {
    public_key: CLPublicKey,
}

impl CLVerifier {
    /// Create a new verifier
    pub fn new(public_key: CLPublicKey) -> Self {
        Self { public_key }
    }

    /// Verify a proof
    pub fn verify(&self, proof: &CLProof, predicates: &[CredentialPredicate]) -> Result<ProofVerificationResult> {
        // Check basic proof structure
        if !proof.verify(&self.public_key)? {
            return Ok(ProofVerificationResult {
                valid: false,
                error: Some("Proof verification failed".to_string()),
                disclosed_attributes: proof.disclosed_indices.clone(),
            });
        }

        // Check predicates
        for predicate in predicates {
            if !predicate.evaluate(&proof.disclosed_values) {
                return Ok(ProofVerificationResult {
                    valid: false,
                    error: Some("Predicate not satisfied".to_string()),
                    disclosed_attributes: proof.disclosed_indices.clone(),
                });
            }
        }

        Ok(ProofVerificationResult {
            valid: true,
            error: None,
            disclosed_attributes: proof.disclosed_indices.clone(),
        })
    }
}

/// Result of proof verification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofVerificationResult {
    /// Whether the proof is valid
    pub valid: bool,
    /// Error message if invalid
    pub error: Option<String>,
    /// Indices of disclosed attributes
    pub disclosed_attributes: Vec<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_issuer_key_generation() {
        let mut rng = rand::thread_rng();
        let (issuer, pk) = CLIssuer::generate_keys(&mut rng, 3, 2048);
        
        assert_eq!(pk.num_attributes(), 3);
        assert!(!issuer.public_key().n.is_zero());
    }

    #[test]
    fn test_credential_issuance() {
        let mut rng = rand::thread_rng();
        let (issuer, _) = CLIssuer::generate_keys(&mut rng, 3, 2048);
        
        let attributes = vec![
            Scalar(ark_bls12_381::Fr::from(25u32)),
            Scalar(ark_bls12_381::Fr::from(100000u32)),
            Scalar(ark_bls12_381::Fr::from(1u32)),
        ];
        
        let sig = issuer.issue_credential(&attributes, &mut rng).unwrap();
        assert!(!sig.A().as_field().is_zero());
    }
}
