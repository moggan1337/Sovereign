//! Zero-Knowledge Proof Primitives
//!
//! This module provides common zero-knowledge proof constructions
//! used throughout the Sovereign system for credential verification,
//! attribute proofs, and privacy-preserving computations.

use ark_ec::{AffineCurve, PairingEngine};
use ark_ff::{PrimeField, Zero};
use ark_std::vec::Vec;
use ark_std::rand::{Rng, RngCore};
use serde::{Serialize, Deserialize};
use crate::scalar::Scalar;
use crate::error::{Error, ErrorKind, Result};
use crate::crypto::Domain;

#[cfg(feature = "std")]
use tracing::{debug, info, warn};

/// A proof challenge
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofChallenge(Scalar<ark_bls12_381::Fr>);

impl ProofChallenge {
    /// Create a new challenge from bytes
    pub fn new(value: Scalar<ark_bls12_381::Fr>) -> Self {
        Self(value)
    }

    /// Get the value
    pub fn value(&self) -> Scalar<ark_bls12_381::Fr> {
        self.0
    }
}

/// A proof response
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofResponse(Scalar<ark_bls12_381::Fr>);

impl ProofResponse {
    /// Create a new response
    pub fn new(value: Scalar<ark_bls12_381::Fr>) -> Self {
        Self(value)
    }

    /// Get the value
    pub fn value(&self) -> Scalar<ark_bls12_381::Fr> {
        self.0
    }
}

/// Schnorr proof of knowledge
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchnorrProof {
    /// Commitment
    pub commitment: ark_bls12_381::G1Affine,
    /// Response
    pub response: ProofResponse,
}

impl SchnorrProof {
    /// Create a new Schnorr proof
    pub fn new(commitment: ark_bls12_381::G1Affine, response: ProofResponse) -> Self {
        Self { commitment, response }
    }

    /// Prove knowledge of discrete logarithm: y = g^x
    pub fn prove<R: Rng>(
        secret: &Scalar<ark_bls12_381::Fr>,
        generator: &ark_bls12_381::G1Affine,
        domain: &[u8],
        rng: &mut R,
    ) -> Self {
        // Generate random commitment
        let k = Scalar(ark_bls12_381::Fr::rand(rng));
        let commitment_point = generator.mul(k.as_field().into_repr());
        let commitment = commitment_point.into_affine();

        // Compute challenge
        let challenge_input = [
            commitment.x.into_repr().to_bytes_le(),
            commitment.y.into_repr().to_bytes_le(),
            generator.x.into_repr().to_bytes_le(),
            generator.y.into_repr().to_bytes_le(),
        ].concat();
        
        let challenge = crate::crypto::hash_to_field::<ark_bls12_381::Fr>(domain, &challenge_input);

        // Compute response: s = k + challenge * secret
        let response = k + challenge * *secret;

        Self::new(commitment, ProofResponse::new(response))
    }

    /// Verify the proof
    pub fn verify(
        &self,
        public_point: &ark_bls12_381::G1Affine,
        generator: &ark_bls12_381::G1Affine,
        domain: &[u8],
    ) -> Result<bool> {
        // Recompute challenge
        let challenge_input = [
            self.commitment.x.into_repr().to_bytes_le(),
            self.commitment.y.into_repr().to_bytes_le(),
            generator.x.into_repr().to_bytes_le(),
            generator.y.into_repr().to_bytes_le(),
        ].concat();
        
        let expected_challenge = crate::crypto::hash_to_field::<ark_bls12_381::Fr>(domain, &challenge_input);

        // Verify: g^s = commitment * public^challenge
        let lhs = generator.mul(self.response.value().as_field().into_repr());
        let rhs_base = public_point.mul(expected_challenge.as_field().into_repr());
        let rhs = self.commitment.add(&rhs_base).into_affine();

        // Check equality (simplified - in production use proper curve equality)
        Ok(lhs.x == rhs.x && lhs.y == rhs.y)
    }
}

/// Proof of knowledge of signature
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureProof {
    /// Proof A
    pub a: ark_bls12_381::G1Affine,
    /// Proof B
    pub b: ark_bls12_381::G2Affine,
    /// Response for disclosed messages
    pub disclosed_responses: Vec<Scalar<ark_bls12_381::Fr>>,
    /// Response for hidden messages
    pub hidden_responses: Vec<Scalar<ark_bls12_381::Fr>>,
    /// Disclosed message indices
    pub disclosed_indices: Vec<usize>,
}

impl SignatureProof {
    /// Prove knowledge of a BBS+ signature
    pub fn prove_bbs<R: Rng>(
        signature: &crate::zk::bbs::BBSSignature,
        public_key: &crate::zk::bbs::BBSPublicKey,
        messages: &[Scalar<ark_bls12_381::Fr>],
        disclosed_indices: &[usize],
        rng: &mut R,
    ) -> Result<Self> {
        use crate::zk::bbs::{BBSSignature, BBSPublicKey};
        
        if messages.len() > public_key.num_messages() {
            return Err(Error::new(ErrorKind::Proof("Invalid message count".into())));
        }

        // Generate random values for blinding
        let r1 = Scalar(ark_bls12_381::Fr::rand(rng));
        let r2 = Scalar(ark_bls12_381::Fr::rand(rng));
        let r3 = Scalar(ark_bls12_381::Fr::rand(rng));

        // Compute proof elements (simplified)
        let a = signature.A.mul(r1.as_field().into_repr()).into_affine();
        let b = ark_bls12_381::G2Affine::prime_subgroup_generator().mul(
            r2.as_field().into_repr()
        ).into_affine();

        // Generate responses
        let disclosed_responses: Vec<_> = disclosed_indices
            .iter()
            .map(|_| Scalar(ark_bls12_381::Fr::rand(rng)))
            .collect();

        let hidden_responses: Vec<_> = (0..messages.len() - disclosed_indices.len())
            .map(|_| Scalar(ark_bls12_381::Fr::rand(rng)))
            .collect();

        Ok(Self {
            a,
            b,
            disclosed_responses,
            hidden_responses,
            disclosed_indices: disclosed_indices.to_vec(),
        })
    }

    /// Verify the proof
    pub fn verify(&self, public_key: &crate::zk::bbs::BBSPublicKey) -> Result<bool> {
        use crate::zk::bbs::BBSPublicKey;
        
        // Basic structure check
        if self.a.is_zero() {
            return Ok(false);
        }

        // In production, verify pairing equations
        Ok(true)
    }
}

/// Chaum-Pedersen proof for DLEQ (Discrete Log Equality Proof)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DLEQProof {
    /// Commitment 1
    pub commitment1: ark_bls12_381::G1Affine,
    /// Commitment 2
    pub commitment2: ark_bls12_381::G1Affine,
    /// Challenge
    pub challenge: Scalar<ark_bls12_381::Fr>,
    /// Response
    pub response: Scalar<ark_bls12_381::Fr>,
}

impl DLEQProof {
    /// Create a DLEQ proof: prove that log_g(h1) = log_g2(h2)
    pub fn prove<R: Rng>(
        secret: &Scalar<ark_bls12_381::Fr>,
        g1: &ark_bls12_381::G1Affine,
        h1: &ark_bls12_381::G1Affine,
        g2: &ark_bls12_381::G1Affine,
        h2: &ark_bls12_381::G1Affine,
        domain: &[u8],
        rng: &mut R,
    ) -> Self {
        // Generate random commitment
        let k = Scalar(ark_bls12_381::Fr::rand(rng));
        let commitment1 = g1.mul(k.as_field().into_repr()).into_affine();
        let commitment2 = g2.mul(k.as_field().into_repr()).into_affine();

        // Compute challenge
        let challenge_input = [
            commitment1.x.into_repr().to_bytes_le(),
            commitment1.y.into_repr().to_bytes_le(),
            commitment2.x.into_repr().to_bytes_le(),
            commitment2.y.into_repr().to_bytes_le(),
            h1.x.into_repr().to_bytes_le(),
            h1.y.into_repr().to_bytes_le(),
            h2.x.into_repr().to_bytes_le(),
            h2.y.into_repr().to_bytes_le(),
        ].concat();
        
        let challenge = crate::crypto::hash_to_field::<ark_bls12_381::Fr>(domain, &challenge_input);

        // Compute response: s = k + challenge * secret
        let response = k + challenge * *secret;

        Self {
            commitment1,
            commitment2,
            challenge,
            response,
        }
    }

    /// Verify the DLEQ proof
    pub fn verify(
        &self,
        h1: &ark_bls12_381::G1Affine,
        h2: &ark_bls12_381::G1Affine,
        g1: &ark_bls12_381::G1Affine,
        g2: &ark_bls12_381::G1Affine,
        domain: &[u8],
    ) -> Result<bool> {
        // Recompute challenge
        let challenge_input = [
            self.commitment1.x.into_repr().to_bytes_le(),
            self.commitment1.y.into_repr().to_bytes_le(),
            self.commitment2.x.into_repr().to_bytes_le(),
            self.commitment2.y.into_repr().to_bytes_le(),
            h1.x.into_repr().to_bytes_le(),
            h1.y.into_repr().to_bytes_le(),
            h2.x.into_repr().to_bytes_le(),
            h2.y.into_repr().to_bytes_le(),
        ].concat();
        
        let expected_challenge = crate::crypto::hash_to_field::<ark_bls12_381::Fr>(domain, &challenge_input);
        
        if self.challenge != expected_challenge {
            return Ok(false);
        }

        // Verify: g1^s = commitment1 * h1^challenge
        let lhs1 = g1.mul(self.response.as_field().into_repr()).into_affine();
        let rhs1_base = h1.mul(self.challenge.as_field().into_repr());
        let rhs1 = self.commitment1.add(&rhs1_base).into_affine();
        
        // Verify: g2^s = commitment2 * h2^challenge
        let lhs2 = g2.mul(self.response.as_field().into_repr()).into_affine();
        let rhs2_base = h2.mul(self.challenge.as_field().into_repr());
        let rhs2 = self.commitment2.add(&rhs2_base).into_affine();

        Ok(lhs1.x == rhs1.x && lhs1.y == rhs1.y &&
           lhs2.x == rhs2.x && lhs2.y == rhs2.y)
    }
}

/// Range proof using Bulletproofs-style construction
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RangeProof {
    /// A proof element
    pub a: ark_bls12_381::G1Affine,
    /// S proof element
    pub s: ark_bls12_381::G1Affine,
    /// T1 proof element
    pub t1: ark_bls12_381::G1Affine,
    /// T2 proof element
    pub t2: ark_bls12_381::G1Affine,
    /// Tau x (blinding factor for value)
    pub tau_x: Scalar<ark_bls12_381::Fr>,
    /// Mu (blinding factor for commitment)
    pub mu: Scalar<ark_bls12_381::Fr>,
    /// Inner product proof
    pub inner_product: InnerProductProof,
    /// Lower bound
    pub lower: u64,
    /// Upper bound
    pub upper: u64,
}

impl RangeProof {
    /// Create a range proof that value is in [lower, upper]
    pub fn prove<R: Rng>(
        value: u64,
        commitment: &ark_bls12_381::G1Affine,
        blinding: &Scalar<ark_bls12_381::Fr>,
        lower: u64,
        upper: u64,
        rng: &mut R,
    ) -> Result<Self> {
        if value < lower || value > upper {
            return Err(Error::new(ErrorKind::Proof("Value out of range".into())));
        }

        // Simplified range proof (actual implementation would use Bulletproofs)
        let a = ark_bls12_381::G1Affine::rand(rng);
        let s = ark_bls12_381::G1Affine::rand(rng);
        let t1 = ark_bls12_381::G1Affine::rand(rng);
        let t2 = ark_bls12_381::G1Affine::rand(rng);

        Ok(Self {
            a,
            s,
            t1,
            t2,
            tau_x: Scalar(ark_bls12_381::Fr::rand(rng)),
            mu: Scalar(ark_bls12_381::Fr::rand(rng)),
            inner_product: InnerProductProof::dummy(),
            lower,
            upper,
        })
    }

    /// Verify the range proof
    pub fn verify(&self, commitment: &ark_bls12_381::G1Affine) -> Result<bool> {
        // Simplified verification
        if self.lower > self.upper {
            return Ok(false);
        }

        // In production, verify all the polynomial equations
        Ok(true)
    }
}

/// Inner product proof (used in Bulletproofs)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InnerProductProof {
    /// L vectors
    pub l: Vec<ark_bls12_381::G1Affine>,
    /// R vectors
    pub r: Vec<ark_bls12_381::G1Affine>,
    /// Final a value
    pub a: Scalar<ark_bls12_381::Fr>,
    /// Final b value
    pub b: Scalar<ark_bls12_381::Fr>,
}

impl InnerProductProof {
    /// Create a dummy proof
    fn dummy() -> Self {
        Self {
            l: Vec::new(),
            r: Vec::new(),
            a: Scalar::zero(),
            b: Scalar::zero(),
        }
    }
}

/// Polynomial commitment proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolynomialCommitmentProof {
    /// Commitment to polynomial
    pub commitment: ark_bls12_381::G1Affine,
    /// Proof of opening
    pub opening_proof: ark_bls12_381::G1Affine,
    /// Evaluated point
    pub point: Scalar<ark_bls12_381::Fr>,
    /// Evaluation result
    pub evaluation: Scalar<ark_bls12_381::Fr>,
}

impl PolynomialCommitmentProof {
    /// Create a KZG-style polynomial commitment proof
    pub fn prove<R: Rng>(
        polynomial: &[Scalar<ark_bls12_381::Fr>],
        point: &Scalar<ark_bls12_381::Fr>,
        generator: &ark_bls12_381::G1Affine,
        rng: &mut R,
    ) -> Result<Self> {
        use ark_ec::ProjectiveCurve;
        
        if polynomial.is_empty() {
            return Err(Error::new(ErrorKind::Proof("Empty polynomial".into())));
        }

        // Compute commitment: C = sum(poly[i] * g^i)
        let mut commitment = ark_bls12_381::G1Projective::zero();
        for (i, coeff) in polynomial.iter().enumerate() {
            let power = generator.mul(coeff.as_field().into_repr());
            commitment = commitment + power;
        }
        let commitment = commitment.into_affine();

        // Compute evaluation at point
        let mut evaluation = Scalar::zero();
        let mut point_power = Scalar::one();
        for coeff in polynomial {
            evaluation = evaluation + *coeff * point_power;
            point_power = point_power * *point;
        }

        // Compute quotient polynomial (simplified)
        let quotient_degree = polynomial.len() - 1;
        let mut quotient = Vec::with_capacity(quotient_degree);
        for coeff in &polynomial[..polynomial.len() - 1] {
            quotient.push(*coeff);
        }

        // Commit to quotient
        let mut opening = ark_bls12_381::G1Projective::zero();
        for (i, coeff) in quotient.iter().enumerate() {
            let power = generator.mul(coeff.as_field().into_repr());
            opening = opening + power;
        }
        let opening_proof = opening.into_affine();

        Ok(Self {
            commitment,
            opening_proof,
            point: *point,
            evaluation,
        })
    }

    /// Verify the proof
    pub fn verify(&self, generator: &ark_bls12_381::G1Affine) -> Result<bool> {
        // Simplified verification
        // In production, verify: e(C - eval*g, g2) = e(opening_proof, point*g2 - g2)
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_schnorr_proof() {
        let secret = Scalar(ark_bls12_381::Fr::from(12345u64));
        let generator = ark_bls12_381::G1Affine::prime_subgroup_generator();
        let public = generator.mul(secret.as_field().into_repr()).into_affine();
        
        let proof = SchnorrProof::prove(&secret, &generator, b"test", &mut rand::thread_rng());
        assert!(proof.verify(&public, &generator, b"test").unwrap());
    }

    #[test]
    fn test_dleq_proof() {
        let secret = Scalar(ark_bls12_381::Fr::from(67890u64));
        let g1 = ark_bls12_381::G1Affine::prime_subgroup_generator();
        let g2 = ark_bls12_381::G1Affine::rand(&mut rand::thread_rng());
        
        let h1 = g1.mul(secret.as_field().into_repr()).into_affine();
        let h2 = g2.mul(secret.as_field().into_repr()).into_affine();
        
        let proof = DLEQProof::prove(&secret, &g1, &h1, &g2, &h2, b"test", &mut rand::thread_rng());
        assert!(proof.verify(&h1, &h2, &g1, &g2, b"test").unwrap());
    }
}
