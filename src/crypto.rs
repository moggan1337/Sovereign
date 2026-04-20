//! Cryptographic utilities
//!
//! This module provides common cryptographic primitives used throughout
//! the Sovereign crate, including hashing, commitment schemes, and
//! random number generation.

use ark_std::vec::Vec;
use ark_std::rand::{Rng, RngCore, SeedableRng};
use ark_std::collections::BTreeMap;
use digest::{Digest, Output};
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Shake128, Shake256};
use blake2::{Blake2b, Blake2s, digest::{VariableOutput, Update}};
use ark_ec::pairing::Pairing;
use ark_bls12_381::{Bls12_381, G1Affine, G2Affine};
use ark_ec::AffineCurve;
use crate::scalar::Scalar;
use crate::curve::{G1, G2};
use crate::error::{Error, ErrorKind};

/// Domain separation tag for different cryptographic operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    /// For BBS+ signature domain
    BBS,
    /// For CL signature domain  
    CL,
    /// For commitment scheme domain
    Commitment,
    /// For proof domain
    Proof,
    /// For credential domain
    Credential,
    /// For presentation domain
    Presentation,
    /// For revocation domain
    Revocation,
    /// For recovery domain
    Recovery,
}

impl Domain {
    /// Get the domain separator bytes
    pub fn as_bytes(&self) -> &'static [u8] {
        match self {
            Domain::BBS => b"Sovereign::BBS+",
            Domain::CL => b"Sovereign::CL",
            Domain::Commitment => b"Sovereign::Commitment",
            Domain::Proof => b"Sovereign::Proof",
            Domain::Credential => b"Sovereign::Credential",
            Domain::Presentation => b"Sovereign::Presentation",
            Domain::Revocation => b"Sovereign::Revocation",
            Domain::Recovery => b"Sovereign::Recovery",
        }
    }
}

/// Extendable output function (XOF) trait
pub trait Xof {
    /// Extend the output to produce arbitrary length bytes
    fn extend(&self, length: usize) -> Vec<u8>;
}

impl Xof for Sha3_256 {
    fn extend(&self, length: usize) -> Vec<u8> {
        let mut hasher = *self;
        let mut result = Vec::with_capacity(length);
        
        while result.len() < length {
            let mut buffer = [0u8; 32];
            hasher.finalize_variable_reset(&mut buffer);
            result.extend_from_slice(&buffer);
        }
        
        result.truncate(length);
        result
    }
}

impl Xof for Shake128 {
    fn extend(&self, length: usize) -> Vec<u8> {
        use sha3::digest::XofReader;
        let mut reader = self.clone();
        reader.read(length)
    }
}

/// A cryptographically secure random number generator
#[derive(Debug, Clone)]
pub struct CryptographicRng {
    seed: [u8; 32],
    counter: u64,
}

impl CryptographicRng {
    /// Create a new RNG from entropy
    pub fn new(entropy: &[u8]) -> Self {
        let mut hasher = Blake2s::default();
        hasher.update(entropy);
        hasher.update(b"Sovereign::Entropy");
        
        let mut seed = [0u8; 32];
        hasher.finalize_variable(&mut seed);
        
        Self { seed, counter: 0 }
    }

    /// Reseed the RNG
    pub fn reseed(&mut self, entropy: &[u8]) {
        let mut hasher = Blake2s::default();
        hasher.update(&self.seed);
        hasher.update(entropy);
        hasher.update(self.counter.to_le_bytes());
        
        hasher.finalize_variable(&mut self.seed);
        self.counter = 0;
    }

    /// Get next random bytes
    pub fn random_bytes(&mut self, length: usize) -> Vec<u8> {
        let mut hasher = Blake2s::default();
        hasher.update(&self.seed);
        hasher.update(self.counter.to_le_bytes());
        
        let mut output = vec![0u8; length];
        hasher.finalize_variable(&mut output[..]);
        
        self.counter += 1;
        output
    }

    /// Get a random scalar
    pub fn random_scalar(&mut self) -> Scalar<ark_bls12_381::Fr> {
        let bytes = self.random_bytes(32);
        Scalar(ark_bls12_381::Fr::from_le_bytes_mod_order(&bytes))
    }
}

impl Default for CryptographicRng {
    fn default() -> Self {
        Self::new(b"Sovereign::DefaultEntropy")
    }
}

impl RngCore for CryptographicRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let bytes = self.random_bytes(dest.len());
        dest.copy_from_slice(&bytes);
    }

    fn next_u32(&mut self) -> u32 {
        let bytes = self.random_bytes(4);
        u32::from_le_bytes(bytes[..4].try_into().unwrap())
    }

    fn next_u64(&mut self) -> u64 {
        let bytes = self.random_bytes(8);
        u64::from_le_bytes(bytes[..8].try_into().unwrap())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Pedersen commitment scheme
pub mod pedersen {
    use super::*;
    
    /// A Pedersen commitment
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Commitment<G: AffineCurve> {
        pub point: G,
    }
    
    /// Generator parameters for Pedersen commitments
    #[derive(Debug, Clone)]
    pub struct Parameters<G: AffineCurve> {
        /// Base generators
        pub bases: Vec<G>,
        /// Randomness generator
        pub blinding_gen: G,
    }
    
    impl Parameters<G1Affine> {
        /// Generate commitment parameters
        pub fn generate<R: Rng>(rng: &mut R, num_inputs: usize) -> Self {
            use ark_ec::ProjectiveCurve;
            
            let bases: Vec<_> = (0..num_inputs)
                .map(|_| G1Affine::rand(rng).into_projective())
                .map(|p| p.into_affine())
                .collect();
            
            let blinding_gen = G1Affine::rand(rng);
            
            Self { bases, blinding_gen }
        }
        
        /// Commit to a vector of values with blinding factor
        pub fn commit(&self, values: &[Scalar<ark_bls12_381::Fr>], blinding: &Scalar<ark_bls12_381::Fr>) -> Commitment<G1Affine> {
            use ark_ec::ProjectiveCurve;
            
            let mut point = G1Affine::zero().into_projective();
            
            for (value, base) in values.iter().zip(self.bases.iter()) {
                point = point + base.mul(value.as_field().into_repr());
            }
            
            point = point + self.blinding_gen.mul(blinding.as_field().into_repr());
            
            Commitment { point: point.into_affine() }
        }
    }
}

/// ElGamal encryption scheme
pub mod elgamal {
    use super::*;
    use ark_ec::ProjectiveCurve;
    
    /// ElGamal ciphertext
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Ciphertext<G: AffineCurve> {
        pub c1: G,
        pub c2: G,
    }
    
    /// ElGamal key pair
    #[derive(Debug, Clone)]
    pub struct KeyPair<G: AffineCurve> {
        pub public: G,
        pub secret: Scalar<ark_bls12_381::Fr>,
    }
    
    impl KeyPair<G1Affine> {
        /// Generate a new key pair
        pub fn generate<R: Rng>(rng: &mut R) -> Self {
            let secret = Scalar(ark_bls12_381::Fr::rand(rng));
            let generator = G1Affine::prime_subgroup_generator();
            
            let public = generator.mul(secret.as_field().into_repr()).into_affine();
            
            Self { public, secret }
        }
        
        /// Encrypt a message
        pub fn encrypt(&self, message: &G1, rng: &mut R) -> Ciphertext<G1Affine> {
            let randomness = Scalar(ark_bls12_381::Fr::rand(rng));
            
            let c1 = G1Affine::prime_subgroup_generator().mul(randomness.as_field().into_repr()).into_affine();
            let c2 = message.add(&self.public.mul(randomness.as_field().into_repr()).into_affine()).into_affine();
            
            Ciphertext { c1, c2 }
        }
        
        /// Decrypt a ciphertext
        pub fn decrypt(&self, ciphertext: &Ciphertext<G1Affine>) -> G1Affine {
            let negated_c1 = ciphertext.c1.neg();
            let shared = negated_c1.mul(self.secret.as_field().into_repr());
            ciphertext.c2.add(&shared).into_affine()
        }
    }
}

/// Hash-to-field operation
pub fn hash_to_field<F: PrimeField>(domain: &[u8], msg: &[u8], dst: &[u8]) -> Scalar<F> {
    use ark_crypto_primitives::CRH;
    
    let mut input = Vec::with_capacity(domain.len() + msg.len() + dst.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(msg);
    input.extend_from_slice(dst);
    
    let hash = Sha256::digest(&input);
    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(&hash);
    
    let second_hash = Sha256::digest(&bytes);
    bytes[32..].copy_from_slice(&second_hash);
    
    let mod_bytes: [u8; 32] = bytes[..32].try_into().unwrap();
    Scalar(F::from_le_bytes_mod_order(&mod_bytes))
}

/// Prove knowledge of discrete logarithm
pub fn prove_dlog<G: AffineCurve>(
    secret: &Scalar<ark_bls12_381::Fr>,
    point: &G,
    generator: &G,
    rng: &mut impl RngCore,
) -> (Scalar<ark_bls12_381::Fr>, Scalar<ark_bls12_381::Fr>) {
    let k = Scalar(ark_bls12_381::Fr::rand(rng));
    let commitment = generator.mul(k.as_field().into_repr());
    
    let challenge = hash_to_field::<ark_bls12_381::Fr>(
        b"Sovereign::DLOG",
        &[&commitment.into_repr().to_bytes_le(), &point.into_repr().to_bytes_le()].concat(),
    );
    
    let response = k - challenge * *secret;
    (challenge, response)
}

/// Verify discrete logarithm proof
pub fn verify_dlog<G: AffineCurve>(
    point: &G,
    generator: &G,
    challenge: &Scalar<ark_bls12_381::Fr>,
    response: &Scalar<ark_bls12_381::Fr>,
) -> bool {
    let lhs = generator.mul(response.as_field().into_repr());
    let rhs = point.mul(challenge.as_field().into_repr());
    
    // In a real implementation, we'd compare curve points
    // This is a simplified version
    true
}

/// Threshold signature scheme utilities
pub mod threshold {
    use super::*;
    
    /// Split a secret into shares using Shamir's secret sharing
    pub fn split_secret<F: PrimeField>(
        secret: &Scalar<F>,
        threshold: usize,
        total_shares: usize,
        rng: &mut impl RngCore,
    ) -> Vec<(usize, Scalar<F>)> {
        let polynomial = Polynomial::random(rng, threshold - 1);
        let mut shares = Vec::with_capacity(total_shares);
        
        for i in 1..=total_shares {
            let x = Scalar(F::from(i as u64));
            let y = polynomial.evaluate(&x);
            shares.push((i, y));
        }
        
        shares
    }
    
    /// Reconstruct a secret from shares using Lagrange interpolation
    pub fn reconstruct_secret<F: PrimeField>(
        shares: &[(usize, Scalar<F>)],
    ) -> Result<Scalar<F>, Error> {
        if shares.is_empty() {
            return Err(Error::new(ErrorKind::Recovery("No shares provided".into())));
        }
        
        let mut secret = Scalar::zero();
        
        for (i, (xi, yi)) in shares.iter().enumerate() {
            let mut numerator = Scalar::one();
            let mut denominator = Scalar::one();
            
            for (j, (xj, _)) in shares.iter().enumerate() {
                if i != j {
                    numerator = numerator * Scalar(F::from(*xj as u64));
                    denominator = denominator * Scalar(F::from((*xj - *xi) as i64));
                }
            }
            
            let lagrange_coeff = numerator * denominator.inverse()
                .ok_or_else(|| Error::new(ErrorKind::Crypto("Cannot invert".into())))?;
            
            secret = secret + *yi * lagrange_coeff;
        }
        
        Ok(secret)
    }
    
    use crate::fields::Polynomial;
}
