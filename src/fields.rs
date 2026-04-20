//! Finite field arithmetic
//!
//! This module provides efficient finite field arithmetic operations
//! for the scalar fields used in our cryptographic constructions.

use ark_ff::{PrimeField, Fp2, Fp2Parameters, AdditiveGroup};
use ark_std::vec::Vec;
use ark_std::rand::{Rng, RngCore};
use core::ops::{Add, Sub, Mul, Div, Neg};
use crate::scalar::Scalar;
use crate::error::{Error, ErrorKind};

/// Type alias for the BLS12-381 scalar field
pub type Fr = Scalar<ark_bls12_381::Fr>;

/// Type alias for the BLS12-381 base field
pub type Fp = ark_bls12_381::Fq;

/// Type alias for the embedding field element
pub type Fq2 = Fp2<ark_bls12_381::Fq2Parameters>;

/// Extension field element Fp2 for G2 operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fp2Element(pub Fq2);

impl Fp2Element {
    /// Create from real and imaginary parts
    pub fn new(c0: &Fp, c1: &Fp) -> Self {
        Self(Fq2::new(*c0, *c1))
    }

    /// Get the coefficient for c0
    pub fn c0(&self) -> Fp {
        self.0.c0
    }

    /// Get the coefficient for c1
    pub fn c1(&self) -> Fp {
        self.0.c1
    }

    /// Frobenius map
    pub fn frobenius_map(&self, power: usize) -> Self {
        Self(self.0.frobenius_map(power))
    }

    /// Multiplication
    pub fn mul(&self, other: &Self) -> Self {
        Self(self.0 * other.0)
    }

    /// Squaring
    pub fn square(&self) -> Self {
        Self(self.0.square())
    }

    /// Additive identity
    pub fn zero() -> Self {
        Self(Fq2::zero())
    }

    /// Multiplicative identity
    pub fn one() -> Self {
        Self(Fq2::one())
    }

    /// Inverse
    pub fn inverse(&self) -> Option<Self> {
        self.0.inverse().map(Self)
    }
}

impl Default for Fp2Element {
    fn default() -> Self {
        Self::zero()
    }
}

impl Add for Fp2Element {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self(self.0 + other.0)
    }
}

impl Sub for Fp2Element {
    type Output = Self;
    fn sub(self, other: Self) -> Self {
        Self(self.0 - other.0)
    }
}

impl Mul for Fp2Element {
    type Output = Self;
    fn mul(self, other: Self) -> Self {
        self.mul(&other)
    }
}

impl Neg for Fp2Element {
    type Output = Self;
    fn neg(self) -> Self {
        Self(self.0.neg())
    }
}

/// Field element that can be serialized and deserialized
pub trait FieldSerialize: PrimeField + Sized {
    /// Serialize to bytes
    fn serialize(&self) -> Vec<u8>;
    
    /// Deserialize from bytes
    fn deserialize(bytes: &[u8]) -> Option<Self>;
}

impl FieldSerialize for ark_bls12_381::Fr {
    fn serialize(&self) -> Vec<u8> {
        self.into_repr().to_bytes_le()
    }
    
    fn deserialize(bytes: &[u8]) -> Option<Self> {
        let repr = ark_ff::BigInteger256::read_le(bytes);
        Self::from_repr(repr).ok()
    }
}

impl FieldSerialize for ark_bls12_381::Fq {
    fn serialize(&self) -> Vec<u8> {
        self.into_repr().to_bytes_le()
    }
    
    fn deserialize(bytes: &[u8]) -> Option<Self> {
        let repr = ark_ff::BigInteger384::read_le(bytes);
        Self::from_repr(repr).ok()
    }
}

/// Represents a polynomial in coefficient form
#[derive(Debug, Clone)]
pub struct Polynomial<F: PrimeField> {
    coeffs: Vec<Scalar<F>>,
}

impl<F: PrimeField> Polynomial<F> {
    /// Create a new polynomial from coefficients
    pub fn new(coeffs: Vec<Scalar<F>>) -> Self {
        Self { coeffs }
    }

    /// Create a random polynomial of degree d
    pub fn random<R: Rng>(rng: &mut R, degree: usize) -> Self {
        let mut coeffs = Vec::with_capacity(degree + 1);
        for _ in 0..=degree {
            coeffs.push(Scalar(F::rand(rng)));
        }
        Self { coeffs }
    }

    /// Evaluate polynomial at a point
    pub fn evaluate(&self, x: &Scalar<F>) -> Scalar<F> {
        if self.coeffs.is_empty() {
            return Scalar::zero();
        }
        
        let mut result = self.coeffs[self.coeffs.len() - 1];
        for i in (0..self.coeffs.len() - 1).rev() {
            result = result * x + self.coeffs[i];
        }
        result
    }

    /// Get the degree of the polynomial
    pub fn degree(&self) -> usize {
        self.coeffs.len().saturating_sub(1)
    }

    /// Add two polynomials
    pub fn add(&self, other: &Self) -> Self {
        let max_len = self.coeffs.len().max(other.coeffs.len());
        let mut result = Vec::with_capacity(max_len);
        
        for i in 0..max_len {
            let a = self.coeffs.get(i).copied().unwrap_or_default();
            let b = other.coeffs.get(i).copied().unwrap_or_default();
            result.push(a + b);
        }
        
        Self { coeffs: result }
    }

    /// Multiply two polynomials
    pub fn multiply(&self, other: &Self) -> Self {
        if self.coeffs.is_empty() || other.coeffs.is_empty() {
            return Self { coeffs: vec![] };
        }
        
        let result_len = self.coeffs.len() + other.coeffs.len() - 1;
        let mut result = vec![Scalar::zero(); result_len];
        
        for (i, a) in self.coeffs.iter().enumerate() {
            for (j, b) in other.coeffs.iter().enumerate() {
                result[i + j] = result[i + j] + (*a * *b);
            }
        }
        
        Self { coeffs: result }
    }
}

/// Lagrange interpolation for polynomial evaluation at arbitrary points
pub fn lagrange_interpolation<F: PrimeField>(
    points: &[(Scalar<F>, Scalar<F>)],
) -> Result<Polynomial<F>, Error> {
    if points.is_empty() {
        return Err(Error::new(ErrorKind::Validation("Empty points list".into())));
    }
    
    let mut numerators = Vec::with_capacity(points.len());
    let mut denominators = Vec::with_capacity(points.len());
    
    for i in 0..points.len() {
        let mut numerator = Polynomial::new(vec![Scalar::one()]);
        let mut denominator = Scalar::one();
        
        for j in 0..points.len() {
            if i != j {
                numerator = numerator.multiply(&Polynomial::new(vec![
                    Scalar::zero(),
                    Scalar::one(),
                ]));
                
                let diff = points[j].0 - points[i].0;
                denominator = denominator * diff;
            }
        }
        
        numerators.push(numerator);
        denominators.push(denominator);
    }
    
    let inv_denom = denominators.iter()
        .fold(Scalar::one(), |acc, d| acc * *d)
        .inverse()
        .ok_or_else(|| Error::new(ErrorKind::Crypto("Cannot invert denominator".into())))?;
    
    let mut result = Polynomial { coeffs: vec![] };
    
    for i in 0..points.len() {
        let weight = Scalar::one() * points[i].1 * denominators[i] * inv_denom;
        let term: Polynomial<F> = Polynomial::new(
            numerators[i].coeffs.iter()
                .map(|c| *c * weight)
                .collect()
        );
        result = result.add(&term);
    }
    
    Ok(result)
}
