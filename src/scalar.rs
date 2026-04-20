//! Scalar arithmetic operations
//!
//! This module provides efficient scalar arithmetic for the embedded curve
//! used in BBS+ signatures. Scalars are elements of the scalar field of BLS12-381.

use ark_std::vec::Vec;
use ark_ff::PrimeField;
use ark_ec::short_weierstrass_jacobian::GroupAffine;
use ark_ec::SWModelParameters;
use ark_bw6_761::BW6_761;
use core::ops::{Add, Sub, Mul, Neg};
use ark_std::rand::{Rng, RngCore};
use ark_std::Zero;

#[cfg(feature = "std")]
use tracing::debug;

/// A scalar field element for the embedded curve
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scalar<F: PrimeField>(pub F);

impl<F: PrimeField> Scalar<F> {
    /// Create a scalar from a u64 value
    pub fn from_u64(value: u64) -> Self {
        Self(F::from(value))
    }

    /// Create a scalar from bytes
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        F::from_random_bytes(bytes).map(Self)
    }

    /// Convert to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.into_repr().to_bytes_le()
    }

    /// Generate a random scalar
    pub fn random<R: Rng>(rng: &mut R) -> Self {
        Self(F::rand(rng))
    }

    /// Create the multiplicative identity (1)
    pub fn one() -> Self {
        Self(F::one())
    }

    /// Create the additive identity (0)
    pub fn zero() -> Self {
        Self(F::zero())
    }

    /// Compute the multiplicative inverse
    pub fn inverse(&self) -> Option<Self> {
        self.0.inverse().map(Self)
    }

    /// Compute the multiplicative inverse (unchecked version)
    pub fn inverse_unchecked(&self) -> Self {
        Self(self.0.inv())
    }

    /// Compute the negation
    pub fn neg(&self) -> Self {
        Self(self.0.neg())
    }

    /// Square the scalar
    pub fn square(&self) -> Self {
        Self(self.0.square())
    }

    /// Compute double
    pub fn double(&self) -> Self {
        Self(self.0.double())
    }

    /// Add two scalars
    pub fn add(&self, other: &Self) -> Self {
        Self(self.0 + other.0)
    }

    /// Subtract two scalars
    pub fn sub(&self, other: &Self) -> Self {
        Self(self.0 - other.0)
    }

    /// Multiply two scalars
    pub fn mul(&self, other: &Self) -> Self {
        Self(self.0 * other.0)
    }

    /// Compute self * other mod p
    pub fn mul_mod(&self, other: &Self) -> Self {
        self.mul(other)
    }

    /// Get the underlying field element
    pub fn as_field(&self) -> &F {
        &self.0
    }

    /// Compute the multiplicative inverse using Fermat's little theorem
    pub fn pow(&self, exp: u64) -> Self {
        Self(self.0.pow([exp]))
    }
}

impl<F: PrimeField> Default for Scalar<F> {
    fn default() -> Self {
        Self::zero()
    }
}

impl<F: PrimeField> Add for Scalar<F> {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        self.add(&other)
    }
}

impl<F: PrimeField> Sub for Scalar<F> {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        self.sub(&other)
    }
}

impl<F: PrimeField> Mul for Scalar<F> {
    type Output = Self;

    fn mul(self, other: Self) -> Self {
        self.mul(&other)
    }
}

impl<F: PrimeField> Neg for Scalar<F> {
    type Output = Self;

    fn neg(self) -> Self {
        self.neg()
    }
}

impl<F: PrimeField> Zero for Scalar<F> {
    fn zero() -> Self {
        Self::zero()
    }

    fn is_zero(&self) -> bool {
        self.0.is_zero()
    }
}

/// Extension trait for hashing to scalars
pub trait HashToScalar {
    /// Hash arbitrary data to a scalar
    fn hash_to_scalar(data: &[u8]) -> Self;
}

impl<F: PrimeField + HashToScalar> HashToScalar for Scalar<F> {
    fn hash_to_scalar(data: &[u8]) -> Self {
        <F as HashToScalar>::hash_to_scalar(data)
    }
}
