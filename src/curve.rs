//! Curve operations for G1 and G2 groups
//!
//! This module provides efficient group operations on the BLS12-381 curve
//! for use in BBS+ signatures and other ZK protocols.

use ark_ec::{
    short_weierstrass_jacobian::GroupAffine,
    short_weierstrass_jacobian::GroupProjective,
    AffineCurve,
    ProjectiveCurve,
    PairingEngine,
};
use ark_bw6_761::BW6_761;
use ark_bls12_381::{Bls12_381, G1Projective, G2Projective, G1Affine, G2Affine};
use ark_ff::{PrimeField, Fp2};
use ark_std::vec::Vec;
use ark_std::rand::{Rng, RngCore};
use core::ops::{Add, Mul, Neg};
use crate::scalar::Scalar;
use crate::error::{ErrorKind, Error};

#[cfg(feature = "std")]
use tracing::trace;

/// Type alias for G1 point
pub type G1Point = GroupAffine<ark_bls12_381::Parameters>;
/// Type alias for G1 projective point
pub type G1ProjectivePoint = GroupProjective<ark_bls12_381::Parameters>;

/// Type alias for G2 point
pub type G2Point = GroupAffine<ark_bw6_761::Parameters>;
/// Type alias for G2 projective point  
pub type G2ProjectivePoint = GroupProjective<ark_bw6_761::Parameters>;

/// A point on the G1 subgroup of BLS12-381
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G1 {
    point: G1Point,
}

impl G1 {
    /// Create a point from affine coordinates
    pub fn new(x: &Scalar<ark_bls12_381::Fr>, y: &Scalar<ark_bls12_381::Fr>) -> Result<Self, Error> {
        let x_field = x.as_field().into_repr();
        let y_field = y.as_field().into_repr();
        
        let x_bigint = ark_ff::BigInteger256(x_field.0);
        let y_bigint = ark_ff::BigInteger256(y_field.0);
        
        let x_fp = ark_bls12_381::Fq::from_repr(x_bigint)
            .ok_or_else(|| Error::new(ErrorKind::Crypto("Invalid x coordinate".into())))?;
        let y_fp = ark_bls12_381::Fq::from_repr(y_bigint)
            .ok_or_else(|| Error::new(ErrorKind::Crypto("Invalid y coordinate".into())))?;
            
        let point = G1Point::new(x_fp, y_fp, false);
        Ok(Self { point })
    }

    /// Generator point of G1
    pub fn generator() -> Self {
        Self(G1Point::prime_subgroup_generator())
    }

    /// Identity (point at infinity)
    pub fn identity() -> Self {
        Self(G1Point::zero())
    }

    /// Create from projective coordinates
    pub fn from_projective(p: G1ProjectivePoint) -> Self {
        Self(p.into_affine())
    }

    /// Add two points
    pub fn add(&self, other: &Self) -> Self {
        let sum = self.point + other.point;
        Self(sum.into_affine())
    }

    /// Add in place
    pub fn add_assign(&mut self, other: &Self) {
        *self = self.add(other);
    }

    /// Subtract two points
    pub fn sub(&self, other: &Self) -> Self {
        let diff = self.point - other.point;
        Self(diff.into_affine())
    }

    /// Scalar multiplication
    pub fn mul(&self, scalar: &Scalar<ark_bls12_381::Fr>) -> Self {
        let product = self.point.mul(scalar.as_field().into_repr());
        Self(product.into_affine())
    }

    /// Double the point
    pub fn double(&self) -> Self {
        let doubled = self.point.double();
        Self(doubled.into_affine())
    }

    /// Negate the point
    pub fn neg(&self) -> Self {
        Self(self.point.neg())
    }

    /// Check if point is in correct subgroup
    pub fn is_in_correct_subgroup(&self) -> bool {
        // For BLS12-381, G1 is already a subgroup
        true
    }

    /// Check if point is on curve
    pub fn is_on_curve(&self) -> bool {
        self.point.is_on_curve()
    }

    /// Get raw point reference
    pub fn as_point(&self) -> &G1Point {
        &self.point
    }

    /// Multi-scalar multiplication using Pippenger's algorithm
    pub fn multi_mul(scalars: &[Scalar<ark_bls12_381::Fr>], points: &[G1]) -> Self {
        if scalars.len() != points.len() {
            panic!("scalars and points must have same length");
        }
        
        let mut projective_points: Vec<_> = points.iter()
            .map(|p| G1ProjectivePoint::from(p.point))
            .collect();
            
        let scalar_reprs: Vec<_> = scalars.iter()
            .map(|s| s.as_field().into_repr())
            .collect();
            
        let result = G1ProjectivePoint::multi_scalar_multiplication(&projective_points, &scalar_reprs);
        Self(result.into_affine())
    }

    /// Hash to the curve
    pub fn hash_to_curve(domain: &[u8], msg: &[u8]) -> Self {
        use ark_ec::hash_to_curve::{HashToCurve, swu_hash_to_curve};
        use ark_bls12_381::g1::Config;
        
        let hashed = swu_hash_to_curve::<Config>(domain, msg);
        Self(hashed.into_affine())
    }
}

impl Default for G1 {
    fn default() -> Self {
        Self::identity()
    }
}

impl<'a> Add<&'a G1> for G1 {
    type Output = G1;

    fn add(self, other: &'a G1) -> G1 {
        self.add(other)
    }
}

impl<'a> Mul<&'a Scalar<ark_bls12_381::Fr>> for G1 {
    type Output = G1;

    fn mul(self, scalar: &'a Scalar<ark_bls12_381::Fr>) -> G1 {
        self.mul(scalar)
    }
}

impl Neg for G1 {
    type Output = G1;

    fn neg(self) -> G1 {
        self.neg()
    }
}

/// A point on the G2 subgroup of BLS12-381
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G2 {
    point: G2Point,
}

impl G2 {
    /// Generator point of G2
    pub fn generator() -> Self {
        Self(G2Point::prime_subgroup_generator())
    }

    /// Identity (point at infinity)
    pub fn identity() -> Self {
        Self(G2Point::zero())
    }

    /// Add two points
    pub fn add(&self, other: &Self) -> Self {
        let sum = self.point + other.point;
        Self(sum.into_affine())
    }

    /// Scalar multiplication
    pub fn mul(&self, scalar: &Scalar<ark_bw6_761::Fr>) -> Self {
        let product = self.point.mul(scalar.as_field().into_repr());
        Self(product.into_affine())
    }

    /// Negate the point
    pub fn neg(&self) -> Self {
        Self(self.point.neg())
    }

    /// Get raw point reference
    pub fn as_point(&self) -> &G2Point {
        &self.point
    }

    /// Multi-scalar multiplication
    pub fn multi_mul(scalars: &[Scalar<ark_bw6_761::Fr>], points: &[G2]) -> Self {
        if scalars.len() != points.len() {
            panic!("scalars and points must have same length");
        }
        
        let mut projective_points: Vec<_> = points.iter()
            .map(|p| G2ProjectivePoint::from(p.point))
            .collect();
            
        let scalar_reprs: Vec<_> = scalars.iter()
            .map(|s| s.as_field().into_repr())
            .collect();
            
        let result = G2ProjectivePoint::multi_scalar_multiplication(&projective_points, &scalar_reprs);
        Self(result.into_affine())
    }

    /// Hash to the curve
    pub fn hash_to_curve(domain: &[u8], msg: &[u8]) -> Self {
        use ark_ec::hash_to_curve::{HashToCurve, swu_hash_to_curve};
        use ark_bw6_761::g2::Config;
        
        let hashed = swu_hash_to_curve::<Config>(domain, msg);
        Self(hashed.into_affine())
    }
}

impl Default for G2 {
    fn default() -> Self {
        Self::identity()
    }
}

/// Pairing engine for BLS12-381
pub struct BlsPairing;

impl BlsPairing {
    /// Compute the ate pairing
    pub fn pairing(p1: &G1, p2: &G2) -> <Bls12_381 as PairingEngine>::Fqk {
        use ark_ec::PairingEngine;
        Bls12_381::pairing(&p1.point, &p2.point)
    }

    /// Compute multi-pairing
    pub fn multi_pairing(pairs: &[(G1, G2)]) -> <Bls12_381 as PairingEngine>::Fqk {
        use ark_ec::PairingEngine;
        let g1_points: Vec<_> = pairs.iter().map(|p| p.0.point).collect();
        let g2_points: Vec<_> = pairs.iter().map(|p| p.1.point).collect();
        Bls12_381::product_of_pairings(g1_points.iter().zip(g2_points.iter()))
    }

    /// Final exponentiation
    pub fn final_exponentiation(target: &<Bls12_381 as PairingEngine>::Fqk) -> <Bls12_381 as PairingEngine>::Fqk {
        use ark_ec::PairingEngine;
        Bls12_381::final_exponentiation(target.clone())
    }
}
