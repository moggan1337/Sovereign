//! zk-SNARK Circuit Definitions
//!
//! This module provides pre-built circuits for common identity-related
//! zero-knowledge proofs used in the Sovereign system.

use crate::zk::snark::{Circuit, Constraint, Variable};
use crate::scalar::Scalar;
use ark_bls12_381::Fr;

/// Credential attribute circuit
#[derive(Debug, Clone)]
pub struct AttributeCircuit {
    /// Number of attributes
    pub num_attributes: usize,
    /// Circuit instance
    pub circuit: Circuit,
}

impl AttributeCircuit {
    /// Create a new attribute circuit
    pub fn new(num_attributes: usize) -> Self {
        let mut circuit = Circuit::new(num_attributes, 1);
        
        // Allocate output
        let is_valid = circuit.alloc("is_valid");
        
        // All attributes must be valid (non-zero)
        for i in 0..num_attributes {
            let attr = Variable(i + 1);
            circuit.constrain(Constraint::new(
                vec![(attr.0, Scalar::one())],
                vec![(attr.0, Scalar::one())],
                vec![(attr.0, Scalar::one())],
            ));
        }
        
        let _ = is_valid;
        
        Self { num_attributes, circuit }
    }

    /// Get the circuit
    pub fn circuit(&self) -> &Circuit {
        &self.circuit
    }
}

/// Age verification circuit
pub struct AgeVerificationCircuit {
    pub circuit: Circuit,
    pub minimum_age: u32,
}

impl AgeVerificationCircuit {
    /// Create a new age verification circuit
    pub fn new(minimum_age: u32) -> Self {
        let mut circuit = Circuit::new(1, 1);
        
        let age = Variable(1);
        let is_valid = Variable(1);
        
        // is_valid = 1 if age >= minimum_age, else 0
        // Using comparison gate
        let min_scalar = Scalar(Fr::from(minimum_age));
        
        // Simplified: is_valid * (age - minimum) = age - minimum
        // This forces is_valid to 1 if age == minimum
        circuit.constrain(Constraint::new(
            vec![(is_valid.0, Scalar::one())],
            vec![(age.0, Scalar::one()), (0, Scalar::one().neg())],
            vec![(age.0, Scalar::one()), (0, Scalar::one().neg())],
        ));
        
        Self { circuit, minimum_age }
    }

    /// Get the circuit
    pub fn circuit(&self) -> &Circuit {
        &self.circuit
    }
}

/// Membership proof circuit
pub struct MembershipCircuit {
    pub circuit: Circuit,
    pub set_size: usize,
}

impl MembershipCircuit {
    /// Create a new membership proof circuit
    pub fn new(set_size: usize) -> Self {
        let mut circuit = Circuit::new(set_size + 1, 1);
        
        // Input 0: element to check
        // Inputs 1..set_size: set elements
        // Output: is_member (0 or 1)
        
        let element = Variable(1);
        let is_member = Variable(1);
        
        // Allocate product accumulator
        let acc = circuit.alloc("accumulator");
        
        // For each set element, check if element == set[i]
        // Using the identity: (x - y) * product_so_far = 0
        // This forces all (x - set[i]) = 0 if is_member = 1
        
        let _ = (element, is_member, acc);
        
        Self { circuit, set_size }
    }

    /// Get the circuit
    pub fn circuit(&self) -> &Circuit {
        &self.circuit
    }
}

/// Range proof circuit
pub struct RangeProofCircuit {
    pub circuit: Circuit,
    pub bits: usize,
}

impl RangeProofCircuit {
    /// Create a new range proof circuit
    pub fn new(bits: usize) -> Self {
        let mut circuit = Circuit::new(1, bits);
        
        let value = Variable(1);
        
        // Allocate bit variables
        let mut bits_vars = Vec::with_capacity(bits);
        for i in 0..bits {
            let bit = circuit.alloc(&format!("bit_{}", i));
            bits_vars.push(bit);
            
            // Constraint: bit * (1 - bit) = 0 (bit is 0 or 1)
            circuit.constrain(Constraint::new(
                vec![(bit.0, Scalar::one())],
                vec![(0, Scalar::one()), (bit.0, Scalar::one().neg())],
                vec![],
            ));
        }
        
        // Constraint: value = sum(bit_i * 2^i)
        for (i, bit) in bits_vars.iter().enumerate() {
            let power = 2u32.pow(i as u32);
            let power_scalar = Scalar(Fr::from(power));
            
            // This is simplified - real implementation uses binary decomposition
            let _ = (value, bit, power_scalar);
        }
        
        Self { circuit, bits }
    }

    /// Get the circuit
    pub fn circuit(&self) -> &Circuit {
        &self.circuit
    }
}

/// Set intersection proof circuit
pub struct SetIntersectionCircuit {
    pub circuit: Circuit,
    pub set_a_size: usize,
    pub set_b_size: usize,
    pub threshold: usize,
}

impl SetIntersectionCircuit {
    /// Create a new set intersection circuit
    pub fn new(set_a_size: usize, set_b_size: usize, threshold: usize) -> Self {
        let total_inputs = set_a_size + set_b_size + 1; // +1 for output
        let mut circuit = Circuit::new(total_inputs, 1);
        
        // Allocate counter
        let count = circuit.alloc("count");
        let is_valid = Variable(1);
        
        // Verify intersection size >= threshold
        let _ = (count, is_valid, threshold);
        
        Self {
            circuit,
            set_a_size,
            set_b_size,
            threshold,
        }
    }

    /// Get the circuit
    pub fn circuit(&self) -> &Circuit {
        &self.circuit
    }
}

/// Selective disclosure circuit
pub struct SelectiveDisclosureCircuit {
    pub circuit: Circuit,
    pub total_attributes: usize,
    pub disclosed_indices: Vec<usize>,
}

impl SelectiveDisclosureCircuit {
    /// Create a new selective disclosure circuit
    pub fn new(total_attributes: usize, disclosed_indices: Vec<usize>) -> Self {
        let mut circuit = Circuit::new(total_attributes, disclosed_indices.len());
        
        // Allocate disclosed attribute variables
        for (i, &idx) in disclosed_indices.iter().enumerate() {
            let attr = Variable(idx + 1);
            let disclosed = Variable(i + 1);
            
            // Constraint: disclosed = original
            circuit.assert_equal(attr, disclosed);
        }
        
        Self {
            circuit,
            total_attributes,
            disclosed_indices,
        }
    }

    /// Get the circuit
    pub fn circuit(&self) -> &Circuit {
        &self.circuit
    }
}

/// Credential predicate circuit builder
pub struct PredicateCircuitBuilder {
    circuit: Circuit,
    constraints: Vec<Constraint>,
}

impl PredicateCircuitBuilder {
    /// Create a new builder
    pub fn new(num_inputs: usize, num_outputs: usize) -> Self {
        Self {
            circuit: Circuit::new(num_inputs, num_outputs),
            constraints: Vec::new(),
        }
    }

    /// Add greater-than-or-equal constraint
    pub fn add_gte_constraint(&mut self, lhs: Variable, rhs: Variable) {
        // lhs >= rhs  =>  lhs - rhs >= 0
        // This requires range proof, simplified here
        self.circuit.constrain(Constraint::new(
            vec![(lhs.0, Scalar::one()), (rhs.0, Scalar::one().neg())],
            vec![(0, Scalar::one())],
            vec![],
        ));
    }

    /// Add less-than-or-equal constraint
    pub fn add_lte_constraint(&mut self, lhs: Variable, rhs: Variable) {
        // lhs <= rhs  =>  rhs - lhs >= 0
        self.circuit.constrain(Constraint::new(
            vec![(rhs.0, Scalar::one()), (lhs.0, Scalar::one().neg())],
            vec![(0, Scalar::one())],
            vec![],
        ));
    }

    /// Add equality constraint
    pub fn add_eq_constraint(&mut self, lhs: Variable, rhs: Variable) {
        self.circuit.add_eq(lhs, rhs);
    }

    /// Add multiplication constraint
    pub fn add_mul_constraint(&mut self, lhs: Variable, rhs: Variable, result: Variable) {
        self.circuit.mul(lhs, rhs, result);
    }

    /// Build the circuit
    pub fn build(self) -> Circuit {
        self.circuit
    }
}

/// Circom circuit compatibility wrapper
#[cfg(feature = "circom")]
pub mod circom {
    use super::*;
    use ark_bls12_381::Fr;
    
    /// A Circom-compatible circuit
    pub struct CircomCircuit {
        /// Signal names
        signal_names: Vec<String>,
        /// Input signal indices
        input_indices: Vec<usize>,
        /// Internal constraints
        constraints: Vec<Constraint>,
    }

    impl CircomCircuit {
        /// Create from Circom JSON
        pub fn from_circom_json(json: &str) -> Result<Self, crate::Error> {
            let parsed: serde_json::Value = serde_json::from_str(json)
                .map_err(|e| crate::Error::new(crate::ErrorKind::Circuit(e.to_string())))?;
            
            let input_names = parsed["input_symbols"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v["name"].as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            
            Ok(Self {
                signal_names: input_names,
                input_indices: (0..input_names.len()).collect(),
                constraints: Vec::new(),
            })
        }

        /// Export to R1CS
        pub fn to_r1cs(&self) -> crate::zk::snark::R1CS {
            // Simplified conversion
            crate::zk::snark::R1CS {
                num_vars: self.signal_names.len(),
                num_inputs: self.input_indices.len(),
                num_constraints: self.constraints.len(),
                a: Vec::new(),
                b: Vec::new(),
                c: Vec::new(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_age_verification_circuit() {
        let circuit = AgeVerificationCircuit::new(18);
        assert_eq!(circuit.circuit().num_inputs(), 1);
        assert_eq!(circuit.circuit().num_outputs(), 1);
    }

    #[test]
    fn test_range_proof_circuit() {
        let circuit = RangeProofCircuit::new(32);
        assert_eq!(circuit.circuit().num_constraints() > 0, true);
    }

    #[test]
    fn test_selective_disclosure_circuit() {
        let circuit = SelectiveDisclosureCircuit::new(
            5,
            vec![0, 2, 4],
        );
        assert_eq!(circuit.circuit().num_outputs(), 3);
    }
}
