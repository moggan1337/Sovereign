//! Utility functions and helpers
//!
//! This module provides common utility functions used throughout
//! the Sovereign crate.

use ark_std::vec::Vec;
use ark_std::collections::{BTreeMap, BTreeSet};
use serde::{Serialize, Deserialize};
use core::fmt;

#[cfg(feature = "std")]
use tracing::{debug, trace, warn};

/// A type-safe wrapper around a byte vector
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ByteArray(Vec<u8>);

impl ByteArray {
    /// Create a new ByteArray from bytes
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Create from a slice
    pub fn from_slice(slice: &[u8]) -> Self {
        Self(slice.to_vec())
    }

    /// Get the underlying bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Convert to owned bytes
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Get the length
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Convert to hex string
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// Create from hex string
    pub fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() % 2 != 0 {
            return None;
        }
        
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        for chunk in hex.as_bytes().chunks(2) {
            let high = match chunk[0] {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            let low = match chunk[1] {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            bytes.push((high << 4) | low);
        }
        
        Some(Self(bytes))
    }
}

impl AsRef<[u8]> for ByteArray {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for ByteArray {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

/// A timestamp with millisecond precision
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Create a new timestamp from unix milliseconds
    pub fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// Get the current timestamp
    #[cfg(feature = "std")]
    pub fn now() -> Self {
        Self(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        )
    }

    /// Get as unix milliseconds
    pub fn as_millis(&self) -> u64 {
        self.0
    }

    /// Get as seconds
    pub fn as_secs(&self) -> u64 {
        self.0 / 1000
    }

    /// Check if timestamp is expired
    pub fn is_expired(&self, ttl_secs: u64) -> bool {
        let now = Self::now().as_secs();
        self.as_secs() + ttl_secs < now
    }
}

impl Default for Timestamp {
    fn default() -> Self {
        #[cfg(feature = "std")]
        { Self::now() }
        #[cfg(not(feature = "std"))]
        { Self(0) }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A unique identifier
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Id(String);

impl Id {
    /// Create a new ID from a string
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Generate a random ID
    #[cfg(feature = "std")]
    pub fn random<R: RngCore>(rng: &mut R) -> Self {
        use ark_std::rand::Rng;
        let bytes: [u8; 16] = rng.gen();
        Self(hex::encode(bytes))
    }

    /// Get as string
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parse from a string
    pub fn parse(s: &str) -> Option<Self> {
        if s.is_empty() || s.len() > 128 {
            return None;
        }
        Some(Self(s.to_string()))
    }
}

impl Default for Id {
    fn default() -> Self {
        Self("00000000-0000-0000-0000-000000000000".to_string())
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A version number
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version(u32);

impl Version {
    /// Create a new version
    pub fn new(v: u32) -> Self {
        Self(v)
    }

    /// Get the version number
    pub fn as_u32(&self) -> u32 {
        self.0
    }

    /// Increment the version
    pub fn increment(&mut self) {
        self.0 += 1;
    }
}

impl Default for Version {
    fn default() -> Self {
        Self(1)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A multiset with count tracking
#[derive(Debug, Clone, Default)]
pub struct Multiset<T: Ord> {
    counts: BTreeMap<T, usize>,
}

impl<T: Ord> Multiset<T> {
    /// Create a new empty multiset
    pub fn new() -> Self {
        Self { counts: BTreeMap::new() }
    }

    /// Insert an element
    pub fn insert(&mut self, item: T) {
        *self.counts.entry(item).or_insert(0) += 1;
    }

    /// Remove an element
    pub fn remove(&mut self, item: &T) {
        if let Some(count) = self.counts.get_mut(item) {
            if *count == 1 {
                self.counts.remove(item);
            } else {
                *count -= 1;
            }
        }
    }

    /// Get the count of an element
    pub fn count(&self, item: &T) -> usize {
        self.counts.get(item).copied().unwrap_or(0)
    }

    /// Check if the multiset contains an element
    pub fn contains(&self, item: &T) -> bool {
        self.counts.contains_key(item)
    }

    /// Get the total number of elements
    pub fn len(&self) -> usize {
        self.counts.values().sum()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    /// Iterate over unique elements
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.counts.keys()
    }
}

impl<T: Ord> Extend<T> for Multiset<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for item in iter {
            self.insert(item);
        }
    }
}

impl<T: Ord> FromIterator<T> for Multiset<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut ms = Self::new();
        ms.extend(iter);
        ms
    }
}

/// Helper for hex encoding
pub mod hex {
    /// Encode bytes as hex
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// Decode hex string to bytes
    pub fn decode(hex: &str) -> Option<Vec<u8>> {
        if hex.len() % 2 != 0 {
            return None;
        }
        
        (0..hex.len())
            .step_by(2)
            .map(|i| {
                let chunk = &hex[i..i+2];
                u8::from_str_radix(chunk, 16).ok()
            })
            .collect()
    }
}

/// Base58 encoding/decoding
pub mod base58 {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// Encode bytes as base58
    pub fn encode(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }

        // Count leading zeros
        let mut leading_zeros = 0;
        for &byte in bytes.iter() {
            if byte == 0 {
                leading_zeros += 1;
            } else {
                break;
            }
        }

        // Convert to big integer
        let mut result = Vec::new();
        let mut num = bytes.to_vec();
        
        while !num.iter().all(|&b| b == 0) {
            let mut carry = 0u32;
            let mut new_num = Vec::new();
            
            for &byte in num.iter() {
                carry = carry * 256 + byte as u32;
                new_num.push((carry / 58) as u8);
                carry %= 58;
            }
            
            result.push(ALPHABET[carry as usize] as char);
            num = new_num;
        }

        // Add leading zeros
        for _ in 0..leading_zeros {
            result.push('1');
        }

        result.reverse();
        result.into_iter().collect()
    }

    /// Decode base58 string to bytes
    pub fn decode(s: &str) -> Option<Vec<u8>> {
        if s.is_empty() {
            return Some(Vec::new());
        }

        let mut result = Vec::new();
        let mut leading_ones = 0;
        
        for c in s.chars() {
            if c == '1' {
                leading_ones += 1;
            } else {
                break;
            }
        }

        let mut num = Vec::new();
        for c in s.chars().skip(leading_ones) {
            let mut carry = match ALPHABET.iter().position(|&x| x == c as u8) {
                Some(pos) => pos as u32,
                None => return None,
            };
            
            for byte in num.iter_mut() {
                carry += *byte as u32 * 58;
                *byte = (carry / 256) as u8;
                carry %= 256;
            }
            
            while carry > 0 {
                num.push((carry % 256) as u8);
                carry /= 256;
            }
            
            while !num.is_empty() && num.last() == Some(&0) {
                num.pop();
            }
            
            result.push(ALPHABET[carry as usize] as char);
        }

        result.reverse();
        
        let mut final_result = vec![0u8; leading_ones];
        final_result.extend_from_slice(&result);
        
        Some(final_result)
    }
}

#[cfg(feature = "std")]
impl RngCore for std::sync::Mutex<rand::rngs::OsRng> {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut guard = self.lock().unwrap();
        guard.fill_bytes(dest);
    }

    fn next_u32(&mut self) -> u32 {
        let mut guard = self.lock().unwrap();
        guard.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        let mut guard = self.lock().unwrap();
        guard.next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        let mut guard = self.lock().unwrap();
        guard.try_fill_bytes(dest)
    }
}
