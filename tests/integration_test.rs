//! Integration tests for Sovereign

use sovereign::prelude::*;

#[test]
fn test_identity_creation() {
    let identity = Identity::new("test-seed".as_bytes()).unwrap();
    
    assert!(!identity.did().as_str().is_empty());
    assert_eq!(identity.did().method(), "sov");
}

#[test]
fn test_did_document() {
    let identity = Identity::new("test-seed".as_bytes()).unwrap();
    let doc = identity.did_document();
    
    assert_eq!(doc.id, *identity.did());
    assert!(!doc.verification_method.is_empty());
}

#[test]
fn test_credential_issuance() {
    let mut issuer = Identity::new("issuer-seed".as_bytes()).unwrap();
    let subject = DID::sovereign(ByteArray::from_slice(b"subject-key"));
    
    let attributes = vec![
        Attribute::string("name", "Test User"),
        Attribute::integer("age", 25),
        Attribute::boolean("active", true),
    ];
    
    let credential = issuer.issue_credential(&attributes).unwrap();
    
    assert_eq!(credential.issuer, *issuer.did());
    assert_eq!(credential.credential_subject.first().unwrap().id, subject);
}

#[test]
fn test_presentation_creation() {
    let mut issuer = Identity::new("issuer-seed".as_bytes()).unwrap();
    let mut alice = Identity::new("alice-seed".as_bytes()).unwrap();
    
    let credential = issuer.issue_credential(&[
        Attribute::string("name", "Alice"),
        Attribute::integer("age", 30),
        Attribute::string("country", "USA"),
    ]).unwrap();
    
    alice.receive_credential(credential.clone()).unwrap();
    
    let presentation = alice.create_presentation(
        &credential,
        vec!["name", "age"],
        Some("challenge-123"),
        Some("verifier.com"),
    ).unwrap();
    
    assert_eq!(presentation.holder, *alice.did());
}

#[test]
fn test_social_recovery() {
    let mut identity = Identity::new("test-seed".as_bytes()).unwrap();
    
    let recovery = identity.setup_social_recovery(RecoveryThreshold::two_of_three());
    
    let guardian = Guardian::new(
        "guardian-1",
        DID::sovereign(ByteArray::from_slice(b"guardian-key")),
        "Guardian One",
    );
    
    recovery.add_guardian(guardian).unwrap();
    
    assert_eq!(identity.social_recovery().unwrap().guardians().len(), 1);
}

#[test]
fn test_revocation_list() {
    let issuer = DID::sovereign(ByteArray::from_slice(b"issuer-key"));
    let mut list = RevocationList::new("test-list", issuer);
    
    list.revoke("credential-1");
    list.revoke("credential-2");
    
    assert!(list.is_revoked("credential-1"));
    assert!(list.is_revoked("credential-2"));
    assert!(!list.is_revoked("credential-3"));
}
