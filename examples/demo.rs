//! Sovereign - Demo Application
//!
//! This example demonstrates the complete Sovereign identity workflow.

use sovereign::prelude::*;

fn main() -> Result<()> {
    println!("🏛️  Sovereign - ZK-Based Decentralized Identity\n");
    println!("=============================================\n");

    // ============================================
    // Step 1: Create Identities
    // ============================================
    println!("📝 Step 1: Creating Identities\n");

    let mut issuer = Identity::new("issuer-secret-key-123".as_bytes())?;
    let mut alice = Identity::new("alice-secret-key-456".as_bytes())?;
    let mut bob = Identity::new("bob-secret-key-789".as_bytes())?;

    println!("  ✅ Issuer created: {}", issuer.did());
    println!("  ✅ Alice created: {}", alice.did());
    println!("  ✅ Bob created: {}", bob.did());

    // ============================================
    // Step 2: View DID Documents
    // ============================================
    println!("\n📄 Step 2: DID Documents\n");

    let issuer_doc = issuer.did_document();
    println!("  Issuer Document:");
    println!("  {}", issuer_doc.to_json()?);

    // ============================================
    // Step 3: Issue Credentials
    // ============================================
    println!("\n🎓 Step 3: Issuing Credentials\n");

    // University Degree
    let degree_attributes = vec![
        Attribute::string("university", "MIT"),
        Attribute::string("degree", "B.S. Computer Science"),
        Attribute::integer("graduationYear", 2023),
        Attribute::float("gpa", 3.85),
    ];
    let degree_credential = issuer.issue_credential(&degree_attributes)?;
    println!("  ✅ Issued degree credential");
    println!("  📜 Credential ID: {}", degree_credential.id);

    // Government ID
    let id_attributes = vec![
        Attribute::string("country", "USA"),
        Attribute::string("documentType", "Passport"),
        Attribute::string("documentNumber", "***"),
        Attribute::integer("age", 28),
    ];
    let id_credential = issuer.issue_credential(&id_attributes)?;
    println!("  ✅ Issued ID credential");

    // Employee Badge
    let employee_attributes = vec![
        Attribute::string("company", "TechCorp"),
        Attribute::string("department", "Engineering"),
        Attribute::integer("employeeId", 12345),
        Attribute::string("clearance", "Secret"),
    ];
    let employee_credential = issuer.issue_credential(&employee_attributes)?;
    println!("  ✅ Issued employee credential");

    // Alice receives credentials
    alice.receive_credential(degree_credential.clone())?;
    alice.receive_credential(id_credential.clone())?;
    alice.receive_credential(employee_credential.clone())?;
    println!("  📥 Alice received {} credentials", alice.received_credentials().len());

    // ============================================
    // Step 4: Selective Disclosure Presentations
    // ============================================
    println!("\n🔒 Step 4: Creating Selective Disclosure Presentations\n");

    // Present only name and degree
    println!("  Scenario 1: Job Application (reveal education only)");
    let job_presentation = alice.create_presentation(
        &degree_credential,
        vec!["university", "degree", "graduationYear", "gpa"],
        Some("job-challenge-123"),
        Some("company-abc.com"),
    )?;
    println!("  ✅ Created presentation with {} disclosed attributes",
        job_presentation.verifiable_credential.as_ref()
            .map(|c| c.len())
            .unwrap_or(0));

    // Present only age verification
    println!("\n  Scenario 2: Age Verification (reveal age > 18 only)");
    let age_presentation = alice.create_presentation(
        &id_credential,
        vec!["age"],
        Some("age-challenge-456"),
        Some("bar.com"),
    )?;
    println!("  ✅ Created age verification presentation");

    // ============================================
    // Step 5: Set Up Social Recovery
    // ============================================
    println!("\n🔑 Step 5: Setting Up Social Recovery\n");

    let recovery = alice.setup_social_recovery(RecoveryThreshold::three_of_five());

    // Add guardians
    let guardians = vec![
        ("guardian-mom", "Mom"),
        ("guardian-dad", "Dad"),
        ("guardian-spouse", "Spouse"),
        ("guardian-sibling", "Sibling"),
        ("guardian-friend", "Close Friend"),
    ];

    for (id, name) in guardians {
        let guardian = Guardian::new(
            id,
            DID::sovereign(ByteArray::from_slice(format!("{}-key", id).as_bytes())),
            name,
        );
        recovery.add_guardian(guardian)?;
    }

    println!("  ✅ Added {} guardians for 3-of-5 threshold recovery", guardians.len());
    println!("  📊 Recovery threshold: {} of {}", 
        recovery.threshold().threshold(),
        recovery.threshold().total_shares());

    // ============================================
    // Step 6: Revocation Setup
    // ============================================
    println!("\n🚫 Step 6: Setting Up Revocation\n");

    issuer.setup_revocation_registry("company-revocation-registry");

    // Revoke Bob's credential (as example)
    let mut bob_issuer = Identity::new("bob-issuer-seed".as_bytes())?;
    let bob_credential = bob_issuer.issue_credential(&[
        Attribute::string("type", "Employee"),
        Attribute::integer("badge", 99999),
    ])?;

    // Revoke the credential
    issuer.revoke_credential(&bob_credential.id)?;
    println!("  ✅ Revoked credential: {}", bob_credential.id);

    // ============================================
    // Step 7: Verification
    // ============================================
    println!("\n✅ Step 7: Verifying Presentations\n");

    let verifier = CredentialVerifier::new();
    verifier.add_trusted_issuer(issuer.did().clone());

    let vp = VerifiablePresentation::from_presentation(job_presentation);
    let result = verifier.verify_presentation(&vp);

    match result.valid {
        true => println!("  ✅ Job application verification: PASSED"),
        false => {
            println!("  ❌ Job application verification: FAILED");
            for error in &result.errors {
                println!("     - {}", error);
            }
        }
    }

    // ============================================
    // Summary
    // ============================================
    println!("\n📊 Summary\n");
    println!("  Total Identities Created: 3");
    println!("  Total Credentials Issued: {}", issuer.issued_credentials().len());
    println!("  Alice's Credentials: {}", alice.received_credentials().len());
    println!("  Social Recovery Guardians: {}", guardians.len());
    println!("  Presentations Created: 2");

    println!("\n=============================================");
    println!("🏛️  Sovereign Demo Complete!\n");

    Ok(())
}
