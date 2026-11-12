#![allow(clippy::unwrap_used, clippy::expect_used)]

use dfh_session::SessionError;
use dfh_session::testkit::{GpgHome, skip};

const UID: &str = "Test <test@dfir-harness.invalid>";

#[test]
fn a_clearsigned_text_verifies_and_names_its_signer() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("a_clearsigned_text_verifies_and_names_its_signer", "gpg");
    };
    let block = home.gpg().clearsign(&home.fingerprint(), "payload\n").unwrap();
    let check = home.gpg().verify_clearsigned(&block);
    assert!(check.valid, "{}", check.status);
    assert_eq!(check.signed_text.as_deref(), Some("payload"));
    assert_eq!(check.fingerprint.as_deref(), Some(home.fingerprint().as_str()));
    assert_eq!(check.trust.as_deref(), Some("TRUST_ULTIMATE"));
    assert!(check.signature_timestamp.is_some_and(|t| t > 0));
}

#[test]
fn a_changed_clearsigned_text_does_not_verify() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("a_changed_clearsigned_text_does_not_verify", "gpg");
    };
    let block = home.gpg().clearsign(&home.fingerprint(), "payload\n").unwrap();
    let check = home.gpg().verify_clearsigned(&block.replace("payload", "pay1oad"));
    assert!(!check.valid);
    assert_eq!(check.status, "signature bad");
}

#[test]
fn a_signature_by_a_key_missing_from_the_keyring_says_no_public_key() {
    let (Some(signer), Some(other)) = (GpgHome::new(UID), GpgHome::new("Other <other@dfir-harness.invalid>")) else {
        return skip("a_signature_by_a_key_missing_from_the_keyring_says_no_public_key", "gpg");
    };
    let block = signer.gpg().clearsign(&signer.fingerprint(), "payload\n").unwrap();
    let check = other.gpg().verify_clearsigned(&block);
    assert!(!check.valid);
    assert_eq!(check.status, "no public key");
}

#[test]
fn an_imported_key_without_owner_trust_is_reported_as_untrusted() {
    let (Some(signer), Some(other)) = (GpgHome::new(UID), GpgHome::new("Other <other@dfir-harness.invalid>")) else {
        return skip("an_imported_key_without_owner_trust_is_reported_as_untrusted", "gpg");
    };
    other.import_public_from(&signer).unwrap();
    let block = signer.gpg().clearsign(&signer.fingerprint(), "payload\n").unwrap();
    let check = other.gpg().verify_clearsigned(&block);
    assert!(check.valid, "{}", check.status);
    let trust = check.trust.unwrap_or_default();
    assert!(trust != "TRUST_FULLY" && trust != "TRUST_ULTIMATE", "{trust}");
}

#[test]
fn a_detached_signature_verifies_only_over_the_same_bytes() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("a_detached_signature_verifies_only_over_the_same_bytes", "gpg");
    };
    let signature = home.gpg().detach_sign(&home.fingerprint(), b"manifest\n").unwrap();
    let good = home.gpg().verify_detached(&signature, b"manifest\n");
    assert!(good.valid, "{}", good.status);
    assert_eq!(good.signed_text, None);
    assert_eq!(good.fingerprint.as_deref(), Some(home.fingerprint().as_str()));
    assert!(!home.gpg().verify_detached(&signature, b"manifest!\n").valid);
}

#[test]
fn signing_with_a_key_that_does_not_exist_is_an_error_not_a_panic() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("signing_with_a_key_that_does_not_exist_is_an_error_not_a_panic", "gpg");
    };
    let missing = "0123456789ABCDEF0123456789ABCDEF01234567";
    assert!(matches!(home.gpg().clearsign(missing, "x"), Err(SessionError::Gpg(_))));
    assert!(matches!(home.gpg().detach_sign(missing, b"x"), Err(SessionError::Gpg(_))));
}

#[test]
fn the_public_key_of_a_signer_can_be_exported() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("the_public_key_of_a_signer_can_be_exported", "gpg");
    };
    let armor = home.gpg().export_public_keys(&[home.fingerprint()]).unwrap();
    assert!(armor.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
}
