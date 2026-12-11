//! Validation records (§7) against the fixtures `tests/data/record/make.sh`
//! writes: BER CMS like Apple's, under a test root.

use owly_airdrop::proto::record::{
    Anchors, Error, Owner, RECORD_SIGNER_PREFIX, RECORD_SIGNING_MARKER, Record,
};

const ROOT: &[u8] = include_bytes!("data/record/root.der");
const RECORD: &[u8] = include_bytes!("data/record/record.ber");
const RECORD_SHA256: &[u8] = include_bytes!("data/record/record-sha256.ber");
const UNMARKED: &[u8] = include_bytes!("data/record/record-unmarked.ber");

/// Within the fixtures' certificates' validity (2027).
const NOW: u64 = 1_800_000_000;

fn anchors() -> Anchors {
    Anchors::new(
        &[ROOT],
        Some(RECORD_SIGNING_MARKER),
        Some(RECORD_SIGNER_PREFIX),
    )
    .unwrap()
}

// spec: ID-1, ID-3
#[test]
fn a_record_verifies_to_its_root_and_names_its_owner() {
    for der in [RECORD, RECORD_SHA256] {
        let record = Record::verify(der, &anchors(), NOW).unwrap();
        assert_eq!(record.version, Some(2));
        assert_eq!(record.signer, "CN=AppleIDValidationRecordSigning99");
        assert_eq!(record.valid_as_of.as_deref(), Some("2026-12-07T16:36:49Z"));
        assert!(record.matches(&Owner::new(&["+1 555 555 0100"])));
        assert!(record.matches(&Owner::new(&["Alice@Example.com"])));
        assert!(!record.matches(&Owner::new(&["bob@example.com", "+44 20 7946 0000"])));
    }
}

// spec: ID-3
#[test]
fn only_its_root_vouches_for_a_record() {
    assert_eq!(
        Record::verify(RECORD, &Anchors::apple(), NOW),
        Err(Error::Untrusted("chain doesn't reach a trusted root"))
    );
}

// spec: ID-3
#[test]
fn the_root_must_have_issued_the_signer_for_records() {
    assert_eq!(
        Record::verify(UNMARKED, &anchors(), NOW),
        Err(Error::Untrusted("signer isn't a record signer"))
    );
    // Without the requirement, the same record is fine.
    let loose = Anchors::new(&[ROOT], None, None).unwrap();
    assert!(Record::verify(UNMARKED, &loose, NOW).is_ok());
}

// spec: ID-3
#[test]
fn certificates_out_of_date_dont_verify() {
    assert_eq!(
        Record::verify(RECORD, &anchors(), 1_700_000_000),
        Err(Error::Expired)
    );
}

// spec: ID-1
#[test]
fn an_altered_record_doesnt_verify() {
    // A hash in the content.
    let at = RECORD.windows(8).position(|w| w == b"<string>").unwrap() + 8;
    let mut altered = RECORD.to_vec();
    altered[at] = if altered[at] == b'0' { b'1' } else { b'0' };
    assert_eq!(
        Record::verify(&altered, &anchors(), NOW),
        Err(Error::BadSignature("content"))
    );

    // The signature: the last 256-byte OCTET STRING.
    let at = RECORD
        .windows(4)
        .rposition(|w| w == [0x04, 0x82, 0x01, 0x00])
        .unwrap()
        + 4
        + 100;
    let mut altered = RECORD.to_vec();
    altered[at] ^= 1;
    assert_eq!(
        Record::verify(&altered, &anchors(), NOW),
        Err(Error::BadSignature("record"))
    );

    // The signer's certificate.
    let name = b"AppleIDValidationRecordSigning99";
    let at = RECORD.windows(name.len()).position(|w| w == name).unwrap();
    let mut altered = RECORD.to_vec();
    altered[at + name.len() - 1] = b'7';
    assert!(Record::verify(&altered, &anchors(), NOW).is_err());

    // Cut short anywhere.
    for len in [0, 1, 10, RECORD.len() / 2, RECORD.len() - 1] {
        assert!(
            Record::verify(&RECORD[..len], &anchors(), NOW).is_err(),
            "{len}"
        );
    }
}
