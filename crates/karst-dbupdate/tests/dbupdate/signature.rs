//! Amazon Linux 2023's `repomd.xml` signature, against the real files Amazon published on
//! 2026-11-17 (karst-osv/tests/fixtures/amazon/PROVENANCE.txt).

use karst_dbupdate::signature::verify_detached;
use karst_osv::amazon::pgp::{AL2023_KEY, RsaKey};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

const REPOMD: &[u8] =
    include_bytes!("../../../karst-osv/tests/fixtures/amazon/al2023-core-repomd.xml");
const ASC: &[u8] =
    include_bytes!("../../../karst-osv/tests/fixtures/amazon/al2023-core-repomd.xml.asc");

/// A time after the fixture's signature (2026-11-17).
const NOW: i64 = 1_800_000_000;

#[test]
fn amazons_signature_verifies_and_a_changed_byte_does_not() {
    let created = verify_detached(REPOMD, ASC, &AL2023_KEY, NOW, None);
    assert_eq!(created, Ok(1_794_907_958));
    // Not older than the previous update's signature: the same one is fine, a newer one isn't.
    assert!(verify_detached(REPOMD, ASC, &AL2023_KEY, NOW, Some(1_794_907_958)).is_ok());
    assert!(verify_detached(REPOMD, ASC, &AL2023_KEY, NOW, Some(1_794_907_959)).is_err());
    for at in [0, REPOMD.len() / 2, REPOMD.len() - 1] {
        let mut tampered = REPOMD.to_vec();
        if let Some(b) = tampered.get_mut(at) {
            *b ^= 0x20;
        }
        assert!(
            verify_detached(&tampered, ASC, &AL2023_KEY, NOW, None).is_err(),
            "byte {at}"
        );
    }
    let mut longer = REPOMD.to_vec();
    longer.push(b'\n');
    assert!(verify_detached(&longer, ASC, &AL2023_KEY, NOW, None).is_err());
}

#[test]
fn another_modulus_does_not_verify() {
    // The same fingerprint (so the packet parses) with a different modulus: RSA refuses it.
    let mut hex: String = AL2023_KEY.modulus_hex.to_owned();
    let byte = if hex.get(2..4) == Some("00") {
        "01"
    } else {
        "00"
    };
    hex.replace_range(2..4, byte);
    let other = RsaKey {
        modulus_hex: Box::leak(hex.into_boxed_str()),
        ..AL2023_KEY
    };
    assert!(verify_detached(REPOMD, ASC, &other, NOW, None).is_err());
}

/// The pinned constants are Amazon's key: its v4 fingerprint (RFC 9580 §5.5.4, SHA-1 over
/// `0x99`, the packet length and the key packet) from the modulus, exponent and creation time
/// is the published one.
#[test]
fn the_pinned_key_has_amazons_published_fingerprint() -> Result<(), String> {
    let n = AL2023_KEY.modulus().ok_or("malformed modulus")?;
    let mpi = |value: &[u8]| -> Vec<u8> {
        let lead = value.first().copied().unwrap_or(0);
        let bits = value.len() * 8 - lead.leading_zeros() as usize;
        let mut out = u16::try_from(bits).unwrap_or(0).to_be_bytes().to_vec();
        out.extend_from_slice(value);
        out
    };
    let mut packet = vec![4];
    packet.extend_from_slice(&AL2023_KEY.created.to_be_bytes());
    packet.push(1);
    packet.extend(mpi(&n));
    packet.extend(mpi(AL2023_KEY.exponent));
    let mut hashed = vec![0x99];
    hashed.extend_from_slice(&u16::try_from(packet.len()).unwrap_or(0).to_be_bytes());
    hashed.extend(packet);
    let fingerprint: String = digest(&SHA1_FOR_LEGACY_USE_ONLY, &hashed)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    assert_eq!(fingerprint, AL2023_KEY.fingerprint);
    assert_eq!(fingerprint, "B21C50FA44A99720EAA72F7FE951904AD832C631");
    Ok(())
}
