//! Checks Amazon Linux 2023's detached `repomd.xml` signature: the packet is parsed offline by
//! `karst_osv::amazon::pgp` (which refuses any shape but Amazon's), and the RSA check is
//! here, with `ring` (RSASSA-PKCS1-v1_5, SHA-256, 2048 to 8192-bit keys).

use karst_osv::amazon::pgp::{RsaKey, parse_signature};
use ring::digest::{SHA256, digest};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};

/// Verifies `armored`, a detached signature of `document`, against `key`, at `now` (seconds
/// since the epoch). Refused too: a signature that has expired, and one made before
/// `not_before` (the previous update's, so an older snapshot can't be replayed). Returns the
/// signature's creation time; the error says why, for the update's failure message.
pub fn verify_detached(
    document: &[u8],
    armored: &[u8],
    key: &RsaKey,
    now: i64,
    not_before: Option<u32>,
) -> Result<u32, String> {
    let signature = parse_signature(armored, key).map_err(str::to_owned)?;
    if signature.expired_at(now) {
        return Err("the signature has expired".to_owned());
    }
    if not_before.is_some_and(|t| signature.created < t) {
        return Err(
            "the signature is older than the one the previous update verified: an older \
             snapshot"
                .to_owned(),
        );
    }
    let message = signature.message(document);
    // The packet's quick check first: a document that doesn't match fails without RSA.
    if digest(&SHA256, &message).as_ref().get(..2) != Some(&signature.left16[..]) {
        return Err("the signature doesn't match repomd.xml".to_owned());
    }
    let modulus = key
        .modulus()
        .ok_or_else(|| "Karst's pinned key is malformed".to_owned())?;
    let value = signature
        .padded_value(modulus.len())
        .ok_or_else(|| "the signature is longer than the key".to_owned())?;
    let public = RsaPublicKeyComponents {
        n: modulus.as_slice(),
        e: key.exponent,
    };
    public
        .verify(&RSA_PKCS1_2048_8192_SHA256, &message, &value)
        .map_err(|_| "the signature doesn't verify with Amazon's key".to_owned())?;
    Ok(signature.created)
}
