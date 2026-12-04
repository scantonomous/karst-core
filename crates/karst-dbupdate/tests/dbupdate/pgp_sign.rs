//! Test-only OpenPGP signing: detached v4 signatures in the exact shape Amazon Linux 2023
//! publishes (RSA, SHA-256, issuer fingerprint and creation time hashed, issuer key ID
//! unhashed), made with the test-only key in `tests/fixtures`, so the AL2023 signature path is
//! tested end to end without Amazon's private key.

use std::sync::OnceLock;

use karst_dbupdate::amazon::AmazonKeys;
use karst_osv::amazon::pgp::RsaKey;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents};

const KEY_PEM: &str = include_str!("../fixtures/test-only-rsa-2048.pem");
/// The test key's creation time: part of its fingerprint.
const CREATED: u32 = 1_700_000_000;

struct TestKey {
    pair: RsaKeyPair,
    key: RsaKey,
    fingerprint: [u8; 20],
}

fn test_key() -> Result<&'static TestKey, String> {
    static KEY: OnceLock<Result<TestKey, String>> = OnceLock::new();
    KEY.get_or_init(|| {
        let der = base64_decode(
            &KEY_PEM
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        );
        let pair = RsaKeyPair::from_pkcs8(&der).map_err(|e| format!("test key: {e}"))?;
        let public: RsaPublicKeyComponents<Vec<u8>> = pair.public().into();
        let strip = |v: &[u8]| {
            v.iter()
                .skip_while(|&&b| b == 0)
                .copied()
                .collect::<Vec<u8>>()
        };
        let n = strip(&public.n);
        let e = strip(&public.e);
        let mut packet = vec![4];
        packet.extend_from_slice(&CREATED.to_be_bytes());
        packet.push(1);
        packet.extend(mpi(&n));
        packet.extend(mpi(&e));
        let mut hashed = vec![0x99];
        hashed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        hashed.extend(packet);
        let mut fingerprint = [0u8; 20];
        fingerprint.copy_from_slice(digest(&SHA1_FOR_LEGACY_USE_ONLY, &hashed).as_ref());
        let hex: String = fingerprint.iter().map(|b| format!("{b:02X}")).collect();
        let n_hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
        let key = RsaKey {
            fingerprint: Box::leak(hex.into_boxed_str()),
            created: CREATED,
            modulus_hex: Box::leak(n_hex.into_boxed_str()),
            exponent: Box::leak(e.into_boxed_slice()),
        };
        Ok(TestKey {
            pair,
            key,
            fingerprint,
        })
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// The keys an update with test-signed repositories must use.
pub fn test_keys() -> Result<AmazonKeys, String> {
    Ok(AmazonKeys {
        al2023: test_key()?.key,
    })
}

/// When [`sign`]'s signatures are made.
pub const SIGNED_AT: u32 = 1_794_900_000;

/// An armored detached signature of `document` by the test key, made at [`SIGNED_AT`].
pub fn sign(document: &[u8]) -> Result<Vec<u8>, String> {
    Ok(sign_at(document, SIGNED_AT)?.0)
}

/// An armored detached signature of `document` by the test key, made at `created`, and the
/// length of its RSA value as written (a byte short of the modulus when it starts with zero).
pub fn sign_at(document: &[u8], created: u32) -> Result<(Vec<u8>, usize), String> {
    let k = test_key()?;
    let mut hashed_area = vec![5, 2];
    hashed_area.extend_from_slice(&created.to_be_bytes());
    hashed_area.extend_from_slice(&[22, 33, 4]);
    hashed_area.extend_from_slice(&k.fingerprint);
    let mut hashed = vec![4, 0x00, 1, 8];
    hashed.extend_from_slice(&(hashed_area.len() as u16).to_be_bytes());
    hashed.extend(hashed_area);
    let mut message = document.to_vec();
    message.extend_from_slice(&hashed);
    message.extend_from_slice(&[0x04, 0xff]);
    message.extend_from_slice(&(hashed.len() as u32).to_be_bytes());
    let mut value = vec![0u8; k.pair.public().modulus_len()];
    k.pair
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            &message,
            &mut value,
        )
        .map_err(|e| format!("signing: {e}"))?;
    let left16 = digest(&SHA256, &message);
    let mut unhashed = vec![9, 16];
    unhashed.extend_from_slice(&k.fingerprint[12..]);
    let mut body = hashed;
    body.extend_from_slice(&(unhashed.len() as u16).to_be_bytes());
    body.extend(unhashed);
    body.extend_from_slice(&left16.as_ref()[..2]);
    // An MPI has no leading zero bytes: one signature in 256 is a byte shorter.
    let first = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let written = &value[first..];
    let value_len = written.len();
    body.extend(mpi(written));
    // New-format packet, tag 2, a two-octet length (192 to 8383 bytes).
    let len = body.len() - 192;
    let mut packet = vec![0xc2, ((len >> 8) + 192) as u8, (len & 0xff) as u8];
    packet.extend(body);
    let crc = crc24(&packet).to_be_bytes();
    let encoded = base64_encode(&packet);
    let mut armored = String::from("-----BEGIN PGP SIGNATURE-----\n\n");
    for line in encoded.as_bytes().chunks(64) {
        armored.push_str(std::str::from_utf8(line).unwrap_or_default());
        armored.push('\n');
    }
    armored.push('=');
    armored.push_str(&base64_encode(&crc[1..]));
    armored.push_str("\n-----END PGP SIGNATURE-----\n");
    Ok((armored.into_bytes(), value_len))
}

fn mpi(value: &[u8]) -> Vec<u8> {
    let lead = value.first().copied().unwrap_or(0);
    let bits = value.len() * 8 - lead.leading_zeros() as usize;
    let mut out = (bits as u16).to_be_bytes().to_vec();
    out.extend_from_slice(value);
    out
}

fn crc24(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0x00b7_04ce;
    for &b in bytes {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4cfb;
            }
        }
    }
    crc & 0x00ff_ffff
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_decode(text: &str) -> Vec<u8> {
    let value = |c: u8| ALPHABET.iter().position(|&a| a == c).map(|v| v as u32);
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in text
        .bytes()
        .filter(|&c| c != b'=' && !c.is_ascii_whitespace())
    {
        let Some(v) = value(c) else { continue };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

const NOW: i64 = 1_800_000_000;

#[test]
fn a_test_signature_verifies_with_the_test_key_only() -> Result<(), String> {
    let verify = karst_dbupdate::signature::verify_detached;
    let key = test_key()?.key;
    let doc = b"<repomd/>\n";
    let signature = sign(doc)?;
    assert_eq!(verify(doc, &signature, &key, NOW, None), Ok(SIGNED_AT));
    // Amazon's key refuses it: the issuer fingerprint is the test key's.
    let amazon = karst_osv::amazon::pgp::AL2023_KEY;
    assert!(verify(doc, &signature, &amazon, NOW, None).is_err());
    assert!(verify(b"<repomd />\n", &signature, &key, NOW, None).is_err());
    Ok(())
}

/// One signature in 256 has a leading zero byte, which its MPI drops: it must still verify.
#[test]
fn a_signature_with_a_leading_zero_byte_verifies() -> Result<(), String> {
    let k = test_key()?;
    let modulus_len = k.pair.public().modulus_len();
    let (doc, armored) = (0u32..4096)
        .find_map(|n| {
            let doc = format!("<repomd>{n}</repomd>\n").into_bytes();
            let (armored, value_len) = sign_at(&doc, SIGNED_AT).ok()?;
            (value_len < modulus_len).then_some((doc, armored))
        })
        .ok_or("no short signature in 4096 tries")?;
    assert_eq!(
        karst_dbupdate::signature::verify_detached(&doc, &armored, &k.key, NOW, None),
        Ok(SIGNED_AT)
    );
    Ok(())
}
