//! Amazon Linux 2023's repository signature: a detached OpenPGP signature of `repomd.xml`
//! (`repodata/repomd.xml.asc`), checked against Amazon's key, pinned here.
//!
//! **What is parsed** is exactly what Amazon publishes, and nothing else is accepted: an
//! ASCII-armored v4 signature packet (RFC 9580 §5.2.3), of a binary document (type `0x00`), by
//! an RSA key (algorithm 1), over SHA-256 (algorithm 8), whose hashed area names the pinned
//! key's fingerprint (subpacket 33) and a creation time (subpacket 2). Any other version,
//! type, algorithm, a second packet, an unknown critical subpacket or a malformed length is
//! refused. Every length is checked against the bytes present, and the armor is capped
//! ([`MAX_SIGNATURE_BYTES`]).
//!
//! **What is checked** is RSASSA-PKCS1-v1_5 with SHA-256 over the document followed by the
//! signature's hashed part and its v4 trailer ([`Signature::message`]). This crate is offline
//! and has no RSA: the check itself is karst-dbupdate's, with `ring`.
//!
//! **The key.** [`AL2023_KEY`] is "Amazon Linux <amazon-linux@amazon.com>", RSA 4096, created
//! 2022-12-08, fingerprint `B21C 50FA 44A9 9720 EAA7 2F7F E951 904A D832 C631`. Taken from
//! `/etc/pki/rpm-gpg/RPM-GPG-KEY-amazon-linux-2023` in the `public.ecr.aws/amazonlinux/
//! amazonlinux:2023` image (amd64 layer `sha256:48c7a3aa…`, 2026-11-17); the same fingerprint
//! is given by the DISA STIG for AL2023 (SV-273995), ComplianceAsCode's AL2023 product, the
//! rpm-software-management `distribution-gpg-keys` collection and AWS's Bottlerocket. A test
//! in karst-dbupdate recomputes the v4 fingerprint from the constants below.

use karst_base::encoding::base64_decode;

/// The longest armored signature read. Observed: 863 bytes (a 4096-bit RSA signature).
pub const MAX_SIGNATURE_BYTES: u64 = 8 * 1024;

/// An RSA public key, as RFC 9580 writes one: big-endian modulus and exponent, no leading
/// zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaKey {
    /// The v4 fingerprint, upper-case hex: what a signature's issuer subpacket must name.
    pub fingerprint: &'static str,
    /// The key packet's creation time (seconds since the epoch), part of the fingerprint.
    pub created: u32,
    pub modulus_hex: &'static str,
    pub exponent: &'static [u8],
}

/// The modulus, in 64-character lines for review.
const AL2023_MODULUS_HEX: &str = concat!(
    "d1d0d4fb639107002a0050411d4f727be36bbccd77eda6387787004c6020bd77",
    "956d4c327630b8c1417963966f5bcab77468b11a6bdd33bab86f9f0b85250952",
    "7551d7b19120c8921a38d4f0eb8955527c109a05748936ac552c4ad229cb3832",
    "312daf7691279b6868fa18ec860cc811b6edf47694e0ac5a2c3882d7bbdb6b2f",
    "514de9ccd2b9dabc7dbb2897a931dd0ec192762cd05d3b69ffb57fb2d5286300",
    "da8e13b938ecf22e073c2849ed1be37dfcdbd8db4fde57ea8781f0ccd81cda74",
    "46edfb6ad40f4c6dfa72a2e8979538deae2eba4e9911a7b32f8a79c1ccfce713",
    "a2f12bf56aa4ae480c48ded4b4520364b3ed8c70e7bdf5ffb70cd9a56d9ccf7d",
    "8bdf26d84f7769aabd46a8876b646b31a9adfd0cf4b0c48c057bb3b4627c7299",
    "946cc96ae2c21f20c9d4f9b80da8198456226516901ddf86299f70c8c5d14e00",
    "bd87af59407370ceffd3acaf166adf8e9f9668e8430f51fd88a0cb6afdab058d",
    "14da0c20bd3d5509bd8c093ce3c73b101ea7cab144441cc856d7fc8b76ee3a72",
    "cd036363df2441e099888861abf652a9a684b07d77744941574050e044253a73",
    "ccb933af00333bdf7ac94c672523618307464d7a7227f07c339709125ffa280f",
    "79d24b18f2acbb6518218ad5bc02312b51fa0dbee6d808b05f4f1186977aa47c",
    "c82ebdc8364a20c58d6ff08048b76ab548330ea797b8552d480dc602e3e208e9",
);

/// Amazon Linux 2023's repository key (module docs).
pub const AL2023_KEY: RsaKey = RsaKey {
    fingerprint: "B21C50FA44A99720EAA72F7FE951904AD832C631",
    created: 1_670_516_089,
    modulus_hex: AL2023_MODULUS_HEX,
    exponent: &[0x01, 0x00, 0x01],
};

impl RsaKey {
    /// The modulus as bytes, or `None` if the hex is malformed (a test checks it isn't).
    pub fn modulus(&self) -> Option<Vec<u8>> {
        hex_bytes(self.modulus_hex)
    }
}

/// A parsed signature, ready for an RSA check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The signature packet's hashed part (version through the hashed subpackets) and the v4
    /// trailer: what follows the document in the signed message.
    suffix: Vec<u8>,
    /// The first two bytes of the digest, as the packet gives them: a quick check only.
    pub left16: [u8; 2],
    /// The RSA signature value, big-endian, as the packet gives it: an MPI has no leading
    /// zero bytes, so it may be shorter than the modulus ([`Self::padded_value`]).
    pub value: Vec<u8>,
    /// The creation time, seconds since the epoch.
    pub created: u32,
    /// How long after `created` the signature expires (subpacket 3); `None` when it doesn't.
    pub expires_after: Option<u32>,
}

impl Signature {
    /// The value left-padded with zeros to `len` bytes (the modulus's length), as RSA
    /// verification needs it: one signature in 256 starts with a zero byte, which the MPI
    /// drops. `None` when the value is longer than `len`.
    pub fn padded_value(&self, len: usize) -> Option<Vec<u8>> {
        let pad = len.checked_sub(self.value.len())?;
        let mut out = vec![0; pad];
        out.extend_from_slice(&self.value);
        Some(out)
    }

    /// Whether the signature has expired at `now` (seconds since the epoch).
    pub fn expired_at(&self, now: i64) -> bool {
        self.expires_after
            .is_some_and(|after| now >= i64::from(self.created) + i64::from(after))
    }

    /// What was signed: the document, then the hashed part and trailer.
    pub fn message(&self, document: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(document.len().saturating_add(self.suffix.len()));
        message.extend_from_slice(document);
        message.extend_from_slice(&self.suffix);
        message
    }
}

/// Parses an armored detached signature made by `key`, refusing anything else (module docs).
pub fn parse_signature(armored: &[u8], key: &RsaKey) -> Result<Signature, &'static str> {
    if armored.len() as u64 > MAX_SIGNATURE_BYTES {
        return Err("the signature is larger than Karst reads");
    }
    let packet = dearmor(armored)?;
    let mut c = Reader::new(&packet);
    let body = c.packet(2)?;
    if !c.at_end() {
        return Err("the signature holds more than one packet");
    }
    let mut b = Reader::new(body);
    let start = b.pos;
    if b.u8()? != 4 {
        return Err("not a version 4 signature");
    }
    if b.u8()? != 0x00 {
        return Err("not a signature of a binary document");
    }
    if b.u8()? != 1 {
        return Err("not an RSA signature");
    }
    if b.u8()? != 8 {
        return Err("not a SHA-256 signature");
    }
    let hashed_len = usize::from(b.u16()?);
    let hashed = b.take(hashed_len)?;
    let hashed_end = b.pos;
    let hashed = hashed_subpackets(hashed)?;
    if hashed.fingerprint.as_deref() != Some(key.fingerprint) {
        return Err("the signature doesn't name Karst's pinned key");
    }
    let created = hashed.created.ok_or("the signature has no creation time")?;
    if created < key.created {
        return Err("the signature is older than the key");
    }
    let unhashed_len = usize::from(b.u16()?);
    unhashed_subpackets(b.take(unhashed_len)?)?;
    let left = b.take(2)?;
    let left16 = [
        left.first().copied().unwrap_or(0),
        left.get(1).copied().unwrap_or(0),
    ];
    let value = b.mpi()?.to_vec();
    if !b.at_end() {
        return Err("the signature packet has bytes after its value");
    }
    let hashed_part = body
        .get(start..hashed_end)
        .ok_or("a malformed signature packet")?;
    let mut suffix = Vec::with_capacity(hashed_part.len() + 6);
    suffix.extend_from_slice(hashed_part);
    suffix.extend_from_slice(&[0x04, 0xff]);
    let len = u32::try_from(hashed_part.len()).map_err(|_| "a malformed signature packet")?;
    suffix.extend_from_slice(&len.to_be_bytes());
    Ok(Signature {
        suffix,
        left16,
        value,
        created,
        // Zero means "never", as RFC 9580 §5.2.3.18 says.
        expires_after: hashed.expires_after.filter(|&after| after != 0),
    })
}

/// What the hashed area says.
#[derive(Debug, Default)]
struct Hashed {
    fingerprint: Option<String>,
    created: Option<u32>,
    expires_after: Option<u32>,
}

/// The hashed area's issuer fingerprint (upper-case hex), creation time and expiration. An
/// unknown subpacket marked critical is refused, as RFC 9580 §5.2.3.7 requires.
fn hashed_subpackets(mut area: &[u8]) -> Result<Hashed, &'static str> {
    let mut out = Hashed::default();
    while !area.is_empty() {
        let (kind, data, rest) = subpacket(area)?;
        area = rest;
        let critical = kind & 0x80 != 0;
        match kind & 0x7f {
            2 => {
                let bytes: [u8; 4] = data.try_into().map_err(|_| "a malformed creation time")?;
                out.created = Some(u32::from_be_bytes(bytes));
            }
            3 => {
                let bytes: [u8; 4] = data.try_into().map_err(|_| "a malformed expiration")?;
                out.expires_after = Some(u32::from_be_bytes(bytes));
            }
            33 => {
                // Version 4, then 20 bytes.
                let (&version, rest) = data.split_first().ok_or("a malformed issuer")?;
                if version != 4 || rest.len() != 20 {
                    return Err("a malformed issuer fingerprint");
                }
                out.fingerprint = Some(rest.iter().map(|b| format!("{b:02X}")).collect());
            }
            16 => {}
            _ if critical => return Err("an unknown critical subpacket"),
            _ => {}
        }
    }
    Ok(out)
}

/// The unhashed area: only parsed, so its lengths are checked; nothing in it is trusted.
fn unhashed_subpackets(mut area: &[u8]) -> Result<(), &'static str> {
    while !area.is_empty() {
        let (_, _, rest) = subpacket(area)?;
        area = rest;
    }
    Ok(())
}

/// One subpacket: its type, data, and what follows.
fn subpacket(area: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let mut r = Reader::new(area);
    let first = r.u8()?;
    let len = match first {
        0..=191 => usize::from(first),
        192..=254 => {
            let second = r.u8()?;
            ((usize::from(first) - 192) << 8) + usize::from(second) + 192
        }
        255 => usize::try_from(r.u32()?).map_err(|_| "a malformed subpacket")?,
    };
    if len == 0 {
        return Err("an empty subpacket");
    }
    let kind = r.u8()?;
    let data = r.take(len - 1)?;
    Ok((kind, data, area.get(r.pos..).unwrap_or_default()))
}

/// Strips the armor and decodes the base64 body, checking the CRC-24 when present.
fn dearmor(armored: &[u8]) -> Result<Vec<u8>, &'static str> {
    let text = std::str::from_utf8(armored).map_err(|_| "the signature isn't text")?;
    // Trailing whitespace on any line is ignored, and a whitespace-only line is blank, as RFC
    // 9580 §6.2 asks of parsers.
    let mut lines = text.lines().map(str::trim_end);
    if lines.by_ref().find(|l| !l.trim().is_empty()) != Some("-----BEGIN PGP SIGNATURE-----") {
        return Err("not an armored PGP signature");
    }
    // Armor headers, up to an empty line.
    for line in lines.by_ref() {
        if line.is_empty() {
            break;
        }
        if !line.contains(':') {
            return Err("a malformed armor header");
        }
    }
    let mut body = String::new();
    let mut crc = None;
    let mut ended = false;
    for line in lines.by_ref() {
        if line == "-----END PGP SIGNATURE-----" {
            ended = true;
            break;
        }
        if let Some(sum) = line.strip_prefix('=') {
            crc = Some(sum.to_owned());
            continue;
        }
        if crc.is_some() {
            return Err("armor after its checksum");
        }
        body.push_str(line);
    }
    if !ended || lines.any(|l| !l.trim().is_empty()) {
        return Err("a malformed armor ending");
    }
    let bytes = base64_decode(&body).ok_or("the signature isn't valid base64")?;
    if let Some(sum) = crc {
        let expected = base64_decode(&sum).ok_or("a malformed armor checksum")?;
        if expected.as_slice() != crc24(&bytes).to_be_bytes().get(1..).unwrap_or_default() {
            return Err("the armor checksum doesn't match");
        }
    }
    Ok(bytes)
}

/// OpenPGP's CRC-24 (RFC 9580 §6.1).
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

/// Hex to bytes.
fn hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| {
            let s = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

/// A bounds-checked reader over packet bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("a malformed length")?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or("a length past the end of the data")?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?.first().copied().unwrap_or(0))
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
        ]))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| "a malformed length")?;
        Ok(u32::from_be_bytes(b))
    }

    /// One packet of `tag`, old or new format (RFC 9580 §4.2): its body. Partial lengths and
    /// indeterminate lengths are refused.
    fn packet(&mut self, tag: u8) -> Result<&'a [u8], &'static str> {
        let ctb = self.u8()?;
        if ctb & 0x80 == 0 {
            return Err("not an OpenPGP packet");
        }
        let (found, len) = if ctb & 0x40 != 0 {
            let first = self.u8()?;
            let len = match first {
                0..=191 => usize::from(first),
                192..=223 => ((usize::from(first) - 192) << 8) + usize::from(self.u8()?) + 192,
                255 => usize::try_from(self.u32()?).map_err(|_| "a malformed length")?,
                _ => return Err("a partial-length packet"),
            };
            (ctb & 0x3f, len)
        } else {
            let len = match ctb & 0x03 {
                0 => usize::from(self.u8()?),
                1 => usize::from(self.u16()?),
                2 => usize::try_from(self.u32()?).map_err(|_| "a malformed length")?,
                _ => return Err("an indeterminate-length packet"),
            };
            ((ctb >> 2) & 0x0f, len)
        };
        if found != tag {
            return Err("not a signature packet");
        }
        self.take(len)
    }

    /// A multiprecision integer: a bit count, then that many bits, big-endian.
    fn mpi(&mut self) -> Result<&'a [u8], &'static str> {
        let bits = usize::from(self.u16()?);
        let value = self.take(bits.div_ceil(8))?;
        if value.first() == Some(&0) {
            return Err("a malformed signature value");
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    const REPOMD: &[u8] = include_bytes!("../../tests/fixtures/amazon/al2023-core-repomd.xml");
    const ASC: &[u8] = include_bytes!("../../tests/fixtures/amazon/al2023-core-repomd.xml.asc");

    #[test]
    fn amazons_signature_parses_and_its_digest_prefix_matches() -> Result<(), &'static str> {
        let sig = parse_signature(ASC, &AL2023_KEY)?;
        assert_eq!(sig.value.len(), 512, "a 4096-bit RSA signature");
        // The packet's quick check: the digest of what was signed starts with left16. Only
        // the right message gives it, so this checks the message construction offline.
        let digest = Sha256::digest(sig.message(REPOMD));
        assert_eq!(digest.get(..2), Some(&sig.left16[..]));
        // Any change to the document changes the digest.
        let mut tampered = REPOMD.to_vec();
        if let Some(b) = tampered.get_mut(10) {
            *b ^= 1;
        }
        assert_ne!(
            Sha256::digest(sig.message(&tampered)).get(..2),
            Some(&sig.left16[..])
        );
        Ok(())
    }

    #[test]
    fn the_pinned_modulus_is_4096_bits_of_hex() {
        let n = AL2023_KEY.modulus().unwrap_or_default();
        assert_eq!(n.len(), 512);
        assert!(n.first().is_some_and(|&b| b & 0x80 != 0));
    }

    #[test]
    fn another_key_or_shape_is_refused() {
        let other = RsaKey {
            fingerprint: "0000000000000000000000000000000000000000",
            ..AL2023_KEY
        };
        assert_eq!(
            parse_signature(ASC, &other),
            Err("the signature doesn't name Karst's pinned key")
        );
        let text = std::str::from_utf8(ASC).unwrap_or_default();
        for bad in [
            String::new(),
            "-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----\n".to_owned(),
            text.replace("-----END PGP SIGNATURE-----", ""),
            // A flipped base64 character: the CRC (or the packet) no longer checks.
            text.replacen("iQIz", "iQI0", 1),
            text.replace('=', "#"),
            format!("{text}trailing"),
        ] {
            assert!(
                parse_signature(bad.as_bytes(), &AL2023_KEY).is_err(),
                "{bad:.60}"
            );
        }
        assert!(parse_signature(&vec![b'A'; 9000], &AL2023_KEY).is_err());
    }

    #[test]
    fn an_expiring_signature_expires_and_zero_means_never() -> Result<(), &'static str> {
        let mut sig = parse_signature(ASC, &AL2023_KEY)?;
        assert_eq!(sig.expires_after, None);
        assert!(!sig.expired_at(i64::MAX));
        sig.expires_after = Some(60);
        let created = i64::from(sig.created);
        assert!(!sig.expired_at(created + 59));
        assert!(sig.expired_at(created + 60));
        Ok(())
    }

    #[test]
    fn a_signature_older_than_the_key_is_refused() {
        let later = RsaKey {
            created: u32::MAX,
            ..AL2023_KEY
        };
        assert_eq!(
            parse_signature(ASC, &later),
            Err("the signature is older than the key")
        );
    }

    #[test]
    fn crc24_follows_its_rfc() {
        // The CRC of nothing is the initial value.
        assert_eq!(crc24(b""), 0x00b7_04ce);
    }

    #[test]
    fn armor_whitespace_is_tolerated_as_rfc_9580_asks() -> Result<(), &'static str> {
        let text = std::str::from_utf8(ASC).map_err(|_| "fixture")?;
        let spaced: String = text
            .lines()
            .map(|l| {
                if l.is_empty() {
                    "  \r\n".to_owned()
                } else {
                    format!("{l} \r\n")
                }
            })
            .collect();
        let sig = parse_signature(spaced.as_bytes(), &AL2023_KEY)?;
        assert_eq!(sig, parse_signature(ASC, &AL2023_KEY)?);
        Ok(())
    }

    #[test]
    fn a_short_value_pads_to_the_modulus_and_a_long_one_is_refused() -> Result<(), &'static str> {
        let mut sig = parse_signature(ASC, &AL2023_KEY)?;
        sig.value.remove(0);
        let padded = sig.padded_value(512).ok_or("not padded")?;
        assert_eq!(padded.first(), Some(&0));
        assert_eq!(padded.len(), 512);
        assert_eq!(sig.padded_value(510), None);
        Ok(())
    }

    #[test]
    fn hostile_packets_are_refused_without_panicking() {
        for body in [
            &[][..],
            &[0x88][..],
            &[0xc2, 0xff][..],
            &[0xc2, 0x05, 4, 0, 1, 8][..],
            &[0x88, 0x10, 4, 0, 1, 8, 0xff, 0xff][..],
            &[0xc2, 0xe1, 0x00][..],
            &[0x8b][..],
        ] {
            let mut r = Reader::new(body);
            let parsed = r.packet(2).map(|b| {
                let mut s = Reader::new(b);
                (s.u8(), s.u16())
            });
            // Whatever it says, it says it without panicking.
            let _ = parsed;
        }
        assert!(subpacket(&[0]).is_err());
        assert!(subpacket(&[255, 0xff, 0xff, 0xff, 0xff, 2]).is_err());
        assert!(hashed_subpackets(&[2, 0x80 | 99, 0]).is_err());
        assert!(hashed_subpackets(&[2, 99, 0]).is_ok());
    }
}
