//! Image digests as registries write them: `sha256:` and 64 lowercase hexadecimal digits.

use karst_base::Sha256Digest;

/// `sha256:<hex>`, as registries write digests.
pub fn digest_text(digest: &Sha256Digest) -> String {
    format!("sha256:{}", digest.hex())
}

/// A `sha256:` digest of 64 lowercase hexadecimal digits; `None` for anything else.
pub fn parse_digest(text: &str) -> Option<Sha256Digest> {
    let hex = text.strip_prefix("sha256:")?;
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        let pair = hex.get(2 * i..2 * i + 2)?;
        if !pair
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(Sha256Digest::new(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn digests_parse_strictly() {
        match parse_digest(D) {
            Some(d) => assert_eq!(digest_text(&d), D),
            None => unreachable!("a valid digest did not parse"),
        }
        for bad in [
            "sha256:0123",
            "sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(parse_digest(bad).is_none(), "{bad}");
        }
    }
}
