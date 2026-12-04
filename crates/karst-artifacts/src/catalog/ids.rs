//! Package IDs and ecosystems.

use std::fmt::Write as _;

use karst_base::artifact::{MAX_PACKAGE_ID_BYTES, MAX_PURL_BYTES};
use karst_base::package::Ecosystem;

/// The prefix of an ID Karst makes when Syft gives no valid purl.
pub const FALLBACK_PREFIX: &str = "karst:pkg:";

/// Whether `purl` is used as the package's ID: it starts with `pkg:`, is printable ASCII
/// without spaces, and is within the purl cap. Nothing more of the purl grammar is checked.
pub fn valid_purl(purl: &str) -> bool {
    purl.starts_with("pkg:")
        && purl.len() <= MAX_PURL_BYTES
        && purl.bytes().all(|b| b.is_ascii_graphic())
}

/// The package's ID: its purl when valid, else `karst:pkg:<type>/<name>@<version>` with every
/// byte outside `[A-Za-z0-9._~-]` percent-encoded. `None` when that is longer than the ID cap.
pub fn package_id(purl: Option<&str>, kind: &str, name: &str, version: &str) -> Option<String> {
    if let Some(purl) = purl.filter(|p| valid_purl(p)) {
        return Some(purl.to_owned());
    }
    let mut id = String::from(FALLBACK_PREFIX);
    encode(&mut id, kind);
    id.push('/');
    encode(&mut id, name);
    id.push('@');
    encode(&mut id, version);
    (id.len() <= MAX_PACKAGE_ID_BYTES).then_some(id)
}

fn encode(out: &mut String, text: &str) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// The ecosystem of a Syft package type. Types Karst names map to their ecosystem; any other
/// is `Other` by its Syft name, and an empty type is `Other("unknown")`.
pub fn ecosystem(kind: &str) -> Ecosystem {
    match kind {
        "python" => Ecosystem::PyPI,
        "java-archive" => Ecosystem::Maven,
        "go-module" => Ecosystem::Go,
        "rust-crate" => Ecosystem::Crates,
        "gem" => Ecosystem::RubyGems,
        "php-composer" => Ecosystem::Packagist,
        "dotnet" => Ecosystem::NuGet,
        "" => Ecosystem::Other("unknown".to_owned()),
        // `deb`, `apk`, `rpm`, `alpm`, `npm`, `conda` and `binary` are already Karst's names.
        other => Ecosystem::parse(other),
    }
}
