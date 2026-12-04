//! Which repositories hold a release's advisories, and their small metadata files: the mirror
//! list, `repomd.xml` and AL2's extras catalog, each parsed defensively.
//!
//! The chain, all on [`AMAZON_HOST`] over HTTPS:
//!
//! ```text
//! <repo>/mirror.list                 one line: the repository's current URL
//! <mirror>/repodata/repomd.xml       revision; updateinfo's location, size and SHA-256s
//! <mirror>/repodata/updateinfo.xml.gz
//! ```
//!
//! Every URL Karst requests is built here from constants and checked pieces: a mirror must be
//! under its repository's own path on [`AMAZON_HOST`], and `updateinfo`'s location a plain
//! file name under `repodata/`. Nothing a response says can send a request anywhere else.

use serde::Deserialize;

use super::xml::{Event, Limits, Reader};
use crate::record::Capped;
use crate::target::{AMAZON_HOST, Target};

/// The AL2 extras catalog: every topic `amazon-linux-extras` offers.
pub const EXTRAS_CATALOG_URL: &str = "https://cdn.amazonlinux.com/2/extras-catalog.json";

/// Topics read from the extras catalog: 73 on 2026-11-17. More fails the update: a topic left
/// out would be advisories silently missing.
pub const MAX_EXTRAS_TOPICS: usize = 128;
/// A topic name, in bytes. Observed: 23 (`lamp-mariadb10.2-php7.2`).
pub const MAX_TOPIC_BYTES: usize = 64;
/// A mirror URL, in bytes. Observed: 130.
pub const MAX_MIRROR_URL_BYTES: usize = 512;

/// One repository whose `updateinfo.xml` holds advisories for a release.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Repo {
    /// What the manifest calls it: `core`, `extras/kernel-5.10`, `kernel-livepatch`.
    pub name: String,
    /// Its x86_64 mirror list. x86_64 only: each repository's `updateinfo.xml` lists every
    /// architecture's packages.
    pub mirror_list: String,
    /// The path every mirror it names must be under (`/2/core/`).
    mirror_path: String,
    /// Whether its `repomd.xml` must list `updateinfo`: AL2 core, AL2023 core and kernel
    /// live patches always have advisories, so one without is broken metadata, never "no
    /// advisories". An extras topic may have none (14 of 73 on 2026-11-17).
    pub updateinfo_required: bool,
    /// Whether its `repomd.xml` has a detached signature (`repodata/repomd.xml.asc`) that must
    /// verify with Amazon Linux 2023's key ([`super::pgp`]): every repository under
    /// `/al2023/` (core and kernel-livepatch both publish one, by that key, 2026-11-17). AL2
    /// publishes none.
    pub signed: bool,
}

impl Repo {
    fn new(name: &str, path: &str, mirror_list: &str) -> Self {
        Self {
            name: name.to_owned(),
            mirror_list: format!("https://{AMAZON_HOST}{path}{mirror_list}"),
            mirror_path: path.to_owned(),
            updateinfo_required: true,
            // Every AL2023 repository must be signed: decided by the path, so a repository
            // added later can't skip the check by default.
            signed: path.starts_with("/al2023/"),
        }
    }

    /// The repositories of an Amazon Linux table that need no catalog: AL2's core, and
    /// AL2023's core and kernel live patches. AL2's extras come from [`Repo::al2_extras`].
    pub fn fixed(target: &Target) -> Vec<Self> {
        match target.release_id() {
            Some("2") => vec![Self::new("core", "/2/core/", "latest/x86_64/mirror.list")],
            Some("2023") => vec![
                Self::new("core", "/al2023/core/", "mirrors/latest/x86_64/mirror.list"),
                Self::new(
                    "kernel-livepatch",
                    "/al2023/kernel-livepatch/",
                    "mirrors/latest/x86_64/mirror.list",
                ),
            ],
            _ => Vec::new(),
        }
    }

    /// Whether the table's repositories include AL2's extras topics.
    pub fn has_extras(target: &Target) -> bool {
        target.fix_only() && target.release_id() == Some("2")
    }

    /// An AL2 extras topic's repository. `topic` is one [`parse_extras_catalog`] returned.
    pub fn al2_extras(topic: &str) -> Self {
        Self {
            updateinfo_required: false,
            ..Self::new(
                &format!("extras/{topic}"),
                &format!("/2/extras/{topic}/"),
                "latest/x86_64/mirror.list",
            )
        }
    }

    /// The mirror a mirror list names: its first non-blank line, which must be an HTTPS URL on
    /// [`AMAZON_HOST`] under this repository's path, of URL-safe characters with no `..`, no
    /// query and no fragment. Returned with a trailing `/`.
    pub fn mirror(&self, list: &[u8]) -> Result<String, String> {
        let text = std::str::from_utf8(list).map_err(|_| "the mirror list isn't UTF-8")?;
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or("the mirror list names no mirror")?;
        let prefix = format!("https://{AMAZON_HOST}{}", self.mirror_path);
        let Some(rest) = line.strip_prefix(&prefix) else {
            return Err(format!(
                "the mirror list names a mirror outside {prefix}: {}",
                clip(line)
            ));
        };
        let safe = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/');
        if line.len() > MAX_MIRROR_URL_BYTES
            || rest.is_empty()
            || !rest.bytes().all(safe)
            || rest.split('/').any(|s| s == "." || s == "..")
            || rest.contains("//")
        {
            return Err(format!(
                "the mirror list names a mirror Karst won't request: {}",
                clip(line)
            ));
        }
        let mut mirror = line.to_owned();
        if !mirror.ends_with('/') {
            mirror.push('/');
        }
        Ok(mirror)
    }
}

/// `repomd.xml`'s URL under a mirror from [`Repo::mirror`].
pub fn repomd_url(mirror: &str) -> String {
    format!("{mirror}repodata/repomd.xml")
}

/// Its detached signature's URL, for a [`Repo::signed`] repository.
pub fn repomd_signature_url(mirror: &str) -> String {
    format!("{mirror}repodata/repomd.xml.asc")
}

/// A response's text for an error message: escaped and short.
fn clip(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(160)
        .flat_map(char::escape_default)
        .collect();
    if text.chars().count() > 160 {
        out.push('…');
    }
    out
}

/// What `repomd.xml` says about a repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Repomd {
    pub revision: Option<String>,
    /// `None` when the repository lists no `updateinfo`: it has no advisories.
    pub updateinfo: Option<UpdateinfoEntry>,
}

/// The `<data type="updateinfo">` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateinfoEntry {
    /// `repodata/<file name>`, checked.
    pub href: String,
    /// SHA-256 of the file as served, and of its decompressed content, lowercase hex.
    pub sha256: String,
    pub open_sha256: String,
    pub size: Option<u64>,
    pub open_size: Option<u64>,
    pub timestamp: Option<String>,
}

impl UpdateinfoEntry {
    /// Its URL under a mirror from [`Repo::mirror`].
    pub fn url(&self, mirror: &str) -> String {
        format!("{mirror}{}", self.href)
    }
}

/// `repomd.xml`'s cap: observed 3.7 KiB.
pub const MAX_REPOMD_BYTES: u64 = 64 << 10;
/// The mirror list's cap: observed 130 bytes.
pub const MAX_MIRROR_LIST_BYTES: u64 = 4 << 10;
/// The extras catalog's cap: observed 3.1 MiB, nearly all of it a whitelist table Karst
/// skips.
pub const MAX_CATALOG_BYTES: u64 = 32 << 20;

/// What `repomd.xml` may hold: a few dozen elements, 3 deep.
const REPOMD_LIMITS: Limits = Limits {
    depth: 8,
    attributes: 8,
    name_bytes: 64,
    value_bytes: 1024,
    text_bytes: 1024,
    elements: 1024,
};

/// Parses `repomd.xml`. Its root must be `<repomd>`; an `updateinfo` entry must give a SHA-256
/// `checksum` and `open-checksum` (64 hex digits) and a location under `repodata/`. Two
/// `updateinfo` entries, or one with a checksum of another type, are refused.
pub fn parse_repomd(bytes: &[u8]) -> Result<Repomd, String> {
    let mut reader = Reader::new(bytes, REPOMD_LIMITS).map_err(|e| format!("repomd.xml: {e}"))?;
    let mut out = Repomd::default();
    let mut entry: Option<UpdateinfoEntry> = None;
    // Inside `<data type="updateinfo">`, and which of its children's text is being read.
    let mut in_updateinfo = false;
    let mut field: Option<(&str, String)> = None;
    let mut seen_root = false;
    while let Some(event) = reader
        .next_event()
        .map_err(|e| format!("repomd.xml: {e}"))?
    {
        let depth = reader.path().len();
        match event {
            Event::Start { name, attributes } => {
                let attr = |key: &str| {
                    attributes
                        .iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v.to_string())
                };
                match (depth, name) {
                    (1, "repomd") => seen_root = true,
                    (1, _) => {
                        return Err(format!("repomd.xml: the root is <{name}>, not <repomd>"));
                    }
                    (2, "revision") => field = Some(("revision", String::new())),
                    (2, "data") if attr("type").as_deref() == Some("updateinfo") => {
                        if out.updateinfo.is_some() || entry.is_some() {
                            return Err("repomd.xml lists updateinfo twice".to_owned());
                        }
                        in_updateinfo = true;
                        entry = Some(UpdateinfoEntry::default());
                    }
                    (3, "checksum" | "open-checksum") if in_updateinfo => {
                        if attr("type").as_deref() != Some("sha256") {
                            return Err(format!(
                                "repomd.xml: updateinfo's {name} isn't SHA-256 ({:?})",
                                attr("type").unwrap_or_default()
                            ));
                        }
                        field = Some((name, String::new()));
                    }
                    (3, "timestamp" | "size" | "open-size") if in_updateinfo => {
                        field = Some((name, String::new()));
                    }
                    (3, "location") if in_updateinfo => {
                        let href = attr("href").unwrap_or_default();
                        if let Some(e) = entry.as_mut() {
                            e.href = href;
                        }
                    }
                    _ => {}
                }
            }
            Event::Text(text) => {
                if let Some((_, value)) = field.as_mut() {
                    if value.len() + text.len() > REPOMD_LIMITS.text_bytes {
                        return Err("repomd.xml: a value longer than its cap".to_owned());
                    }
                    value.push_str(&text);
                }
            }
            Event::End { name } => {
                if let Some((which, value)) = field.take() {
                    let value = value.trim().to_owned();
                    match (which, entry.as_mut()) {
                        ("revision", _) => out.revision = Some(value),
                        ("checksum", Some(e)) => e.sha256 = value,
                        ("open-checksum", Some(e)) => e.open_sha256 = value,
                        ("timestamp", Some(e)) => e.timestamp = Some(value),
                        ("size", Some(e)) => e.size = Some(number(&value)?),
                        ("open-size", Some(e)) => e.open_size = Some(number(&value)?),
                        _ => {}
                    }
                }
                if name == "data" && in_updateinfo && depth == 1 {
                    in_updateinfo = false;
                    out.updateinfo = entry.take();
                }
            }
        }
    }
    if !seen_root {
        return Err("repomd.xml has no <repomd> root".to_owned());
    }
    if let Some(e) = &out.updateinfo {
        let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex(&e.sha256) || !hex(&e.open_sha256) {
            return Err(
                "repomd.xml: updateinfo's checksum or open-checksum isn't a SHA-256".to_owned(),
            );
        }
        let file = e.href.strip_prefix("repodata/").unwrap_or_default();
        let safe = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
        if file.is_empty() || file.len() > 255 || !file.bytes().all(safe) || file.starts_with('.') {
            return Err(format!(
                "repomd.xml: updateinfo's location isn't a file under repodata/: {}",
                clip(&e.href)
            ));
        }
    }
    if let Some(e) = out.updateinfo.as_mut() {
        e.sha256.make_ascii_lowercase();
        e.open_sha256.make_ascii_lowercase();
    }
    Ok(out)
}

fn number(text: &str) -> Result<u64, String> {
    if text.is_empty() || text.len() > 19 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "repomd.xml: a size that isn't a number: {}",
            clip(text)
        ));
    }
    text.parse()
        .map_err(|_| format!("repomd.xml: a size that isn't a number: {}", clip(text)))
}

#[derive(Debug, Deserialize)]
struct RawCatalog {
    topics: Capped<RawTopic, MAX_EXTRAS_TOPICS>,
}

/// One topic: its name. Everything else (`versions`, `inst`, `visible`, `deprecated-at`) is
/// skipped unread, as is the catalog's `whitelists` table.
#[derive(Debug, Deserialize)]
struct RawTopic {
    n: String,
}

/// The extras catalog's topic names, sorted and deduplicated. Each must be 1 to
/// [`MAX_TOPIC_BYTES`] bytes of `[A-Za-z0-9._+-]` not starting with `.`, since it becomes a URL
/// path segment. More than [`MAX_EXTRAS_TOPICS`] topics, or a topic name Karst won't put in a
/// URL, refuses the whole catalog: a topic left out would be advisories missed silently.
pub fn parse_extras_catalog(bytes: &[u8]) -> Result<Vec<String>, String> {
    crate::record::reset_items();
    let raw: RawCatalog = serde_json::from_slice(bytes).map_err(|e| {
        if e.to_string().contains(crate::record::CAP_MARKER) {
            format!("the extras catalog lists more than {MAX_EXTRAS_TOPICS} topics")
        } else {
            format!("the extras catalog isn't the JSON Karst reads: {e}")
        }
    })?;
    let mut topics = Vec::with_capacity(raw.topics.0.len());
    for topic in raw.topics.0 {
        let name = topic.n;
        let ok = !name.is_empty()
            && name.len() <= MAX_TOPIC_BYTES
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
        if !ok {
            return Err(format!(
                "the extras catalog names a topic Karst won't request: {}",
                clip(&name)
            ));
        }
        topics.push(name);
    }
    topics.sort();
    topics.dedup();
    Ok(topics)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str) -> Result<Target, String> {
        Target::parse(name)
    }

    #[test]
    fn each_release_has_its_repositories() -> Result<(), String> {
        let al2 = target("Amazon Linux:2")?;
        let names: Vec<String> = Repo::fixed(&al2)
            .into_iter()
            .map(|r| r.mirror_list)
            .collect();
        assert_eq!(
            names,
            ["https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list"]
        );
        assert!(Repo::has_extras(&al2));
        let al2023 = target("Amazon Linux:2023")?;
        let names: Vec<String> = Repo::fixed(&al2023)
            .into_iter()
            .map(|r| r.mirror_list)
            .collect();
        assert_eq!(
            names,
            [
                "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list",
                "https://cdn.amazonlinux.com/al2023/kernel-livepatch/mirrors/latest/x86_64/mirror.list"
            ]
        );
        assert!(!Repo::has_extras(&al2023));
        assert!(Repo::fixed(&al2023).iter().all(|r| r.updateinfo_required));
        assert!(!Repo::al2_extras("nano").updateinfo_required);
        assert_eq!(
            Repo::al2_extras("kernel-5.10").mirror_list,
            "https://cdn.amazonlinux.com/2/extras/kernel-5.10/latest/x86_64/mirror.list"
        );
        assert!(Repo::fixed(&target("Debian:12")?).is_empty());
        Ok(())
    }

    #[test]
    fn a_mirror_must_be_under_its_repository_on_the_cdn() -> Result<(), String> {
        let core = Repo::fixed(&target("Amazon Linux:2")?)
            .into_iter()
            .next()
            .ok_or("no core")?;
        // As served on 2026-11-17: no trailing newline, a trailing slash.
        let mirror = core.mirror(b"https://cdn.amazonlinux.com/2/core/2.0/x86_64/b74e59fb/")?;
        assert_eq!(
            mirror,
            "https://cdn.amazonlinux.com/2/core/2.0/x86_64/b74e59fb/"
        );
        assert_eq!(
            repomd_url(&mirror),
            "https://cdn.amazonlinux.com/2/core/2.0/x86_64/b74e59fb/repodata/repomd.xml"
        );
        // Blank lines, a missing slash and a second line.
        assert_eq!(
            core.mirror(b"\n https://cdn.amazonlinux.com/2/core/2.0/x86_64/ab\nhttps://x/\n")?,
            "https://cdn.amazonlinux.com/2/core/2.0/x86_64/ab/"
        );
        let cases: &[&[u8]] = &[
            b"",
            b"\n\n",
            b"http://cdn.amazonlinux.com/2/core/2.0/x86_64/ab/",
            b"https://amazonlinux.us-west-2.amazonaws.com/2/core/2.0/x86_64/ab/",
            b"https://cdn.amazonlinux.com/al2023/core/guids/ab/x86_64/",
            b"https://cdn.amazonlinux.com.evil.example/2/core/x/",
            b"https://cdn.amazonlinux.com/2/core/../../al2023/x/",
            b"https://cdn.amazonlinux.com/2/core/x//y/",
            b"https://cdn.amazonlinux.com/2/core/x?y=1",
            b"https://cdn.amazonlinux.com/2/core/x#y",
            b"https://cdn.amazonlinux.com/2/core/",
            b"https://user@cdn.amazonlinux.com/2/core/x/",
            b"https://cdn.amazonlinux.com:8443/2/core/x/",
            b"\xff",
        ];
        for bad in cases {
            assert!(
                core.mirror(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let long = format!("https://cdn.amazonlinux.com/2/core/{}/", "a".repeat(600));
        assert!(core.mirror(long.as_bytes()).is_err());
        Ok(())
    }

    const REPOMD: &str = r#"<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <revision>1794442927</revision>
  <data type="primary">
    <checksum type="sha256">1ebb427f335caec339fc2bd1a0dc740940347631b5cd958027255fbe70e1dfa1</checksum>
    <location href="repodata/primary.xml.gz" />
  </data>
  <data type="updateinfo">
    <checksum type="sha256">006BBC2DB5A92A2129691AC39ADBD1D2E6DB01A845BD3D05544ACBB4DDAF2685</checksum>
    <open-checksum type="sha256">7e78d15aecb691dc4f080fee37539280565bbb0521928c989cd9db8d570d7159</open-checksum>
    <location href="repodata/updateinfo.xml.gz" />
    <timestamp>1794442927</timestamp>
    <size>1665787</size>
    <open-size>15925774</open-size>
  </data>
</repomd>
"#;

    #[test]
    fn repomd_gives_updateinfos_location_sizes_and_checksums() -> Result<(), String> {
        let repomd = parse_repomd(REPOMD.as_bytes())?;
        assert_eq!(repomd.revision.as_deref(), Some("1794442927"));
        let entry = repomd.updateinfo.ok_or("no updateinfo")?;
        assert_eq!(entry.href, "repodata/updateinfo.xml.gz");
        assert_eq!(
            entry.sha256,
            "006bbc2db5a92a2129691ac39adbd1d2e6db01a845bd3d05544acbb4ddaf2685"
        );
        assert_eq!(entry.size, Some(1_665_787));
        assert_eq!(entry.open_size, Some(15_925_774));
        assert_eq!(entry.timestamp.as_deref(), Some("1794442927"));
        assert_eq!(
            entry.url("https://cdn.amazonlinux.com/2/core/m/"),
            "https://cdn.amazonlinux.com/2/core/m/repodata/updateinfo.xml.gz"
        );
        // A repository with no advisories lists no updateinfo.
        let none = parse_repomd(b"<repomd><revision>1</revision></repomd>")?;
        assert_eq!(none.updateinfo, None);
        Ok(())
    }

    #[test]
    fn a_repomd_karst_cant_trust_is_refused() {
        let swap = |from: &str, to: &str| REPOMD.replacen(from, to, 1);
        for (doc, why) in [
            (swap("<repomd ", "<other "), "root"),
            (
                swap(
                    r#"<checksum type="sha256">006"#,
                    r#"<checksum type="sha1">006"#,
                ),
                "isn't SHA-256",
            ),
            (swap("006BBC", "006BB"), "isn't a SHA-256"),
            (
                swap("repodata/updateinfo.xml.gz", "../../evil/updateinfo.xml.gz"),
                "location",
            ),
            (
                swap(
                    "repodata/updateinfo.xml.gz",
                    "https://evil.example/u.xml.gz",
                ),
                "location",
            ),
            (
                swap("repodata/updateinfo.xml.gz", "repodata/a/b.gz"),
                "location",
            ),
            (swap("<size>1665787", "<size>-1"), "isn't a number"),
            (
                REPOMD.replace(
                    "</repomd>",
                    r#"<data type="updateinfo"><location href="repodata/x.gz"/></data></repomd>"#,
                ),
                "twice",
            ),
            (REPOMD.replace("</repomd>", ""), "truncated"),
            (format!("<!DOCTYPE x>{REPOMD}"), "DTD"),
        ] {
            let error = parse_repomd(doc.as_bytes()).err().unwrap_or_default();
            assert!(error.contains(why), "{why}: {error}");
        }
    }

    #[test]
    fn the_extras_catalog_gives_its_topics_within_the_cap() -> Result<(), String> {
        // The catalog's shape on 2026-11-17, trimmed: a large whitelist table, and topics.
        let catalog = r#"{"motd": "", "status": "ok", "version": 1,
            "whitelists": [[0, 1, 2], [3, 4]],
            "topics": [
              {"n": "kernel-5.10", "inst": ["kernel"], "versions": ["stable"]},
              {"n": "ansible2", "inst": ["ansible"], "versions": ["2.4.2", "stable"],
               "deprecated-at": "2023-09-30"},
              {"n": "lamp-mariadb10.2-php7.2", "visible": ["stable"]},
              {"n": "ansible2"}
            ]}"#;
        assert_eq!(
            parse_extras_catalog(catalog.as_bytes())?,
            ["ansible2", "kernel-5.10", "lamp-mariadb10.2-php7.2"]
        );
        let many = |n: usize| {
            let topics: Vec<String> = (0..n).map(|i| format!("{{\"n\": \"t{i}\"}}")).collect();
            format!("{{\"topics\": [{}]}}", topics.join(","))
        };
        assert_eq!(
            parse_extras_catalog(many(MAX_EXTRAS_TOPICS).as_bytes())?.len(),
            MAX_EXTRAS_TOPICS
        );
        let over = parse_extras_catalog(many(MAX_EXTRAS_TOPICS + 1).as_bytes());
        assert!(
            over.as_ref().is_err_and(|e| e.contains("more than 128")),
            "{over:?}"
        );
        for bad in [
            r#"{"topics": [{"n": "../core"}]}"#,
            r#"{"topics": [{"n": "a/b"}]}"#,
            r#"{"topics": [{"n": ""}]}"#,
            r#"{"topics": [{"n": ".hidden"}]}"#,
            r#"{"topics": [{"n": "a b"}]}"#,
            r#"{"topics": [{"versions": []}]}"#,
            r#"{"topics": {}}"#,
            r#"{"no topics": []}"#,
            "not json",
        ] {
            assert!(parse_extras_catalog(bad.as_bytes()).is_err(), "{bad}");
        }
        let long = format!(r#"{{"topics": [{{"n": "{}"}}]}}"#, "a".repeat(65));
        assert!(parse_extras_catalog(long.as_bytes()).is_err());
        Ok(())
    }
}
