//! `updateinfo.xml`: a repository's advisories, read with the bounded XML reader
//! ([`super::xml`]) into [`Alas`] records.
//!
//! The schema, as Amazon publishes it (checked on AL2 and AL2023 core and all 59 AL2 extras
//! topics with advisories, 2026-11-17):
//!
//! ```text
//! <updates>
//!   <update type="security" ...>
//!     <id>ALAS2-2018-939</id>   <title>...</title>   <severity>critical</severity>
//!     <issued date="2018-01-11 21:05:00"/>   <updated date="2018-01-16 01:28:00"/>
//!     <description>...</description>
//!     <references><reference type="cve" id="CVE-2017-5715" href=... title=.../></references>
//!     <pkglist><collection short=...><name>...</name>
//!       <package name="kernel" epoch="0" version="4.9.76" release="38.79.amzn2" arch="x86_64">
//!         <filename>...</filename></package>
//!     </collection></pkglist>
//!   </update>
//! </updates>
//! ```
//!
//! Only `type="security"` updates are advisories; others are counted by type and skipped. A
//! security update Karst can't use is counted with its reason, never dropped silently. Each
//! field, absent or bad:
//! - `<id>`: required (unparsed);
//! - `<updated>` / `<issued>`: one is required (unparsed without), and one present but not a
//!   valid time is unparsed: a malformed `updated` never falls back to `issued`;
//! - `<pkglist>`: at least one `<package>` is required (unparsed without: an advisory that
//!   fixes nothing is incomplete, and would otherwise match nothing silently); each package
//!   needs its name, epoch, version and release, an EVR the rpm comparator parses, and the
//!   caps;
//! - CVE references: optional. An advisory with none is still usable by its ALAS ID, and a
//!   CVE query simply doesn't find it; an empty or overlong CVE ID is unparsed;
//! - `<title>`, `<severity>`: optional display fields.
//!
//! Anything wrong with the document itself (malformed XML, a DTD, a cap on the document)
//! refuses the whole file.

use std::collections::{BTreeMap, HashSet};

use karst_version::Scheme;
use karst_vulndb::{
    Charge, MAX_ADVISORY_ID_BYTES, MAX_AFFECTED, MAX_ALIASES, MAX_NAME_BYTES, MAX_SUMMARY_BYTES,
    MAX_VERSION_BYTES, VulnDbError,
};

use super::xml::{Event, Limits, Reader};
use crate::record::truncate;

/// Updates in one `updateinfo.xml`: 2,563 in AL2 core on 2026-11-17. More refuses the file.
pub const MAX_UPDATES: usize = 100_000;
/// The longest severity kept, in bytes. Observed: 9 (`important`).
pub const MAX_SEVERITY_TEXT: usize = 32;
/// Distinct non-security update types counted by name; the rest are counted as `other`.
/// Observed: none (every update read on 2026-11-17 is `security`).
pub const MAX_SKIPPED_TYPES: usize = 16;

/// Counts `n` skipped updates of `kind` in `skipped`, which never holds more than
/// [`MAX_SKIPPED_TYPES`] names plus `other`.
pub fn count_skipped(skipped: &mut BTreeMap<String, u64>, kind: &str, n: u64) {
    let key = if skipped.contains_key(kind) || skipped.len() < MAX_SKIPPED_TYPES {
        kind
    } else {
        "other"
    };
    *skipped.entry(key.to_owned()).or_default() += n;
}

/// One security advisory, as `updateinfo.xml` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alas {
    /// `ALAS2-2018-939`, `ALAS2023-2023-001`, `ALAS2KERNEL-5.10-2022-001`.
    pub id: String,
    /// The title, cut to `MAX_SUMMARY_BYTES`.
    pub title: Option<String>,
    /// Lower case: AL2 writes `important`, AL2023 `Important`.
    pub severity: Option<String>,
    /// `updated`, else `issued`, as RFC 3339 UTC (`2018-01-16T01:28:00Z`). Amazon writes no
    /// zone; the times are read as UTC.
    pub modified: String,
    /// The CVEs it fixes, in document order, deduplicated.
    pub cves: Vec<String>,
    pub packages: Vec<AlasPackage>,
}

/// One fixed binary package. Architectures are merged (module docs of `convert`): a package
/// listed for several is one entry per distinct EVR.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlasPackage {
    pub name: String,
    /// `epoch:version-release`, the epoch always written (`0:4.9.76-38.79.amzn2`).
    pub evr: String,
}

/// One file's advisories.
#[derive(Debug, Default)]
pub struct Updateinfo {
    pub advisories: Vec<Alas>,
    /// Updates that aren't security advisories, by `type`.
    pub skipped: BTreeMap<String, u64>,
    /// Security updates Karst can't use: (ID or position, reason).
    pub unparsed: Vec<(String, &'static str)>,
    /// What `advisories` charged, given back when the caller releases it.
    pub charged: usize,
}

/// What one advisory costs beyond its strings: the struct, its vectors and their slack.
pub const ALAS_OVERHEAD: usize = 256;
/// What one package or CVE costs beyond its strings.
pub const ITEM_OVERHEAD: usize = 96;

const NO_ID: &str = "no usable ID";
const NO_DATE: &str = "no updated or issued date";
const BAD_DATE: &str = "an updated or issued date that isn't a valid time";
const BAD_PACKAGE: &str = "a package without its name, epoch, version and release";
const BAD_EPOCH: &str = "a package epoch that isn't a number";
const BAD_VERSION: &str = "a package version Karst's rpm comparator can't parse";
const TOO_LONG: &str = "a package name or version longer than Karst's cap";
const TOO_MANY: &str = "more packages or CVEs than Karst's cap";
const BAD_CVE: &str = "a CVE ID that is empty or too long";
const NO_PACKAGES: &str = "no package list (no <pkglist>, or no <package> in it)";

/// An update being read.
#[derive(Default)]
struct Pending {
    security: bool,
    kind: String,
    id: String,
    title: String,
    severity: String,
    issued: Option<String>,
    updated: Option<String>,
    cves: Vec<String>,
    /// For deduplication in linear time.
    cve_set: HashSet<String>,
    packages: HashSet<AlasPackage>,
    problem: Option<&'static str>,
}

impl Pending {
    fn flag(&mut self, why: &'static str) {
        self.problem.get_or_insert(why);
    }
}

/// Parses one `updateinfo.xml`, charging each advisory kept to `charge` as it is read.
/// `Err(Ok(why))` refuses the document; `Err(Err(_))` is the budget.
pub fn parse(bytes: &[u8], charge: &mut Charge) -> Result<Updateinfo, Result<String, VulnDbError>> {
    let refuse = |why: String| Err(Ok(why));
    let mut reader = match Reader::new(bytes, Limits::DEFAULT) {
        Ok(r) => r,
        Err(e) => return refuse(format!("updateinfo.xml: {e}")),
    };
    let mut out = Updateinfo::default();
    let mut updates = 0usize;
    let mut pending: Option<Pending> = None;
    // The leaf whose text is being collected: `id`, `title` or `severity`.
    let mut text_of: Option<&str> = None;
    let mut seen_root = false;
    loop {
        let event = match reader.next_event() {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(e) => return refuse(format!("updateinfo.xml: {e}")),
        };
        let path = reader.path();
        match event {
            Event::Start { name, attributes } => {
                let attr = |key: &str| {
                    attributes
                        .iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v.as_ref())
                };
                match path {
                    ["updates"] => seen_root = true,
                    [_] => {
                        return refuse(format!(
                            "updateinfo.xml: the root is <{name}>, not <updates>"
                        ));
                    }
                    ["updates", "update"] => {
                        updates += 1;
                        if updates > MAX_UPDATES {
                            return refuse(format!(
                                "updateinfo.xml: more than {MAX_UPDATES} updates"
                            ));
                        }
                        let kind = attr("type").unwrap_or_default();
                        pending = Some(Pending {
                            security: kind == "security",
                            kind: kind.chars().take(32).collect(),
                            ..Pending::default()
                        });
                    }
                    ["updates", "update", leaf @ ("id" | "title" | "severity")] => {
                        text_of = Some(*leaf);
                    }
                    ["updates", "update", which @ ("issued" | "updated")] => {
                        if let Some(p) = pending.as_mut()
                            && let Some(text) = attr("date")
                        {
                            // Present but not a time: unusable, never a silent fallback.
                            let Some(date) = rfc3339_utc(text) else {
                                p.flag(BAD_DATE);
                                continue;
                            };
                            if *which == "issued" {
                                p.issued = Some(date);
                            } else {
                                p.updated = Some(date);
                            }
                        }
                    }
                    ["updates", "update", "references", "reference"] => {
                        if let Some(p) = pending.as_mut().filter(|p| p.security)
                            && attr("type") == Some("cve")
                        {
                            let id = attr("id").unwrap_or_default().trim();
                            if id.is_empty() || id.len() > MAX_ADVISORY_ID_BYTES {
                                p.flag(BAD_CVE);
                            } else if p.cve_set.contains(id) {
                                // A repeat: deduplicated before the cap is counted.
                            } else if p.cves.len() >= MAX_ALIASES {
                                p.flag(TOO_MANY);
                            } else {
                                p.cve_set.insert(id.to_owned());
                                p.cves.push(id.to_owned());
                            }
                        }
                    }
                    ["updates", "update", "pkglist", "collection", "package"] => {
                        if let Some(p) = pending.as_mut().filter(|p| p.security) {
                            match package(
                                attr("name"),
                                attr("epoch"),
                                attr("version"),
                                attr("release"),
                            ) {
                                // Architectures repeat a package: deduplicated before the cap.
                                Ok(pkg) if p.packages.contains(&pkg) => {}
                                Ok(_) if p.packages.len() >= MAX_AFFECTED => p.flag(TOO_MANY),
                                Ok(pkg) => {
                                    p.packages.insert(pkg);
                                }
                                Err(why) => p.flag(why),
                            }
                        }
                    }
                    _ => {}
                }
            }
            Event::Text(text) => {
                if let (Some(leaf), Some(p)) = (text_of, pending.as_mut()) {
                    let field = match leaf {
                        "id" => &mut p.id,
                        "title" => &mut p.title,
                        _ => &mut p.severity,
                    };
                    // Bounded: the ID and severity are checked below, the title cut.
                    if field.len() < MAX_SUMMARY_BYTES + 4 {
                        field.push_str(&text);
                    }
                }
            }
            Event::End { name } => {
                if text_of.is_some() {
                    text_of = None;
                }
                if name == "update" && path == ["updates"] {
                    let Some(p) = pending.take() else { continue };
                    if !p.security {
                        count_skipped(&mut out.skipped, &p.kind, 1);
                        continue;
                    }
                    match finish(p, updates) {
                        Ok(alas) => {
                            let cost = cost(&alas);
                            charge.add(cost, "Amazon Linux advisories").map_err(Err)?;
                            out.charged = out.charged.saturating_add(cost);
                            out.advisories.push(alas);
                        }
                        Err(unparsed) => out.unparsed.push(unparsed),
                    }
                }
            }
        }
    }
    if !seen_root {
        return refuse("updateinfo.xml has no <updates> root".to_owned());
    }
    Ok(out)
}

/// What an advisory is charged: its strings and per-item overhead.
pub fn cost(a: &Alas) -> usize {
    let strings = a.id.len()
        + a.title.as_ref().map_or(0, String::len)
        + a.severity.as_ref().map_or(0, String::len)
        + a.modified.len();
    let items = a
        .cves
        .iter()
        .map(|c| c.len() + ITEM_OVERHEAD)
        .chain(
            a.packages
                .iter()
                .map(|p| p.name.len() + p.evr.len() + ITEM_OVERHEAD),
        )
        .fold(0usize, usize::saturating_add);
    ALAS_OVERHEAD.saturating_add(strings).saturating_add(items)
}

fn finish(p: Pending, position: usize) -> Result<Alas, (String, &'static str)> {
    let id = p.id.trim().to_owned();
    let label = if id.is_empty() {
        format!("update #{position}")
    } else {
        id.chars().take(64).collect()
    };
    let id_ok = !id.is_empty()
        && id.len() <= MAX_ADVISORY_ID_BYTES
        && id.bytes().all(|b| b.is_ascii_graphic());
    if !id_ok {
        return Err((label, NO_ID));
    }
    if let Some(why) = p.problem {
        return Err((label, why));
    }
    let Some(modified) = p.updated.or(p.issued) else {
        return Err((label, NO_DATE));
    };
    // An advisory fixes packages: one that lists none is incomplete, and a record of it would
    // match nothing silently. Counted, so the database reads as unclean.
    if p.packages.is_empty() {
        return Err((label, NO_PACKAGES));
    }
    let title = p.title.trim();
    let title = (!title.is_empty()).then(|| truncate(title.to_owned(), MAX_SUMMARY_BYTES));
    let severity = p.severity.trim().to_ascii_lowercase();
    let severity = (!severity.is_empty()).then(|| truncate(severity, MAX_SEVERITY_TEXT));
    let mut packages: Vec<AlasPackage> = p.packages.into_iter().collect();
    packages.sort();
    Ok(Alas {
        id,
        title,
        severity,
        modified,
        cves: p.cves,
        packages,
    })
}

/// A package's attributes, checked: every one present, the epoch digits, and the EVR one the
/// rpm comparator parses.
fn package(
    name: Option<&str>,
    epoch: Option<&str>,
    version: Option<&str>,
    release: Option<&str>,
) -> Result<AlasPackage, &'static str> {
    let (Some(name), Some(epoch), Some(version), Some(release)) = (name, epoch, version, release)
    else {
        return Err(BAD_PACKAGE);
    };
    if [name, epoch, version, release].iter().any(|s| s.is_empty()) {
        return Err(BAD_PACKAGE);
    }
    if epoch.len() > 10 || !epoch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD_EPOCH);
    }
    let evr = format!("{epoch}:{version}-{release}");
    if name.len() > MAX_NAME_BYTES || evr.len() > MAX_VERSION_BYTES {
        return Err(TOO_LONG);
    }
    // The version and release must each be one rpm field: a `-` in the version, or a `:`
    // anywhere after the epoch, would make the EVR read as something else.
    if version.contains('-') || version.contains(':') || release.contains(':') {
        return Err(BAD_VERSION);
    }
    if !name.bytes().all(|b| b.is_ascii_graphic()) || Scheme::Rpm.parse(&evr).is_err() {
        return Err(BAD_VERSION);
    }
    Ok(AlasPackage {
        name: name.to_owned(),
        evr,
    })
}

/// Amazon's `YYYY-MM-DD HH:MM:SS` (or a date alone) as RFC 3339 UTC, or `None` when it isn't
/// a valid time.
pub fn rfc3339_utc(text: &str) -> Option<String> {
    let text = text.trim();
    let converted = match text.len() {
        19 if text.get(10..11) == Some(" ") => format!(
            "{}T{}Z",
            text.get(..10).unwrap_or_default(),
            text.get(11..).unwrap_or_default()
        ),
        10 => format!("{text}T00:00:00Z"),
        _ => return None,
    };
    crate::build::rfc3339(&converted).map(|_| converted)
}

#[cfg(test)]
mod tests {
    use karst_vulndb::MemoryBudget;

    use super::*;

    fn parsed(doc: &str) -> Result<Updateinfo, String> {
        let mut charge = Charge::new(MemoryBudget::default());
        parse(doc.as_bytes(), &mut charge).map_err(|e| match e {
            Ok(why) => why,
            Err(store) => store.to_string(),
        })
    }

    fn update(kind: &str, id: &str, inner: &str) -> String {
        format!("<update type=\"{kind}\" status=\"final\"><id>{id}</id>{inner}</update>")
    }

    const DATES: &str =
        "<issued date=\"2024-01-02 03:04:05\" /><updated date=\"2024-02-03 04:05:06\" />";

    fn pkg(name: &str, epoch: &str, version: &str, release: &str, arch: &str) -> String {
        format!(
            "<package name=\"{name}\" epoch=\"{epoch}\" version=\"{version}\" \
             release=\"{release}\" arch=\"{arch}\"><filename>x.rpm</filename></package>"
        )
    }

    #[test]
    fn a_security_update_reads_with_its_cves_and_packages() -> Result<(), String> {
        let doc = format!(
            "<?xml version=\"1.0\" ?>\n<updates>{}{}</updates>",
            update(
                "security",
                "ALAS2023-2024-001",
                &format!(
                    "<title>Amazon Linux 2023 - ALAS2023-2024-001: Important update for \
                     openssl</title><severity>Important</severity>{DATES}\
                     <description>a &amp; b</description>\
                     <references><reference type=\"cve\" id=\"CVE-2024-1\" href=\"h\"/>\
                     <reference type=\"bugzilla\" id=\"123\"/>\
                     <reference type=\"cve\" id=\"CVE-2024-2\"/>\
                     <reference type=\"cve\" id=\"CVE-2024-1\"/></references>\
                     <pkglist><collection short=\"amazon-linux-2023\"><name>AL</name>{}{}{}\
                     </collection></pkglist>",
                    pkg("openssl", "1", "3.0.8", "1.amzn2023.0.12", "x86_64"),
                    pkg("openssl", "1", "3.0.8", "1.amzn2023.0.12", "x86_64"),
                    pkg("openssl-libs", "1", "3.0.8", "1.amzn2023.0.12", "aarch64"),
                )
            ),
            update("bugfix", "ALAS2023-2024-002", DATES),
        );
        let info = parsed(&doc)?;
        assert_eq!(info.skipped.get("bugfix"), Some(&1));
        assert!(info.unparsed.is_empty(), "{:?}", info.unparsed);
        let alas = info.advisories.first().ok_or("no advisory")?;
        assert_eq!(alas.id, "ALAS2023-2024-001");
        // Severity case normalized; `updated` wins over `issued`.
        assert_eq!(alas.severity.as_deref(), Some("important"));
        assert_eq!(alas.modified, "2024-02-03T04:05:06Z");
        assert_eq!(alas.cves, ["CVE-2024-1", "CVE-2024-2"]);
        let evrs: Vec<(&str, &str)> = alas
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.evr.as_str()))
            .collect();
        // The epoch is kept, and a package listed twice is listed once.
        assert_eq!(
            evrs,
            [
                ("openssl", "1:3.0.8-1.amzn2023.0.12"),
                ("openssl-libs", "1:3.0.8-1.amzn2023.0.12")
            ]
        );
        assert!(info.charged >= cost(alas));
        Ok(())
    }

    #[test]
    fn unusable_advisories_are_counted_with_their_reason() -> Result<(), String> {
        let ok = pkg("a", "0", "1.0", "1.amzn2", "noarch");
        let cases = [
            update("security", "", &format!("{DATES}{ok}")),
            update("security", "ALAS2-1", &ok),
            update(
                "security",
                "ALAS2-2",
                &format!("<issued date=\"yesterday\"/>{ok}"),
            ),
            update(
                "security",
                "ALAS2-3",
                &format!(
                    "{DATES}<pkglist><collection><package name=\"a\" version=\"1\" \
                     release=\"1\"/></collection></pkglist>"
                ),
            ),
            update(
                "security",
                "ALAS2-4",
                &format!(
                    "{DATES}<pkglist><collection>{}</collection></pkglist>",
                    pkg("a", "x", "1", "1", "noarch")
                ),
            ),
            update(
                "security",
                "ALAS2-5",
                &format!(
                    "{DATES}<pkglist><collection>{}</collection></pkglist>",
                    pkg("a", "0", "1.\u{e9}", "1", "noarch")
                ),
            ),
            update(
                "security",
                "ALAS2-6",
                &format!(
                    "{DATES}<pkglist><collection>{}</collection></pkglist>",
                    pkg("a", "0", "1-2", "1", "noarch")
                ),
            ),
            update(
                "security",
                "ALAS2-8",
                &format!(
                    "<issued date=\"2024-01-02 03:04:05\"/><updated date=\"2024-13-01 00:00:00\"/>{ok}"
                ),
            ),
            update(
                "security",
                "ALAS2-7",
                &format!("{DATES}<references><reference type=\"cve\" id=\"\"/></references>"),
            ),
        ];
        let mut cases = cases.to_vec();
        for (id, inner) in [
            ("ALAS2-9", String::new()),
            ("ALAS2-10", "<pkglist></pkglist>".to_owned()),
            (
                "ALAS2-11",
                "<pkglist><collection><name>AL</name></collection></pkglist>".to_owned(),
            ),
        ] {
            cases.push(update("security", id, &format!("{DATES}{inner}")));
        }
        let info = parsed(&format!("<updates>{}</updates>", cases.join("")))?;
        let reasons: Vec<(&str, &str)> = info
            .unparsed
            .iter()
            .map(|(id, why)| (id.as_str(), *why))
            .collect();
        assert_eq!(
            reasons,
            [
                ("update #1", NO_ID),
                ("ALAS2-1", NO_DATE),
                ("ALAS2-2", BAD_DATE),
                ("ALAS2-3", BAD_PACKAGE),
                ("ALAS2-4", BAD_EPOCH),
                ("ALAS2-5", BAD_VERSION),
                ("ALAS2-6", BAD_VERSION),
                ("ALAS2-8", BAD_DATE),
                ("ALAS2-7", BAD_CVE),
                ("ALAS2-9", NO_PACKAGES),
                ("ALAS2-10", NO_PACKAGES),
                ("ALAS2-11", NO_PACKAGES),
            ]
        );
        assert!(info.advisories.is_empty());
        Ok(())
    }

    #[test]
    fn a_document_karst_cant_read_is_refused_whole() {
        for (doc, why) in [
            ("<other/>", "root"),
            ("<updates><update type=\"security\"><id>A</id>", "truncated"),
            (
                "<!DOCTYPE updates [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><updates/>",
                "DTD",
            ),
            (
                "<updates><update><id>&x;</id></update></updates>",
                "predefines",
            ),
        ] {
            let error = parsed(doc).err().unwrap_or_default();
            assert!(error.contains(why), "{doc}: {error}");
        }
    }

    #[test]
    fn advisories_charge_the_budget_and_stop_at_it() {
        let one = update(
            "security",
            "ALAS2-1",
            &format!(
                "{DATES}<pkglist><collection>{}</collection></pkglist>",
                pkg("a", "0", "1", "1", "noarch")
            ),
        );
        let doc = format!("<updates>{}</updates>", one.repeat(100));
        let budget = MemoryBudget::new(4096);
        let mut charge = Charge::new(budget.clone());
        let result = parse(doc.as_bytes(), &mut charge);
        assert!(matches!(
            result,
            Err(Err(VulnDbError::VulnTableTooLarge(_)))
        ));
        assert!(budget.peak() <= budget.limit());
        drop(charge);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn amazon_times_read_as_utc() {
        assert_eq!(
            rfc3339_utc("2018-01-16 01:28:00").as_deref(),
            Some("2018-01-16T01:28:00Z")
        );
        assert_eq!(
            rfc3339_utc("2018-01-16").as_deref(),
            Some("2018-01-16T00:00:00Z")
        );
        for bad in [
            "",
            "2018-02-30 00:00:00",
            "2018-01-16T01:28:00",
            "x".repeat(19).as_str(),
        ] {
            assert_eq!(rfc3339_utc(bad), None, "{bad}");
        }
    }

    #[test]
    fn skipped_update_types_are_bounded() -> Result<(), String> {
        let updates: Vec<String> = (0..40)
            .map(|i| update(&format!("kind{i}"), &format!("X-{i}"), DATES))
            .collect();
        let info = parsed(&format!("<updates>{}</updates>", updates.join("")))?;
        assert_eq!(info.skipped.len(), MAX_SKIPPED_TYPES + 1);
        assert_eq!(info.skipped.get("other"), Some(&24));
        Ok(())
    }

    #[test]
    fn repeated_cves_and_architectures_are_counted_once() -> Result<(), String> {
        let refs: String = (0..3)
            .map(|_| "<reference type=\"cve\" id=\"CVE-1\"/>".to_owned())
            .collect();
        let pkgs: String = ["x86_64", "aarch64", "i686"]
            .iter()
            .map(|arch| pkg("a", "0", "1.0", "1.amzn2", arch))
            .collect();
        let doc = format!(
            "<updates>{}</updates>",
            update(
                "security",
                "ALAS2-1",
                &format!(
                    "{DATES}<references>{refs}</references>\
                     <pkglist><collection>{pkgs}</collection></pkglist>"
                )
            )
        );
        let info = parsed(&doc)?;
        let alas = info.advisories.first().ok_or("no advisory")?;
        assert_eq!(alas.cves, ["CVE-1"]);
        assert_eq!(alas.packages.len(), 1);
        Ok(())
    }
}
