//! A release's advisories, from all of its repositories, into one table of OSV-shaped records.
//!
//! Each ALAS becomes one [`Advisory`]: its ID; its CVEs as `upstream` (not `aliases`: an ALAS
//! fixes many CVEs at once, up to 481 in AL2023 core, and `query cve` follows aliases as other
//! names for the same vulnerability but never upstream IDs, exactly as for Debian's and
//! Ubuntu's notices); `modified` from `updated`; the title as the summary; the severity,
//! lower-cased, as `{"Amazon Linux": <severity>}`; and one affected package per binary package
//! name, with one `ECOSYSTEM` range per distinct fixed EVR: `introduced "0"`,
//! `fixed "<epoch>:<version>-<release>"`. Architectures are merged: every advisory read on
//! 2026-11-17 gives one EVR per name across architectures, and should one ever give several,
//! each is its own range.
//!
//! **Streams** are not inferred here. One release can ship a package name in several version
//! streams (AL2 core's 4.14 `kernel` and the `kernel-5.10` topic's), so `query cve` uses a fix
//! only for an installed version of the same stream key ([`super::stream_key`]): each range is
//! one fix, and its key is read from its `fixed` value, so the table needs nothing more.
//!
//! **One ID, several copies.** Amazon revises advisories in place, and a repository could list
//! an ID another also lists. The copies of an ID are merged, never chosen between: the union of
//! their packages and EVRs and of their CVEs, with the title, severity and `modified` of the
//! copy with the latest `updated` (the first read on a tie). Every EVR any copy gave is a fix
//! the record keeps, so a merge can only widen what is affected.
//!
//! The merge is incremental: each ID keeps sets of its CVEs and of its (name, EVR) pairs,
//! charged to the budget per element added, so folding in a copy costs the size of the copy,
//! never of what is already merged. The store's caps (`MAX_AFFECTED` names, `MAX_RANGES` EVRs
//! per name, `MAX_ALIASES` CVEs, `MAX_RECORD_ITEMS` items) are enforced on that state as it
//! grows: an ID that would pass one becomes unparsed (counted once) and its state is released
//! at once, so conversion only ever sees records within the caps. [`MAX_MERGE_WORK`] bounds
//! the elements merged into IDs already read across a release; past it the update fails.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Seek, Write};

use karst_version::Scheme;
use karst_vulndb::{
    Advisory, Affected, AffectedRange, Charge, MAX_AFFECTED, MAX_ALIASES, MAX_RANGES,
    MAX_RECORD_ITEMS, MemoryBudget, RangeEvent, Severity, TableWriter, VulnDbError, parts_problem,
};

use super::updateinfo::{self, Alas, Updateinfo, count_skipped};
use crate::build::MAX_EXAMPLES;
use crate::target::Target;

/// The severity entry's type.
pub const SEVERITY_KIND: &str = "Amazon Linux";

/// One repository's counts, for the manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoTally {
    pub name: String,
    /// Security advisories read and usable. One later found unusable (past a store cap) moves
    /// to `unparsed`, so `advisories + unparsed` counts each advisory read exactly once.
    pub advisories: u64,
    /// Of those, the IDs whose latest copy is this repository's: what the table holds from it.
    pub kept: u64,
    /// Other update types, at most `updateinfo::MAX_SKIPPED_TYPES` of them plus `other`.
    pub skipped: BTreeMap<String, u64>,
    pub unparsed: BTreeMap<String, u64>,
    pub unparsed_examples: Vec<String>,
}

impl RepoTally {
    pub fn unparsed_total(&self) -> u64 {
        self.unparsed.values().sum()
    }

    fn count_unparsed(&mut self, label: &str, why: &str) {
        *self.unparsed.entry(why.to_owned()).or_default() += 1;
        if self.unparsed_examples.len() < MAX_EXAMPLES {
            self.unparsed_examples.push(
                label
                    .chars()
                    .take(128)
                    .flat_map(char::escape_default)
                    .collect(),
            );
        }
    }
}

/// What [`ReleaseBuilder::finish`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltRelease {
    pub repos: Vec<RepoTally>,
    /// Records written.
    pub advisories: u64,
    /// Affected packages Karst's rpm comparator can't fully decide: 0 unless a bound is odd.
    pub uncomparable: u64,
}

/// Elements (CVEs and packages) one release may merge into IDs already read, across every
/// repository: the backstop on merge work. Amazon lists no ID twice (2026-11-17); a release
/// past this fails its update.
pub const MAX_MERGE_WORK: u64 = 1 << 22;

/// What one kept ID's map entry and fixed state cost beyond its strings.
const ID_OVERHEAD: usize = 256;
/// What one CVE, package name or EVR of a merged ID costs beyond its bytes.
const ELEMENT_OVERHEAD: usize = 96;

const MERGED_TOO_MANY: &str = "more packages, EVRs per package, CVEs or items than Karst's caps, \
                               once the copies of one ID are merged";

/// One ID's merged state, grown one element at a time: merging a copy costs the size of the
/// copy, never of what is already merged.
#[derive(Debug)]
struct Merged {
    /// The repository of the latest copy, and its metadata.
    repo: usize,
    title: Option<String>,
    severity: Option<String>,
    modified: String,
    cves: Vec<String>,
    cve_set: HashSet<String>,
    /// Name to its fixed EVRs.
    packages: HashMap<String, BTreeSet<String>>,
    evrs: usize,
    /// What this state charged.
    charged: usize,
}

impl Merged {
    /// The record's list items, as `karst_vulndb::record_items` will count them: CVEs, the
    /// severity, an affected package per name, and per EVR one range of two events.
    fn items(&self) -> usize {
        self.cves.len() + usize::from(self.severity.is_some()) + self.packages.len() + 3 * self.evrs
    }
}

/// A kept ID: its merged state, or rejected (past a cap once merged; its state released).
#[derive(Debug)]
enum Kept {
    Live(Box<Merged>),
    Rejected,
}

/// One release's advisories, gathered from each of its repositories in turn, then written to
/// its table. Everything kept is charged to the update's budget.
#[derive(Debug)]
pub struct ReleaseBuilder {
    target: Target,
    repos: Vec<RepoTally>,
    kept: HashMap<String, Kept>,
    charge: Charge,
    /// Elements merged into IDs already read, against [`MAX_MERGE_WORK`].
    merge_work: u64,
    merge_cap: u64,
}

impl ReleaseBuilder {
    pub fn new(target: Target, budget: MemoryBudget) -> Self {
        Self {
            target,
            repos: Vec::new(),
            kept: HashMap::new(),
            charge: Charge::new(budget),
            merge_work: 0,
            merge_cap: MAX_MERGE_WORK,
        }
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The update's budget, which everything this builder keeps is charged to.
    pub fn budget(&self) -> &MemoryBudget {
        self.charge.budget()
    }

    /// Elements merged into IDs already read so far.
    pub fn merge_work(&self) -> u64 {
        self.merge_work
    }

    #[cfg(test)]
    fn with_merge_cap(mut self, cap: u64) -> Self {
        self.merge_cap = cap;
        self
    }

    /// Starts a repository's tally; its index is what [`add`](Self::add) takes.
    pub fn add_repo(&mut self, name: &str) -> usize {
        self.repos.push(RepoTally {
            name: name.to_owned(),
            ..RepoTally::default()
        });
        self.repos.len() - 1
    }

    /// Parses one repository's `updateinfo.xml` into the release, charging what it keeps.
    /// `Err(Ok(why))` refuses the document; `Err(Err(_))` is the budget or the merge cap.
    pub fn read(&mut self, repo: usize, bytes: &[u8]) -> Result<(), Result<String, VulnDbError>> {
        let info = updateinfo::parse(bytes, &mut self.charge)?;
        self.add(repo, info).map_err(Err)
    }

    /// Adds a parsed `updateinfo.xml` as repository `repo`'s: each advisory's parse-time
    /// charge (`info.charged`) is given back as it is folded into its ID's merged state, which
    /// charges per element it adds. Fails on the budget and on [`MAX_MERGE_WORK`].
    pub fn add(&mut self, repo: usize, info: Updateinfo) -> Result<(), VulnDbError> {
        let mut parse_charge = info.charged;
        if repo >= self.repos.len() {
            self.charge.release(parse_charge);
            return Ok(());
        }
        if let Some(tally) = self.repos.get_mut(repo) {
            for (kind, n) in info.skipped {
                count_skipped(&mut tally.skipped, &kind, n);
            }
            for (label, why) in &info.unparsed {
                tally.count_unparsed(label, why);
            }
        }
        for alas in info.advisories {
            let given = updateinfo::cost(&alas).min(parse_charge);
            parse_charge -= given;
            self.charge.release(given);
            if let Some(t) = self.repos.get_mut(repo) {
                t.advisories += 1;
            }
            self.fold(repo, alas)?;
        }
        self.charge.release(parse_charge);
        Ok(())
    }

    /// Folds one copy into its ID's merged state, in time and memory linear in the copy.
    fn fold(&mut self, repo: usize, alas: Alas) -> Result<(), VulnDbError> {
        let first = match self.kept.get(&alas.id) {
            // Already past a cap: nothing more is merged into it.
            Some(Kept::Rejected) => return Ok(()),
            Some(Kept::Live(_)) => false,
            None => true,
        };
        if !first {
            let work = (alas.cves.len() + alas.packages.len()) as u64;
            self.merge_work = self.merge_work.saturating_add(work);
            if self.merge_work > self.merge_cap {
                return Err(VulnDbError::VulnTableTooLarge(format!(
                    "{}: more than {} elements merged across copies of one ID",
                    self.target, self.merge_cap
                )));
            }
        }
        let Alas {
            id,
            title,
            severity,
            modified,
            cves,
            packages,
        } = alas;
        let state = match self.kept.get_mut(&id) {
            Some(Kept::Rejected) => return Ok(()),
            Some(Kept::Live(state)) => state,
            None => {
                let base = ID_OVERHEAD + id.len() + modified.len();
                self.charge.add(base, "Amazon Linux advisories")?;
                let state = Merged {
                    repo,
                    title: None,
                    severity: None,
                    modified: String::new(),
                    cves: Vec::new(),
                    cve_set: HashSet::new(),
                    packages: HashMap::new(),
                    evrs: 0,
                    charged: base,
                };
                self.kept.insert(id.clone(), Kept::Live(Box::new(state)));
                match self.kept.get_mut(&id) {
                    Some(Kept::Live(state)) => state,
                    _ => return Ok(()),
                }
            }
        };
        // Metadata from the latest copy (the first read on a tie); the base charge covers
        // `modified`, and the title and severity are capped at parse.
        if first || modified > state.modified {
            let old = state.title.as_ref().map_or(0, String::len)
                + state.severity.as_ref().map_or(0, String::len);
            let new =
                title.as_ref().map_or(0, String::len) + severity.as_ref().map_or(0, String::len);
            self.charge.add(new, "Amazon Linux advisories")?;
            self.charge.release(old);
            state.charged = state.charged.saturating_add(new).saturating_sub(old);
            state.repo = repo;
            state.title = title;
            state.severity = severity;
            state.modified = modified;
        }
        let mut rejected = false;
        'elements: {
            for cve in cves {
                if state.cve_set.contains(&cve) {
                    continue;
                }
                if state.cves.len() >= MAX_ALIASES || state.items() >= MAX_RECORD_ITEMS {
                    rejected = true;
                    break 'elements;
                }
                let cost = 2 * cve.len() + ELEMENT_OVERHEAD;
                self.charge.add(cost, "Amazon Linux advisories")?;
                state.charged += cost;
                state.cve_set.insert(cve.clone());
                state.cves.push(cve);
            }
            for p in packages {
                let known = state.packages.contains_key(&p.name);
                if !known && state.packages.len() >= MAX_AFFECTED {
                    rejected = true;
                    break 'elements;
                }
                let have = state.packages.get(&p.name).map_or(0, BTreeSet::len);
                let new_evr = !state
                    .packages
                    .get(&p.name)
                    .is_some_and(|evrs| evrs.contains(&p.evr));
                if !new_evr {
                    continue;
                }
                if have >= MAX_RANGES || state.items() + 3 + usize::from(!known) > MAX_RECORD_ITEMS
                {
                    rejected = true;
                    break 'elements;
                }
                let cost = p.evr.len()
                    + ELEMENT_OVERHEAD
                    + if known {
                        0
                    } else {
                        p.name.len() + ELEMENT_OVERHEAD
                    };
                self.charge.add(cost, "Amazon Linux advisories")?;
                state.charged += cost;
                state.evrs += 1;
                state.packages.entry(p.name).or_default().insert(p.evr);
            }
        }
        if rejected {
            // Past a cap: unparsed once, its state released at once.
            let charged = state.charged;
            let at = state.repo;
            self.charge
                .release(charged.saturating_sub(ID_OVERHEAD + id.len()));
            self.kept.insert(id.clone(), Kept::Rejected);
            if let Some(t) = self.repos.get_mut(at) {
                t.advisories = t.advisories.saturating_sub(1);
                t.count_unparsed(&id, MERGED_TOO_MANY);
            }
        }
        Ok(())
    }

    /// Writes every kept advisory to `writer` (the release's table). Every record is within the
    /// store's caps by construction ([`fold`](Self::fold)), so `convert` builds at most
    /// `MAX_RECORD_ITEMS` items of capped strings, one record at a time, freed once written.
    pub fn finish<S: Read + Write + Seek>(
        mut self,
        writer: &mut TableWriter<S>,
    ) -> Result<BuiltRelease, VulnDbError> {
        let mut ids: Vec<&String> = self
            .kept
            .iter()
            .filter(|(_, k)| matches!(k, Kept::Live(_)))
            .map(|(id, _)| id)
            .collect();
        ids.sort();
        let mut advisories = 0u64;
        let mut uncomparable = 0u64;
        let mut unusable: Vec<(usize, String, &'static str)> = Vec::new();
        let mut kept_per_repo = vec![0u64; self.repos.len()];
        for id in ids {
            let Some(Kept::Live(state)) = self.kept.get(id) else {
                continue;
            };
            let advisory = convert(&self.target, id, state);
            // A defence only: `fold` keeps every record within these caps.
            if let Some(why) = parts_problem(&advisory, &advisory.affected) {
                unusable.push((state.repo, id.clone(), why));
                continue;
            }
            uncomparable += advisory
                .affected
                .iter()
                .filter(|p| !crate::range::AffectedRanges::new(p, Some(Scheme::Rpm)).comparable())
                .count() as u64;
            writer.add(&advisory)?;
            advisories += 1;
            if let Some(n) = kept_per_repo.get_mut(state.repo) {
                *n += 1;
            }
        }
        for (repo, label, why) in unusable {
            if let Some(t) = self.repos.get_mut(repo) {
                // Counted once: out of `advisories`, into `unparsed`.
                t.advisories = t.advisories.saturating_sub(1);
                t.count_unparsed(&label, why);
            }
        }
        for (tally, kept) in self.repos.iter_mut().zip(kept_per_repo) {
            tally.kept = kept;
        }
        Ok(BuiltRelease {
            repos: std::mem::take(&mut self.repos),
            advisories,
            uncomparable,
        })
    }
}

/// One merged ID as the table's record: one affected package per name, one range per EVR.
fn convert(target: &Target, id: &str, state: &Merged) -> Advisory {
    let mut names: Vec<(&String, &BTreeSet<String>)> = state.packages.iter().collect();
    names.sort();
    let affected = names
        .into_iter()
        .map(|(name, evrs)| Affected {
            ecosystem: target.key().to_owned(),
            name: name.clone(),
            key: karst_base::package::normalize_name(&target.ecosystem(), name),
            purl: None,
            versions: Vec::new(),
            ranges: evrs
                .iter()
                .map(|evr| AffectedRange {
                    kind: "ECOSYSTEM".to_owned(),
                    events: vec![
                        RangeEvent::Introduced("0".to_owned()),
                        RangeEvent::Fixed(evr.clone()),
                    ],
                })
                .collect(),
        })
        .collect();
    Advisory {
        id: id.to_owned(),
        modified: state.modified.clone(),
        withdrawn: None,
        aliases: Vec::new(),
        upstream: state.cves.clone(),
        summary: state.title.clone(),
        severity: state
            .severity
            .iter()
            .map(|s| Severity {
                kind: SEVERITY_KIND.to_owned(),
                score: s.clone(),
            })
            .collect(),
        affected,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use karst_vulndb::VulnTable;

    use super::*;

    fn update(id: &str, updated: &str, severity: &str, packages: &[(&str, &str)]) -> String {
        let pkgs: String = packages
            .iter()
            .map(|(name, evr)| {
                let (epoch, rest) = evr.split_once(':').unwrap_or(("0", evr));
                let (version, release) = rest.rsplit_once('-').unwrap_or((rest, "1"));
                format!(
                    "<package name=\"{name}\" epoch=\"{epoch}\" version=\"{version}\" \
                     release=\"{release}\" arch=\"x86_64\"/>"
                )
            })
            .collect();
        format!(
            "<update type=\"security\"><id>{id}</id><title>{id} title</title>\
             <severity>{severity}</severity><issued date=\"2020-01-01 00:00:00\"/>\
             <updated date=\"{updated}\"/><references>\
             <reference type=\"cve\" id=\"CVE-{id}\"/></references>\
             <pkglist><collection>{pkgs}</collection></pkglist></update>"
        )
    }

    fn doc(updates: &[String]) -> Vec<u8> {
        format!("<updates>{}</updates>", updates.join("")).into_bytes()
    }

    /// Builds a release from `repos` (name, updateinfo) and reads its table back.
    fn build(target: &str, repos: &[(&str, Vec<u8>)]) -> Result<(BuiltRelease, VulnTable), String> {
        let target = Target::parse(target)?;
        let budget = MemoryBudget::default();
        let mut builder = ReleaseBuilder::new(target.clone(), budget.clone());
        for (name, bytes) in repos {
            let repo = builder.add_repo(name);
            builder.read(repo, bytes).map_err(|e| format!("{e:?}"))?;
        }
        let mut writer = TableWriter::new(target.key(), "Amazon Linux", Cursor::new(Vec::new()))
            .map_err(|e| e.to_string())?;
        let built = builder.finish(&mut writer).map_err(|e| e.to_string())?;
        let mut file = Cursor::new(Vec::new());
        writer.finish(&mut file).map_err(|e| e.to_string())?;
        assert_eq!(budget.used(), 0, "everything charged is given back");
        let table = VulnTable::from_bytes(file.into_inner()).map_err(|e| e.to_string())?;
        Ok((built, table))
    }

    fn events(a: &Advisory, name: &str) -> Vec<Vec<RangeEvent>> {
        a.affected
            .iter()
            .filter(|p| p.name == name)
            .flat_map(|p| p.ranges.iter().map(|r| r.events.clone()))
            .collect()
    }

    fn ev(kind: &str, v: &str) -> RangeEvent {
        let v = v.to_owned();
        match kind {
            "introduced" => RangeEvent::Introduced(v),
            _ => RangeEvent::Fixed(v),
        }
    }

    #[test]
    fn an_alas_becomes_an_osv_shaped_record() -> Result<(), String> {
        let core = doc(&[update(
            "ALAS2-2024-1",
            "2024-02-03 04:05:06",
            "Important",
            &[
                ("openssl", "1:1.0.2k-24.amzn2.0.12"),
                ("openssl-libs", "1:1.0.2k-24.amzn2.0.12"),
            ],
        )]);
        let (built, table) = build("Amazon Linux:2", &[("core", core)])?;
        assert_eq!((built.advisories, built.uncomparable), (1, 0));
        let found = table.by_id("CVE-ALAS2-2024-1").map_err(|e| e.to_string())?;
        let a = found.first().ok_or("not found by CVE")?;
        assert_eq!(a.id, "ALAS2-2024-1");
        assert_eq!(a.upstream, ["CVE-ALAS2-2024-1"]);
        assert!(a.aliases.is_empty(), "CVEs are upstream IDs, never aliases");
        assert_eq!(a.modified, "2024-02-03T04:05:06Z");
        assert_eq!(
            a.severity,
            [Severity {
                kind: "Amazon Linux".to_owned(),
                score: "important".to_owned()
            }]
        );
        assert_eq!(
            events(a, "openssl"),
            [vec![
                ev("introduced", "0"),
                ev("fixed", "1:1.0.2k-24.amzn2.0.12")
            ]]
        );
        assert!(a.affected.iter().all(|p| p.ecosystem == "Amazon Linux:2"));
        assert_eq!(
            table
                .by_package("openssl-libs")
                .map_err(|e| e.to_string())?
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn copies_of_one_id_merge_and_never_lose_a_fix() -> Result<(), String> {
        // Revised in place in core, and listed again (older) by a topic with another package.
        let first = update("ALAS2-1", "2024-01-01 00:00:00", "low", &[("a", "0:1.0-1")]);
        let revised = update("ALAS2-1", "2024-03-01 00:00:00", "LOW", &[("a", "0:1.0-2")]);
        let other = update(
            "ALAS2-1",
            "2023-12-01 00:00:00",
            "critical",
            &[("a", "0:1.0-2"), ("b", "0:2.0-1")],
        );
        let (built, table) = build(
            "Amazon Linux:2",
            &[
                ("core", doc(&[first, revised])),
                ("extras/x", doc(&[other])),
            ],
        )?;
        let all = table.all().map_err(|e| e.to_string())?;
        assert_eq!(all.len(), 1);
        let a = all.first().ok_or("none")?;
        // Metadata from the latest copy; every package and EVR of every copy, once each.
        assert_eq!(a.modified, "2024-03-01T00:00:00Z");
        assert_eq!(a.severity.first().map(|s| s.score.as_str()), Some("low"));
        assert_eq!(
            events(a, "a"),
            [
                vec![ev("introduced", "0"), ev("fixed", "0:1.0-1")],
                vec![ev("introduced", "0"), ev("fixed", "0:1.0-2")]
            ]
        );
        assert_eq!(
            events(a, "b"),
            [vec![ev("introduced", "0"), ev("fixed", "0:2.0-1")]]
        );
        assert_eq!(a.upstream, ["CVE-ALAS2-1"]);
        let kept: Vec<(u64, u64)> = built.repos.iter().map(|r| (r.advisories, r.kept)).collect();
        assert_eq!(kept, [(2, 1), (1, 0)]);
        Ok(())
    }

    const AL2_CORE: &[u8] = include_bytes!("../../tests/fixtures/amazon/al2-core-updateinfo.xml");
    const AL2_K510: &[u8] =
        include_bytes!("../../tests/fixtures/amazon/al2-kernel-5.10-updateinfo.xml");
    const AL2023_CORE: &[u8] =
        include_bytes!("../../tests/fixtures/amazon/al2023-core-updateinfo.xml");

    #[test]
    fn amazons_own_updateinfo_builds_the_tables() -> Result<(), String> {
        let (built, table) = build(
            "Amazon Linux:2",
            &[
                ("core", AL2_CORE.to_vec()),
                ("extras/kernel-5.10", AL2_K510.to_vec()),
            ],
        )?;
        assert_eq!((built.advisories, built.uncomparable), (7, 0));
        let tallies: Vec<(&str, u64, u64)> = built
            .repos
            .iter()
            .map(|r| (r.name.as_str(), r.advisories, r.unparsed_total()))
            .collect();
        assert_eq!(tallies, [("core", 5, 0), ("extras/kernel-5.10", 2, 0)]);
        // One CVE, fixed in two kernel streams: one plain fix each; the query keys them.
        let mut found = table.by_id("CVE-2026-46243").map_err(|e| e.to_string())?;
        found.sort_by(|a, b| a.id.cmp(&b.id));
        let ids: Vec<&str> = found.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["ALAS2-2026-3374", "ALAS2KERNEL-5.10-2026-122"]);
        let kernel: Vec<Vec<Vec<RangeEvent>>> = found.iter().map(|a| events(a, "kernel")).collect();
        assert_eq!(
            kernel,
            [
                vec![vec![
                    ev("introduced", "0"),
                    ev("fixed", "0:4.14.355-282.731.amzn2")
                ]],
                vec![vec![
                    ev("introduced", "0"),
                    ev("fixed", "0:5.10.255-253.1013.amzn2")
                ]],
            ]
        );
        // The epoch is kept.
        let openssl = table.by_id("CVE-2024-0727").map_err(|e| e.to_string())?;
        let a = openssl.first().ok_or("no ALAS2-2024-2479")?;
        assert_eq!(a.id, "ALAS2-2024-2479");
        assert_eq!(
            events(a, "openssl"),
            [vec![
                ev("introduced", "0"),
                ev("fixed", "1:1.0.2k-24.amzn2.0.12")
            ]]
        );
        assert_eq!(a.modified, "2024-03-04T12:00:00Z");

        // AL2023 writes severities capitalized: stored lower case, as AL2's are.
        let (_, table) = build("Amazon Linux:2023", &[("core", AL2023_CORE.to_vec())])?;
        let a = table
            .by_id("CVE-2025-15467")
            .map_err(|e| e.to_string())?
            .into_iter()
            .next()
            .ok_or("no ALAS2023-2026-1406")?;
        assert_eq!(
            a.severity.first().map(|s| s.score.as_str()),
            Some("important")
        );
        assert_eq!(
            events(&a, "openssl"),
            [vec![
                ev("introduced", "0"),
                ev("fixed", "1:3.2.2-1.amzn2023.0.4")
            ]]
        );
        assert!(
            a.affected
                .iter()
                .all(|p| p.ecosystem == "Amazon Linux:2023")
        );
        Ok(())
    }

    use super::updateinfo::AlasPackage;

    fn alas(id: &str, packages: impl IntoIterator<Item = (String, String)>) -> Alas {
        Alas {
            id: id.to_owned(),
            title: None,
            severity: None,
            modified: "2026-01-01T00:00:00Z".to_owned(),
            cves: vec!["CVE-2099-1".to_owned()],
            packages: packages
                .into_iter()
                .map(|(name, evr)| AlasPackage { name, evr })
                .collect(),
        }
    }

    fn info(advisories: Vec<Alas>) -> Updateinfo {
        Updateinfo {
            advisories,
            ..Updateinfo::default()
        }
    }

    #[test]
    fn merging_many_copies_of_one_id_is_linear_in_the_copies() -> Result<(), String> {
        let target = Target::parse("Amazon Linux:2")?;
        let budget = MemoryBudget::default();
        let mut builder = ReleaseBuilder::new(target.clone(), budget.clone());
        let repo = builder.add_repo("core");
        // 16,384 packages, then 99,999 one-package copies of the same ID.
        let big = alas(
            "ALAS2-X",
            (0..MAX_AFFECTED).map(|j| (format!("p{j}"), "0:1.0-1".to_owned())),
        );
        let mut copies = vec![big];
        copies.extend(
            (0..99_999).map(|_| alas("ALAS2-X", [("p0".to_owned(), "0:1.0-1".to_owned())])),
        );
        builder.add(repo, info(copies)).map_err(|e| e.to_string())?;
        // Each copy's two elements (its CVE and its package), never the 16,384 merged.
        assert_eq!(builder.merge_work(), 2 * 99_999);
        let mut writer = TableWriter::new(target.key(), "Amazon Linux", Cursor::new(Vec::new()))
            .map_err(|e| e.to_string())?;
        let built = builder.finish(&mut writer).map_err(|e| e.to_string())?;
        assert_eq!(built.advisories, 1);
        let tally = built.repos.first().ok_or("no tally")?;
        assert_eq!((tally.advisories, tally.unparsed_total()), (100_000, 0));
        drop(writer);
        assert_eq!(budget.used(), 0);
        Ok(())
    }

    #[test]
    fn an_id_merged_past_a_cap_is_unparsed_and_released_before_conversion() -> Result<(), String> {
        let target = Target::parse("Amazon Linux:2")?;
        let budget = MemoryBudget::default();
        let mut builder = ReleaseBuilder::new(target.clone(), budget.clone());
        // 129 repositories, each listing one ID with 16,384 names of its own.
        for r in 0..129 {
            let repo = builder.add_repo(&format!("extras/t{r}"));
            let copy = alas(
                "ALAS2-Y",
                (0..MAX_AFFECTED).map(|j| (format!("r{r}-{j}"), "0:1.0-1".to_owned())),
            );
            builder
                .add(repo, info(vec![copy]))
                .map_err(|e| e.to_string())?;
        }
        // Rejected while merging the second copy: only the ID's own entry stays charged.
        assert_eq!(budget.used(), ID_OVERHEAD + "ALAS2-Y".len());
        assert!(builder.merge_work() <= 2 * MAX_AFFECTED as u64);
        let mut writer = TableWriter::new(target.key(), "Amazon Linux", Cursor::new(Vec::new()))
            .map_err(|e| e.to_string())?;
        let built = builder.finish(&mut writer).map_err(|e| e.to_string())?;
        assert_eq!(built.advisories, 0);
        let unparsed: u64 = built.repos.iter().map(RepoTally::unparsed_total).sum();
        let read: u64 = built.repos.iter().map(|t| t.advisories).sum();
        assert_eq!((unparsed, read + unparsed), (1, 129));
        assert_eq!(
            // Counted against the repository of the latest copy (the first, on a tie).
            built
                .repos
                .first()
                .map(|t| t.unparsed.get(MERGED_TOO_MANY).copied()),
            Some(Some(1))
        );
        drop(writer);
        assert_eq!(budget.used(), 0);
        Ok(())
    }

    #[test]
    fn merge_work_past_its_cap_fails_the_release() -> Result<(), String> {
        let target = Target::parse("Amazon Linux:2")?;
        let mut builder = ReleaseBuilder::new(target, MemoryBudget::default()).with_merge_cap(10);
        let repo = builder.add_repo("core");
        let copy = || {
            alas(
                "ALAS2-Z",
                (0..5).map(|j| (format!("p{j}"), "0:1.0-1".to_owned())),
            )
        };
        // The first copy isn't merge work; the second (6 elements) is within 10; the third
        // passes it.
        builder
            .add(repo, info(vec![copy(), copy()]))
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            builder.add(repo, info(vec![copy()])),
            Err(VulnDbError::VulnTableTooLarge(_))
        ));
        Ok(())
    }
}
