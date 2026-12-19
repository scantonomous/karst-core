//! karst-match: matches one package's installed versions against its advisories.
//!
//! One JSON object in, for one package of one ecosystem:
//! `{"ecosystem", "name", "versions": [string], "advisories": [{"id", "affected": [...]}]}`,
//! where `affected` holds OSV `affected[]` entries, each with its `package`. Every entry given
//! is evaluated; the caller chooses them, and the package name is not compared.
//!
//! One JSON object out: `{"ecosystem", "name", "versions": [{"version", "target",
//! "advisories": [{"id", "verdict", "fix"}]}]}`.
//!
//! - `verdict` is `affected`, `not_affected` or `cannot_evaluate`, over the advisory's entries:
//!   affected when any entry includes the version, else cannot evaluate when any entry can't
//!   tell. An advisory that the OSV reader refuses, or that keeps no entry for the line's
//!   ecosystem, can't be evaluated at any version. An affected version whose ranges' fixes the
//!   ecosystem's scheme can't put in order can't be evaluated either: `affected` with a `null`
//!   fix would say that no fix exists.
//! - `fix`, present only with `affected`, is the version that closes the advisory's ranges that
//!   contain the version: the highest of their lowest `fixed` events above it. It is `null`
//!   when such a range has no later `fixed` event, when only a listed version matches, and when
//!   the version's target doesn't clear the advisory.
//! - `target` is the lowest upgrade that clears every advisory with a fix: it starts at the
//!   highest fix and rises through the `fixed` events of any range, of any advisory on the line,
//!   that still contains it. A range's `fixed` event is not used while the same entry also
//!   holds the candidate in a range with no later `fixed` event, and a `fixed` event the
//!   ecosystem's scheme can't read is not used either. When the search stops at a candidate
//!   that a range still holds and that range's `fixed` event is not above it in the
//!   ecosystem's order, there is no target and no fix. An advisory that the target doesn't
//!   clear decidably keeps no fix. With no fix left, or when the target is not above the
//!   version in the ecosystem's own order, there is no target and no fix. When a range's type
//!   orders versions differently from the ecosystem (for example a SEMVER range on a package
//!   whose ecosystem's order is not SemVer's), or when a range ends at a `limit` event below
//!   its `fixed` event, the target can be higher than the lowest version that clears every
//!   advisory, or there can be no target.
//! - `versions` is in ascending order, each version once. Versions the ecosystem's scheme
//!   can't parse come last, in input order, and can't be evaluated.
//!
//! A fix-only ecosystem (Amazon Linux) is refused as an error: its advisories never say what is
//! not affected, so its versions can't be evaluated this way.
//!
//! A line that asks for more than [`MAX_ANSWERS`] answers (its versions times its advisories)
//! is refused as an error before any advisory is read. So is a line with an advisory id longer
//! than the OSV reader's limit (`karst_vulndb::MAX_ADVISORY_ID_BYTES`), since each id is repeated
//! once per version. These two caps bound how many answers a line gets and how long an id is.
//!
//! An answer also carries a fix, which can be as long as the OSV reader lets a version be, so the
//! caps keep the program's memory and output finite but not small, and they do not bound its
//! running time: a caller that reads advisories it does not trust runs the program under a
//! timeout and a memory limit.
//!
//! An error message never repeats the line's text.

use std::cmp::Ordering;
use std::collections::HashSet;

use karst_osv::Target;
use karst_osv::range::{AffectedRanges, Closing, Verdict};
use karst_osv::record::{self, Parsed};
use karst_version::{ParseError, Scheme};
use karst_vulndb::MAX_ADVISORY_ID_BYTES;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

/// The longest input line the program reads, without its newline.
pub(crate) const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// The most answers one line may ask for: its versions times its advisories, as the line gives
/// them, before duplicates are removed. A line of real advisory data asks for far fewer: the
/// most-advised packages have a few hundred advisories, and a line carries the versions one
/// project installs.
const MAX_ANSWERS: usize = 100_000;

/// The `modified` time every advisory is given: the reader needs one, and matching never reads it.
const MODIFIED: &str = "1970-01-01T00:00:00Z";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputLine<'a> {
    ecosystem: String,
    name: String,
    versions: Vec<String>,
    #[serde(borrow)]
    advisories: Vec<InputAdvisory<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputAdvisory<'a> {
    id: String,
    /// The entries as the line writes them, for the OSV reader to read: never built here.
    #[serde(borrow)]
    affected: &'a RawValue,
}

#[derive(Serialize)]
struct OutputLine<'a> {
    ecosystem: &'a str,
    name: &'a str,
    versions: Vec<OutputVersion<'a>>,
}

#[derive(Serialize)]
struct OutputVersion<'a> {
    version: &'a str,
    target: Option<String>,
    advisories: Vec<OutputAdvisory<'a>>,
}

#[derive(Serialize)]
struct OutputAdvisory<'a> {
    id: &'a str,
    verdict: &'static str,
    /// Present only with `affected`: `Some(None)` is written as `null`.
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<Option<String>>,
}

/// One advisory of the line: its id, and its entries for the line's ecosystem, or `None` when
/// it has none the reader keeps.
struct Advisory {
    id: String,
    entries: Option<Vec<AffectedRanges>>,
}

/// One advisory's verdict at one version.
enum Answer {
    Affected { fix: Option<String> },
    NotAffected,
    CannotEvaluate,
}

impl Answer {
    fn output(self, id: &str) -> OutputAdvisory<'_> {
        let (verdict, fix) = match self {
            Self::Affected { fix } => ("affected", Some(fix)),
            Self::NotAffected => ("not_affected", None),
            Self::CannotEvaluate => ("cannot_evaluate", None),
        };
        OutputAdvisory { id, verdict, fix }
    }
}

/// An advisory's verdict over its entries, before its fix is chosen.
#[derive(PartialEq, Eq)]
enum Status {
    Affected,
    NotAffected,
    CannotEvaluate,
}

/// One input line to one output line, both without the newline.
pub(crate) fn match_line(line: &str) -> Result<String, String> {
    let input: InputLine = serde_json::from_str(line).map_err(|e| shape_error(&e))?;
    let target = Target::parse(&input.ecosystem)
        .map_err(|_| "the ecosystem is not one this program can evaluate".to_owned())?;
    if target.fix_only() {
        return Err(
            "the ecosystem's advisories list fixes only, which this program cannot evaluate"
                .to_owned(),
        );
    }
    if !within_answer_cap(input.versions.len(), input.advisories.len()) {
        return Err("the line asks for more answers than this program gives".to_owned());
    }
    if input
        .advisories
        .iter()
        .any(|a| a.id.len() > MAX_ADVISORY_ID_BYTES)
    {
        return Err(format!(
            "an advisory id is longer than {MAX_ADVISORY_ID_BYTES} bytes"
        ));
    }
    // The value's text starts at its first byte, so this tells an array without building it.
    if !input
        .advisories
        .iter()
        .all(|a| a.affected.get().starts_with('['))
    {
        return Err("an advisory's affected is not a list".to_owned());
    }
    let scheme = target
        .scheme()
        .ok_or_else(|| "the ecosystem has no version comparator".to_owned())?;
    let advisories: Vec<Advisory> = input
        .advisories
        .into_iter()
        .map(|a| read_advisory(a, &target, scheme))
        .collect();

    let mut seen = HashSet::new();
    let unique: Vec<&str> = input
        .versions
        .iter()
        .map(String::as_str)
        .filter(|v| seen.insert(*v))
        .collect();
    let (mut parsed, unparsed): (Vec<&str>, Vec<&str>) =
        unique.into_iter().partition(|v| scheme.parse(v).is_ok());
    // Both sides parse, so the comparison has an answer; `Equal` is never taken.
    parsed.sort_by(|a, b| scheme.compare_str(a, b).unwrap_or(Ordering::Equal));

    let mut versions: Vec<OutputVersion<'_>> = parsed
        .into_iter()
        .map(|v| match_version(&advisories, v, scheme))
        .collect();
    versions.extend(unparsed.into_iter().map(|v| {
        OutputVersion {
            version: v,
            target: None,
            advisories: advisories
                .iter()
                .map(|a| Answer::CannotEvaluate.output(&a.id))
                .collect(),
        }
    }));
    let output = OutputLine {
        ecosystem: &input.ecosystem,
        name: &input.name,
        versions,
    };
    serde_json::to_string(&output).map_err(|_| "the result could not be written as JSON".to_owned())
}

/// Whether `versions` times `advisories` answers are within [`MAX_ANSWERS`].
fn within_answer_cap(versions: usize, advisories: usize) -> bool {
    versions
        .checked_mul(advisories)
        .is_some_and(|answers| answers <= MAX_ANSWERS)
}

/// Why a line is not the expected shape, without repeating any of it: serde_json's own message
/// can quote a value or a field name.
fn shape_error(e: &serde_json::Error) -> String {
    let what = match e.classify() {
        serde_json::error::Category::Syntax | serde_json::error::Category::Eof => "not valid JSON",
        serde_json::error::Category::Data => "a field is missing, unknown or of the wrong type",
        serde_json::error::Category::Io => "unreadable",
    };
    format!("{what} (column {})", e.column())
}

/// Parses one advisory with the OSV reader, so its size limits apply, keeping only the entries
/// for `target`.
fn read_advisory(advisory: InputAdvisory<'_>, target: &Target, scheme: Scheme) -> Advisory {
    let entries = serde_json::to_string(&advisory.id)
        .ok()
        .map(|id| {
            format!(
                r#"{{"id":{id},"modified":"{MODIFIED}","affected":{}}}"#,
                advisory.affected.get()
            )
        })
        .and_then(
            |text| match record::parse(text.as_bytes(), std::slice::from_ref(target)) {
                Parsed::Record(record) => Some(record.tables),
                Parsed::Unparsed(_) => None,
            },
        )
        .map(|tables| {
            tables
                .into_iter()
                .flat_map(|(_, entries)| entries)
                .map(|entry| AffectedRanges::new(&entry, Some(scheme)))
                .collect::<Vec<_>>()
        })
        .filter(|entries| !entries.is_empty());
    Advisory {
        id: advisory.id,
        entries,
    }
}

/// Every advisory's answer at `version`, a version the scheme parses, and its target.
fn match_version<'a>(
    advisories: &'a [Advisory],
    version: &'a str,
    scheme: Scheme,
) -> OutputVersion<'a> {
    let mut answers: Vec<Answer> = advisories
        .iter()
        .map(|a| match &a.entries {
            None => Answer::CannotEvaluate,
            Some(entries) => match status(entries, version) {
                Status::Affected => match fix(entries, version, scheme) {
                    Ok(fix) => Answer::Affected { fix },
                    Err(_) => Answer::CannotEvaluate,
                },
                Status::NotAffected => Answer::NotAffected,
                Status::CannotEvaluate => Answer::CannotEvaluate,
            },
        })
        .collect();
    let target = choose_target(advisories, &mut answers, version, scheme);
    OutputVersion {
        version,
        target,
        advisories: advisories
            .iter()
            .zip(answers)
            .map(|(a, answer)| answer.output(&a.id))
            .collect(),
    }
}

/// Affected when any entry includes `version`; otherwise cannot evaluate when any entry can't
/// tell; otherwise not affected.
fn status(entries: &[AffectedRanges], version: &str) -> Status {
    let mut cannot = false;
    for entry in entries {
        match entry.evaluate(version) {
            Verdict::Affected { .. } => return Status::Affected,
            Verdict::CannotEvaluate { .. } => cannot = true,
            Verdict::NotAffected => {}
        }
    }
    if cannot {
        Status::CannotEvaluate
    } else {
        Status::NotAffected
    }
}

/// The fix of an advisory that affects `version`: `None` when a range that contains it has no
/// later `fixed` event, or when no range contains it; otherwise the highest of the ranges'
/// fixes. An error when the scheme can't read a fix, or two fixes can't be compared.
fn fix(
    entries: &[AffectedRanges],
    version: &str,
    scheme: Scheme,
) -> Result<Option<String>, ParseError> {
    let mut fixes = Vec::new();
    for entry in entries {
        match entry.closing(version) {
            Closing::Unfixed => return Ok(None),
            Closing::Outside => {}
            Closing::Fixed(list) => fixes.extend(list),
        }
    }
    highest(fixes, scheme)
}

/// The highest of `versions` in the scheme's order, the first of equals; `None` when empty. An
/// error when the scheme can't read one of them, a lone one included.
fn highest(
    versions: impl IntoIterator<Item = String>,
    scheme: Scheme,
) -> Result<Option<String>, ParseError> {
    let mut best: Option<String> = None;
    for v in versions {
        best = match best {
            Some(b) if scheme.compare_str(&v, &b)? != Ordering::Greater => Some(b),
            Some(_) => Some(v),
            // A lone version is parsed too, so a fix the scheme can't read is never handed on.
            None => scheme.parse(&v).map(|_| Some(v))?,
        };
    }
    Ok(best)
}

/// The target for `version`, dropping the fix of every advisory the target doesn't clear. When
/// there is no target, no advisory keeps a fix; a comparison that fails gives no target.
fn choose_target(
    advisories: &[Advisory],
    answers: &mut [Answer],
    version: &str,
    scheme: Scheme,
) -> Option<String> {
    let fixes = answers.iter().filter_map(|answer| match answer {
        Answer::Affected { fix: Some(fix) } => Some(fix.clone()),
        _ => None,
    });
    let candidate = match highest(fixes, scheme).and_then(|start| match start {
        Some(start) => rise(advisories, start, scheme),
        None => Ok(None),
    }) {
        Ok(Some(candidate)) => candidate,
        Ok(None) | Err(_) => {
            drop_fixes(answers);
            return None;
        }
    };
    let mut kept = false;
    for (advisory, answer) in advisories.iter().zip(answers.iter_mut()) {
        if let (Some(entries), Answer::Affected { fix: fix @ Some(_) }) =
            (&advisory.entries, answer)
        {
            if status(entries, &candidate) == Status::NotAffected {
                kept = true;
            } else {
                *fix = None;
            }
        }
    }
    if !kept {
        return None;
    }
    if scheme.compare_str(&candidate, version) == Ok(Ordering::Greater) {
        Some(candidate)
    } else {
        drop_fixes(answers);
        None
    }
}

/// Raises `candidate` through the `fixed` events of every range, of every advisory on the line,
/// that contains it, until none does. A `fixed` event the scheme can't compare with the
/// candidate is not used. When it stops at a candidate that a range still holds and that range's
/// `fixed` event is not above it in the scheme's order, there is no target (`None`). It only
/// rises, through a finite set of events, so it ends.
fn rise(
    advisories: &[Advisory],
    start: String,
    scheme: Scheme,
) -> Result<Option<String>, ParseError> {
    let mut candidate = start;
    loop {
        let mut above = Vec::new();
        let mut held = false;
        for entry in advisories
            .iter()
            .filter_map(|a| a.entries.as_deref())
            .flatten()
        {
            if let Closing::Fixed(list) = entry.closing(&candidate) {
                for fixed in list {
                    match scheme.compare_str(&fixed, &candidate) {
                        Ok(Ordering::Greater) => above.push(fixed),
                        Ok(_) => held = true,
                        Err(_) => {}
                    }
                }
            }
        }
        match highest(above, scheme)? {
            Some(next) => candidate = next,
            None if held => return Ok(None),
            None => return Ok(Some(candidate)),
        }
    }
}

fn drop_fixes(answers: &mut [Answer]) {
    for answer in answers {
        if let Answer::Affected { fix } = answer {
            *fix = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// `match_line` on `input`, its output parsed back.
    fn run(input: &Value) -> Result<Value, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(&match_line(&input.to_string())?)?)
    }

    /// A line for package `pkg` of `ecosystem`.
    fn line(ecosystem: &str, versions: &[&str], advisories: Vec<Value>) -> Value {
        json!({"ecosystem": ecosystem, "name": "pkg", "versions": versions,
               "advisories": advisories})
    }

    fn npm(versions: &[&str], advisories: Vec<Value>) -> Value {
        line("npm", versions, advisories)
    }

    fn advisory(id: &str, affected: Vec<Value>) -> Value {
        json!({"id": id, "affected": affected})
    }

    /// An entry for package `pkg` of `ecosystem`, with these ranges and listed versions.
    fn entry(ecosystem: &str, ranges: Vec<Value>, versions: &[&str]) -> Value {
        json!({"package": {"ecosystem": ecosystem, "name": "pkg"}, "ranges": ranges,
               "versions": versions})
    }

    /// A SEMVER range: `(kind, version)` events.
    fn semver(events: &[(&str, &str)]) -> Value {
        let events: Vec<Value> = events.iter().map(|(k, v)| json!({ *k: v })).collect();
        json!({"type": "SEMVER", "events": events})
    }

    /// An advisory with one entry of one SEMVER range.
    fn ranged(ecosystem: &str, id: &str, events: &[(&str, &str)]) -> Value {
        advisory(id, vec![entry(ecosystem, vec![semver(events)], &[])])
    }

    fn a() -> Value {
        ranged("npm", "A", &[("introduced", "0"), ("fixed", "1.5.0")])
    }

    fn c() -> Value {
        ranged("npm", "C", &[("introduced", "0")])
    }

    /// A SEMVER range that closes at 2.0.0 and a GIT range with no fix, in one entry.
    fn n() -> Value {
        let git = json!({"type": "GIT", "events": [{"introduced": "abc"}]});
        let range = semver(&[("introduced", "0"), ("fixed", "2.0.0")]);
        advisory("N", vec![entry("npm", vec![range, git], &[])])
    }

    fn affected(id: &str, fix: Option<&str>) -> Value {
        json!({"id": id, "verdict": "affected", "fix": fix})
    }

    fn not_affected(id: &str) -> Value {
        json!({"id": id, "verdict": "not_affected"})
    }

    fn cannot(id: &str) -> Value {
        json!({"id": id, "verdict": "cannot_evaluate"})
    }

    fn version(v: &str, target: Option<&str>, advisories: Vec<Value>) -> Value {
        json!({"version": v, "target": target, "advisories": advisories})
    }

    fn out(ecosystem: &str, versions: Vec<Value>) -> Value {
        json!({"ecosystem": ecosystem, "name": "pkg", "versions": versions})
    }

    #[test]
    fn contract_example() -> TestResult {
        let input = json!({"ecosystem": "npm", "name": "lodash", "versions": ["4.17.20", "3.10.1"],
         "advisories": [{"id": "GHSA-35jh-r3h4-6jhm", "affected": [
           {"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [{"type": "SEMVER",
             "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}]});
        let want = json!({"ecosystem": "npm", "name": "lodash", "versions": [
          {"version": "3.10.1", "target": "4.17.21", "advisories": [
            {"id": "GHSA-35jh-r3h4-6jhm", "verdict": "affected", "fix": "4.17.21"}]},
          {"version": "4.17.20", "target": "4.17.21", "advisories": [
            {"id": "GHSA-35jh-r3h4-6jhm", "verdict": "affected", "fix": "4.17.21"}]}]});
        assert_eq!(run(&input)?, want);
        Ok(())
    }

    #[test]
    fn target_moves_past_a_second_advisory() -> TestResult {
        let b = ranged("npm", "B", &[("introduced", "1.2.0"), ("fixed", "2.0.0")]);
        let want = out(
            "npm",
            vec![version(
                "1.0.0",
                Some("2.0.0"),
                vec![affected("A", Some("1.5.0")), not_affected("B")],
            )],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![a(), b]))?, want);
        Ok(())
    }

    #[test]
    fn unfixed_advisory_plays_no_part() -> TestResult {
        let want = out(
            "npm",
            vec![version(
                "1.0.0",
                Some("1.5.0"),
                vec![affected("A", Some("1.5.0")), affected("C", None)],
            )],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![a(), c()]))?, want);
        Ok(())
    }

    #[test]
    fn no_fix_no_target() -> TestResult {
        let want = out(
            "npm",
            vec![version("1.0.0", None, vec![affected("C", None)])],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![c()]))?, want);
        Ok(())
    }

    #[test]
    fn reopened_range_is_not_claimed() -> TestResult {
        let k = ranged(
            "npm",
            "K",
            &[
                ("introduced", "0"),
                ("fixed", "2.0.0"),
                ("introduced", "3.0.0"),
            ],
        );
        let l = ranged("npm", "L", &[("introduced", "0"), ("fixed", "3.0.0")]);
        let want = out(
            "npm",
            vec![version(
                "1.0.0",
                Some("3.0.0"),
                vec![affected("K", None), affected("L", Some("3.0.0"))],
            )],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![k, l]))?, want);
        Ok(())
    }

    #[test]
    fn listed_target_gives_no_target() -> TestResult {
        let range = semver(&[("introduced", "0"), ("fixed", "2.0.0")]);
        let m = advisory("M", vec![entry("npm", vec![range], &["2.0.0"])]);
        let want = out(
            "npm",
            vec![version("1.0.0", None, vec![affected("M", None)])],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![m]))?, want);
        Ok(())
    }

    #[test]
    fn undecided_target_gives_no_target() -> TestResult {
        let want = out(
            "npm",
            vec![version("1.0.0", None, vec![affected("N", None)])],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![n()]))?, want);
        Ok(())
    }

    #[test]
    fn dropped_fix_keeps_the_target() -> TestResult {
        let want = out(
            "npm",
            vec![version(
                "1.0.0",
                Some("2.0.0"),
                vec![affected("A", Some("1.5.0")), affected("N", None)],
            )],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![a(), n()]))?, want);
        Ok(())
    }

    #[test]
    fn target_not_above_the_version_gives_no_target() -> TestResult {
        // SemVer puts 1.0.0-1 below 1.0.0; PEP 440 reads it as a post-release of 1.0.0.
        let p = ranged("PyPI", "P", &[("introduced", "0"), ("fixed", "1.0.0")]);
        let want = out(
            "PyPI",
            vec![version("1.0.0-1", None, vec![affected("P", None)])],
        );
        assert_eq!(run(&line("PyPI", &["1.0.0-1"], vec![p]))?, want);
        Ok(())
    }

    #[test]
    fn last_affected_gives_no_fix() -> TestResult {
        let d = ranged(
            "npm",
            "D",
            &[("introduced", "0"), ("last_affected", "1.2.0")],
        );
        let want = out(
            "npm",
            vec![version("1.0.0", None, vec![affected("D", None)])],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![d]))?, want);
        Ok(())
    }

    #[test]
    fn listed_version_gives_no_fix() -> TestResult {
        let e = advisory("E", vec![entry("npm", vec![], &["1.0.0"])]);
        let want = out(
            "npm",
            vec![version("1.0.0", None, vec![affected("E", None)])],
        );
        assert_eq!(run(&npm(&["1.0.0"], vec![e]))?, want);
        Ok(())
    }

    #[test]
    fn two_entries_of_one_advisory() -> TestResult {
        let low = semver(&[("introduced", "0"), ("fixed", "1.2.5")]);
        let high = semver(&[("introduced", "2.0.0"), ("fixed", "2.1.1")]);
        let f = advisory(
            "F",
            vec![entry("npm", vec![low], &[]), entry("npm", vec![high], &[])],
        );
        let want = out(
            "npm",
            vec![
                version("1.0.0", Some("1.2.5"), vec![affected("F", Some("1.2.5"))]),
                version("2.0.5", Some("2.1.1"), vec![affected("F", Some("2.1.1"))]),
            ],
        );
        assert_eq!(run(&npm(&["2.0.5", "1.0.0"], vec![f]))?, want);
        Ok(())
    }

    #[test]
    fn unparseable_version_is_last() -> TestResult {
        let want = out(
            "npm",
            vec![
                version("1.0.0", Some("1.5.0"), vec![affected("A", Some("1.5.0"))]),
                version("2.0.0", None, vec![not_affected("A")]),
                version("banana", None, vec![cannot("A")]),
            ],
        );
        assert_eq!(run(&npm(&["2.0.0", "banana", "1.0.0"], vec![a()]))?, want);
        Ok(())
    }

    #[test]
    fn unusable_advisory_cannot_evaluate() -> TestResult {
        let g = ranged("npm", "G", &[("fixed", "1.0.0")]);
        let want = out(
            "npm",
            vec![
                version("0.5.0", None, vec![cannot("G")]),
                version("2.0.0", None, vec![cannot("G")]),
            ],
        );
        assert_eq!(run(&npm(&["2.0.0", "0.5.0"], vec![g]))?, want);
        Ok(())
    }

    #[test]
    fn other_ecosystem_entry_cannot_evaluate() -> TestResult {
        let h = ranged("PyPI", "H", &[("introduced", "0"), ("fixed", "2.0.0")]);
        let want = out("npm", vec![version("1.0.0", None, vec![cannot("H")])]);
        assert_eq!(run(&npm(&["1.0.0"], vec![h]))?, want);
        Ok(())
    }

    #[test]
    fn pep440_order() -> TestResult {
        let want = out(
            "PyPI",
            vec![
                version("1.0rc1", None, vec![]),
                version("2.0", None, vec![]),
            ],
        );
        assert_eq!(run(&line("PyPI", &["2.0", "1.0rc1"], vec![]))?, want);
        Ok(())
    }

    #[test]
    fn go_pseudo_version() -> TestResult {
        let pseudo = "v0.0.0-20190308221718-c2843e01d9a2";
        let fixed = "0.0.0-20200124225646-8b5121be2f68";
        let i = ranged("Go", "I", &[("introduced", "0"), ("fixed", fixed)]);
        let j = ranged("Go", "J", &[("introduced", "2.0.0"), ("fixed", "2.0.1")]);
        let want = out(
            "Go",
            vec![
                version(
                    pseudo,
                    Some(fixed),
                    vec![affected("I", Some(fixed)), not_affected("J")],
                ),
                version(
                    "v2.0.0+incompatible",
                    Some("2.0.1"),
                    vec![not_affected("I"), affected("J", Some("2.0.1"))],
                ),
            ],
        );
        let input = line("Go", &["v2.0.0+incompatible", pseudo], vec![i, j]);
        assert_eq!(run(&input)?, want);
        Ok(())
    }

    #[test]
    fn osv_names_are_accepted() {
        for ecosystem in ["Go", "crates.io", "RubyGems", "Packagist", "NuGet"] {
            let fix = ranged(ecosystem, "A", &[("introduced", "0"), ("fixed", "1.5.0")]);
            let input = line(ecosystem, &["1.0.0"], vec![fix]);
            assert!(match_line(&input.to_string()).is_ok(), "{ecosystem}");
        }
    }

    #[test]
    fn unknown_ecosystem_is_an_error() {
        let input = line("Maven2", &["1.0.0"], vec![]).to_string();
        let result = match_line(&input);
        assert!(result.is_err());
        assert!(!result.err().unwrap_or_default().contains("Maven2"));
    }

    #[test]
    fn fix_only_ecosystem_is_refused() {
        let input = |ecosystem: &str| {
            let fix = advisory(
                "A",
                vec![
                    json!({"package": {"ecosystem": ecosystem, "name": "leaky-name"},
                            "ranges": [{"type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]}),
                ],
            );
            json!({"ecosystem": ecosystem, "name": "leaky-name", "versions": ["9.8.7"],
                   "advisories": [fix]})
            .to_string()
        };
        let refused = match_line(&input("Amazon Linux:2023"));
        assert!(refused.is_err());
        let message = refused.err().unwrap_or_default();
        assert!(!message.contains("leaky-name"), "{message}");
        assert!(!message.contains("9.8.7"), "{message}");
        // A distribution table that says what is not affected is evaluated.
        assert!(match_line(&input("Debian:12")).is_ok());
    }

    #[test]
    fn line_limit() {
        // The integration tests state this number, since they can't import it.
        assert_eq!(MAX_LINE_BYTES, 16 * 1024 * 1024);
    }

    #[test]
    fn answer_cap_boundary() {
        assert_eq!(MAX_ANSWERS, 100_000);
        assert!(within_answer_cap(1_000, 100));
        assert!(!within_answer_cap(1_001, 100));
        assert!(!within_answer_cap(100, 1_001));
        assert!(!within_answer_cap(usize::MAX, 2));
    }

    #[test]
    fn too_many_answers_is_refused() {
        let versions: Vec<String> = (0..1_001).map(|i| format!("1.0.{i}")).collect();
        let advisories: Vec<Value> = (0..100)
            .map(|i| advisory(&format!("A-{i}"), vec![]))
            .collect();
        let input = json!({"ecosystem": "npm", "name": "leaky-name", "versions": versions,
                           "advisories": advisories});
        let result = match_line(&input.to_string());
        assert!(result.is_err());
        let message = result.err().unwrap_or_default();
        assert!(!message.contains("leaky-name"), "{message}");
        assert!(!message.contains("1.0."), "{message}");
    }

    #[test]
    fn answers_at_the_cap_are_given() {
        let versions: Vec<String> = (0..1_000).map(|i| format!("1.0.{i}")).collect();
        let advisories: Vec<Value> = (0..100)
            .map(|i| advisory(&format!("A-{i}"), vec![]))
            .collect();
        let input = json!({"ecosystem": "npm", "name": "leaky-name", "versions": versions,
                           "advisories": advisories});
        assert!(match_line(&input.to_string()).is_ok());
    }

    #[test]
    fn unorderable_fixes_cannot_evaluate() -> TestResult {
        // PEP 440 can't read the SEMVER range's fix, so the two fixes can't be ordered.
        let eco = json!({"type": "ECOSYSTEM",
                         "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]});
        let sem = semver(&[("introduced", "0"), ("fixed", "3.0.0-foo")]);
        let q = advisory("Q", vec![entry("PyPI", vec![eco, sem], &[])]);
        let want = out("PyPI", vec![version("1.0.0", None, vec![cannot("Q")])]);
        assert_eq!(run(&line("PyPI", &["1.0.0"], vec![q]))?, want);
        Ok(())
    }

    #[test]
    fn malformed_line_is_an_error() {
        assert!(match_line(r#"{"ecosystem": "npm""#).is_err());
    }

    /// `match_line` on a line written by hand, its output parsed back.
    fn run_text(line: &str) -> Result<Value, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(&match_line(line)?)?)
    }

    #[test]
    fn duplicate_field_in_an_entry_cannot_evaluate() -> TestResult {
        let input = r#"{"ecosystem": "npm", "name": "pkg", "versions": ["1.0.0"],
            "advisories": [{"id": "V", "affected": [{"package": {"ecosystem": "npm",
            "name": "pkg"}, "ranges": [], "versions": ["1.0.0"], "versions": ["2.0.0"]}]}]}"#;
        let want = out("npm", vec![version("1.0.0", None, vec![cannot("V")])]);
        assert_eq!(run_text(input)?, want);
        Ok(())
    }

    #[test]
    fn affected_past_the_reader_cap_cannot_evaluate() -> TestResult {
        let entry = r#"{"package": {"ecosystem": "npm", "name": "pkg"}, "versions": ["1.0.0"]}"#;
        let entries = vec![entry; karst_vulndb::MAX_AFFECTED + 1].join(",");
        let input = format!(
            r#"{{"ecosystem": "npm", "name": "pkg", "versions": ["1.0.0"],
                "advisories": [{{"id": "W", "affected": [{entries}]}}]}}"#
        );
        let want = out("npm", vec![version("1.0.0", None, vec![cannot("W")])]);
        assert_eq!(run_text(&input)?, want);
        Ok(())
    }

    #[test]
    fn affected_not_an_array_is_an_error() {
        let input = r#"{"ecosystem": "npm", "name": "pkg", "versions": ["1.0.0"],
            "advisories": [{"id": "X", "affected": {}}]}"#;
        assert!(match_line(input).is_err());
    }

    #[test]
    fn advisory_id_past_the_reader_limit_is_an_error() {
        let long = "x".repeat(karst_vulndb::MAX_ADVISORY_ID_BYTES + 1);
        let input = npm(
            &["1.0.0"],
            vec![ranged("npm", &long, &[("introduced", "0")])],
        );
        let result = match_line(&input.to_string());
        assert!(result.is_err());
        let message = result.err().unwrap_or_default();
        assert!(!message.contains(&long), "{message}");
    }

    #[test]
    fn advisory_id_at_the_reader_limit_is_evaluated() -> TestResult {
        let id = "x".repeat(karst_vulndb::MAX_ADVISORY_ID_BYTES);
        let input = npm(&["1.0.0"], vec![ranged("npm", &id, &[("introduced", "0")])]);
        let want = out(
            "npm",
            vec![version("1.0.0", None, vec![affected(&id, None)])],
        );
        assert_eq!(run(&input)?, want);
        Ok(())
    }

    #[test]
    fn unreadable_lone_fix_cannot_evaluate() -> TestResult {
        // PEP 440 can't read the SEMVER range's only fix.
        let s = ranged("PyPI", "S", &[("introduced", "0"), ("fixed", "3.0.0-foo")]);
        let want = out("PyPI", vec![version("1.0.0", None, vec![cannot("S")])]);
        assert_eq!(run(&line("PyPI", &["1.0.0"], vec![s]))?, want);
        Ok(())
    }

    #[test]
    fn unreadable_fix_keeps_another_advisory_fix() -> TestResult {
        let s = ranged("PyPI", "S", &[("introduced", "0"), ("fixed", "3.0.0-foo")]);
        let eco = json!({"type": "ECOSYSTEM",
                         "events": [{"introduced": "0"}, {"fixed": "4.0.0"}]});
        let t = advisory("T", vec![entry("PyPI", vec![eco], &[])]);
        let want = out(
            "PyPI",
            vec![version(
                "1.0.0",
                Some("4.0.0"),
                vec![cannot("S"), affected("T", Some("4.0.0"))],
            )],
        );
        assert_eq!(run(&line("PyPI", &["1.0.0"], vec![s, t]))?, want);
        Ok(())
    }

    #[test]
    fn unreadable_fix_keeps_a_lower_fix_of_another_advisory() -> TestResult {
        // The other advisory's fix is below the unreadable one, which the target skips.
        let s = ranged("PyPI", "S", &[("introduced", "0"), ("fixed", "3.0.0-foo")]);
        let eco = json!({"type": "ECOSYSTEM",
                         "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]});
        let t = advisory("T", vec![entry("PyPI", vec![eco], &[])]);
        let want = out(
            "PyPI",
            vec![version(
                "1.0.0",
                Some("2.0.0"),
                vec![cannot("S"), affected("T", Some("2.0.0"))],
            )],
        );
        assert_eq!(run(&line("PyPI", &["1.0.0"], vec![s, t]))?, want);
        Ok(())
    }

    #[test]
    fn skipped_unreadable_fix_does_not_clear() -> TestResult {
        // The candidate 2.0.0 is still inside the SEMVER range, whose fix PEP 440 can't read.
        let eco = json!({"type": "ECOSYSTEM",
                         "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]});
        let sem = semver(&[("introduced", "1.5.0"), ("fixed", "3.0.0-foo")]);
        let u = advisory("U", vec![entry("PyPI", vec![eco, sem], &[])]);
        let want = out(
            "PyPI",
            vec![version("1.0.0", None, vec![affected("U", None)])],
        );
        assert_eq!(run(&line("PyPI", &["1.0.0"], vec![u]))?, want);
        Ok(())
    }

    /// An ECOSYSTEM range fixed at `1.0.0-1`, which PEP 440 reads as a post-release of 1.0.0.
    fn held_a() -> Value {
        let eco = json!({"type": "ECOSYSTEM",
                         "events": [{"introduced": "0"}, {"fixed": "1.0.0-1"}]});
        advisory("A", vec![entry("PyPI", vec![eco], &[])])
    }

    /// A SEMVER range that holds `1.0.0-1` below `1.0.0`, where its next `fixed` event is.
    fn held_b() -> Value {
        ranged(
            "PyPI",
            "B",
            &[
                ("introduced", "1.0.0-1"),
                ("fixed", "1.0.0"),
                ("introduced", "1.0.0"),
                ("fixed", "2.0.0"),
            ],
        )
    }

    #[test]
    fn held_target_gives_no_target() -> TestResult {
        // B contains the candidate 1.0.0-1, and its fix 1.0.0 is below it in PEP 440's order.
        let want = out(
            "PyPI",
            vec![version(
                "0.9.0",
                None,
                vec![affected("A", None), not_affected("B")],
            )],
        );
        assert_eq!(
            run(&line("PyPI", &["0.9.0"], vec![held_a(), held_b()]))?,
            want
        );
        let want = out(
            "PyPI",
            vec![version(
                "0.9.0",
                None,
                vec![not_affected("B"), affected("A", None)],
            )],
        );
        assert_eq!(
            run(&line("PyPI", &["0.9.0"], vec![held_b(), held_a()]))?,
            want
        );
        Ok(())
    }

    #[test]
    fn held_range_left_through_another_advisory_keeps_the_target() -> TestResult {
        // C lifts the candidate out of B's range, so B holding it does no harm.
        let eco = json!({"type": "ECOSYSTEM",
                         "events": [{"introduced": "1.0.0"}, {"fixed": "3.0.0"}]});
        let c = advisory("C", vec![entry("PyPI", vec![eco], &[])]);
        let want = out(
            "PyPI",
            vec![version(
                "0.9.0",
                Some("3.0.0"),
                vec![
                    affected("A", Some("1.0.0-1")),
                    not_affected("B"),
                    not_affected("C"),
                ],
            )],
        );
        assert_eq!(
            run(&line("PyPI", &["0.9.0"], vec![held_a(), held_b(), c]))?,
            want
        );
        Ok(())
    }
}
