//! The reduced image configuration.
//!
//! An image's configuration blob holds its environment variable values and its whole build
//! history, `RUN` lines and build arguments included. [`reduce`] reads the verified bytes in
//! memory and keeps only the contract's fields:
//! - the executable of the entrypoint (or, without one, of the command), never an argument;
//! - the working directory, user, labels and exposed ports;
//! - environment variable **names**;
//! - the history's `COPY`, `ADD` and `WORKDIR` steps. Every other history entry is dropped
//!   unread beyond its first word.
//!
//! Nothing it returns holds any other part of the configuration. Its errors are fixed
//! descriptions ([`Unreadable`]) that name at most a field, never a value: a configuration that
//! does not parse is never echoed. Within a kept step, two things that can carry content are
//! dropped too: a heredoc source (`COPY <<EOF`) leaves the step with no sources, and a remote
//! URL source keeps only its scheme and host ([`remote`]). A step that can't be read safely is
//! kept without its paths and counted ([`Reduced::unreadable_steps`]), never guessed at.
//!
//! Two history formats are recognized, by their `created_by`:
//! - **BuildKit** (and kaniko and others that record the instruction as written):
//!   `COPY --from=build /out/app /usr/local/bin/ # buildkit`, `WORKDIR /app`;
//! - **the legacy builder**: `<shell> #(nop) COPY file:<hash> in /app/ `, where `<shell>` is the
//!   configured `SHELL` (`/bin/sh -c` by default; `/bin/bash -c`, `powershell -Command` after a
//!   `SHELL` instruction). It records a content hash (`file:`, `dir:` or `multi:`) instead of
//!   the source paths, and never `--from`. Its `--chown` is written straight before the hash,
//!   with no space (`fmt.Sprintf("%s %s%s in %s ", cmd, chownComment, srcHash, dest)` in
//!   moby's `performCopy`): `COPY --chown=1000:1000file:<hash> in /app `.
//!
//! **Which steps are read.** A step is kept only when its paths can be told apart exactly:
//! - a `WORKDIR`: everything after the word is the one path, spaces included;
//! - the legacy hashed form: the hash has no space, so the destination is everything after the
//!   first ` in `, spaces included;
//! - a JSON list (`COPY ["a b", "/c d/"]`), as kaniko and others write it;
//! - a space-separated `COPY` or `ADD` with **exactly one source word and one destination
//!   word**. BuildKit joins decoded paths with single spaces, so a path with a space can't be
//!   told from two paths: `COPY ["app", "/opt/my app/"]` and `COPY app /opt/my app/` record
//!   the same line. Two words can only be one source and one destination; three or more can
//!   be split several ways, any of which could be what was built. Such a step, multi-source
//!   copies included (`COPY package.json yarn.lock ./`), is not given paths that may be
//!   wrong. The same holds for a legacy line without a hash whose source part has more than
//!   one word.
//!
//! A `COPY`, `ADD` or `WORKDIR` that can't be read this way is **kept without its paths**: its
//! op and its layer stay, so the files it added still belong to a build step, but it has an
//! empty `dest_raw` and no `dest_abs`. (A one-line heredoc step is different: it loses only its
//! sources, and keeps its destination.) What else it keeps depends on why it can't be read:
//! - one spanning lines, one with no destination, an empty JSON-list destination or a JSON
//!   list that doesn't parse: nothing else, since none of its text can be located safely: no
//!   sources, an unknown origin and no flags;
//! - a one-line step whose only problem is its space-joined paths (above): its flags are read
//!   as for any step (`--from` makes its origin a stage; `--parents`, `--exclude`), and its
//!   sources hold only the reduced `scheme://host` form ([`remote`]) of each path word, other
//!   than the last, that is a remote URL, so a consumer can see the step fetched something
//!   remote. Every other path word is dropped. The last word always belongs to the
//!   destination, however the words are split; a URL word before it could, in some split, be
//!   part of a path with a space, but its reduced form says no more than a readable step's.
//!
//! An unreadable `WORKDIR` leaves the directory in effect unknown: every relative destination
//! after it has no `dest_abs` until an absolute `WORKDIR` ([`Destinations`], the store's own
//! rule). An unreadable `COPY` or `ADD` marked `empty_layer` made no layer to attribute: it is
//! dropped rather than kept (keeping it would leave one copy step without a layer, which
//! the store refuses unless every step goes without one). Every unreadable step, kept or
//! dropped, is counted for the image's `analysis` gap.
//!
//! A legacy `#(nop)` marker inside a `RUN` command (`/bin/sh -c echo x #(nop) COPY …`) is not
//! taken for one: the words before the marker must look like a shell and its option (no `=`,
//! quote or `|`, ending in an option such as `-c`, `-Command` or `/C`). A `RUN` that still forges
//! one was written so by the image's author, who controls the history anyway: the forged step
//! is no worse than a real one, and its text is a comment the author wrote, not a command's.

use std::collections::{BTreeMap, BTreeSet};

use karst_base::artifact::{
    Destinations, ImageConfig, ImageStep, MAX_PATH_BYTES, Origin, REMOTE_MARK, StepOp,
};
use serde_json::{Map, Value};

use crate::digest::parse_digest;

/// The executable named by one exec-form argument, such as the first element of an ECS
/// `entryPoint`: the whole element, and only when it plainly is a path or program name. A
/// word with `=` may be a `NAME=value` assignment, and whitespace, quoting, escaping or
/// expansion means it is not one plain argv word: any of these could carry part of a secret,
/// so the executable is then unknown rather than guessed. Arguments are never kept.
pub fn executable(argument: &str) -> Option<String> {
    let plain = !argument.is_empty()
        && !argument
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '=' | '"' | '\'' | '\\' | '$' | '`'));
    plain.then(|| argument.to_owned())
}

/// Why a configuration could not be reduced: a fixed description naming at most a field.
pub type Unreadable = &'static str;

/// Why a configuration's steps have no layer (`layer` is then null for every
/// step).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unpaired {
    /// The history's layer-producing entries (`empty_layer` false) and `rootfs.diff_ids`
    /// differ in number.
    Counts { history: usize, diff_ids: usize },
    /// A `COPY` or `ADD` entry is marked `empty_layer`, so it produced no layer to pair with.
    EmptyCopy,
    /// A diff ID is not a SHA-256 digest.
    BadDiffId,
    /// `rootfs.diff_ids` and the image's manifest list different numbers of layers.
    Manifest { diff_ids: usize, layers: usize },
}

impl Unpaired {
    pub fn describe(self) -> String {
        match self {
            Self::Counts { history, diff_ids } => format!(
                "its build history records {history} layer-producing steps, but its rootfs lists \
                 {diff_ids} layer diff IDs"
            ),
            Self::EmptyCopy => {
                "its build history marks a COPY or ADD step as producing no layer".to_owned()
            }
            Self::BadDiffId => {
                "its rootfs lists a layer diff ID that is not a SHA-256 digest".to_owned()
            }
            Self::Manifest { diff_ids, layers } => format!(
                "its rootfs lists {diff_ids} layer diff IDs, but its manifest lists {layers} \
                 layers"
            ),
        }
    }
}

/// A configuration, reduced.
#[derive(Debug, Clone)]
pub struct Reduced {
    pub config: ImageConfig,
    /// Set when the history and `rootfs.diff_ids` don't pair up: every step's `layer` is then
    /// `None`, and the image gets an `analysis` gap.
    pub unpaired: Option<Unpaired>,
    /// `COPY`, `ADD` and `WORKDIR` entries that could not be read safely: kept without their
    /// paths, or dropped when a `COPY` or `ADD` made no layer (module doc).
    pub unreadable_steps: usize,
    /// How many diff IDs `rootfs` lists.
    diff_ids: usize,
}

impl Reduced {
    /// This reduction for an image whose manifest lists `layers` layers: unpaired, every
    /// `layer` dropped, when the diff IDs don't match them in number.
    pub fn for_manifest(&self, layers: usize) -> Self {
        let mut out = self.clone();
        if out.unpaired.is_none() && out.diff_ids != layers {
            out.unpaired = Some(Unpaired::Manifest {
                diff_ids: out.diff_ids,
                layers,
            });
            for step in &mut out.config.steps {
                step.layer = None;
            }
        }
        out
    }
}

/// The platform an image's configuration states: its `os` and
/// `architecture`, each kept only when it is a short word of letters, digits, `.`, `_` or `-`.
/// A reference that names one image, not an index, offers no platform choice, so this is the
/// only way to know what the image was built for. Read from the verified bytes before
/// [`reduce`], which does not keep it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatedPlatform {
    pub os: Option<String>,
    pub architecture: Option<String>,
}

pub fn stated_platform(bytes: &[u8]) -> Option<StatedPlatform> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let word = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|w| {
                !w.is_empty()
                    && w.len() <= 32
                    && w.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            .map(str::to_owned)
    };
    Some(StatedPlatform {
        os: word("os"),
        architecture: word("architecture"),
    })
}

/// Reduces a verified configuration blob.
pub fn reduce(bytes: &[u8]) -> Result<Reduced, Unreadable> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "it is not JSON")?;
    let root = value.as_object().ok_or("it is not a JSON object")?;
    let config = object(root.get("config"), "`config` is not an object")?;
    let field = |name: &str| config.and_then(|c| c.get(name));

    let entrypoint = strings(
        field("Entrypoint"),
        "`config.Entrypoint` is not a list of strings",
    )?;
    let cmd = strings(field("Cmd"), "`config.Cmd` is not a list of strings")?;
    // Docker runs the entrypoint with the command as its arguments, or the command alone. A
    // first word that isn't plain gives no executable, and no gap, as for ECS.
    let entrypoint = entrypoint
        .first()
        .or_else(|| cmd.first())
        .and_then(|e| executable(e));
    let workdir = text(field("WorkingDir"), "`config.WorkingDir` is not a string")?
        .filter(|w| !w.is_empty())
        .map(str::to_owned);
    let user = text(field("User"), "`config.User` is not a string")?
        .filter(|u| !u.is_empty())
        .map(str::to_owned);
    let mut labels = BTreeMap::new();
    for (name, value) in object(field("Labels"), "`config.Labels` is not an object")?
        .into_iter()
        .flatten()
    {
        let value = value
            .as_str()
            .ok_or("a value in `config.Labels` is not a string")?;
        labels.insert(name.clone(), value.to_owned());
    }
    let exposed_ports: BTreeSet<String> = object(
        field("ExposedPorts"),
        "`config.ExposedPorts` is not an object",
    )?
    .into_iter()
    .flat_map(Map::keys)
    .cloned()
    .collect();
    // `NAME=value`: the name only. An entry with no `=` is not an assignment, and is dropped.
    let env_names: BTreeSet<String> =
        strings(field("Env"), "`config.Env` is not a list of strings")?
            .into_iter()
            .filter_map(|entry| entry.split_once('=').map(|(name, _)| name))
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();

    let rootfs = object(root.get("rootfs"), "`rootfs` is not an object")?;
    let diff_ids = strings(
        rootfs.and_then(|r| r.get("diff_ids")),
        "`rootfs.diff_ids` is not a list of strings",
    )?;
    let mut entries = Vec::new();
    for entry in list(root.get("history"), "`history` is not a list")? {
        let entry = entry
            .as_object()
            .ok_or("an entry of `history` is not an object")?;
        let empty = match entry.get("empty_layer") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(empty)) => *empty,
            Some(_) => return Err("an entry's `empty_layer` in `history` is not true or false"),
        };
        let created_by = text(
            entry.get("created_by"),
            "an entry's `created_by` in `history` is not a string",
        )?;
        entries.push((created_by.map_or(Entry::Other, parse_step), empty));
    }

    let producing = entries.iter().filter(|(_, empty)| !empty).count();
    let unpaired = if diff_ids.iter().any(|d| parse_digest(d).is_none()) {
        Some(Unpaired::BadDiffId)
    } else if producing != diff_ids.len() {
        Some(Unpaired::Counts {
            history: producing,
            diff_ids: diff_ids.len(),
        })
    } else if entries
        .iter()
        .any(|(entry, empty)| *empty && matches!(entry, Entry::Step(s) if s.op != StepOp::Workdir))
    {
        Some(Unpaired::EmptyCopy)
    } else {
        None
    };
    let mut layers = diff_ids.iter();
    let mut destinations = Destinations::new();
    let mut steps = Vec::new();
    let mut unreadable_steps = 0;
    // Pairing goes entry by entry on `empty_layer`, which every entry has whether or not it is
    // read: every kept step, an unreadable one included, keeps its layer.
    for (entry, empty) in entries {
        let layer = if empty { None } else { layers.next() };
        // A step whose paths are longer than any path can be is unreadable too: the store
        // refuses them ([`MAX_PATH_BYTES`]). Its resolved destination is checked against a copy
        // of the directory in effect, so an over-long `WORKDIR` never becomes it.
        let mut trial = destinations.clone();
        let entry = match entry {
            // Read, and one line, so its flags and remote sources are still known: kept as a
            // one-line step whose paths can't be told apart is (`Parsed::ambiguous`).
            Entry::Step(step) if too_long(&step, &mut trial) => Entry::Unreadable(Parsed {
                sources: step
                    .sources
                    .into_iter()
                    .filter(|s| (s == REMOTE || s.contains("://")) && s.len() <= MAX_PATH_BYTES)
                    .collect(),
                dest_raw: String::new(),
                legacy_content_hash: false,
                ..step
            }),
            Entry::Unreadable(mut step) => {
                // Remote marks are short, but a host can be long: dropped past the cap.
                if step.sources.iter().any(|s| s.len() > MAX_PATH_BYTES) {
                    step.sources.clear();
                }
                Entry::Unreadable(step)
            }
            other @ (Entry::Step(_) | Entry::Other) => other,
        };
        let step = match entry {
            Entry::Other => continue,
            Entry::Unreadable(step) => {
                unreadable_steps += 1;
                // A `COPY` or `ADD` that made no layer has nothing to attribute: dropped, so
                // that it can't unpair every other step (module doc).
                if empty && step.op != StepOp::Workdir {
                    continue;
                }
                // Kept without its paths: its empty destination resolves to nothing, and an
                // unreadable `WORKDIR` leaves the directory unknown for every relative step
                // after it, until an absolute one ([`Destinations`], which the store checks
                // again).
                step
            }
            Entry::Step(step) => step,
        };
        let dest_abs = destinations.next(step.op, &step.dest_raw);
        steps.push(ImageStep {
            op: step.op,
            sources: step.sources,
            dest_raw: step.dest_raw,
            dest_abs,
            origin: step.origin,
            parents: step.parents,
            exclude: step.exclude,
            layer: layer
                .filter(|_| unpaired.is_none())
                .map(|d| (*d).to_owned()),
            legacy_content_hash: step.legacy_content_hash,
        });
    }

    Ok(Reduced {
        config: ImageConfig {
            entrypoint,
            workdir,
            user,
            labels,
            exposed_ports: exposed_ports.into_iter().collect(),
            env_names: env_names.into_iter().collect(),
            steps,
        },
        unpaired,
        unreadable_steps,
        diff_ids: diff_ids.len(),
    })
}

/// Whether a readable step has a source, destination or resolved destination (against
/// `destinations`, which this advances) longer than [`MAX_PATH_BYTES`].
fn too_long(step: &Parsed, destinations: &mut Destinations) -> bool {
    let long = |text: &str| text.len() > MAX_PATH_BYTES;
    long(&step.dest_raw)
        || step.sources.iter().any(|s| long(s))
        || destinations
            .next(step.op, &step.dest_raw)
            .is_some_and(|d| long(&d))
}

/// An optional object: absent or null is `None`.
fn object(
    value: Option<&Value>,
    error: Unreadable,
) -> Result<Option<&Map<String, Value>>, Unreadable> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        Some(_) => Err(error),
    }
}

/// An optional list: absent or null is empty.
fn list(value: Option<&Value>, error: Unreadable) -> Result<&[Value], Unreadable> {
    match value {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(error),
    }
}

/// An optional list of strings: absent or null is empty.
fn strings(value: Option<&Value>, error: Unreadable) -> Result<Vec<&str>, Unreadable> {
    list(value, error)?
        .iter()
        .map(|item| item.as_str().ok_or(error))
        .collect()
}

/// An optional string: absent or null is `None`.
fn text(value: Option<&Value>, error: Unreadable) -> Result<Option<&str>, Unreadable> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(error),
    }
}

// ---- steps -----------------------------------------------------------------------------------

/// What a history entry's `created_by` records.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    /// A `COPY`, `ADD` or `WORKDIR` step, read.
    Step(Parsed),
    /// A `COPY`, `ADD` or `WORKDIR` that couldn't be read safely: one spanning lines (its other
    /// lines could be anything, a heredoc's body included), one with no destination, or one
    /// whose space-joined paths split more than one way (module doc). It has no destination
    /// (`dest_raw` empty) and holds only what could be read safely ([`Parsed::unreadable`],
    /// [`Parsed::ambiguous`]).
    Unreadable(Parsed),
    /// Anything else (`RUN`, `ARG`, `ENV`, ...), or nothing: dropped.
    Other,
}

/// A kept history entry, before its destination is resolved and its layer paired.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parsed {
    op: StepOp,
    sources: Vec<String>,
    dest_raw: String,
    origin: Origin,
    parents: bool,
    exclude: bool,
    legacy_content_hash: bool,
}

impl Parsed {
    /// A step none of whose text after its op can be read safely (one spanning lines, one with
    /// no destination, a bad JSON list), kept for its op and (once paired) its layer: no
    /// sources, an empty destination (which resolves to nothing), and no flags.
    fn unreadable(op: StepOp) -> Entry {
        Entry::Unreadable(Self {
            op,
            sources: Vec::new(),
            dest_raw: String::new(),
            origin: Origin::Unknown,
            parents: false,
            exclude: false,
            legacy_content_hash: false,
        })
    }

    /// A one-line step whose flags were read but whose space-joined paths split more than one
    /// way: its flags are kept, its destination isn't, and its sources are only the reduced
    /// form of each remote URL among `source_words`, the words that may be (part of) a source
    /// (module doc). None, with a heredoc, as for a readable step ([`kept_sources`]).
    fn ambiguous(
        op: StepOp,
        source_words: &[&str],
        origin: Origin,
        parents: bool,
        exclude: bool,
    ) -> Entry {
        let sources = if source_words.iter().any(|w| w.starts_with("<<")) {
            Vec::new()
        } else {
            source_words
                .iter()
                .filter(|w| w.contains("://"))
                .map(|w| remote(w))
                .collect()
        };
        Entry::Unreadable(Self {
            op,
            sources,
            dest_raw: String::new(),
            origin,
            parents,
            exclude,
            legacy_content_hash: false,
        })
    }
}

/// The legacy builder's marker for an instruction that runs nothing, after the shell.
const LEGACY_NOP: &str = "#(nop)";

/// The text after a legacy `<shell> #(nop)` prefix, if `text` starts with one: the shell's
/// words, at most six, none with `=`, a quote or `|` (a `RUN`'s build arguments, `|1 A=b`, or
/// its command), the last one an option (`-c`, `-Command`, `/C`).
fn legacy_body(text: &str) -> Option<&str> {
    let at = text.find(LEGACY_NOP)?;
    let (shell, rest) = text.split_at(at);
    if !shell.ends_with(char::is_whitespace) {
        return None;
    }
    let words: Vec<&str> = shell.split_whitespace().collect();
    let plain = |w: &&str| !w.contains(['=', '"', '\'', '|', '`', '$', ';', '&']);
    let option = words
        .last()
        .is_some_and(|w| w.len() > 1 && (w.starts_with('-') || w.starts_with('/')));
    (words.len() >= 2 && words.len() <= 6 && words.iter().all(plain) && option).then(|| {
        rest.get(LEGACY_NOP.len()..)
            .unwrap_or_default()
            .trim_start()
    })
}

/// BuildKit's suffix on an instruction that made a layer.
const BUILDKIT: &str = "# buildkit";

/// What a history entry's `created_by` records. Only its first word is looked at before it is
/// known to be a `COPY`, `ADD` or `WORKDIR`.
fn parse_step(created_by: &str) -> Entry {
    let text = created_by.trim_start();
    let (legacy, body) = match legacy_body(text) {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let Some(op) = body.split(char::is_whitespace).next().and_then(op) else {
        return Entry::Other;
    };
    if created_by.contains(['\n', '\r']) {
        return Parsed::unreadable(op);
    }
    if legacy {
        legacy_step(body, op)
    } else {
        let body = body.trim_end();
        instruction(body.strip_suffix(BUILDKIT).unwrap_or(body), op)
    }
}

/// The legacy builder's `COPY [--chown=<owner>]<hash> in <dest> ` (or `ADD`), and its
/// `WORKDIR <dir>`.
fn legacy_step(text: &str, op: StepOp) -> Entry {
    if op == StepOp::Workdir {
        return instruction(text, op);
    }
    let Some((_, args)) = text.split_once(char::is_whitespace) else {
        return Parsed::unreadable(op);
    };
    let args = args.trim_start();
    // `"%s %s%s in %s "`: exactly one trailing space.
    let args = args.strip_suffix(' ').unwrap_or(args);
    let Some((sources, dest)) = args.split_once(" in ") else {
        return instruction(text, op);
    };
    if dest.is_empty() {
        return Parsed::unreadable(op);
    }
    let (sources, legacy_content_hash) = match trailing_content_hash(sources) {
        Some(hash) => (vec![hash.to_owned()], true),
        // Not the hashed form: one source word, never a flag. More words could be one path with
        // a space or several paths: ambiguous (the legacy builder records no `--from`,
        // `--parents` or `--exclude`). None is no source at all.
        None => {
            let words: Vec<&str> = sources
                .split_whitespace()
                .filter(|word| !word.starts_with("--"))
                .collect();
            match words.as_slice() {
                [only] => (vec![(*only).to_owned()], false),
                [] => return Parsed::unreadable(op),
                several => {
                    return Parsed::ambiguous(op, several, Origin::Unknown, false, false);
                }
            }
        }
    };
    Entry::Step(Parsed {
        op,
        sources: kept_sources(&sources),
        dest_raw: dest.to_owned(),
        origin: Origin::Unknown,
        parents: false,
        exclude: false,
        legacy_content_hash,
    })
}

/// The content hash that ends a legacy source, after nothing or only flags: `file:<hex>`,
/// `dir:<hex>` or `multi:<hex>`. Flags (`--chown=1000:1000`) may run straight into it.
fn trailing_content_hash(sources: &str) -> Option<&str> {
    let sources = sources.trim();
    ["file:", "dir:", "multi:"].iter().find_map(|prefix| {
        let at = sources.rfind(prefix)?;
        let (flags, hash) = sources.split_at(at);
        let flags = flags.trim();
        (is_content_hash(hash) && (flags.is_empty() || flags.starts_with("--"))).then_some(hash)
    })
}

/// `file:<hex>`, `dir:<hex>` or `multi:<hex>`: the legacy builder's hash of what it copied.
fn is_content_hash(source: &str) -> bool {
    ["file:", "dir:", "multi:"].iter().any(|prefix| {
        source
            .strip_prefix(prefix)
            .is_some_and(|hash| !hash.is_empty() && hash.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

fn op(word: &str) -> Option<StepOp> {
    if word.eq_ignore_ascii_case("COPY") {
        Some(StepOp::Copy)
    } else if word.eq_ignore_ascii_case("ADD") {
        Some(StepOp::Add)
    } else if word.eq_ignore_ascii_case("WORKDIR") {
        Some(StepOp::Workdir)
    } else {
        None
    }
}

/// An instruction as written: `WORKDIR <dir>`, or `COPY`/`ADD` with flags, then sources and a
/// destination, space-separated or as a JSON list.
fn instruction(text: &str, op: StepOp) -> Entry {
    let text = text.trim();
    let Some((_, rest)) = text.split_once(char::is_whitespace) else {
        return Parsed::unreadable(op);
    };
    let mut rest = rest.trim_start();
    if op == StepOp::Workdir {
        if rest.is_empty() {
            return Parsed::unreadable(op);
        }
        return Entry::Step(Parsed {
            op,
            sources: Vec::new(),
            dest_raw: rest.to_owned(),
            origin: Origin::Unknown,
            parents: false,
            exclude: false,
            legacy_content_hash: false,
        });
    }
    let (mut origin, mut parents, mut exclude) = (Origin::Unknown, false, false);
    // Flags come first. Only whether `--from`, `--parents` and `--exclude` were present is
    // kept; every flag's value (and every other flag: `--chown`, `--chmod`, `--checksum`, ...)
    // is dropped.
    while rest.starts_with("--") {
        let (flag, after) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let (name, value) = flag
            .split_once('=')
            .map_or((flag, None), |(name, value)| (name, Some(value)));
        match name.to_ascii_lowercase().as_str() {
            "--from" if value.is_some_and(|v| !v.is_empty()) => origin = Origin::Stage,
            "--parents" => parents = value.is_none_or(|v| !v.eq_ignore_ascii_case("false")),
            "--exclude" => exclude = true,
            _ => {}
        }
        rest = after.trim_start();
    }
    let paths: Vec<String> = if rest.starts_with('[') {
        // A JSON list keeps every path's boundaries.
        match serde_json::from_str::<Vec<String>>(rest) {
            Ok(paths) => paths,
            Err(_) => return Parsed::unreadable(op),
        }
    } else {
        // Space-joined: only one source word and one destination word split one way. Three or
        // more split several ways, but the last always belongs to the destination.
        let words: Vec<&str> = rest.split_whitespace().collect();
        match words.split_last() {
            Some((_, sources)) if sources.len() >= 2 => {
                return Parsed::ambiguous(op, sources, origin, parents, exclude);
            }
            _ => words.into_iter().map(str::to_owned).collect(),
        }
    };
    match paths.split_last() {
        Some((dest, sources)) if !sources.is_empty() && !dest.is_empty() => Entry::Step(Parsed {
            op,
            sources: kept_sources(sources),
            dest_raw: dest.clone(),
            origin,
            parents,
            exclude,
            legacy_content_hash: false,
        }),
        _ => Parsed::unreadable(op),
    }
}

/// A step's sources as kept: as written, except that
/// - a heredoc (`<<EOF`) is inline content, not a source path, and its body can hold anything:
///   a step with one keeps no sources at all (its op, destination and layer stay);
/// - a remote URL keeps only its scheme and host ([`remote`]).
fn kept_sources(sources: &[String]) -> Vec<String> {
    if sources.iter().any(|s| s.starts_with("<<")) {
        return Vec::new();
    }
    sources.iter().map(|s| remote(s)).collect()
}

/// What a remote URL source is kept as when its scheme and host can't be established: the
/// store's own mark, which it accepts in a step kept without its paths.
const REMOTE: &str = REMOTE_MARK;

/// A remote URL source reduced to `scheme://host[:port]`: its user information, path, query
/// and fragment can each carry a token (`https://user:token@host/...`, a presigned URL's
/// signature, a token in the path). The authority is the text after `scheme://` up to the
/// first `/`, `?` or `#`; user information is stripped within it only, up to its last `@`.
/// What is left must be a plain host (letters, digits, `.`, `-`, `_`, or a bracketed IPv6
/// address) with an optional port from 1 to 65535; otherwise the source is [`REMOTE`]. So is a
/// URL with an `@` after the authority: an unencoded `/`, `?` or `#` in the user information
/// may have cut the authority short, leaving part of the secret looking like a host. No path,
/// query or fragment text is ever kept. A remote source is never a hint, so nothing a consumer
/// needs is lost. Anything without `://` is kept as written.
fn remote(source: &str) -> String {
    let Some((scheme, rest)) = source.split_once("://") else {
        return source.to_owned();
    };
    let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let cut_short = rest
        .get(authority.len()..)
        .unwrap_or_default()
        .contains('@');
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, after)| after);
    if scheme_ok && !cut_short && is_host_port(host_port) {
        format!("{scheme}://{host_port}")
    } else {
        REMOTE.to_owned()
    }
}

/// `host` or `host:port`: a name of letters, digits, `.`, `-` and `_`, or a bracketed IPv6
/// address, and a port from 1 to 65535.
fn is_host_port(text: &str) -> bool {
    let (host_ok, port) = if let Some(rest) = text.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        let ok = !inner.is_empty()
            && inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
        match after.strip_prefix(':') {
            Some(port) => (ok, Some(port)),
            None => (ok && after.is_empty(), None),
        }
    } else {
        let (host, port) = match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        };
        let ok = !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
        (ok, port)
    };
    host_ok
        && port.is_none_or(|p| {
            p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|p| p != 0)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use karst_base::artifact::{ArtifactMeta, ArtifactRecord, check_artifact};
    use serde_json::json;

    fn d(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn reduced(config: &Value) -> Reduced {
        match reduce(config.to_string().as_bytes()) {
            Ok(reduced) => reduced,
            Err(error) => unreachable!("the test config did not reduce: {error}"),
        }
    }

    fn parsed(created_by: &str) -> Parsed {
        match parse_step(created_by) {
            Entry::Step(step) => step,
            other @ (Entry::Unreadable(_) | Entry::Other) => {
                unreachable!("not a step: {created_by}: {other:?}")
            }
        }
    }

    fn unread(created_by: &str) -> Parsed {
        match parse_step(created_by) {
            Entry::Unreadable(step) => step,
            other @ (Entry::Step(_) | Entry::Other) => {
                unreachable!("not unreadable: {created_by}: {other:?}")
            }
        }
    }

    /// A step kept with nothing but its op.
    fn blank(op: StepOp) -> Parsed {
        match Parsed::unreadable(op) {
            Entry::Unreadable(step) => step,
            other @ (Entry::Step(_) | Entry::Other) => unreachable!("{other:?}"),
        }
    }

    /// The reduced configuration is what the artifact contract accepts: its destinations, and
    /// its layers all-or-none, pass `check_artifact`, the check every store applies.
    fn contract_accepts(config: &ImageConfig) -> ArtifactMeta {
        let mut record = ArtifactRecord {
            meta: ArtifactMeta {
                image: Some(config.clone()),
                ..ArtifactMeta::default()
            },
            ..ArtifactRecord::default()
        };
        if let Err(error) = check_artifact(&"the test image", &mut record, &mut []) {
            unreachable!("check_artifact refused the reduced config: {error}");
        }
        record.meta
    }

    #[test]
    fn buildkit_history_keeps_copy_add_and_workdir_only() {
        let step = parsed("COPY --from=build --chown=app:app /out/app /usr/local/bin/ # buildkit");
        assert_eq!(
            step,
            Parsed {
                op: StepOp::Copy,
                sources: vec!["/out/app".to_owned()],
                dest_raw: "/usr/local/bin/".to_owned(),
                origin: Origin::Stage,
                parents: false,
                exclude: false,
                legacy_content_hash: false,
            }
        );
        let step = parsed("COPY --parents --exclude=*.md src/ ./ # buildkit");
        assert_eq!(step.sources, ["src/"]);
        assert_eq!(step.dest_raw, "./");
        assert_eq!(step.origin, Origin::Unknown);
        assert!(step.parents && step.exclude);
        assert!(!parsed("COPY --parents=false a /b # buildkit").parents);
        // `--from` with no value names no stage.
        assert_eq!(parsed("COPY --from= a /b").origin, Origin::Unknown);
        let step = parsed("ADD --checksum=sha256:abc https://example.com/x.tgz /tmp/ # buildkit");
        assert_eq!(
            (step.op, step.sources.as_slice(), step.dest_raw.as_str()),
            (
                StepOp::Add,
                &["https://example.com".to_owned()][..],
                "/tmp/"
            )
        );
        let step = parsed("WORKDIR /srv/my app");
        assert_eq!(
            (step.op, step.dest_raw.as_str(), step.sources.len()),
            (StepOp::Workdir, "/srv/my app", 0)
        );
        // As written, JSON form included (kaniko and others).
        assert_eq!(parsed(r#"COPY ["a b", "/c d/"]"#).sources, ["a b"]);
        // Everything else is dropped.
        for other in [
            "RUN /bin/sh -c pip install -r requirements.txt # buildkit",
            "RUN |1 TOKEN=s3cr3t /bin/sh -c ./build.sh # buildkit",
            "ARG TOKEN=s3cr3t",
            "ENV PASSWORD=hunter2",
            "CMD [\"python\" \"app.py\"]",
            "LABEL a=b",
            "",
            // A RUN spanning lines is dropped like any other.
            "RUN /bin/sh -c cat <<EOF > /x\nPASSWORD=hunter2\nEOF # buildkit",
        ] {
            assert_eq!(parse_step(other), Entry::Other, "{other}");
        }
        // A COPY, ADD or WORKDIR none of whose text can be read is kept with its op alone.
        for (unreadable, op) in [
            ("COPY", StepOp::Copy),
            ("COPY onlyone # buildkit", StepOp::Copy),
            ("COPY --from=build onlyone # buildkit", StepOp::Copy),
            (r#"COPY ["a", ""]"#, StepOp::Copy),
            (r#"COPY --from=build ["a"]"#, StepOp::Copy),
            ("WORKDIR", StepOp::Workdir),
            ("ADD [\"not json # buildkit", StepOp::Add),
            ("/bin/sh -c #(nop) COPY file:ab in  ", StepOp::Copy),
        ] {
            assert_eq!(unread(unreadable), blank(op), "{unreadable}");
        }
        // Space-joined with more than two words: the paths' boundaries are lost, so no path is
        // kept. `COPY ["app", "/opt/my app/"]` reads exactly like the first line.
        for (ambiguous, op) in [
            ("COPY app /opt/my app/ # buildkit", StepOp::Copy),
            ("COPY package.json yarn.lock ./ # buildkit", StepOp::Copy),
            ("ADD a b c", StepOp::Add),
            ("/bin/sh -c #(nop) COPY my file in /app ", StepOp::Copy),
        ] {
            assert_eq!(unread(ambiguous), blank(op), "{ambiguous}");
        }
    }

    #[test]
    fn ambiguous_one_line_steps_keep_their_flags_and_remote_marks() {
        // Its flags are read as for any step.
        let step = unread("COPY --from=build --parents --exclude=*.md a b /out/ # buildkit");
        assert_eq!(
            step,
            Parsed {
                origin: Origin::Stage,
                parents: true,
                exclude: true,
                ..blank(StepOp::Copy)
            }
        );
        // A remote source keeps only its scheme and host, as in a readable step; no other
        // path word is kept, and the last word (always the destination's) is never a source.
        let step = unread(
            "ADD --checksum=sha256:abc https://u:SECRET@example.com/a.tgz?sig=SIG local.txt \
             /opt/x https://dest.example/ # buildkit",
        );
        assert_eq!(step.sources, ["https://example.com"]);
        assert_eq!((step.op, step.dest_raw.as_str()), (StepOp::Add, ""));
        let kept = format!("{step:?}");
        for text in [
            "SECRET",
            "SIG",
            "a.tgz",
            "local.txt",
            "/opt",
            "dest.example",
        ] {
            assert!(!kept.contains(text), "{text} was kept: {kept}");
        }
        assert_eq!(
            unread("ADD https://u:pa/ss@h/x b /c/ # buildkit").sources,
            [REMOTE]
        );
        // With a heredoc among the words, no source at all, as in a readable step.
        assert!(
            unread("COPY <<EOF https://h/x /c/ # buildkit")
                .sources
                .is_empty()
        );
        // The legacy builder's form records no flags, but marks a remote source the same way.
        let step = unread("/bin/sh -c #(nop) ADD --chown=a:b https://h:8443/x.tgz y in /opt ");
        assert_eq!(
            step,
            Parsed {
                sources: vec!["https://h:8443".to_owned()],
                ..blank(StepOp::Add)
            }
        );
        // A step spanning lines keeps nothing, flags and remote sources included.
        assert_eq!(
            unread("COPY --from=build https://h/x a\nb /c/ # buildkit"),
            blank(StepOp::Copy)
        );
        // The artifact contract accepts what is kept.
        let out = reduced(&json!({"history": [
            {"created_by": "WORKDIR /srv", "empty_layer": true},
            {"created_by": "COPY --from=build --parents a b ./ # buildkit", "empty_layer": true},
            {"created_by": "ADD https://h/x.tgz y ./ # buildkit", "empty_layer": true},
        ]}));
        assert_eq!(out.unreadable_steps, 2);
        // Both made no layer, so both are dropped (and counted).
        assert_eq!(out.config.steps.len(), 1);
        let out = reduced(&json!({
            "rootfs": {"diff_ids": [d('a'), d('b')]},
            "history": [
                {"created_by": "WORKDIR /srv", "empty_layer": true},
                {"created_by": "COPY --from=build --parents a b ./ # buildkit"},
                {"created_by": "ADD https://h/x.tgz y ./ # buildkit"},
            ],
        }));
        assert_eq!(out.unreadable_steps, 2);
        let meta = contract_accepts(&out.config);
        let steps = &meta
            .image
            .as_ref()
            .map(|i| i.steps.clone())
            .unwrap_or_default();
        let shapes: Vec<(Origin, bool, Vec<&str>, Option<&str>)> = steps
            .iter()
            .map(|s| {
                (
                    s.origin,
                    s.parents,
                    s.sources.iter().map(String::as_str).collect(),
                    s.layer.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            shapes,
            [
                (Origin::Unknown, false, vec![], None),
                (Origin::Stage, true, vec![], Some(d('a').as_str())),
                (
                    Origin::Unknown,
                    false,
                    vec!["https://h"],
                    Some(d('b').as_str())
                ),
            ]
        );
    }

    #[test]
    fn heredocs_and_multi_line_steps_never_keep_their_bodies() {
        // A heredoc source is inline content: the step keeps its op and destination only.
        let step = parsed("COPY <<EOF /etc/app.conf # buildkit");
        assert_eq!(
            (step.op, step.sources.len(), step.dest_raw.as_str()),
            (StepOp::Copy, 0, "/etc/app.conf")
        );
        assert!(parsed("COPY <<-EOT /x/ # buildkit").sources.is_empty());
        // With another source too, the words no longer split one way.
        assert_eq!(
            unread("COPY <<-EOT a.txt /x/ # buildkit"),
            blank(StepOp::Copy)
        );
        // One spanning lines can hold a heredoc's body: never read past its first word.
        let multi = "COPY <<EOF /etc/app.conf\nPASSWORD=HEREDOC-SECRET\nEOF # buildkit";
        assert_eq!(unread(multi), blank(StepOp::Copy));
        assert_eq!(
            unread("/bin/sh -c #(nop) COPY file:ab in /x\r\nHEREDOC-SECRET "),
            blank(StepOp::Copy)
        );
        let out = reduced(&json!({
            "rootfs": {"diff_ids": [d('a'), d('b'), d('c')]},
            "history": [
                {"created_by": "WORKDIR /srv"},
                {"created_by": multi},
                {"created_by": "COPY <<EOF x # buildkit"},
            ],
        }));
        assert_eq!(out.unreadable_steps, 1);
        assert_eq!(
            out.unpaired, None,
            "pairing goes by empty_layer, entry by entry"
        );
        let kept = format!("{:?}", contract_accepts(&out.config));
        assert!(!kept.contains("HEREDOC-SECRET"), "{kept}");
        assert!(!kept.contains("<<"), "{kept}");
        assert!(!kept.contains("app.conf"), "{kept}");
        let steps: Vec<(StepOp, &str, Option<&str>, Option<&str>)> = out
            .config
            .steps
            .iter()
            .map(|s| {
                (
                    s.op,
                    s.dest_raw.as_str(),
                    s.dest_abs.as_deref(),
                    s.layer.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            steps,
            [
                (StepOp::Workdir, "/srv", Some("/srv"), Some(d('a').as_str())),
                // The multi-line step is kept without its paths, with its layer.
                (StepOp::Copy, "", None, Some(d('b').as_str())),
                (StepOp::Copy, "x", Some("/srv/x"), Some(d('c').as_str())),
            ]
        );
        // An unreadable WORKDIR is kept without its path, and leaves the directory unknown:
        // a relative step after it has no `dest_abs` until an absolute WORKDIR.
        let out = reduced(&json!({"history": [
            {"created_by": "WORKDIR /srv", "empty_layer": true},
            {"created_by": "WORKDIR app\nmore", "empty_layer": true},
            {"created_by": "COPY a b # buildkit", "empty_layer": true},
            {"created_by": "COPY a /abs # buildkit", "empty_layer": true},
            {"created_by": "WORKDIR /opt", "empty_layer": true},
            {"created_by": "COPY a c # buildkit", "empty_layer": true},
        ]}));
        assert_eq!(out.unreadable_steps, 1);
        let dests: Vec<(StepOp, &str, Option<&str>)> = out
            .config
            .steps
            .iter()
            .map(|s| (s.op, s.dest_raw.as_str(), s.dest_abs.as_deref()))
            .collect();
        assert_eq!(
            dests,
            [
                (StepOp::Workdir, "/srv", Some("/srv")),
                (StepOp::Workdir, "", None),
                (StepOp::Copy, "b", None),
                (StepOp::Copy, "/abs", Some("/abs")),
                (StepOp::Workdir, "/opt", Some("/opt")),
                (StepOp::Copy, "c", Some("/opt/c")),
            ]
        );
        let kept = format!("{:?}", contract_accepts(&out.config));
        assert!(!kept.contains("more"), "{kept}");
    }

    #[test]
    fn unreadable_copies_are_kept_without_paths_with_their_layers() {
        let out = reduced(&json!({
            "rootfs": {"diff_ids": [d('a'), d('b'), d('c'), d('d')]},
            "history": [
                {"created_by": "WORKDIR /app", "empty_layer": true},
                {"created_by": "COPY package.json yarn.lock ./ # buildkit"},
                {"created_by": "COPY src tsconfig.json ./ # buildkit"},
                {"created_by": "ADD --chown=app:app conf\nPASSWORD=MULTI-SECRET\n /etc/ # buildkit"},
                {"created_by": "COPY dist/ ./dist/ # buildkit"},
            ],
        }));
        assert_eq!(out.unreadable_steps, 3);
        assert_eq!(out.unpaired, None);
        let kept = format!("{:?}", contract_accepts(&out.config));
        for text in [
            "package.json",
            "yarn.lock",
            "tsconfig",
            "src",
            "MULTI-SECRET",
            "conf",
            "/etc",
            "chown",
        ] {
            assert!(!kept.contains(text), "{text} was kept: {kept}");
        }
        let unreadable = |op: StepOp, layer: char| ImageStep {
            op,
            sources: Vec::new(),
            dest_raw: String::new(),
            dest_abs: None,
            origin: Origin::Unknown,
            parents: false,
            exclude: false,
            layer: Some(d(layer)),
            legacy_content_hash: false,
        };
        assert_eq!(
            out.config.steps.get(1..4),
            Some(
                &[
                    unreadable(StepOp::Copy, 'a'),
                    unreadable(StepOp::Copy, 'b'),
                    unreadable(StepOp::Add, 'c'),
                ][..]
            )
        );
        // The steps around them are read as before.
        let dests: Vec<Option<&str>> = out
            .config
            .steps
            .iter()
            .map(|s| s.dest_abs.as_deref())
            .collect();
        assert_eq!(dests, [Some("/app"), None, None, None, Some("/app/dist/")]);
        assert_eq!(out.config.steps[4].layer.as_deref(), Some(d('d').as_str()));

        // An unreadable COPY marked as making no layer has nothing to attribute: it alone is
        // dropped (and counted), and every other step keeps its layer. An unreadable WORKDIR
        // marked so is kept: it still sets the directory (to unknown).
        let empty = reduced(&json!({
            "rootfs": {"diff_ids": [d('a')]},
            "history": [
                {"created_by": "WORKDIR /srv\nx", "empty_layer": true},
                {"created_by": "COPY a b c/ # buildkit", "empty_layer": true},
                {"created_by": "COPY b /b # buildkit"},
            ],
        }));
        assert_eq!(empty.unreadable_steps, 2);
        assert_eq!(empty.unpaired, None);
        let steps: Vec<(StepOp, &str, Option<&str>)> = empty
            .config
            .steps
            .iter()
            .map(|s| (s.op, s.dest_raw.as_str(), s.layer.as_deref()))
            .collect();
        assert_eq!(
            steps,
            [
                (StepOp::Workdir, "", None),
                (StepOp::Copy, "/b", Some(d('a').as_str())),
            ]
        );
        contract_accepts(&empty.config);
    }

    #[test]
    fn legacy_history_records_content_hashes() {
        let step = parsed("/bin/sh -c #(nop) COPY file:4b0b1f8d6a2e9c7d in /app/ ");
        assert_eq!(
            step,
            Parsed {
                op: StepOp::Copy,
                sources: vec!["file:4b0b1f8d6a2e9c7d".to_owned()],
                dest_raw: "/app/".to_owned(),
                origin: Origin::Unknown,
                parents: false,
                exclude: false,
                legacy_content_hash: true,
            }
        );
        let step = parsed("/bin/sh -c #(nop) ADD file:1d0b8e2f in / ");
        assert_eq!((step.op, step.dest_raw.as_str()), (StepOp::Add, "/"));
        assert!(step.legacy_content_hash);
        assert!(parsed("/bin/sh -c #(nop) COPY dir:abc123 in . ").legacy_content_hash);
        assert!(parsed("/bin/sh -c #(nop) COPY multi:abc123 in src ").legacy_content_hash);
        assert_eq!(
            parsed("/bin/sh -c #(nop) COPY multi:abc123 in src ").dest_raw,
            "src"
        );
        // Not a hash: kept as a path, not marked.
        assert!(!parsed("/bin/sh -c #(nop) COPY file:not-hex in /x ").legacy_content_hash);
        // `--chown` runs straight into the hash (moby's `"%s %s%s in %s "`), or is spaced.
        for created_by in [
            "/bin/sh -c #(nop) COPY --chown=1000:1000file:4b0b1f8d in /app ",
            "/bin/sh -c #(nop) COPY --chown=app:app file:4b0b1f8d in /app ",
            "/bin/sh -c #(nop) COPY --chown=dir:dir --chmod=755file:4b0b1f8d in /app ",
        ] {
            let step = parsed(created_by);
            assert_eq!(step.sources, ["file:4b0b1f8d"], "{created_by}");
            assert!(step.legacy_content_hash, "{created_by}");
            assert_eq!(step.dest_raw, "/app", "{created_by}");
        }
        // Without a hash, flags are never sources.
        assert_eq!(
            parsed("/bin/sh -c #(nop) COPY --chown=a:b src in /app ").sources,
            ["src"]
        );
        let step = parsed("/bin/sh -c #(nop) WORKDIR /app");
        assert_eq!((step.op, step.dest_raw.as_str()), (StepOp::Workdir, "/app"));
        for other in [
            "/bin/sh -c #(nop)  CMD [\"python\"]",
            "/bin/sh -c #(nop)  ENV PASSWORD=hunter2",
            "/bin/sh -c pip install --index-url https://u:p@pypi.example/ x",
            "|1 TOKEN=s3cr3t /bin/sh -c ./build.sh",
            // A `#(nop)` inside a RUN's command is not the legacy marker.
            "/bin/sh -c echo #(nop) COPY file:ab in /x ",
            "/bin/sh -c TOKEN=s3cr3t #(nop) COPY file:ab in /x ",
            "|1 A=b /bin/sh -c #(nop) COPY file:ab in /x ",
            "#(nop) COPY file:ab in /x ",
        ] {
            assert_eq!(parse_step(other), Entry::Other, "{other}");
        }
        // The legacy builder writes no-op instructions with the configured SHELL.
        for (created_by, dest) in [
            ("/bin/bash -c #(nop) WORKDIR /srv", "/srv"),
            (
                "/bin/bash -o pipefail -c #(nop) COPY file:ab12 in /app ",
                "/app",
            ),
            ("powershell -Command #(nop) WORKDIR C:/app", "C:/app"),
            ("cmd /S /C #(nop) COPY file:ab12 in C:/app ", "C:/app"),
        ] {
            assert_eq!(parsed(created_by).dest_raw, dest, "{created_by}");
        }
        let out = reduced(&json!({"history": [
            {"created_by": "/bin/bash -c #(nop) WORKDIR /srv", "empty_layer": true},
            {"created_by": "/bin/bash -c #(nop) COPY file:ab12 in app ", "empty_layer": true},
        ]}));
        let dests: Vec<Option<&str>> = out
            .config
            .steps
            .iter()
            .map(|s| s.dest_abs.as_deref())
            .collect();
        assert_eq!(dests, [Some("/srv"), Some("/srv/app")]);
    }

    #[test]
    fn remote_sources_keep_only_scheme_and_host() {
        for (url, kept) in [
            (
                "https://x-access-token:ghp_SECRET@github.com/o/r.git#v1",
                "https://github.com",
            ),
            (
                "https://bucket.s3.amazonaws.com/a.tgz?X-Amz-Signature=SECRET",
                "https://bucket.s3.amazonaws.com",
            ),
            ("https://h?q=SECRET", "https://h"),
            ("https://h#SECRET", "https://h"),
            ("https://h/t/SECRET/x.tgz", "https://h"),
            ("https://u:p@ss@host:8443/x.tgz", "https://host:8443"),
            ("https://[2001:db8::1]:443/x", "https://[2001:db8::1]:443"),
            // An `@` after the authority can't be told from user info whose unencoded `/`,
            // `?` or `#` cut the authority short, leaving part of the secret looking like a
            // host (or a numeric password like a port): refused either way.
            (
                "https://downloads.example/private/@SECRET/archive.tgz",
                REMOTE,
            ),
            ("https://downloads.example/a.tgz?t=x@SECRET", REMOTE),
            ("https://downloads.example/a.tgz#x@SECRET", REMOTE),
            ("https://SECRETa/SECRETb@hooks.example/x", REMOTE),
            ("https://SECRET:12345/SECRETb@host/x", REMOTE),
            ("https://SECRET?b@host/x", REMOTE),
            ("https://u:pa/ss@host/x.tgz", REMOTE),
            ("https://u:pa?ss@host/x.tgz", REMOTE),
            ("https://u:pa#ss@host/x.tgz", REMOTE),
            ("https://SECRET:@/x", REMOTE),
            ("https:///x", REMOTE),
            ("1http://h/x", REMOTE),
        ] {
            assert_eq!(remote(url), kept, "{url}");
            assert!(
                !remote(url).contains("SECRET") && !remote(url).contains("pa"),
                "{url}"
            );
        }
        for kept in ["src/*.py", "${DIR}/x", "git@github.com:o/r.git", "file:abc"] {
            assert_eq!(remote(kept), kept);
        }
        let step = parsed("ADD https://u:SECRET@example.com/a.tgz?sig=SECRET2 /opt/ # buildkit");
        assert_eq!(step.sources, ["https://example.com"]);
    }

    #[test]
    fn destinations_resolve_against_the_workdir_in_effect() {
        let history = |lines: &[&str]| {
            let entries: Vec<Value> = lines
                .iter()
                .map(|l| json!({"created_by": l, "empty_layer": true}))
                .collect();
            let config = reduced(&json!({"history": entries}));
            contract_accepts(&config.config);
            config
                .config
                .steps
                .into_iter()
                .map(|s| s.dest_abs)
                .collect::<Vec<_>>()
        };
        let s = |p: &str| Some(p.to_owned());
        // No WORKDIR yet: a relative COPY lands under `/`; a relative WORKDIR is unknown.
        assert_eq!(
            history(&["COPY a b/ # buildkit", "WORKDIR rel", "COPY a . # buildkit"]),
            [s("/b/"), None, None]
        );
        // A chain of relative WORKDIRs after an absolute one, with `..` and `.`.
        assert_eq!(
            history(&[
                "WORKDIR /srv",
                "WORKDIR app",
                "WORKDIR ./lib/../src",
                "COPY x ./ # buildkit",
                "COPY x ../conf # buildkit",
                "COPY x /abs/./y # buildkit",
            ]),
            [
                s("/srv"),
                s("/srv/app"),
                s("/srv/app/src"),
                s("/srv/app/src/"),
                s("/srv/app/conf"),
                s("/abs/y"),
            ]
        );
        // A variable in a WORKDIR leaves every relative step unknown until an absolute one.
        assert_eq!(
            history(&[
                "WORKDIR /srv",
                "WORKDIR $APP_HOME",
                "COPY x . # buildkit",
                "COPY x /etc/x # buildkit",
                "WORKDIR next",
                "WORKDIR /opt",
                "COPY x y # buildkit",
            ]),
            [
                s("/srv"),
                None,
                None,
                s("/etc/x"),
                None,
                s("/opt"),
                s("/opt/y")
            ]
        );
        // A variable in the destination itself.
        assert_eq!(
            history(&[
                "WORKDIR /srv",
                "COPY x ${DEST}/ # buildkit",
                "COPY x $D # buildkit"
            ]),
            [s("/srv"), None, None]
        );
        // The legacy builder's form resolves the same way.
        assert_eq!(
            history(&[
                "/bin/sh -c #(nop) WORKDIR /usr/src/app",
                "/bin/sh -c #(nop) COPY dir:ab12 in . ",
            ]),
            [s("/usr/src/app"), s("/usr/src/app")]
        );
    }

    #[test]
    fn steps_pair_with_the_layers_they_made() {
        let config = json!({
            "rootfs": {"type": "layers", "diff_ids": [d('a'), d('b'), d('c'), d('e')]},
            "history": [
                {"created_by": "/bin/sh -c #(nop) ADD file:00aa in / "},
                {"created_by": "/bin/sh -c #(nop)  CMD [\"bash\"]", "empty_layer": true},
                {"created_by": "WORKDIR /app"},
                {"created_by": "RUN /bin/sh -c make # buildkit"},
                {"created_by": "COPY --from=build /out /app/bin # buildkit"},
                {"created_by": "ENV A=1", "empty_layer": true},
            ],
        });
        let paired = reduced(&config);
        assert_eq!(paired.unpaired, None);
        let layers: Vec<(StepOp, Option<&str>)> = paired
            .config
            .steps
            .iter()
            .map(|s| (s.op, s.layer.as_deref()))
            .collect();
        assert_eq!(
            layers,
            [
                (StepOp::Add, Some(d('a').as_str())),
                (StepOp::Workdir, Some(d('b').as_str())),
                (StepOp::Copy, Some(d('e').as_str())),
            ]
        );
        contract_accepts(&paired.config);

        // One diff ID too many: no step has a layer.
        let mut extra = config.clone();
        extra["rootfs"]["diff_ids"] = json!([d('a'), d('b'), d('c'), d('e'), d('f')]);
        let reduced_extra = reduced(&extra);
        assert_eq!(
            reduced_extra.unpaired,
            Some(Unpaired::Counts {
                history: 4,
                diff_ids: 5
            })
        );
        assert!(reduced_extra.config.steps.iter().all(|s| s.layer.is_none()));
        assert_eq!(reduced_extra.config.steps.len(), 3, "the steps are kept");
        contract_accepts(&reduced_extra.config);

        // No history at all, with layers: unpaired too.
        let bare = reduced(&json!({"rootfs": {"diff_ids": [d('a')]}}));
        assert_eq!(
            bare.unpaired,
            Some(Unpaired::Counts {
                history: 0,
                diff_ids: 1
            })
        );

        // A COPY marked as making no layer.
        let empty_copy = reduced(&json!({
            "rootfs": {"diff_ids": [d('a')]},
            "history": [{"created_by": "COPY a /a # buildkit", "empty_layer": true},
                        {"created_by": "COPY b /b # buildkit"}],
        }));
        assert_eq!(empty_copy.unpaired, Some(Unpaired::EmptyCopy));
        assert!(empty_copy.config.steps.iter().all(|s| s.layer.is_none()));
        contract_accepts(&empty_copy.config);

        // A diff ID that isn't a SHA-256 digest: the rest of the config is kept, unpaired.
        let mut bad = config.clone();
        bad["rootfs"]["diff_ids"] = json!([d('a'), "sha256:hunter2", d('c'), d('e')]);
        bad["config"] = json!({"User": "app"});
        let bad = reduced(&bad);
        assert_eq!(bad.unpaired, Some(Unpaired::BadDiffId));
        assert_eq!(bad.config.user.as_deref(), Some("app"));
        assert_eq!(bad.config.steps.len(), 3);
        assert!(bad.config.steps.iter().all(|s| s.layer.is_none()));
        assert!(!format!("{:?}", bad.config).contains("hunter2"));

        // Paired with its own history, but not with the manifest's four layers.
        assert_eq!(paired.for_manifest(4).unpaired, None);
        assert_eq!(paired.for_manifest(4).config, paired.config);
        let short = paired.for_manifest(3);
        assert_eq!(
            short.unpaired,
            Some(Unpaired::Manifest {
                diff_ids: 4,
                layers: 3
            })
        );
        assert!(short.config.steps.iter().all(|s| s.layer.is_none()));
        // Already unpaired: the first reason stands.
        assert_eq!(
            reduced_extra.for_manifest(1).unpaired,
            reduced_extra.unpaired
        );
    }

    #[test]
    fn the_executable_is_kept_and_its_arguments_are_not() {
        let entry = |config: Value| reduced(&json!({"config": config})).config.entrypoint;
        assert_eq!(
            entry(json!({"Entrypoint": ["/app/server", "--token", "s3cr3t"], "Cmd": ["x"]})),
            Some("/app/server".to_owned())
        );
        assert_eq!(
            entry(json!({"Entrypoint": null, "Cmd": ["python", "app.py"]})),
            Some("python".to_owned())
        );
        assert_eq!(
            entry(json!({"Entrypoint": ["/bin/sh", "-c", "exec app --password hunter2"]})),
            Some("/bin/sh".to_owned())
        );
        // Not one plain word: unknown, never split.
        assert_eq!(entry(json!({"Cmd": ["TOKEN=s3cr3t /app/run"]})), None);
        assert_eq!(entry(json!({"Entrypoint": [], "Cmd": []})), None);
        assert_eq!(entry(json!({})), None);
    }

    #[test]
    fn secrets_in_the_configuration_are_never_kept() {
        let config = json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "app",
                "WorkingDir": "/app",
                "Env": ["PATH=/usr/local/bin:/usr/bin", "PASSWORD=hunter2",
                        "API_TOKEN=tok_live_51abcdef", "EMPTY=", "=orphan", "NOEQUALS"],
                "Entrypoint": ["/app/server", "--db-password=hunter2"],
                "Cmd": ["--api-key", "tok_live_51abcdef"],
                "Labels": {"org.opencontainers.image.source": "https://github.com/o/r"},
                "ExposedPorts": {"8080/tcp": {}, "443/tcp": {}},
            },
            "container_config": {"Env": ["PASSWORD=hunter2"]},
            "rootfs": {"type": "layers", "diff_ids": [d('a'), d('b'), d('c')]},
            "history": [
                {"created_by": "ARG NPM_TOKEN=npm_SECRETARG", "empty_layer": true},
                {"created_by": "ENV PASSWORD=hunter2", "empty_layer": true},
                {"created_by": "RUN |1 NPM_TOKEN=npm_SECRETARG /bin/sh -c echo hunter2 > /x # buildkit"},
                {"created_by": "/bin/sh -c curl -H 'Authorization: Bearer SECRETRUN' https://x"},
                {"created_by": "COPY app/ /app/ # buildkit"},
                {"created_by": "/bin/sh -c #(nop)  ENV SECRET_KEY=SECRETENV", "empty_layer": true},
            ],
        });
        let out = reduced(&config);
        assert_eq!(out.unpaired, None);
        let kept = format!("{:?}", contract_accepts(&out.config));
        for secret in [
            "hunter2",
            "tok_live_51abcdef",
            "npm_SECRETARG",
            "SECRETRUN",
            "SECRETENV",
            "orphan",
            "NOEQUALS",
            "--db-password",
            "--api-key",
        ] {
            assert!(!kept.contains(secret), "{secret} was kept: {kept}");
        }
        let c = out.config;
        assert_eq!(c.env_names, ["API_TOKEN", "EMPTY", "PASSWORD", "PATH"]);
        assert_eq!(c.entrypoint.as_deref(), Some("/app/server"));
        assert_eq!(c.user.as_deref(), Some("app"));
        assert_eq!(c.workdir.as_deref(), Some("/app"));
        assert_eq!(c.exposed_ports, ["443/tcp", "8080/tcp"]);
        assert_eq!(c.labels.len(), 1);
        assert_eq!(c.steps.len(), 1);
        assert_eq!(c.steps[0].layer.as_deref(), Some(d('c').as_str()));
    }

    #[test]
    fn an_unreadable_configuration_is_never_echoed() {
        let cases: [&[u8]; 8] = [
            b"PASSWORD=hunter2 not json",
            b"[\"hunter2\"]",
            br#"{"config": "hunter2"}"#,
            br#"{"config": {"Env": "PASSWORD=hunter2"}}"#,
            br#"{"config": {"Env": [1, "PASSWORD=hunter2"]}}"#,
            br#"{"config": {"Labels": {"k": 7}, "Env": ["PASSWORD=hunter2"]}}"#,
            br#"{"history": [{"created_by": 7}], "config": {"Env": ["PASSWORD=hunter2"]}}"#,
            br#"{"history": [{"empty_layer": "hunter2"}]}"#,
        ];
        for bytes in cases {
            match reduce(bytes) {
                Ok(_) => unreachable!("{:?} reduced", String::from_utf8_lossy(bytes)),
                Err(error) => assert!(!error.contains("hunter2"), "{error}"),
            }
        }
    }

    #[test]
    fn a_step_with_a_path_past_the_cap_is_kept_unreadable() {
        // A destination, a source, and a destination that only its WORKDIR makes too long:
        // each step is kept without its paths and counted, and the contract accepts the result. A
        // one-line step keeps its flags and the scheme and host of a remote source.
        let long = format!("/{}", "d/".repeat(2100));
        let deep = format!("/{}", "w/".repeat(2040));
        let config = json!({
            "rootfs": {"type": "layers",
                "diff_ids": [d('1'), d('2'), d('3'), d('4'), d('5')]},
            "history": [
                {"created_by": format!("COPY app {long} # buildkit")},
                {"created_by": format!("COPY {long} /app/ # buildkit")},
                {"created_by": format!(
                    "ADD --from=build --parents https://h.example/x.tgz {long} # buildkit")},
                {"created_by": format!("WORKDIR {deep}"), "empty_layer": true},
                {"created_by": format!("COPY src {} # buildkit", "s/".repeat(40))},
                {"created_by": "COPY lib /lib/ # buildkit"},
            ],
        });
        let reduced = reduced(&config);
        assert_eq!(reduced.unreadable_steps, 4);
        let steps = &reduced.config.steps;
        assert_eq!(steps.len(), 6);
        for i in [0, 1, 4] {
            let step = &steps[i];
            assert!(
                step.dest_raw.is_empty() && step.sources.is_empty(),
                "{step:?}"
            );
            assert_eq!(step.dest_abs, None);
        }
        let add = &steps[2];
        assert_eq!(
            (
                add.op,
                add.sources.as_slice(),
                add.dest_raw.as_str(),
                add.dest_abs.as_deref()
            ),
            (StepOp::Add, &["https://h.example".to_owned()][..], "", None)
        );
        assert_eq!(add.origin, Origin::Stage);
        assert!(add.parents);
        // The WORKDIR itself fits: it is kept as written.
        assert_eq!(steps[3].dest_raw, deep);
        assert_eq!(steps[5].dest_abs.as_deref(), Some("/lib/"));
        assert_eq!(steps[5].layer.as_deref(), Some(d('5').as_str()));
        let meta = contract_accepts(&reduced.config);
        assert_eq!(meta.image.as_ref(), Some(&reduced.config));
    }

    #[test]
    fn executables_skip_environment_assignments() {
        assert_eq!(
            executable("/usr/bin/node").as_deref(),
            Some("/usr/bin/node")
        );
        // An element with whitespace is not split into a different executable.
        assert_eq!(executable("/opt/my app/server"), None);
        assert_eq!(executable("node index.js"), None);
        // Nothing of an assignment, and no word a quote may have split, is kept.
        assert_eq!(
            executable("TOKEN=s3cr3t DEBUG=1 /app/server --port 80"),
            None
        );
        assert_eq!(executable("TOKEN=\"alpha beta\" /app/server"), None);
        assert_eq!(executable("\"/opt/my app/run\" x"), None);
        assert_eq!(executable("$HOME/bin/run"), None);
        assert_eq!(executable("TOKEN=s3cr3t"), None);
        assert_eq!(executable(""), None);
    }

    #[test]
    fn the_stated_platform_is_read_and_sanitized() {
        let stated = |c: &Value| stated_platform(c.to_string().as_bytes());
        assert_eq!(
            stated(&json!({"os": "linux", "architecture": "arm64", "config": {}})),
            Some(StatedPlatform {
                os: Some("linux".to_owned()),
                architecture: Some("arm64".to_owned())
            })
        );
        assert_eq!(
            stated(&json!({"os": "windows", "architecture": "amd64\u{1b}]0;x"})),
            Some(StatedPlatform {
                os: Some("windows".to_owned()),
                architecture: None
            })
        );
        assert_eq!(stated_platform(b"not json"), None);
    }
}
