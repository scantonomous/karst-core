//! A minimal, bounded XML reader for exactly what yum repository metadata uses (`repomd.xml`,
//! `updateinfo.xml`): elements, attributes, text, the five predefined entities and numeric
//! character references. Karst has no XML crate and takes none on for this: the
//! input is hostile until checked.
//!
//! **Accepted:** an optional XML declaration (`<?xml ...?>`) at the very start, then one root
//! element; whitespace around it; start, end and empty-element tags; attributes quoted with `"`
//! or `'`; text; `&amp; &lt; &gt; &quot; &apos;`, `&#N;` and `&#xH;` for any character XML 1.0
//! allows.
//!
//! **Refused, never skipped:** a document type declaration (`<!DOCTYPE`), and with it every
//! entity definition and external entity; comments; CDATA sections; processing instructions
//! other than the leading declaration; any other entity reference; a character reference to a
//! character XML forbids (NUL, most C0 controls, surrogates); invalid UTF-8; a `<` in an
//! attribute value; a duplicate attribute; a mismatched or missing end tag (a truncated
//! document); text or a second element outside the root.
//!
//! **Bounded** ([`Limits`]): nesting depth, attributes per element, name length, each
//! attribute value and each text run (checked before it is decoded), and elements per
//! document. The reader allocates only a decoded value that holds an entity (at most its
//! raw bytes, which the caps bound) and the open-element stack (at most `depth` names,
//! borrowed). Everything else borrows from the input.

use std::borrow::Cow;
use std::fmt;

/// What one document may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Open elements at once. `updateinfo.xml` nests 5 deep, `repomd.xml` 3.
    pub depth: usize,
    /// Attributes of one element. Observed: 5 (`<package name epoch version release arch>`).
    pub attributes: usize,
    /// An element or attribute name, in bytes. Observed: 13 (`open-checksum`).
    pub name_bytes: usize,
    /// One attribute value, raw. Observed: about 150 (a reference's `href`).
    pub value_bytes: usize,
    /// One text run (between two tags), raw. Observed: 75,585 (an AL2023 `<description>`).
    pub text_bytes: usize,
    /// Elements in the document. Observed: about 170,000 (AL2023 core, 2026-11-17).
    pub elements: usize,
}

impl Limits {
    /// `updateinfo.xml` and `repomd.xml`, with headroom of 3x or more over what Amazon's
    /// largest repository held on 2026-11-17.
    pub const DEFAULT: Self = Self {
        depth: 16,
        attributes: 16,
        name_bytes: 64,
        value_bytes: 4096,
        text_bytes: 1 << 20,
        elements: 4_000_000,
    };
}

/// Why a document was refused, and where (a byte offset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError {
    pub at: usize,
    pub reason: &'static str,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (at byte {})", self.reason, self.at)
    }
}

impl std::error::Error for XmlError {}

/// One step of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<'a> {
    /// A start tag, or an empty-element tag (which is followed by its own [`Event::End`]).
    Start {
        name: &'a str,
        attributes: Vec<(&'a str, Cow<'a, str>)>,
    },
    /// Text between two tags, decoded. Whitespace-only runs are reported too.
    Text(Cow<'a, str>),
    End {
        name: &'a str,
    },
}

/// A pull reader over a whole document held in memory.
#[derive(Debug)]
pub struct Reader<'a> {
    input: &'a str,
    pos: usize,
    limits: Limits,
    stack: Vec<&'a str>,
    elements: usize,
    /// The root element has been closed: only whitespace may follow.
    done: bool,
    /// An empty-element tag's end, still to report.
    pending_end: Option<&'a str>,
    started: bool,
}

impl<'a> Reader<'a> {
    /// A reader over `bytes`, which must be UTF-8 throughout.
    pub fn new(bytes: &'a [u8], limits: Limits) -> Result<Self, XmlError> {
        let input = std::str::from_utf8(bytes).map_err(|e| XmlError {
            at: e.valid_up_to(),
            reason: "not UTF-8",
        })?;
        let mut reader = Self {
            input,
            pos: 0,
            limits,
            stack: Vec::new(),
            elements: 0,
            done: false,
            pending_end: None,
            started: false,
        };
        reader.prolog()?;
        Ok(reader)
    }

    /// Open elements, innermost last.
    pub fn path(&self) -> &[&'a str] {
        &self.stack
    }

    fn err<T>(&self, reason: &'static str) -> Result<T, XmlError> {
        Err(XmlError {
            at: self.pos,
            reason,
        })
    }

    fn rest(&self) -> &'a str {
        self.input.get(self.pos..).unwrap_or_default()
    }

    fn skip_whitespace(&mut self) {
        let rest = self.rest();
        let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        self.pos += rest.len() - trimmed.len();
    }

    /// An optional byte-order mark, then an optional XML declaration, then whitespace.
    fn prolog(&mut self) -> Result<(), XmlError> {
        if self.rest().starts_with('\u{feff}') {
            self.pos += '\u{feff}'.len_utf8();
        }
        if self.rest().starts_with("<?xml") {
            let after = self.rest().get(5..).unwrap_or_default();
            // `<?xml` followed by whitespace: `<?xml-stylesheet` is another instruction.
            if !after.starts_with([' ', '\t', '\r', '\n']) {
                return self.err("a processing instruction other than the XML declaration");
            }
            let Some(end) = self.rest().find("?>") else {
                return self.err("an unterminated XML declaration");
            };
            let declaration = self.rest().get(..end).unwrap_or_default();
            if declaration.len() > self.limits.value_bytes
                || declaration.get(1..).is_some_and(|d| d.contains('<'))
            {
                return self.err("a malformed XML declaration");
            }
            // An encoding other than UTF-8 would mean the bytes aren't what they claim.
            if let Some(at) = declaration.find("encoding") {
                let value = declaration
                    .get(at + "encoding".len()..)
                    .unwrap_or_default()
                    .trim_start_matches([' ', '=', '"', '\''])
                    .to_ascii_lowercase();
                if !value.starts_with("utf-8") {
                    return self.err("a declared encoding other than UTF-8");
                }
            }
            self.pos += end + 2;
        }
        self.skip_whitespace();
        Ok(())
    }

    /// The next event, or `None` at the end of a complete document.
    pub fn next_event(&mut self) -> Result<Option<Event<'a>>, XmlError> {
        if let Some(name) = self.pending_end.take() {
            self.close(name)?;
            return Ok(Some(Event::End { name }));
        }
        if self.stack.is_empty() {
            self.skip_whitespace();
            if self.rest().is_empty() {
                return if self.started {
                    Ok(None)
                } else {
                    self.err("no root element")
                };
            }
            if self.done {
                return self.err("content after the root element");
            }
            if !self.rest().starts_with('<') {
                return self.err("text outside the root element");
            }
        }
        let rest = self.rest();
        if rest.is_empty() {
            return self.err("the document ends inside an element (truncated)");
        }
        if !rest.starts_with('<') {
            return self.text().map(Some);
        }
        if rest.starts_with("</") {
            return self.end_tag().map(Some);
        }
        if rest.starts_with("<!--") {
            return self.err("a comment");
        }
        if rest.starts_with("<![CDATA[") {
            return self.err("a CDATA section");
        }
        if rest.starts_with("<!") {
            return self.err("a document type or other declaration (DTDs are refused)");
        }
        if rest.starts_with("<?") {
            return self.err("a processing instruction");
        }
        self.start_tag().map(Some)
    }

    fn close(&mut self, name: &'a str) -> Result<(), XmlError> {
        match self.stack.pop() {
            Some(open) if open == name => {
                if self.stack.is_empty() {
                    self.done = true;
                }
                Ok(())
            }
            _ => self.err("an end tag that doesn't match its start tag"),
        }
    }

    fn text(&mut self) -> Result<Event<'a>, XmlError> {
        let rest = self.rest();
        // Searched no further than the cap: a run past it is refused unread.
        let len = rest
            .bytes()
            .take(self.limits.text_bytes.saturating_add(1))
            .position(|b| b == b'<')
            .unwrap_or(rest.len().min(self.limits.text_bytes.saturating_add(1)));
        if len > self.limits.text_bytes {
            return self.err("a text run longer than its cap");
        }
        let raw = rest.get(..len).unwrap_or_default();
        if raw.contains("]]>") {
            return self.err("`]]>` in text");
        }
        let decoded = decode(raw).map_err(|(offset, reason)| XmlError {
            at: self.pos + offset,
            reason,
        })?;
        self.pos += len;
        Ok(Event::Text(decoded))
    }

    fn name(&mut self) -> Result<&'a str, XmlError> {
        let rest = self.rest();
        let len = rest
            .bytes()
            .take_while(|&b| is_name_byte(b))
            .take(self.limits.name_bytes + 1)
            .count();
        if len == 0 {
            return self.err("a missing or invalid name");
        }
        if len > self.limits.name_bytes {
            return self.err("a name longer than its cap");
        }
        let name = rest.get(..len).unwrap_or_default();
        if name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return self.err("a name that starts with a digit, `-` or `.`");
        }
        self.pos += len;
        Ok(name)
    }

    fn end_tag(&mut self) -> Result<Event<'a>, XmlError> {
        self.pos += 2;
        let name = self.name()?;
        self.skip_whitespace();
        if self.rest().is_empty() {
            return self.err("the document ends inside a tag (truncated)");
        }
        if !self.rest().starts_with('>') {
            return self.err("a malformed end tag");
        }
        self.pos += 1;
        self.close(name)?;
        Ok(Event::End { name })
    }

    fn start_tag(&mut self) -> Result<Event<'a>, XmlError> {
        if self.done {
            return self.err("a second root element");
        }
        if self.stack.len() >= self.limits.depth {
            return self.err("elements nested deeper than the cap");
        }
        if self.elements >= self.limits.elements {
            return self.err("more elements than the cap");
        }
        self.pos += 1;
        let name = self.name()?;
        let mut attributes: Vec<(&'a str, Cow<'a, str>)> = Vec::new();
        loop {
            let before = self.pos;
            self.skip_whitespace();
            let rest = self.rest();
            if rest.starts_with("/>") {
                self.pos += 2;
                self.open(name);
                self.pending_end = Some(name);
                return Ok(Event::Start { name, attributes });
            }
            if rest.starts_with('>') {
                self.pos += 1;
                self.open(name);
                return Ok(Event::Start { name, attributes });
            }
            if rest.is_empty() {
                return self.err("the document ends inside a tag (truncated)");
            }
            if self.pos == before {
                return self.err("attributes not separated by whitespace");
            }
            if attributes.len() >= self.limits.attributes {
                return self.err("more attributes than the cap");
            }
            let key = self.name()?;
            self.skip_whitespace();
            if self.rest().is_empty() {
                return self.err("the document ends inside a tag (truncated)");
            }
            if !self.rest().starts_with('=') {
                return self.err("an attribute without a value");
            }
            self.pos += 1;
            self.skip_whitespace();
            let rest = self.rest();
            let quote = match rest.chars().next() {
                Some(q @ ('"' | '\'')) => q,
                _ => return self.err("an unquoted attribute value"),
            };
            let body = rest.get(1..).unwrap_or_default();
            // Searched no further than the cap.
            let quote = quote as u8;
            let Some(len) = body
                .bytes()
                .take(self.limits.value_bytes.saturating_add(1))
                .position(|b| b == quote)
            else {
                return if body.len() > self.limits.value_bytes {
                    self.err("an attribute value longer than its cap")
                } else {
                    self.err("an unterminated attribute value (truncated)")
                };
            };
            let raw = body.get(..len).unwrap_or_default();
            if raw.contains('<') {
                return self.err("`<` in an attribute value");
            }
            if attributes.iter().any(|(k, _)| *k == key) {
                return self.err("a duplicate attribute");
            }
            let value = decode(raw).map_err(|(offset, reason)| XmlError {
                at: self.pos + 1 + offset,
                reason,
            })?;
            self.pos += 1 + len + 1;
            attributes.push((key, value));
        }
    }

    fn open(&mut self, name: &'a str) {
        self.stack.push(name);
        self.elements += 1;
        self.started = true;
    }
}

/// Name characters: ASCII letters, digits, `_ - . :`. Yum metadata uses nothing else; a
/// non-ASCII name is refused as invalid.
fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
}

/// Whether XML 1.0 allows `c` in a document (the `Char` production).
fn allowed_char(c: char) -> bool {
    matches!(c, '\u{9}' | '\u{A}' | '\u{D}')
        || ('\u{20}'..='\u{D7FF}').contains(&c)
        || ('\u{E000}'..='\u{FFFD}').contains(&c)
        || ('\u{10000}'..='\u{10FFFF}').contains(&c)
}

/// `raw` with its references replaced. Borrowed when it has none. `Err` holds the offending
/// offset within `raw` and why.
fn decode(raw: &str) -> Result<Cow<'_, str>, (usize, &'static str)> {
    if let Some(bad) = raw.chars().position(|c| !allowed_char(c)) {
        let at = raw.char_indices().nth(bad).map_or(0, |(i, _)| i);
        return Err((at, "a character XML doesn't allow"));
    }
    let Some(first) = raw.find('&') else {
        return Ok(Cow::Borrowed(raw));
    };
    let mut out = String::with_capacity(raw.len());
    out.push_str(raw.get(..first).unwrap_or_default());
    let mut at = first;
    while at < raw.len() {
        let rest = raw.get(at..).unwrap_or_default();
        if !rest.starts_with('&') {
            let next = rest.find('&').unwrap_or(rest.len());
            out.push_str(rest.get(..next).unwrap_or_default());
            at += next;
            continue;
        }
        // The longest reference is `&#x10FFFF;` (10 bytes); `;` is ASCII, so its offset is a
        // character boundary.
        let Some(semi) = rest.bytes().take(12).position(|b| b == b';') else {
            return Err((at, "an unterminated or overlong reference"));
        };
        let body = rest.get(1..semi).unwrap_or_default();
        let c = match body {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = body.strip_prefix("#x") {
                    (!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| u32::from_str_radix(hex, 16).ok())
                        .flatten()
                } else if let Some(dec) = body.strip_prefix('#') {
                    (!dec.is_empty() && dec.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| dec.parse::<u32>().ok())
                        .flatten()
                } else {
                    return Err((at, "an entity reference other than the five XML predefines"));
                };
                match code.and_then(char::from_u32).filter(|&c| allowed_char(c)) {
                    Some(c) => c,
                    None => return Err((at, "a character reference to a character XML forbids")),
                }
            }
        };
        out.push(c);
        at += semi + 1;
    }
    Ok(Cow::Owned(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every event of `doc`, or the first error.
    fn events(doc: &str) -> Result<Vec<Event<'_>>, XmlError> {
        events_with(doc, Limits::DEFAULT)
    }

    fn events_with(doc: &str, limits: Limits) -> Result<Vec<Event<'_>>, XmlError> {
        let mut reader = Reader::new(doc.as_bytes(), limits)?;
        let mut out = Vec::new();
        while let Some(e) = reader.next_event()? {
            out.push(e);
        }
        Ok(out)
    }

    fn refused(doc: &str) -> &'static str {
        events(doc).err().map_or("accepted", |e| e.reason)
    }

    #[test]
    fn a_yum_document_reads_as_events() -> Result<(), XmlError> {
        let doc = "<?xml version=\"1.0\" encoding='UTF-8'?>\n<updates>\
                   <update type=\"security\"><id>ALAS2-1</id>\
                   <package name=\"a&amp;b\" epoch='0'/></update></updates>\n";
        let got = events(doc)?;
        let names: Vec<String> = got
            .iter()
            .map(|e| match e {
                Event::Start { name, .. } => format!("<{name}"),
                Event::End { name } => format!("</{name}"),
                Event::Text(t) => t.to_string(),
            })
            .collect();
        assert_eq!(
            names,
            [
                "<updates",
                "<update",
                "<id",
                "ALAS2-1",
                "</id",
                "<package",
                "</package",
                "</update",
                "</updates"
            ]
        );
        let package = got.iter().find_map(|e| match e {
            Event::Start { name, attributes } if *name == "package" => Some(attributes.clone()),
            _ => None,
        });
        assert_eq!(
            package,
            Some(vec![
                ("name", Cow::Owned("a&b".to_owned())),
                ("epoch", Cow::Borrowed("0"))
            ])
        );
        Ok(())
    }

    #[test]
    fn the_five_entities_and_character_references_decode() -> Result<(), XmlError> {
        let got = events("<a>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&#x1F600;&amp;#039;</a>")?;
        assert_eq!(
            got.get(1),
            Some(&Event::Text(Cow::Owned(
                "<>&\"'AB\u{1F600}&#039;".to_owned()
            )))
        );
        Ok(())
    }

    #[test]
    fn dtds_entities_and_everything_else_are_refused() {
        for (doc, why) in [
            // The billion-laughs shape and external entities: no DTD at all.
            (
                "<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]><a>&lol2;</a>",
                "DTD",
            ),
            (
                "<?xml version=\"1.0\"?><!DOCTYPE a SYSTEM \"file:///etc/passwd\"><a/>",
                "DTD",
            ),
            ("<a>&xxe;</a>", "five XML predefines"),
            ("<a>&lol</a>", "unterminated"),
            ("<a>&#0;</a>", "forbids"),
            ("<a>&#xD800;</a>", "forbids"),
            ("<a>&#x110000;</a>", "forbids"),
            ("<a>&#;</a>", "forbids"),
            ("<a>&#x;</a>", "forbids"),
            ("<a>&#99999999999999999999;</a>", "overlong"),
            ("<a x=\"&foo;\"/>", "five XML predefines"),
            ("<a><!-- hi --></a>", "comment"),
            ("<a><![CDATA[x]]></a>", "CDATA"),
            ("<a><?php x ?></a>", "processing instruction"),
            ("<?xml-stylesheet href='x'?><a/>", "processing instruction"),
            ("<?xml version='1.0' encoding='UTF-16'?><a/>", "UTF-8"),
            ("<a>\u{1}</a>", "doesn't allow"),
            ("<a>]]></a>", "]]>"),
        ] {
            let reason = refused(doc);
            assert!(reason.contains(why), "{doc}: {reason}");
        }
    }

    #[test]
    fn malformed_and_truncated_documents_are_refused() {
        for (doc, why) in [
            ("", "no root"),
            ("   ", "no root"),
            ("<a>", "truncated"),
            ("<a><b></b>", "truncated"),
            ("<a x=\"1", "truncated"),
            ("<a x", "truncated"),
            ("<a></b>", "doesn't match"),
            ("<a><b></a></b>", "doesn't match"),
            ("<a/><b/>", "content after"),
            ("text<a/>", "text outside"),
            ("<a/>text", "content after"),
            ("<a x=1/>", "unquoted"),
            ("<a x/>", "without a value"),
            ("<a x=\"1\"x=\"2\"/>", "not separated"),
            ("<a x=\"1\" x=\"2\"/>", "duplicate"),
            ("<a x=\"<\"/>", "`<` in an attribute"),
            ("<1a/>", "starts with a digit"),
            ("<a\u{e9}/>", "not separated"),
            ("<a>&amp;\u{65e5}\u{672c}\u{8a9e}</a", "truncated"),
            ("<a></a x>", "malformed end tag"),
            ("< a/>", "invalid name"),
        ] {
            let reason = refused(doc);
            assert!(reason.contains(why), "{doc:?}: {reason}");
        }
        assert!(Reader::new(b"<a>\xff</a>", Limits::DEFAULT).is_err());
    }

    #[test]
    fn every_cap_is_enforced() {
        let tight = Limits {
            depth: 3,
            attributes: 2,
            name_bytes: 4,
            value_bytes: 8,
            text_bytes: 8,
            elements: 5,
        };
        let refused = |doc: &str| {
            events_with(doc, tight)
                .err()
                .map_or("accepted", |e| e.reason)
        };
        assert_eq!(refused("<a><b><c/></b></a>"), "accepted");
        assert!(refused("<a><b><c><d/></c></b></a>").contains("deeper"));
        assert!(refused("<a x='1' y='2' z='3'/>").contains("more attributes"));
        assert!(refused("<abcde/>").contains("name longer"));
        assert!(refused("<a x='123456789'/>").contains("value longer"));
        assert!(refused("<a>123456789</a>").contains("text run longer"));
        assert!(refused("<a><b/><b/><b/><b/><b/></a>").contains("more elements"));
        // A huge attribute is refused at its cap, before it is decoded or copied.
        let huge = format!("<a x=\"{}\"/>", "&amp;".repeat(1_000_000));
        assert!(
            events(&huge)
                .err()
                .is_some_and(|e| e.reason.contains("value longer"))
        );
        // Deep nesting of the default reader stops at 16.
        let deep = format!("{}{}", "<a>".repeat(17), "</a>".repeat(17));
        assert!(
            events(&deep)
                .err()
                .is_some_and(|e| e.reason.contains("deeper"))
        );
    }
}
