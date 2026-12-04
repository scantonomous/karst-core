//! A byte cursor shared by the SemVer and PEP 440 parsers. Every read is bounds-checked, so
//! no input can make it panic.

use crate::digit_run;

pub(crate) struct Cursor<'a> {
    s: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(s: &'a [u8]) -> Self {
        Self { s, pos: 0 }
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.s.get(self.pos..).unwrap_or_default()
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.at(0)
    }

    /// The byte `offset` places ahead.
    pub(crate) fn at(&self, offset: usize) -> Option<u8> {
        self.s.get(self.pos + offset).copied()
    }

    pub(crate) fn at_end(&self) -> bool {
        self.pos >= self.s.len()
    }

    /// Consumes `c` if it is next.
    pub(crate) fn eat(&mut self, c: u8) -> bool {
        let found = self.peek() == Some(c);
        if found {
            self.pos += 1;
        }
        found
    }

    /// Consumes and returns the longest run of bytes matching `pred` (possibly empty).
    pub(crate) fn take_while(&mut self, pred: impl Fn(u8) -> bool) -> &'a [u8] {
        let rest = self.rest();
        let n = rest.iter().take_while(|&&c| pred(c)).count();
        self.pos += n;
        rest.get(..n).unwrap_or_default()
    }

    /// Consumes one or more ASCII digits.
    pub(crate) fn digits(&mut self) -> Option<&'a [u8]> {
        let rest = self.rest();
        let n = digit_run(rest);
        if n == 0 {
            return None;
        }
        self.pos += n;
        rest.get(..n)
    }

    /// Consumes the first of `words` the input starts with, ignoring ASCII case, and returns
    /// its index.
    pub(crate) fn word_ignore_case(&mut self, words: &[&[u8]]) -> Option<usize> {
        let rest = self.rest();
        let i = words.iter().position(|w| {
            rest.get(..w.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(w))
        })?;
        self.pos += words.get(i).map_or(0, |w| w.len());
        Some(i)
    }
}
