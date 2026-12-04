//! Maven's `ComparableVersion` (maven-artifact 3.9.16), parsing and order alike.
//!
//! A version is a list of items: numbers, qualifiers and sub-lists. `.` separates items in a
//! list; `-`, and every switch between digits and letters, opens a sub-list. Each list then
//! drops its trailing "null" items (`0`, the release qualifier, empty lists).
//!
//! - Qualifiers order alpha < beta < milestone < rc = cr < snapshot < "" = ga = final =
//!   release < sp, then any other qualifier, by its lower-case text. `a`, `b` and `m`
//!   directly followed by a digit mean alpha, beta and milestone.
//! - Numbers compare numerically, but by Java type first: a number of at most 9 digits
//!   (an `IntItem`) sorts before one of 10 to 18 (`LongItem`) and that before a longer one
//!   (`BigIntegerItem`), counted after leading zeros are stripped. An all-zero string keeps
//!   its zeros, so a run of 19 zeros is a `BigIntegerItem` 0, which sorts above an `IntItem`
//!   0 when they meet.
//! - Across kinds: number > list > qualifier.
//!
//! **Maven's order is not transitive.** A missing item ("null") equals `0` but sorts above
//! qualifiers and lists or below them by value (ComparableVersion.java, maven-3.9.16: lines
//! 119/189/260 for numbers, 381 for qualifiers, 459 for lists), while across kinds a number
//! always beats a list (134, 472) and a list a qualifier (394, 475). So Maven orders
//! `1-alpha > 1.ga.1 > 1 > 1-alpha` and `1x > 1 > 1-0a1 > 1x`. Rather than invent a
//! tiebreak, Karst accepts only versions whose normalized form has the shape real versions
//! have, on which Maven's order is transitive (tests/integration/hostile.rs checks every
//! triple of a qualifier-heavy sample):
//!
//! - the version starts with a number (or normalizes to nothing, like `0`);
//! - in every list, a qualifier may only be the first item, and a sub-list only the last;
//! - no list starts with a sub-list.
//!
//! Anything else (`1.ga.1`, `1.x-x`, `1-0a1`, `r09`, `1-0.alpha`) is a parse error: "cannot
//! compare". `31.1-jre`, `9.4.51.v20230217`, `1.0-1`, `4.1.100.Final`, `2.0b4` and
//! `1.0.0-alpha.1` are all accepted.
//!
//! Other deviations: Maven lower-cases and recognizes digits in all of Unicode; Karst rejects
//! non-ASCII input, control characters and the empty string. Nesting is bounded by the input
//! length (512 bytes), which bounds the recursion in [`compare`].

use std::cmp::Ordering;

use crate::cmp_digits;

#[derive(Debug, Clone)]
pub(crate) enum Item {
    Number(Number),
    Qualifier(Box<[u8]>),
    List(Vec<Item>),
}

#[derive(Debug, Clone)]
pub(crate) struct Number {
    /// `IntItem` < `LongItem` < `BigIntegerItem`.
    kind: u8,
    digits: Box<[u8]>,
}

/// `QUALIFIERS`, in order; "" is the release.
const QUALIFIERS: [&[u8]; 7] = [
    b"alpha",
    b"beta",
    b"milestone",
    b"rc",
    b"snapshot",
    b"",
    b"sp",
];
const RELEASE_INDEX: usize = 5;

impl Item {
    fn is_null(&self) -> bool {
        match self {
            Self::Number(n) => n.digits.iter().all(|&d| d == b'0'),
            Self::Qualifier(q) => q.is_empty(),
            Self::List(items) => items.is_empty(),
        }
    }
}

pub(crate) fn parse(input: &[u8]) -> Result<Item, &'static str> {
    if input.is_empty() {
        return Err("empty");
    }
    if input.iter().any(u8::is_ascii_control) {
        return Err("control character");
    }
    let s = input.to_ascii_lowercase();
    // The chain of open lists, outermost first: each list's last item is the next list, so
    // only the innermost one ever receives items.
    let mut lists: Vec<Vec<Item>> = vec![Vec::new()];
    let mut is_digit = false;
    let mut start = 0;
    for (i, &c) in s.iter().enumerate() {
        let token = s.get(start..i).unwrap_or_default();
        if c == b'.' || c == b'-' {
            let item = if token.is_empty() {
                Item::Number(number(b"0"))
            } else {
                parse_item(is_digit, token)
            };
            push(&mut lists, item);
            start = i + 1;
            if c == b'-' {
                lists.push(Vec::new());
            }
        } else if c.is_ascii_digit() {
            if !is_digit && i > start {
                // 1.0.0.X1 < 1.0.0-X2: treat .X as -X for any string qualifier X.
                if lists.last().is_some_and(|l| !l.is_empty()) {
                    lists.push(Vec::new());
                }
                push(&mut lists, Item::Qualifier(qualifier(token, true)));
                start = i;
                lists.push(Vec::new());
            }
            is_digit = true;
        } else {
            if is_digit && i > start {
                push(&mut lists, parse_item(true, token));
                start = i;
                lists.push(Vec::new());
            }
            is_digit = false;
        }
    }
    let rest = s.get(start..).unwrap_or_default();
    if !rest.is_empty() {
        if !is_digit && lists.last().is_some_and(|l| !l.is_empty()) {
            lists.push(Vec::new());
        }
        push(&mut lists, parse_item(is_digit, rest));
    }
    // Close the chain from the innermost list out, normalizing each before its parent.
    let mut inner: Option<Vec<Item>> = None;
    while let Some(mut list) = lists.pop() {
        if let Some(child) = inner.take() {
            list.push(Item::List(child));
        }
        normalize(&mut list);
        inner = Some(list);
    }
    let root = inner.unwrap_or_default();
    if !ordered_shape(&root) {
        return Err("a shape on which Maven's order is not transitive");
    }
    Ok(Item::List(root))
}

/// Whether a normalized version has the shape on which Maven's order is transitive (module
/// docs). Sub-lists are only ever last, so the chain is walked without recursion.
fn ordered_shape(root: &[Item]) -> bool {
    if matches!(root.first(), Some(Item::Qualifier(_))) {
        return false;
    }
    let mut list = root;
    loop {
        if matches!(list.first(), Some(Item::List(_))) {
            return false;
        }
        let mut next = None;
        for (i, item) in list.iter().enumerate() {
            match item {
                Item::Number(_) => {}
                Item::Qualifier(_) if i == 0 => {}
                Item::Qualifier(_) => return false,
                Item::List(inner) if i + 1 == list.len() => next = Some(inner.as_slice()),
                Item::List(_) => return false,
            }
        }
        match next {
            Some(inner) => list = inner,
            None => return true,
        }
    }
}

fn push(lists: &mut [Vec<Item>], item: Item) {
    if let Some(list) = lists.last_mut() {
        list.push(item);
    }
}

/// Removes trailing null items, skipping over non-null lists (`ListItem.normalize`).
fn normalize(list: &mut Vec<Item>) {
    let mut i = list.len();
    while i > 0 {
        i -= 1;
        let Some(item) = list.get(i) else { break };
        if item.is_null() {
            list.remove(i);
        } else if !matches!(item, Item::List(_)) {
            break;
        }
    }
}

fn parse_item(is_digit: bool, token: &[u8]) -> Item {
    if is_digit {
        Item::Number(number(token))
    } else {
        Item::Qualifier(qualifier(token, false))
    }
}

fn number(token: &[u8]) -> Number {
    // stripLeadingZeroes: an all-zero string is kept as it is.
    let digits = match token.iter().position(|&d| d != b'0') {
        Some(first) => token.get(first..).unwrap_or_default(),
        None => token,
    };
    let kind = match digits.len() {
        0..=9 => 0,
        10..=18 => 1,
        _ => 2,
    };
    Number {
        kind,
        digits: digits.into(),
    }
}

/// `StringItem`'s constructor: the a/b/m shorthands, then the aliases.
fn qualifier(token: &[u8], followed_by_digit: bool) -> Box<[u8]> {
    let value: &[u8] = match (followed_by_digit, token) {
        (true, b"a") => b"alpha",
        (true, b"b") => b"beta",
        (true, b"m") => b"milestone",
        _ => token,
    };
    let value: &[u8] = match value {
        b"ga" | b"final" | b"release" => b"",
        b"cr" => b"rc",
        other => other,
    };
    value.into()
}

/// `comparableQualifier`: a known qualifier's index, else (after all of them) its text.
fn qualifier_key(q: &[u8]) -> (usize, &[u8]) {
    match QUALIFIERS.iter().position(|k| *k == q) {
        Some(i) => (i, b""),
        None => (QUALIFIERS.len(), q),
    }
}

pub(crate) fn compare(a: &Item, b: &Item) -> Ordering {
    compare_items(a, Some(b))
}

/// `Item.compareTo`, where `None` is Java's `null` (a missing item).
fn compare_items(a: &Item, b: Option<&Item>) -> Ordering {
    match (a, b) {
        (Item::Number(_), None) => {
            if a.is_null() {
                Ordering::Equal
            } else {
                Ordering::Greater
            }
        }
        (Item::Number(x), Some(Item::Number(y))) => x
            .kind
            .cmp(&y.kind)
            .then_with(|| cmp_digits(&x.digits, &y.digits)),
        (Item::Number(_), Some(Item::Qualifier(_) | Item::List(_))) => Ordering::Greater,
        (Item::Qualifier(q), None) => qualifier_key(q).cmp(&(RELEASE_INDEX, &b""[..])),
        (Item::Qualifier(_), Some(Item::Number(_) | Item::List(_))) => Ordering::Less,
        (Item::Qualifier(x), Some(Item::Qualifier(y))) => qualifier_key(x).cmp(&qualifier_key(y)),
        (Item::List(items), None) => items
            .iter()
            .map(|item| compare_items(item, None))
            .find(|o| *o != Ordering::Equal)
            .unwrap_or(Ordering::Equal),
        (Item::List(_), Some(Item::Number(_))) => Ordering::Less,
        (Item::List(_), Some(Item::Qualifier(_))) => Ordering::Greater,
        (Item::List(left), Some(Item::List(right))) => {
            for i in 0..left.len().max(right.len()) {
                let order = match (left.get(i), right.get(i)) {
                    (Some(l), r) => compare_items(l, r),
                    (None, Some(r)) => compare_items(r, None).reverse(),
                    (None, None) => Ordering::Equal,
                };
                if order != Ordering::Equal {
                    return order;
                }
            }
            Ordering::Equal
        }
    }
}
