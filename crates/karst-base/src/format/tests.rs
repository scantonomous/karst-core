//! The framing and string-table checks, tested here so they hold wherever karst-base goes, not
//! only through the readers that use them.

use super::*;

const TEST: Framing = Framing {
    magic: *b"KARSTTST",
    version: 2,
    sections: 2,
    name: "test file",
};

fn file(sections: [&[u8]; 2]) -> Vec<u8> {
    let written: Result<Vec<u8>, FileError> = TEST.write(|i, out| {
        out.extend_from_slice(sections.get(i).copied().unwrap_or_default());
        Ok(())
    });
    written.unwrap_or_default()
}

/// The `detail` of a `Corrupt` error, or the error's text for any other.
fn detail<T>(result: Result<T, FileError>) -> String {
    match result {
        Ok(_) => String::from("(accepted)"),
        Err(FileError::Corrupt { detail, .. }) => detail,
        Err(other) => other.to_string(),
    }
}

/// A string table body: `strings` as given, unchecked, so a test can break its rules.
fn table(strings: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    put32(&mut out, strings.len() as u32);
    let mut offset = 0;
    put32(&mut out, 0);
    for s in strings {
        offset += s.len() as u32;
        put32(&mut out, offset);
    }
    for s in strings {
        out.extend_from_slice(s);
    }
    out
}

/// A change to a good file's bytes.
type Damage = Box<dyn Fn(&mut Vec<u8>)>;

fn budget() -> Budget {
    Budget::new(1 << 20, "the test file")
}

#[test]
fn sections_round_trip_with_their_padding() -> Result<(), FileError> {
    let bytes = file([b"abc", b"0123456789"]);
    assert_eq!(bytes.len() % 8, 0);
    assert_eq!(TEST.bodies(&bytes)?, vec![&b"abc"[..], &b"0123456789"[..]]);
    Ok(())
}

#[test]
fn a_damaged_file_is_refused_with_what_is_wrong() {
    let good = file([b"abc", b"0123456789"]);
    let start = TEST.data_start();
    let cases: [(&str, Damage); 6] = [
        ("bad magic bytes", Box::new(|b| b[0] ^= 1)),
        (
            "the header fails its SHA-256 check",
            Box::new(|b| b[20] ^= 1),
        ),
        (
            "section 1 fails its SHA-256 check",
            Box::new(move |b| b[start] ^= 1),
        ),
        (
            "a section's padding is not zero",
            Box::new(move |b| b[start + 3] = 1),
        ),
        (
            "bytes follow the last section",
            Box::new(|b| b.extend_from_slice(&[0; 8])),
        ),
        (
            "a section's declared length runs past the end of the file",
            Box::new(|b| b.truncate(b.len() - 8)),
        ),
    ];
    for (expected, damage) in cases {
        let mut bytes = good.clone();
        damage(&mut bytes);
        let got = detail(TEST.bodies(&bytes));
        assert!(got.contains(expected), "{expected}: got {got}");
    }
}

#[test]
fn another_format_version_is_refused_by_name() {
    let mut older = file([b"abc", b"d"]);
    older[8] = 1;
    let got = detail(TEST.bodies(&older));
    assert_eq!(
        got,
        "test file format version 1 was collected by an older Karst; collect again"
    );
    let mut newer = file([b"abc", b"d"]);
    newer[8] = 3;
    let got = detail(TEST.bodies(&newer));
    assert!(
        got.starts_with("test file format version 3 is not supported"),
        "{got}"
    );
}

#[test]
fn a_written_string_table_decodes_to_its_sorted_strings() -> Result<(), FileError> {
    let mut strings = Strings::collect("test file");
    for s in [&b"pear"[..], b"apple", b"pear"] {
        strings.id(s);
    }
    let (body, mut lookup) = strings.into_lookup()?;
    assert_eq!((lookup.id(b"apple"), lookup.id(b"pear")), (0, 1));
    assert_eq!(lookup.id(b"plum"), NONE);
    let table = decode_strings(&body, budget())?;
    assert_eq!(table.strings, vec![&b"apple"[..], &b"pear"[..]]);
    Ok(())
}

#[test]
fn a_string_table_out_of_order_or_repeated_is_refused() {
    for strings in [&[&b"b"[..], b"a"][..], &[&b"a"[..], b"a"][..]] {
        let got = detail(decode_strings(&table(strings), budget()));
        assert_eq!(got, "the string table is not sorted and deduplicated");
    }
}

#[test]
fn string_table_offsets_must_cover_the_pool_exactly() {
    let mut extra = table(&[b"a", b"b"]);
    extra.push(b'c');
    let got = detail(decode_strings(&extra, budget()));
    assert_eq!(got, "the string table's offsets don't cover its pool");

    let mut past = table(&[b"a"]);
    past.truncate(past.len() - 1);
    let got = detail(decode_strings(&past, budget()));
    assert_eq!(got, "a string table offset is out of range");
}

#[test]
fn a_string_no_reference_uses_is_refused() -> Result<(), FileError> {
    let body = table(&[b"a", b"b"]);
    let table = decode_strings(&body, budget())?;
    assert_eq!(table.text(1)?, "b");
    let got = detail(table.all_used());
    assert_eq!(got, "the string table holds a string no record uses");
    table.peek(0)?;
    table.all_used()
}

#[test]
fn copies_past_the_budget_are_refused() -> Result<(), FileError> {
    // The table's own slots (one per string, plus one) are charged first; then 5 bytes are left.
    let limit = 2 * std::mem::size_of::<(usize, &[u8], Cell<bool>)>() + 5;
    let body = table(&[b"0123456789"]);
    let table = decode_strings(&body, Budget::new(limit, "the test file"))?;
    assert_eq!(table.peek(0)?, b"0123456789");
    let got = detail(table.bytes(0));
    assert_eq!(
        got,
        format!("the test file decodes to more than {limit} bytes")
    );
    Ok(())
}
