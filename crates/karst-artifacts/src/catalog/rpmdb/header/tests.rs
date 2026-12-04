//! Header blobs built here to rpm's layout, the real `blob.bin` from go-rpmdb, and Go's own
//! `path.Clean` cases. The real databases' headers are read in `rpmdb`'s tests.

// The parser's own lints are for hostile input; these tests build their input.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use super::*;

type R<T> = Result<T, Box<dyn std::error::Error>>;

/// One entry to lay out: tag, type, count and its data.
struct E {
    tag: i32,
    kind: u32,
    count: u32,
    data: Vec<u8>,
}

fn s(tag: i32, text: &str) -> E {
    E {
        tag,
        kind: RPM_STRING_TYPE,
        count: 1,
        data: [text.as_bytes(), b"\0"].concat(),
    }
}

fn sa(tag: i32, items: &[&str]) -> E {
    E {
        tag,
        kind: RPM_STRING_ARRAY_TYPE,
        count: items.len() as u32,
        data: items
            .iter()
            .flat_map(|i| [i.as_bytes(), b"\0"].concat())
            .collect(),
    }
}

fn i32s(tag: i32, values: &[i32]) -> E {
    E {
        tag,
        kind: RPM_INT32_TYPE,
        count: values.len() as u32,
        data: values.iter().flat_map(|v| v.to_be_bytes()).collect(),
    }
}

fn info(tag: i32, kind: u32, offset: i32, count: u32) -> Vec<u8> {
    [
        tag.to_be_bytes(),
        kind.to_be_bytes(),
        offset.to_be_bytes(),
        count.to_be_bytes(),
    ]
    .concat()
}

/// Lays `entries` out as rpm does: data in order, each aligned to its type. With `region`, an
/// immutable region tag first and its trailer after the region's data; `dribble` entries
/// come after the trailer.
fn blob(entries: &[E], region: bool, dribble: &[E]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut index = Vec::new();
    let place = |e: &E, data: &mut Vec<u8>, index: &mut Vec<Vec<u8>>| {
        let align = TYPE_ALIGN[e.kind as usize] as usize;
        while !data.len().is_multiple_of(align) {
            data.push(0);
        }
        index.push(info(e.tag, e.kind, data.len() as i32, e.count));
        data.extend_from_slice(&e.data);
    };
    for e in entries {
        place(e, &mut data, &mut index);
    }
    if region {
        let ril = entries.len() as i32 + 1;
        let trailer_at = data.len() as i32;
        data.extend(info(RPMTAG_HEADERIMMUTABLE, RPM_BIN_TYPE, -(ril * 16), 16));
        index.insert(
            0,
            info(RPMTAG_HEADERIMMUTABLE, RPM_BIN_TYPE, trailer_at, 16),
        );
    }
    for e in dribble {
        place(e, &mut data, &mut index);
    }
    let mut out = (index.len() as i32).to_be_bytes().to_vec();
    out.extend((data.len() as i32).to_be_bytes());
    out.extend(index.concat());
    out.extend(data);
    out
}

fn bash() -> Vec<E> {
    vec![
        s(RPMTAG_NAME, "bash"),
        s(RPMTAG_VERSION, "5.2.15"),
        s(RPMTAG_RELEASE, "1.amzn2023"),
        i32s(RPMTAG_EPOCH, &[2]),
        i32s(RPMTAG_SIZE, &[123_456]),
        s(RPMTAG_VENDOR, "(none)"),
        s(RPMTAG_LICENSE, "GPLv3+"),
        s(RPMTAG_ARCH, "x86_64"),
        s(RPMTAG_SOURCERPM, "bash-5.2.15-1.amzn2023.src.rpm"),
        i32s(RPMTAG_DIRINDEXES, &[0, 1, 0]),
        sa(RPMTAG_BASENAMES, &["bash", "bashrc", "sh"]),
        sa(RPMTAG_DIRNAMES, &["/usr/bin/", "/etc/"]),
    ]
}

fn budget() -> PathBudget {
    PathBudget::default()
}

fn paths(p: &PackageInfo<'_>) -> R<Vec<String>> {
    match p.file_names(&mut budget())? {
        FileList::Paths(paths) => Ok(paths
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect()),
        FileList::Invalid => Err("invalid file list".into()),
    }
}

#[test]
fn a_v4_header_with_a_region_gives_its_fields_and_files() -> R<()> {
    let b = blob(&bash(), true, &[]);
    let p = parse(&b)?;
    assert_eq!(p.name, b"bash");
    assert_eq!(p.version, b"5.2.15");
    assert_eq!(p.release, b"1.amzn2023");
    assert_eq!(p.epoch, Some(2));
    assert_eq!(p.size, 123_456);
    assert_eq!(p.vendor, b"", "(none) reads as empty");
    assert_eq!(p.license, b"GPLv3+");
    assert_eq!(p.arch, b"x86_64");
    assert_eq!(p.source_rpm, b"bash-5.2.15-1.amzn2023.src.rpm");
    assert_eq!(paths(&p)?, ["/usr/bin/bash", "/etc/bashrc", "/usr/bin/sh"]);
    Ok(())
}

#[test]
fn a_legacy_header_without_a_region_reads_alike() -> R<()> {
    let b = blob(&bash(), false, &[]);
    let p = parse(&b)?;
    assert_eq!(p.name, b"bash");
    assert_eq!(p.epoch, Some(2));
    Ok(())
}

#[test]
fn absent_tags_read_as_go_rpmdb_reads_them() -> R<()> {
    let b = blob(&[s(RPMTAG_NAME, "gpg-pubkey")], true, &[]);
    let p = parse(&b)?;
    assert_eq!(p.epoch, None);
    assert_eq!(p.size, 0);
    assert!(p.arch.is_empty() && p.source_rpm.is_empty());
    assert_eq!(p.file_names(&mut budget())?, FileList::Paths(vec![]));
    // `(none)` only empties the three tags go-rpmdb empties.
    let b = blob(
        &[s(RPMTAG_NAME, "(none)"), s(RPMTAG_SOURCERPM, "(none)")],
        true,
        &[],
    );
    let p = parse(&b)?;
    assert_eq!(p.name, b"(none)");
    assert!(p.source_rpm.is_empty());
    Ok(())
}

#[test]
fn dribble_entries_replace_the_region_s() -> R<()> {
    let b = blob(
        &[s(RPMTAG_NAME, "old"), s(RPMTAG_VERSION, "1")],
        true,
        &[s(RPMTAG_NAME, "new"), s(RPMTAG_RELEASE, "9")],
    );
    let p = parse(&b)?;
    assert_eq!(p.name, b"new");
    assert_eq!(p.version, b"1");
    assert_eq!(p.release, b"9");
    // go-rpmdb reads dribble entries only when the region leaves two or more
    // (`blob.ril < len(peList)-1`); a lone one then leaves the data lengths short of `dl`.
    // Ported as it is: such a header fails here as it does in Syft.
    let lone = blob(&[s(RPMTAG_NAME, "old")], true, &[s(RPMTAG_NAME, "new")]);
    assert_eq!(parse(&lone).err(), Some(HeaderError::DataLength));
    Ok(())
}

#[test]
fn counts_and_lengths_out_of_range_are_refused() {
    let good = blob(&bash(), true, &[]);
    let with = |at: usize, value: i32| {
        let mut b = good.clone();
        b[at..at + 4].copy_from_slice(&value.to_be_bytes());
        parse(&b).err()
    };
    assert_eq!(with(0, 0), Some(HeaderError::Counts));
    assert_eq!(with(0, -1), Some(HeaderError::Counts));
    assert_eq!(with(0, 0x10000), Some(HeaderError::Counts));
    assert_eq!(with(4, -1), Some(HeaderError::Counts));
    assert_eq!(with(4, 0x1000_0000), Some(HeaderError::Counts));
    // Within rpm's caps but 256 MiB or more in all: refused before anything is read.
    assert_eq!(with(4, 0x0fff_ffff), Some(HeaderError::TooLarge));
    let mut big = good.clone();
    big[0..4].copy_from_slice(&0xffffi32.to_be_bytes());
    big[4..8].copy_from_slice(&0x0fff_ffffi32.to_be_bytes());
    assert_eq!(parse(&big).err(), Some(HeaderError::TooLarge));
    // More declared than the blob holds.
    assert_eq!(
        parse(&good[..good.len() - 1]).err(),
        Some(HeaderError::Short)
    );
    assert_eq!(parse(&good[..7]).err(), Some(HeaderError::Short));
    assert_eq!(with(4, (good.len() - 8) as i32), Some(HeaderError::Short));
    // Fewer: the data lengths don't add up to dl.
    let mut longer = good.clone();
    let dl = i32::from_be_bytes([good[4], good[5], good[6], good[7]]);
    longer[4..8].copy_from_slice(&(dl + 4).to_be_bytes());
    longer.extend([0; 4]);
    assert_eq!(parse(&longer).err(), Some(HeaderError::DataLength));
}

/// The blob with entry `n` (0 is the region tag) changed by `edit`.
fn edited(entries: &[E], n: usize, edit: impl Fn(&mut [u8])) -> Vec<u8> {
    let mut b = blob(entries, true, &[]);
    let at = 8 + 16 * n;
    edit(&mut b[at..at + 16]);
    b
}

#[test]
fn malformed_entries_are_refused() {
    let entries = bash();
    let set = |field: usize, value: i32| {
        move |e: &mut [u8]| e[field..field + 4].copy_from_slice(&value.to_be_bytes())
    };
    // Overlapping data: VERSION's offset set to NAME's (rpm's check).
    let name_offset = 0;
    assert_eq!(
        parse(&edited(&entries, 2, set(8, name_offset))).err(),
        Some(HeaderError::Entry)
    );
    // A tag below 100 outside the region tag; a type past 9; an INT32 off its alignment.
    assert_eq!(
        parse(&edited(&entries, 1, set(0, 5))).err(),
        Some(HeaderError::Entry)
    );
    assert_eq!(
        parse(&edited(&entries, 1, set(4, 10))).err(),
        Some(HeaderError::Entry)
    );
    let epoch = 4;
    let b = blob(&entries, true, &[]);
    let epoch_offset = i32::from_be_bytes(
        b[8 + 16 * epoch + 8..8 + 16 * epoch + 12]
            .try_into()
            .unwrap_or_default(),
    );
    assert_eq!(
        parse(&edited(&entries, epoch, set(8, epoch_offset + 1))).err(),
        Some(HeaderError::Entry)
    );
    // A STRING with a count of 2; a string array claiming far more strings than it has.
    assert_eq!(
        parse(&edited(&entries, 1, set(12, 2))).err(),
        Some(HeaderError::DataLength)
    );
    let basenames = 11;
    assert_eq!(
        parse(&edited(&entries, basenames, set(12, -1))).err(),
        Some(HeaderError::DataLength)
    );
    // An INT32 array running past the data.
    assert_eq!(
        parse(&edited(&entries, 10, set(12, 0x0100_0000))).err(),
        Some(HeaderError::DataLength)
    );
}

#[test]
fn a_bad_region_is_refused() {
    let entries = bash();
    let set = |field: usize, value: i32| {
        move |e: &mut [u8]| e[field..field + 4].copy_from_slice(&value.to_be_bytes())
    };
    // The region tag's type, count, and an offset past the data.
    for (field, value) in [(4, 4), (12, 8), (8, 1 << 20), (8, -16)] {
        assert_eq!(
            parse(&edited(&entries, 0, set(field, value))).err(),
            Some(HeaderError::Region),
            "{field} {value}"
        );
    }
    // The trailer's own tag.
    let mut b = blob(&entries, true, &[]);
    let len = b.len();
    b[len - 16..len - 12].copy_from_slice(&62i32.to_be_bytes());
    assert_eq!(parse(&b).err(), Some(HeaderError::Region));
    // The trailer claiming more entries than there are.
    let mut b = blob(&entries, true, &[]);
    b[len - 8..len - 4].copy_from_slice(&(-16 * 100i32).to_be_bytes());
    assert_eq!(parse(&b).err(), Some(HeaderError::Region));
}

#[test]
fn kept_tags_must_have_go_rpmdb_s_types() {
    let wrong = [
        i32s(RPMTAG_NAME, &[1]),
        s(RPMTAG_EPOCH, "1"),
        s(RPMTAG_DIRINDEXES, "0"),
        s(RPMTAG_BASENAMES, "x"),
        i32s(RPMTAG_SOURCERPM, &[1]),
        // Not kept, but go-rpmdb checks them too.
        i32s(RPMTAG_REQUIRENAME, &[1]),
        s(RPMTAG_RSAHEADER, "sig"),
        s(RPMTAG_FILEMODES, "x"),
    ];
    for e in wrong {
        let tag = e.tag;
        assert_eq!(
            parse(&blob(&[s(RPMTAG_NAME, "p"), e], true, &[])).err(),
            Some(HeaderError::TagType),
            "{tag}"
        );
    }
}

#[test]
fn file_lists_go_rpmdb_rejects_are_invalid_and_a_negative_index_fails() -> R<()> {
    let with = |indexes: &[i32], bases: &[&str], dirs: &[&str]| {
        blob(
            &[
                s(RPMTAG_NAME, "p"),
                i32s(RPMTAG_DIRINDEXES, indexes),
                sa(RPMTAG_BASENAMES, bases),
                sa(RPMTAG_DIRNAMES, dirs),
            ],
            true,
            &[],
        )
    };
    assert_eq!(
        parse(&with(&[0, 1], &["a"], &["/"]))?.file_names(&mut budget())?,
        FileList::Invalid
    );
    assert_eq!(
        parse(&with(&[0], &["a"], &["/", "/b/"]))?.file_names(&mut budget())?,
        FileList::Invalid
    );
    assert_eq!(
        parse(&with(&[0, 2], &["a", "b"], &["/", "/b/"]))?.file_names(&mut budget())?,
        FileList::Invalid
    );
    assert_eq!(
        parse(&with(&[0, -1], &["a", "b"], &["/", "/b/"]))?.file_names(&mut budget()),
        Err(HeaderError::DirIndex)
    );
    // Joined and cleaned as Go's path.Join does.
    let b = with(&[0, 1, 1], &["a", "..", "c"], &["/x//y/", "/z/./"]);
    let p = parse(&b)?;
    assert_eq!(paths(&p)?, ["/x/y/a", "/", "/z/c"]);
    Ok(())
}

#[test]
fn go_rpmdb_s_blob_bin_parses_with_an_invalid_file_list() -> R<()> {
    // go-rpmdb's TestNevra: the header imports, and InstalledFiles fails (an index past
    // DIRNAMES).
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rpmdb/blob.bin"),
    )?;
    let p = parse(&bytes)?;
    assert_eq!(p.name, b"publicsuffix-list-dafsa");
    assert_eq!(p.version, b"20210518");
    assert_eq!(p.release, b"2.fc35");
    assert_eq!(p.arch, b"noarch");
    assert_eq!(p.source_rpm, b"publicsuffix-list-20210518-2.fc35.src.rpm");
    assert_eq!(p.file_names(&mut budget())?, FileList::Invalid);
    // Every truncation of it is refused, none panics.
    for cut in 0..bytes.len() {
        assert!(parse(&bytes[..cut]).is_err(), "cut at {cut}");
    }
    Ok(())
}

#[test]
fn clean_matches_go_s_path_clean() {
    // Go's own cases, `src/path/path_test.go` (`cleantests`), BSD-3-Clause.
    let cases = [
        ("", "."),
        ("abc", "abc"),
        ("abc/def", "abc/def"),
        ("a/b/c", "a/b/c"),
        (".", "."),
        ("..", ".."),
        ("../..", "../.."),
        ("../../abc", "../../abc"),
        ("/abc", "/abc"),
        ("/", "/"),
        ("abc/", "abc"),
        ("abc/def/", "abc/def"),
        ("a/b/c/", "a/b/c"),
        ("./", "."),
        ("../", ".."),
        ("../../", "../.."),
        ("/abc/", "/abc"),
        ("abc//def//ghi", "abc/def/ghi"),
        ("//abc", "/abc"),
        ("///abc", "/abc"),
        ("//abc//", "/abc"),
        ("abc//", "abc"),
        ("abc/./def", "abc/def"),
        ("/./abc/def", "/abc/def"),
        ("abc/.", "abc"),
        ("abc/def/ghi/../jkl", "abc/def/jkl"),
        ("abc/def/../ghi/../jkl", "abc/jkl"),
        ("abc/def/..", "abc"),
        ("abc/def/../..", "."),
        ("/abc/def/../..", "/"),
        ("abc/def/../../..", ".."),
        ("/abc/def/../../..", "/"),
        ("abc/def/../../../ghi/jkl/../../../mno", "../../mno"),
        ("abc/./../def", "def"),
        ("abc//./../def", "def"),
        ("abc/../../././../def", "../../def"),
    ];
    for (input, want) in cases {
        assert_eq!(
            String::from_utf8_lossy(&clean(input.as_bytes())),
            want,
            "{input:?}"
        );
    }
    assert_eq!(join(b"", b""), b"");
    assert_eq!(join(b"", b"a"), b"a");
    assert_eq!(join(b"/a", b""), b"/a");
}

fn bin(tag: i32, data: &[u8]) -> E {
    E {
        tag,
        kind: RPM_BIN_TYPE,
        count: data.len() as u32,
        data: data.to_vec(),
    }
}

#[test]
fn signature_packets_are_checked_as_go_rpmdb_s_parse_pgp_reads_them() {
    // A v4 packet in the old format (tag 0x89: two length bytes): sigType, pubKeyAlgo,
    // hashAlgo, then two subpacket areas of a 2-byte length each.
    let v4 = [0x89, 0, 0, 4, 0, 1, 8, 0, 2, 9, 9, 0, 0];
    // A v3 packet (tag 0x88: one length byte): 16 bytes after the version.
    let mut v3 = vec![0x88, 0, 3];
    v3.extend([0; 16]);
    // New format (0xc2), a one-byte length under 192, then version 4.
    let new = [0xc2, 10, 4, 0, 1, 8, 0, 0, 0, 0];
    let accepted: [&[u8]; 7] = [
        &v4,
        &v3,
        &new,
        // Under 4 bytes, no high bit, or a version go-rpmdb doesn't parse: an empty string.
        &[0x89, 0, 0],
        &[0x09, 0, 0, 0, 0],
        &[0x89, 0, 0, 5, 0],
        // Old format with an indeterminate length: no skip.
        &[0x8b, 4, 0, 1, 8, 0, 0, 0, 0],
    ];
    for (i, data) in accepted.into_iter().enumerate() {
        for tag in [RPMTAG_RSAHEADER, RPMTAG_PGP] {
            let b = blob(&[s(RPMTAG_NAME, "p"), bin(tag, data)], true, &[]);
            assert!(parse(&b).is_ok(), "accepted case {i}, tag {tag}");
        }
    }
    let refused: [&[u8]; 6] = [
        // Each a byte short of what go-rpmdb reads.
        &v4[..v4.len() - 1],
        &v3[..v3.len() - 1],
        &new[..new.len() - 1],
        // The skip runs past the end, then the version read fails.
        &[0x8a, 0, 0, 0],
        // A v4 area length past the end.
        &[0x89, 0, 0, 4, 0, 1, 8, 0xff, 0xff],
        // New format, a 4-byte length to skip and nothing after.
        &[0xc2, 0xff, 0, 0, 0, 0],
    ];
    for (i, data) in refused.into_iter().enumerate() {
        let b = blob(
            &[s(RPMTAG_NAME, "p"), bin(RPMTAG_RSAHEADER, data)],
            true,
            &[],
        );
        assert_eq!(
            parse(&b).err(),
            Some(HeaderError::Signature),
            "refused case {i}"
        );
    }
}

#[test]
fn file_list_tags_past_their_item_cap_are_refused_before_they_are_kept() {
    let many = MAX_ARRAY_ITEMS + 1;
    let names = E {
        tag: RPMTAG_BASENAMES,
        kind: RPM_STRING_ARRAY_TYPE,
        count: many as u32,
        data: b"a\0".repeat(many),
    };
    let b = blob(&[s(RPMTAG_NAME, "p"), names], true, &[]);
    assert_eq!(parse(&b).err(), Some(HeaderError::TooManyItems));
    let indexes = E {
        tag: RPMTAG_DIRINDEXES,
        kind: RPM_INT32_TYPE,
        count: many as u32,
        data: vec![0; 4 * many],
    };
    let b = blob(&[s(RPMTAG_NAME, "p"), indexes], true, &[]);
    assert_eq!(parse(&b).err(), Some(HeaderError::TooManyItems));
}

#[test]
fn file_paths_are_charged_to_the_database_s_budget_before_they_are_built() -> R<()> {
    // Three files: within a budget of three, then the budget is spent.
    let b = blob(&bash(), true, &[]);
    let p = parse(&b)?;
    let mut left = PathBudget {
        paths: 3,
        bytes: 1000,
    };
    assert!(matches!(p.file_names(&mut left)?, FileList::Paths(v) if v.len() == 3));
    // "/usr/bin/" + "/" + "bash", "/etc/" + "/" + "bashrc", "/usr/bin/" + "/" + "sh".
    assert_eq!(
        left,
        PathBudget {
            paths: 0,
            bytes: 1000 - 14 - 12 - 12
        }
    );
    assert_eq!(p.file_names(&mut left), Err(HeaderError::TooManyFiles));
    // Too few bytes: refused, and nothing charged.
    let mut short = PathBudget {
        paths: 10,
        bytes: 37,
    };
    assert_eq!(p.file_names(&mut short), Err(HeaderError::PathBytes));
    assert_eq!(
        short,
        PathBudget {
            paths: 10,
            bytes: 37
        }
    );

    // One long directory name shared by many base names: the joined bytes are counted from
    // the lengths, before any path is built (1 MiB a path, 200 paths: past 128 MiB).
    let dir = format!("/{}/", "d".repeat(1024 * 1024));
    let bases: Vec<String> = (0..200).map(|i| format!("f{i}")).collect();
    let bases: Vec<&str> = bases.iter().map(String::as_str).collect();
    let b = blob(
        &[
            s(RPMTAG_NAME, "p"),
            i32s(RPMTAG_DIRINDEXES, &[0; 200]),
            sa(RPMTAG_BASENAMES, &bases),
            sa(RPMTAG_DIRNAMES, &[dir.as_str()]),
        ],
        true,
        &[],
    );
    let p = parse(&b)?;
    assert_eq!(p.file_names(&mut budget()), Err(HeaderError::PathBytes));
    Ok(())
}
