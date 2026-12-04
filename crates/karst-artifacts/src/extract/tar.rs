//! A tar reader for image layers: POSIX ustar, PAX extended headers (`path`, `linkpath`,
//! `size`) and GNU long names and long link names (`L`, `K`), streamed straight into a
//! [`Tree`]. Header-only types (links, devices, directories, FIFOs) carry no data whatever
//! their size field says, as Go's `archive/tar`, which wrote nearly every layer, reads them.

use std::io::{self, Read};

use super::tree::{ApplyError, Content, Tree};

const BLOCK: usize = 512;
/// The largest PAX extended header, or GNU long name, Karst reads. Real ones are a few hundred
/// bytes; this only bounds memory.
const MAX_META: u64 = 1024 * 1024;

const SPARSE: &str = "sparse files (not supported)";
const UNKNOWN_TYPE: &str = "entries of an unknown tar type";

/// Why a layer's tar stream stopped.
#[derive(Debug)]
pub(crate) enum TarError {
    /// The archive itself is malformed.
    Format(&'static str),
    Apply(ApplyError),
}

impl From<ApplyError> for TarError {
    fn from(e: ApplyError) -> Self {
        Self::Apply(e)
    }
}

fn read_error(e: io::Error) -> TarError {
    TarError::Apply(ApplyError::Read(e))
}

#[derive(Default)]
struct Pax {
    path: Option<Vec<u8>>,
    linkpath: Option<Vec<u8>>,
    size: Option<u64>,
    sparse: bool,
}

/// Applies every entry of the tar stream `reader` to `tree` as input `layer`, up to the
/// end-of-archive marker or a clean end of stream. The caller drains what follows the marker,
/// which a compressed stream needs to reach its checksum.
pub(crate) fn apply(tree: &mut Tree, layer: usize, reader: &mut dyn Read) -> Result<(), TarError> {
    let mut pax: Option<Pax> = None;
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut block = [0u8; BLOCK];
    loop {
        if !read_block(reader, &mut block)? {
            return Ok(());
        }
        if block.iter().all(|&b| b == 0) {
            return Ok(());
        }
        if !checksum_ok(&block) {
            return Err(TarError::Format("a tar header's checksum is wrong"));
        }
        let typeflag = block[156];
        let header_size = number(&block[124..136])?;
        match typeflag {
            b'x' => {
                pax = Some(parse_pax(&read_meta(reader, header_size)?)?);
                continue;
            }
            b'g' => {
                // Global defaults: nothing Karst uses is ever set there.
                let padding = padding(header_size)?;
                skip(reader, header_size)?;
                skip(reader, padding)?;
                continue;
            }
            b'L' => {
                long_name = Some(c_string(&read_meta(reader, header_size)?).to_vec());
                continue;
            }
            b'K' => {
                long_link = Some(c_string(&read_meta(reader, header_size)?).to_vec());
                continue;
            }
            _ => {}
        }
        let extended = pax.take().unwrap_or_default();
        let name = long_name
            .take()
            .or(extended.path)
            .unwrap_or_else(|| header_name(&block));
        let link = long_link
            .take()
            .or(extended.linkpath)
            .unwrap_or_else(|| c_string(&block[157..257]).to_vec());
        let size = extended.size.unwrap_or(header_size);
        let mode = u32::try_from(number(&block[100..108])?).unwrap_or(0);
        let header_only = matches!(typeflag, b'1'..=b'6');
        let data_len = if header_only { 0 } else { size };
        padding(data_len)?;
        let mut data = (&mut *reader).take(data_len);
        let content = match typeflag {
            _ if extended.sparse => None,
            // Only the legacy type NUL is a directory by its trailing slash, as Go's archive/tar
            // (and so the container runtimes) reads it; '0' and '7' stay regular files.
            0 if name.last() == Some(&b'/') => Some(Content::Dir),
            b'0' | 0 | b'7' => Some(Content::Regular {
                size,
                data: &mut data,
            }),
            b'1' => Some(Content::HardLink(link)),
            b'2' => Some(Content::Symlink(link)),
            b'3' | b'4' => Some(Content::Device),
            b'5' => Some(Content::Dir),
            b'6' => Some(Content::Fifo),
            // A volume label names the archive, not a file.
            b'V' => None,
            _ => None,
        };
        match content {
            Some(content) => {
                tree.apply(&name, content, mode, layer)?;
            }
            None if typeflag == b'V' => {}
            None if typeflag == b'S' || extended.sparse => tree.skip(SPARSE),
            None => tree.skip(UNKNOWN_TYPE),
        }
        let left = data.limit();
        skip(reader, left)?;
        skip(reader, padding(data_len)?)?;
    }
}

/// Fills `block`; `false` at a clean end of stream before it.
fn read_block(reader: &mut dyn Read, block: &mut [u8; BLOCK]) -> Result<bool, TarError> {
    let mut filled = 0;
    while filled < BLOCK {
        let Some(rest) = block.get_mut(filled..) else {
            break;
        };
        match reader.read(rest) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(read_error(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(read_error(e)),
        }
    }
    Ok(true)
}

/// Reads and discards exactly `n` bytes.
fn skip(reader: &mut dyn Read, n: u64) -> Result<(), TarError> {
    let copied = io::copy(&mut reader.take(n), &mut io::sink()).map_err(read_error)?;
    if copied == n {
        Ok(())
    } else {
        Err(read_error(io::ErrorKind::UnexpectedEof.into()))
    }
}

/// Reads a metadata entry's data (PAX header or GNU long name) and its padding.
fn read_meta(reader: &mut dyn Read, size: u64) -> Result<Vec<u8>, TarError> {
    if size > MAX_META {
        return Err(TarError::Format("a tar metadata entry is too large"));
    }
    let mut data = Vec::new();
    reader
        .take(size)
        .read_to_end(&mut data)
        .map_err(read_error)?;
    if data.len() as u64 != size {
        return Err(read_error(io::ErrorKind::UnexpectedEof.into()));
    }
    skip(reader, padding(size)?)?;
    Ok(data)
}

/// The zero bytes after `n` bytes of data, up to the next block. A size whose padded length
/// doesn't fit in 64 bits (a base-256 `u64::MAX`, say) makes the layer malformed.
fn padding(n: u64) -> Result<u64, TarError> {
    let pad = (BLOCK as u64 - n % BLOCK as u64) % BLOCK as u64;
    n.checked_add(pad).map(|_| pad).ok_or(TarError::Format(
        "a tar entry's size is too large to represent",
    ))
}

/// The bytes before the first NUL.
fn c_string(field: &[u8]) -> &[u8] {
    field
        .iter()
        .position(|&b| b == 0)
        .map_or(field, |end| field.get(..end).unwrap_or(field))
}

/// The name, with the ustar prefix when the header is POSIX ustar. A GNU header (`ustar  \0`)
/// uses that area for other fields, and a STAR header (`ustar\0` with the trailer `tar\0`)
/// keeps its access and change times in the prefix field's last 24 bytes, as Go reads it.
fn header_name(block: &[u8; BLOCK]) -> Vec<u8> {
    let name = c_string(&block[0..100]);
    let prefix_end = if &block[508..512] == b"tar\0" {
        476
    } else {
        500
    };
    let prefix = c_string(&block[345..prefix_end]);
    if &block[257..263] == b"ustar\0" && !prefix.is_empty() {
        let mut full = prefix.to_vec();
        full.push(b'/');
        full.extend_from_slice(name);
        full
    } else {
        name.to_vec()
    }
}

/// A numeric field: octal text, or GNU base-256 when the high bit of the first byte is set.
fn number(field: &[u8]) -> Result<u64, TarError> {
    const BAD: TarError = TarError::Format("a tar header has a malformed number");
    if let Some((&first, rest)) = field.split_first()
        && first & 0x80 != 0
    {
        if first == 0xff {
            return Err(BAD); // negative
        }
        let mut value = u64::from(first & 0x7f);
        for &b in rest {
            value = value
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or(BAD)?;
        }
        return Ok(value);
    }
    let mut value = 0u64;
    let mut digits = field.iter().skip_while(|&&b| b == b' ' || b == 0);
    for &b in digits.by_ref() {
        match b {
            b'0'..=b'7' => {
                value = value
                    .checked_mul(8)
                    .and_then(|v| v.checked_add(u64::from(b - b'0')))
                    .ok_or(BAD)?;
            }
            b' ' | 0 => break,
            _ => return Err(BAD),
        }
    }
    Ok(value)
}

/// The header checksum: the sum of its bytes with the checksum field read as spaces, unsigned
/// or (for some old writers) signed.
fn checksum_ok(block: &[u8; BLOCK]) -> bool {
    let Ok(stored) = number(&block[148..156]) else {
        return false;
    };
    let (mut unsigned, mut signed) = (0u64, 0i64);
    for (i, &b) in block.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += u64::from(b);
        signed += i64::from(b as i8);
    }
    stored == unsigned || i64::try_from(stored).is_ok_and(|s| s == signed)
}

/// PAX records: `<length> <key>=<value>\n`, the length counting the whole record.
fn parse_pax(data: &[u8]) -> Result<Pax, TarError> {
    const BAD: TarError = TarError::Format("a PAX extended header is malformed");
    let mut pax = Pax::default();
    let mut rest = data;
    while let Some(&first) = rest.first() {
        if first == 0 {
            break; // padding some writers leave
        }
        let space = rest.iter().take(20).position(|&b| b == b' ').ok_or(BAD)?;
        let length: usize = std::str::from_utf8(rest.get(..space).ok_or(BAD)?)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(BAD)?;
        let record = rest.get(..length).ok_or(BAD)?;
        let body = record.get(space + 1..).ok_or(BAD)?;
        let body = body.strip_suffix(b"\n").ok_or(BAD)?;
        let equals = body.iter().position(|&b| b == b'=').ok_or(BAD)?;
        let (key, value) = (
            body.get(..equals).ok_or(BAD)?,
            body.get(equals + 1..).ok_or(BAD)?,
        );
        match key {
            b"path" => pax.path = Some(value.to_vec()),
            b"linkpath" => pax.linkpath = Some(value.to_vec()),
            b"size" => {
                pax.size = Some(
                    std::str::from_utf8(value)
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .ok_or(BAD)?,
                );
            }
            k if k.starts_with(b"GNU.sparse.") => pax.sparse = true,
            _ => {}
        }
        rest = rest.get(length..).ok_or(BAD)?;
    }
    Ok(pax)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_parse_octal_and_base_256() {
        assert!(matches!(number(b"0000644\0"), Ok(0o644)));
        assert!(matches!(number(b"   12 \0"), Ok(0o12)));
        assert!(matches!(number(b"\0\0\0"), Ok(0)));
        assert!(matches!(number(&[0x80, 0, 0, 1, 0]), Ok(256)));
        assert!(number(b"0009").is_err());
        assert!(number(&[0xff, 0xff]).is_err());
    }

    #[test]
    fn pax_records_parse() -> Result<(), Box<dyn std::error::Error>> {
        let pax = parse_pax(b"12 path=a/b\n12 size=999\n").map_err(|_| "pax should parse")?;
        assert_eq!(pax.path.as_deref(), Some(&b"a/b"[..]));
        assert_eq!(pax.size, Some(999));
        assert!(parse_pax(b"99 path=x\n").is_err());
        assert!(parse_pax(b"9 pathx\n").is_err());
        Ok(())
    }
}
