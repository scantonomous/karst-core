//! What a dynamically linked program needs to start: its ELF interpreter (the dynamic loader)
//! and the shared libraries it and they need, so Landlock can grant exactly those.
//!
//! The resolution follows glibc's loader closely enough for distribution binaries such as
//! `/usr/bin/git`. An object's `DT_NEEDED` names are looked up in its own `DT_RUNPATH` if it has
//! one; otherwise in its `DT_RPATH`, then the `DT_RPATH` of each object above it in the chain
//! that loaded it, up to the executable (an object with a `DT_RUNPATH` has its `DT_RPATH`
//! ignored). `$ORIGIN` is expanded per object. Then come the system directories. The
//! loader's cache (`/etc/ld.so.cache`) is not read, and the child cannot read it either, so the
//! loader falls back to the same system directories. `LD_LIBRARY_PATH` and `LD_PRELOAD` in the
//! child's environment are not followed. When this resolution and the loader's disagree, the
//! loader cannot open the library and the child fails to start: a loud failure, never wider
//! access. A statically linked program (Syft) has no interpreter and needs nothing.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

/// The system library directories. Besides the libraries resolved here, the runner grants
/// read access beneath these (never execute), for what the loader and programs find on their
/// own: hwcaps subdirectories, and gconv or NSS modules loaded with `dlopen`.
pub(crate) const SYSTEM_LIBRARY_ROOTS: &[&str] = &["/lib", "/lib64", "/usr/lib", "/usr/lib64"];

#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = 183; // EM_AARCH64
#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = 62; // EM_X86_64

#[cfg(target_arch = "aarch64")]
const SYSTEM_DIRS: &[&str] = &[
    "/lib/aarch64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/lib64",
    "/usr/lib64",
    "/lib",
    "/usr/lib",
];
#[cfg(target_arch = "x86_64")]
const SYSTEM_DIRS: &[&str] = &[
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib64",
    "/usr/lib64",
    "/lib",
    "/usr/lib",
];

const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_LOAD: u32 = 1;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;

/// Bounds on what is read; distribution binaries are far below them.
const MAX_PROGRAM_HEADERS: usize = 256;
const MAX_DYNAMIC_BYTES: u64 = 64 * 1024;
const MAX_STRTAB_BYTES: u64 = 1024 * 1024;
const MAX_OBJECTS: usize = 512;

/// The files a program needs to start, besides itself.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Dependencies {
    /// `PT_INTERP`. The kernel opens it for execution, so it needs Landlock's execute right.
    pub(crate) interpreter: Option<PathBuf>,
    /// Every shared library, transitively. They are mapped, not executed, so read suffices.
    pub(crate) libraries: Vec<PathBuf>,
}

struct ProgramHeader {
    kind: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

struct Object {
    interpreter: Option<PathBuf>,
    needed: Vec<Vec<u8>>,
    /// Empty when the object has a `DT_RUNPATH` (glibc ignores `DT_RPATH` then).
    rpath: Vec<Vec<u8>>,
    runpath: Vec<Vec<u8>>,
}

fn invalid(path: &Path, what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {what}", path.display()),
    )
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn read_at(file: &File, offset: u64, len: u64, path: &Path) -> io::Result<Vec<u8>> {
    let len = usize::try_from(len).map_err(|_| invalid(path, "segment too large"))?;
    let mut buffer = vec![0; len];
    file.read_exact_at(&mut buffer, offset)?;
    Ok(buffer)
}

/// Reads the ELF header and program headers. `Ok(None)` when the file is an ELF object for
/// another class or machine (the loader skips those too).
fn headers(file: &File, path: &Path) -> io::Result<Option<Vec<ProgramHeader>>> {
    let mut ident = [0u8; 64];
    file.read_exact_at(&mut ident, 0)
        .map_err(|_| invalid(path, "not an ELF file"))?;
    if ident[..4] != *b"\x7fELF" {
        return Err(invalid(path, "not an ELF file"));
    }
    // ELFCLASS64, little-endian, this machine.
    if ident[4] != 2 || ident[5] != 1 || u16_at(&ident, 18) != Some(MACHINE) {
        return Ok(None);
    }
    let phoff = u64_at(&ident, 32).ok_or_else(|| invalid(path, "short header"))?;
    let phentsize = usize::from(u16_at(&ident, 54).ok_or_else(|| invalid(path, "short header"))?);
    let phnum = usize::from(u16_at(&ident, 56).ok_or_else(|| invalid(path, "short header"))?);
    if phentsize < 56 || phnum > MAX_PROGRAM_HEADERS {
        return Err(invalid(path, "unexpected program header table"));
    }
    let table = read_at(file, phoff, (phentsize * phnum) as u64, path)?;
    let mut out = Vec::with_capacity(phnum);
    for entry in table.chunks_exact(phentsize) {
        let field = |at| u64_at(entry, at).ok_or_else(|| invalid(path, "short program header"));
        out.push(ProgramHeader {
            kind: u32_at(entry, 0).ok_or_else(|| invalid(path, "short program header"))?,
            offset: field(8)?,
            vaddr: field(16)?,
            filesz: field(32)?,
        });
    }
    Ok(Some(out))
}

/// Maps a virtual address to a file offset through the `PT_LOAD` segments.
fn file_offset(headers: &[ProgramHeader], vaddr: u64) -> Option<u64> {
    headers
        .iter()
        .filter(|h| h.kind == PT_LOAD)
        .find(|h| vaddr >= h.vaddr && vaddr - h.vaddr < h.filesz)
        .map(|h| vaddr - h.vaddr + h.offset)
}

fn string_at(table: &[u8], at: u64) -> Option<Vec<u8>> {
    let start = usize::try_from(at).ok()?;
    let rest = table.get(start..)?;
    let end = rest.iter().position(|b| *b == 0)?;
    Some(rest[..end].to_vec())
}

fn parse(path: &Path) -> io::Result<Option<Object>> {
    let file = File::open(path)?;
    let Some(headers) = headers(&file, path)? else {
        return Ok(None);
    };
    let mut interpreter = None;
    if let Some(h) = headers.iter().find(|h| h.kind == PT_INTERP) {
        if h.filesz > 4096 {
            return Err(invalid(path, "interpreter path too long"));
        }
        let raw = read_at(&file, h.offset, h.filesz, path)?;
        let name = raw.split(|b| *b == 0).next().unwrap_or_default();
        interpreter = Some(PathBuf::from(OsStr::from_bytes(name)));
    }
    let Some(dynamic) = headers.iter().find(|h| h.kind == PT_DYNAMIC) else {
        return Ok(Some(Object {
            interpreter,
            needed: Vec::new(),
            rpath: Vec::new(),
            runpath: Vec::new(),
        }));
    };
    if dynamic.filesz > MAX_DYNAMIC_BYTES {
        return Err(invalid(path, "dynamic section too large"));
    }
    let entries = read_at(&file, dynamic.offset, dynamic.filesz, path)?;
    let (mut strtab, mut strsz) = (None, None);
    let (mut needed, mut runpath, mut rpath) = (Vec::new(), Vec::new(), Vec::new());
    for entry in entries.as_chunks::<16>().0 {
        let tag = u64_at(entry, 0).map(|t| t as i64);
        let value = u64_at(entry, 8).unwrap_or_default();
        match tag {
            Some(DT_NULL) | None => break,
            Some(DT_NEEDED) => needed.push(value),
            Some(DT_STRTAB) => strtab = Some(value),
            Some(DT_STRSZ) => strsz = Some(value),
            Some(DT_RUNPATH) => runpath.push(value),
            Some(DT_RPATH) => rpath.push(value),
            Some(_) => {}
        }
    }
    if needed.is_empty() && runpath.is_empty() && rpath.is_empty() {
        return Ok(Some(Object {
            interpreter,
            needed: Vec::new(),
            rpath: Vec::new(),
            runpath: Vec::new(),
        }));
    }
    let (Some(strtab), Some(strsz)) = (strtab, strsz) else {
        return Err(invalid(path, "dynamic section without a string table"));
    };
    if strsz > MAX_STRTAB_BYTES {
        return Err(invalid(path, "string table too large"));
    }
    let offset =
        file_offset(&headers, strtab).ok_or_else(|| invalid(path, "string table not mapped"))?;
    let table = read_at(&file, offset, strsz, path)?;
    let strings = |offsets: &[u64]| -> io::Result<Vec<Vec<u8>>> {
        offsets
            .iter()
            .map(|at| string_at(&table, *at).ok_or_else(|| invalid(path, "bad string offset")))
            .collect()
    };
    let split = |lists: Vec<Vec<u8>>| -> Vec<Vec<u8>> {
        lists
            .iter()
            .flat_map(|list| list.split(|b| *b == b':').map(<[u8]>::to_vec))
            .filter(|dir| !dir.is_empty())
            .collect()
    };
    let runpath = split(strings(&runpath)?);
    // glibc ignores DT_RPATH when DT_RUNPATH is present.
    let rpath = if runpath.is_empty() {
        split(strings(&rpath)?)
    } else {
        Vec::new()
    };
    Ok(Some(Object {
        interpreter,
        needed: strings(&needed)?,
        rpath,
        runpath,
    }))
}

/// Expands `$ORIGIN`; a directory with any other `$` token is skipped (the loader would expand
/// it, so skipping can only make the child fail to start).
fn expand(dir: &[u8], origin: &Path) -> Option<PathBuf> {
    let origin = origin.as_os_str().as_bytes();
    let mut out = Vec::with_capacity(dir.len());
    let mut rest = dir;
    while let Some(at) = rest.iter().position(|b| *b == b'$') {
        out.extend_from_slice(&rest[..at]);
        let token = &rest[at..];
        rest = token
            .strip_prefix(b"${ORIGIN}")
            .or_else(|| token.strip_prefix(b"$ORIGIN"))?;
        out.extend_from_slice(origin);
    }
    out.extend_from_slice(rest);
    Some(PathBuf::from(OsStr::from_bytes(&out)))
}

fn expand_all(dirs: &[Vec<u8>], origin: &Path) -> Vec<PathBuf> {
    dirs.iter().filter_map(|dir| expand(dir, origin)).collect()
}

/// Where glibc looks for what an object needs, before the system directories: the object's
/// own `DT_RUNPATH` if it has one, otherwise its `DT_RPATH` followed by `inherited`, the
/// `DT_RPATH`s of the chain that loaded it.
fn search_path(rpath: &[PathBuf], runpath: &[PathBuf], inherited: &[PathBuf]) -> Vec<PathBuf> {
    if runpath.is_empty() {
        rpath.iter().chain(inherited).cloned().collect()
    } else {
        runpath.to_vec()
    }
}

/// The `DT_RPATH` chain an object passes to what it loads: its own `DT_RPATH` (empty when it
/// has a `DT_RUNPATH`), then what it inherited.
fn passed_down(rpath: &[PathBuf], inherited: &[PathBuf]) -> Vec<PathBuf> {
    rpath.iter().chain(inherited).cloned().collect()
}

/// Finds `name` the way the loader would, accepting only an ELF object for this machine.
fn resolve(name: &[u8], search: &[PathBuf]) -> io::Result<Option<PathBuf>> {
    let name = OsStr::from_bytes(name);
    if name.as_bytes().contains(&b'/') {
        return Ok(Some(PathBuf::from(name)));
    }
    let dirs = search
        .iter()
        .cloned()
        .chain(SYSTEM_DIRS.iter().map(PathBuf::from));
    for dir in dirs {
        let candidate = dir.join(name);
        // Like the loader, move on from a candidate it could not use: missing, unopenable, not
        // a file, not ELF, or for another machine. The worst outcome is "not found", an error.
        let file = match File::open(&candidate) {
            Ok(file) => file,
            Err(_) => continue,
        };
        if !file.metadata()?.is_file() {
            continue;
        }
        match headers(&file, &candidate) {
            Ok(Some(_)) => return Ok(Some(candidate)),
            Ok(None) => continue,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// The interpreter and libraries `program` needs, as canonical paths.
pub(crate) fn dependencies(program: &Path) -> io::Result<Dependencies> {
    // The loader takes the executable's `$ORIGIN` from `/proc/self/exe`, the path with every
    // symlink resolved, not from the path it was started by (`_dl_get_origin`).
    let program = &std::fs::canonicalize(program)?;
    let Some(root) = parse(program)? else {
        return Err(invalid(program, "an ELF object for another machine"));
    };
    let mut out = Dependencies::default();
    if let Some(interpreter) = &root.interpreter {
        out.interpreter = Some(std::fs::canonicalize(interpreter)?);
    }
    let mut seen = BTreeSet::new();
    let mut queue = vec![(program.to_path_buf(), root, Vec::new())];
    while let Some((path, object, inherited)) = queue.pop() {
        let origin = path.parent().unwrap_or(Path::new("/")).to_path_buf();
        let rpath = expand_all(&object.rpath, &origin);
        let runpath = expand_all(&object.runpath, &origin);
        let search = search_path(&rpath, &runpath, &inherited);
        let below = passed_down(&rpath, &inherited);
        for name in &object.needed {
            let Some(found) = resolve(name, &search)? else {
                return Err(invalid(
                    &path,
                    &format!(
                        "needs {}, which is not in its run path or the system library directories",
                        String::from_utf8_lossy(name)
                    ),
                ));
            };
            let canonical = std::fs::canonicalize(&found)?;
            if !seen.insert(canonical.clone()) {
                continue;
            }
            if seen.len() > MAX_OBJECTS {
                return Err(invalid(program, "too many shared libraries"));
            }
            let Some(library) = parse(&canonical)? else {
                return Err(invalid(&canonical, "an ELF object for another machine"));
            };
            out.libraries.push(canonical.clone());
            // A library's `$ORIGIN`, unlike the executable's, is the directory of the path the
            // loader opened (`_dl_new_object` takes it from the search directory and the name,
            // without resolving symlinks), not of the symlink's target; for system libraries
            // the two agree.
            queue.push((found, library, below.clone()));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_is_expanded_and_other_tokens_skip() {
        let origin = Path::new("/opt/tool/bin");
        assert_eq!(
            expand(b"$ORIGIN/../lib", origin),
            Some(PathBuf::from("/opt/tool/bin/../lib"))
        );
        assert_eq!(
            expand(b"${ORIGIN}/lib", origin),
            Some(PathBuf::from("/opt/tool/bin/lib"))
        );
        assert_eq!(expand(b"/usr/$LIB", origin), None);
    }

    #[test]
    fn rpath_is_inherited_unless_runpath() {
        let exe_rpath = vec![PathBuf::from("/opt/app/lib")];
        let lib_rpath = vec![PathBuf::from("/opt/lib/own")];
        let runpath = vec![PathBuf::from("/opt/run")];
        // The executable passes its DT_RPATH down.
        let inherited = passed_down(&exe_rpath, &[]);
        // A library without DT_RUNPATH searches its own DT_RPATH, then the executable's.
        assert_eq!(
            search_path(&lib_rpath, &[], &inherited),
            vec![PathBuf::from("/opt/lib/own"), PathBuf::from("/opt/app/lib")]
        );
        // A library with DT_RUNPATH searches only that.
        assert_eq!(search_path(&[], &runpath, &inherited), runpath);
        // Below a library with DT_RUNPATH (whose DT_RPATH is dropped), the chain continues.
        assert_eq!(
            search_path(&[], &[], &passed_down(&[], &inherited)),
            exe_rpath
        );
    }

    #[test]
    fn strings_stop_at_nul_and_reject_out_of_range() {
        let table = b"\0libc.so.6\0libm.so.6\0";
        assert_eq!(string_at(table, 1), Some(b"libc.so.6".to_vec()));
        assert_eq!(string_at(table, 11), Some(b"libm.so.6".to_vec()));
        assert_eq!(string_at(table, 100), None);
    }

    /// A minimal ELF object for this machine: one `PT_LOAD` covering the file, and a
    /// `PT_DYNAMIC` with the given `DT_NEEDED` names and `DT_RUNPATH`.
    fn object(needed: &[&str], runpath: Option<&str>) -> Vec<u8> {
        const HEADERS_END: usize = 64 + 2 * 56;
        let mut strings = vec![0u8];
        let mut add = |text: &str| {
            let at = strings.len() as u64;
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            at
        };
        let mut dynamic: Vec<(i64, u64)> = needed.iter().map(|n| (DT_NEEDED, add(n))).collect();
        if let Some(runpath) = runpath {
            dynamic.push((DT_RUNPATH, add(runpath)));
        }
        // DT_STRTAB, DT_STRSZ and DT_NULL follow.
        let dynamic_len = (dynamic.len() + 3) * 16;
        let strtab = (HEADERS_END + dynamic_len) as u64;
        dynamic.extend([
            (DT_STRTAB, strtab),
            (DT_STRSZ, strings.len() as u64),
            (DT_NULL, 0),
        ]);
        let total = strtab + strings.len() as u64;

        let mut out = Vec::new();
        out.extend_from_slice(b"\x7fELF\x02\x01\x01");
        out.resize(16, 0);
        out.extend_from_slice(&2u16.to_le_bytes()); // e_type: ET_EXEC
        out.extend_from_slice(&MACHINE.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // e_version
        out.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        out.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        out.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
        out.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        out.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        out.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        out.extend_from_slice(&2u16.to_le_bytes()); // e_phnum
        out.resize(64, 0);
        let mut header = |kind: u32, offset: u64, size: u64| {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&4u32.to_le_bytes()); // p_flags: PF_R
            for field in [offset, offset, offset, size, size, 8] {
                out.extend_from_slice(&field.to_le_bytes());
            }
        };
        header(PT_LOAD, 0, total);
        header(PT_DYNAMIC, HEADERS_END as u64, dynamic_len as u64);
        for (tag, value) in dynamic {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&strings);
        out
    }

    /// A fresh directory under the system temporary directory, removed on drop.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _best_effort = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
        let dir = path.parent().ok_or("no parent")?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn canonical(path: &Path) -> Result<PathBuf, String> {
        std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The executable's `$ORIGIN` is its resolved directory (glibc reads `/proc/self/exe`); a
    /// library's is the directory it was found in, symlink or not. Layout:
    ///
    /// ```text
    /// real/bin/tool              RUNPATH $ORIGIN/../lib, needs libkarst-a.so
    /// real/lib/libkarst-a.so  -> ../../store/libkarst-a.so  (symlink)
    /// real/lib/libkarst-b.so
    /// store/libkarst-a.so        RUNPATH $ORIGIN, needs libkarst-b.so
    /// link/tool               -> ../real/bin/tool  (symlink; the path the program is given as)
    /// lib/libkarst-a.so          decoy: link/../lib, where the unresolved $ORIGIN points
    /// ```
    #[test]
    fn origin_follows_the_loader_for_symlinks() -> Result<(), String> {
        use std::os::unix::fs::symlink;
        let base = Scratch(
            std::env::temp_dir().join(format!("karst-sandbox-elf-origin-{}", std::process::id())),
        );
        let root = &base.0;
        let _stale = std::fs::remove_dir_all(root);
        write(
            &root.join("real/bin/tool"),
            &object(&["libkarst-a.so"], Some("$ORIGIN/../lib")),
        )?;
        write(
            &root.join("store/libkarst-a.so"),
            &object(&["libkarst-b.so"], Some("$ORIGIN")),
        )?;
        write(&root.join("real/lib/libkarst-b.so"), &object(&[], None))?;
        write(&root.join("lib/libkarst-a.so"), &object(&[], None))?;
        symlink(
            "../../store/libkarst-a.so",
            root.join("real/lib/libkarst-a.so"),
        )
        .map_err(|e| e.to_string())?;
        std::fs::create_dir_all(root.join("link")).map_err(|e| e.to_string())?;
        symlink("../real/bin/tool", root.join("link/tool")).map_err(|e| e.to_string())?;

        let found = dependencies(&root.join("link/tool")).map_err(|e| e.to_string())?;
        let want = vec![
            canonical(&root.join("store/libkarst-a.so"))?,
            canonical(&root.join("real/lib/libkarst-b.so"))?,
        ];
        if found.libraries != want || found.interpreter.is_some() {
            return Err(format!("found {found:?}, want libraries {want:?}"));
        }
        Ok(())
    }

    #[test]
    fn a_non_elf_file_is_refused() -> Result<(), String> {
        // This crate's own manifest is not an ELF file.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        match dependencies(&path) {
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }
}
