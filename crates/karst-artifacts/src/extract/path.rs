//! Archive member names: the only paths extraction ever writes under its root.

/// Linux's limits: a whole path (without its terminating NUL) and one component. A name over
/// either could never be created, so it is refused before anything touches the disk.
pub(crate) const MAX_PATH: usize = 4095;
pub(crate) const MAX_COMPONENT: usize = 255;
/// The most components a name may have. Each becomes a real directory, and deleting a tree
/// (`std::fs::remove_dir_all`) holds one open directory per level: a deeper tree would fail to
/// delete under the usual open-file limit of 1,024, and stay on disk. Real images and packages
/// stay far below this.
pub(crate) const MAX_DEPTH: usize = 255;

/// Why a member name was refused. Each is an entry skipped, which makes the map partial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathError {
    Absolute,
    Parent,
    Nul,
    TooLong,
    TooDeep,
    Empty,
}

impl PathError {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Absolute => "entries with absolute paths",
            Self::Parent => "entries with `..` in their paths",
            Self::Nul => "entries with a NUL byte in their paths",
            Self::TooLong => "entries with paths too long to create",
            Self::TooDeep => "entries nested too deep",
            Self::Empty => "entries with empty names",
        }
    }
}

/// A member name's components: `.` and empty components dropped (`./a//b/` is `a/b`). An
/// empty list is the root itself. Absolute names and `..` anywhere are refused: nothing is
/// resolved lexically, so `a/../b` is refused rather than guessed at.
pub(crate) fn components(raw: &[u8]) -> Result<Vec<&[u8]>, PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.contains(&0) {
        return Err(PathError::Nul);
    }
    if raw.first() == Some(&b'/') {
        return Err(PathError::Absolute);
    }
    let mut out = Vec::new();
    for component in raw.split(|&b| b == b'/') {
        match component {
            b"" | b"." => {}
            b".." => return Err(PathError::Parent),
            other => out.push(other),
        }
    }
    check_length(&out)?;
    Ok(out)
}

/// Whether components joined with `/` can be created on Linux, and deleted again
/// ([`MAX_DEPTH`]).
pub(crate) fn check_length<C: AsRef<[u8]>>(components: &[C]) -> Result<(), PathError> {
    if components.len() > MAX_DEPTH {
        return Err(PathError::TooDeep);
    }
    let mut total = 0usize;
    for c in components {
        let len = c.as_ref().len();
        if len > MAX_COMPONENT {
            return Err(PathError::TooLong);
        }
        total = total.saturating_add(len).saturating_add(1);
    }
    if total > MAX_PATH {
        return Err(PathError::TooLong);
    }
    Ok(())
}

/// Components joined with `/`: the tree's key, relative to its root.
pub(crate) fn join<C: AsRef<[u8]>>(components: &[C]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, c) in components.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(c.as_ref());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_normalized_or_refused() {
        assert_eq!(components(b"./a//b/"), Ok(vec![&b"a"[..], b"b"]));
        assert_eq!(components(b"./"), Ok(vec![]));
        assert_eq!(components(b"/etc/passwd"), Err(PathError::Absolute));
        assert_eq!(components(b"a/../../b"), Err(PathError::Parent));
        assert_eq!(components(b".."), Err(PathError::Parent));
        assert_eq!(components(b"a\0b"), Err(PathError::Nul));
        assert_eq!(components(b""), Err(PathError::Empty));
        let long = vec![b'x'; MAX_COMPONENT + 1];
        assert_eq!(components(&long), Err(PathError::TooLong));
    }

    #[test]
    fn deep_names_are_refused() {
        // Each component is a real directory, and deleting a tree holds one open directory
        // per level: depth is capped well below the usual open-file limit of 1,024.
        let at_cap = "a/".repeat(MAX_DEPTH);
        assert_eq!(
            components(at_cap.as_bytes()).map(|c| c.len()),
            Ok(MAX_DEPTH)
        );
        let deeper = "a/".repeat(MAX_DEPTH + 1);
        assert_eq!(components(deeper.as_bytes()), Err(PathError::TooDeep));
        // Dropped `.` and empty components don't count.
        let padded = "./a//".repeat(MAX_DEPTH);
        assert_eq!(
            components(padded.as_bytes()).map(|c| c.len()),
            Ok(MAX_DEPTH)
        );
    }
}
