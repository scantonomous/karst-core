//! What a package's cataloger (`foundBy`) says about it: installed or declared, its origin,
//! and whether Syft lists the files it installed.

use karst_base::package::{Evidence, Origin};

/// One cataloger of installed packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed {
    pub name: &'static str,
    pub origin: Origin,
    /// Its packages' metadata lists the files they installed (Syft's `pkg.FileOwner`), which
    /// become `contains` relationships. A package with none means the list was lost.
    pub lists_files: bool,
}

const fn installed(name: &'static str, origin: Origin, lists_files: bool) -> Installed {
    Installed {
        name,
        origin,
        lists_files,
    }
}

/// Syft's catalogers of installed packages.
///
/// Source: Syft v1.55.0 (commit `f15c3343e29dfb20cf6d82c820e7090b49808c96`):
/// - the catalogers: `internal/task/package_tasks.go`, `DefaultPackageTaskFactories`, every
///   one tagged `pkgcataloging.InstalledTag`, by the name its constructor gives it;
/// - `lists_files`: the metadata types with an `OwnedFiles()` method in `syft/pkg/*.go`
///   (alpm, apk, conda, dpkg, java JVM, nix, perl, portage, python, rpm; bitnami's cataloger
///   is patched out).
///
/// Re-check both on every Syft upgrade. Any cataloger not listed, including one Karst doesn't
/// know, is declared: a lock file or manifest never reads as installed.
///
/// Origin is `Os` for the operating system's package databases, `Binary` where the evidence
/// is the executable or library itself (a Go or Rust binary, an ELF or PE note, a classified
/// binary, a native image, the PHP interpreter and its extensions, a kernel image and its
/// modules, .NET assemblies beside their `.deps.json`), and `Application` otherwise.
pub const INSTALLED: &[Installed] = &[
    // OS package databases.
    installed("alpm-db-cataloger", Origin::Os, true),
    installed("apk-db-cataloger", Origin::Os, true),
    installed("dpkg-db-cataloger", Origin::Os, true),
    installed("portage-cataloger", Origin::Os, true),
    installed("rpm-db-cataloger", Origin::Os, true),
    // Installed language packages, known from their metadata files.
    installed("conan-info-cataloger", Origin::Application, false),
    installed("conda-meta-cataloger", Origin::Application, true),
    installed("homebrew-cataloger", Origin::Application, false),
    installed("java-archive-cataloger", Origin::Application, false),
    installed("java-jvm-cataloger", Origin::Application, true),
    installed("javascript-package-cataloger", Origin::Application, false),
    installed("lua-rock-cataloger", Origin::Application, false),
    installed("nix-cataloger", Origin::Application, true),
    installed("perl-cpan-installed-cataloger", Origin::Application, true),
    installed(
        "php-composer-installed-cataloger",
        Origin::Application,
        false,
    ),
    installed(
        "python-installed-package-cataloger",
        Origin::Application,
        true,
    ),
    installed("r-package-cataloger", Origin::Application, false),
    installed(
        "ruby-installed-gemspec-cataloger",
        Origin::Application,
        false,
    ),
    installed("snap-cataloger", Origin::Application, false),
    // Identified from the executable or library itself.
    installed("binary-classifier-cataloger", Origin::Binary, false),
    installed("cargo-auditable-binary-cataloger", Origin::Binary, false),
    installed("dotnet-deps-binary-cataloger", Origin::Binary, false),
    installed("elf-binary-package-cataloger", Origin::Binary, false),
    installed("go-module-binary-cataloger", Origin::Binary, false),
    installed("graalvm-native-image-cataloger", Origin::Binary, false),
    installed("linux-kernel-cataloger", Origin::Binary, false),
    installed("pe-binary-package-cataloger", Origin::Binary, false),
    installed("php-interpreter-cataloger", Origin::Binary, false),
];

/// The cataloger whose packages are read from a Java archive: the archive holds every package
/// found in it, as a binary holds its modules.
pub const JAVA_ARCHIVE: &str = "java-archive-cataloger";

/// Syft's catalogers of lock files and manifests: what they read only names packages, so a
/// file one of them can't read limits declared packages, never installed ones. Each is
/// classified [`Evidence::Declared`]; none is in [`INSTALLED`] (a test checks).
///
/// Source: Syft v1.55.0 (commit `f15c3343e29dfb20cf6d82c820e7090b49808c96`), by the name each
/// constructor gives its cataloger in `syft/pkg/cataloger/`. Archive, binary, SBOM and model-file
/// catalogers are not here: a file they can't read stays a cataloger failure.
pub const DECLARED_MANIFEST: &[&str] = &[
    "cocoapods-cataloger",
    "conan-cataloger",
    "dart-pubspec-cataloger",
    "dart-pubspec-lock-cataloger",
    "dotnet-deps-cataloger",
    "dotnet-packages-lock-cataloger",
    "elixir-mix-lock-cataloger",
    "erlang-rebar-lock-cataloger",
    "github-action-workflow-usage-cataloger",
    "github-actions-usage-cataloger",
    "go-module-file-cataloger",
    "haskell-cataloger",
    "java-gradle-lockfile-cataloger",
    "java-pom-cataloger",
    "javascript-lock-cataloger",
    "opam-cataloger",
    "php-composer-lock-cataloger",
    "python-package-cataloger",
    "ruby-gemfile-cataloger",
    "ruby-gemspec-cataloger",
    "rust-cargo-lock-cataloger",
    "swift-package-manager-cataloger",
    "terraform-lock-cataloger",
    "vcpkg-manifest-cataloger",
];

/// Whether an unknown's message comes from a [`DECLARED_MANIFEST`] cataloger: Syft prefixes
/// each message with its cataloger's name and `": "`.
pub fn from_declared_manifest(message: &str) -> bool {
    message
        .split_once(": ")
        .is_some_and(|(cataloger, _)| DECLARED_MANIFEST.contains(&cataloger))
}

/// The evidence and origin of a package `found_by` found.
pub fn classify(found_by: &str) -> (Evidence, Origin) {
    find(found_by).map_or((Evidence::Declared, Origin::Application), |c| {
        (Evidence::Installed, c.origin)
    })
}

/// Whether Syft lists the files `found_by`'s packages installed.
pub fn lists_files(found_by: &str) -> bool {
    find(found_by).is_some_and(|c| c.lists_files)
}

fn find(found_by: &str) -> Option<&'static Installed> {
    INSTALLED.iter().find(|c| c.name == found_by)
}
