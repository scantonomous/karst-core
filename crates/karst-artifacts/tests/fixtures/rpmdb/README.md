# Real RPM databases for `catalog::rpmdb`

Binary test data, each file allowed by its exact SHA-256 in `tests/fixtures/ALLOWED_BINARY_FIXTURES`
(`scripts/check_fixtures.py` refuses any other non-text fixture).
Nothing here holds AWS data. The databases are gzipped (`gzip -9n`);
the tests decompress them with `flate2`.

| File | Source | SHA-256 of the uncompressed database |
|---|---|---|
| `fedora35.rpmdb.sqlite.gz` | go-rpmdb `pkg/testdata/fedora35/rpmdb.sqlite` | `abd3395db7a70ef2a51416ce014721535b8dd0bc0f08c10354d920f4cd8d5ca2` |
| `rockylinux-9.rpmdb.sqlite.gz` | go-rpmdb `pkg/testdata/rockylinux-9/rpmdb.sqlite` | `3dd8f55b2ec33d4e0ed799813ade8824fcd5149161761c09867618221dd77772` |
| `cbl-mariner-2.0.rpmdb.sqlite.gz` | go-rpmdb `pkg/testdata/cbl-mariner-2.0/rpmdb.sqlite` | `57cc470fed4b103e0c1e529d391ce1ea395bfc4a9dbecc8f14f7a1d0c7121805` |
| `blob.bin` (not compressed) | go-rpmdb `pkg/testdata/blob.bin`, one header blob | `d09fc06a4b9c937dca7bd65008d5d30a9a7fd2c9748dd58976d78a53dc6a9277` |
| `al2023.rpmdb.sqlite.gz` | `var/lib/rpm/rpmdb.sqlite` from `public.ecr.aws/amazonlinux/amazonlinux:2023` | `9698319bd21394c7cfa5e971a982d37f712df05710b0a6f664c59416848dd80a` |

**go-rpmdb:** github.com/anchore/go-rpmdb v0.2.2, commit
`a488674d6c879f1c1f32ca6e4717299375be0efe`. MIT licence, Copyright (c) 2019 Teppei Fukuda. The
module's other SQLite fixtures (`oraclelinux-9`, 18 MB; `fedora35-plus-mongo`, close to
`fedora35`) are left out for size.

**Amazon Linux 2023:** the `amazonlinux:2023` tag fetched anonymously on 2026-11-17 through the
registry v2 API: index `sha256:3f018977be7a3473a0a473ed105b244b8bdec8683ecb24962f675db23017137b`,
linux/amd64 manifest `sha256:4ea82ab6042d0edfbdeb301dcae854c48be4b295217723a897f7c1f78172d5a8`,
its one layer `sha256:48c7a3aa33f84b2fa7af701f558c0a97251fe0ca6790119c6f912decc8cad76d`. Only the
database was extracted. Its `rpmdb.sqlite-wal` beside it is empty. The packages are under their
own licences; the database holds their metadata only.

## Expected values (`*.expected.json`)

Each lists the database's packages in rowid order: name, version, release, epoch, arch, source
RPM, size, licence, vendor, and how many distinct file paths the package lists. They were written
by a separate reader, independent of Karst's: Python's `sqlite3` module
(`SELECT blob FROM Packages`, opened `mode=ro&immutable=1`) and a short RPM header reader in plain
Python. That reader was checked first against go-rpmdb's own expected lists
(`pkg/rpmdb_testcase_test.go`: `Fedora35WithSQLite3`, `Rockylinux9WithSQLite3` and
`OracleLinux9WithSQLite3`, every field), which it matches exactly, and against the CBL-Mariner
`curl` and Rocky Linux `hostname` entries of `TestRpmDB_Package`. The tests also check those go-rpmdb
entries directly.
