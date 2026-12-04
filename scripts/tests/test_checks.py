"""Tests for the gate's checks. Standard library only: python3 -I -m unittest discover -s scripts/tests"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
DATA = Path(__file__).resolve().parent / "data"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def metadata(
    packages: dict[str, dict], edges: dict[str, list[tuple[str, str | None]]], members: list[str]
) -> dict:
    """Synthetic `cargo metadata` output. packages: name -> {license}; edges: name -> [(dep, kind)]."""
    ids = {
        name: f"registry+https://github.com/rust-lang/crates.io-index#{name}@1.0.0"
        for name in packages
    }
    for m in members:
        ids[m] = f"path+file:///work/crates/{m}#0.1.0"
    pkgs = []
    for name, pid in ids.items():
        pkgs.append(
            {
                "name": name,
                "version": "1.0.0",
                "id": pid,
                "license": packages.get(name, {}).get("license", "MIT"),
                "source": None
                if name in members
                else "registry+https://github.com/rust-lang/crates.io-index",
            }
        )
    nodes = []
    for name, pid in ids.items():
        deps = [
            {"pkg": ids[d], "dep_kinds": [{"kind": kind, "target": None}]}
            for d, kind in edges.get(name, [])
        ]
        nodes.append({"id": pid, "deps": deps})
    return {
        "packages": pkgs,
        "workspace_members": [ids[m] for m in members],
        "resolve": {"nodes": nodes},
    }


class VetExemptions(unittest.TestCase):
    def setUp(self):
        self.m = load("check_vet_exemptions")

    def test_real_cargo_vet_init_output_fails(self):
        problems = self.m.check(DATA / "cargo-vet-init-config.toml")
        self.assertTrue(problems)
        self.assertTrue(any("178" in p for p in problems))

    def test_repo_config_passes(self):
        self.assertEqual(self.m.check(SCRIPTS.parent / "supply-chain" / "config.toml"), [])

    def test_inline_table_form_is_caught(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config.toml"
            p.write_text(
                '[cargo-vet]\nversion = "0.10"\n\n[exemptions]\nfoo = [{ version = "1.0.0", criteria = "safe-to-run" }]\n'
            )
            self.assertTrue(self.m.check(p))


class VetPolicy(unittest.TestCase):
    def setUp(self):
        self.m = load("check_vet_exemptions")

    def write(self, d, body):
        p = Path(d) / "config.toml"
        p.write_text('[cargo-vet]\nversion = "0.10"\n\n' + body)
        return p

    def test_lowered_dependency_criteria_fails(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(
                d, '[policy.cloud-client]\ndependency-criteria = { some-crate = "safe-to-run" }\n'
            )
            self.assertTrue(self.m.check(p, approved={}))

    def test_lowered_first_party_criteria_fails(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, '[policy.app-cli]\ncriteria = "safe-to-run"\n')
            self.assertTrue(self.m.check(p, approved={}))

    def test_safe_to_deploy_and_audit_as_crates_io_pass(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(
                d,
                '[policy.app-cli]\ncriteria = "safe-to-deploy"\naudit-as-crates-io = false\n'
                'dependency-criteria = { x = ["safe-to-deploy"] }\n',
            )
            self.assertEqual(self.m.check(p, approved={}), [])

    def test_approved_entry_passes_and_unapproved_value_fails(self):
        approved = {
            ("rustls-native-certs:0.8.5", "dependency-criteria", "security-framework"): {
                "reviewed-for-native-certs"
            }
        }
        with tempfile.TemporaryDirectory() as d:
            ok = self.write(
                d,
                '[policy."rustls-native-certs:0.8.5"]\ndependency-criteria = { security-framework = "reviewed-for-native-certs" }\n',
            )
            self.assertEqual(self.m.check(ok, approved=approved), [])
            bad = self.write(
                d,
                '[policy."rustls-native-certs:0.8.5"]\ndependency-criteria = { security-framework = [] }\n',
            )
            self.assertTrue(self.m.check(bad, approved=approved))

    def test_repo_approved_list_parses(self):
        self.assertIsInstance(self.m.load_approved(SCRIPTS / "approved_vet_policy.toml"), dict)


class OfflineDeps(unittest.TestCase):
    def setUp(self):
        self.m = load("check_deps")
        self.allow = {"data-model", "serde", "serde_json"}
        self.members = ["data-model", "data-graph", "cloud-client"]

    def run_case(self, extra_edges):
        edges = {
            "data-graph": [("data-model", None), ("serde", None)],
            "data-model": [("serde", None)],
            "cloud-client": [("aws-config", None)],
        }
        for src, dst in extra_edges:
            edges.setdefault(src, []).append((dst, None))
        pkgs = {
            n: {}
            for n in (
                "serde",
                "serde_json",
                "aws-config",
                "native-tls",
                "openssl",
                "unlisted",
                "helper",
            )
        }
        return self.m.check(
            metadata(pkgs, edges, self.members), ["data-model", "data-graph"], self.allow
        )

    def test_clean_graph_passes_even_though_cloud_client_reaches_aws(self):
        self.assertEqual(self.run_case([]), [])

    def test_each_forbidden_reach_fails(self):
        for bad in ("native-tls", "openssl", "aws-config", "unlisted"):
            with self.subTest(bad=bad):
                problems = self.run_case([("data-graph", bad)])
                self.assertTrue(any(bad in p for p in problems), problems)

    def test_transitive_reach_fails(self):
        problems = self.run_case([("data-model", "helper"), ("helper", "openssl")])
        self.assertTrue(any("openssl" in p for p in problems), problems)

    def test_build_dependency_counts(self):
        edges = {"data-graph": [("data-model", None), ("openssl", "build")]}
        md = metadata({"openssl": {}}, edges, self.members)
        self.assertTrue(self.m.check(md, ["data-model", "data-graph"], self.allow))

    def test_dev_dependency_does_not_count(self):
        edges = {"data-graph": [("data-model", None), ("openssl", "dev")]}
        md = metadata({"openssl": {}}, edges, self.members)
        self.assertEqual(self.m.check(md, ["data-model", "data-graph"], self.allow), [])

    def test_missing_offline_crate_is_an_error(self):
        md = metadata({}, {}, ["data-model"])
        self.assertTrue(self.m.check(md, ["data-model", "data-graph"], self.allow))


class CoreBoundary(unittest.TestCase):
    """karst-core crates reach no Karst-private workspace crate and no AWS SDK crate."""

    def setUp(self):
        self.m = load("check_core")
        self.members = ["core-a", "core-b", "data-model", "cloud-client"]

    def check(self, edges, core=("core-a", "core-b")):
        pkgs = {n: {} for n in ("serde", "helper", "aws-sdk-s3", "aws-config", "aws-sigv4")}
        return self.m.check(metadata(pkgs, edges, self.members), list(core))

    def test_core_ok(self):
        self.assertEqual(self.check({"core-a": [("serde", None), ("core-b", None)]}), [])

    def test_core_reaches_private_member(self):
        problems = self.check({"core-a": [("helper", None)], "helper": [("data-model", None)]})
        self.assertTrue(any("data-model" in p and "core-a" in p for p in problems), problems)

    def test_core_dev_dependency_counts(self):
        problems = self.check({"core-a": [("data-model", "dev")]})
        self.assertTrue(any("data-model" in p and "dev" in p for p in problems), problems)

    def test_core_build_dependency_counts(self):
        self.assertTrue(self.check({"core-b": [("data-model", "build")]}))

    def test_core_reaches_aws_sdk(self):
        for bad in ("aws-sdk-s3", "aws-config", "aws-sigv4"):
            with self.subTest(bad=bad):
                problems = self.check({"core-a": [("helper", None)], "helper": [(bad, None)]})
                self.assertTrue(any(bad in p for p in problems), problems)

    def test_private_crates_may_reach_anything(self):
        self.assertEqual(
            self.check({"cloud-client": [("aws-sdk-s3", None), ("data-model", None)]}), []
        )

    def test_missing_core_crate_is_an_error(self):
        self.assertTrue(self.check({}, core=("core-a", "core-z")))

    def test_repo_core_list_names_crates_in_the_workspace(self):
        self.assertTrue(self.m.CORE_CRATES)
        crates = SCRIPTS.parent / "crates"
        for crate in self.m.CORE_CRATES:
            self.assertTrue((crates / crate / "Cargo.toml").is_file(), crate)


class Licenses(unittest.TestCase):
    def setUp(self):
        self.m = load("check_licenses")

    def test_expressions(self):
        cases = {
            "MIT": True,
            "MIT OR Apache-2.0": True,
            "MIT/Apache-2.0": True,
            "Apache-2.0 AND ISC": True,
            "(MIT OR Apache-2.0) AND Unicode-3.0": True,
            "Apache-2.0 WITH LLVM-exception OR MIT": True,
            "GPL-3.0-only": False,
            "MIT OR GPL-3.0-only": True,
            "MIT AND GPL-3.0-only": False,
            "AGPL-3.0": False,
            "SSPL-1.0": False,
            "BUSL-1.1": False,
            "LicenseRef-Proprietary": False,
            "Apache-2.0 WITH Classpath-exception-2.0": False,
            "": False,
            "MIT OR": False,
            "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT": True,
            "MIT OR GPL-2.0-only WITH Classpath-exception-2.0": True,
            "MIT!": False,
            "MIT; GPL-3.0": False,
            "MIT,Apache-2.0": False,
            "MIT OR GPL-3.0-only WITH )": False,
            "MIT OR GPL-3.0-only WITH OR": False,
            "MIT OR GPL-3.0-only WITH (": False,
            "MIT OR GPL-3.0-only WITH": False,
            "MIT WITH LLVM-exception WITH LLVM-exception": False,
        }
        for expr, ok in cases.items():
            with self.subTest(expr=expr):
                self.assertEqual(self.m.acceptable(expr), ok)

    def test_check_flags_third_party_only(self):
        md = metadata(
            {
                "good": {"license": "MIT"},
                "bad": {"license": "GPL-2.0-only"},
                "none": {"license": None},
            },
            {"app-cli": [("good", None), ("bad", None), ("none", None)]},
            ["app-cli"],
        )
        md["packages"] = [
            dict(p, license=None) if p["name"] == "app-cli" else p for p in md["packages"]
        ]
        problems = self.m.check(md)
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(any("bad" in p for p in problems))
        self.assertTrue(any("none" in p for p in problems))


class Fixtures(unittest.TestCase):
    def setUp(self):
        self.m = load("check_fixtures")

    def write(self, root: Path, name: str, text: str):
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def test_synthetic_account_passes(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(
                Path(d),
                "aws/lambda.json",
                json.dumps({"arn": "arn:aws:lambda:us-west-2:123456789012:function:f"}),
            )
            self.assertEqual(self.m.check([Path(d)], Path(d) / "ALLOWED_ACCOUNT_IDS"), [])

    def test_real_looking_account_fails(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(Path(d), "aws/lambda.json", '{"arn": "arn:aws:iam::210987654321:role/x"}')
            self.assertTrue(self.m.check([Path(d)], Path(d) / "ALLOWED_ACCOUNT_IDS"))

    def test_allowlisted_account_passes(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(Path(d), "ALLOWED_ACCOUNT_IDS", "# synthetic\n111122223333\n")
            self.write(Path(d), "aws/s3.json", '{"owner": "111122223333"}')
            self.assertEqual(self.m.check([Path(d)], Path(d) / "ALLOWED_ACCOUNT_IDS"), [])

    def test_longer_numbers_are_not_account_ids(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(Path(d), "aws/x.json", '{"millis": 1731196800123, "small": 12345}')
            self.assertEqual(self.m.check([Path(d)], Path(d) / "ALLOWED_ACCOUNT_IDS"), [])

    def test_presigned_url_markers_fail(self):
        for marker in ("X-Amz-Signature", "X-Amz-Credential", "X-Amz-Security-Token"):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as d:
                self.write(
                    Path(d),
                    "aws/code.json",
                    f'{{"Location": "https://example.invalid/x?{marker}=abc"}}',
                )
                self.assertTrue(self.m.check([Path(d)], Path(d) / "ALLOWED_ACCOUNT_IDS"))

    def test_non_text_fixture_fails(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "blob.bin").write_bytes(b"\xff\xfe\x00\x01")
            self.assertTrue(self.m.check([Path(d)], Path(d) / "ALLOWED_ACCOUNT_IDS"))

    def test_missing_root_fails(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(
                self.m.check([Path(d) / "no-such-dir"], Path(d) / "ALLOWED_ACCOUNT_IDS")
            )

    def test_every_root_is_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            top, crate = Path(d) / "tests/fixtures", Path(d) / "crates/cloud-client/tests/fixtures"
            self.write(top, "ok.json", '{"a": "123456789012"}')
            self.write(crate, "iam.json", '{"a": "210987654321"}')
            problems = self.m.check([top, crate], top / "ALLOWED_ACCOUNT_IDS")
            self.assertTrue(any("210987654321" in p for p in problems), problems)

    def test_discovery_finds_nested_fixture_dirs_and_skips_target(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for sub in (
                "tests/fixtures",
                "crates/cloud-client/tests/fixtures",
                "target/debug/fixtures",
                ".git/fixtures",
            ):
                (root / sub).mkdir(parents=True)
            found = sorted(str(p.relative_to(root)) for p in self.m.discover(root))
            self.assertEqual(found, ["crates/cloud-client/tests/fixtures", "tests/fixtures"])

    def test_a_listed_binary_passes_only_with_its_exact_bytes(self):
        import hashlib

        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            fixtures = repo / "crates/x/tests/fixtures"
            fixtures.mkdir(parents=True)
            (repo / "tests/fixtures").mkdir(parents=True)
            blob = fixtures / "db.gz"
            blob.write_bytes(b"\x1f\x8b\x08\x00binary")
            listing = repo / "tests/fixtures/ALLOWED_BINARY_FIXTURES"
            digest = hashlib.sha256(blob.read_bytes()).hexdigest()
            listing.write_text(f"# test\n{digest}  crates/x/tests/fixtures/db.gz\n")
            allow = repo / "tests/fixtures/ALLOWED_ACCOUNT_IDS"
            self.assertEqual(self.m.check([fixtures], allow, repo), [])
            # Changed bytes: refused.
            blob.write_bytes(b"\x1f\x8b\x08\x00changed")
            self.assertTrue(self.m.check([fixtures], allow, repo))
            # An unlisted binary: refused.
            blob.write_bytes(b"\x1f\x8b\x08\x00binary")
            (fixtures / "other.bin").write_bytes(b"\xff\xfe")
            self.assertTrue(self.m.check([fixtures], allow, repo))
            # A malformed listing line: refused.
            (fixtures / "other.bin").unlink()
            listing.write_text("not a hash  crates/x/tests/fixtures/db.gz\n")
            self.assertTrue(self.m.check([fixtures], allow, repo))
            # A listed file that is gone: refused (stale entry).
            listing.write_text(f"{digest}  crates/x/tests/fixtures/gone.gz\n")
            problems = self.m.check([fixtures], allow, repo)
            self.assertTrue(any("does not exist" in p for p in problems), problems)
            # A non-UTF-8 listing: a problem, not a crash.
            listing.write_bytes(b"\xff\xfe")
            self.assertTrue(self.m.check([fixtures], allow, repo))

    def test_only_the_real_binary_allowlist_is_exempt(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            fixtures = repo / "crates/x/tests/fixtures"
            fixtures.mkdir(parents=True)
            (repo / "tests/fixtures").mkdir(parents=True)
            # A file named like the allowlist in another fixtures root is checked like any file.
            (fixtures / "ALLOWED_BINARY_FIXTURES").write_text("arn:aws:iam::210987654321:role/x\n")
            problems = self.m.check([fixtures], repo / "tests/fixtures/ALLOWED_ACCOUNT_IDS", repo)
            self.assertTrue(any("210987654321" in p for p in problems), problems)

    def test_a_signed_fixture_skips_digits_inside_a_digest_only(self):
        with tempfile.TemporaryDirectory() as d:
            amazon = Path(d) / "crates/karst-osv/tests/fixtures/amazon"
            digest = "7176c0a36614d5e128556315afe5e3d32edc325238347249de52f7fde869ff94"
            self.write(amazon, "al2023-core-repomd.xml", f"<checksum>{digest}</checksum>\n")
            self.assertEqual(self.m.check([amazon], Path(d) / "ALLOWED_ACCOUNT_IDS"), [])
            # The same file with a bare 12-digit run, outside any digest, still fails.
            self.write(amazon, "al2023-core-repomd.xml", "<size>325238347249</size>\n")
            self.assertTrue(self.m.check([amazon], Path(d) / "ALLOWED_ACCOUNT_IDS"))
            # Another file with the same digest is not exempt.
            self.write(amazon, "other.xml", f"<checksum>{digest}</checksum>\n")
            self.assertTrue(self.m.check([amazon], Path(d) / "ALLOWED_ACCOUNT_IDS"))

    def test_version_vectors_are_exempt_from_the_account_rule_only(self):
        with tempfile.TemporaryDirectory() as d:
            vectors = Path(d) / "crates/karst-version/tests/fixtures"
            other = Path(d) / "crates/data-model/tests/fixtures"
            self.write(vectors, "maven.json", '["000000000001", "="]')
            self.write(other, "maven.json", '["000000000001", "="]')
            self.assertEqual(self.m.check([vectors], Path(d) / "ALLOWED_ACCOUNT_IDS"), [])
            self.assertTrue(self.m.check([other], Path(d) / "ALLOWED_ACCOUNT_IDS"))
            self.write(vectors, "signed.json", '"https://example.invalid/x?X-Amz-Signature=abc"')
            self.assertTrue(self.m.check([vectors], Path(d) / "ALLOWED_ACCOUNT_IDS"))

    def test_bad_allowlist_entry_fails(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(Path(d), "ALLOWED_ACCOUNT_IDS", "not-an-id\n")
            self.assertTrue(self.m.check([Path(d)], Path(d) / "ALLOWED_ACCOUNT_IDS"))


if __name__ == "__main__":
    unittest.main()
