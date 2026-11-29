"""Negative tests for tools/check-no-sel.py (standard library only, no cargo needed).

Each mutation builds a temporary fixture tree and asserts the matching check reports a
finding; the clean fixture, which carries community-path `not(feature = "enterprise")` cfg
text, must report nothing.
"""

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "check-no-sel.py"
_spec = importlib.util.spec_from_file_location("check_no_sel", SCRIPT)
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
AGPL_SEL = "// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL\n"
CLEAN_RS = (
    "// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>\n"
    + AGPL_SEL
    + '\n#[cfg(not(feature = "enterprise"))]\npub fn community() {}\n'
)
CLEAN_CARGO = '[workspace]\nmembers = ["crates/a"]\n'
CLEAN_CRATE = '[package]\nname = "a"\nversion = "0.1.0"\n\n[features]\ndefault = []\nrocks = []\n'
CLEAN_DOCKERFILE = (
    "FROM docker.io/debian:trixie-slim@sha256:" + "a" * 64 + "\n"
    'RUN cargo chef cook --release --no-default-features --features "rocks" --recipe-path /r.json\n'
    "RUN cargo build --release -p stalwart --no-default-features --features rocks\n"
)
CLEAN_WORKFLOW = (
    "jobs:\n  guard:\n    steps:\n"
    f"      - uses: actions/checkout@{SHA} # v7\n"
    "      - run: python3 tools/check-no-sel.py\n"
)


def clean_files():
    return {
        "Cargo.toml": CLEAN_CARGO,
        "crates/a/Cargo.toml": CLEAN_CRATE,
        "crates/a/src/lib.rs": CLEAN_RS,
        "Dockerfile": CLEAN_DOCKERFILE,
        ".github/workflows/guard.yml": CLEAN_WORKFLOW,
    }


class Fixture:
    def __init__(self, files):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        for rel, text in files.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")

    def close(self):
        self._tmp.cleanup()


class GuardCase(unittest.TestCase):
    def tree(self, **overrides):
        files = clean_files()
        for rel, text in overrides.items():
            files[rel.replace("__", "/")] = text
        for rel in [k for k, v in files.items() if v is None]:
            del files[rel]
        fx = Fixture(files)
        self.addCleanup(fx.close)
        return fx.root

    def with_files(self, extra, drop=()):
        files = clean_files()
        files.update(extra)
        for rel in drop:
            files.pop(rel, None)
        fx = Fixture(files)
        self.addCleanup(fx.close)
        return fx.root

    def assertFinding(self, findings, needle):
        self.assertTrue(findings, "expected a finding, got none")
        self.assertTrue(any(needle in f for f in findings), f"{needle!r} not in {findings}")


class CleanTree(GuardCase):
    def test_clean_fixture_reports_nothing(self):
        root = self.tree()
        for check in (guard.check_spdx, guard.check_manifests, guard.check_build_flags, guard.check_workflows):
            self.assertEqual(check(root), [], check.__name__)

    def test_not_enterprise_cfg_text_is_not_flagged(self):
        self.assertIn('not(feature = "enterprise")', CLEAN_RS)
        self.assertEqual(guard.check_spdx(self.tree()), [])

    def test_main_clean_exits_0(self):
        self.assertEqual(run_main(self.tree()), 0)


def run_main(root):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return guard.main(["--skip-cargo"], root=root)


class SpdxChecks(GuardCase):
    def test_a_sel_only_header_file(self):
        root = self.with_files({"crates/a/src/sel.rs": "// SPDX-License-Identifier: LicenseRef-SEL\npub fn x() {}\n"})
        self.assertFinding(guard.check_spdx(root), "crates/a/src/sel.rs:1")

    def test_a_sel_only_block_comment_header(self):
        root = self.with_files({"crates/a/src/sel.rs": "/*\n * SPDX-License-Identifier: LicenseRef-SEL\n */\npub fn x() {}\n"})
        self.assertFinding(guard.check_spdx(root), "crates/a/src/sel.rs:2")

    def test_a_sel_only_with_trailing_text(self):
        root = self.with_files({"crates/a/src/sel.rs": "// SPDX-License-Identifier: LicenseRef-SEL // note\n"})
        self.assertFinding(guard.check_spdx(root), "sel.rs:1")

    def test_a_sel_and_agpl_is_sel_only(self):
        root = self.with_files({"crates/a/src/sel.rs": "// SPDX-License-Identifier: AGPL-3.0-only AND LicenseRef-SEL\n"})
        self.assertFinding(guard.check_spdx(root), "sel.rs:1")

    def test_b_sel_only_snippet(self):
        body = (
            CLEAN_RS
            + "// SPDX-SnippetBegin\n// SPDX-License-Identifier: LicenseRef-SEL\n"
            + '#[cfg(feature = "enterprise")]\nfn ent() {}\n// SPDX-SnippetEnd\n'
        )
        self.assertFinding(guard.check_spdx(self.with_files({"crates/a/src/lib.rs": body})), "lib.rs:6: SEL-only SPDX snippet")

    def test_b_sel_only_snippet_with_inline_end(self):
        body = (
            CLEAN_RS
            + "// SPDX-SnippetBegin\n// SPDX-License-Identifier: LicenseRef-SEL\n"
            + 'fn ent() {} // SPDX-SnippetEnd\nfn after() {}\n'
        )
        findings = guard.check_spdx(self.with_files({"crates/a/src/lib.rs": body}))
        self.assertFinding(findings, "SEL-only SPDX snippet")
        self.assertFalse(any("unterminated" in f for f in findings), findings)

    def test_snippet_with_agpl_alternative_is_not_flagged(self):
        body = (
            CLEAN_RS
            + "// SPDX-SnippetBegin\n" + AGPL_SEL + "fn ok() {}\n// SPDX-SnippetEnd\n"
        )
        self.assertEqual(guard.check_spdx(self.with_files({"crates/a/src/lib.rs": body})), [])

    def test_h_unterminated_snippet(self):
        body = CLEAN_RS + "// SPDX-SnippetBegin\n" + AGPL_SEL + "fn open() {}\n"
        self.assertFinding(guard.check_spdx(self.with_files({"crates/a/src/lib.rs": body})), "unterminated SPDX-SnippetBegin")

    def test_h_nested_begin_reports_the_unclosed_one(self):
        body = CLEAN_RS + "// SPDX-SnippetBegin\nfn a() {}\n// SPDX-SnippetBegin\nfn b() {}\n// SPDX-SnippetEnd\n"
        self.assertFinding(guard.check_spdx(self.with_files({"crates/a/src/lib.rs": body})), "unterminated SPDX-SnippetBegin")

    def test_e_unknown_spdx_id(self):
        root = self.with_files({"crates/a/src/x.rs": "// SPDX-License-Identifier: Proprietary-Foo\n"})
        self.assertFinding(guard.check_spdx(root), "crates/a/src/x.rs:1: unknown SPDX-License-Identifier")

    def test_e_sel_variant_spelling_is_unknown(self):
        root = self.with_files({"crates/a/src/x.rs": "// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SELv2\n"})
        self.assertFinding(guard.check_spdx(root), "unknown SPDX-License-Identifier")

    def test_f_headerless_rs_not_pinned(self):
        root = self.with_files({"crates/a/src/x.rs": "pub fn nothing() {}\n"})
        self.assertFinding(guard.check_spdx(root), "crates/a/src/x.rs: no SPDX-License-Identifier")

    def test_f_pinned_headerless_files_pass(self):
        files = {p: "pub fn nothing() {}\n" for p in guard.PINNED_HEADERLESS}
        self.assertEqual(guard.check_spdx(self.with_files(files)), [])

    def test_pin_list_is_the_three_known_files(self):
        self.assertEqual(
            sorted(guard.PINNED_HEADERLESS),
            [
                "crates/common/build.rs",
                "crates/exchange-proto/src/convert/mime/fingerprint.rs",
                "crates/jmap-tools/src/json/value.rs",
            ],
        )

    def test_tools_and_licenses_are_exempt(self):
        root = self.with_files(
            {
                "tools/fixture.rs": "// SPDX-License-Identifier: LicenseRef-SEL\n",
                "LICENSES/LicenseRef-SEL.txt": "SPDX-License-Identifier: LicenseRef-SEL\n",
            }
        )
        self.assertEqual(guard.check_spdx(root), [])

    def test_undecodable_rs_file_is_an_error(self):
        root = self.with_files({})
        (root / "crates/a/src/bad.rs").write_bytes(b"// SPDX-License-Identifier: MIT\n\xff\xfe\n")
        with self.assertRaises(guard.GuardError):
            guard.check_spdx(root)

    def test_binary_non_rs_file_is_skipped(self):
        root = self.with_files({})
        (root / "logo.bin").write_bytes(b"\x00\x01\x02 SPDX-License-Identifier: LicenseRef-SEL")
        self.assertEqual(guard.check_spdx(root), [])


class ManifestChecks(GuardCase):
    def test_c_enterprise_feature_defined(self):
        crate = CLEAN_CRATE + "enterprise = []\n"
        self.assertFinding(guard.check_manifests(self.with_files({"crates/a/Cargo.toml": crate})), "defines `enterprise`")

    def test_c_feature_enabling_enterprise(self):
        crate = CLEAN_CRATE + 'full = ["dep-b/enterprise"]\n'
        self.assertFinding(guard.check_manifests(self.with_files({"crates/a/Cargo.toml": crate})), "enables `dep-b/enterprise`")

    def test_c_feature_enabling_optional_enterprise(self):
        crate = CLEAN_CRATE + 'full = ["dep-b?/enterprise"]\n'
        self.assertFinding(guard.check_manifests(self.with_files({"crates/a/Cargo.toml": crate})), "enables")

    def test_d_scim_workspace_member(self):
        root_toml = '[workspace]\nmembers = ["crates/a", "crates/scim"]\n'
        self.assertFinding(guard.check_manifests(self.with_files({"Cargo.toml": root_toml})), "workspace member")

    def test_d_scim_proto_package_name(self):
        crate = CLEAN_CRATE.replace('name = "a"', 'name = "scim-proto"')
        self.assertFinding(guard.check_manifests(self.with_files({"crates/a/Cargo.toml": crate})), "package name")

    def test_d_scim_dependency(self):
        crate = CLEAN_CRATE + '\n[dependencies]\nscim = { path = "../scim" }\n'
        self.assertFinding(guard.check_manifests(self.with_files({"crates/a/Cargo.toml": crate})), "dependency")

    def test_d_scim_dependency_renamed(self):
        crate = CLEAN_CRATE + '\n[dependencies]\nx = { package = "scim", path = "../scim" }\n'
        self.assertFinding(guard.check_manifests(self.with_files({"crates/a/Cargo.toml": crate})), "dependency")

    def test_d_scim_workspace_dependency(self):
        root_toml = CLEAN_CARGO + '\n[workspace.dependencies]\nscim = { path = "crates/scim" }\n'
        self.assertFinding(guard.check_manifests(self.with_files({"Cargo.toml": root_toml})), "dependency")

    def test_d_scim_target_dependency(self):
        crate = CLEAN_CRATE + '\n[target.\'cfg(unix)\'.dependencies]\nscim = "1"\n'
        self.assertFinding(guard.check_manifests(self.with_files({"crates/a/Cargo.toml": crate})), "dependency")

    def test_unparsable_toml_is_an_error(self):
        root = self.with_files({"crates/a/Cargo.toml": "[package\nname ="})
        with self.assertRaises(guard.GuardError):
            guard.check_manifests(root)

    def test_d_metadata_with_scim_package(self):
        meta = json.dumps({"packages": [{"name": "a"}, {"name": "scim"}]})
        self.assertFinding(guard.parse_metadata(meta), "package scim")

    def test_d_metadata_with_scim_proto_package(self):
        meta = json.dumps({"packages": [{"name": "scim-proto"}]})
        self.assertFinding(guard.parse_metadata(meta), "package scim-proto")

    def test_metadata_clean(self):
        self.assertEqual(guard.parse_metadata(json.dumps({"packages": [{"name": "a"}, {"name": "jmap"}]})), [])

    def test_metadata_garbage_is_an_error(self):
        with self.assertRaises(guard.GuardError):
            guard.parse_metadata("not json")

    def test_c_tree_with_enterprise_feature_node(self):
        tree = 'stalwart v1.2.1 (/b)\n├── stalwart feature "default"\n└── jmap feature "enterprise"\n'
        self.assertFinding(guard.parse_tree(tree), "enterprise")

    def test_tree_clean(self):
        tree = 'stalwart v1.2.1 (/b)\n├── stalwart feature "rocks"\n│   └── store feature "rocks"\n'
        self.assertEqual(guard.parse_tree(tree), [])

    def test_empty_tree_is_an_error(self):
        with self.assertRaises(guard.GuardError):
            guard.parse_tree("")


class BuildFlagChecks(GuardCase):
    def test_g_features_enterprise_in_dockerfile(self):
        df = CLEAN_DOCKERFILE.replace("--features rocks", "--features enterprise")
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "enterprise")

    def test_g_features_list_with_extra_feature(self):
        df = CLEAN_DOCKERFILE.replace('--features "rocks"', '--features "rocks keep"')
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "rocks keep")

    def test_g_features_equals_form(self):
        df = CLEAN_DOCKERFILE.replace("--features rocks", "--features=sqlite")
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "sqlite")

    def test_g_short_flag(self):
        df = CLEAN_DOCKERFILE + "RUN cargo build --no-default-features -F enterprise\n"
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "enterprise")

    def test_g_features_from_variable(self):
        df = CLEAN_DOCKERFILE + 'RUN cargo build --no-default-features --features "$FEATURES"\n'
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "$FEATURES")

    def test_g_all_features_in_dockerfile(self):
        df = CLEAN_DOCKERFILE + "RUN cargo build --all-features\n"
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "--all-features")

    def test_g_all_features_in_workflow(self):
        wf = CLEAN_WORKFLOW + "      - run: cargo check --all-features\n"
        self.assertFinding(guard.check_build_flags(self.with_files({".github/workflows/guard.yml": wf})), "--all-features")

    def test_g_enterprise_in_workflow(self):
        wf = CLEAN_WORKFLOW + "      - run: cargo build --no-default-features --features enterprise\n"
        self.assertFinding(guard.check_build_flags(self.with_files({".github/workflows/guard.yml": wf})), "enterprise")

    def test_cargo_build_without_no_default_features(self):
        df = CLEAN_DOCKERFILE + "RUN cargo build --features rocks\n"
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "--no-default-features")

    def test_cargo_chef_cook_without_no_default_features(self):
        df = CLEAN_DOCKERFILE + 'RUN cargo chef cook --features "rocks"\n'
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "--no-default-features")

    def test_continuation_lines_are_joined(self):
        df = CLEAN_DOCKERFILE + "RUN cargo build \\\n    --release \\\n    --features enterprise\n"
        self.assertFinding(guard.check_build_flags(self.with_files({"Dockerfile": df})), "enterprise")

    def test_dockerfile_variant_name_and_subdir_are_scanned(self):
        df = "RUN cargo build --all-features\n"
        self.assertFinding(guard.check_build_flags(self.with_files({"docker/Dockerfile.alt": df})), "--all-features")

    def test_cargo_chef_prepare_is_not_a_build(self):
        df = CLEAN_DOCKERFILE + "RUN cargo chef prepare --recipe-path /recipe.json\n"
        self.assertEqual(guard.check_build_flags(self.with_files({"Dockerfile": df})), [])

    def test_non_cargo_dash_f_is_not_flagged(self):
        wf = CLEAN_WORKFLOW + "      - run: grep -F pattern file\n"
        self.assertEqual(guard.check_build_flags(self.with_files({".github/workflows/guard.yml": wf})), [])


class WorkflowChecks(GuardCase):
    def test_i_tag_pinned_uses(self):
        wf = CLEAN_WORKFLOW.replace(f"@{SHA} # v7", "@v7")
        self.assertFinding(guard.check_workflows(self.with_files({".github/workflows/guard.yml": wf})), "not pinned by a 40-hex commit SHA")

    def test_i_branch_pinned_uses(self):
        wf = CLEAN_WORKFLOW.replace(f"@{SHA} # v7", "@main")
        self.assertFinding(guard.check_workflows(self.with_files({".github/workflows/guard.yml": wf})), "actions/checkout@main")

    def test_i_short_sha_uses(self):
        wf = CLEAN_WORKFLOW.replace(SHA, SHA[:12])
        self.assertFinding(guard.check_workflows(self.with_files({".github/workflows/guard.yml": wf})), "not pinned")

    def test_i_uppercase_sha_is_rejected(self):
        wf = CLEAN_WORKFLOW.replace(SHA, SHA.upper())
        self.assertFinding(guard.check_workflows(self.with_files({".github/workflows/guard.yml": wf})), "not pinned")

    def test_i_unpinned_uses_without_at(self):
        wf = CLEAN_WORKFLOW.replace(f"actions/checkout@{SHA}", "actions/checkout")
        self.assertFinding(guard.check_workflows(self.with_files({".github/workflows/guard.yml": wf})), "not pinned")

    def test_i_quoted_uses_is_checked(self):
        wf = CLEAN_WORKFLOW.replace(f"actions/checkout@{SHA}", "'actions/checkout@v7'")
        self.assertFinding(guard.check_workflows(self.with_files({".github/workflows/guard.yml": wf})), "not pinned")

    def test_pinned_uses_with_comment_passes(self):
        self.assertEqual(guard.check_workflows(self.tree()), [])

    def test_j_unapproved_workflow_file(self):
        root = self.with_files({".github/workflows/release.yml": CLEAN_WORKFLOW})
        self.assertFinding(guard.check_workflows(root), ".github/workflows/release.yml: workflow file is not approved")

    def test_j_unapproved_workflow_in_subdir(self):
        root = self.with_files({".github/workflows/extra/x.yml": CLEAN_WORKFLOW})
        self.assertFinding(guard.check_workflows(root), "not approved")

    def test_approved_names_pass(self):
        files = {f".github/workflows/{n}": CLEAN_WORKFLOW for n in ("image.yml", "sync.yml")}
        self.assertEqual(guard.check_workflows(self.with_files(files)), [])


class MainExitCodes(GuardCase):
    def test_finding_exits_1(self):
        root = self.with_files({"crates/a/src/sel.rs": "// SPDX-License-Identifier: LicenseRef-SEL\n"})
        self.assertEqual(run_main(root), 1)

    def test_internal_error_exits_2(self):
        root = self.with_files({"crates/a/Cargo.toml": "[package\n"})
        self.assertEqual(run_main(root), 2)

    def test_unexpected_exception_exits_2(self):
        original = guard.check_spdx
        guard.check_spdx = lambda root: (_ for _ in ()).throw(OSError("unreadable"))
        try:
            self.assertEqual(run_main(self.tree()), 2)
        finally:
            guard.check_spdx = original

    def test_findings_name_the_path(self):
        root = self.with_files({"crates/common/src/zz_sel_inject.rs": "/*\n * SPDX-License-Identifier: LicenseRef-SEL\n */\n"})
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            code = guard.main(["--skip-cargo"], root=root)
        self.assertEqual(code, 1)
        self.assertIn("crates/common/src/zz_sel_inject.rs", err.getvalue())

    def test_untracked_files_are_scanned(self):
        # the real-tree injection writes untracked files, so discovery must not depend on git
        root = self.with_files({"crates/a/src/zz.rs": "// SPDX-License-Identifier: LicenseRef-SEL\n"})
        self.assertEqual(run_main(root), 1)


if __name__ == "__main__":
    unittest.main()
