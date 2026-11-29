#!/usr/bin/env python3
"""Fail-closed guard: no SEL-licensed code may remain or be compiled in this tree (standard library only).

Exit 0 = clean, 1 = findings (every finding prints path:line), 2 = internal error. An unreadable
file, an unparsable TOML or a failing cargo command is an error, never a pass.

Checks:
  1. SPDX: a file whose SPDX-License-Identifier is SEL-only; an SPDX snippet block that is
     SEL-only or unterminated; a .rs file whose header identifier is not in the allow-list or
     that has no header and is not one of the three pinned headerless upstream files.
  2. Manifests: an `enterprise` feature defined or enabled in any Cargo.toml [features] table;
     scim or scim-proto as workspace member, package or dependency; (cargo) a scim package in
     `cargo metadata --locked`; (cargo) an enterprise feature node in the resolved feature graph
     of `stalwart` built with --no-default-features --features rocks.
  3. Build flags: in Dockerfile* and .github/workflows/*.yml every `--features` value is exactly
     `rocks`, every cargo build or cargo chef cook line carries --no-default-features, and
     --all-features never appears.
  4. Workflows: only guard.yml, image.yml and sync.yml exist, and every `uses:` is pinned by a
     40-hex commit SHA.

`AGPL-3.0-only OR LicenseRef-SEL` is not SEL-only (AGPL is available). This guard never asserts the
absence of `cfg(feature = "enterprise")` text: the community-path `not(...)` references stay.
Exempt from the SPDX scan: LICENSES/, tools/, resources/scripts/ossify.py.

Usage: python3 tools/check-no-sel.py [--skip-cargo]
"""

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXEMPT_PREFIXES = ("LICENSES/", "tools/")
EXEMPT_FILES = {"resources/scripts/ossify.py"}
SKIP_DIRS = {".git", "target", "node_modules"}

SEL = "LicenseRef-SEL"
SPDX_LINE = re.compile(r"SPDX-License-Identifier:\s*(.*)$")
# Header identifiers found in the upstream v1.2.1 .rs files (plus plain AGPL).
ALLOWED_HEADER_IDS = {
    "AGPL-3.0-only",
    "AGPL-3.0-only OR LicenseRef-SEL",
    "Apache-2.0",
    "Apache-2.0 OR MIT",
    "MIT",
    "Unlicense OR MIT",
}
# .rs files that are headerless upstream (verified at v1.2.1).
PINNED_HEADERLESS = (
    "crates/common/build.rs",
    "crates/exchange-proto/src/convert/mime/fingerprint.rs",
    "crates/jmap-tools/src/json/value.rs",
)
SCIM_NAMES = {"scim", "scim-proto"}
APPROVED_WORKFLOWS = {"guard.yml", "image.yml", "sync.yml"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")
DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
CARGO_BUILD = re.compile(r"\bcargo\s+(?:\+\S+\s+)?(?:build|chef\s+cook|check|test|install|run|rustc|doc|clippy)\b")
FEATURES_FLAG = re.compile(r"""(?<!\S)(?:--features|-F)(?:=|\s+)("[^"]*"|'[^']*'|\S+)""")
ENTERPRISE_NODE = re.compile(r'\bfeature "enterprise"')


class GuardError(Exception):
    """Internal error: the guard could not decide, so it must not pass."""


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield (Path(dirpath) / name).relative_to(root).as_posix()


def is_exempt(rel):
    return rel in EXEMPT_FILES or rel.startswith(EXEMPT_PREFIXES)


def read_bytes(root, rel):
    try:
        return (root / rel).read_bytes()
    except OSError as e:
        raise GuardError(f"{rel}: unreadable ({e})") from e


# ---------------------------------------------------------------- 1. SPDX

def spdx_expr(line):
    """The SPDX expression on a line, cut at a trailing comment or block-comment end."""
    m = SPDX_LINE.search(line)
    if not m:
        return None
    expr = re.split(r"\s*(?://|\*/)", m.group(1))[0]
    return " ".join(expr.split())


def sel_only(expr):
    """True when SEL is the only way to use the code (no AGPL or other alternative)."""
    tokens = [t for t in re.findall(r"[A-Za-z0-9.+:\-]+", expr) if t not in ("OR", "AND", "WITH")]
    if SEL not in tokens:
        return False
    if re.search(r"\bAND\b", expr):
        return True
    return all(t == SEL for t in tokens)


def scan_spdx(rel, text, findings, is_rs):
    in_snippet = False
    begin_line = 0
    sel_in_snippet = False
    header = None
    for n, line in enumerate(text.splitlines(), 1):
        if "SPDX-SnippetBegin" in line:
            if in_snippet:
                findings.append(f"{rel}:{begin_line}: unterminated SPDX-SnippetBegin")
            in_snippet, begin_line, sel_in_snippet = True, n, False
        expr = spdx_expr(line)
        if expr is not None:
            if sel_only(expr):
                if in_snippet:
                    sel_in_snippet = True
                else:
                    findings.append(f"{rel}:{n}: file with SEL-only SPDX-License-Identifier ({expr})")
            if not in_snippet and header is None:
                header = (n, expr)
        if "SPDX-SnippetEnd" in line and in_snippet:
            if sel_in_snippet:
                findings.append(f"{rel}:{begin_line}: SEL-only SPDX snippet")
            in_snippet = False
    if in_snippet:
        findings.append(f"{rel}:{begin_line}: unterminated SPDX-SnippetBegin")
    if is_rs:
        if header is None:
            if rel not in PINNED_HEADERLESS:
                findings.append(f"{rel}: no SPDX-License-Identifier header and not a pinned headerless file")
        elif header[1] not in ALLOWED_HEADER_IDS:
            findings.append(f"{rel}:{header[0]}: unknown SPDX-License-Identifier ({header[1]})")


def check_spdx(root):
    findings = []
    for rel in walk(root):
        if is_exempt(rel):
            continue
        is_rs = rel.endswith(".rs")
        raw = read_bytes(root, rel)
        if b"\0" in raw:
            if is_rs:
                raise GuardError(f"{rel}: .rs file contains NUL bytes")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            if is_rs:
                raise GuardError(f"{rel}: .rs file is not valid UTF-8 ({e})") from e
            continue
        scan_spdx(rel, text, findings, is_rs)
    return findings


# ---------------------------------------------------------------- 2. manifests and cargo

def enterprise_in_features(rel, data, findings):
    for key, values in data.get("features", {}).items():
        if key == "enterprise":
            findings.append(f"{rel}: [features] defines `enterprise`")
        for v in values if isinstance(values, list) else []:
            if isinstance(v, str) and v.split("/")[-1] == "enterprise":
                findings.append(f"{rel}: feature `{key}` enables `{v}`")


def scim_in_deps(rel, table, findings):
    if not isinstance(table, dict):
        return
    for name, spec in table.items():
        pkg = spec.get("package") if isinstance(spec, dict) else None
        path = spec.get("path") if isinstance(spec, dict) else None
        last = path.replace("\\", "/").rstrip("/").split("/")[-1] if isinstance(path, str) else None
        if name in SCIM_NAMES or pkg in SCIM_NAMES or last in SCIM_NAMES:
            findings.append(f"{rel}: dependency on {pkg or name} ({name})")


def scan_manifest(rel, data, findings):
    enterprise_in_features(rel, data, findings)
    name = data.get("package", {}).get("name")
    if name in SCIM_NAMES:
        findings.append(f"{rel}: package name {name}")
    ws = data.get("workspace", {})
    for member in ws.get("members", []):
        if isinstance(member, str) and member.replace("\\", "/").rstrip("/").split("/")[-1] in SCIM_NAMES:
            findings.append(f"{rel}: workspace member {member}")
    for t in DEP_TABLES:
        scim_in_deps(rel, data.get(t), findings)
    scim_in_deps(rel, ws.get("dependencies"), findings)
    for tgt in data.get("target", {}).values():
        if isinstance(tgt, dict):
            for t in DEP_TABLES:
                scim_in_deps(rel, tgt.get(t), findings)


def check_manifests(root):
    findings = []
    for rel in walk(root):
        if rel != "Cargo.toml" and not rel.endswith("/Cargo.toml"):
            continue
        try:
            data = tomllib.loads(read_bytes(root, rel).decode("utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            raise GuardError(f"{rel}: unparsable TOML ({e})") from e
        scan_manifest(rel, data, findings)
    return findings


def parse_metadata(text):
    try:
        meta = json.loads(text)
        packages = meta["packages"]
    except (ValueError, KeyError, TypeError) as e:
        raise GuardError(f"cargo metadata output is not usable ({e})") from e
    return [f"cargo metadata: package {p['name']} is in the resolved graph" for p in packages if p.get("name") in SCIM_NAMES]


def parse_tree(text):
    if not text.strip():
        raise GuardError("cargo tree output is empty")
    return [
        f"cargo tree: line {n}: {line.strip()}"
        for n, line in enumerate(text.splitlines(), 1)
        if ENTERPRISE_NODE.search(line)
    ]


def run_cargo(root, args):
    try:
        r = subprocess.run(["cargo", *args], cwd=root, capture_output=True, text=True, encoding="utf-8")
    except OSError as e:
        raise GuardError(f"cargo {' '.join(args)} could not run ({e})") from e
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        raise GuardError(f"cargo {' '.join(args)} failed (exit {r.returncode}; Cargo.lock out of date or manifests invalid)")
    return r.stdout


def check_cargo(root):
    findings = parse_metadata(run_cargo(root, ["metadata", "--locked", "--format-version", "1"]))
    tree = run_cargo(root, ["tree", "-p", "stalwart", "--no-default-features", "--features", "rocks",
                            "-e", "features", "--locked"])
    return findings + parse_tree(tree)


# ---------------------------------------------------------------- 3. build flags

def logical_lines(text):
    """Join backslash-continued lines, yielding (first line number, joined text)."""
    buf, start = [], 0
    for n, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        if line.rstrip().endswith("\\"):
            buf.append(line.rstrip()[:-1])
            continue
        buf.append(line)
        yield start, " ".join(buf)
        buf = []
    if buf:
        yield start, " ".join(buf)


def build_files(root):
    for rel in walk(root):
        name = rel.rsplit("/", 1)[-1]
        if name.startswith("Dockerfile"):
            yield rel
        elif rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            yield rel


def check_build_flags(root):
    findings = []
    for rel in build_files(root):
        text = read_bytes(root, rel).decode("utf-8")
        for n, line in logical_lines(text):
            if "--all-features" in line:
                findings.append(f"{rel}:{n}: --all-features is not allowed")
            if not re.search(r"\bcargo\b", line):
                continue
            for m in FEATURES_FLAG.finditer(line):
                value = m.group(1).strip("\"'")
                if value != "rocks":
                    findings.append(f"{rel}:{n}: --features value `{value}` is not exactly `rocks`")
            if CARGO_BUILD.search(line) and "--no-default-features" not in line:
                findings.append(f"{rel}:{n}: cargo build line lacks --no-default-features")
    return findings


# ---------------------------------------------------------------- 4. workflows

def check_workflows(root):
    findings = []
    wf_dir = ".github/workflows/"
    for rel in walk(root):
        if not rel.startswith(wf_dir):
            continue
        if rel[len(wf_dir):] not in APPROVED_WORKFLOWS:
            findings.append(f"{rel}: workflow file is not approved (allowed: {', '.join(sorted(APPROVED_WORKFLOWS))})")
            continue
        for n, line in enumerate(read_bytes(root, rel).decode("utf-8").splitlines(), 1):
            m = re.match(r"""^\s*(?:-\s+)?uses:\s*(\S+)""", line)
            if not m:
                continue
            ref = m.group(1).strip("\"'")
            if ref.startswith("./"):
                continue
            _, _, version = ref.partition("@")
            if not SHA40.match(version):
                findings.append(f"{rel}:{n}: `uses: {ref}` is not pinned by a 40-hex commit SHA")
    return findings


# ---------------------------------------------------------------- main

def main(argv=None, root=ROOT):
    argv = sys.argv[1:] if argv is None else argv
    try:
        findings = []
        for check in (check_spdx, check_manifests, check_build_flags, check_workflows):
            findings += check(root)
        if "--skip-cargo" not in argv:
            findings += check_cargo(root)
    except Exception as e:  # fail closed: any internal error is exit 2, never a pass
        print(f"check-no-sel: INTERNAL ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    if findings:
        print("check-no-sel: FAIL", file=sys.stderr)
        for f in findings:
            print("  " + f, file=sys.stderr)
        return 1
    print("check-no-sel: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
