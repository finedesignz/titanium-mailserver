#!/usr/bin/env python3
"""Fail-closed guard: no SEL-licensed code may remain in this tree (standard library only).

Checks (any finding exits 1, every finding prints path:line):
  1. a tracked file whose SPDX-License-Identifier is LicenseRef-SEL alone
  2. an SPDX snippet block whose identifier is LicenseRef-SEL alone (or an unterminated block)
  3. an `enterprise` feature defined in, or enabled by, any Cargo.toml [features] table
  4. a package named scim or scim-proto in `cargo metadata --locked` (skip with --skip-cargo)

`AGPL-3.0-only OR LicenseRef-SEL` is not flagged (AGPL is available). The community-path
`not(feature = "enterprise")` cfg references are not flagged. Exempt from scanning:
LICENSES/, tools/, resources/scripts/ossify.py.
"""

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXEMPT_PREFIXES = ("LICENSES/", "tools/")
EXEMPT_FILES = {"resources/scripts/ossify.py"}
SEL_ONLY = re.compile(r"SPDX-License-Identifier:\s*LicenseRef-SEL\s*(?:\*/)?\s*$")
SCIM_NAMES = {"scim", "scim-proto"}


def tracked_files():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def is_exempt(rel):
    return rel in EXEMPT_FILES or rel.startswith(EXEMPT_PREFIXES)


def scan_spdx(rel, text, findings):
    in_snippet = False
    begin_line = 0
    sel_in_snippet = False
    for n, line in enumerate(text.splitlines(), 1):
        if "SPDX-SnippetBegin" in line:
            in_snippet, begin_line, sel_in_snippet = True, n, False
        if SEL_ONLY.search(line):
            if in_snippet:
                sel_in_snippet = True
            else:
                findings.append(f"{rel}:{n}: file with SEL-only SPDX-License-Identifier")
        if "SPDX-SnippetEnd" in line and in_snippet:
            if sel_in_snippet:
                findings.append(f"{rel}:{begin_line}: SEL-only SPDX snippet")
            in_snippet = False
    if in_snippet:
        findings.append(f"{rel}:{begin_line}: unterminated SPDX-SnippetBegin")


def enterprise_in_features(rel, data, findings):
    feats = data.get("features", {})
    for key, values in feats.items():
        if key == "enterprise":
            findings.append(f"{rel}: [features] defines `enterprise`")
        for v in values if isinstance(values, list) else []:
            if v == "enterprise" or v.endswith("/enterprise"):
                findings.append(f"{rel}: feature `{key}` enables `{v}`")


def scan_tree(findings):
    for rel in tracked_files():
        if is_exempt(rel):
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\0" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        scan_spdx(rel, text, findings)
        if rel == "Cargo.toml" or rel.endswith("/Cargo.toml"):
            try:
                enterprise_in_features(rel, tomllib.loads(text), findings)
            except tomllib.TOMLDecodeError as e:
                findings.append(f"{rel}: unparseable TOML ({e})")


def scan_cargo(findings):
    r = subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        print("cargo metadata --locked failed; expected Cargo.lock edit follows:", file=sys.stderr)
        subprocess.run(["cargo", "metadata", "--format-version", "1"], cwd=ROOT, stdout=subprocess.DEVNULL)
        subprocess.run(["git", "--no-pager", "diff", "Cargo.lock"], cwd=ROOT)
        findings.append("cargo metadata --locked failed (Cargo.lock out of date or manifests invalid)")
        return
    meta = json.loads(r.stdout)
    for pkg in meta["packages"]:
        if pkg["name"] in SCIM_NAMES:
            findings.append(f"cargo metadata: package {pkg['name']} is in the resolved graph")


def main():
    findings = []
    scan_tree(findings)
    if "--skip-cargo" not in sys.argv[1:]:
        scan_cargo(findings)
    if findings:
        print("check-no-sel: FAIL", file=sys.stderr)
        for f in findings:
            print("  " + f, file=sys.stderr)
        return 1
    print("check-no-sel: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
