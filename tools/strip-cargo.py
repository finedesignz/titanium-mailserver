#!/usr/bin/env python3
"""Cargo half of the SEL strip (standard library only, idempotent).

Run by tools/strip-sel.py after upstream's resources/scripts/ossify.py. It:
  - deletes the SEL-only crates crates/scim and crates/scim-proto
  - removes them from the root workspace member lists and from every dependency list
  - deletes every `enterprise` feature definition and drops "enterprise" from default lists
  - rewrites `AGPL-3.0-only OR LicenseRef-SEL` license fields to `AGPL-3.0-only`
  - removes scim packages and the packages only they kept alive from Cargo.lock

Line endings are preserved (files are read and written with newline=''). Every edited
TOML file is re-parsed with tomllib. Exits non-zero if any residue is left.
"""

import re
import shutil
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCIM_CRATES = ("crates/scim", "crates/scim-proto")
SCIM_NAMES = ("scim", "scim-proto")

MEMBER_RE = re.compile(r'^\s*"crates/scim(-proto)?"\s*,?\s*$')
DEP_RE = re.compile(r'^\s*scim(-proto)?\s*=')
FEATURE_START_RE = re.compile(r'^\s*enterprise\s*=\s*\[')
COMMENTED_DEFAULT_RE = re.compile(r'^\s*#\s*default\s*=.*enterprise')
DEFAULT_RE = re.compile(r'^(\s*default\s*=\s*\[)(.*)(\]\s*)$')
LICENSE_RE = re.compile(r'^(\s*license\s*=\s*)"AGPL-3\.0-only OR LicenseRef-SEL"(\s*)$')


def read(path):
    with open(path, "r", encoding="utf-8", newline="") as f:
        return f.read()


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def strip_manifest(text):
    out = []
    lines = text.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        raw = lines[i]
        body = raw.rstrip("\r\n")
        eol = raw[len(body):]
        if MEMBER_RE.match(body) or DEP_RE.match(body) or COMMENTED_DEFAULT_RE.match(body):
            i += 1
            continue
        if FEATURE_START_RE.match(body):
            # multi-line array: consume until the closing bracket
            while "]" not in lines[i]:
                i += 1
            i += 1
            continue
        m = DEFAULT_RE.match(body)
        if m and "enterprise" in m.group(2):
            items = [s for s in (x.strip() for x in m.group(2).split(",")) if s and s != '"enterprise"']
            body = m.group(1) + ", ".join(items) + m.group(3)
            out.append(body + eol)
            i += 1
            continue
        m = LICENSE_RE.match(body)
        if m:
            out.append(m.group(1) + '"AGPL-3.0-only"' + m.group(2) + eol)
            i += 1
            continue
        out.append(raw)
        i += 1
    return "".join(out)


def split_lock(text):
    parts = re.split(r'(?m)^(?=\[\[package\]\])', text)
    return parts[0], parts[1:]


def dep_targets(dep, by_name):
    """Resolve a Cargo.lock dependency string to package indexes."""
    name, _, rest = dep.partition(" ")
    cands = by_name.get(name, [])
    if rest:
        version = rest.split(" ", 1)[0]
        cands = [c for c in cands if c[1] == version]
    return [c[0] for c in cands]


def strip_lock(text):
    header, blocks = split_lock(text)
    parsed = [tomllib.loads(b)["package"][0] for b in blocks]
    by_name = {}
    for idx, p in enumerate(parsed):
        by_name.setdefault(p["name"], []).append((idx, p["version"]))
    keep_roots = [i for i, p in enumerate(parsed) if "source" not in p and p["name"] not in SCIM_NAMES]
    seen = set(keep_roots)
    stack = list(keep_roots)
    while stack:
        cur = stack.pop()
        for dep in parsed[cur].get("dependencies", []):
            if dep.split(" ", 1)[0] in SCIM_NAMES:
                continue
            for t in dep_targets(dep, by_name):
                if t not in seen:
                    seen.add(t)
                    stack.append(t)
    out = [header]
    for idx, block in enumerate(blocks):
        if idx not in seen:
            continue
        lines = block.splitlines(keepends=True)
        lines = [ln for ln in lines if ln.strip().strip(",").strip('"') not in SCIM_NAMES]
        out.append("".join(lines))
    return "".join(out)


def manifests():
    return sorted(p for p in ROOT.rglob("Cargo.toml") if "target" not in p.relative_to(ROOT).parts)


def main():
    for rel in SCIM_CRATES:
        d = ROOT / rel
        if d.is_dir():
            shutil.rmtree(d)
            print(f"removed crate directory {rel}")

    changed = []
    for path in manifests():
        old = read(path)
        new = strip_manifest(old)
        if new != old:
            tomllib.loads(new)
            write(path, new)
            changed.append(path)
    lock = ROOT / "Cargo.lock"
    old = read(lock)
    new = strip_lock(old)
    if new != old:
        tomllib.loads(new)
        write(lock, new)
        changed.append(lock)
    for p in changed:
        print(f"edited {p.relative_to(ROOT).as_posix()}")

    residue = []
    for path in manifests():
        text = read(path)
        rel = path.relative_to(ROOT).as_posix()
        for n, line in enumerate(text.splitlines(), 1):
            if MEMBER_RE.match(line) or DEP_RE.match(line) or FEATURE_START_RE.match(line) \
                    or "LicenseRef-SEL" in line or ("default" in line and "enterprise" in line):
                residue.append(f"{rel}:{n}: {line.strip()}")
    for n, line in enumerate(read(lock).splitlines(), 1):
        if line.strip().strip(",").strip('"') in SCIM_NAMES or line.strip() in ('name = "scim"', 'name = "scim-proto"'):
            residue.append(f"Cargo.lock:{n}: {line.strip()}")
    if residue:
        print("strip-cargo: residue left:", file=sys.stderr)
        for r in residue:
            print("  " + r, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
