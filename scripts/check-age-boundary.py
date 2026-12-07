#!/usr/bin/env python3
"""age crate boundary guard: only seclusor-crypto may use the age crate.

Two claims, both fail closed:

1. Dependency boundary. In every Cargo workspace this repository builds (the
   root workspace and the TypeScript native addon), the resolved dependency
   graph from `cargo metadata` has exactly one package with a direct edge to an
   age-family package: the in-tree (path) seclusor-crypto. Edges are matched by
   resolved package identity, so renamed dependencies (`package = "age"`),
   workspace inheritance, target-specific tables, and dev/build dependencies are
   all seen, as is a third-party crate that would pull age in indirectly.
   rustc rejects `age::` paths in a crate without an age dependency, so this
   also bounds source references outside seclusor-crypto.

2. Public surface. seclusor-crypto does not re-export age or name an age type
   in the header of a bare-`pub` item. Sources are tokenized with comments and
   string/char literals removed, so whitespace, line breaks, and comments inside
   a path do not hide a reference. `pub(crate)` / `pub(super)` / `pub(in ..)`
   items are crate-internal and exempt.

Modes:
  (default)            run both claims against --root (default: repo root)
  --scan-source FILE   run claim 2 against one Rust file (negative controls)
  --unlocked           resolve offline from the local cache and let cargo
                       update the lockfile (negative controls in a scratch
                       copy only; the default run is --locked)

Exit 0 when the boundary holds, 1 on a violation, 2 if the check could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_MANIFESTS = ("Cargo.toml", "bindings/typescript/native/Cargo.toml")
CRYPTO_PACKAGE = "seclusor-crypto"
CRYPTO_SRC = "crates/seclusor-crypto/src"
AGE_FAMILY = frozenset({"age", "age-core", "age-plugin"})


class ScanError(Exception):
    """The check could not run to completion (exit 2)."""


# --------------------------------------------------------------------------
# Claim 1: dependency boundary via resolved cargo metadata
# --------------------------------------------------------------------------


def cargo_metadata(manifest: Path, locked: bool) -> dict:
    if not manifest.is_file():
        raise ScanError(f"workspace manifest not found: {manifest}")
    cmd = [
        os.environ.get("CARGO", "cargo"),
        "metadata",
        "--format-version",
        "1",
        "--manifest-path",
        str(manifest),
    ]
    cmd.append("--locked" if locked else "--offline")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise ScanError(f"could not run cargo: {exc}") from exc
    if proc.returncode != 0:
        raise ScanError(
            f"cargo metadata failed for {manifest} (exit {proc.returncode}):\n"
            + proc.stderr.strip()
        )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScanError(
            f"cargo metadata output for {manifest} is not JSON: {exc}"
        ) from exc
    if (
        not isinstance(data, dict)
        or not data.get("packages")
        or not data.get("resolve")
    ):
        raise ScanError(f"cargo metadata for {manifest} has no packages/resolve graph")
    return data


def age_edges(data: dict) -> list[tuple[dict, dict]]:
    """Return (from_package, to_package) for every direct edge into the age family,
    excluding edges between age-family packages themselves."""
    packages = {p["id"]: p for p in data["packages"]}
    edges = []
    for node in data["resolve"].get("nodes") or []:
        src = packages.get(node["id"])
        if src is None:
            raise ScanError(f"resolve node {node['id']} has no package entry")
        for dep in node.get("deps") or []:
            dst = packages.get(dep["pkg"])
            if dst is None:
                raise ScanError(f"resolve edge to {dep['pkg']} has no package entry")
            if dst["name"] in AGE_FAMILY and src["name"] not in AGE_FAMILY:
                edges.append((src, dst))
    return edges


def is_in_tree_crypto(pkg: dict) -> bool:
    return pkg["name"] == CRYPTO_PACKAGE and pkg.get("source") is None


def check_dependency_boundary(root: Path, locked: bool) -> list[str]:
    violations = []
    for rel in WORKSPACE_MANIFESTS:
        data = cargo_metadata(root / rel, locked)
        edges = age_edges(data)
        if not edges:
            violations.append(
                f"{rel}: no package depends on age (expected {CRYPTO_PACKAGE})"
            )
            continue
        if not any(is_in_tree_crypto(src) for src, _ in edges):
            violations.append(f"{rel}: in-tree {CRYPTO_PACKAGE} has no age dependency")
        for src, dst in edges:
            if not is_in_tree_crypto(src):
                origin = "in-tree" if src.get("source") is None else src["source"]
                violations.append(
                    f"{rel}: {src['name']} {src['version']} ({origin}) depends on {dst['name']}"
                )
    return violations


# --------------------------------------------------------------------------
# Claim 2: seclusor-crypto public surface does not expose age
# --------------------------------------------------------------------------

_RAW_STR = re.compile(r'[bc]?r(#*)"')
_PLAIN_STR = re.compile(r'[bc]?"')
_IDENT = re.compile(r"[^\W\d]\w*")


def tokenize(src: str) -> list[str]:
    """Minimal Rust lexer: identifiers and punctuation, with comments dropped and
    every string/char literal collapsed to a single opaque token."""
    toks: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if src.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            if depth:
                raise ScanError("unterminated block comment")
            continue
        m = _RAW_STR.match(src, i)
        if m:
            end = '"' + m.group(1)
            j = src.find(end, m.end())
            if j < 0:
                raise ScanError("unterminated raw string")
            toks.append("<lit>")
            i = j + len(end)
            continue
        m = _PLAIN_STR.match(src, i)
        if m:
            i = m.end()
            while i < n and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
            if i >= n:
                raise ScanError("unterminated string")
            toks.append("<lit>")
            i += 1
            continue
        if c == "'" or src.startswith("b'", i):
            k = i + (2 if c == "b" else 1)
            if k < n and src[k] == "\\":
                j = src.find("'", k + 2)
                if j < 0:
                    raise ScanError("unterminated char literal")
                toks.append("<lit>")
                i = j + 1
                continue
            if k + 1 < n and src[k + 1] == "'":
                toks.append("<lit>")
                i = k + 2
                continue
            toks.append("'")  # lifetime / label
            i = k
            continue
        if src.startswith("r#", i) and _IDENT.match(src, i + 2):
            m = _IDENT.match(src, i + 2)
            toks.append(m.group(0))  # raw identifier r#age -> age
            i = m.end()
            continue
        m = _IDENT.match(src, i)
        if m:
            toks.append(m.group(0))
            i = m.end()
            continue
        if (
            src.startswith("::", i)
            or src.startswith("->", i)
            or src.startswith("=>", i)
        ):
            toks.append(src[i : i + 2])
            i += 2
            continue
        toks.append(c)
        i += 1
    return toks


# Keywords that can precede a `::`-rooted global path (`dyn ::age::X`); any
# other identifier before `::age` is a parent path segment (`crate::age`).
_NON_SEGMENT_KEYWORDS = frozenset(
    "as const dyn else extern fn for if impl in let match move mut pub ref return "
    "static struct trait type unsafe use where while".split()
)

_OPEN = {"(": ")", "[": "]", "<": ">", "{": "}"}
_CLOSE = {")", "]", ">", "}"}


def item_header(toks: list[str], start: int) -> list[str]:
    """Tokens of the item introduced by the bare `pub` at toks[start-1].

    `use` / `extern crate` run to `;`. `enum` and `trait` items include their
    braced body (variant payloads and trait method signatures are public without
    their own `pub`). Other items run to the first depth-0 `;`, `{`, `,`, or
    closing bracket (end of a field or variant list)."""
    out: list[str] = []
    if start < len(toks) and toks[start] in ("use", "extern"):
        j = start
        while j < len(toks) and toks[j] != ";":
            out.append(toks[j])
            j += 1
        return out
    kind_at = start
    while kind_at < len(toks) and toks[kind_at] in ("unsafe", "auto"):
        kind_at += 1
    with_body = kind_at < len(toks) and toks[kind_at] in ("enum", "trait")
    depth = 0
    j = start
    while j < len(toks):
        t = toks[j]
        if depth == 0 and t == "{" and with_body:
            body_depth = 0
            while j < len(toks):
                out.append(toks[j])
                if toks[j] == "{":
                    body_depth += 1
                elif toks[j] == "}":
                    body_depth -= 1
                    if body_depth == 0:
                        break
                j += 1
            break
        if depth == 0 and t in (";", "{", ","):
            break
        if t in _OPEN:
            depth += 1
        elif t in _CLOSE:
            if depth == 0:
                break
            depth -= 1
        out.append(t)
        j += 1
    return out


def names_age(header: list[str]) -> bool:
    is_use = bool(header) and header[0] in ("use", "extern")
    for k, t in enumerate(header):
        if t != "age":
            continue
        prev = header[k - 1] if k > 0 else ""
        nxt = header[k + 1] if k + 1 < len(header) else ""
        if prev == "::":
            # `::age::X` (global path) counts; `crate::age` / `T::age` do not.
            before = header[k - 2] if k > 1 else ""
            if before == ">" or (
                _IDENT.fullmatch(before) and before not in _NON_SEGMENT_KEYWORDS
            ):
                continue
            return True
        if nxt == "::" or is_use:
            return True
    return False


def scan_public_surface(path: Path) -> list[str]:
    try:
        src = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScanError(f"could not read {path}: {exc}") from exc
    toks = tokenize(src)
    hits = []
    for idx, t in enumerate(toks):
        if t != "pub" or (idx + 1 < len(toks) and toks[idx + 1] == "("):
            continue
        header = item_header(toks, idx + 1)
        if names_age(header):
            hits.append(f"{path}: pub {' '.join(header[:24])}")
    return hits


def check_public_surface(root: Path) -> list[str]:
    src_dir = root / CRYPTO_SRC
    files = sorted(src_dir.rglob("*.rs")) if src_dir.is_dir() else []
    if not files:
        raise ScanError(f"no Rust sources found under {src_dir}")
    violations = []
    for f in files:
        violations.extend(scan_public_surface(f))
    return violations


# --------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=REPO_ROOT)
    ap.add_argument("--scan-source", type=Path)
    ap.add_argument("--unlocked", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.scan_source is not None:
            violations = scan_public_surface(args.scan_source)
        else:
            root = args.root.resolve()
            violations = check_dependency_boundary(root, locked=not args.unlocked)
            violations += check_public_surface(root)
    except ScanError as exc:
        print(f"[!!] age boundary check could not run: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # unexpected input shape: never a pass, never a violation
        print(
            f"[!!] age boundary check could not run: unexpected {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2
    if violations:
        print("[!!] age crate boundary violated:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print(
        "[ok] age is used only inside seclusor-crypto and not exposed by its public API"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
