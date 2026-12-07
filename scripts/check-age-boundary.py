#!/usr/bin/env python3
"""age crate boundary guard: only seclusor-crypto may depend on the age crate.

In every Cargo workspace this repository builds (the root workspace and the
TypeScript native addon), the resolved dependency graph from
`cargo metadata --all-features` must have exactly one package with a direct
edge to an age-family package: seclusor-crypto at its canonical manifest path
(crates/seclusor-crypto/Cargo.toml). Edges are matched by resolved package
identity, so renamed dependencies (`package = "age"`), workspace inheritance,
target-specific tables, optional (feature-gated) dependencies, and dev/build
dependencies are all seen, as is a crate that would pull age in indirectly.
rustc rejects `age::` paths in a crate without an age dependency, so this also
bounds source references outside seclusor-crypto.

Scope: this proves the dependency boundary only. It does not prove that
seclusor-crypto's public API never exposes an age type; that is kept by the
crate's design (age access is `pub(crate)`) and by review.

The metadata is validated before it is evaluated: every package and resolve
node must carry well-typed, non-empty values for the fields the check reads,
and the resolve graph must cover every package and workspace member, so a
truncated or reshaped document cannot read as a pass. Internal consistency
of cargo's own output (for example, declared dependencies against resolved
edges) is trusted, not re-derived.

Options:
  --root DIR    repository root to check (default: this repository)
  --unlocked    resolve offline from the local cache and let cargo update the
                lockfile (negative controls in a scratch copy only; the default
                run is --locked)

Exit 0 when the boundary holds, 1 on a violation, 2 if the check could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_MANIFESTS = ("Cargo.toml", "bindings/typescript/native/Cargo.toml")
CRYPTO_PACKAGE = "seclusor-crypto"
CRYPTO_MANIFEST = "crates/seclusor-crypto/Cargo.toml"
AGE_FAMILY = frozenset({"age", "age-core", "age-plugin"})


class ScanError(Exception):
    """The check could not run to completion (exit 2)."""


def cargo_metadata(manifest: Path, locked: bool) -> dict:
    if not manifest.is_file():
        raise ScanError(f"workspace manifest not found: {manifest}")
    cmd = [
        os.environ.get("CARGO", "cargo"),
        "metadata",
        "--format-version",
        "1",
        "--all-features",
        "--manifest-path",
        str(manifest),
        "--locked" if locked else "--offline",
    ]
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
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScanError(
            f"cargo metadata output for {manifest} is not JSON: {exc}"
        ) from exc


def _require(cond: bool, what: str) -> None:
    if not cond:
        raise ScanError(f"cargo metadata is incomplete or reshaped: {what}")


def validated_graph(data: object) -> tuple[dict[str, dict], dict[str, list[str]]]:
    """Return (packages by id, dependency package ids by node id), refusing any
    document that lacks a field the boundary decision depends on."""
    _require(isinstance(data, dict), "top level is not an object")
    packages_raw = data.get("packages")
    resolve = data.get("resolve")
    _require(
        isinstance(packages_raw, list) and packages_raw, "packages missing or empty"
    )
    _require(isinstance(resolve, dict), "resolve graph missing")
    nodes = resolve.get("nodes")
    _require(isinstance(nodes, list) and nodes, "resolve.nodes missing or empty")

    packages: dict[str, dict] = {}
    for pkg in packages_raw:
        _require(isinstance(pkg, dict), "package entry is not an object")
        for key in ("id", "name", "version", "manifest_path"):
            value = pkg.get(key)
            _require(isinstance(value, str) and value, f"package field {key!r}")
        source = pkg.get("source", ...)
        _require(
            source is None or (isinstance(source, str) and source),
            f"package {pkg['id']} 'source' is not null or a non-empty string",
        )
        _require(pkg["id"] not in packages, f"duplicate package {pkg['id']}")
        packages[pkg["id"]] = pkg

    edges: dict[str, list[str]] = {}
    for node in nodes:
        _require(isinstance(node, dict), "resolve node is not an object")
        node_id = node.get("id")
        _require(isinstance(node_id, str), "resolve node id")
        _require(node_id in packages, f"resolve node {node_id} has no package entry")
        _require(node_id not in edges, f"duplicate resolve node {node_id}")
        deps = node.get("deps")
        _require(isinstance(deps, list), f"resolve node {node_id} has no deps list")
        targets = []
        for dep in deps:
            _require(
                isinstance(dep, dict) and isinstance(dep.get("pkg"), str),
                f"resolve edge from {node_id}",
            )
            _require(
                dep["pkg"] in packages,
                f"resolve edge to {dep['pkg']} has no package entry",
            )
            targets.append(dep["pkg"])
        edges[node_id] = targets
    _require(set(edges) == set(packages), "resolve graph does not cover every package")
    members = data.get("workspace_members")
    _require(
        isinstance(members, list)
        and members
        and all(isinstance(m, str) and m in edges for m in members),
        "workspace_members missing, empty, or not all in the resolve graph",
    )
    return packages, edges


def check_workspace(rel: str, data: object, crypto_manifest: Path) -> list[str]:
    packages, edges = validated_graph(data)

    def is_canonical_crypto(pkg: dict) -> bool:
        return (
            pkg["name"] == CRYPTO_PACKAGE
            and pkg["source"] is None
            and Path(pkg["manifest_path"]).resolve() == crypto_manifest
        )

    violations = []
    crypto_has_age = False
    for src_id, targets in edges.items():
        src = packages[src_id]
        if src["name"] in AGE_FAMILY and src["source"] is not None:
            continue  # the registry age crates' own internal edges
        for dst_id in targets:
            dst = packages[dst_id]
            if dst["name"] not in AGE_FAMILY:
                continue
            if is_canonical_crypto(src):
                crypto_has_age = True
                continue
            origin = src["source"] or src["manifest_path"]
            violations.append(
                f"{rel}: {src['name']} {src['version']} ({origin}) depends on {dst['name']}"
            )
    if not crypto_has_age:
        violations.append(
            f"{rel}: {CRYPTO_PACKAGE} at {CRYPTO_MANIFEST} has no age dependency"
        )
    return violations


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=REPO_ROOT)
    ap.add_argument("--unlocked", action="store_true")
    args = ap.parse_args(argv)
    try:
        root = args.root.resolve()
        crypto_manifest = (root / CRYPTO_MANIFEST).resolve()
        if not crypto_manifest.is_file():
            raise ScanError(f"{CRYPTO_MANIFEST} not found under {root}")
        violations = []
        for rel in WORKSPACE_MANIFESTS:
            data = cargo_metadata(root / rel, locked=not args.unlocked)
            violations += check_workspace(rel, data, crypto_manifest)
    except ScanError as exc:
        print(f"[!!] age boundary check could not run: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # unexpected input: never a pass, never a violation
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
    print("[ok] only seclusor-crypto depends on age")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
