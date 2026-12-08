#!/usr/bin/env python3
"""Keep the deprecation allowance confined to one module.

The age crate deprecates its classic X25519 types. seclusor keeps classic keys
supported, and allows that deprecation in exactly one place:
`crates/seclusor-crypto/src/classic.rs`, with a single `#![allow(deprecated)]`.

This check refuses any other lint allowance that would hide a deprecation:
- `allow`/`expect` naming `deprecated` or `warnings` in any Rust source
  (attributes, `cfg_attr`, crate-level), outside the one permitted line;
- a `[lints]` entry for `deprecated` or `warnings` in any Cargo.toml;
- any mention of `deprecated` or `--cap-lints`, or `-A`/`--allow` with
  `warnings`, in Cargo config files, the Makefile or CI workflows (rustflags).

Exit 0 when confined, 1 on a violation, 2 when the check cannot run.
"""

import argparse
import os
import re
import sys

PERMITTED_FILE = os.path.join("crates", "seclusor-crypto", "src", "classic.rs")
PERMITTED_LINE = "#![allow(deprecated)]"
SKIP_DIRS = {"target", "node_modules", ".git"}
SOURCE_ROOTS = ("crates", "bindings")

# allow(...)/expect(...) whose argument list names deprecated or warnings.
# Attribute argument lists may span lines, so match across newlines.
LINT_ATTR = re.compile(
    r"\b(?:allow|expect)\s*\(([^()]*)\)",
    re.S,
)
LINT_NAMES = re.compile(r"(?<![\w:])(?:deprecated|warnings)(?![\w])")
CARGO_LINT_KEY = re.compile(r"^\s*(?:deprecated|warnings)\s*=", re.M)
# Cargo config rustflags may split a flag across array items ("-A", "deprecated"),
# so any mention of the lint name is refused there.
CONFIG_FLAG = re.compile(
    r"(?<![\w-])deprecated(?![\w-])|--cap-lints|(?:-A|--allow)[\"',=\s]*warnings\b"
)
# In the Makefile and workflows, only rustflags-shaped allowances are refused.
BUILD_FLAG = re.compile(
    r"(?:-A|--allow)[\"',=\s]*(?:deprecated|warnings)\b|--cap-lints"
)


def walk(root, top, suffixes=None, names=None):
    base = os.path.join(root, top)
    if not os.path.isdir(base):
        return
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if (suffixes and name.endswith(suffixes)) or (names and name in names):
                yield os.path.join(dirpath, name)


def strip_comments(text):
    # Remove // line comments and /* */ block comments so prose cannot match.
    text = re.sub(
        r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S
    )
    return re.sub(r"//[^\n]*", "", text)


def check(root):
    violations = []
    permitted_seen = 0
    if not os.path.isfile(os.path.join(root, "Cargo.toml")):
        raise FileNotFoundError(f"no Cargo.toml at {root}")
    permitted_path = os.path.join(root, PERMITTED_FILE)
    if not os.path.isfile(permitted_path):
        raise FileNotFoundError(f"missing {PERMITTED_FILE}")

    for top in SOURCE_ROOTS:
        for path in walk(root, top, suffixes=(".rs",)):
            rel = os.path.relpath(path, root)
            with open(path, encoding="utf-8") as fh:
                text = strip_comments(fh.read())
            for m in LINT_ATTR.finditer(text):
                if not LINT_NAMES.search(m.group(1)):
                    continue
                line_no = text.count("\n", 0, m.start()) + 1
                line = text.splitlines()[line_no - 1].strip()
                if rel == PERMITTED_FILE and line == PERMITTED_LINE:
                    permitted_seen += 1
                    continue
                violations.append(
                    f"{rel}:{line_no}: lint allowance hides deprecations: {line}"
                )

    manifests = [os.path.join(root, "Cargo.toml")]
    for top in SOURCE_ROOTS:
        manifests.extend(walk(root, top, names={"Cargo.toml"}))
    for path in manifests:
        rel = os.path.relpath(path, root)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        in_lints = False
        for line_no, line in enumerate(text.splitlines(), 1):
            stripped = line.split("#", 1)[0].strip()
            if stripped.startswith("["):
                in_lints = "lints" in stripped
                continue
            if in_lints and CARGO_LINT_KEY.match(stripped):
                violations.append(
                    f"{rel}:{line_no}: [lints] entry hides deprecations: {stripped}"
                )

    configs = []
    for top in ("", *SOURCE_ROOTS):
        for path in walk(root, top or ".", names={"config.toml", "config"}):
            if os.sep + ".cargo" + os.sep in path:
                configs.append(path)
    for path in sorted(set(configs)):
        rel = os.path.relpath(path, root)
        with open(path, encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, 1):
                if CONFIG_FLAG.search(line.split("#", 1)[0]):
                    violations.append(
                        f"{rel}:{line_no}: rustflags hide deprecations: {line.strip()}"
                    )

    build_files = [os.path.join(root, "Makefile")]
    build_files.extend(
        walk(root, os.path.join(".github", "workflows"), suffixes=(".yml", ".yaml"))
    )
    for path in build_files:
        if not os.path.isfile(path):
            continue
        rel = os.path.relpath(path, root)
        with open(path, encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, 1):
                if BUILD_FLAG.search(line.split("#", 1)[0]):
                    violations.append(
                        f"{rel}:{line_no}: build flags hide deprecations: {line.strip()}"
                    )

    if permitted_seen != 1:
        violations.append(
            f"{PERMITTED_FILE}: expected exactly one `{PERMITTED_LINE}`, found {permitted_seen}"
        )
    return violations


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=os.path.join(os.path.dirname(__file__), ".."))
    args = parser.parse_args()
    try:
        violations = check(os.path.abspath(args.root))
    except Exception as exc:  # noqa: BLE001 - any failure to run is exit 2
        print(
            f"[error] deprecation allowance check could not run: {exc}", file=sys.stderr
        )
        return 2
    if violations:
        for v in violations:
            print(f"[violation] {v}", file=sys.stderr)
        return 1
    print(f"[ok] deprecation allowance confined to {PERMITTED_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
