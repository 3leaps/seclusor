#!/usr/bin/env python3
"""Keep use of deprecated APIs confined to one module.

The age crate deprecates its classic X25519 types. seclusor keeps classic keys
supported and uses those types only in `crates/seclusor-crypto/src/classic.rs`.

The check asks the compiler rather than reading lint attributes: it runs
`cargo check` with `--force-warn deprecated`, which no `allow`, `expect`,
`[lints]` entry or command-line `-A` can silence, and refuses any `deprecated`
diagnostic in seclusor's own packages whose primary span is outside
classic.rs. Rust flags are pinned through `CARGO_ENCODED_RUSTFLAGS`, which
takes precedence over every config and environment source, and rustc wrappers
are disabled. A run that reports nothing from classic.rs did not take effect
and cannot pass.

Two textual rules cover code the host does not compile (for example another
platform's `cfg`) and flags that could change lint levels per package:
- the identifier `x25519` may appear only in classic.rs (any `.rs` file under
  crates/ or bindings/, comments included);
- no Cargo.toml may contain `rustflags` or `cargo-features`.

Exit 0 when confined, 1 on a violation, 2 when the check cannot run.
"""

import argparse
import json
import os
import re
import subprocess
import sys

PERMITTED_FILE = os.path.join("crates", "seclusor-crypto", "src", "classic.rs")
MANIFESTS = (
    "Cargo.toml",
    os.path.join("bindings", "typescript", "native", "Cargo.toml"),
)
SKIP_DIRS = {"target", "node_modules", ".git"}
SOURCE_ROOTS = ("crates", "bindings")
CLASSIC_TOKEN = re.compile(r"(?<![A-Za-z0-9_])x25519(?![A-Za-z0-9_])")
MANIFEST_TOKEN = re.compile(r"rustflags|cargo-features")
# Environment that could change which compiler runs or which flags it gets.
SCRUBBED_ENV = (
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTC",
    "CARGO_BUILD_RUSTC",
    "RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
)


class CannotRun(Exception):
    pass


def walk(root, top, suffixes=None, names=None):
    base = os.path.join(root, top)
    if not os.path.isdir(base):
        return
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if (suffixes and name.endswith(suffixes)) or (names and name in names):
                yield os.path.join(dirpath, name)


def read(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as err:
        raise CannotRun(f"cannot read {path}: {err}") from err


def line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def textual_violations(root, permitted):
    violations = []
    for top in SOURCE_ROOTS:
        for path in walk(root, top, suffixes=(".rs",)):
            if os.path.realpath(path) == permitted:
                continue
            text = read(path)
            for match in CLASSIC_TOKEN.finditer(text):
                rel = os.path.relpath(path, root)
                violations.append(
                    f"{rel}:{line_of(text, match.start())}: classic key API "
                    "identifier outside classic.rs"
                )
    manifests = [os.path.join(root, "Cargo.toml")]
    for top in SOURCE_ROOTS:
        manifests.extend(walk(root, top, names={"Cargo.toml"}))
    for path in manifests:
        if not os.path.isfile(path):
            continue
        text = read(path)
        for match in MANIFEST_TOKEN.finditer(text):
            rel = os.path.relpath(path, root)
            violations.append(
                f"{rel}:{line_of(text, match.start())}: `{match.group(0)}` in a manifest"
            )
    return violations


def compiler_env():
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in SCRUBBED_ENV
        and not (key.startswith("CARGO_TARGET_") and key.endswith("_RUSTFLAGS"))
    }
    env["CARGO_ENCODED_RUSTFLAGS"] = "--force-warn\x1fdeprecated"
    env["RUSTC_WRAPPER"] = ""
    env["RUSTC_WORKSPACE_WRAPPER"] = ""
    return env


def compiler_findings(root, manifest, target_dir, permitted):
    """Return (violations, count of permitted diagnostics) for one manifest."""
    manifest_path = os.path.join(root, manifest)
    if not os.path.isfile(manifest_path):
        raise CannotRun(f"missing {manifest}")
    workspace_dir = os.path.dirname(manifest_path)
    cmd = [
        "cargo",
        "--config",
        'build.rustc-wrapper=""',
        "--config",
        'build.rustc-workspace-wrapper=""',
        "check",
        "--manifest-path",
        manifest_path,
        "--workspace",
        "--all-targets",
        "--all-features",
        "--locked",
        "--message-format=json",
        "--target-dir",
        target_dir,
    ]
    proc = subprocess.run(
        cmd,
        cwd=workspace_dir,
        env=compiler_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        tail = "\n".join(proc.stderr.strip().splitlines()[-15:])
        raise CannotRun(f"cargo check failed for {manifest}:\n{tail}")

    violations = []
    permitted_hits = 0
    for line in proc.stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get("reason") != "compiler-message":
            continue
        if not str(message.get("package_id", "")).startswith("path+file://"):
            continue
        diagnostic = message.get("message") or {}
        if (diagnostic.get("code") or {}).get("code") != "deprecated":
            continue
        spans = [s for s in diagnostic.get("spans", []) if s.get("is_primary")]
        if not spans:
            violations.append(f"{manifest}: deprecated use without a source location")
            continue
        for span in spans:
            name = span.get("file_name", "")
            path = name if os.path.isabs(name) else os.path.join(workspace_dir, name)
            if os.path.realpath(path) == permitted:
                permitted_hits += 1
                continue
            shown = os.path.relpath(os.path.realpath(path), root)
            text = diagnostic.get("message", "").splitlines()[0]
            violations.append(f"{shown}:{span.get('line_start')}: {text}")
    return violations, permitted_hits


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=os.getcwd())
    parser.add_argument(
        "--target-dir",
        help="cargo target directory (default: <root>/target/deprecation-check)",
    )
    parser.add_argument(
        "--skip-typescript",
        action="store_true",
        help="check only the root workspace (negative controls)",
    )
    args = parser.parse_args()
    root = os.path.realpath(args.root)
    target_dir = args.target_dir or os.path.join(root, "target", "deprecation-check")
    permitted = os.path.realpath(os.path.join(root, PERMITTED_FILE))

    violations = []
    try:
        if not os.path.isfile(permitted):
            raise CannotRun(f"missing {PERMITTED_FILE}")
        violations = textual_violations(root, permitted)
        manifests = MANIFESTS[:1] if args.skip_typescript else MANIFESTS
        for manifest in manifests:
            found, permitted_hits = compiler_findings(
                root, manifest, target_dir, permitted
            )
            violations.extend(found)
            if permitted_hits == 0:
                raise CannotRun(
                    f"no deprecated diagnostics from {PERMITTED_FILE} for {manifest}; "
                    "--force-warn did not take effect"
                )
    except CannotRun as err:
        print(f"[check-deprecation-allowance] cannot run: {err}", file=sys.stderr)
        if not violations:
            return 2
        # A violation already found decides the result.

    if violations:
        for violation in sorted(set(violations)):
            print(f"[check-deprecation-allowance] {violation}", file=sys.stderr)
        print(
            "[check-deprecation-allowance] deprecated APIs may be used only in "
            f"{PERMITTED_FILE}",
            file=sys.stderr,
        )
        return 1
    print("[check-deprecation-allowance] deprecated API use is confined to classic.rs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
