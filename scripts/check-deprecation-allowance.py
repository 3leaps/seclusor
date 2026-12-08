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

The compiler is pinned too: `build.rustc` is set to the toolchain's own rustc
(from `rustc --print sysroot`), and the unstable-feature switches are removed
from the environment.

Textual rules cover what the host does not compile (for example another
platform's `cfg`) and what could change the compiler or its flags:
- the identifier `x25519` may appear only in classic.rs, in any text file under
  crates/ or bindings/ (comments included; lockfiles excepted);
- `include!` takes a literal path inside crates/ or bindings/, or
  `concat!(env!("OUT_DIR"), ...)`;
- no Cargo.toml may contain `rustflags` or `cargo-features`;
- no cargo configuration file may exist inside the repository, and
  rust-toolchain files may not name a toolchain `path`;
- every package manifest in the repository must be compiled by the check.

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
INCLUDE_MACRO = re.compile(r"(?<![A-Za-z0-9_])include\s*!\s*[(\[{]")
INCLUDE_LITERAL = re.compile(r'\s*"([^"\\]+)"')
INCLUDE_OUT_DIR = re.compile(r'\s*concat\s*!\s*\(\s*env\s*!\s*\(\s*"OUT_DIR"\s*\)')
TOOLCHAIN_PATH = re.compile(r"^\s*path\s*=", re.M)
TOOLCHAIN_FILES = ("rust-toolchain", "rust-toolchain.toml")
CARGO_CONFIG_FILES = ("config", "config.toml")
# Directories outside the scan: build output, dependencies, VCS and local state.
ROOT_SKIP_DIRS = SKIP_DIRS | {".plans"}
# Environment that could change which compiler runs, which flags it gets, or
# whether unstable features are enabled.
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
    "RUSTC_BOOTSTRAP",
    "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS",
)
SCRUBBED_ENV_PREFIXES = ("CARGO_UNSTABLE_",)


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


def read_text_or_none(path):
    """File contents as text, or None for a binary or non-UTF-8 file.

    rustc only includes UTF-8 source, so such a file cannot carry code.
    """
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as err:
        raise CannotRun(f"cannot read {path}: {err}") from err
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def walk_all(root, skip=SKIP_DIRS):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for name in filenames:
            yield os.path.join(dirpath, name)


def include_violations(path, text, root):
    rel = os.path.relpath(path, root)
    allowed = [os.path.realpath(os.path.join(root, top)) for top in SOURCE_ROOTS]
    found = []
    for match in INCLUDE_MACRO.finditer(text):
        rest = text[match.end() :]
        where = f"{rel}:{line_of(text, match.start())}"
        if INCLUDE_OUT_DIR.match(rest):
            continue
        literal = INCLUDE_LITERAL.match(rest)
        if not literal:
            found.append(f"{where}: include! with a computed path")
            continue
        target = os.path.realpath(os.path.join(os.path.dirname(path), literal.group(1)))
        if not any(target.startswith(base + os.sep) for base in allowed):
            found.append(f"{where}: include! of a file outside crates/ and bindings/")
    return found


def textual_violations(root, permitted):
    violations = []
    for top in SOURCE_ROOTS:
        base = os.path.join(root, top)
        if not os.path.isdir(base):
            continue
        for path in walk_all(base):
            if (
                os.path.realpath(path) == permitted
                or os.path.basename(path) == "Cargo.lock"
            ):
                continue
            text = read_text_or_none(path)
            if text is None:
                continue
            rel = os.path.relpath(path, root)
            for match in CLASSIC_TOKEN.finditer(text):
                violations.append(
                    f"{rel}:{line_of(text, match.start())}: classic key API "
                    "identifier outside classic.rs"
                )
            if path.endswith(".rs"):
                violations.extend(include_violations(path, text, root))

    for path in walk_all(root, ROOT_SKIP_DIRS):
        parent = os.path.basename(os.path.dirname(path))
        if parent == ".cargo" and os.path.basename(path) in CARGO_CONFIG_FILES:
            violations.append(
                f"{os.path.relpath(path, root)}: cargo configuration in the repository"
            )
    for name in TOOLCHAIN_FILES:
        path = os.path.join(root, name)
        if os.path.isfile(path) and TOOLCHAIN_PATH.search(read(path)):
            violations.append(f"{name}: toolchain `path` in a rust-toolchain file")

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


def package_manifests(root):
    """Every Cargo.toml in the repository that declares a package."""
    found = []
    for path in walk_all(root, ROOT_SKIP_DIRS):
        if os.path.basename(path) != "Cargo.toml":
            continue
        if re.search(r"^\s*\[package\]", read(path), re.M):
            found.append(os.path.realpath(path))
    return found


def compiler_env():
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in SCRUBBED_ENV
        and not key.startswith(SCRUBBED_ENV_PREFIXES)
        and not (key.startswith("CARGO_TARGET_") and key.endswith("_RUSTFLAGS"))
        and not (key.startswith("CARGO_PROFILE_") and key.endswith("_RUSTFLAGS"))
    }
    env["CARGO_ENCODED_RUSTFLAGS"] = "--force-warn\x1fdeprecated"
    env["RUSTC_WRAPPER"] = ""
    env["RUSTC_WORKSPACE_WRAPPER"] = ""
    return env


def toolchain_rustc(root):
    """Absolute path of the toolchain's rustc, resolved without config or env."""
    proc = subprocess.run(
        ["rustc", "--print", "sysroot"],
        cwd=root,
        env=compiler_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise CannotRun(f"rustc --print sysroot failed: {proc.stderr.strip()}")
    exe = "rustc.exe" if os.name == "nt" else "rustc"
    path = os.path.join(proc.stdout.strip(), "bin", exe)
    if not os.path.isfile(path):
        raise CannotRun(f"toolchain rustc not found at {path}")
    return path


def compiler_findings(root, manifest, target_dir, permitted, rustc):
    """Return (violations, permitted diagnostic count, compiled manifests)."""
    manifest_path = os.path.join(root, manifest)
    if not os.path.isfile(manifest_path):
        raise CannotRun(f"missing {manifest}")
    workspace_dir = os.path.dirname(manifest_path)
    cmd = [
        "cargo",
        "--config",
        f"build.rustc={json.dumps(rustc)}",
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
    compiled = set()
    for line in proc.stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not str(message.get("package_id", "")).startswith("path+file://"):
            continue
        if message.get("reason") == "compiler-artifact":
            compiled.add(os.path.realpath(message.get("manifest_path", "")))
            continue
        if message.get("reason") != "compiler-message":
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
    return violations, permitted_hits, compiled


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
        rustc = toolchain_rustc(root)
        compiled = set()
        for manifest in manifests:
            found, permitted_hits, built = compiler_findings(
                root, manifest, target_dir, permitted, rustc
            )
            violations.extend(found)
            compiled |= built
            if permitted_hits == 0:
                raise CannotRun(
                    f"no deprecated diagnostics from {PERMITTED_FILE} for {manifest}; "
                    "--force-warn did not take effect"
                )
        skipped = [
            os.path.realpath(os.path.dirname(os.path.join(root, m)))
            for m in MANIFESTS
            if m not in manifests
        ]
        for path in package_manifests(root):
            if path in compiled:
                continue
            if any(path.startswith(base + os.sep) for base in skipped):
                continue
            violations.append(
                f"{os.path.relpath(path, root)}: package is not compiled by the check"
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
