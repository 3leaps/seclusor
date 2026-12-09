#!/usr/bin/env python3
"""Keep use of deprecated APIs confined to one module.

The age crate deprecates its classic X25519 types. seclusor keeps classic keys
supported and uses those types only in `crates/seclusor-crypto/src/classic.rs`.

The check asks the compiler rather than reading lint attributes: it runs
`cargo check` with `--force-warn deprecated`, which no `allow`, `expect`,
`[lints]` entry or command-line `-A` can silence, and refuses any `deprecated`
diagnostic in seclusor's own packages whose primary span is outside
classic.rs. It checks each workspace once on the host without `--target`, so
build scripts and proc-macro crates get the pinned flags too, and once for each
other target in CHECK_TARGETS (one per supported operating system), so
platform-specific code is compiled too; a host pass whose output lands under a
target triple (a configured `build.target`) cannot pass. Every path package in
the resolved graph is cleaned before each pass, so cached output is never
reused. Rust flags
are pinned through `CARGO_ENCODED_RUSTFLAGS`, which takes precedence over every
config and environment source; rustc wrappers are disabled; `build.rustc` is
the toolchain's own rustc (from `rustc --print sysroot`); and the
unstable-feature switches are removed from the environment. A run in which
classic.rs reports nothing did not take effect and cannot pass.

Textual and structural rules cover configurations the check does not compile
(other architectures, release-only or feature-negated code) and inputs that
could change the compiler or its flags. They read the files a commit can carry
(tracked and untracked, not ignored):
- the identifier `x25519` may appear only in classic.rs, in any UTF-8 file under
  crates/ or bindings/ and in every source file the compiler read, except
  build output in the target directory (comments included; the two Cargo.lock
  files excepted);
- no Cargo.toml may set `rustflags` or `cargo-features`, at any level;
- no cargo configuration file may exist inside the repository;
- a rust-toolchain file may set only `channel`, `components`, `targets` and
  `profile`;
- every package manifest in the repository must be compiled by the check;
- the repository holds no symbolic links and no file name with a control
  character.

Exit 0 when confined, 1 on a violation, 2 when the check cannot run.
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import tomllib

PERMITTED_FILE = os.path.join("crates", "seclusor-crypto", "src", "classic.rs")
MANIFESTS = (
    "Cargo.toml",
    os.path.join("bindings", "typescript", "native", "Cargo.toml"),
)
LOCKFILES = tuple(os.path.join(os.path.dirname(m), "Cargo.lock") for m in MANIFESTS)
# One target per supported operating system.
CHECK_TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
)
SOURCE_ROOTS = ("crates", "bindings")
CONTROL_CHAR = re.compile(r"[\x00-\x1f\x7f]")
CLASSIC_TOKEN = re.compile(r"(?<![A-Za-z0-9_])x25519(?![A-Za-z0-9_])")
MANIFEST_KEYS = ("rustflags", "cargo-features")
TOOLCHAIN_NAMES = ("rust-toolchain", "rust-toolchain.toml")
TOOLCHAIN_KEYS = {"channel", "components", "targets", "profile"}
BARE_CHANNEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
CARGO_CONFIG_NAMES = ("config", "config.toml")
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
    "CARGO_BUILD_TARGET",
    "RUSTC_BOOTSTRAP",
    "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS",
)
SCRUBBED_ENV_PREFIXES = ("CARGO_UNSTABLE_",)


class CannotRun(Exception):
    pass


def line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def read_bytes(path):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as err:
        raise CannotRun(f"cannot read {path}: {err}") from err


def within(path, base):
    return path == base or path.startswith(base + os.sep)


def repository_files(root, target_dir):
    """The files a commit can carry: (real paths of regular files, symbolic links).

    In a git work tree: tracked files plus untracked files that are not
    ignored. Elsewhere (a scratch copy without .git): every file except VCS
    data and the check's own build output. Symbolic links are returned
    separately (as paths relative to the root) and are not followed.
    """
    proc = subprocess.run(
        ["git", "-C", root, "rev-parse", "--show-toplevel"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and os.path.realpath(proc.stdout.strip()) == root:
        listed = subprocess.run(
            [
                "git",
                "-C",
                root,
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if listed.returncode != 0:
            raise CannotRun(
                f"git ls-files failed: {listed.stderr.decode(errors='replace')}"
            )
        names = [
            n for n in listed.stdout.decode("utf-8", "surrogateescape").split("\0") if n
        ]
        links = sorted(n for n in names if os.path.islink(os.path.join(root, n)))
        paths = (os.path.join(root, n) for n in names if n not in links)
        return sorted({os.path.realpath(p) for p in paths if os.path.isfile(p)}), links
    if os.path.lexists(os.path.join(root, ".git")):
        detail = proc.stderr.strip() or f"work tree is {proc.stdout.strip()}"
        raise CannotRun(f"git does not accept {root} as a work tree: {detail}")
    found = set()
    links = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            if os.path.islink(os.path.join(dirpath, name)):
                links.append(os.path.relpath(os.path.join(dirpath, name), root))
        dirnames[:] = [
            d
            for d in dirnames
            if d != ".git"
            and not os.path.islink(os.path.join(dirpath, d))
            and not within(os.path.realpath(os.path.join(dirpath, d)), target_dir)
        ]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if not os.path.islink(path):
                found.add(os.path.realpath(path))
    return sorted(found), sorted(links)


def parse_toml(path, root, violations):
    rel = os.path.relpath(path, root)
    try:
        return tomllib.loads(read_bytes(path).decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        violations.append(f"{rel}: does not parse as TOML ({err})")
        return None


def keys_named(value, names, trail=()):
    """Dotted paths of every key in `names`, at any depth of a TOML document."""
    if isinstance(value, dict):
        for key, child in value.items():
            here = trail + (key,)
            if key in names:
                yield ".".join(here)
            yield from keys_named(child, names, here)
    elif isinstance(value, list):
        for child in value:
            yield from keys_named(child, names, trail)


def toolchain_violations(path, root):
    rel = os.path.relpath(path, root)
    data = read_bytes(path)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [f"{rel}: rust-toolchain file is not UTF-8"]
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        parsed = None
    if parsed is None:
        # The legacy one-line form names a channel.
        if os.path.basename(
            path
        ).lower() == "rust-toolchain" and BARE_CHANNEL.fullmatch(text.strip()):
            return []
        return [f"{rel}: rust-toolchain file is neither TOML nor a bare channel name"]
    toolchain = parsed.get("toolchain")
    if set(parsed) != {"toolchain"} or not isinstance(toolchain, dict):
        return [f"{rel}: rust-toolchain file must contain only a [toolchain] table"]
    extra = sorted(set(toolchain) - TOOLCHAIN_KEYS)
    if extra:
        return [f"{rel}: rust-toolchain key(s) {', '.join(extra)} not permitted"]
    if not isinstance(toolchain.get("channel", ""), str):
        return [f"{rel}: rust-toolchain channel must be a string"]
    return []


def structural_violations(root, files):
    """Rules on manifests, cargo configuration and toolchain files.

    Returns (violations, real paths of manifests that declare a package).
    """
    violations = []
    packages = []
    for path in files:
        rel = os.path.relpath(path, root)
        name = os.path.basename(path).lower()
        parent = os.path.basename(os.path.dirname(path)).lower()
        if parent == ".cargo" and name in CARGO_CONFIG_NAMES:
            violations.append(f"{rel}: cargo configuration in the repository")
        if name in TOOLCHAIN_NAMES:
            violations.extend(toolchain_violations(path, root))
        if name == "cargo.toml":
            data = parse_toml(path, root, violations)
            if data is None:
                continue
            for key in keys_named(data, MANIFEST_KEYS):
                violations.append(f"{rel}: `{key}` in a manifest")
            if "package" in data:
                packages.append(path)
    return violations, packages


def token_violations(root, files, compiler_sources, permitted):
    exempt = {permitted} | {os.path.realpath(os.path.join(root, f)) for f in LOCKFILES}
    roots = [os.path.realpath(os.path.join(root, top)) for top in SOURCE_ROOTS]
    scanned = {p for p in files if any(within(p, base) for base in roots)}
    scanned |= set(compiler_sources)
    violations = []
    for path in sorted(scanned - exempt):
        try:
            # rustc reads only UTF-8 source.
            text = read_bytes(path).decode("utf-8")
        except UnicodeDecodeError:
            continue
        rel = os.path.relpath(path, root)
        for match in CLASSIC_TOKEN.finditer(text):
            violations.append(
                f"{rel}:{line_of(text, match.start())}: classic key API identifier "
                "outside classic.rs"
            )
    return violations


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


def run_rustc(root, rustc, *args):
    proc = subprocess.run(
        [rustc, *args],
        cwd=root,
        env=compiler_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise CannotRun(f"{rustc} {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def toolchain_rustc(root):
    """Absolute path of the toolchain's rustc, resolved without config or env."""
    sysroot = run_rustc(root, "rustc", "--print", "sysroot")
    exe = "rustc.exe" if os.name == "nt" else "rustc"
    path = os.path.join(sysroot, "bin", exe)
    if not os.path.isfile(path):
        raise CannotRun(f"toolchain rustc not found at {path}")
    return path


def ensure_targets_installed(root, rustc, targets):
    missing = [
        t
        for t in targets
        if not os.path.isdir(
            run_rustc(root, rustc, "--print", "target-libdir", "--target", t)
        )
    ]
    if missing:
        raise CannotRun(
            f"standard library missing for {', '.join(missing)}; "
            f"install with: rustup target add {' '.join(missing)}"
        )


def dep_info_files(artifact):
    """Dep-info files written next to a compiler artifact."""
    found = []
    for name in artifact.get("filenames") or []:
        directory, base = os.path.split(name)
        if base.startswith("build-script-build"):
            found.extend(glob.glob(os.path.join(directory, "build_script_build-*.d")))
            continue
        stem = os.path.splitext(base)[0]
        candidates = [stem]
        if stem.startswith("lib"):
            candidates.append(stem[3:])
        found.extend(
            os.path.join(directory, c + ".d")
            for c in candidates
            if os.path.isfile(os.path.join(directory, c + ".d"))
        )
    return found


def dep_info_sources(path, workspace_dir):
    """Source files listed in a rustc dep-info file."""
    sources = set()
    # Records end at "\n" only; other line separators can occur in file names.
    for line in read_bytes(path).decode("utf-8", "surrogateescape").split("\n"):
        # Each input appears on its own `path:` line. rustc's comments start
        # with "# "; a space in a path is escaped, so no path line does.
        if not line.endswith(":") or line.startswith("# "):
            continue
        name = line[:-1].replace("\\ ", " ")
        full = name if os.path.isabs(name) else os.path.join(workspace_dir, name)
        sources.add(os.path.realpath(full))
    return sources


def cargo(rustc, *args):
    """cargo with the compiler pinned and rustc wrappers disabled."""
    return [
        "cargo",
        "--config",
        f"build.rustc={json.dumps(rustc)}",
        "--config",
        'build.rustc-wrapper=""',
        "--config",
        'build.rustc-workspace-wrapper=""',
        *args,
    ]


def run_cargo(cmd, cwd, what):
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=compiler_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        tail = "\n".join(proc.stderr.strip().splitlines()[-15:])
        raise CannotRun(f"{what} failed:\n{tail}")
    return proc.stdout


def local_packages(manifest_path, rustc):
    """{real manifest path: package name} for every path package in the graph.

    Workspace members and path dependencies alike, from the resolved graph.
    """
    out = run_cargo(
        cargo(
            rustc,
            "metadata",
            "--manifest-path",
            manifest_path,
            "--all-features",
            "--locked",
            "--format-version",
            "1",
        ),
        os.path.dirname(manifest_path),
        f"cargo metadata for {manifest_path}",
    )
    return {
        os.path.realpath(p["manifest_path"]): p["name"]
        for p in json.loads(out)["packages"]
        if p.get("source") is None
    }


def compiler_findings(root, manifest, target, target_dir, permitted, rustc):
    """Return (violations, permitted diagnostic count, compiled manifests, sources).

    `target` None is the host pass: without `--target`, cargo applies the
    pinned flags to build scripts and proc-macro crates too.
    """
    manifest_path = os.path.join(root, manifest)
    if not os.path.isfile(manifest_path):
        raise CannotRun(f"missing {manifest}")
    workspace_dir = os.path.dirname(manifest_path)
    label = target or "host"
    target_args = ["--target", target] if target else []
    # Every path package rebuilds (cleaning by name also cleans any other
    # package of that name), so no earlier run's cached output stands in for
    # this compiler's diagnostics.
    local = local_packages(manifest_path, rustc)
    clean = ["clean", "--manifest-path", manifest_path, "--target-dir", target_dir]
    for name in sorted(set(local.values())):
        clean += ["-p", name]
    run_cargo(
        cargo(rustc, *clean, *target_args), workspace_dir, f"cargo clean ({label})"
    )
    cmd = cargo(
        rustc,
        "check",
        "--manifest-path",
        manifest_path,
        "--workspace",
        "--all-targets",
        "--all-features",
        "--locked",
        *target_args,
        "--message-format=json",
        "--target-dir",
        target_dir,
    )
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
        raise CannotRun(f"cargo check failed for {manifest} ({label}):\n{tail}")

    # Host-pass output lives directly under the target directory, not under a
    # target triple.
    host_dir = os.path.join(target_dir, "debug")
    violations = []
    permitted_hits = 0
    compiled = set()
    sources = set()
    # JSON messages end at "\n"; file names inside them may hold other line
    # separators.
    for line in proc.stdout.split("\n"):
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not str(message.get("package_id", "")).startswith("path+file://"):
            continue
        if message.get("reason") == "compiler-artifact":
            built = os.path.realpath(message.get("manifest_path", ""))
            if built not in local:
                raise CannotRun(
                    f"{built}: compiled path package was not cleaned ({label})"
                )
            if target is None and not all(
                within(os.path.abspath(f), host_dir)
                and within(os.path.realpath(f), os.path.realpath(host_dir))
                for f in message.get("filenames") or []
            ):
                raise CannotRun(
                    "the host pass compiled for another target "
                    "(build.target in a cargo configuration?)"
                )
            compiled.add(built)
            infos = dep_info_files(message)
            if not infos:
                raise CannotRun(
                    f"no dep-info for {message.get('target', {}).get('name')} ({label})"
                )
            for info in infos:
                sources |= dep_info_sources(info, workspace_dir)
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
            violations.append(f"{shown}:{span.get('line_start')}: {text} ({label})")
    return violations, permitted_hits, compiled, sources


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
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        help="check only this target (repeatable; negative controls)",
    )
    args = parser.parse_args()
    root = os.path.realpath(args.root)
    target_dir = os.path.realpath(
        args.target_dir or os.path.join(root, "target", "deprecation-check")
    )
    permitted = os.path.realpath(os.path.join(root, PERMITTED_FILE))
    targets = tuple(args.targets or CHECK_TARGETS)

    violations = []
    try:
        if not os.path.isfile(permitted):
            raise CannotRun(f"missing {PERMITTED_FILE}")
        files, links = repository_files(root, target_dir)
        violations, packages = structural_violations(root, files)
        # A link could give a checked name (a manifest, toolchain file or
        # .cargo directory) to content stored under another name.
        violations.extend(f"{link}: symbolic link in the repository" for link in links)
        # dep-info cannot represent such names unambiguously.
        for name in [os.path.relpath(f, root) for f in files] + links:
            if CONTROL_CHAR.search(name):
                violations.append(f"{name!r}: control character in a file name")
        # Token rule on the repository files now, so a violation found there
        # decides the result even when the compiler cannot run.
        violations.extend(token_violations(root, files, (), permitted))
        manifests = MANIFESTS[:1] if args.skip_typescript else MANIFESTS
        rustc = toolchain_rustc(root)
        ensure_targets_installed(root, rustc, targets)
        host = re.search(r"^host: (\S+)$", run_rustc(root, rustc, "-vV"), re.M)
        if not host:
            raise CannotRun("cannot determine the host target")
        # The host pass also covers build scripts and proc-macro crates.
        passes = [None] + [t for t in targets if t != host.group(1)]
        compiled = set()
        sources = set()
        for manifest in manifests:
            for target in passes:
                found, permitted_hits, built, read = compiler_findings(
                    root, manifest, target, target_dir, permitted, rustc
                )
                violations.extend(found)
                compiled |= built
                sources |= read
                if permitted_hits == 0:
                    raise CannotRun(
                        f"no deprecated diagnostics from {PERMITTED_FILE} for {manifest} "
                        f"({target or 'host'}); --force-warn did not take effect"
                    )
        # Every source file the compiler read inside the repository, wherever
        # it lives; build output in the target directory is compiled code.
        # A committable file under the target directory is a source like any other.
        committable = set(files)
        read_in_repo = {
            p
            for p in sources
            if within(p, root) and (not within(p, target_dir) or p in committable)
        }
        violations.extend(token_violations(root, (), read_in_repo, permitted))
        skipped = [
            os.path.realpath(os.path.dirname(os.path.join(root, m)))
            for m in MANIFESTS
            if m not in manifests
        ]
        for path in packages:
            if path in compiled or any(within(path, base) for base in skipped):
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
