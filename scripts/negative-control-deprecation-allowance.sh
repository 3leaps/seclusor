#!/usr/bin/env bash
# Negative controls for scripts/check-deprecation-allowance.py.
# Each bypass must be rejected for the right reason: exit 1 for a violation,
# exit 2 when the check cannot run. A pass on any of them fails.
#
# Most controls call a deprecated function defined in the scratch copy, so they
# exercise the compiler check rather than the textual `x25519` rule.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUARD="$ROOT/scripts/check-deprecation-allowance.py"
status=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# Shared across controls so only the scratch workspace crates rebuild.
target="$tmp/target"
# Controls check the host target unless a case names another.
HOST="$(rustc -vV | sed -n 's/^host: //p')"
WINDOWS="x86_64-pc-windows-msvc"
targets="$HOST"

log() { printf '[negative-control-deprecation-allowance] %s\n' "$*" >&2; }

# Fresh scratch copy of the build inputs, always at the same path.
fresh_copy() {
    local dst="$tmp/ws"
    rm -rf "$dst"
    mkdir -p "$dst"
    # Tracked and untracked (not ignored) files, without prebuilt binding archives.
    (cd "$ROOT" && git ls-files -z --cached --others --exclude-standard |
        grep -zvE '\.(a|so|dylib|dll|node)$' | tar --null -T - -cf -) |
        (cd "$dst" && tar -xf -)
    printf '%s\n' "$dst"
}

# NC_ONLY=<extended regex> runs only the controls whose names match.
selected() { [ -z "${NC_ONLY:-}" ] || printf '%s\n' "$1" | grep -qE -- "$NC_ONLY"; }

# run_case NAME WANT_EXIT WORKSPACE WANT_REASON [ENV=VALUE...]
# WANT_REASON must appear in the guard's stderr (empty: not checked).
run_case() {
    local name="$1" want="$2" ws="$3" reason="$4"
    shift 4
    selected "$name" || return 0
    set +e
    local target_args=()
    for t in $targets; do target_args+=(--target "$t"); done
    env "$@" python3 "$GUARD" --root "$ws" --target-dir "$target" --skip-typescript \
        "${target_args[@]}" >/dev/null 2>"$tmp/stderr"
    local rc=$?
    set -e
    check_result "$name" "$want" "$rc" "$reason"
}

check_result() {
    local name="$1" want="$2" rc="$3" reason="$4"
    if [ "$rc" -ne "$want" ]; then
        log "$name: expected exit $want, got $rc [FAIL]"
        status=1
    elif [ -n "$reason" ] && ! grep -qF -- "$reason" "$tmp/stderr"; then
        log "$name: exit $rc but stderr lacks '$reason' [FAIL]"
        status=1
    else
        log "$name: exit $rc [PASS]"
    fi
}

# Reasons reported by the guard.
COMPILER="use of deprecated function"
IDENT="classic key API identifier outside classic.rs"
MANIFEST="in a manifest"

keyring="crates/seclusor-keyring/src/lib.rs"
keyring_toml="crates/seclusor-keyring/Cargo.toml"
classic="crates/seclusor-crypto/src/classic.rs"

# Record packages added to a scratch copy in its Cargo.lock, offline.
relock() { (cd "$1" && cargo metadata --offline --format-version 1 >/dev/null 2>&1); }

# A deprecated function and a caller, appended to the keyring crate.
probe() {
    local attrs="$1"
    printf '\n#[deprecated]\npub fn _old_probe() {}\n%s\npub fn _call_probe() { _old_probe() }\n' \
        "$attrs" >>"$2"
}

ws="$(fresh_copy)"
run_case "baseline scratch copy" 0 "$ws" ""

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
run_case "deprecated use outside classic.rs" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
probe '#[allow(deprecated)]' "$ws/$keyring"
run_case "item allow(deprecated)" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
probe '#[allow(deprecated, reason = "classic (compatibility) https://example.invalid/a//b")]' \
    "$ws/$keyring"
run_case "allow with parentheses and a URL in the reason" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
probe '#[expect(deprecated)]' "$ws/$keyring"
run_case "expect(deprecated)" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
printf '#![allow(warnings)]\n' | cat - "$ws/$keyring" >"$tmp/lib.rs" && mv "$tmp/lib.rs" "$ws/$keyring"
probe "" "$ws/$keyring"
run_case "crate-level allow(warnings)" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
printf '\nmacro_rules! quiet { ($i:item) => { #[allow(deprecated)] $i }; }\n' >>"$ws/$keyring"
printf '#[deprecated]\npub fn _old_probe() {}\nquiet! { pub fn _call_probe() { _old_probe() } }\n' \
    >>"$ws/$keyring"
run_case "allowance produced by a macro" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
printf '\n[lints.rust]\n"deprecated" = { level = "allow", priority = 1 }\n' >>"$ws/$keyring_toml"
run_case "quoted [lints] table entry" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
printf '\n[lints]\nrust.deprecated = "allow"\n' >>"$ws/$keyring_toml"
run_case "dotted [lints] key" 1 "$ws" "$COMPILER"

# Cargo reads configuration from every ancestor of the working directory, so a
# config in the scratch copy's parent tests the compiler pinning on its own
# (a config inside the repository is refused separately below).
outer_config() {
    mkdir -p "$tmp/.cargo"
    cat >"$tmp/.cargo/config.toml"
}
clear_outer_config() { rm -rf "$tmp/.cargo"; }

# rustc stand-in: drop --force-warn and add --cap-lints allow, for every crate
# or only for the crate named in $1.
write_stripper() {
    printf '#!/bin/sh\nonly="%s"\n' "$1" >"$tmp/strip.sh"
    cat >>"$tmp/strip.sh" <<'STRIP'
# As a wrapper, $1 is the real rustc; as build.rustc, use rustc from PATH.
case "$1" in
    */rustc | rustc) rustc="$1"; shift ;;
    *) rustc=rustc ;;
esac
if [ -n "$only" ]; then
    case " $* " in
        *" --crate-name $only "*) ;;
        *) exec "$rustc" "$@" ;;
    esac
fi
n=$#
skip=0
while [ "$n" -gt 0 ]; do
    arg="$1"; shift; n=$((n - 1))
    if [ "$skip" = 1 ]; then skip=0; continue; fi
    case "$arg" in
        --force-warn) skip=1; continue ;;
        --force-warn=*) continue ;;
    esac
    set -- "$@" "$arg"
done
exec "$rustc" --cap-lints allow "$@"
STRIP
    chmod +x "$tmp/strip.sh"
}

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
printf '[build]\nrustflags = ["--cap-lints", "allow"]\n' | outer_config
run_case "cargo config rustflags --cap-lints" 1 "$ws" "$COMPILER"
clear_outer_config

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
write_stripper ""
printf '[build]\nrustc-wrapper = "%s"\nrustc-workspace-wrapper = "%s"\n' \
    "$tmp/strip.sh" "$tmp/strip.sh" | outer_config
run_case "rustc wrapper in cargo config" 1 "$ws" "$COMPILER"
clear_outer_config

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
write_stripper "seclusor_keyring"
printf '[build]\nrustc = "%s"\n' "$tmp/strip.sh" | outer_config
run_case "build.rustc stripping one crate (classic.rs still reports)" 1 "$ws" "$COMPILER"
clear_outer_config

# A cached build whose compiler dropped the warnings for one crate must not
# stand in for the check's own compile.
name="cached build from another compiler"
if selected "$name"; then
    ws="$(fresh_copy)"
    probe "" "$ws/$keyring"
    write_stripper "seclusor_keyring"
    (cd "$ws" && env RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER= \
        CARGO_ENCODED_RUSTFLAGS="--force-warn$(printf '\037')deprecated" \
        cargo --config "build.rustc=\"$tmp/strip.sh\"" check --workspace --all-targets \
        --all-features --locked --target-dir "$target" -q >/dev/null 2>&1) ||
        log "$name: priming build failed"
    run_case "$name" 1 "$ws" "$COMPILER"
fi

name="cached build of a path dependency outside the workspace members"
if selected "$name"; then
    ws="$(fresh_copy)"
    mkdir -p "$ws/crates/probe-dep/src"
    printf '[package]\nname = "probe-dep"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n' \
        >"$ws/crates/probe-dep/Cargo.toml"
    printf '#[deprecated]\npub fn old() {}\n#[allow(deprecated)]\npub fn call() { old() }\n' \
        >"$ws/crates/probe-dep/src/lib.rs"
    sed -i.bak 's|^resolver = "2"$|resolver = "2"\nexclude = ["crates/probe-dep"]|' "$ws/Cargo.toml"
    sed -i.bak 's|^\[dependencies\]$|[dependencies]\nprobe-dep = { path = "../probe-dep" }|' \
        "$ws/$keyring_toml"
    rm "$ws/Cargo.toml.bak" "$ws/$keyring_toml.bak"
    relock "$ws"
    grep -q 'name = "probe-dep"' "$ws/Cargo.lock" || log "$name: probe-dep not locked"
    write_stripper "probe_dep"
    (cd "$ws" && env RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER= \
        CARGO_ENCODED_RUSTFLAGS="--force-warn$(printf '\037')deprecated" \
        cargo --config "build.rustc=\"$tmp/strip.sh\"" check --workspace --all-targets \
        --all-features --locked --target-dir "$target" -q >/dev/null 2>&1) ||
        log "$name: priming build failed"
    run_case "$name" 1 "$ws" "probe-dep/src/lib.rs"
fi

ws="$(fresh_copy)"
mkdir -p "$ws/crates/seclusor-keyring/.cargo"
printf '[build]\njobs = 1\n' >"$ws/crates/seclusor-keyring/.cargo/config.toml"
run_case "cargo configuration inside the repository" 1 "$ws" "cargo configuration in the repository"

ws="$(fresh_copy)"
printf '[toolchain]\n"path" = "/tmp/not-a-toolchain"\n' >"$ws/rust-toolchain.toml"
run_case "rust-toolchain quoted path key" 1 "$ws" "rust-toolchain key(s) path not permitted"

ws="$(fresh_copy)"
printf '/tmp/not-a-toolchain\n' >"$ws/rust-toolchain"
run_case "legacy rust-toolchain naming a path" 1 "$ws" "neither TOML nor a bare channel name"

ws="$(fresh_copy)"
mkdir -p "$ws/review-alias"
printf '[toolchain]\npath = "/tmp/not-a-toolchain"\n' >"$ws/review-alias/toolchain-data"
rm "$ws/rust-toolchain.toml"
ln -s review-alias/toolchain-data "$ws/rust-toolchain.toml"
run_case "rust-toolchain.toml as a symbolic link" 1 "$ws" "rust-toolchain.toml: symbolic link"

ws="$(fresh_copy)"
mkdir -p "$ws/review-alias"
printf '[build]\njobs = 1\n' >"$ws/review-alias/config.toml"
ln -s ../../review-alias "$ws/crates/seclusor-keyring/.cargo"
run_case ".cargo directory as a symbolic link" 1 "$ws" "seclusor-keyring/.cargo: symbolic link"

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
run_case "RUSTFLAGS --cap-lints in the environment" 1 "$ws" "$COMPILER" \
    RUSTFLAGS="--cap-lints allow" CARGO_ENCODED_RUSTFLAGS="--cap-lints$(printf '\037')allow"

ws="$(fresh_copy)"
printf '#[deprecated]\npub fn _old_probe() {}\n#[allow(deprecated)]\npub fn _call_probe() { _old_probe() }\n' \
    >"$ws/crates/seclusor-keyring/src/probe.inc"
printf '\ninclude!("probe.inc");\n' >>"$ws/$keyring"
run_case "deprecated use in an included non-.rs file" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
printf '\n#[cfg(target_os = "none")]\nfn _probe() { let _ = age::x25519::Identity::generate(); }\n' \
    >>"$ws/$keyring"
run_case "classic identifier in code the host does not compile" 1 "$ws" "$IDENT"

# A classic call in code no checked configuration compiles.
OFF='#[cfg(target_os = "none")]\nfn _off() { let _ = age::x25519::Identity::generate(); }\n'

ws="$(fresh_copy)"
printf 'fn _probe() {}\n// \000\n'"$OFF" >"$ws/crates/seclusor-keyring/src/nul_probe.inc"
run_case "classic identifier in a source file containing NUL" 1 "$ws" "$IDENT"

ws="$(fresh_copy)"
printf "$OFF" >"$ws/crates/seclusor-keyring/src/Cargo.lock"
run_case "classic identifier in a file named Cargo.lock" 1 "$ws" "$IDENT"

ws="$(fresh_copy)"
mkdir -p "$ws/bindings/typescript/node_modules/probe"
printf "$OFF" >"$ws/bindings/typescript/node_modules/probe/probe.rs"
run_case "classic identifier under node_modules" 1 "$ws" "node_modules/probe/probe.rs"

ws="$(fresh_copy)"
mkdir -p "$ws/crates/seclusor-keyring/target"
printf "$OFF" >"$ws/crates/seclusor-keyring/target/probe.rs"
run_case "classic identifier in a nested target directory" 1 "$ws" "seclusor-keyring/target/probe.rs"

ws="$(fresh_copy)"
mkdir -p "$ws/docs"
printf "$OFF" >"$ws/docs/probe.md"
printf '\n#[path = "../../../docs/probe.md"]\nmod _probe;\n' >>"$ws/$keyring"
run_case "#[path] module outside crates/ and bindings/" 1 "$ws" "docs/probe.md"

ws="$(fresh_copy)"
mkdir -p "$ws/docs"
printf "$OFF" >"$ws/docs/nested.txt"
printf 'include ! { "../../../docs/nested.txt" }\n' >"$ws/crates/seclusor-keyring/src/outer.inc"
printf '\nuse core::include as inc;\ninc!("outer.inc");\n' >>"$ws/$keyring"
run_case "renamed include! of a nested include outside the roots" 1 "$ws" "docs/nested.txt"

# A source whose path, relative to its workspace, starts with "#": the root
# manifest becomes a package whose library includes such a file.
ws="$(fresh_copy)"
printf "$OFF" >"$ws/#nested.inc"
printf 'include!("#nested.inc");\n' >"$ws/root_probe.rs"
printf '\n[package]\nname = "root-probe"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n[lib]\npath = "root_probe.rs"\n' \
    >>"$ws/Cargo.toml"
relock "$ws"
run_case "source path starting with # read by a root package" 1 "$ws" "#nested.inc"

# A file name holding a Unicode line separator, read through #[path].
ws="$(fresh_copy)"
LS="$(printf '\342\200\250')"
mkdir -p "$ws/docs"
printf "$OFF" >"$ws/docs/probe${LS}README.md"
printf '\n#[path = "../../../docs/probe%sREADME.md"]\nmod _probe;\n' "$LS" >>"$ws/$keyring"
run_case "source file name with a Unicode line separator" 1 "$ws" "docs/probe"

ws="$(fresh_copy)"
printf 'fn _probe() {}\n' >"$ws/crates/seclusor-keyring/src/probe$(printf '\nx').rs"
run_case "file name with a newline" 1 "$ws" "control character in a file name"

# A committed file under the check's own (default, in-repository) target
# directory, read through #[path], in a git work tree.
name="tracked source under the check's target directory"
if selected "$name"; then
    ws="$(fresh_copy)"
    mkdir -p "$ws/target/deprecation-check"
    printf "$OFF" >"$ws/target/deprecation-check/probe.rs"
    printf '\n#[path = "../../../target/deprecation-check/probe.rs"]\nmod _probe;\n' >>"$ws/$keyring"
    (cd "$ws" && git init -q && git add -A && git add -f target/deprecation-check/probe.rs)
    set +e
    python3 "$GUARD" --root "$ws" --skip-typescript --target "$HOST" >/dev/null 2>"$tmp/stderr"
    rc=$?
    set -e
    check_result "$name" 1 "$rc" "target/deprecation-check/probe.rs"
fi

# A git work tree that git refuses, with an ignored link under bin/.
name="git work tree that git does not accept"
if selected "$name"; then
    ws="$(fresh_copy)"
    (cd "$ws" && git init -q)
    mkdir -p "$ws/bin"
    ln -s ../Cargo.toml "$ws/bin/probe"
    printf 'not a ref\n' >"$ws/.git/HEAD"
    run_case "$name" 2 "$ws" "git does not accept"
fi

# Host units: build scripts and proc-macro crates.
ws="$(fresh_copy)"
printf '#[deprecated]\nfn _old_probe() {}\n#[allow(deprecated)]\nfn main() { _old_probe() }\n' \
    >"$ws/crates/seclusor-keyring/build.rs"
run_case "allowed deprecated use in a build script" 1 "$ws" "seclusor-keyring/build.rs"

ws="$(fresh_copy)"
mkdir -p "$ws/crates/probe-macro/src"
printf '[package]\nname = "probe-macro"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n[lib]\nproc-macro = true\n' \
    >"$ws/crates/probe-macro/Cargo.toml"
printf '#[deprecated]\nfn _old_probe() {}\n#[allow(deprecated)]\n#[proc_macro]\npub fn probe(_: proc_macro::TokenStream) -> proc_macro::TokenStream { _old_probe(); Default::default() }\n' \
    >"$ws/crates/probe-macro/src/lib.rs"
sed -i.bak 's|^  "crates/seclusor",$|  "crates/seclusor",\n  "crates/probe-macro",|' "$ws/Cargo.toml" && rm "$ws/Cargo.toml.bak"
relock "$ws"
grep -q 'name = "probe-macro"' "$ws/Cargo.lock" || log "probe-macro not locked"
run_case "allowed deprecated use in a proc-macro crate" 1 "$ws" "probe-macro/src/lib.rs"

BUILD_PROBE='#[deprecated]\nfn _old_probe() {}\n#[allow(deprecated)]\nfn main() { _old_probe() }\n'
ws="$(fresh_copy)"
printf "$BUILD_PROBE" >"$ws/crates/seclusor-keyring/build.rs"
run_case "build script with CARGO_BUILD_TARGET set" 1 "$ws" "seclusor-keyring/build.rs" \
    CARGO_BUILD_TARGET="$HOST"

name="build script with build.target in an ancestor configuration"
if selected "$name"; then
    ws="$(fresh_copy)"
    printf "$BUILD_PROBE" >"$ws/crates/seclusor-keyring/build.rs"
    printf '[build]\ntarget = "%s"\n' "$HOST" | outer_config
    run_case "$name" 2 "$ws" "host pass compiled for another target"
    clear_outer_config
fi

name="build.target with the triple directory linked to the host directory"
if selected "$name"; then
    ws="$(fresh_copy)"
    printf "$BUILD_PROBE" >"$ws/crates/seclusor-keyring/build.rs"
    printf '[build]\ntarget = "%s"\n' "$HOST" | outer_config
    mkdir -p "$target/debug"
    rm -rf "${target:?}/$HOST"
    ln -s debug "$target/$HOST"
    run_case "$name" 2 "$ws" "host pass compiled for another target"
    rm "$target/$HOST"
    clear_outer_config
fi

# Platform-specific code is compiled for its own target.
ws="$(fresh_copy)"
probe "" "$ws/$keyring"
printf '\n#[cfg(windows)]\npub fn _windows_probe() { _old_probe() }\n' >>"$ws/$keyring"
sed -i.bak 's/^pub fn _call_probe() { _old_probe() }$/pub fn _call_probe() {}/' "$ws/$keyring" && rm "$ws/$keyring.bak"
targets="$WINDOWS"
run_case "deprecated use compiled only for Windows" 1 "$ws" "($WINDOWS)"
targets="$HOST"

ws="$(fresh_copy)"
mkdir -p "$ws/docs"
printf "$OFF" >"$ws/docs/windows.md"
printf '\n#[cfg(windows)]\n#[path = "../../../docs/windows.md"]\nmod _windows;\n' >>"$ws/$keyring"
targets="$WINDOWS"
run_case "Windows-only #[path] module outside the roots" 1 "$ws" "docs/windows.md"
targets="$HOST"

ws="$(fresh_copy)"
mkdir -p "$ws/crates/stray/src"
printf '[ "package" ]\nname = "stray"\nversion = "0.0.0"\nedition = "2021"\n\n[workspace]\n' \
    >"$ws/crates/stray/Cargo.toml"
printf '#[deprecated]\npub fn old() {}\n#[allow(deprecated)]\npub fn call() { old() }\n' \
    >"$ws/crates/stray/src/lib.rs"
run_case "standalone package the check does not compile" 1 "$ws" "package is not compiled by the check"

ws="$(fresh_copy)"
printf '\n// see x25519 in classic.rs\n' >>"$ws/$keyring"
run_case "classic identifier in a comment (fail closed)" 1 "$ws" "$IDENT"

ws="$(fresh_copy)"
printf '\n[profile.dev.package."seclusor-keyring"]\n"rustflags" = ["--cap-lints", "allow"]\n' \
    >>"$ws/Cargo.toml"
run_case "per-package rustflags in a manifest (quoted key)" 1 "$ws" "$MANIFEST"

ws="$(fresh_copy)"
rm "$ws/$classic"
run_case "classic.rs missing" 2 "$ws" "missing crates/seclusor-crypto/src/classic.rs"

ws="$(fresh_copy)"
rm "$ws/Cargo.toml"
run_case "workspace manifest missing" 2 "$ws" "cannot run"

# The TypeScript native crate is its own workspace; one control covers it,
# with the default targets (the use is compiled only for Windows).
name="Windows-only allowance in the TypeScript addon (default targets)"
if selected "$name"; then
    ws="$(fresh_copy)"
    probe $'#[cfg(windows)]\n#[allow(deprecated)]' "$ws/bindings/typescript/native/src/lib.rs"
    set +e
    python3 "$GUARD" --root "$ws" --target-dir "$target" >/dev/null 2>"$tmp/stderr"
    rc=$?
    set -e
    check_result "$name" 1 "$rc" "bindings/typescript/native/src/lib.rs"
fi

if [ "$status" -ne 0 ]; then
    log "one or more negative controls FAILED"
    exit 1
fi
log "all negative controls passed"
