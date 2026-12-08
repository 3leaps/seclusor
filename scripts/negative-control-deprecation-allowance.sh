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

# run_case NAME WANT_EXIT WORKSPACE WANT_REASON [ENV=VALUE...]
# WANT_REASON must appear in the guard's stderr (empty: not checked).
run_case() {
    local name="$1" want="$2" ws="$3" reason="$4"
    shift 4
    set +e
    env "$@" python3 "$GUARD" --root "$ws" --target-dir "$target" --skip-typescript \
        >/dev/null 2>"$tmp/stderr"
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

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
mkdir -p "$ws/.cargo"
printf '[build]\nrustflags = ["--cap-lints", "allow"]\n' >"$ws/.cargo/config.toml"
run_case "cargo config rustflags --cap-lints" 1 "$ws" "$COMPILER"

ws="$(fresh_copy)"
probe "" "$ws/$keyring"
mkdir -p "$ws/.cargo"
cat >"$ws/strip.sh" <<'EOF'
#!/bin/sh
# Drop --force-warn and its argument, then run rustc.
rustc="$1"; shift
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
EOF
chmod +x "$ws/strip.sh"
printf '[build]\nrustc-wrapper = "%s"\nrustc-workspace-wrapper = "%s"\n' \
    "$ws/strip.sh" "$ws/strip.sh" >"$ws/.cargo/config.toml"
run_case "rustc wrapper in cargo config" 1 "$ws" "$COMPILER"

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

ws="$(fresh_copy)"
printf '\n// see x25519 in classic.rs\n' >>"$ws/$keyring"
run_case "classic identifier in a comment (fail closed)" 1 "$ws" "$IDENT"

ws="$(fresh_copy)"
printf '\n[profile.dev.package.seclusor-keyring]\nrustflags = ["--cap-lints", "allow"]\n' \
    >>"$ws/Cargo.toml"
run_case "per-package rustflags in a manifest" 1 "$ws" "$MANIFEST"

ws="$(fresh_copy)"
rm "$ws/$classic"
run_case "classic.rs missing" 2 "$ws" "missing crates/seclusor-crypto/src/classic.rs"

ws="$(fresh_copy)"
rm "$ws/Cargo.toml"
run_case "workspace manifest missing" 2 "$ws" "cannot run"

# The TypeScript native crate is its own workspace; one control covers it.
ws="$(fresh_copy)"
probe '#[allow(deprecated)]' "$ws/bindings/typescript/native/src/lib.rs"
set +e
python3 "$GUARD" --root "$ws" --target-dir "$target" >/dev/null 2>"$tmp/stderr"
rc=$?
set -e
check_result "allowance in the TypeScript addon" 1 "$rc" "bindings/typescript/native/src/lib.rs"

if [ "$status" -ne 0 ]; then
    log "one or more negative controls FAILED"
    exit 1
fi
log "all negative controls passed"
