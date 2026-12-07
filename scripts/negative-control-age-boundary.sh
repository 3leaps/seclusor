#!/usr/bin/env bash
# Negative controls for scripts/check-age-boundary.py.
# Each bypass must be rejected for the right reason: exit 1 for a boundary
# violation, exit 2 when the check cannot run. A pass on any of them fails.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUARD="$ROOT/scripts/check-age-boundary.py"
status=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

log() { printf '[negative-control-age-boundary] %s\n' "$*" >&2; }

check_rc() {
    local name="$1" want="$2" got="$3"
    if [ "$got" -eq "$want" ]; then
        log "$name: exit $got [PASS]"
    else
        log "$name: expected exit $want, got $got [FAIL]"
        status=1
    fi
}

# Fresh scratch copy of both Cargo workspaces (sources + manifests + locks only).
fresh_copy() {
    local dst="$tmp/ws"
    rm -rf "$dst"
    mkdir -p "$dst/bindings/typescript"
    cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$dst/"
    (cd "$ROOT" && tar -cf - --exclude target crates) | (cd "$dst" && tar -xf -)
    (cd "$ROOT/bindings/typescript" && tar -cf - --exclude target --exclude '*.node' native) |
        (cd "$dst/bindings/typescript" && tar -xf -)
    printf '%s\n' "$dst"
}

# Insert a line directly after the first `[dependencies]` header of a manifest.
insert_after_deps() {
    local manifest="$1" line="$2" out
    out="$(mktemp "$tmp/manifest.XXXXXX")"
    awk -v line="$line" '{ print } !done && /^\[dependencies\]$/ { print line; done = 1 }' "$manifest" >"$out"
    grep -qxF "$line" "$out" || {
        log "could not insert into $manifest"
        exit 2
    }
    mv "$out" "$manifest"
}

run_ws() {
    local name="$1" want="$2" ws="$3"
    shift 3
    set +e
    python3 "$GUARD" --root "$ws" "$@" >/dev/null 2>&1
    local rc=$?
    set -e
    check_rc "$name" "$want" "$rc"
}

# --- baseline: the scratch copy itself must pass -----------------------------
ws="$(fresh_copy)"
run_ws "baseline scratch copy" 0 "$ws" --unlocked

# --- dependency-boundary bypasses (exit 1) ----------------------------------
ws="$(fresh_copy)"
printf '\n[dependencies.upstream]\npackage = "age"\nversion = "0.11"\n' >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "renamed dependency (package = \"age\")" 1 "$ws" --unlocked

ws="$(fresh_copy)"
insert_after_deps "$ws/crates/seclusor-keyring/Cargo.toml" 'age.workspace = true'
run_ws "workspace-inherited dependency (age.workspace = true)" 1 "$ws" --unlocked

ws="$(fresh_copy)"
insert_after_deps "$ws/crates/seclusor-codec/Cargo.toml" '  "age" = { workspace = true }'
run_ws "quoted, indented key" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf "\n[target.'cfg(windows)'.dependencies]\nage = \"0.11\"\n" >>"$ws/crates/seclusor-codec/Cargo.toml"
run_ws "target-specific table for a non-host platform" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf '\n[dev-dependencies.upstream-age]\npackage = "age"\nversion = "0.11"\n' >>"$ws/crates/seclusor/Cargo.toml"
run_ws "renamed dev-dependency" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf '\n[build-dependencies.age]\nworkspace = true\n' >>"$ws/crates/seclusor-ffi/Cargo.toml"
run_ws "build-dependency subtable" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf '\n[dependencies.upstream]\npackage = "age"\nversion = "0.11"\n' >>"$ws/bindings/typescript/native/Cargo.toml"
run_ws "TypeScript addon workspace" 1 "$ws" --unlocked

ws="$(fresh_copy)"
rm -rf "$tmp/agewrap"
mkdir -p "$tmp/agewrap/src"
printf '[package]\nname = "agewrap"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nage = "0.11"\n' >"$tmp/agewrap/Cargo.toml"
printf 'pub use age;\n' >"$tmp/agewrap/src/lib.rs"
printf '\n[dependencies.agewrap]\npath = "%s"\n' "$tmp/agewrap" >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "indirect route through another crate" 1 "$ws" --unlocked

ws="$(fresh_copy)"
grep -v '^age = ' "$ws/crates/seclusor-crypto/Cargo.toml" >"$tmp/crypto.toml"
mv "$tmp/crypto.toml" "$ws/crates/seclusor-crypto/Cargo.toml"
run_ws "seclusor-crypto no longer depends on age" 1 "$ws" --unlocked

ws="$(fresh_copy)"
sed 's/pub(crate) fn as_age(/pub fn as_age(/' "$ws/crates/seclusor-crypto/src/keys.rs" >"$tmp/keys.rs"
if cmp -s "$tmp/keys.rs" "$ws/crates/seclusor-crypto/src/keys.rs"; then
    log "could not widen as_age in the scratch copy"
    exit 2
fi
mv "$tmp/keys.rs" "$ws/crates/seclusor-crypto/src/keys.rs"
run_ws "seclusor-crypto widens as_age to pub" 1 "$ws" --unlocked

# --- the check cannot run (exit 2) ------------------------------------------
ws="$(fresh_copy)"
printf '\n[dependencies.upstream]\npackage = "age"\nversion = "0.11"\n' >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "locked run with a stale lockfile" 2 "$ws"

run_ws "missing workspace root" 2 "$tmp/does-not-exist"

set +e
CARGO="$tmp/no-such-cargo" python3 "$GUARD" >/dev/null 2>&1
rc=$?
set -e
check_rc "cargo not runnable" 2 "$rc"

set +e
CARGO=false python3 "$GUARD" >/dev/null 2>&1
rc=$?
set -e
check_rc "cargo metadata fails" 2 "$rc"

set +e
CARGO=echo python3 "$GUARD" >/dev/null 2>&1
rc=$?
set -e
check_rc "cargo metadata output is not JSON" 2 "$rc"

fake_cargo="$tmp/fake-cargo"
printf '#!/bin/sh\nprintf %%s %s\n' "'{\"packages\":[{}],\"resolve\":{\"nodes\":[{}]}}'" >"$fake_cargo"
chmod +x "$fake_cargo"
set +e
CARGO="$fake_cargo" python3 "$GUARD" >/dev/null 2>&1
rc=$?
set -e
check_rc "cargo metadata has an unexpected shape" 2 "$rc"

ws="$(fresh_copy)"
rm -rf "$ws/crates/seclusor-crypto/src"
mkdir -p "$ws/crates/seclusor-crypto/src"
run_ws "no seclusor-crypto sources to scan" 2 "$ws" --unlocked

# --- seclusor-crypto public surface (fixtures) ------------------------------
scan_case() {
    local name="$1" want="$2" content="$3"
    local f="$tmp/case.rs"
    printf '%s\n' "$content" >"$f"
    set +e
    python3 "$GUARD" --scan-source "$f" >/dev/null 2>&1
    local rc=$?
    set -e
    check_rc "$name" "$want" "$rc"
}

scan_case "pub use age" 1 'pub use age;'
scan_case "pub use age path" 1 'pub use age::x25519::Identity;'
scan_case "pub use group alias" 1 'pub use { age as upstream };'
scan_case "pub use split across lines" 1 'pub use age
    :: x25519;'
scan_case "pub use with comment inside path" 1 'pub use age /* hidden */ :: x25519;'
scan_case "pub use raw identifier" 1 'pub use r#age::x25519;'
scan_case "pub extern crate" 1 'pub extern crate age;'
scan_case "pub fn return type" 1 'pub fn f() -> age::x25519::Identity { todo!() }'
scan_case "pub fn global path param" 1 'pub fn f(r: &dyn ::age::Recipient) {}'
scan_case "pub fn impl-trait global path" 1 'pub fn f(r: impl ::age::Recipient) {}'
scan_case "pub type alias" 1 'pub type Key = age::x25519::Recipient;'
scan_case "pub generic const" 1 'pub const K: Option<age::x25519::Identity> = None;'
scan_case "pub struct field" 1 'pub struct S { pub inner: age::x25519::Identity }'
scan_case "pub tuple struct" 1 'pub struct S(pub age::x25519::Identity);'
scan_case "pub enum variant payload" 1 'pub enum E { A(u8), B(age::x25519::Identity) }'
scan_case "pub trait method signature" 1 'pub trait T { fn key(&self) -> age::x25519::Identity; }'

scan_case "pub(crate) accessor" 0 'pub(crate) fn as_age(&self) -> &dyn age::Recipient { todo!() }'
scan_case "pub(super) item" 0 'pub(super) use age::x25519;'
scan_case "line comment" 0 '// pub use age;'
scan_case "block comment" 0 '/* pub use age::x25519; /* nested */ */'
scan_case "string literal" 0 'pub const S: &str = "pub use age::x25519";'
scan_case "raw string literal" 0 'pub const S: &str = r#"age::x25519 "quoted""#;'
scan_case "function named age" 0 'pub fn age() -> u8 { 0 }'
scan_case "local module named age" 0 'pub use crate::age::Thing;'
scan_case "associated item named age" 0 'pub fn f() -> <T as Tr>::age { todo!() }'
scan_case "age only in a pub fn body" 0 'pub fn f() { let _ = age::x25519::Identity::generate(); }'
scan_case "lifetimes and char literals" 0 "pub fn f<'a>(x: &'a str) -> char { let _ = x; '\"' }"

scan_case "unterminated string" 2 'pub const S: &str = "age::x25519;'
scan_case "unterminated block comment" 2 '/* pub use age;'
printf 'pub use \377age;\n' >"$tmp/not-utf8.rs"
set +e
python3 "$GUARD" --scan-source "$tmp/not-utf8.rs" >/dev/null 2>&1
rc=$?
set -e
check_rc "source file is not UTF-8" 2 "$rc"

set +e
python3 "$GUARD" --scan-source "$tmp/missing.rs" >/dev/null 2>&1
rc=$?
set -e
check_rc "missing source file" 2 "$rc"

if [ "$status" -ne 0 ]; then
    log "one or more negative controls FAILED"
    exit 1
fi
log "all negative controls passed"
