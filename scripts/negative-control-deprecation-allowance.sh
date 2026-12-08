#!/usr/bin/env bash
# Negative controls for scripts/check-deprecation-allowance.py.
# Each bypass must be rejected for the right reason: exit 1 for a violation,
# exit 2 when the check cannot run. A pass on any of them fails.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUARD="$ROOT/scripts/check-deprecation-allowance.py"
status=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

log() { printf '[negative-control-deprecation-allowance] %s\n' "$*" >&2; }

# Fresh scratch copy of the scanned tree (manifests, sources, build files).
fresh_copy() {
    local dst="$tmp/ws"
    rm -rf "$dst"
    mkdir -p "$dst/.github"
    cp "$ROOT/Cargo.toml" "$ROOT/Makefile" "$dst/"
    (cd "$ROOT" && tar -cf - --exclude target --exclude node_modules --exclude '*.node' crates bindings) |
        (cd "$dst" && tar -xf -)
    (cd "$ROOT/.github" && tar -cf - workflows) | (cd "$dst/.github" && tar -xf -)
    printf '%s\n' "$dst"
}

run_case() {
    local name="$1" want="$2" ws="$3"
    set +e
    python3 "$GUARD" --root "$ws" >/dev/null 2>&1
    local rc=$?
    set -e
    if [ "$rc" -eq "$want" ]; then
        log "$name: exit $rc [PASS]"
    else
        log "$name: expected exit $want, got $rc [FAIL]"
        status=1
    fi
}

keys="crates/seclusor-crypto/src/keys.rs"
lib="crates/seclusor-crypto/src/lib.rs"
classic="crates/seclusor-crypto/src/classic.rs"

ws="$(fresh_copy)"
run_case "baseline scratch copy" 0 "$ws"

ws="$(fresh_copy)"
printf '\n#[allow(deprecated)]\nfn _probe() {}\n' >>"$ws/$keys"
run_case "item allow(deprecated) outside classic.rs" 1 "$ws"

ws="$(fresh_copy)"
printf '\n#[allow(unused, deprecated)]\nfn _probe() {}\n' >>"$ws/$keys"
run_case "deprecated inside a lint list" 1 "$ws"

ws="$(fresh_copy)"
printf '\n#[allow(\n    deprecated\n)]\nfn _probe() {}\n' >>"$ws/$keys"
run_case "attribute split across lines" 1 "$ws"

ws="$(fresh_copy)"
printf '\n#[cfg_attr(test, allow(deprecated))]\nfn _probe() {}\n' >>"$ws/$keys"
run_case "cfg_attr allowance" 1 "$ws"

ws="$(fresh_copy)"
printf '\n#[expect(deprecated)]\nfn _probe() {}\n' >>"$ws/$keys"
run_case "expect(deprecated)" 1 "$ws"

ws="$(fresh_copy)"
printf '#![allow(warnings)]\n' | cat - "$ws/$lib" >"$tmp/lib.rs" && mv "$tmp/lib.rs" "$ws/$lib"
run_case "crate-level allow(warnings)" 1 "$ws"

ws="$(fresh_copy)"
printf '\n#[allow(deprecated)]\nfn _probe() {}\n' >>"$ws/bindings/typescript/native/src/lib.rs"
run_case "allowance in the TypeScript addon" 1 "$ws"

ws="$(fresh_copy)"
printf '\n#[allow(deprecated)]\nfn _probe() {}\n' >>"$ws/$classic"
run_case "second allowance inside classic.rs" 1 "$ws"

ws="$(fresh_copy)"
grep -vxF '#![allow(deprecated)]' "$ws/$classic" >"$tmp/classic.rs" && mv "$tmp/classic.rs" "$ws/$classic"
run_case "permitted allowance removed" 1 "$ws"

ws="$(fresh_copy)"
printf '\n[lints.rust]\ndeprecated = "allow"\n' >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_case "crate [lints] entry" 1 "$ws"

ws="$(fresh_copy)"
printf '\n[workspace.lints.rust]\nwarnings = "allow"\n' >>"$ws/Cargo.toml"
run_case "workspace [lints] entry" 1 "$ws"

ws="$(fresh_copy)"
mkdir -p "$ws/.cargo"
printf '[build]\nrustflags = ["-A", "deprecated"]\n' >"$ws/.cargo/config.toml"
run_case "cargo config rustflags split across items" 1 "$ws"

ws="$(fresh_copy)"
printf '\nprobe:\n\tRUSTFLAGS="-A deprecated" cargo build\n' >>"$ws/Makefile"
run_case "RUSTFLAGS in the Makefile" 1 "$ws"

ws="$(fresh_copy)"
wf="$(find "$ws/.github/workflows" -name '*.yml' | head -n 1)"
printf '\n# probe\n      RUSTFLAGS: "--cap-lints warn"\n' >>"$wf"
run_case "--cap-lints in a workflow" 1 "$ws"

ws="$(fresh_copy)"
printf '\n// allow(deprecated) is confined to classic.rs\n' >>"$ws/$keys"
run_case "comment mentioning the allowance" 0 "$ws"

ws="$(fresh_copy)"
rm "$ws/$classic"
run_case "classic.rs missing" 2 "$ws"

ws="$(fresh_copy)"
rm "$ws/Cargo.toml"
run_case "workspace manifest missing" 2 "$ws"

if [ "$status" -ne 0 ]; then
    log "one or more negative controls FAILED"
    exit 1
fi
log "all negative controls passed"
