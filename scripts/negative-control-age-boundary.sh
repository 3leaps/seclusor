#!/usr/bin/env bash
# Negative controls for scripts/check-age-boundary.py.
# Each bypass must be rejected for the right reason: exit 1 for a boundary
# violation, exit 2 when the check cannot run. A pass on any of them fails.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUARD="$ROOT/scripts/check-age-boundary.py"
# Injected dependencies use the workspace's own age requirement, so they resolve
# from the same registry cache as the real dependency.
AGE_REQ="$(sed -n 's/^age = "\(.*\)"$/\1/p' "$ROOT/Cargo.toml" | head -n 1)"
if [ -z "$AGE_REQ" ]; then
    printf '[negative-control-age-boundary] cannot read the age requirement from Cargo.toml\n' >&2
    exit 2
fi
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
printf '\n[dependencies.upstream]\npackage = "age"\nversion = "%s"\n' "$AGE_REQ" >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "renamed dependency (package = \"age\")" 1 "$ws" --unlocked

ws="$(fresh_copy)"
insert_after_deps "$ws/crates/seclusor-keyring/Cargo.toml" 'age.workspace = true'
run_ws "workspace-inherited dependency (age.workspace = true)" 1 "$ws" --unlocked

ws="$(fresh_copy)"
insert_after_deps "$ws/crates/seclusor-codec/Cargo.toml" '  "age" = { workspace = true }'
run_ws "quoted, indented key" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf "\n[target.'cfg(windows)'.dependencies]\nage = \"%s\"\n" "$AGE_REQ" >>"$ws/crates/seclusor-codec/Cargo.toml"
run_ws "target-specific table for a non-host platform" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf '\n[dev-dependencies.upstream-age]\npackage = "age"\nversion = "%s"\n' "$AGE_REQ" >>"$ws/crates/seclusor/Cargo.toml"
run_ws "renamed dev-dependency" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf '\n[build-dependencies.age]\nworkspace = true\n' >>"$ws/crates/seclusor-ffi/Cargo.toml"
run_ws "build-dependency subtable" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf '\n[dependencies.upstream]\npackage = "age"\nversion = "%s"\n' "$AGE_REQ" >>"$ws/bindings/typescript/native/Cargo.toml"
run_ws "TypeScript addon workspace" 1 "$ws" --unlocked

ws="$(fresh_copy)"
rm -rf "$tmp/agewrap"
mkdir -p "$tmp/agewrap/src"
printf '[package]\nname = "agewrap"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nage = "%s"\n' "$AGE_REQ" >"$tmp/agewrap/Cargo.toml"
printf 'pub use age;\n' >"$tmp/agewrap/src/lib.rs"
printf '\n[dependencies.agewrap]\npath = "%s"\n' "$tmp/agewrap" >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "indirect route through another crate" 1 "$ws" --unlocked

ws="$(fresh_copy)"
grep -v '^age = ' "$ws/crates/seclusor-crypto/Cargo.toml" >"$tmp/crypto.toml"
mv "$tmp/crypto.toml" "$ws/crates/seclusor-crypto/Cargo.toml"
run_ws "seclusor-crypto no longer depends on age" 1 "$ws" --unlocked

ws="$(fresh_copy)"
printf '\n[dependencies.upstream]\npackage = "age"\nversion = "%s"\noptional = true\n' "$AGE_REQ" >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "optional (feature-gated) renamed dependency" 1 "$ws" --unlocked

ws="$(fresh_copy)"
rm -rf "$tmp/shadow"
mkdir -p "$tmp/shadow/src"
printf '[package]\nname = "seclusor-crypto"\nversion = "9.9.9"\nedition = "2021"\n\n[dependencies]\nage = "%s"\n' "$AGE_REQ" >"$tmp/shadow/Cargo.toml"
printf 'pub use age;\n' >"$tmp/shadow/src/lib.rs"
printf '\n[dependencies.shadow]\npackage = "seclusor-crypto"\npath = "%s"\n' "$tmp/shadow" >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "look-alike seclusor-crypto at another path" 1 "$ws" --unlocked

# --- the check cannot run (exit 2) ------------------------------------------
ws="$(fresh_copy)"
printf '\n[dependencies.upstream]\npackage = "age"\nversion = "%s"\n' "$AGE_REQ" >>"$ws/crates/seclusor-keyring/Cargo.toml"
run_ws "locked run with a stale lockfile" 2 "$ws"

run_ws "missing workspace root" 2 "$tmp/does-not-exist"

ws="$(fresh_copy)"
rm "$ws/crates/seclusor-crypto/Cargo.toml"
run_ws "seclusor-crypto manifest missing" 2 "$ws" --unlocked

run_cargo() {
    local name="$1" want="$2" cargo="$3"
    set +e
    CARGO="$cargo" python3 "$GUARD" >/dev/null 2>&1
    local rc=$?
    set -e
    check_rc "$name" "$want" "$rc"
}

run_cargo "cargo not runnable" 2 "$tmp/no-such-cargo"
run_cargo "cargo metadata fails" 2 false
run_cargo "cargo metadata output is not JSON" 2 echo

# Real metadata from this tree passes; each reshaping of it must refuse (2).
real_cargo="$(command -v cargo)"
reshape="$tmp/reshape-cargo"
cat >"$reshape" <<SH
#!/bin/sh
"$real_cargo" "\$@" | python3 -c '
import json, os, sys
d = json.load(sys.stdin)
m = os.environ["NC_MUTATION"]
nodes = d["resolve"]["nodes"]
if m == "none":
    pass
elif m == "drop-deps":
    del nodes[0]["deps"]
elif m == "null-deps":
    nodes[0]["deps"] = None
elif m == "drop-source":
    del d["packages"][0]["source"]
elif m == "empty-nodes":
    d["resolve"]["nodes"] = []
elif m == "drop-node":
    del nodes[-1]
elif m == "null-resolve":
    d["resolve"] = None
elif m == "false-source":
    d["packages"][0]["source"] = False
elif m == "empty-source":
    d["packages"][0]["source"] = ""
elif m == "empty-name":
    d["packages"][0]["name"] = ""
elif m == "drop-members":
    del d["workspace_members"]
elif m == "unknown-member":
    d["workspace_members"].append("path+file:///nowhere#ghost@0.0.0")
else:
    sys.exit("unknown mutation " + m)
json.dump(d, sys.stdout)
'
SH
chmod +x "$reshape"
for mutation in none drop-deps null-deps drop-source empty-nodes drop-node null-resolve \
    false-source empty-source empty-name drop-members unknown-member; do
    want=2
    [ "$mutation" = none ] && want=0
    set +e
    NC_MUTATION="$mutation" CARGO="$reshape" python3 "$GUARD" >/dev/null 2>&1
    rc=$?
    set -e
    check_rc "metadata reshaped: $mutation" "$want" "$rc"
done

if [ "$status" -ne 0 ]; then
    log "one or more negative controls FAILED"
    exit 1
fi
log "all negative controls passed"
