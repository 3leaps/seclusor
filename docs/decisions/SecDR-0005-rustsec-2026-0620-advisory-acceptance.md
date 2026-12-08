# SecDR-0005: Acceptance of RUSTSEC-2026-0620 for curve25519-dalek 4.1.3 (age X25519 path)

Status: Closed (2026-12-07)  
Date: 2026-12-04

## Context

**RUSTSEC-2026-0620** (2026-11-29, category `crypto-failure`, `x86_64` only)
reports that the **AVX-512 backend** of `curve25519-dalek` can produce incorrect
results for scalar multiplication on an attacker-chosen Edwards or Ristretto
point. Affected versions are `1.1.0` through `5.0.0`; the only patched release
line is `>= 5.1.0`. The `serial`, `fiat`, and `simd` (AVX2) backends are not
affected. The advisory states that the x-only (Montgomery) multiplication used
by `x25519-dalek` is unaffected.

seclusor resolves two `curve25519-dalek` instances:

| Instance              | Path                                                  | Surfaces                | Disposition                                                                                                                              |
| --------------------- | ----------------------------------------------------- | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `5.0.0` → **`5.1.0`** | `seclusor-crypto` (`signing`) → `ed25519-dalek 3.0.0` | root                    | **Remediated in the lockfile** in the same change as this record; committed Go prebuilt archives refresh at the next release (see below) |
| `4.1.3`               | `age 0.11.5` → `x25519-dalek 2.0.1`                   | root, TypeScript native | **Accepted** under this record                                                                                                           |

No patched `4.x` release exists, and `age 0.11.x` / `x25519-dalek 2.0.x` cannot
resolve to `curve25519-dalek 5.x`. Per Crucible **EPR-0001** §3 and
[SecDR-0003](SecDR-0003-rustsec-2026-0173-advisory-acceptance.md) /
[SecDR-0004](SecDR-0004-rustsec-2026-0374-advisory-acceptance.md), a residual
advisory needs its own dated, revisit-conditioned decision record.

### Existing built artifacts

The lockfile update does not rebuild artifacts that are already committed or
published. The prebuilt Go static libraries in
`bindings/go/seclusor/lib/<platform>/libseclusor_ffi.a` (built for `v0.2.3`)
contain `curve25519-dalek 5.0.0` and `ed25519-dalek 3.0.0`, and default CGo
linking uses those archives without rebuilding Rust. They were built with the
pinned stable toolchain and no CPU-feature or backend overrides; for `5.0.0`,
the AVX-512 backend requires an explicit backend cfg or compile-time
`avx512ifma`/`avx512vl` target features, and inspection of the `x86_64`
archives shows only the AVX2 backend. They are therefore not considered exposed,
but they are not remediated by this change: they are replaced by the standard
Go prebuilt-archive refresh for the next release, built from a lock that
resolves `curve25519-dalek >= 5.1.0`. Release binaries already published for
`v0.2.3` and earlier are covered by the same build-configuration argument.

## Decision

seclusor **accepts** `RUSTSEC-2026-0620` for the `curve25519-dalek 4.1.3`
instance only, under the conditions below.

### 1) Scope of acceptance

- Advisory: **RUSTSEC-2026-0620** (`curve25519-dalek`, AVX-512 backend).
- Instance: `curve25519-dalek 4.1.3`, reached only through
  `age -> x25519-dalek`, in the root `Cargo.lock` and
  `bindings/typescript/native/Cargo.lock`.
- Not in scope: any `curve25519-dalek 5.x` instance. The signing path must stay
  on a patched release (`>= 5.1.0`).

### 2) Why accepted

- **Unaffected operation.** `age` uses `curve25519-dalek 4.1.3` only through
  `x25519-dalek`. Attacker-influenced points (recipient public keys and stanza
  ephemeral shares) reach only Montgomery x-only scalar multiplication, which
  the advisory identifies as unaffected. The only Edwards arithmetic on this
  instance is fixed-basepoint multiplication
  (`EdwardsPoint::mul_base_clamped(..).to_montgomery()`) when `x25519-dalek`
  derives a public key; it operates on the trusted curve basepoint, not on an
  attacker-chosen point. No Ristretto arithmetic is used on this instance.
- **Backend not reachable in seclusor builds.** For `4.0.0`–`4.1.3`, the
  AVX-512 backend is selected only when the crate is compiled with a **nightly**
  toolchain. seclusor builds and releases with a pinned **stable** toolchain and
  sets no `curve25519_dalek_backend` cfg, `target-cpu`, or AVX-512
  `target_feature` flags. (The optional `make miri` target uses nightly only to
  interpret tests; it produces no shipped artifact.)
- **No safe upgrade path within `age 0.11.x`.** Moving off `4.1.3` requires the
  `age` upgrade already planned for the v0.3.0 dependency-graph review.

### 3) Enforcement (fail-closed)

- Explicit ID-pinned entry in `deny.toml` and matching
  `--ignore RUSTSEC-2026-0620` flags on both `cargo audit` invocations in
  `make ci-security` (root and TypeScript native locks), run on every PR
  (`ci.yml`) and daily (`security-audit.yml`).
- Because the RustSec ignore is per advisory ID, not per crate version, the
  `5.x` instance is held to a patched release by the full-identity
  `(name, version, source, checksum)` pin for `curve25519-dalek 5.1.0` in
  `ci/parity-manifest.toml`. Any change to that instance, including a
  regression to `5.0.0`, fails `make parity-check` until the manifest is
  regenerated and reviewed. `make parity-check` runs inside both `make ci`
  (and therefore `make pr-final`) and `make ci-security` (and therefore the
  daily scheduled audit), so the version boundary is enforced wherever the
  ignore is applied.

### 4) Owner and revisit

- Owner: seclusor maintainers (`secrev` gate).
- **Revisit at the v0.3.0 `age` upgrade or by 2027-03-04, whichever comes
  first.**
- **2026-12-07 closure:** the move to `age 0.13.0` replaces `x25519-dalek 2.0.1`
  with `3.0.0`, and no `curve25519-dalek` below `5.1.0` remains in either lock
  (both resolve `5.1.0` only). The removal condition in §5 is met; the
  `deny.toml` ignore and both `--ignore` flags are removed in the same change.

### 5) Removal condition

Remove `RUSTSEC-2026-0620` from `deny.toml` and both `cargo audit` invocations
in the same commit as soon as no `curve25519-dalek` version below `5.1.0`
remains in either lock. This acceptance is void, and the finding must be treated
as unignored, if any of the following becomes true:

- seclusor builds or releases with a nightly toolchain, a
  `curve25519_dalek_backend` cfg, `-C target-cpu=native`, or AVX-512
  `target_feature` flags;
- seclusor code or a newly resolved dependency uses the `4.1.3` instance for
  Edwards or Ristretto scalar multiplication on a point other than the fixed
  curve basepoint;
- the advisory is amended to include X25519 / Montgomery operations.

## Consequences

- `curve25519-dalek` on the Ed25519 signing path moves to the patched `5.1.0`
  in the lockfile; committed Go prebuilt archives pick it up at the next
  release's archive refresh.
- `deny.toml` and `make ci-security` enumerate three accepted advisories
  (`RUSTSEC-2026-0173`, `RUSTSEC-2026-0374`, `RUSTSEC-2026-0620`), each pinned
  by ID with its own record.
- Downstream crates that depend on seclusor crates resolve their own lockfile;
  they should resolve `curve25519-dalek >= 5.1.0` and should not enable the
  AVX-512 backend on `4.x`.

## Related Decisions

- [ADR-0002](ADR-0002-age-as-default-encryption-backend.md)
- [SecDR-0003](SecDR-0003-rustsec-2026-0173-advisory-acceptance.md)
- [SecDR-0004](SecDR-0004-rustsec-2026-0374-advisory-acceptance.md)
- Crucible **EPR-0001** — published-artifact dependency integrity
