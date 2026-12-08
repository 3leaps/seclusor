# SecDR-0004: Acceptance of RUSTSEC-2026-0374 (basic-toml unmaintained)

Status: Accepted  
Date: 2026-11-13

## Context

seclusor's advisory gates (`cargo deny check advisories` and `cargo audit`) flag
**RUSTSEC-2026-0374**: the `basic-toml` crate (`v0.1.10`) is **unmaintained**
(repository archived following its March 2025 release). Like
[SecDR-0003](SecDR-0003-rustsec-2026-0173-advisory-acceptance.md)
(`RUSTSEC-2026-0173`), this is an informational "unmaintained" advisory, not a
report of a known vulnerability.

`basic-toml` enters **transitively and at compile time only**, through the same
`age` localization proc-macro dependency chain documented in `SecDR-0003`:

```text
age -> i18n-embed-fl (proc-macro) -> i18n-config -> basic-toml
age -> i18n-embed -> i18n-embed-impl (proc-macro) -> i18n-config -> basic-toml
```

`cargo tree -e features -i basic-toml` confirms `i18n-config v0.4.8` (invoked by
the `i18n-embed-fl` and `i18n-embed-impl` proc-macros during `age` compilation)
as its sole parent. It executes only at build time to parse upstream `i18n.toml`
configuration and is **not linked into any shipped runtime binary or static
library**.

Both committed dependency graphs are affected because both compile `age v0.11.5`:

- root `Cargo.lock` — the CLI and FFI/Go static libraries
- `bindings/typescript/native/Cargo.lock` — the TypeScript native addon

Per Crucible **EPR-0001** §3 and `SecDR-0003`, any additional accepted residual
advisory requires its own dated, revisit-conditioned security decision record
rather than stretching an existing exception.

## Decision

seclusor **accepts** `RUSTSEC-2026-0374` as a bounded build-time residual under
the conditions below.

### 1) Scope of acceptance

- Advisory: **RUSTSEC-2026-0374** (`basic-toml`, unmaintained).
- Affected graphs: root `Cargo.lock` and `bindings/typescript/native/Cargo.lock`.
- Nature: **compile-time-only** transitive dependency of proc-macros in the
  `age -> i18n-embed* -> i18n-config` chain; **not** present in any shipped
  runtime artifact.
- Class: **unmaintained** flag; **no known vulnerability**.

### 2) Why accepted

- **No safe upgrade path within `age 0.11.x`.** `age v0.11.5` unconditionally
  depends on `i18n-embed` / `i18n-embed-fl`, and no compatible `i18n-config`
  `0.4.x` release drops `basic-toml`.
- **No runtime exposure.** `basic-toml` parses static crate localization
  metadata during proc-macro expansion only and does not process untrusted
  inputs or ship in compiled artifacts.

### 3) Enforcement (fail-closed)

- Explicit ID-pinned entry in `deny.toml` (`RUSTSEC-2026-0374`). No wildcard
  or crate-wide suppression is used. (`RUSTSEC-2026-0173` was pinned alongside it
  until `SecDR-0003` closed on 2026-12-07.)
- Matching `--ignore RUSTSEC-2026-0374` flags on both `cargo audit` invocations
  in `make ci-security` (root `Cargo.lock` and
  `bindings/typescript/native/Cargo.lock`), run on every PR (`ci.yml`) and daily
  on schedule (`security-audit.yml`).

### 4) Owner and revisit

- Owner: seclusor maintainers (`secrev` gate).
- **Revisit at the `v0.3.0` (`age 0.12`) migration boundary or by 2027-02-13,
  whichever comes first** (aligned with the `SecDR-0003` revisit schedule).
- **2026-12-07 revisit (`age 0.13.0`):** `basic-toml 0.1.10` is still resolved
  (`age 0.13.0 -> i18n-embed-fl 0.10.1 -> i18n-config 0.4.8 -> basic-toml`), with
  no upstream removal path in `age 0.13`. The acceptance stands; revisit at the
  next `age` upgrade or by 2027-02-13, whichever comes first.

### 5) Removal condition

Remove `RUSTSEC-2026-0374` from `deny.toml` and both `cargo audit` invocations
in the same commit as soon as `age` or `i18n-config` resolves off `basic-toml`.
If a **vulnerability** (not merely an unmaintained status) is ever disclosed
against `basic-toml`, this acceptance is immediately void and must be treated as
an unignored finding.

## Consequences

- `deny.toml` and `make ci-security` explicitly enumerate the build-time `age`
  localization proc-macro residual (`RUSTSEC-2026-0374` per `SecDR-0004`) across
  both locks. `RUSTSEC-2026-0173` (`SecDR-0003`) is closed and no longer ignored.
- Any newly disclosed advisory outside that exact ID continues to fail CI and
  scheduled audits immediately.

## Related Decisions

- [ADR-0002](ADR-0002-age-as-default-encryption-backend.md)
- [SecDR-0003](SecDR-0003-rustsec-2026-0173-advisory-acceptance.md)
- Crucible **EPR-0001** — published-artifact dependency integrity
