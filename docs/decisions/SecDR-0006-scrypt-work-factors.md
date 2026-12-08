# SecDR-0006: Fixed scrypt work factors for passphrase encryption

Status: Accepted  
Date: 2026-12-07

## Context

seclusor uses age's scrypt mode for passphrase-protected identity files and
passphrase bundles. Each file records its scrypt work factor (`log2 N`) in its
header, so every reader must accept the factor its writer chose. Opening a file
costs CPU and memory set by that factor, and this cost is paid before the
passphrase can be checked.

## Decision

- seclusor writes work factor **18**.
- seclusor opens files with work factor up to **22** (about 4 GiB of memory)
  and refuses higher factors with `CryptoError::ScryptWorkFactorTooHigh`.
- Both values are fixed constants in `seclusor-crypto` and match the age
  reference implementation, so files move freely between seclusor and other
  age tools.
- Tests assert both values as literals.

## Changing the values

- **Write factor:** 18 is the floor. The write factor may rise to any value
  at or below the accepted maximum. Existing files keep their factor until
  re-encrypted. Re-protecting an identity file with
  `keys age identity change-passphrase` writes the current factor;
  passphrase bundles require separate re-encryption.
- **Accepted maximum:** raising it keeps every existing file readable and
  raises the cost a single input can demand. Lowering it makes files above the
  new value unreadable, so it ships with a release note and a recovery path.
- A change updates the constants, the tests, the protected-identity
  troubleshooting guide and the changelog in the same commit.

## Owner and revisit

- Owner: seclusor maintainers (`secrev` gate).
- Revisit at each `age` upgrade and whenever the reference implementation
  changes its values.
