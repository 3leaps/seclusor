# seclusor Schema v1.2.0

An additive revision of the secrets-document schema. It allows hybrid post-quantum
recipients.

## Changes from v1.1.0

- `schema_version` enum value: `"v1.2.0"`.
- `recipients` items may be classic X25519 keys (`age1…`) or hybrid ML-KEM-768 + X25519
  keys (`age1pq1…`). The item pattern is unchanged.
- Each `recipients` item has `maxLength: 4096`. A hybrid key is 1,959 characters.
- A `recipients` array holds a single key kind: all hybrid or all classic, never both.

## When a document is v1.2.0

The schema version is worked out again on every write:

- A document is stamped `v1.2.0` if it holds hybrid keys anywhere: in its `recipients`
  metadata, in the header of any inline value, or (for a bundle) in the recipients the
  bundle is encrypted to. This applies even when the document has no `recipients`
  metadata.
- A document without hybrid keys keeps or returns to `v1.1.0` if it records
  `recipients`, or `v1.0.0` if it does not. Rekeying a hybrid document to classic
  recipients therefore produces a document that older releases can read again.
- Plaintext JSON written by decrypting a document holds no ciphertext and is never
  stamped `v1.2.0`.

## Compatibility

- Runtime validation accepts v1.0.0, v1.1.0 and v1.2.0 documents.
- Documents whose `recipients` include a hybrid key **must** declare
  `schema_version: "v1.2.0"`.
- Older releases reject `v1.2.0` documents as an unsupported schema version. This is
  fail-closed: they could not decrypt hybrid ciphertext anyway.
- Inline documents keep the 2 MiB size limit. Every inline value carries its own age
  header, with one stanza per recipient, and a hybrid stanza is much larger than a
  classic one. A document that would exceed the limit is refused before anything is
  written, and the error names the bundle codec as the remedy.
