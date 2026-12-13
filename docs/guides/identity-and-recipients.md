# Identity Files and Recipients

Seclusor uses [age](https://age-encryption.org/) encryption, which has two
complementary concepts: **identities** (private keys for decryption) and
**recipients** (public keys for encryption).

## Identities

An identity file contains one or more age secret keys. It is the private
half of an age keypair — anyone who has the identity file can decrypt
secrets encrypted to the corresponding recipient.

```
# created: 2026-03-30T12:00:00Z
# public key: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
AGE-SECRET-KEY-1QFWZNC...
```

### Generating an identity

```bash
# Passphrase-protected (recommended for non-ephemeral environments):
seclusor keys age identity generate --output ~/.config/seclusor/identity.txt --passphrase

# Plaintext (for automated pipelines with hardware-secured storage):
seclusor keys age identity generate --output ~/.config/seclusor/identity.txt
```

Both forms print the corresponding recipient (public key) to stdout.
Share the recipient freely; keep the identity file private.

### File permissions

On **Unix** (Linux, macOS), identity files must have mode `0600` (read/write
for owner only) **and** be owned by the current user. Seclusor enforces both
checks before loading — wrong mode or ownership fails with a clear error
that never includes key material. Generated identity files are created with
`0600` atomically. On **macOS**, seclusor also clears inherited extended ACLs
before writing new private files, rejects parent directories whose ACL grants
non-owner write/`add_file`/`delete_child` access, and warns on `stderr` (`ls -le`
/ `chmod -N <path>`) if an existing identity file carries a non-owner extended
ACL grant.

On **Windows**, there is no equivalent mode/ownership preflight. Protect
identity files using NTFS ACLs or by storing them in a user-only directory.

### File size limit

Identity files are limited to 1 MB. This is a safety check against
accidentally passing a large file.

### Path restrictions

Seclusor refuses to write identity files under the repository root
(pathguard). This prevents accidentally committing private keys. Store
identity files outside your repository — `~/.config/seclusor/` is a
good default.

### Passphrase-protected identities

A passphrase-protected identity file encrypts the secret key at rest using
age's scrypt passphrase mode. The public key remains visible in a header
comment so you can encrypt without decrypting the identity. This is the
equivalent of an SSH key with a passphrase.

```
# This is a passphrase-protected seclusor identity file.
# Public key: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
# To use this identity, you will be prompted for a passphrase.
-----BEGIN AGE ENCRYPTED FILE-----
<scrypt-encrypted identity>
-----END AGE ENCRYPTED FILE-----
```

When you use a protected identity, seclusor detects the format
automatically and prompts for the passphrase. For non-interactive
environments (CI, automation), provide the passphrase via:

| Channel              | Flag                     | Use case                       |
| -------------------- | ------------------------ | ------------------------------ |
| Interactive prompt   | `--passphrase`           | Developer workstation          |
| Environment variable | `--passphrase-env VAR`   | CI/automation                  |
| File                 | `--passphrase-file PATH` | Local dev (0600, owned by you) |
| Stdin pipe           | `--passphrase-stdin`     | Automation chaining            |

Only one passphrase channel can be used per command. If a protected identity
is detected and no channel is specified, seclusor auto-prompts if a terminal
is available.

**When to use each**:

- **Passphrase-protected**: shared infrastructure, backups, laptops,
  compliance environments — anywhere the identity file might be exposed
- **Plaintext**: automated pipelines with hardware-secured storage,
  ephemeral environments where passphrase management adds friction
  without security benefit

**Migrating to passphrase-protected**: protect the existing file in place
with `keys age identity change-passphrase` (below). The identity and its
recipient stay the same, so nothing needs rekeying. If the plaintext file
may already have been copied (backups, shared disks, a repository), treat
the identity as exposed instead: generate a new protected identity, add the
new recipient to your recipient set, and rekey existing secrets.

### Changing the passphrase

`keys age identity change-passphrase` re-encrypts an identity file under a
new passphrase, in place. It also protects a plaintext identity file (supply
no current passphrase). The identity and its `age1...` recipient do not
change, and no ciphertext is touched.

```bash
# Interactive: prompts for the current passphrase (if protected), then the new one twice
seclusor keys age identity change-passphrase \
  --identity-file ~/.config/seclusor/identity.txt

# Non-interactive
seclusor keys age identity change-passphrase \
  --identity-public-key age1... \
  --current-passphrase-file ~/.config/seclusor/current.pass \
  --new-passphrase-env NEW_IDENTITY_PASSPHRASE --json
```

Each passphrase has its own channel set: `--current-passphrase-{prompt,env,file,stdin}`
and `--new-passphrase-{prompt,env,file,stdin}`. At most one of them may read
stdin. Line endings are normalized as for `--passphrase-*` (the environment
channel is taken verbatim). An empty new passphrase, or one equal to the
current passphrase, is refused.

Before anything is written, seclusor checks the file (pathguard, `0600`,
owner, size), decrypts it, checks that every `# public key:` comment names an
identity the file actually holds, re-encrypts it, and decrypts the result
with the new passphrase to confirm the same recipients come back.
`--dry-run` runs all of those checks and writes nothing. The commit is an
atomic replace that refuses to proceed if the file changed since it was read;
no plaintext temporary file and no backup are created.

stdout carries the recipients only (one per line, or a JSON report with
`--json`, see `schemas/seclusor/v1.1.0/identity-change-passphrase.schema.json`).
Warnings and status go to stderr.

> **This is not a remedy for a compromised identity.** It changes protection
> on this file only. Existing copies of the file remain usable with their old
> passphrase, and no recipient is revoked. If an identity may be compromised,
> generate a new identity and rekey affected secrets
> (see [Key management](key-management.md)).

### Selecting an identity

Decryption commands accept **exactly one** of these selectors (Clap conflict;
not silent precedence):

| Flag                              | Meaning                                                          |
| --------------------------------- | ---------------------------------------------------------------- |
| `--identity-file <path>`          | Explicit path to an identity file (repeatable)                   |
| `--identity-public-key <age1...>` | Look up the identity file whose header advertises this recipient |

`--identity-public-key` is validated as a well-formed age recipient (`age1...`)
at argument parse time. Secret identity material (`AGE-SECRET-KEY-...`) is
never accepted on the CLI.

#### Public-key discovery (bounded)

Lookup uses **public header metadata only** (`# public key: age1...` /
`# Public key: age1...`, case-insensitive). It does **not** decrypt candidate
identity files while searching. After a unique path match, only that file is
loaded (with the usual permission/ownership preflight and optional passphrase
channels). After load, seclusor verifies that a loaded identity actually
derives the requested public key (header comments are untrusted).

Search roots are **bounded** and non-recursive. Seclusor never walks `$HOME`,
`$PATH`, or arbitrary environment-driven trees.

For each config root:

1. `<config>/identities/` — any non-hidden **regular file** (not a symlink)
2. `<config>/` itself — only compatibility filenames:
   `identity`, `identity.txt`, `identity*.txt`, `*.identity` (case-insensitive)

**Config root resolution** (primary first):

1. Absolute `$XDG_CONFIG_HOME/seclusor` when set (relative values are ignored)
2. Platform primary:
   - **macOS**: `~/Library/Application Support/seclusor`
   - **Linux / other Unix**: `~/.config/seclusor`
   - **Windows**: `%APPDATA%\seclusor` (fallback: `%USERPROFILE%\.config\seclusor`)
3. **macOS compatibility root** (only when absolute `XDG_CONFIG_HOME` is
   **unset**): `~/.config/seclusor`

On macOS, setting an absolute `XDG_CONFIG_HOME` **replaces** Application
Support as the discovery root — it is not additive, and the
`~/.config/seclusor` compatibility root is also suppressed in that case.

**Symlinks**: discovery **skips** symlinks (`DirEntry` file-type check does
not follow links). Explicit `--identity-file` still opens the path you pass
(and thus may follow a symlink). If you symlink an identity into a discovery
root, `--identity-public-key` will not find it; use `--identity-file` or place
a regular file in a documented root.

**Ambiguity / no match**: two files advertising the same public key is a hard
error listing both paths; zero matches is a hard error. There is no
decrypt-everything fallback.

```bash
# Explicit path
seclusor secrets list --file secrets.age --identity-file ~/.config/seclusor/identity.txt

# Public-key lookup (file must live under a discovery root with a public-key comment)
seclusor secrets list --file secrets.age --identity-public-key age1...your-recipient...
```

## Recipients

A recipient is an age public key, formatted as `age1...`. It is the public
half of an age keypair — anyone can encrypt to a recipient, but only the
holder of the corresponding identity can decrypt.

### Providing recipients

Recipients can come from three sources:

| Source          | Flag                  | Example                                   |
| --------------- | --------------------- | ----------------------------------------- |
| Directly        | `--recipient`         | `--recipient age1ql3z7hjy...`             |
| From a file     | `--recipient-file`    | `--recipient-file recipients.txt`         |
| From an env var | `--recipient-env-var` | `--recipient-env-var SECLUSOR_RECIPIENTS` |

Multiple `--recipient` and `--recipient-file` flags can be specified for
multi-recipient encryption; recipients are deduplicated in first-seen order.
Any holder of any listed identity can decrypt the result.

Recipient files use the same format as identity files: one key per line,
`#` comments, blank lines ignored.

### Finding your recipient

When you generate an identity, the corresponding recipient is printed to
stdout. You can also extract it from an existing identity file:

```bash
grep -i '^# public key:' ~/.config/seclusor/identity.txt
```

## How they work together

```
                    ┌──────────────┐
  encrypt ─────►   │   recipient  │   (public key: age1...)
                    │  (age1...)   │
                    └──────┬───────┘
                           │
                           ▼
                    ┌──────────────┐
                    │  ciphertext  │   (encrypted secret)
                    └──────┬───────┘
                           │
                           ▼
                    ┌──────────────┐
  decrypt ─────►   │   identity   │   (private key: AGE-SECRET-KEY-...)
                    │  (secret)    │
                    └──────────────┘
```

- **Encrypting** (`bundle encrypt`, `inline encrypt`): requires one or more
  `--recipient` flags. No identity needed.
- **Decrypting / encrypted reads** (`get`, `list`, `validate`, `export-env`,
  `run`, `bundle decrypt`, `inline decrypt`): require `--identity-file` or
  `--identity-public-key` when the input is a bundle (and for full inline
  decryption). See [CLI reference](cli-reference.md) for validate modes.
- **Converting** (`convert`): requires both — identity to decrypt the
  source, recipient to re-encrypt in the target format.

## Multi-recipient encryption

Encrypt to multiple recipients so that any of their identities can decrypt:

```bash
seclusor secrets bundle encrypt \
  --input secrets.json \
  --output secrets.age \
  --recipient age1ql3z7hjy...alice... \
  --recipient age1xyz...bob...
```

Both Alice and Bob can decrypt `secrets.age` with their respective identity
files. To change who can decrypt, re-encrypt with a different recipient set
(rekeying — `seclusor secrets rekey`, and library APIs).

## Post-quantum recipients

A hybrid recipient (`age1pq1...`) combines ML-KEM-768 with X25519 and is
post-quantum. A classic recipient (`age1...`) is X25519 only. A file is
encrypted to one kind or the other.

- **Encrypting to classic recipients** works and prints one warning on
  stderr per command.
- **Requiring post-quantum recipients:** pass `--require-pq` or set
  `SECLUSOR_REQUIRE_PQ=1`. A command that would encrypt to a classic
  recipient is then refused before it writes anything. For
  `SECLUSOR_REQUIRE_PQ`, `1` requires post-quantum recipients and `0`, an
  empty value or unset does not; any other value is an error in a command that
  encrypts to classic recipients or reports classic drift. The flag takes
  precedence over the variable. `AGE_PQC_REQUIRED` has no effect on seclusor.
- **Silencing the warning** (for example in CI during a migration): set
  `SECLUSOR_PQ_WARNINGS=SILENCE_I_KNOW_CLASSIC_IS_NOT_POST_QUANTUM`. Only
  that exact value silences it, it silences only this warning, and it never
  overrides `--require-pq`.
- **Decrypting** classic files always works.
- **Secrets documents** (bundle and inline) accept hybrid recipients. A
  document holding hybrid keys is written as schema `v1.2.0`, which releases
  before v0.3.0 refuse to read. A document rekeyed back to classic recipients
  returns to `v1.1.0` (or `v1.0.0` without `recipients` metadata).
- **Inline documents and many hybrid recipients:** every inline value carries
  its own header, with one stanza per recipient, and a hybrid stanza is much
  larger than a classic one. Under the 2 MiB document limit, an inline document
  holds roughly 830 values at 1 hybrid recipient, 310 at 3, 98 at 10 and 14 at
  64 (40-character values; longer values such as certificates or keys reach
  the limit sooner). A write that would exceed the limit is refused before
  anything is written. Use inline for a few recipients and a bundle for teams:
  `seclusor secrets convert --from inline --to bundle`.
- **Reports:** `secrets validate`, `secrets blob verify` and the
  `blob rekey-batch` plan note classic or mixed recipients on stderr. With
  `--require-pq`, `validate` and `blob verify` exit non-zero on them.
- `AGE_PQC_REQUIRED` and `AGE_PQC_WARNINGS` are settings of the `rage` tool.
  seclusor does not read them: whatever their value, including one `rage`
  refuses to run with, seclusor's behaviour is unchanged.

Re-encrypting to hybrid recipients protects a secret from then on. A secret
whose classic ciphertext may already have been copied, for example from any
shared or public repository history, should itself be rotated.

## Common workflows

### Single developer

```bash
# One-time setup
seclusor keys age identity generate --output ~/.config/seclusor/identity.txt
# Note the age1... recipient printed to stdout

# Encrypt
seclusor secrets bundle encrypt \
  --input secrets.json --output secrets.age \
  --recipient age1...your-recipient...

# Decrypt and use
seclusor secrets run \
  --file secrets.age \
  --identity-file ~/.config/seclusor/identity.txt \
  --project myapp \
  -- ./my-command
```

### Team sharing

Each team member generates their own identity. Collect all recipients into
a shared file:

```
# recipients.txt — commit this to the repo
# alice
age1ql3z7hjy...
# bob
age1xyz...
```

Encrypt for the team:

```bash
seclusor secrets bundle encrypt \
  --input secrets.json --output secrets.age \
  --recipient-file recipients.txt
```

Any team member can decrypt with their own identity file.

Treat `recipients.txt` as an integrity-sensitive encryption input. During
rotation, pass an explicit `--write-recipients recipients.txt` to `rekey` so
the canonical post-rekey set is atomically refreshed before the next encrypted
value write. Supplying `--recipient-file recipients.txt` alone never rewrites
that input. Seclusor compares explicit recipients with schema v1.1.0 document
metadata and refuses a stale set while showing the public-key delta, but the
file itself is not authenticated.

Recipient keys are public data, not secret identity material. Fresh recipient
lists use Unix mode `0644` subject to umask, while replacements preserve the
existing mode. The encrypted output commits before the separately named list;
if the second write fails, seclusor exits nonzero and explicitly reports the
partial-success state.

## Platform notes

| Platform | Permission enforcement              | Notes                                                       |
| -------- | ----------------------------------- | ----------------------------------------------------------- |
| Linux    | `0600` enforced                     | `chmod 600 identity.txt`                                    |
| macOS    | `0600` enforced + extended ACL scan | Clears inherited ACLs on create; warns on load (`chmod -N`) |
| Windows  | Not enforced                        | Use NTFS ACLs or user-only directory                        |

`change-passphrase` follows the same table. On Windows, as for
`identity generate`, seclusor does not check or set ACLs on the identity
file; the in-place replace keeps the existing file's ACL and attributes.

## Troubleshooting protected identities

When decrypting with a passphrase-protected identity:

- **`wrong passphrase or corrupted identity file`** means seclusor could
  not unlock the identity file with the supplied passphrase.
- **`... uses scrypt work factor N, above the maximum of 22`** means the
  file asks for more passphrase-hashing work than seclusor accepts, so it
  was refused before the passphrase was tried. This release writes factor
  18, but earlier seclusor releases chose the factor by timing the local
  machine, so a fast machine could write a higher one; other age tools can
  be configured to. Open the identity with the release or tool that wrote
  it, then protect it again with this release's
  `keys age identity change-passphrase`.
- **`decryption failed`** means the identity unlocked successfully, but
  it does not match the ciphertext's recipient set.

In migration workflows, this usually means you are trying an old identity
against ciphertext encrypted for a new recipient.

## See also

- [Workflow Scenarios](scenarios/index.md) — end-to-end guides for common use cases
- [Team Recipients](scenarios/team-recipients.md) — multi-recipient team workflows
- [CI/Automation](scenarios/ci-automation.md) — passphrase channels in non-interactive pipelines
- [Security model](security.md) — threat model, safety defaults, and
  secret handling
- [CLI reference](cli-reference.md) — full command and flag documentation
- [Key management guide](key-management.md) — rekeying and recipient rotation
- [App Note 01](../appnotes/01-git-armored-storage.md) — storing encrypted
  files in git
