# Vault security model

This page summarises what Vault protects, how, and what it leaves out. The full design, with every rule and its
reasoning, is the specification:
[Vault design spec](https://github.com/carmelosantana/kanboard-plugins/blob/master/docs/specs/2026-11-18-vault-plugin-design.md)
(see its *Addenda (as built)* section for where the code refines it).

## Threat model

### What Vault defends against

| Threat | What holds |
|---|---|
| **A stolen database backup, with `config.php` and the environment.** | Nothing in a *current* backup decrypts without a user's vault passphrase (and hardware key, if enrolled), except entries shared with Server when the backup also holds the Server key file (see *Server sharing* below). There is no app-wide master key: every user's private key is wrapped by a key derived from their own passphrase, and the session table holds the unlocked key only under a random key that lives in the user's cookie. A test dumps a populated database and checks that no fixture plaintext appears in it. |
| **A leaked agent API token.** | On its own it opens nothing. Each agent also needs its vault key (header `X-Kanboard-Vault-Key`), which Vault never stores. Vault requires the Basic-auth password to be the API token, not a login password. Failed vault keys are throttled per agent and client IP, so a leaked token used from another address can't lock out the real agent's vault key. |
| **Curious authenticated users, Kanboard admins included.** | They can't read entries that weren't shared with them, or whose share was revoked or expired. Resetting a user's login password or minting their API token gains nothing. There is no admin vault viewer. The org recovery key, when the admin enables it, is the stated exception. |
| **Interception of a one-time link after use.** | A burned or expired link yields nothing. Knowing only the link's id (from an access log, say) can't burn it, and link previews can't either: revealing needs a click and a capability that lives only in the URL fragment. |
| **Online guessing** of passphrases, recovery codes, agent vault keys and share links. | Atomic rate buckets run before any Argon2 work, with per-user back-off (from one minute, doubling, capped at one hour), per-IP limits, and a cap on concurrent derivations. Failures answer one generic message. |

### What Vault does not defend against

- **A compromised server or PHP process.** The server decrypts in memory for an unlocked user. Anyone with a shell,
  database write access or the right to install plugins can capture passphrases or swap code. Rolling back database
  rows counts as database write; there is no rollback protection.
- **A malicious plugin, or XSS on the Kanboard origin.** Script on the page acts as the unlocked user. Vault escapes
  every value, keeps its scripts page-local and its cookie `HttpOnly`, but other plugins' layout scripts still run on
  Vault pages. For strict isolation, run Vault on a dedicated install.
- **Historical backups.** A backup taken before a passphrase change, a hardware-key enrolment or a revocation stays
  decryptable with the credentials valid at the time. Rotation protects later data only.
- **Metadata.** Some of it is stored in plaintext by design. See *Metadata leakage* below.
- **A recipient who keeps what they read.** Revocation can't un-show a secret.
- **Malware on the user's device.**
- **Availability.** Starving the Argon2 slots, the install-wide vault lock that one-time-link reveals also take, and
  the Kanboard core lockout of agents after failed API logins (see the README) are denial-of-service concerns, not
  confidentiality ones.

### Server sharing

Server sharing (off by default) lets a plugin read one field of an entry with nobody unlocked, through the install's
Server principal. It narrows the backup promise by one deliberate act: an unlocked owner sharing one entry with
Server. Server's secret key is wrapped on the `vault_meta` row under a 32-byte key file (`VAULT_SERVER_KEY_FILE`)
that the database never holds.

| Threat | What holds |
|---|---|
| **A stolen backup without the Server key file.** | Nothing decrypts, as before. |
| **A stolen backup with the Server key file** (a data-directory backup on a plain install). | Only entries shared with Server decrypt. Entries shared only with people or agents stay closed. The deployment check stays red while the key file sits under `DATA_DIR`. |
| **A buggy plugin reading the wrong secret.** | Each Server share names its consumers and fields. Another name gets `consumer_not_allowed` or `field_not_allowed`. |
| **Silent or runaway use.** | Every read is audited as `server_read`, every refusal as `server_read_denied` with its reason. Reads are rate-limited per consumer and entry. The owner is emailed the first time each consumer reads each entry. |
| **A tampered key file.** | A key file with a looser mode, another owner, a symbolic link anywhere in its path, a hard link or the wrong size fails closed. Vault never repairs, creates on read or replaces it. PHP can't open a path by walking directory descriptors (no `openat`/`O_NOFOLLOW`), so Vault checks each component, opens by path and checks again: a different local user who can rename a directory above the key file can race a substitution between the two. The inode and wrap checks make that a denial of service, not key injection (Codex R3-02, accepted). Keep every directory above the key file root-owned and not group- or world-writable. |
| **A departed owner.** | Kanboard has no hook that can stop a user's deletion. Before it, the settings page and the owner's security page list entries at risk. After it, each Server-shared entry is an orphan, quarantined at once (`orphaned`) until an admin with a grant claims it (a full re-key) or an admin destroys it with step-up (the vault passphrase again). A deleted owner's entry that isn't shared with Server is never an orphan: claim and destroy run the purge's sweep first. |

What Server sharing does not defend against:

- **A compromised PHP process, or a malicious plugin.** It can read every entry shared with Server, as it can already
  read any unlocked user's entries. Every plugin runs in the same process and can claim any consumer name, so the
  consumer list, the rate buckets and the audit are **not** a boundary against it. This is an accepted risk (Codex
  SEC-02/03): plugins are trusted. An out-of-process broker is a follow-up on Floorboard.
- **Plaintext in PHP memory.** Every Server read puts the value in PHP memory. Vault zeroes its own copies where PHP
  allows, but it can't reach the copies a consumer makes.
- **A backup that contains the key file.** Keep the key file outside `DATA_DIR` and out of database backups.
- **Root on the box.**

`SecretValue`, what a read returns, makes a narrow claim. Its bytes live in a private static `WeakMap`, not a
property, so `var_dump`, `print_r`, `var_export`, `json_encode` and a printed trace show nothing, and it can't be
serialised, cloned or cast to a string. That stops a **wrapper** from leaking by accident. Vault's own copy is a
buffer nothing else shares, and it is zeroed (`sodium_memzero`) when the `SecretValue` is collected. The string
`reveal()` returns is a separate copy: ordinary PHP data, and Vault can't control its copies.

The key file is stricter than Matinee's `KeyStore`, which follows path components and repairs a loose mode with
`chmod`. Dropping that repair is a follow-up in Matinee.

### Server writes

With Server sharing enabled, an unlocked human owner can designate their group as a Server target and list the consumers
that may write there. An allowed consumer can create an entry while Vault is locked. The group owner owns the entry,
and Vault seals it to the group's recipients and to Server. Vault gives the creating consumer a Server read grant
for the fields it supplied. Server never gains write access to human-created entries, even when they are shared with
Server or moved into a target group.

To replace fields, the consumer must be on both the group's live target and the entry's live Server grant. Every
replacement field, including the field named in the ref, must already exist and be covered by the grant. The caller
must supply the current entry version. A stale version or pending re-key returns `conflict`. A pending re-key blocks
replacement until the owner's next unlock processes it. Revoking a target stops new entries and replacements in the
group. Existing Server read grants stay active until revoked one by one. A refused `write()` can still commit
idempotent housekeeping, such as sweeping expired grants or purging orphaned objects.

Create can refuse with `payload_invalid`, `server_off`, `no_target`, `not_found`, `orphaned`,
`consumer_not_allowed` or `server_key_unavailable`. Write can also refuse with `revoked`, `field_not_allowed`,
`conflict` or `not_shared`. See the [consumer refusal table](../README.md#refusals) for the conditions.

`create()` and `write()` have no rate limit in Vault 1.3.0. The calling plugin declares its own consumer identity.
The target allowlist and the read-grant allowlist constrain only plugins that report their own identity honestly.

The audit log records changes to a group's Server target with the actor, group ID, consumer names and a correlation ID.

| Audit action | When recorded |
|---|---|
| `server_target_grant` | The owner designates a target or changes its consumer list. |
| `server_target_revoke` | The owner revokes the target, the current owner replaces a previous owner's target, or Vault revokes it during an orphan sweep. |
| `server_create` | A permitted consumer creates an entry. The row records the consumer, entry ID, version, supplied field identifiers and optional job reference. Custom field identifiers are MACs. |
| `server_create_denied` | A create request is refused. The row records the group ID, consumer, optional job reference and refusal reason when available. |
| `server_write` | A permitted consumer replaces fields on a Server-created entry. The row records the entry ID, new version, consumer, updated field identifiers and optional job reference. Custom field identifiers are MACs. |
| `server_write_denied` | A write request is refused. The row records the entry ID, consumer, optional job reference and refusal reason when available. |

Vault keeps no version history for Server writes. Version history is planned for phase 2. The `server_write` row
records the new version. The old version is the recorded version minus one. Audit rows contain no titles or
credential values.

### Paired devices

Paired devices (off by default) let PowerBank Keys on a person's own computer read and change chosen groups while the
vault stays locked. A device is not a principal. It has its own X-Wing key pair, made on the device, and a random
256-bit token of which Vault stores a BLAKE2b hash. Vault seals the key of every object in the chosen groups to the
device, with its own context label, so a device id can't stand in for a person's.

| Threat | What holds |
|---|---|
| **A stolen backup.** | Nothing more decrypts. The backup holds the device's public key and a hash of its token. |
| **A stolen device token without the device's key.** | It returns ciphertext and opens nothing. It can still add, change and delete entries in groups the device may change, so remove the device. |
| **A stolen, unlocked computer.** | Everything in the device's groups is exposed, and nothing outside them. Removing a device works while the vault is locked. It stops the token at once and re-keys what the device could read, at once or at the owner's next unlock. |
| **Someone pairs a device of their own.** | A code works once, for 10 minutes, and only fetches approval. The person compares an 80-bit fingerprint, and approving asks for the vault passphrase again and a hardware-key touch for a person who has keys. The approval names the full hash of the key that was shown. The person is emailed. |
| **A device widening who can read something.** | It can't share, and it can't move an entry into a group that anyone new could read (`human_only`). It can't rename, move or delete a group, or delete an entry shared with Server. An entry it adds to a shared group does reach that group's readers, and the page says so. |
| **A faulty or hostile client.** | Every write is checked for its shape and sealed by Vault, so a device can't store broken ciphertext and block a key rotation. Deletes are capped at 50 at once and 20 an hour. |

What paired devices do not defend against:

- **A compromised server.** A device's reads stay sealed, but its writes reach the server as plaintext over HTTPS, as the
  browser's own forms do.
- **What a device already downloaded.** Removing it can't take that back. Change the passwords you think are exposed.
- **Hardware keys after pairing.** A paired device needs no touch to sync, also when the administrator requires
  hardware keys. Leave the setting off if that is not acceptable.
- **A restored server.** Vault has no rollback protection. PowerBank Keys stops and asks when versions go backwards.

A passphrase change or a key rotation keeps the devices. A recovery removes them, as it removes hardware keys.

### MCP

**No MCP tool reveals, stores or lists a secret, in any profile, with any token scope or approval.** The two tools Vault
offers through McpServer (`vault_access` and `vault_health`) read metadata only: ids, states, caps, policy settings and
fixed sentences. They return no entry title, username, URL, group name, key, ciphertext or file path, and they leave out the
trusted proxy addresses. They write nothing, audit rows included.

| Threat | Why MCP would make it worse |
|---|---|
| **Prompt injection** | The same client reads text other people wrote and can write to places others read. One injected line could ask for a secret and post it. |
| **Transcripts** | A tool result is kept in client transcripts, provider logs, summaries and memory files. Vault can't wipe or revoke those copies. |
| **A stolen client config** | The MCP token and the vault key would sit in one file. Today a stolen MCP token opens nothing in Vault. |
| **Secrets as arguments** | A tool that stores a secret puts the value in the transcript before the server sees it. |
| **Approval prompts** | An approval limits who starts a reveal, not where the value goes next. |

An MCP request can't open a vault either. It carries no unlocked browser session, and its token is not the API token that the
agent API requires, so the four agent methods answer `not_agent` even with a valid vault key. Vault's handlers never
call the code that decrypts or writes, and a test scans them for it. Other plugins keep the same rule: no MCP tool may
set or change a `vault://` reference, or the host that receives its secret.

A stolen admin token does learn which deployment checks fail and which entry ids are at risk, as an admin's browser
session does.

### Metadata leakage

These are stored in plaintext, by design:

- row counts, sizes and timestamps;
- who holds a grant on which object id, with its permission and expiry;
- on every audit row: its time, the action, the actor kind (`human`, `agent`, `public`, `cli`, `system`, `server`) and
  the channel (`ui`, `api`, `cli`);
- per audit action: actor ids, target user ids, object types and ids, one-time-link id hashes, truncated IPs, browser
  and OS family, and counts (objects rotated, imported or exported, objects behind a refused agent enrolment,
  aggregated rate-limit refusals);
- with paired devices: each device's name, state and pairing, last-seen and removal times, the groups it may reach and
  whether it may change them, which objects are sealed to it, a random UUID for each entry and group, the UUID and time
  of deleted objects a device could read (kept 400 days), and the device id on audit rows;
- with Server sharing: consumer names (on target, share, read, create and write actions), field names (top-level names in plaintext,
  custom field names (as MACs): keyed hashes under a key sealed to Server), rates, read times (each `server_read`
  row's time), entry versions, job refs, correlation ids, refusal reasons and counts (on `server_read_denied` and the
  other `*_denied` rows: a reason such as `orphaned`, `revoked` or `rate_limited` shows share state and consumer
  behaviour), old and new owner ids (old on quarantine, claim and destroy rows; new on claims), and key epochs of
  claimed orphans.

### Deployment preconditions

The guarantees above assume HTTPS; `PLUGIN_INSTALLER` off and a plugin directory the web server can't write to;
correctly configured trusted proxies; and ext-sodium. The settings page checks each one. The README explains the
proxy and Cloudflare Tunnel set-up.

### Post-quantum status

Vault seals recipient keys with X-Wing, a hybrid of ML-KEM-768 and X25519, and encrypts payloads with
XChaCha20-Poly1305 under random 256-bit keys. The X-Wing envelope binds the recipient, object, key epoch, KEM
ciphertext and format version. Vault requires PHP 8.6 with libsodium 1.0.22 or later and disables its routes with
an inline warning when that runtime is unavailable. Existing classical-format databases require a client export,
a fresh Vault database, and client import. This does not repair previously copied backups. X-Wing is a hybrid
construction, not a claim of FIPS 203 validation. See the [research note](post-quantum-research.md).

## Crypto design, in brief

Everything uses libsodium (ext-sodium) on the server, and WebCrypto plus vendored code in the browser.

- **Principals.** Every user or agent in the vault has an X-Wing public key and a 32-byte secret seed. The seed exists only inside
  *wraps*: XChaCha20-Poly1305 under a key derived from a factor. Factors: the passphrase (Argon2id, 3 passes, 64 MiB,
  per-wrap salt and parameters), a passphrase plus a hardware key's PRF output, a recovery code (160 random bits),
  an org recovery key (a sealed box to the org public key), or an agent's 256-bit vault key.
- **Objects.** Each entry and group has its own random key, which encrypts its payload (title, username and group
  names included) and is sealed to every principal allowed to read it. Grants live apart from key material, and every
  read re-checks live grants: a key row on its own grants nothing.
- **Associated data.** Every ciphertext binds its row ids, owner, key epoch and format version through one canonical,
  length-prefixed encoding, so ciphertexts can't be swapped between rows.
- **One lock.** Every change to authorisation or ciphertext runs under one install-wide exclusive lock, and every
  decrypting read under the shared lock, so nothing commits against a stale view.
- **Revocation and removal** re-key the affected objects. A removal that happens while nobody is unlocked (an expired
  grant, a deleted user, a disabled agent) deletes keys at once and queues a re-key; until then a write barrier stops
  any new data being written under the old key.
- **Rotation** gives a principal a new keypair through a resumable state machine and re-encrypts everything they can
  read. It runs on every credential change.
- **Sessions.** Unlocking stores the private key encrypted under a random 32-byte key that goes only to the browser,
  in the `__Host-kb_vault` cookie (`HttpOnly; Secure; SameSite=Strict`). Sessions lock on idle (15 minutes by default),
  after 8 hours, at logout, at a new login, on rotation, when the user is disabled, and while a Steward switch-user
  session is active.
- **Hardware keys** (WebAuthn PRF) are verified on the server without a library: a fail-closed CBOR decoder, exact
  `authData` parsing, ES256 and Ed25519 only, single-use challenges, and a pinned origin and RP ID.
- **One-time links** encrypt in the browser with AES-256-GCM. The key, and the burn capability, live only in the URL
  fragment; an optional passphrase adds Argon2id (3 passes, 64 MiB, 1 lane) in a module worker.
- **KeePassXC import and export** run in the browser. Export is checked in CI by two independent readers.
- **Server** is a principal with the reserved id -1 and no Kanboard user. It never unlocks, owns or re-keys. Its
  secret key is wrapped under the key file, and each shared entry's key is sealed to it like to any reader. A read
  re-checks the live share, the consumer, the field, the owner and the rate inside one exclusive transaction that
  also writes the audit row.

## Security review gates

The specification passed five review rounds before planning (see its *Review log*). The finished implementation is
reviewed again before the 1.0.0 tag, with the adversarial review and the security review, re-run after fixes until
neither reports a critical or high finding.

| Round | Date | Reviews | Critical / high findings | Resolution |
|---|---|---|---|---|
| Security review 1 | 2026-11-20 | Codex (gpt-5.6-sol, daybreak_blue requested): static, read-only review of `e7dba0b..6044fb6`. 0 Critical, 1 High, 0 Medium, 0 Low. | High: a user who set up a vault before being adopted as an agent kept ownership of those items after vault access was turned on, so the agent's API credentials could list and read them. | Fixed in `60123ea`: turning on vault access is refused while the user still owns items outside the agent's "Agent-created" group, and an agent's ownership counts only inside that group. |

## Vendored dependencies

Vault ships no package manager and runs no install scripts. The browser code it vendors is pinned by version and
sha256 in [Assets/vendor/VENDOR.md](../Assets/vendor/VENDOR.md), and tests check those hashes.

| Dependency | Use | Vet |
|---|---|---|
| `kdbxweb` 2.1.1 (non-minified `dist/kdbxweb.js`) | Reading and writing KDBX files on the import and export pages | Registry signature, integrity and shasum verified; the 31 TypeScript sources match the upstream tag blob for blob; the bundle scanned for `eval`, WebAssembly and network calls. Published in 2021, so it has no npm provenance. |
| kdbxweb local patches 01–05 | 01 verifies the final HMAC block; 02 keeps tabs in values; 03 zeroes keys when a load fails; 04 caps decompressed size at 256 MiB; 05 zeroes the save path's keys | Hand-written diffs, each with its own test; a test un-applies them, checks the upstream hash, and re-applies them byte for byte. |
| `@noble/hashes` 2.4.0 (Argon2 and BLAKE2b ESM files, unchanged) | Argon2id in a module worker, for KDBX files and one-time-link passphrases | npm provenance (SLSA v1) and its signature verified; tarball integrity matches; no install scripts or dependencies; checked against RFC 9106 and libsodium. |
| EFF large wordlist | The passphrase generator | sha256 cross-checked against two independent copies. CC BY 3.0. |
| `pykeepass` 4.2.0 (CI only, not shipped) | The export gate's second reader | Installed by hash, wheel only, without dependencies, inside a throwaway container; its dependencies come from Alpine's signed packages. |
| `keepassxc-cli` (CI only, not shipped) | Making gate fixtures and reading exports | Alpine's signed package, inside the same throwaway container. |

## Reporting a vulnerability

Please report security issues privately to the maintainer through the repository's security advisory page rather
than in a public issue.
