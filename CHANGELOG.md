# Changelog

## 2.1.0 — 2026-12-25

- Paired devices: PowerBank Keys on a person's computer can keep chosen groups in step with their vault while the vault
  stays locked. Off until an administrator turns it on. Pairing needs the vault passphrase, and a hardware-key touch for
  people who use hardware keys. A device can be removed without unlocking.
- Schema v8 adds `vault_devices`, `vault_device_groups`, `vault_device_keys` and `vault_device_tombstones`, a random
  `uuid` on entries and groups, and `vault_audit.device_id`. It changes no existing column and runs on upgrade.
- An exported entry keeps its `uuid` in the KeePass file, so a program that already has it sees the same entry, not a copy.

## 2.0.1 — 2026-12-20

- Test the disabled state on PHP 8.4 and 8.5 and run the full suite on PHP 8.6. Vault still requires PHP 8.6 and X-Wing support.
- No change to plugin behavior.

## 2.0.0 — 2026-12-19

- Replace X25519 recipient seals with X-Wing (ML-KEM-768 + X25519) KEM envelopes for entries, groups, org recovery, Server access and share labels. PHP 8.6 with libsodium 1.0.22 or later is required.
- Use a one-time client export and import for existing data. Vault has no in-place cryptographic migration; sharing grants must be recreated after import.
- Run the browser import/export gate on PHP 8.6 and refuse Vault routes with an inline warning when X-Wing is unavailable.

## 1.4.0 — 2026-12-19

- Two read-only MCP tools for McpServer 0.7.0 or later. `vault_access` shows a caller their own vault status and their
  own agents with the hourly read cap. `vault_health` shows app administrators the deployment checks, the security policy,
  entries at risk, orphaned entries and integrity faults, with entries by id only.
- No MCP tool reveals, stores or lists a secret, an entry title or a key. docs/security.md has the rule and the reasons.
- Replaying an upgrade preserves principal links and skips completed table rebuilds and constraint changes.
- The "sodium is missing" notice names the package for the PHP Kanboard runs on (php85-sodium on v1.2.58), not php84-sodium. The README's Docker example takes the PHP version from the image.

## 1.3.1 - 2026-12-11

- Nine controls marked hidden (Rename, Share, Delete group, More, Edit and others) were visible with Harbor.
- Opening an entry with no group selected says to choose or create a group.
- Neutral hover, lighter dividers, grouped actions and phone layouts for the header and action rows.

## 1.3.0 - 2026-11-30

- Group owners can designate a Server target and choose which consumer plugins may create entries in it.
- Allowed consumers can create encrypted credentials while Vault is locked and replace granted fields on Server-created
  entries using the current entry version.
- Vault audits target changes, successful creates and replacements, and their refusals. Revoking a target stops
  creation and replacement in that group. Existing Server read grants can be revoked individually.
- Schema v6 adds `vault_server_targets` and limits each group to one live Server target. Schema v7 adds
  `vault_entries.server_created` (default `0`) to mark entries Server created. `created_by` keeps its foreign key
  to users and is `NULL` on Server-created entries. Both migrations run automatically on upgrade.
