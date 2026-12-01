# Changelog

## 1.3.0 - 2026-11-30

- Group owners can designate a Server target and choose which consumer plugins may create entries in it.
- Allowed consumers can create encrypted credentials while Vault is locked and replace granted fields on Server-created
  entries using the current entry version.
- Vault audits target changes, successful creates and replacements, and their refusals. Revoking a target stops
  creation and replacement in that group. Existing Server read grants can be revoked individually.
- Schema v6 adds `vault_server_targets` and limits each group to one live Server target. Schema v7 adds
  `vault_entries.server_created` (default `0`) to mark entries Server created. `created_by` keeps its foreign key
  to users and is `NULL` on Server-created entries. Both migrations run automatically on upgrade.
