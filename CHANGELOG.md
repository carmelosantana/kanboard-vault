# Changelog

## 1.3.0 - 2026-11-30

- Group owners can designate a Server target and choose which consumer plugins may create entries in it.
- Allowed consumers can create encrypted credentials while Vault is locked and replace granted fields on Server-created
  entries using the current entry version.
- Vault audits target changes, successful creates and replacements, and their refusals. Revoking a target stops
  creation and replacement in that group. Existing Server read grants can be revoked individually.
