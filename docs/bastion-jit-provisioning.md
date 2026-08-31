# Bastion JIT User Provisioning (Linux)

opkssh supports first-class Just-In-Time (JIT) bastion user provisioning using verified OIDC claims from the `opkssh verify` path.

## Goals

- Remove dependency on static `opkssh add` entries for bastion account creation.
- Remove dependency on PAM claim-bridge scripts for passing `iss/sub/roles` into provisioning logic.
- Keep behavior backward compatible when provisioning is disabled.

## How it works

After `opkssh verify` successfully validates a PK Token and policy checks pass, opkssh can optionally run provisioning.

- **Internal mode**: opkssh provisions directly (Linux only).
- **External hook mode**: opkssh executes `provision.hook_command` and passes claims via environment variables.

Verified-claim inputs:

- `iss`
- `sub`
- `email` (optional)
- `preferred_username` (optional)
- `roles` (optional)
- requested SSH principal

## Server config

Add to `/etc/opk/config.yml`:

```yaml
provision:
  mode: required            # off | best_effort | required
  trusted_issuer: https://auth.example.com
  required_roles: [bastion-users]
  admin_roles: [bastion-admins]
  default_group: bastion-users
  admin_group: sudo
  username_prefix: opk_
  hash_len: 12
  audit_map_path: /var/lib/opkssh/user-map.csv
  shell: /bin/bash
  create_home: true
  # Optional external hook:
  # hook_command: /usr/local/sbin/opkssh-provision-hook
  # hook_args: [--json]
```

## Username derivation

The Linux account is derived from `sub`:

- `username = <username_prefix> + sha256(sub)[:hash_len]`
- Default: `opk_` + 12 hex chars
- Username must match strict UNIX regex: `^[a-z_][a-z0-9_-]{2,31}$`

## Safety and enforcement

Internal provisioning enforces:

- `provision.trusted_issuer` exact match
- at least one matching role from `provision.required_roles` (when configured)
- default group exists (created if missing)
- user exists (created if missing)
- optional admin group grant when any `admin_roles` match
- append-once audit mapping at `provision.audit_map_path`

Audit map path permissions are hardened:

- parent directory: `0700`
- map file: `0600`

## External hook contract

When `provision.hook_command` is configured, opkssh executes it with:

Environment:

- `OPKSSH_OIDC_ISS`
- `OPKSSH_OIDC_SUB`
- `OPKSSH_OIDC_EMAIL`
- `OPKSSH_OIDC_PREFERRED_USERNAME`
- `OPKSSH_OIDC_ROLES` (CSV)
- `OPKSSH_OIDC_PRINCIPAL`

Args:

- configured `provision.hook_args`
- requested principal appended as final arg when present

## Failure modes

- `mode: off`: provisioning skipped
- `mode: best_effort`: auth succeeds even if provisioning fails; warning logged
- `mode: required`: auth fails if provisioning fails

Additionally, when mode is `required`, missing/empty verified `iss` or `sub` fails authentication.

## Manual command

For operations/testing:

```bash
sudo opkssh provision-user \
  --issuer https://auth.example.com \
  --sub 00u123abc456 \
  --email alice@example.com \
  --preferred-username alice \
  --roles bastion-users,bastion-admins \
  --requested-principal bastion
```

The command is Linux-only and root-only intended.

## Migration from PAM bridge scripts

If you currently use PAM scripts to bridge claims into provisioning:

1. Set `provision.mode` to `best_effort` initially.
2. Configure `trusted_issuer`, `required_roles`, and group/shell defaults.
3. Remove PAM claim-file bridge logic.
4. Validate successful logins and account creation.
5. Move to `provision.mode: required` for fail-closed behavior.

This migration keeps existing authentication behavior intact while you validate provisioning.
