# Secrets & Environment Handling

CARVE never requires plaintext passwords, pre-shared keys, SNMP community strings, or TACACS/RADIUS keys in Git. All sensitive fields use `{{ secret:<KEY> }}` references resolved at runtime without mutating YAML files on disk.

## 2.4 Pluggable secret backends

Secrets are referenced from YAML by name, for example `password: "{{ secret:snmp_v3_auth }}"`, and resolved at runtime. The backend is chosen in `carve.yaml`:

| Backend | How it works | Best for |
|---|---|---|
| **GPG** | Encrypted `secrets.gpg.yaml`, decrypted with the user's or CI's private key | Small teams already using GPG |
| **SOPS** | `secrets.sops.yaml` encrypted with age, GPG or a cloud KMS | GitOps teams, multi-recipient encryption |
| **HashiCorp Vault** | Secrets read at runtime from Vault paths using AppRole or token auth | Centralised enterprise secret management |
| **Environment variables** | `CARVE_SECRET_<NAME>` | CI runners, quick lab setups |

Resolved secrets are kept in memory only, masked in all logs and in `--json` output (`"********"`), and never written back to Git.

## Automatic Secret Redaction

Every resolved secret value is recursively replaced with `<REDACTED>` before CARVE emits:

- Terminal operator output (`carve plan`, `carve apply`, `carve verify`)
- Saved plan files (`--out <file>`)
- Audit logs (`--log-dir <dir>`)
- Machine-readable `--json` output and MCP tool responses

## Secrets Progression (Lab to Production)

#### Secrets progression

Starting with `CARVE_SECRET_*` environment variables in a restricted `/etc/carve/secrets.env` file (`chmod 600`) requires zero extra infrastructure. When your team is ready for centralised or encrypted secret management, switch the `secrets.backend` setting in `carve.yaml` to one of CARVE's built-in backends (`vault`, `sops`, or `gpg`) without changing any device YAML files.

---

## Secret Placeholders During Brownfield Import

When running [`carve import`](importing.md), any Tier-1 field marked `secret_ref` (or Tier-2 masked credential such as ASA `*****`) is exported as `{{ secret:<GENERATED_KEY> }}` alongside a skeleton secrets template so you never accidentally commit live credentials to Git.

## Reference Syntaxes

CARVE supports two secret reference syntaxes (`carve/core/secrets/base.py`):

- `{{ secret:<KEY> }}` — resolves through the default `secrets.backend` configured in `carve.yaml` (default: `env`).
- `${secret:<backend>:<key>}` — selects a specific backend (`env`, `gpg`, `sops`, or `vault`) per reference, allowing mixed backends in the same repository.

## Step-by-Step Backend Workflows

- **[GPG Secrets Workflow](../extras/secrets-gpg.md)** — Encrypting `secrets/secrets.gpg.yaml` in Git with no external secret server.
- **[SOPS Secrets Workflow](../extras/secrets-sops.md)** — Encrypting only values with `age` or GPG for clean Pull Request diffs.
- **[HashiCorp Vault Workflow](../extras/secrets-vault.md)** — Centralized KV v2 storage with AppRole authentication and read-only HCL policies.
