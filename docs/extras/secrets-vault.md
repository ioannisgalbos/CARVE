# HashiCorp Vault Secrets Workflow

CARVE's built-in `vault` secret backend (`carve/core/secrets/vault.py`) reads secrets directly from **HashiCorp Vault KV v2** over HTTP/HTTPS using Python's standard library (zero extra Python packages required).

## 1. How CARVE's `vault` Backend Works

- **Configuration in `carve.yaml`:**
  ```yaml
  secrets:
    backend: vault
    vault:
      addr: "https://vault.example.internal:8200"   # optional if VAULT_ADDR is set
      mount: "secret"                               # KV v2 mount name (default: "secret")
  ```
- **Authentication environment variables:**
  - **AppRole (recommended for `deploy-host`):** set `VAULT_ROLE_ID` and `VAULT_SECRET_ID`. CARVE logs in via `POST /v1/auth/approle/login` and caches the returned client token for the run.
  - **Direct token (local dev / short-lived CI):** set `VAULT_TOKEN`.
  - **Vault address fallback:** `VAULT_ADDR` is used when `secrets.vault.addr` is not set in `carve.yaml`.
- **Reference syntax (`<path>#<field>`):**
  - Default backend: `{{ secret:asa/staging#enable_secret }}`
  - Explicit backend: `${secret:vault:asa/staging#enable_secret}`
  - CARVE requests `GET /v1/<mount>/data/<path>` (KV v2) with a 10-second timeout, caches the path payload in memory for the run, and extracts `<field>` (defaulting to the last path segment if `#field` is omitted).

## 2. Recommended KV v2 Path Layout

```text
secret/
├── asa/
│   ├── shared        # fields: username, snmp_ro
│   ├── staging       # fields: password, enable_secret
│   └── prod          # fields: password, enable_secret
└── vpn/
    └── prod-ike      # fields: psk_site_a, psk_site_b
```

In `config/devices/asav-staging.yaml`:

```yaml
metadata:
  hostname: asav-staging
  username: "{{ secret:asa/shared#username }}"
  password: "{{ secret:asa/staging#password }}"
  enable_secret: "{{ secret:asa/staging#enable_secret }}"
```

## 3. Least-Privilege Read-Only Policy (HCL)

Grant `deploy-host` read-only access strictly to the CARVE KV v2 `data/` prefix:

```hcl
# carve-deploy-readonly.hcl
path "secret/data/asa/*" {
  capabilities = ["read"]
}

path "secret/data/vpn/*" {
  capabilities = ["read"]
}
```

Create an AppRole bound only to that policy:

```bash
vault policy write carve-deploy-readonly carve-deploy-readonly.hcl
vault auth enable approle
vault write auth/approle/role/carve-deploy \
  token_policies="carve-deploy-readonly" \
  token_ttl="15m" \
  token_max_ttl="1h"

vault read auth/approle/role/carve-deploy/role-id
vault write -f auth/approle/role/carve-deploy/secret-id
```

Store `VAULT_ADDR`, `VAULT_ROLE_ID`, and `VAULT_SECRET_ID` in `/etc/carve/secrets.env` (`0600`) on `deploy-host`. Never place Vault credentials on `ci-runner` or `mcp-host`.

## 4. Local Dev Vault Testing Scenario

You can test the exact Vault integration locally in under a minute:

```bash
# Terminal 1: start an in-memory dev Vault server (lab/testing only!)
vault server -dev -dev-root-token-id="dev-only-token"

# Terminal 2: seed a KV v2 secret and run carve plan
export VAULT_ADDR="http://127.0.0.1:8200"
export VAULT_TOKEN="dev-only-token"
vault kv put secret/asa/staging \
  username="carve" \
  password="<YOUR_STAGING_SSH_PASSWORD>" \
  enable_secret="<YOUR_STAGING_ENABLE_SECRET>"

carve plan -c /path/to/config-repo --host asav-staging
```

## 5. Rotation & Outage Behavior

- **Zero-downtime secret rotation:** Updating a field in Vault takes effect on the very next `carve plan` / `carve apply` without any Git commit.
- **Fail-closed on outage:** If Vault is unreachable, returns a non-200 HTTP status, or lacks a requested field, CARVE immediately aborts with `SecretError` before opening any SSH session or modifying any firewall.
- **Offline CI unaffected:** `carve validate` does not contact Vault, so Pull Request validation continues working even if CI has no network path to Vault.
