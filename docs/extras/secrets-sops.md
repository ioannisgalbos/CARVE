# SOPS Secrets Workflow

CARVE's built-in `sops` secret backend (`carve/core/secrets/sops.py`) integrates with [Mozilla SOPS](https://github.com/getsops/sops) so **YAML keys stay readable in Git while every secret value is encrypted**. That gives you reviewable Pull Request diffs without running a Vault server.

## 1. How CARVE's `sops` Backend Works

- **Configuration in `carve.yaml`:**
  ```yaml
  secrets:
    backend: sops
    sops:
      file: secrets/secrets.sops.yaml   # default if omitted
  ```
- **Reference syntax:**
  - Default backend: `{{ secret:staging.asa_password }}` or `{{ secret:asa_password }}`
  - Explicit backend: `${secret:sops:staging.asa_password}`
- **Lazy execution:** CARVE shells out to `sops --decrypt --output-type json <file>` only when a SOPS secret is actually requested. Offline `carve validate` in CI **never** needs the `sops` binary or decryption keys.
- **Lookup order:**
  1. Dotted path from the root of the decrypted YAML/JSON document (e.g., `staging.asa_password`).
  2. Fallback to `<environment>.<key>` (using the device's `metadata.environment`).
  3. Fallback to `default.<key>`.

## 2. Configure `.sops.yaml` (`age` Recommended, or GPG)

Generate an `age` keypair for your deploy host (and one per authorized operator):

```bash
age-keygen -o ~/.config/sops/age/keys.txt
chmod 0600 ~/.config/sops/age/keys.txt
# Copy the printed "public key: age1..." string
```

Create `.sops.yaml` at the root of your config repository:

```yaml
# .sops.yaml
creation_rules:
  - path_regex: ^secrets/.*\.sops\.yaml$
    # Recommended: modern age public keys (operator + deploy-host)
    age: >-
      age1exampleoperatorpublickey000000000000000000000000000000000,
      age1exampledeployhostpublickey0000000000000000000000000000000
    # Optional alternative: GPG fingerprints instead of (or alongside) age
    # pgp: >-
    #   0123456789ABCDEF0123456789ABCDEF01234567
```

## 3. Create & Edit Encrypted Secrets with PR-Friendly Diffs

```bash
sops secrets/secrets.sops.yaml
```

Example plaintext structure inside the SOPS editor:

```yaml
default:
  asa_user: "carve"

staging:
  asa_password: "<YOUR_STAGING_SSH_PASSWORD>"
  asa_enable: "<YOUR_STAGING_ENABLE_SECRET>"

prod:
  asa_password: "<YOUR_PROD_SSH_PASSWORD>"
  asa_enable: "<YOUR_PROD_ENABLE_SECRET>"
```

When saved, SOPS encrypts **only the values**, leaving `default:`, `staging:`, `prod:`, and key names intact so Pull Request reviewers can immediately see *which* secret changed without seeing its value.

## 4. CI Validation vs. Deploy-Host Decryption

| Host | Has `age` / GPG Private Key? | What Runs There? |
|---|---|---|
| **`ci-runner`** | **No** | `carve validate` (offline schema + cross-reference check; never decrypts `secrets.sops.yaml`) |
| **`mcp-host`** | **No** | Proposes YAML edits and opens PRs; delegates deploys via `carve-deploy-rpc` |
| **`deploy-host`** | **Yes** (`SOPS_AGE_KEY_FILE=/etc/carve/age.key`, `0600`) | `carve plan`, `carve apply`, and `carve verify` against live firewalls |

To rotate keys or update recipients after editing `.sops.yaml`:

```bash
sops updatekeys secrets/secrets.sops.yaml
```
