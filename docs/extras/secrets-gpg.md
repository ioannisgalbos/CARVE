# GPG Secrets Workflow

CARVE's built-in `gpg` secret backend (`carve/core/secrets/gpg.py`) decrypts a GPG-encrypted YAML file at runtime using the local `gpg` binary. It requires **no external secret server**, making it ideal for solo operators and small teams.

## 1. How CARVE's `gpg` Backend Works

- **Configuration in `carve.yaml`:**
  ```yaml
  secrets:
    backend: gpg
    gpg:
      file: secrets/secrets.gpg.yaml   # default if omitted
  ```
- **Reference syntax in device/group YAML:**
  - Default backend: `{{ secret:asa_enable_secret }}`
  - Explicit backend (even if `secrets.backend` is `env`): `${secret:gpg:asa_enable_secret}`
- **Lazy execution:** CARVE runs `gpg --quiet --batch --decrypt <file>` only when a GPG secret is actually resolved (during `plan`, `apply`, `verify`, or `import`). Offline `carve validate` in CI **never** requires `gpg` or private keys.
- **Lookup order:** For a requested key (including dotted keys like `snmp.ro_community`), CARVE searches in order:
  1. `hosts.<ip>.<key>` or `hosts.<hostname>.<key>`
  2. `<environment>.<key>`
  3. `default.<key>`
  4. Top-level `<key>`

## 2. Generate a Dedicated Keypair (Example)

Create a dedicated key for your deploy host or team (replace placeholders with your own identity):

```bash
gpg --quick-generate-key "CARVE Deploy <carve-deploy@example.invalid>" ed25519 default 2y
gpg --list-keys --keyid-format long
```

## 3. Author & Encrypt `secrets/secrets.gpg.yaml`

Create a plaintext YAML file in a temporary directory (never commit the plaintext file to Git!):

```yaml
# /tmp/secrets.plain.yaml (DO NOT COMMIT)
default:
  asa_user: "carve"
  snmp:
    ro_community: "<YOUR_SNMP_COMMUNITY>"

staging:
  asa_password: "<YOUR_STAGING_SSH_PASSWORD>"
  asa_enable: "<YOUR_STAGING_ENABLE_SECRET>"

hosts:
  asav-prod:
    asa_password: "<YOUR_PROD_SSH_PASSWORD>"
    asa_enable: "<YOUR_PROD_ENABLE_SECRET>"
```

Encrypt it to every authorized recipient (your operators + the `deploy-host` key) and delete the plaintext file:

```bash
gpg --encrypt --armor \
  --recipient "<OPERATOR_KEY_FINGERPRINT>" \
  --recipient "<DEPLOY_HOST_KEY_FINGERPRINT>" \
  --output secrets/secrets.gpg.yaml \
  /tmp/secrets.plain.yaml

rm -f /tmp/secrets.plain.yaml
```

Commit `secrets/secrets.gpg.yaml` to Git. In your device YAML:

```yaml
metadata:
  hostname: asav-prod
  username: "{{ secret:asa_user }}"
  password: "{{ secret:asa_password }}"
  enable_secret: "{{ secret:asa_enable }}"
```

## 4. Team Key Rotation & Deploy-Host Keyring Permissions

- **Adding or revoking a teammate:** Decrypt the file, re-encrypt with the updated list of `--recipient` fingerprints, commit the new ciphertext, and **rotate the underlying firewall passwords** whenever removing a former recipient (revoking a key does not erase past Git history).
- **Deploy-host hardening:**
  - Store the deploy keyring under the dedicated service user's `~/.gnupg` with `chmod 0700 ~/.gnupg` and `chmod 0600 ~/.gnupg/*`.
  - Keep `ci-runner` completely without GPG private keys — CI only runs `carve validate`.

## 5. Threat Model & Common Mistakes

| Mistake | Impact | Prevention |
|---|---|---|
| Committing plaintext `secrets.plain.yaml` | Credentials leaked in Git history | Keep plaintext in `/tmp` outside the repo and verify `.gitignore` blocks `secrets/*.txt` and `secrets/*.key` |
| Interactive passphrase prompt on `deploy-host` | `gpg --batch --decrypt` fails in non-interactive RPC/systemd jobs | Use a dedicated unattended deploy subkey protected by strict OS user isolation (`0700` keyring) or switch to [HashiCorp Vault](secrets-vault.md) |
| Expecting clean PR diffs on GPG ciphertext | Entire file changes on every edit | Use [SOPS Secrets Workflow](secrets-sops.md) if you want key-level readable PR diffs |
