# Deployment Models

![End-to-End GitOps, Secrets, CI/CD & Autodocumentation Flow](../assets/images/gitops-secrets-flow.svg#only-light)
![End-to-End GitOps, Secrets, CI/CD & Autodocumentation Flow](../assets/images/gitops-secrets-flow-dark.svg#only-dark)

CARVE supports two primary deployment architectures depending on team size, network segmentation, and change-control requirements.

## 7.1 Model A — Local or CI-driven

For labs, small teams, or automated pipelines whose runners already have management-plane reachability to the firewalls:

- Engineers (or CI runners) run `carve validate`, `carve plan --out <file>`, `carve apply --plan-file <file>`, and `carve verify` directly from a checkout of the config repository.
- Secrets are injected via environment variables (`CARVE_SECRET_*`) or a configured backend (`vault`, `sops`, `gpg`).

## 7.2 Model B — Dedicated Deploy Server + PR Gate (Recommended for Teams)

In production network environments, engineers' laptops and shared CI runners typically **cannot** reach firewall management interfaces and should **never** hold firewall credentials. Instead, changes flow through a PR validation gate and are deployed from a hardened bastion/deploy server:

```text
  Engineer Laptop                 Git + CI Gate                     Dedicated Deploy Server
  (no firewall access,            (offline validation only,         (deploy01.example.com — holds
   no credentials)                 no credentials)                   SSH path + secrets)
  ─────────────────────           ─────────────────────────         ─────────────────────────────
  git clone / branch
  edit config/*.yaml
  carve validate                  PR opened against main
  git push & open PR  ──────────► GitHub Actions / GitLab / Jenkins
                                  runs: carve validate
                                  blocks merge on error
                                  peer review & merge  ───────────► SSH to deploy01.example.com
                                                                    cd /opt/carve-config
                                                                    git pull origin main
                                                                    ./bin/deploy --env staging
                                                                      ├─ carve validate
                                                                      ├─ carve plan --out ...
                                                                      ├─ operator confirms [y/N]
                                                                      ├─ carve apply --plan-file ...
                                                                      └─ carve verify + log file
```

### Deploy server directory layout

Keep the CARVE runtime, the config repo checkout, credentials, and audit logs cleanly separated on `<DEPLOY_HOST>`:

| Path | Owner / Mode | Purpose |
|---|---|---|
| `/opt/carve/venv` | `root:netops` `0755` | Dedicated Python virtual environment with `carve` installed |
| `/opt/carve-config` | `netops:netops` `0750` | Clean Git clone of your team's private firewall config repository (tracks `main`) |
| `/etc/carve/secrets.env` | `root:netops` `0640` (or `netops:netops` `0600`) | Restricted `CARVE_SECRET_*` environment file — never inside Git |
| `/var/log/carve` | `netops:netops` `0750` | Saved plan JSONs and plain-text, secret-redacted `deploy_YYYYMMDD_HHMMSS.log` files |

### Dedicated deployment server manual setup

1. **Create the virtual environment and install CARVE:**

```bash
sudo mkdir -p /opt/carve /etc/carve /var/log/carve
sudo chown -R "$USER":"$USER" /opt/carve /var/log/carve
python3 -m venv /opt/carve/venv
/opt/carve/venv/bin/pip install --upgrade pip
/opt/carve/venv/bin/pip install carve
```

2. **Generate a read-only Git deploy key** for your private config repository (do not copy personal SSH keys onto the deploy server):

```bash
ssh-keygen -t ed25519 -C "carve-deploy-readonly" -f ~/.ssh/carve_deploy_ed25519 -N ""
cat ~/.ssh/carve_deploy_ed25519.pub
# Add this public key as a read-only Deploy Key in <YOUR_ORG>/<YOUR_CONFIG_REPO>
```

Configure `~/.ssh/config` (`chmod 600`) to use the deploy key for your Git host, pin the host's published SSH keys in `~/.ssh/known_hosts`, and clone the repository:

```bash
cat <<'EOF' > ~/.ssh/config
Host github.com
  HostName github.com
  User git
  IdentityFile ~/.ssh/carve_deploy_ed25519
  IdentitiesOnly yes
EOF
chmod 600 ~/.ssh/config

# Example: pin GitHub's published SSH host keys (adjust for GitLab/self-hosted Git)
python3 - <<'PY'
import json, os, urllib.request
meta = json.loads(urllib.request.urlopen("https://api.github.com/meta").read())
with open(os.path.expanduser("~/.ssh/known_hosts"), "a") as fh:
    for key in meta["ssh_keys"]:
        fh.write("github.com " + key + "\n")
PY
chmod 600 ~/.ssh/known_hosts

git clone git@github.com:<YOUR_ORG>/<YOUR_CONFIG_REPO>.git /opt/carve-config
```

3. **Create `/etc/carve/secrets.env` with mode `0600`** (outside Git):

```bash
sudo install -m 0600 -o "$USER" -g "$USER" /dev/null /etc/carve/secrets.env
cat <<'EOF' > /etc/carve/secrets.env
# /etc/carve/secrets.env  (chmod 600, outside Git)
export CARVE_SECRET_FW_STG_01_PASSWORD='<STAGING_PASSWORD>'
export CARVE_SECRET_FW_STG_01_ENABLE='<STAGING_ENABLE>'
export CARVE_SECRET_FW_PRD_01_PASSWORD='<PROD_PASSWORD>'
export CARVE_SECRET_FW_PRD_01_ENABLE='<PROD_ENABLE>'
EOF
# Optional: symlink if your repo-local wrapper defaults to ~/.carve-secrets.env
# ln -sfn /etc/carve/secrets.env ~/.carve-secrets.env
```

4. **Place a thin operator wrapper script (`bin/deploy`, `chmod +x`)** in your config repository so operators follow the exact same guarded flow (`validate` → `plan --out` → human confirm → `apply --plan-file --log-dir` → `verify`) after `git pull`:

```bash
#!/usr/bin/env bash
set -euo pipefail

CARVE_BIN="${CARVE_BIN:-/opt/carve/venv/bin/carve}"
SECRETS_FILE="${CARVE_SECRETS_FILE:-/etc/carve/secrets.env}"
LOG_DIR="${CARVE_LOG_DIR:-/var/log/carve}"
CONFIG_DIR="$(cd "$(dirname "$0")/.." && pwd)"

ENV_NAME=""
HOST_NAME=""
DRY_RUN=0

usage() {
  echo "Usage: $0 (--env <env> | --host <hostname>) [--dry-run]"
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env|-e)   ENV_NAME="$2"; shift 2 ;;
    --host|-H)  HOST_NAME="$2"; shift 2 ;;
    --dry-run)  DRY_RUN=1; shift ;;
    -h|--help)  usage ;;
    *)          echo "Unknown option: $1"; usage ;;
  esac
done

[[ -n "$ENV_NAME" || -n "$HOST_NAME" ]] || usage

if [[ -f "$SECRETS_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$SECRETS_FILE"
else
  echo "Error: secrets file not found at $SECRETS_FILE" >&2
  exit 1
fi

mkdir -p "$LOG_DIR"
STAMP="$(date +%Y%m%d_%H%M%S)"
PLAN_FILE="${LOG_DIR}/plan_${STAMP}.json"

TARGET_ARGS=(--config-dir "$CONFIG_DIR")
[[ -n "$ENV_NAME"  ]] && TARGET_ARGS+=(--env "$ENV_NAME")
[[ -n "$HOST_NAME" ]] && TARGET_ARGS+=(--host "$HOST_NAME")

echo "==> Step 1/4: Offline validation"
"$CARVE_BIN" validate "${TARGET_ARGS[@]}"

echo ""
echo "==> Step 2/4: Computing plan against live firewall(s)"
"$CARVE_BIN" plan "${TARGET_ARGS[@]}" --out "$PLAN_FILE"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo ""
  echo "Dry-run requested; plan saved to $PLAN_FILE. No changes applied."
  exit 0
fi

echo ""
read -r -p "Apply this plan to the target firewall(s)? [y/N] " CONFIRM
if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
  echo "Aborted. No changes applied."
  exit 0
fi

echo ""
echo "==> Step 3/4: Applying reviewed plan"
if ! "$CARVE_BIN" apply "${TARGET_ARGS[@]}" --plan-file "$PLAN_FILE" --log-dir "$LOG_DIR"; then
  echo ""
  echo "Deployment failed. Check the Restore command in the footer above and the log in $LOG_DIR." >&2
  exit 1
fi

echo ""
echo "==> Step 4/4: Post-apply drift verification"
"$CARVE_BIN" verify "${TARGET_ARGS[@]}"
```

5. **(Optional) Install a host-level `/usr/local/bin/carve-deploy` shortcut** outside the Git checkout so operators can pull the latest merged `main` commit and run `./bin/deploy` from any directory:

```bash
sudo tee /usr/local/bin/carve-deploy >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${CARVE_REPO_DIR:-/opt/carve-config}"
DO_PULL=1
PASS_ARGS=()
HAS_TARGET=0

usage() {
  cat <<USAGE
Usage: carve-deploy [<hostname>] [--no-pull] [--host H | --env E] [--section S]... [--dry-run] [--yes]
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-pull) DO_PULL=0; shift ;;
    --host|-H|--env|-e|--section|-s)
      [[ $# -ge 2 ]] || { echo "Error: $1 requires a value." >&2; exit 2; }
      [[ "$1" == "--host" || "$1" == "-H" || "$1" == "--env" || "$1" == "-e" ]] && HAS_TARGET=1
      PASS_ARGS+=("$1" "$2"); shift 2 ;;
    --dry-run|--yes|-y) PASS_ARGS+=("$1"); shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)
      [[ "$HAS_TARGET" -eq 0 ]] || { echo "Unexpected argument: $1" >&2; usage >&2; exit 2; }
      HAS_TARGET=1; PASS_ARGS+=(--host "$1"); shift ;;
  esac
done

[[ "$HAS_TARGET" -eq 1 ]] || { usage; exit 2; }
cd "$REPO_DIR"

[[ "$(git rev-parse --abbrev-ref HEAD)" == "main" ]] || { echo "Error: checkout must be on 'main'." >&2; exit 1; }
[[ -z "$(git status --porcelain)" ]] || { echo "Error: uncommitted changes present." >&2; exit 1; }

if [[ "$DO_PULL" -eq 1 ]]; then
  git pull --ff-only origin main
fi
echo "==> Deploying commit: $(git log -1 --oneline)"
exec ./bin/deploy "${PASS_ARGS[@]}"
EOF
sudo chmod 755 /usr/local/bin/carve-deploy
```

Operators can then run `carve-deploy fw-stg-01 --dry-run` or `carve-deploy fw-stg-01` (or pass `--no-pull` to re-run without pulling).

## Related Guides

- [CI Validation Gates](ci-gates.md) — Automated `carve validate` PR checks for GitHub Actions, GitLab Runner, and Jenkins.
- [Deploy Server RPC Contract](deploy-rpc.md) — Exposing the deploy server safely over SSH forced-command RPC for AI/MCP workflows.
- [Daily Workflow & Reconciliation](../user-guide/workflow.md) — Why live-state reconciliation beats `git diff` deploys.
