# GitOps MCP Workflow & PAT Setup

When the 5 opt-in GitOps tools are enabled on `carve-mcp`, an AI assistant can propose YAML changes, open a Pull Request, poll CI validation, and — after explicit human approval — merge and trigger a deploy on an isolated deploy server, all without ever holding firewall SSH keys or writing directly to `main`.

## End-to-End GitOps MCP Flow

```mermaid
sequenceDiagram
    actor Operator
    participant Client as AI Assistant (MCP Client)
    participant MCP as carve-mcp (12 tools)
    participant GH as GitHub (Config Repo + CI)
    participant Deploy as carve-deploy (RPC Host)
    participant FW as Cisco ASA Firewall

    Operator->>Client: "Add object-network WEB_VIP 192.0.2.50 on asav-staging"
    Client->>MCP: carve_propose_change (YAML edit + live plan)
    MCP-->>Client: proposal_id, YAML diff, CLI plan, plan_hash
    Client-->>Operator: Present diff & plan for approval

    Operator->>Client: "Approve — open PR"
    Client->>MCP: carve_open_pr (proposal_id)
    MCP->>GH: Push feature branch & open PR
    GH->>GH: Run CI (carve validate)
    Client->>MCP: carve_pr_status (pr_number)
    MCP->>GH: Check PR checks / Actions runs fallback
    MCP-->>Client: checks_status = "success"

    Operator->>Client: "Approve — merge and deploy"
    Client->>MCP: carve_merge_and_deploy (pr_number, approved=true)
    MCP->>GH: Merge PR to main (merge_sha)
    MCP->>Deploy: SSH forced-command carve-deploy-rpc (commit=merge_sha)
    Deploy->>FW: Snapshot -> 2-Phase Apply -> Verify -> write memory
    Deploy-->>MCP: JSON result (ok, snapshot, in_sync)
    MCP-->>Operator: Deployment verified (0 drift)
```

## End-to-End GitOps MCP Flow

```text
AI Assistant / Operator
   │
   │ 1. carve_schema / carve_validate / carve_verify (read-only)
   │ 2. carve_propose_change(host, changes, summary)
   │      -> stages allowlisted YAML in CARVE_GITOPS_STATE_DIR (0600)
   │      -> validates offline + computes live plan_hash & proposal_hash
   ▼
Human reviews diff, risk flags, and hashes
   │
   │ 3. carve_open_pr(proposal_id, proposal_hash, approved=True)
   │      -> pushes branch mcp/... and opens GitHub PR
   ▼
GitHub PR + CI Runner (carve validate, zero secrets)
   │
   │ 4. carve_pr_status(pr_number) -> polls until checks_status == "success"
   │ 5. carve_merge_and_deploy(..., dry_run=True) -> preview only
   ▼
Human approves merge + deploy
   │
   │ 6. carve_merge_and_deploy(..., dry_run=False, approved=True)
   │      -> verifies expected_head_sha & green CI, merges PR
   │      -> triggers Deploy Server via forced-command SSH (JSON over stdin)
   ▼
Deploy Server (carve-deploy-rpc)
   │      -> git fetch, checkout exact commit_sha, validate, plan
   │      -> snapshot to disk0:, apply CLI, write memory, verify 0 drift
   ▼
Target Cisco ASA (in sync with Git main)
```

> **Core requirements vs. optional local-lab plumbing.** A production GitOps MCP deployment only needs **four core pieces**: (1) `carve-mcp` configured with a scoped GitHub PAT and PR-branch SSH key, (2) forced-command `carve-deploy-rpc` on the dedicated deploy server, (3) an optional read-only firewall user for `carve-mcp`, and (4) GitHub branch protection plus a CI runner on `main`. Localhost port forwarders or VM NAT relays are only needed in local single-host virtualization labs where VMs cannot route directly to firewall management IPs.

---

## Enabling the Opt-In GitOps MCP Tools

The 5 GitOps tools stay disabled until `CARVE_GITOPS_REPO` is set. `GitOpsConfig.from_env(config_dir)` reads the following environment variables:

| Environment variable | Required | Default | Purpose |
|---|---|---|---|
| `CARVE_GITOPS_REPO` | Yes (enables GitOps) | *(unset)* | Target GitHub repository in `owner/repo` format |
| `CARVE_GITOPS_REPO_DIR` | No | `config_dir` | Local Git clone of the config repository on the MCP server |
| `CARVE_GITOPS_BASE_BRANCH` | No | `main` | Base branch for PRs and staging archives |
| `CARVE_GITOPS_ALLOWED_HOSTS` | Yes (for deploy) | *(empty)* | Comma-separated host allowlist for `carve_deploy` and `carve_merge_and_deploy` |
| `CARVE_GITOPS_ALLOWED_GLOBS` | No | `config/**/*.yaml,config/**/*.yml` | Allowlisted repo-relative path globs that `carve_propose_change` may edit |
| `CARVE_GITOPS_STATE_DIR` | No | `<tmpdir>/carve-mcp-state` | Directory (`0700`) storing staged proposals and plan hashes (`0600` JSON) |
| `CARVE_GITOPS_AUTO_FETCH` | No | `true` | Fetch `origin/<base_branch>` before staging proposals |
| `CARVE_GITOPS_BRANCH_PREFIX` | No | `mcp/` | Prefix for auto-generated PR branch names |
| `CARVE_GITOPS_MERGE_METHOD` | No | `squash` | Default GitHub merge method (`merge`, `squash`, or `rebase`) |
| `CARVE_GITOPS_AUTHOR_NAME` | No | `CARVE MCP` | Git commit author name for PR commits |
| `CARVE_GITOPS_AUTHOR_EMAIL` | No | `carve-mcp@localhost` | Git commit author email for PR commits |
| `CARVE_GITHUB_TOKEN` | Yes (for PR/merge) | *(unset)* | Scoped GitHub PAT (stored in `/etc/carve/github.env`, mode `0600`) |
| `CARVE_GITHUB_TOKEN_ENV` | No | `CARVE_GITHUB_TOKEN` | Override the env var name holding the GitHub token |
| `CARVE_GITHUB_API_URL` | No | `https://api.github.com` | GitHub REST API base URL (override for GitHub Enterprise Server) |
| `CARVE_DEPLOY_SSH` | Yes (for deploy) | *(unset)* | SSH target for the deploy server, e.g. `carve@deploy.example.internal` |
| `CARVE_DEPLOY_SSH_PORT` | No | `22` | SSH port on the deploy server |
| `CARVE_DEPLOY_SSH_KEY` | Recommended | *(SSH default)* | Path to the dedicated forced-command SSH private key |
| `CARVE_DEPLOY_KNOWN_HOSTS` | Recommended | *(SSH default)* | Path to a pinned `known_hosts` file (verified with `StrictHostKeyChecking=yes`) |

**Step 1 — Create a scoped fine-grained GitHub PAT (click-by-click)**

1. In GitHub, open **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**.
2. Set a short expiration (for example 90 days) and select **Resource owner** for your config repository.
3. Under **Repository access**, choose **Only select repositories** and select `<org>/<config-repo>`.
4. Under **Repository permissions**, grant only:
   - **Contents:** `Read and write` (push PR branches and merge)
   - **Pull requests:** `Read and write` (open, inspect, and merge PRs)
   - **Actions:** `Read-only` (read workflow runs for CI status)
   - **Commit statuses:** `Read-only` (read legacy commit statuses if used)
   - **Metadata:** `Read-only` (selected automatically)
5. Click **Generate token** and copy it once.

> **Why no `Checks` permission is needed:** GitHub's fine-grained PAT UI does not offer a repository `Checks` permission, so `GET /repos/<owner>/<repo>/commits/<sha>/check-runs` returns HTTP `403` for fine-grained PATs. CARVE handles this automatically: on HTTP `403`, `carve_pr_status` and `carve_merge_and_deploy` fall back to `GET /repos/<owner>/<repo>/actions/runs?head_sha=<sha>&per_page=100`, deduplicate reruns by keeping the latest `(id, run_attempt)` per workflow, and report `"source": "actions_run"`.

**Step 2 — Save the token safely on the MCP server (never echo or paste in chat)**

```bash
sudo mkdir -p /etc/carve
sudo install -o carve -g carve -m 0600 /dev/null /etc/carve/github.env
read -rs -p "Paste GitHub PAT: " PAT && echo
printf 'CARVE_GITHUB_TOKEN=%s\n' "$PAT" | sudo tee /etc/carve/github.env >/dev/null
unset PAT
sudo chown carve:carve /etc/carve/github.env && sudo chmod 0600 /etc/carve/github.env
```

**Step 3 — Add a `systemd` drop-in on the MCP server**

```bash
sudo install -d -o carve -g carve -m 0700 /var/lib/carve-mcp
sudo mkdir -p /etc/systemd/system/carve-mcp.service.d
sudo tee /etc/systemd/system/carve-mcp.service.d/20-gitops.conf >/dev/null <<'EOF'
[Service]
Environment=CARVE_GITOPS_REPO=<org>/<config-repo>
Environment=CARVE_GITOPS_REPO_DIR=/opt/carve-config
Environment=CARVE_GITOPS_BASE_BRANCH=main
Environment=CARVE_GITOPS_ALLOWED_HOSTS=fw-staging-01,fw-prod-01
Environment=CARVE_GITOPS_STATE_DIR=/var/lib/carve-mcp
Environment=CARVE_DEPLOY_SSH=carve@deploy.example.internal
Environment=CARVE_DEPLOY_SSH_PORT=22
Environment=CARVE_DEPLOY_SSH_KEY=/home/carve/.ssh/carve_deploy_rpc_ed25519
Environment=CARVE_DEPLOY_KNOWN_HOSTS=/home/carve/.ssh/carve_deploy_known_hosts
EnvironmentFile=-/etc/carve/github.env
EOF
sudo systemctl daemon-reload
sudo systemctl restart carve-mcp.service
```

## Operational Notes

- **YAML formatting in proposals:** `carve_propose_change` serializes updated device files with `yaml.safe_dump`, which may normalize quotes or indentation across the modified file. Always review the proposed diff before approving `carve_open_pr`.
- **Token hygiene & rotation:** Store the GitHub PAT in a root-readable/service-readable `0600` environment file (for example, `/etc/carve/github.env`), never commit it to Git or paste it into chat logs, and rotate it periodically.
- **Optional read-only firewall users:** For defense-in-depth, you can configure a lower-privilege read-only user on Cisco ASA for `plan` / `verify` while reserving privilege-15 write credentials strictly for `carve-deploy`. Verify that your chosen ASA privilege level permits `show running-config` for all managed sections on your ASA software version.
