# MCP Server & Client Setup

CARVE includes an optional **Model Context Protocol (MCP)** server (`carve mcp`) that exposes CARVE's deterministic guardrails to AI assistants (such as Grok Bot, Claude Desktop, or any MCP-compatible client) over `stdio` or HTTP/SSE.

## At a Glance: Hosts, Users, Credentials & Tools

**Hosts and roles**

| Role / Host | What it does | Credentials it holds | What it does NOT hold |
|---|---|---|---|
| **Config Git repo** (`<org>/<config-repo>`) | Source of truth for YAML desired state; enforces branch protection and PR checks on `main` | GitHub branch protection rules and deploy keys | No firewall passwords |
| **CI runner** (`carve-ci`) | Runs offline `carve validate` on every pull request | Runner registration token only | **Zero** firewall secrets, **zero** SSH keys to devices |
| **MCP server** (`carve-mcp`) | Serves MCP over `stdio` or HTTP/SSE; validates, plans, opens PRs, polls CI, and triggers the deploy server | Scoped GitHub PAT (`/etc/carve/github.env`), Git SSH key for PR branches, forced-command SSH key to deploy server, and optional **read-only** firewall credentials | No firewall write credentials (when using a read-only firewall user), no interactive shell on the deploy server |
| **Deploy server** (`deploy.example.internal`) | Pulls merged `main`, runs `validate -> plan -> snapshot -> apply -> verify`, saves `startup-config` | Read-only Git deploy key, firewall admin credentials (`/etc/carve/secrets.env`, mode `0600`) | No GitHub PAT, no write access to Git |
| **Target firewalls** (`fw-staging-01`, `fw-prod-01`) | Run live Cisco ASA configuration reconciled by CARVE | Local/AAA admin user (for deploy server) and optional read-only user (for MCP) | Never receive free-form AI CLI |

**Users, keys and tokens**

| Credential / Key | Location | Scope |
|---|---|---|
| Git deploy key (read-only) | Deploy server (`~/.ssh/config_repo_ro_ed25519`) | `git fetch` / `git pull` from `<org>/<config-repo>` only |
| Git deploy key (read-write) | MCP server (`~/.ssh/config_repo_rw_ed25519`) | Push PR branches (`mcp/*`); cannot bypass branch protection on `main` |
| Fine-grained GitHub PAT (`CARVE_GITHUB_TOKEN`) | MCP server (`/etc/carve/github.env`, mode `0600`) | Open PRs, read PR/Actions status, merge approved PRs on the single config repo |
| Forced-command SSH RPC keypair | Private key on MCP server; public key in deploy server `~carve/.ssh/authorized_keys` | Restricted to `command="/usr/local/bin/carve-deploy-rpc"` with no PTY or forwarding |
| Pinned `known_hosts` | MCP server (`CARVE_DEPLOY_KNOWN_HOSTS`) | Strict host-key verification (`StrictHostKeyChecking=yes`) for the deploy server |
| Firewall secrets (`CARVE_SECRET_*`) | Deploy server (`/etc/carve/secrets.env`, mode `0600`) | Admin credentials used only by the deploy server |

**All 12 MCP tools (7 core + 5 opt-in GitOps)**

| Group | Tool | Access | Purpose |
|---|---|---|---|
| Core | `carve_sections(platform="cisco_asa", tier=None)` | Read-only | List registered CARVE sections, tiers, and DAG dependencies |
| Core | `carve_schema(section=None, platform="cisco_asa")` | Read-only | Export Draft 2020-12 JSON Schema for one or all sections |
| Core | `carve_validate(env=None, host=None, sections=None)` | Read-only | Offline YAML schema and cross-reference validation |
| Core | `carve_plan(env=None, host=None, sections=None)` | Read-only | Compute exact CLI diff, risk flags, and deterministic `plan_hash` (returns JSON; does not write a file) |
| Core | `carve_verify(env=None, host=None, sections=None)` | Read-only | Read-only drift check against live device state |
| Core | `carve_import(out_dir="imported", env=None, host=None, sections=None, split=False)` | Read-only | Brownfield export of live device config to YAML |
| Core | `carve_apply(plan_file, host=None, approved=False, dry_run=True, snapshot=True, write_memory=True)` | Plan-gated | Applies an existing `plan_file` on the MCP host (verified against `plan_hash`; requires `dry_run=False` and `approved=True`) |
| GitOps | `carve_propose_change(host, changes, summary, branch=None, env=None, run_plan=True)` | Local staging | Stages allowlisted YAML edits (`config/**/*.yaml`), validates, optionally runs live plan, and saves pinned `proposal_hash` + `plan_hash` in `CARVE_GITOPS_STATE_DIR` |
| GitOps | `carve_open_pr(proposal_id, proposal_hash, approved=False)` | Approval-gated | Verifies `proposal_hash`, commits allowlisted files to `mcp/...`, pushes, and opens a GitHub PR (requires `approved=True`) |
| GitOps | `carve_pr_status(pr_number)` | Read-only | Returns PR mergeability, `head_sha`, and CI check status (falls back to GitHub Actions runs if `check-runs` returns HTTP `403`) |
| GitOps | `carve_deploy(host, commit_sha, dry_run=True, approved=False)` | Approval-gated | Triggers an allowlisted host deploy on the deploy server over forced-command SSH (`dry_run=False` requires `approved=True`) |
| GitOps | `carve_merge_and_deploy(pr_number, host, expected_head_sha, dry_run=True, approved=False, merge_method=None)` | Approval-gated | Verifies `expected_head_sha` and passing CI; `dry_run=True` previews only; `dry_run=False, approved=True` merges and triggers deploy for the merge commit |

---

## Installation & `mcp` compatibility note

Install CARVE with the optional `mcp` extra. Note that `carve.mcp.server` uses `mcp.server.fastmcp.FastMCP`; because `mcp` `2.x` renamed `FastMCP` to `MCPServer`, pin `mcp>=1.0.0,<2` until CARVE updates its MCP SDK target:

```bash
python3 -m venv /opt/carve/venv
/opt/carve/venv/bin/pip install --upgrade pip
/opt/carve/venv/bin/pip install "carve[mcp]" "mcp>=1.0.0,<2"
```

## Option 1 — `stdio` transport (local workstation or SSH)

For local editors and desktop MCP clients (or over SSH to a deploy host), `stdio` requires no open listening port:

```bash
source /etc/carve/secrets.env
/opt/carve/venv/bin/carve mcp --config-dir /opt/carve-config --transport stdio
```

Example MCP client configuration (`mcp.json`):

```json
{
  "mcpServers": {
    "carve": {
      "command": "/opt/carve/venv/bin/carve",
      "args": ["mcp", "--config-dir", "/opt/carve-config", "--transport", "stdio"],
      "env": {
        "CARVE_SECRET_FW_STG_01_PASSWORD": "<STAGING_PASSWORD>",
        "CARVE_SECRET_FW_STG_01_ENABLE": "<STAGING_ENABLE>"
      }
    }
  }
}
```

## Option 2 — HTTP/SSE transport as a `systemd` service

When running MCP on a dedicated `carve-mcp` host or VM, bind the SSE listener to localhost (or behind an SSH tunnel / authenticated reverse proxy) and load credentials from root-owned or service-owned `0600` environment files.

The CLI supports `carve mcp --config-dir /opt/carve-config --transport sse` directly (defaulting to `127.0.0.1:8000`). To bind a custom host/port and automatically enable the 5 opt-in GitOps tools whenever `CARVE_GITOPS_REPO` is set, use a thin launcher script `/opt/carve/run_mcp_sse.py`:

```python
#!/usr/bin/env python3
import os
from carve.mcp import GitOpsConfig, create_mcp_server

config_dir = os.environ.get("CARVE_CONFIG_DIR", "/opt/carve-config")
host = os.environ.get("CARVE_MCP_HOST", "127.0.0.1")
port = int(os.environ.get("CARVE_MCP_PORT", "8080"))

gitops = GitOpsConfig.from_env(config_dir)
server = create_mcp_server(config_dir=config_dir, gitops=gitops)
server.settings.host = host
server.settings.port = port
server.run(transport="sse")
```

Run it under `systemd` (`/etc/systemd/system/carve-mcp.service`):

```ini
[Unit]
Description=CARVE MCP SSE Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=carve
Group=carve
WorkingDirectory=/opt/carve-config
Environment=CARVE_CONFIG_DIR=/opt/carve-config
Environment=CARVE_MCP_HOST=127.0.0.1
Environment=CARVE_MCP_PORT=8080
EnvironmentFile=/etc/carve/secrets.env
ExecStart=/opt/carve/venv/bin/python3 /opt/carve/run_mcp_sse.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Enable and verify the endpoint:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now carve-mcp.service
curl -sS -I --max-time 2 http://127.0.0.1:8080/sse
```

Example SSE client entry:

```json
{
  "mcpServers": {
    "carve": {
      "url": "http://127.0.0.1:8080/sse"
    }
  }
}
```

---

## Connecting AI assistants over SSE (including Grok Bot)

Any MCP client that supports HTTP/SSE can connect to CARVE's SSE endpoint at `http://127.0.0.1:8080/sse` (same machine) or `http://<mcp-host>:8080/sse` through an SSH tunnel or authenticated proxy. Keep the endpoint off untrusted networks (see the network exposure note below).

**Grok Bot:** add a custom connector, give it a name (for example `carve`) and the SSE URL `http://127.0.0.1:8080/sse`, and choose **This computer** as the execution target when the endpoint is `127.0.0.1` on your workstation. Custom connectors are account-wide, so the connector is available to all of your Grok Bot agents. Optionally, create a dedicated operator agent for a least-distraction workflow: it starts with the read-only tools, drafts schema-valid YAML for review, and never calls mutating tools (`carve_open_pr`, `carve_deploy`, `carve_merge_and_deploy`, or `carve_apply`) without explicit human confirmation of the exact host, diff, and hash.

> **Refreshing the tool cache:** After enabling the 5 opt-in GitOps tools on `carve-mcp`, refresh or restart your MCP client connector so its cached tool list updates from 7 tools to all 12 tools.

**Operational notes & caveats:**

- **Plan files and `carve_apply`:** `carve_plan` returns the plan as JSON directly (no `out_file` parameter). `carve_apply` requires an explicit `plan_file` on the MCP host whose `plan_hash` still matches the live device, plus `dry_run=False` and `approved=True`. In GitOps mode, prefer `carve_propose_change` → `carve_open_pr` → `carve_merge_and_deploy` so every live change goes through Git and the dedicated deploy server.
- **YAML formatting diffs:** `carve_propose_change` writes modified YAML files with `yaml.safe_dump`, which may normalize quotes or indentation across the edited file. The resulting YAML is schema-valid and deploys cleanly, though PR diffs can include formatting lines alongside the semantic edit.
- **Optional read-only firewall user:** For strict least privilege, configure `carve-mcp` with a read-only firewall account (enough for `show running-config`) so only the deploy server holds privilege-15 write credentials. On Cisco ASA 9.20+, note that lower-privilege local users require explicit `privilege show level <N> mode exec command ...` entries and may trigger a forced first-login password change under local password policies — test the account interactively before wiring it into `carve-mcp`.
- **Keep MCP config in sync with Git:** Point `CARVE_CONFIG_DIR` (and `CARVE_GITOPS_REPO_DIR`) at a Git checkout of your configuration repository so validation, plans, and drift checks reflect merged pull requests rather than a stale static copy.
- **Network exposure note:** CARVE's SSE transport does not implement its own authentication layer. Never bind it to a public or untrusted network interface; keep it bound to `127.0.0.1` or behind an authenticated reverse proxy / SSH tunnel.

---

## Client Tool-Cache Refresh Note

When upgrading `carve-mcp` (for example, enabling the 5 opt-in GitOps tools so the server exposes all 12 tools instead of 7), some desktop MCP clients cache the previous tool list until reconnected. Refresh the tool catalog or reconnect/restart the client so the new tools appear.

## Next Steps

- Enable the 5 opt-in GitOps tools and configure your GitHub PAT in [GitOps MCP Workflow & PAT Setup](mcp-workflow.md).
- Set up the isolated deploy server RPC in [Deploy Server RPC Contract](deploy-rpc.md).
- Browse all 12 tools in the [MCP Tools Reference](../reference/mcp-tools.md).
