# Environment Variables & Standard Paths

## Core CLI & Secrets

| Variable | Used By | Description |
|---|---|---|
| `CARVE_CONFIG_DIR` | CLI & MCP | Default path to the CARVE config repository (overridden by `--config-dir`) |
| `CARVE_SECRET_<KEY>` | `env` secret backend | Resolves `{{ secret:<KEY> }}` references at runtime |

## Opt-In GitOps MCP Variables

| Variable | Required? | Description |
|---|---|---|
| `CARVE_GITOPS_REPO` | Yes (for GitOps) | Target GitHub repository in `owner/repo` format |
| `CARVE_GITOPS_REPO_DIR` | Yes (for GitOps) | Local Git clone directory on `mcp-host` |
| `CARVE_GITOPS_STATE_DIR` | No | Directory storing pending proposal JSON state (e.g., `/var/lib/carve-mcp`) |
| `CARVE_GITOPS_BASE_BRANCH` | No (default `main`) | Target base branch for Pull Requests |
| `CARVE_GITOPS_BRANCH_PREFIX` | No (default `mcp/`) | Required prefix for MCP-created feature branches |
| `CARVE_GITOPS_MERGE_METHOD` | No (default `squash`) | GitHub merge method (`merge`, `squash`, or `rebase`) |
| `CARVE_GITOPS_ALLOWED_HOSTS` | Recommended | Comma-separated allow-list of hostnames MCP may propose changes for |
| `CARVE_GITOPS_ALLOWED_GLOBS` | Recommended | Comma-separated allow-list of relative file globs MCP may edit |
| `CARVE_GITOPS_AUTO_FETCH` | No | Automatically `git fetch` before proposing changes or opening PRs |
| `CARVE_GITOPS_AUTHOR_NAME` | No | Git commit author name for MCP commits |
| `CARVE_GITOPS_AUTHOR_EMAIL` | No | Git commit author email for MCP commits |
| `CARVE_GITHUB_TOKEN` | Yes (for PRs) | Fine-Grained GitHub PAT (stored in `0600` env file) |
| `CARVE_GITHUB_TOKEN_ENV` | No | Alternate env var name holding the GitHub PAT |
| `CARVE_GITHUB_API_URL` | No | Override GitHub API base URL (for GitHub Enterprise Server) |

## Deploy Server RPC Variables

| Variable | Required? | Description |
|---|---|---|
| `CARVE_DEPLOY_SSH` | Yes (for deploy) | SSH target `user@deploy-host` running `carve-deploy-rpc` |
| `CARVE_DEPLOY_SSH_KEY` | Yes (for deploy) | Path to the dedicated forced-command SSH private key on `mcp-host` |
| `CARVE_DEPLOY_SSH_PORT` | No (default `22`) | SSH port for `deploy-host` |
| `CARVE_DEPLOY_KNOWN_HOSTS` | Recommended | Path to strict `known_hosts` file pinning `deploy-host`'s host key |

## Standard Server Paths

| Path | Host | Permissions | Purpose |
|---|---|---|---|
| `/etc/carve/github.env` | `mcp-host` | `0600` | GitHub PAT (`CARVE_GITHUB_TOKEN`) |
| `/etc/carve/secrets.env` | `deploy-host` | `0600` | Firewall SSH/enable secrets (`CARVE_SECRET_*`) |
| `/var/lib/carve-mcp/` | `mcp-host` | `0750` | GitOps proposal state directory (zero secrets stored) |
| `/srv/carve/` | `deploy-host` | `0750` | Deploy server venv, config repo checkout, and audit logs |
| `/usr/local/bin/carve-deploy` | `deploy-host` | `0755` | Operator deploy wrapper script |
| `/usr/local/bin/carve-deploy-rpc` | `deploy-host` | `0755` | SSH forced-command JSON RPC entrypoint |
| `/etc/systemd/system/carve-mcp.service` | `mcp-host` | `0644` | `systemd` unit for HTTP/SSE MCP server |
