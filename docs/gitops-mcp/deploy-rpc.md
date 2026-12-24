# Deploy Server Forced-Command RPC Contract

To keep firewall SSH credentials off the MCP host, `carve-mcp` delegates live deployments to a dedicated deploy server via an SSH **forced command** (`carve-deploy-rpc`) pinned in `authorized_keys`.

## Deploy Server Forced-Command RPC Contract (`carve-deploy-rpc`)

`carve_deploy` and `carve_merge_and_deploy` never run arbitrary shell commands on the deploy server. `ForcedCommandSshDeployTrigger` invokes `ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes ...` with **no remote command arguments** and sends a single JSON line on `stdin`:

```json
{"host": "fw-staging-01", "commit_sha": "0123456789abcdef0123456789abcdef01234567", "mode": "dry-run"}
```

On the deploy server, pin the MCP server's public key in `~carve/.ssh/authorized_keys` with a forced command and all forwarding disabled:

```text
command="/usr/local/bin/carve-deploy-rpc",no-agent-forwarding,no-port-forwarding,no-pty,no-X11-forwarding,no-user-rc ssh-ed25519 <YOUR_MCP_DEPLOY_PUBLIC_KEY> carve-mcp-deploy-rpc
```

Your `/usr/local/bin/carve-deploy-rpc` script (owned by `root:root`, mode `0755`) should:

1. Acquire an exclusive lock (for example `flock` on `/tmp/carve-deploy-rpc.lock`) so concurrent deploys cannot overlap.
2. Parse and validate `host` (against a server-side allowlist), `commit_sha` (40-hex commit on `origin/main`), and `mode` (`"dry-run"` or `"deploy"`).
3. Load firewall credentials from `/etc/carve/secrets.env` (`0600`), fetch `origin`, verify `commit_sha` is an ancestor of `origin/main`, and fast-forward or archive that exact commit.
4. Run CARVE `validate`, `plan`, and (when `mode == "deploy"`) `apply` with snapshot + `write memory` + `verify`, then print a single JSON object to `stdout`.

> **Important `Plan` JSON structure note for RPC wrappers:** `Plan.model_dump(mode="json")` does **not** contain top-level `cli_commands` or `has_changes` keys. Collect planned CLI commands from the nested sections list and check `not plan.is_empty`:
>
> ```python
> cli_commands = [
>     cmd
>     for sec in plan_dict.get("sections", [])
>     for ch in sec.get("changes", [])
>     for cmd in ch.get("commands", [])
> ]
> has_changes = not plan.is_empty
> ```
>
> Also gate both the JSON `"ok"` field and the process exit code on **both** apply success and post-apply verification: `ok = all(r.success for r in apply_results) and all(v.in_sync for v in verify_results)`.

## Security Properties of the Forced-Command Pattern

- **Least privilege:** The SSH key on `carve-mcp` can **only** execute `/usr/local/bin/carve-deploy-rpc`; interactive shells, port forwarding, and arbitrary commands are disabled in `authorized_keys`.
- **Commit-pinned deploys:** The RPC wrapper fetches the exact merged commit SHA from the config repository and refuses to deploy unmerged or arbitrary local edits.
- **Exact Plan JSON contract:** Always collect planned CLI commands from `plan_dict["sections"][*]["changes"][*]["commands"]`, evaluate `not plan.is_empty` to determine whether changes exist, and tie both `ok` and the process exit code to **both** apply success and post-apply `verify` returning `in_sync: true`.
