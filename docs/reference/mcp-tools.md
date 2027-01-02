# MCP Tools Reference

`carve mcp` exposes **10 core tools** by default and **5 opt-in GitOps tools** when `CARVE_GITOPS_*` / `CARVE_DEPLOY_*` are configured (15 tools total).

## Core Tools (10 — Always Registered)

| Tool | Mutates Device? | Purpose | Key Guardrails |
|---|---|---|---|
| `carve_sections` | No | List all registered sections, tiers, and DAG dependencies | Read-only; offline |
| `carve_schema` | No | Return Draft 2020-12 JSON Schema for one or all sections | Read-only; offline |
| `carve_validate` | No | Run offline schema & cross-reference validation | Read-only; offline |
| `carve_plan` | No | Compute exact CLI diff, risk flags, and `plan_hash` against live state | Read-only SSH fetch; secret-redacted |
| `carve_verify` | No | Re-read live state and report per-section drift | Read-only SSH fetch |
| `carve_import` | No (writes YAML) | Export live running-config to schema-valid YAML with secret placeholders | Read-only on device; redacts secrets |
| `carve_apply` | **Yes (gated)** | Apply a reviewed plan file to a device (supports `on_error`, `confirm_timeout`, `reload_fallback`, `transactional_commit`) | Always requires `plan_file`; non-dry-run requires `approved=True` + live `plan_hash` verification |
| `carve_deployments` | No | List recent local deployment history records | Read-only; secret-redacted |
| `carve_confirm` | **Yes** | Confirm a pending commit-confirmed deployment (stops watcher, cancels reload, runs `write memory`) | Requires an active `pending_confirm` deployment |
| `carve_rollback` | **Yes (gated)** | Plan (`dry_run=True`) or execute a reverse-delta rollback for a past deployment | Defaults to `dry_run=True`; non-dry-run requires `approved=True` |

## Opt-In GitOps Tools (5 — Registered When `CARVE_GITOPS_*` Configured)

| Tool | Mutates Git / Device? | Purpose | Key Guardrails |
|---|---|---|---|
| `carve_propose_change` | Local working tree / state dir only | Patch a device YAML file, validate offline, and compute live CLI plan + `plan_hash` | Enforces `CARVE_GITOPS_ALLOWED_HOSTS` and `CARVE_GITOPS_ALLOWED_GLOBS`; never pushes or mutates device |
| `carve_open_pr` | GitHub branch + PR | Commit a reviewed proposal to a feature branch and open a Pull Request | Requires valid `proposal_id`; enforces branch prefix (`CARVE_GITOPS_BRANCH_PREFIX`); never pushes to `main` |
| `carve_pr_status` | No | Inspect PR mergeability and CI check status | Read-only; automatically falls back to `/actions/runs` if `/check-runs` returns HTTP `403` |
| `carve_deploy` | **Yes (gated, via RPC)** | Trigger `carve-deploy-rpc` over forced-command SSH for a specific commit SHA | Defaults to `dry_run=True`; MCP host never holds firewall credentials |
| `carve_merge_and_deploy` | **Yes (gated)** | Merge a green PR and deploy the resulting `merge_sha` via `carve-deploy-rpc` | Blocks if CI `checks_status != "success"`; non-dry-run requires explicit `approved=True` |

## Related Pages

- [MCP Server & Client Setup](../gitops-mcp/mcp-server.md)
- [GitOps MCP Workflow & PAT Setup](../gitops-mcp/mcp-workflow.md)
- [AI-Native JSON Contracts](../gitops-mcp/json-contracts.md)
