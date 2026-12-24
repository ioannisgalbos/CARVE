# AI-Native JSON Contracts & MCP Server

CARVE is designed so humans, CI pipelines, and AI agents share the exact same deterministic guardrail loop:

```text
edit YAML -> carve validate -> carve plan --json -> human approval -> carve apply --plan-file -> carve verify
```

Agents propose declarative YAML validated against CARVE's JSON Schemas. **CARVE never accepts free-form CLI from an AI agent.**

## Operator Output vs. Machine-Readable `--json`

- **Default terminal output** (without `--json`) is formatted for human operators with aligned summary tables, status badges, elapsed durations, snapshot/restore hints, and concise error hints. ANSI colour codes are automatically stripped when stdout/stderr is not a TTY.
- **`carve plan --out <file>`** renders the operator summary table to stdout while writing the exact deterministic, secret-redacted plan JSON (with `plan_hash`) to `<file>`.
- **`carve apply --log-dir <dir>`** writes a plain-text, ANSI-free, secret-redacted `deploy_YYYYMMDD_HHMMSS.log` audit file capturing the deploy/verify tables, commands sent, and rollback instructions.
- **`--json` contracts (`schema_version: "1.0"`)** are unchanged and remain strictly backward-compatible for CI pipelines and AI agents.

## Determinism & Secret Redaction Guarantees

Every `--json` command guarantees:

1. **Stable key ordering:** All JSON output is serialized with `sort_keys=True, indent=2`.
2. **Comparable payloads:** `plan_hash` (`sha256:<hex>`) hashes the deterministic diff payload while ignoring run-time `meta` timestamps.
3. **Secret redaction:** Every resolved secret value is recursively replaced with `<REDACTED>` before emission.
4. **Structured errors:** On failure, `--json` emits `{"error": "...", "error_type": "...", "ok": false}` with non-zero exit code.

## CLI JSON Contracts & Exit Codes

| Command | Mutates Device? | Key JSON Fields | Exit Codes |
|---|---|---|---|
| `carve sections --json` | No | `[{name, platform, tier, depends_on, description}]` | `0` ok |
| `carve schema [section] --json` | No | Draft 2020-12 JSON Schema object (or map of all sections) | `0` ok, `2` unknown section |
| `carve validate --json` | No | `{valid, hosts, issues}` | `0` valid, `1` invalid |
| `carve plan --json` | No | `{schema_version, host, platform, plan_hash, summary, risks, sections, meta}` | `0` ok, `2` error |
| `carve apply --plan-file <file> --json` | Yes (unless `--dry-run`) | `[{host, dry_run, success, snapshot, sections, verified, saved, errors, restore_hint}]` | `0` ok, `1` failed |
| `carve verify --json` | No | `[{host, in_sync, sections: [{section, in_sync, drift}]}]` | `0` in sync, `1` drift |
| `carve import --out <dir> --json` | No | `{schema_version, host, platform, out_dir, device_file, secrets_file, sections, secrets, warnings, summary}` | `0` ok, `2` error |
| `carve snapshot --json` | Saves snapshot to `disk0:` | `[{host, snapshot, pruned}]` | `0` ok, `2` error |

## Optional MCP Server (`carve mcp`)

Install the optional MCP extra:

```bash
pip install 'carve[mcp]'
carve mcp --config-dir /path/to/config-repo
```

### Exposed MCP Tools

| Tool | Read-Only? | Guardrails |
|---|---|---|
| `carve_sections` | Yes | Lists all registered sections, tiers, and DAG dependencies |
| `carve_schema` | Yes | Returns Draft 2020-12 JSON Schema for schema-valid YAML authoring |
| `carve_validate` | Yes | Offline schema + cross-reference validation |
| `carve_plan` | Yes | Computes exact CLI diff, risk flags, and `plan_hash` |
| `carve_verify` | Yes | Re-reads live state and reports drift |
| `carve_import` | Yes (on device) | Exports live config to schema-valid YAML with secret placeholders |
| `carve_apply` | **Gated** | Always requires `plan_file`; non-dry-run execution requires explicit `approved=True` and live `plan_hash` verification |

## GitOps MCP Tool Contracts (Opt-In)

When the 5 GitOps tools are enabled via `CARVE_GITOPS_*` and `CARVE_DEPLOY_*`, they return deterministic JSON envelopes:

| Tool | Key Returned Fields | Guardrails |
|---|---|---|
| `carve_propose_change` | `proposal_id`, `host`, `file`, `diff`, `plan_hash`, `plan`, `validation` | Validates offline & computes live read-only plan; never pushes or mutates device |
| `carve_open_pr` | `pr_number`, `pr_url`, `branch`, `base`, `proposal_id` | Requires valid `proposal_id` and allow-listed host/glob; never merges |
| `carve_pr_status` | `pr_number`, `state`, `mergeable`, `checks_status`, `checks[]` (`source`: `check_run` or `actions_run`) | Read-only; falls back to `/actions/runs` if `/check-runs` returns `403` |
| `carve_deploy` | `ok`, `host`, `commit`, `dry_run`, `planned_commands`, `snapshot`, `applied`, `in_sync` | Calls `carve-deploy-rpc` over forced-command SSH; `dry_run=True` by default |
| `carve_merge_and_deploy` | `merged`, `merge_sha`, `deploy` | Requires `checks_status == "success"` and explicit `approved=True` (when `dry_run=False`) |

See [MCP Tools Reference](../reference/mcp-tools.md) for the complete parameter list of all 12 tools.
