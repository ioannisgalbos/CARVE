# Exit Codes & Error Hints

## Command Exit Codes

| Command | Exit `0` | Exit `1` | Exit `2` |
|---|---|---|---|
| `carve validate` | All files & references valid | Validation errors found | Fatal runtime/config error |
| `carve plan` | Plan computed successfully | — | Connection, secret, or config error |
| `carve apply` | Apply, verify, and save succeeded | Apply or post-apply verify failed | Invalid plan file, `plan_hash` mismatch, or runtime error |
| `carve verify` | All managed sections `in_sync` (0 drift) | Drift detected in one or more sections | Connection or runtime error |
| `carve import` | Export completed | — | Connection or runtime error |
| `carve snapshot` | Snapshot saved (and pruned if requested) | — | Connection or runtime error |
| `carve sections` | Listed successfully | — | Invalid platform/tier |
| `carve schema` | Schema exported | — | Unknown section name |

## Structured `--json` Error Envelope

When `--json` is passed and a command fails, CARVE writes a deterministic JSON error object and exits non-zero:

```json
{
  "error": "Plan hash mismatch: live device state changed since plan was generated.",
  "error_type": "PlanHashMismatchError",
  "ok": false
}
```

## Common Error Hints & Troubleshooting

| Symptom / Error | Likely Cause | Resolution |
|---|---|---|
| `PlanHashMismatchError` | Running-config changed between `carve plan` and `carve apply --plan-file` | Re-run `carve plan --out plan.json`, review the updated diff, and re-apply |
| `SecretNotFoundError` | `{{ secret:<KEY> }}` has no matching `CARVE_SECRET_<KEY>` or backend entry | Export the missing secret or verify your `secrets.backend` config in `carve.yaml` |
| `403 Forbidden` on GitHub `/check-runs` | Fine-Grained PAT lacks `Checks: Read` (often unavailable on personal/repo-scoped PATs) | CARVE automatically falls back to `/actions/runs` when `Actions: Read` is granted on the PAT |
| ASA `ERROR: % Invalid input detected` during apply | ASA version mismatch or unsupported keyword on target firmware | Set `metadata.asa_version` accurately, inspect the fail-fast error output, and restore from the pre-deploy `disk0:/carve-backup-*.cfg` snapshot if needed |
| MCP client only shows 7 tools instead of 12 | Client cached the previous tool list or `CARVE_GITOPS_*` env vars are not loaded in `carve-mcp.service` | Confirm `CARVE_GITOPS_REPO` / `CARVE_GITOPS_REPO_DIR` are set, restart `carve-mcp.service`, and refresh/reconnect the MCP client |
