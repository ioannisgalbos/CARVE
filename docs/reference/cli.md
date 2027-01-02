# CLI Reference

Global invocation:

```bash
carve [--version | -V] [--help] COMMAND [OPTIONS]
```

## Common Targeting Options

Most commands share the following repository and targeting options:

| Option | Short | Env Var | Description |
|---|---|---|---|
| `--config-dir <path>` | `-c` | `CARVE_CONFIG_DIR` | Path to the CARVE config repository (default: `.`) |
| `--env <str>` | `-e` | — | Limit execution to one environment |
| `--host <str>` | `-H` | — | Limit execution to one or more hosts (repeatable) |
| `--section <str>` | `-s` | — | Limit execution to one or more sections (repeatable) |
| `--json` | — | — | Emit deterministic, secret-redacted machine-readable JSON (`schema_version: "1.0"`) |

---

## `carve validate`

Offline validation of metadata, Draft 2020-12 JSON Schemas, and cross-section references. Never connects to a device.

```bash
carve validate [-c PATH] [-e ENV] [-H HOST]... [-s SECTION]... [--json]
```

## `carve plan`

Read-only: connects over SSH, fetches managed sections, and computes the exact CLI diff, risk flags, and `plan_hash`.

```bash
carve plan [-c PATH] [-e ENV] [-H HOST]... [-s SECTION]... [--out PATH] [--json]
```

| Option | Short | Description |
|---|---|---|
| `--out <path>` | `-o` | Write the secret-redacted, hash-verified plan JSON to `<path>` while printing the operator summary table to stdout |

## `carve apply`

Takes an ASA-native snapshot, applies changes in Two-Phase DAG order, verifies zero drift, and runs verified `write memory`.

```bash
carve apply [-c PATH] [-e ENV] [-H HOST]... [-s SECTION]... \
  [--plan-file PATH] [--dry-run] [--no-snapshot] [--no-save] [--log-dir PATH] [--json]
```

| Option | Alias | Description |
|---|---|---|
| `--plan-file <path>` | `--plan` | Apply **only** this reviewed plan file (verified against live `plan_hash`) |
| `--dry-run` | — | Preview planned commands without mutating the device |
| `--no-snapshot` | — | Skip the pre-deploy `disk0:` snapshot |
| `--no-save` | — | Skip post-verify `write memory` |
| `--log-dir <path>` | — | Write a plain-text, ANSI-free, secret-redacted `deploy_YYYYMMDD_HHMMSS.log` audit file |
| `--on-error <policy>` | — | Failure policy: `stop-and-rollback` (default), `stop`, or `continue` |
| `--confirm-timeout <dur>` | — | Commit-confirmed timer (e.g. `10m`, `120s`). Defers `write memory` and spawns a detached watcher that reverts if unconfirmed |
| `--reload-fallback` | — | Opt-in on-device `reload in` fallback for `--confirm-timeout` (reboots the ASA if SSH is lost; causes an outage) |
| `--transactional-commit <mode>` | — | ASA `asp rule-engine transactional-commit` mode: `off`, `deploy` (temporary), or `persistent` |
| `--no-connectivity-check` | — | Skip the post-deploy fresh-SSH connectivity check |
| `--history-dir <path>` | — | Override local deployment history directory (default: `.carve/deployments`) |

> `carve deploy` is an alias for `carve apply` with the same options.

## `carve confirm`

Confirm a pending commit-confirmed deployment: stops the detached watcher, cancels any armed `reload in`, and runs verified `write memory`.

```bash
carve confirm [DEPLOYMENT_ID] [-c PATH] [-H HOST] [--no-save] [--history-dir PATH] [--json]
```

## `carve rollback`

Compute and apply a reverse-delta rollback for a past deployment through CARVE's diff engine (never `copy ... running-config`). Shows the reverse plan first and requires `--yes` to execute.

```bash
carve rollback DEPLOYMENT_ID [-c PATH] [--dry-run] [--yes] [--no-save] [--history-dir PATH] [--json]
```

## `carve history`

List local deployment history records stored in `.carve/deployments/`.

```bash
carve history [-c PATH] [-H HOST] [--limit N] [--history-dir PATH] [--json]
```

## `carve verify`

Read-only drift check comparing live running-config against desired YAML state.

```bash
carve verify [-c PATH] [-e ENV] [-H HOST]... [-s SECTION]... [--json]
```

## `carve import`

Brownfield onboarding: exports live device configuration into schema-valid YAML with secret placeholders.

```bash
carve import [-c PATH] [-e ENV] [-H HOST]... [-s SECTION]... \
  --out DIR [--split] [--include-empty] [--json]
```

| Option | Short | Description |
|---|---|---|
| `--out <path>` | `-o` | Output directory for generated YAML and skeleton secrets file |
| `--split` | — | Write one YAML file per section under the output directory |
| `--include-empty` | — | Include empty sections in the exported output |

## `carve snapshot`

Creates an ASA-native running-config backup on `disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg` using `copy /noconfirm running-config`.

```bash
carve snapshot [-c PATH] [-e ENV] [-H HOST]... [--prune] [--keep INT] [--json]
```

| Option | Default | Description |
|---|---|---|
| `--prune` | `false` | Prune older `carve-backup-*.cfg` files after creating the snapshot |
| `--keep <int>` | `10` | Number of recent snapshots to retain when pruning |

## `carve sections`

Lists all registered configuration sections, tiers (0, 1, or 2), and DAG dependencies.

```bash
carve sections [-c PATH] [--platform cisco_asa] [--tier 0|1|2] [--json]
```

## `carve schema`

Exports Draft 2020-12 JSON Schema(s) for one section or all registered sections.

```bash
carve schema [section] [-c PATH] [--platform cisco_asa] [--out PATH] [--json]
```

## `carve mcp`

Runs the optional Model Context Protocol (MCP) server.

```bash
carve mcp [-c PATH] [--transport stdio|sse]
```

| Option | Default | Description |
|---|---|---|
| `--config-dir <path>` | `.` | Path to the CARVE config repository (`CARVE_CONFIG_DIR`) |
| `--transport <str>` | `stdio` | MCP transport: `stdio` or `sse` |
