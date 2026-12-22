# CARVE Architecture

CARVE (**Cisco Automated Reconciliation and Verification Engine**) is a declarative, GitOps-native, AI-native Infrastructure-as-Code tool for Cisco network devices (Cisco ASA 9.16+/9.20 in `v1.0.0`, with multi-platform support for Cisco IOS/IOS-XE).

## Core Design Principles

1. **Declarative desired state:** Configuration is defined in layered YAML files, never imperative CLI scripts.
2. **Read-only by default:** `validate`, `plan`, `verify`, `import`, `schema`, and `sections` never mutate a device.
3. **Two-tier plugin architecture:**
   - **Tier 1 (`carve/generic/`):** A single spec-driven engine that turns declarative YAML specs into parsers, CLI renderers, diff engines, JSON Schemas, and brownfield exporters. Covers 23 Cisco ASA sections.
   - **Tier 2 (`carve/platforms/cisco_asa/plugins/`):** Specialized Python plugins for stateful, ordered, or file-backed sections (`interface`, `access-list`, `access-group`, `nat`, `group-policy`, `tunnel-group`, `dap`, `webvpn`, `crypto-pki`, `failover`, `boot-image`). Covers 11 Cisco ASA sections.
4. **Two-phase Dependency DAG (`carve/core/dag.py`):**
   - **Phase 1 (Forward / topological order):** Additions, updates, and SCP file uploads run dependencies-first (e.g., `interface` -> `object-network` -> `access-list` -> `access-group` -> `nat`).
   - **Phase 2 (Reverse / reverse-topological order):** Removals run dependants-first so Cisco ASA reference locks are cleanly unwound (e.g., unbind `access-group` before deleting an `access-list` or referenced `object-network`).
5. **Unmanaged sections are untouched:** Omitting a section from a device YAML means CARVE neither reads nor modifies that section during `plan` or `apply`.

## Layered Config Merge Order

CARVE resolves each device's desired state by merging up to four layers in order:

1. `config/defaults/*.yaml` — Global baseline defaults
2. `config/envs/<environment>/*.yaml` — Environment overrides (e.g., `staging`, `production`)
3. `config/groups/<group>/*.yaml` — Role/site group overrides (in declared group order)
4. `config/devices/<hostname>.yaml` — Device-specific overrides and `metadata`

List items with an identity key (e.g., `name`) can be merged by key or explicitly removed with `state: absent`.

## Session, Snapshot, Apply, and Verified Save

- **Single persistent SSH session:** CARVE opens one Netmiko SSH session per device per run and reuses it across `fetch`, snapshot, `apply`, `verify`, and `write memory`.
- **ASA-native snapshots:** Before the first mutating command, CARVE saves `disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg` using `copy /noconfirm running-config <target>` and prunes older `carve-backup-*.cfg` files (default `keep: 10`).
- **Fail-fast:** If any section returns an ASA error, CARVE halts immediately and prints exact restore instructions (`copy disk0:/... startup-config` + `reload`).
- **Verified `write memory`:** After post-apply `verify` confirms zero drift, CARVE saves startup-config and verifies `[OK]` (or matching `show checksum`).

## Pluggable Secret Backends

Secret references use `{{ secret:<KEY> }}` syntax and are resolved at runtime without mutating YAML on disk:

- `env` — Environment variables (`CARVE_SECRET_<KEY>`)
- `sops` — Mozilla SOPS encrypted YAML/JSON files
- `vault` — HashiCorp Vault KV v1/v2
- `gpg` — GPG-encrypted files

Resolved secret values are automatically redacted as `<REDACTED>` in all CLI output, plan files, and `--json` responses.
