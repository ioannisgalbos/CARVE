# Changelog

All notable changes to CARVE are documented in this file.


## [Unreleased]

- **Atomic-style safe deployments & automatic rollback:**
  - Default `on_error: stop-and-rollback` policy captures pre-deploy section state before apply and reverts automatically via CARVE's own diff engine (never `copy ... running-config`), followed by post-rollback verification and a post-deploy fresh-SSH connectivity check. Also supports `on_error: stop` and `on_error: continue`.
  - **Commit-confirmed timer** (`carve apply --confirm-timeout 10m`, `carve confirm`) defers `write memory` and spawns a detached watcher process (`start_new_session=True`) that survives terminal loss and auto-reverts on expiry; optional opt-in `--reload-fallback` arms on-device `reload in` for management lockout recovery.
  - **ASA transactional commit** (`asp rule-engine transactional-commit access-group|nat`) via `deployment.transactional_commit` / `--transactional-commit` in `off`, `deploy` (temporary, restored in `finally`), or `persistent` mode.
  - **Local deployment history & manual rollback:** `.carve/deployments/`, `carve history`, `carve rollback <id>` (plan-first with `--yes` confirmation), `carve deploy` alias, and MCP tools `carve_deployments`, `carve_confirm`, `carve_rollback`.

## [1.0.0] - 2026-12-22

### Cisco ASA Logging Coverage
- `logging` moved from a Tier-1 spec to a Tier-2 plugin covering production syslog scenarios: `logging host` over UDP, TCP and TLS (`secure`), `format emblem`, `reference-identity`, `analytics` and per-host timestamps, IPv4 and IPv6, `permit-hostdown`, `device-id`, `timestamp rfc5424` (boolean still accepted), destinations by level or logging list, logging lists, per-message overrides, rate limits, classes, mail addresses, standby, hide username, debug-trace, flash/FTP buffer wrap (FTP password via `{{ secret:<KEY> }}`, always masked)
- Optional host metadata `name` and `collector` (`splunk`, `qradar`, `sentinel`, `elastic`, `graylog`, `arcsight`, `syslog-ng`, `rsyslog`, `generic`) emit no CLI and never cause drift; `collector: splunk` adds validation warnings (timestamps off, missing device-id, TCP without `permit-hostdown`, emblem format, UDP suggestion)
- Fixes false drift for hosts stored with `secure` or `format emblem`, and for TCP hosts stored as `6/<port>`
- A logging list bound to a destination (`trap`, `buffered`, `console`, `monitor`, `asdm`, `history`, `mail`) cannot be modified on the ASA. CARVE unbinds every destination using the list, applies the list changes and rebinds each destination to its desired level or list, and raises a MEDIUM `LOGGING_LIST_REBIND` risk because syslog to that destination pauses briefly
- Recipes: Splunk over UDP 514, Splunk over TLS, two collectors with a filtered list, silence noisy messages and raise others

### Operator Reporting, Deploy Logging & Deployment Models
- Operator-friendly terminal reporting (`carve/reporting.py`) across `validate`, `plan`, `apply`, `verify`, `import`, and `snapshot` with aligned summary tables, status badges, elapsed duration, snapshot/restore footers, bold final status banners, and automatic ANSI stripping when piped
- `carve plan --out <file>` to display the operator summary table while saving the redacted, hash-verified plan JSON to disk
- `carve apply --log-dir <dir>` to write plain-text, ANSI-free, secret-redacted `deploy_YYYYMMDD_HHMMSS.log` audit logs
- Concise human error hints for SSH authentication failures, missing `CARVE_SECRET_*` variables, connection timeouts/refusals, and stale `plan_hash` files (while keeping `--json` contracts unchanged)
- **Deployment Models** guide in `README.md` documenting the dedicated deploy server + PR validation gate workflow (Jenkinsfile, GitHub Actions, restricted `/etc/carve/secrets.env`, and ready-to-use `bin/deploy` wrapper script)

### Milestone 1 — Core Engine, Secrets, DAG & Transport
- 4-layer GitOps config merge (`defaults` -> `envs` -> `groups` -> `devices`)
- Pluggable secret backends (`env`, `sops`, `vault`, `gpg`) with recursive redaction
- Two-phase Dependency DAG (forward adds/updates, reverse deletes)
- Persistent Netmiko SSH session, SCP transfer wrapper, ASA `disk0:` snapshots with pruning, and verified `write memory`
- Deterministic `--json` CLI contracts with `plan_hash` approval enforcement

### Milestone 2 — Tier-1 Declarative Spec Engine & 23 Cisco ASA Specs
- Pydantic v2 spec meta-schema with ASA version bounds and semantic field validation
- Draft 2020-12 JSON Schema generator, running-config parser, and CLI renderer with secret masking
- 23 Cisco ASA 9.16+/9.20 Tier-1 specs covering objects, object-groups, routing, NTP, SSH, HTTP, SSL, logging, SNMP, DNS, timeouts, MPF QoS, LDAP, AAA, and cert-maps

### Milestone 3 — 11 Cisco ASA Tier-2 Specialized Plugins
- `interface` (with `Management0/0` protection), ordered/unordered `access-list`, `access-group`, and 3-section `nat`
- VPN & PKI: `group-policy`, `tunnel-group`, `dap` (CLI + `dap.xml` over SCP), `webvpn`, and `crypto-pki`
- HA & lifecycle: plan-only-by-default `failover` and reload-flagged `boot-image`

### Milestone 4 — Brownfield Onboarding (`carve import`), MCP Server & Release Docs
- `carve import` reverse-onboarding across all 34 Cisco ASA sections with zero-diff round-trip, secret placeholder masking, `secrets.env.example` generation, and `--split` mode
- `carve sections` CLI discovery command
- Optional Model Context Protocol server (`carve/mcp/`, `carve mcp`, `carve[mcp]` extra) with read-only tools and plan-hash + explicit approval guardrails for `carve_apply`
- Architecture, spec authoring, plugin authoring, and AI/JSON contract documentation (`docs/`), `CONTRIBUTING.md`, and GitHub Actions CI
