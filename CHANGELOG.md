# Changelog

All notable changes to CARVE are documented in this file.

## [1.0.0] - 2026-12-22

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
