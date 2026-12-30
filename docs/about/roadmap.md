# Roadmap & Build Milestones

## Completed Build Milestones (`v1.0.0`)

## 5.3 Phased build milestones

The version stays at **`v1.0.0`** through all milestones; milestones are internal and are not published as releases.

| Milestone | Scope | Exit criteria |
|---|---|---|
| **Milestone 1 — Core Engine and Session Layer** | CLI skeleton, layered config merge, secret backend interface, plugin registry, two-phase DAG, Plan/Change/RiskFlag models, text + JSON reporting, single persistent Netmiko session, SCP wrapper, `disk0:/carve-backup-*` snapshots, verified `write memory`, local ASAv lab | `carve plan` connects to the lab ASAv over one session, takes a snapshot, and prints an empty plan in text and JSON |
| **Milestone 2 — Tier-1 Generic Engine and Specs** | Spec meta-schema, `flat_lines` and `hierarchical_block` modes, parser, renderer, negation rules, version constraints, secret masking, generated JSON Schemas, all 18 Tier-1 sections, cross-reference validation | All Tier-1 sections converge the lab ASAv from YAML and report zero drift in `verify` |
| **Milestone 3 — Tier-2 Stateful Plugins** | interface, ordered/unordered access-list + access-group, nat, group-policy, tunnel-group, dap (CLI + `dap.xml`), webvpn, crypto-pki, failover, boot-image; two-phase add/delete handling across all dependencies | Reference-lock scenarios (delete referenced objects/ACLs) succeed without ASA errors; DAP round-trips through SCP |
| **Milestone 4 — `carve import`, Docs, AI/JSON Contracts and `v1.0.0` Release** | Reverse onboarding with the same specs, brownfield import tests, documentation site/README, stable JSON contracts, optional MCP wrapper, packaging and public release | Existing lab ASA imported into YAML, re-planned with zero diff; docs complete; **`v1.0.0`** published |

---

---

## Roadmap Beyond `v1.0.0`

- **Cisco IOS / IOS-XE platform module** (`platforms/cisco_ios/`) reusing the core, session layer, DAG and Tier-1 engine.
- **Expanded MCP server transports and authentication** (e.g., OAuth / mTLS) beyond `stdio` and local SSE, plus compatibility with `mcp` `2.x`.
- **More secret backends** and external inventory sources.
- **Additional ASA sections** beyond the MVP list (for example VPN load balancing, threat detection, dynamic routing).

---

For the planned expansion of feature and platform coverage, including the ASA coverage matrix with YAML examples and links to official Cisco documentation, see the [Coverage Roadmap](coverage-roadmap.md).
