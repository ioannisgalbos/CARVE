# Overview & Core Concepts

## 1.1 What CARVE is

CARVE (**C**isco **A**utomated **R**econciliation and **V**erification **E**ngine) is an open-source framework that lets network engineers manage Cisco ASA firewalls as code:

- **Git-backed source of truth.** Every configuration section lives in its own YAML file, versioned, reviewed, and approved through normal pull/merge requests.
- **Declarative YAML per section.** You describe *what* the device should look like (`ntp`, `ssh`, `objects`, `access-lists`, `nat`, `group-policies`, `dap`, …), never *how* to get there.
- **Live-state reconciliation.** CARVE reads `show running-config` from the device and diffs it against the desired state computed from YAML. It does not rely on Git diffs alone, so out-of-band changes made by hand or by other tools are detected as drift and corrected.
- **Pre-flight cross-reference validation.** Before any device is contacted, CARVE checks that every referenced object, object-group, ACL, AAA server group, address pool, group-policy, tunnel-group and DAP exists and is valid, and that every section conforms to its schema.
- **ASA-native snapshots.** Before applying changes, CARVE saves a timestamped copy of the running-config on the device itself (`disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg`), independent of Git, as an instant restore point.
- **Post-deploy verification.** After applying, CARVE re-reads the running-config and re-runs the diff. If the ASA silently normalised, ignored, or rejected anything, the run is reported as drift and fails.
- **One orchestrator, dependency-aware.** A single CLI (`carve`) runs every section in the correct order, forward for adds and updates, reverse for deletes.

> **Key term: DAG (Directed Acyclic Graph).** A DAG is a one-way dependency map with no circular loops. On a Cisco ASA, an `access-list` can reference an `object-group`, which references an `object-network`, and an `access-group` binds that ACL to an interface. "Directed" means each dependency points one way (*X depends on Y*); "acyclic" means nothing ends up depending on itself through a circle. CARVE models these dependencies as a DAG so it can apply changes in a safe order (objects → groups → ACLs → interface bindings) and remove them in reverse order, so the firewall never rejects a command that arrived before the thing it depends on.

Typical workflow:

```bash
carve validate                                                     # offline: schemas + cross-references
carve plan   --host lab-asav1 --out plans/lab-asav1.json           # read-only: table + saved hash-verified plan
carve apply  --host lab-asav1 --plan-file plans/lab-asav1.json     # snapshot -> apply -> verify -> write memory
carve verify --host lab-asav1                                      # read-only drift check at any time
carve import --host lab-asav1 --out config/                        # onboard an existing ASA into YAML
```

## 1.2 Why CARVE exists

| Approach | Strengths | Limitations for real ASA automation |
|---|---|---|
| **Cisco Security Manager (CSM)** | Broad feature coverage, GUI policy model | Legacy monolith platform; heavy server footprint; GUI-centric; not Git-native or declarative; hard to integrate into CI/CD; not designed for AI-assisted workflows. |
| **ASA REST API** | Programmatic access without screen-scraping | Limited and incomplete coverage of ASA features; deprecated on newer releases; no transactional config replace; inconsistent behaviour across versions. |
| **Generic config tools (Ansible, Terraform, NAPALM, Netmiko scripts)** | Familiar tooling, good for pushing lines | Mostly "push lines" rather than reconcile; weak or no cross-section dependency handling; limited understanding of ASA ordering (ACLs, NAT) and reference locks; drift detection is bolted on. |
| **CARVE** | Git + YAML, live reconciliation, dependency DAG, pre-flight validation, snapshots, post-deploy verification, structured output | New project; `v1.0.0` in development. |

CARVE treats the ASA CLI as the complete, authoritative interface to the device, because it is the one interface that covers every feature, and builds a reconciliation engine around it.

## 1.3 Core design principles

1. **Desired state lives in Git.** The YAML is the truth; the device is converged toward it.
2. **Always diff against live state.** Never assume the device matches the last commit.
3. **Validate before connecting, verify after changing.** Fail early, prove success.
4. **Dependencies are declared, not hardcoded.** Sections declare what they need; the engine computes the order.
5. **Specs over scripts where possible.** Most sections are data (a declarative spec), not code.
6. **Safe by default.** `plan` is read-only, risky changes are flagged, snapshots are taken automatically, `write memory` is verified.
7. **Machine-readable everywhere.** Every command can emit deterministic JSON.
8. **Platform-agnostic core.** ASA first, IOS/IOS-XE next, without rewriting the engine.

## 1.4 AI-Native by design

Automation with AI is only as safe as the guardrails underneath it. CARVE is designed so that an engineer, a CI pipeline, or an AI agent (for example through an MCP server) all go through the same deterministic loop:

```
  edit YAML  ->  carve validate  ->  carve plan  ->  human approval  ->  carve apply  ->  carve verify
  (human/AI)     (schemas + refs)   (exact CLI,      (review JSON)      (snapshot,       (drift = 0?)
                                     risk flags)                          DAG order)
```

- **Strict JSON Schema per section.** Every section, Tier 1 or Tier 2, exports a JSON Schema (`carve schema <section>`). An AI agent can be given the schema and generate YAML that is valid by construction; anything invalid is rejected by `carve validate` before it can reach a device.
- **Deterministic `--json` output** for `validate`, `plan`, `apply` and `verify`: stable key ordering, sorted changes within each section, no timestamps inside the comparable payload (run metadata is kept in a separate `meta` object), and secrets always masked.
- **Explicit risk flags** on every plan: management-plane changes (SSH/HTTP access, management interface), removals, ACL or NAT reorders, failover changes, boot-image changes, and changes that require a reload.
- **Read-only by default.** `validate`, `plan` and `verify` never change a device. `apply` can require an approved plan file (`carve apply --plan plan.json`) so that what is applied is exactly what was reviewed.
- **No free-form CLI from agents.** Agents propose YAML; only CARVE renders CLI, and only from validated, schema-checked input.

## 1.5 Multi-platform ready

CARVE separates *engine* from *platform*:

- **`carve/core/`** is platform-agnostic: layered config merge, secrets, dependency DAG, planning, risk evaluation, reporting, snapshots orchestration.
- **`carve/transport/`** provides SSH (Netmiko) and SCP sessions shared by all platforms.
- **`carve/generic/`** is the Tier-1 spec engine, driven by per-platform spec files.
- **`carve/platforms/cisco_asa/`** contains everything ASA-specific: Tier-1 specs, Tier-2 plugins, parsers, the ASA session behaviour (enable mode, `terminal pager 0`, `write memory`), and `disk0:` snapshots.
- **`carve/platforms/cisco_ios/`** is reserved for IOS/IOS-XE routers. IOS shares the same routine baseline (SSH CLI, running-config, `show` commands), so adding it later means adding specs and plugins, not changing the core.

---

## Two-Phase Dependency DAG (At a Glance)

Network device sections have strict ordering rules — for example, Cisco ASA refuses to bind an `access-group` before the `access-list` exists, and refuses to delete an `object-network` while an `access-list` or `nat` rule still references it.

CARVE resolves these dependencies automatically using a **Two-Phase Dependency Directed Acyclic Graph (DAG)**:

- **Phase 1 (Forward / Topological Order):** Additions, updates, and SCP file uploads run **dependencies-first** (e.g., `interface` &rarr; `object-network` &rarr; `access-list` &rarr; `access-group` &rarr; `nat`).
- **Phase 2 (Reverse / Reverse-Topological Order):** Removals run **dependants-first** so Cisco ASA reference locks unwind cleanly before removing referenced objects or interfaces.

See [Architecture & Dependency DAG](../developer/architecture.md) for the complete DAG graph and algorithm details.
