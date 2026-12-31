# CARVE — Cisco Automated Reconciliation and Verification Engine

**Declarative, GitOps-native, AI-native Infrastructure-as-Code for Cisco network devices.**

CARVE manages [Cisco ASA 9.16–9.22](platforms/cisco-asa-versions.md) firewalls (with multi-platform architecture ready for Cisco IOS / IOS-XE) from layered YAML configuration files in Git. It computes deterministic CLI diffs against live running-config, applies changes safely in two-phase dependency order with automatic ASA snapshots and verified `write memory`, and exposes the exact same guardrails to humans, CI pipelines, and AI assistants over MCP.

---

## Start Here by Role

| Audience | Where to Begin |
|---|---|
| **Operator / First-Time User** | [Overview & Concepts](get-started/overview.md) &rarr; [Installation](get-started/installation.md) &rarr; [Quickstart](get-started/quickstart.md) &rarr; [ASA Configuration Reference](asa-reference/index.md) |
| **Writing ASA YAML (Start Here)** | [Cisco ASA Configuration Reference](asa-reference/index.md) &rarr; [Task Recipes ("How do I…")](asa-reference/recipes.md) |
| **Network Fleet / GitOps Admin** | [Config Repository Layout](user-guide/repo-layout.md) &rarr; [Layering & Merging](user-guide/layering.md) &rarr; [Deployment Models](gitops-mcp/deployment-models.md) &rarr; [CI Validation Gates](gitops-mcp/ci-gates.md) |
| **AI / MCP Operator** | [MCP Server & Client Setup](gitops-mcp/mcp-server.md) &rarr; [GitOps MCP Workflow](gitops-mcp/mcp-workflow.md) &rarr; [MCP Tools Reference](reference/mcp-tools.md) |
| **Lab Builder** | [Single ASAv Quickstart](lab/single-asav.md) &rarr; [5-VM Lab Architecture](lab/five-vm-overview.md) &rarr; [Multi-Platform Lab Tutorial](lab/tutorial.md) |
| **Contributor / Plugin Author** | [Architecture & Dependency DAG](developer/architecture.md) &rarr; [Writing Tier-1 Specs](developer/writing-specs.md) &rarr; [Writing Tier-2 Plugins](developer/writing-plugins.md) |

---

## Core Workflow at a Glance

```text
edit YAML  -->  carve validate  -->  carve plan --out plan.json  -->  human approval  -->  carve apply --plan-file plan.json  -->  carve verify
```

- **Read-only by default:** `validate`, `plan`, `verify`, `import`, `schema`, and `sections` never mutate a device.
- **Two-phase Dependency DAG:** Additions run dependencies-first; removals run dependants-first so ASA reference locks unwind cleanly.
- **65 Cisco ASA sections in `v1.0.0`:** Tier-0 raw-CLI base layer (`raw`) + 37 declarative Tier-1 YAML specs + 27 specialized Tier-2 Python plugins.
- **AI-Native guardrails:** Deterministic `--json` contracts, `plan_hash` locking, automatic `<REDACTED>` secret scrubbing, and 12 MCP tools (7 core + 5 opt-in GitOps).

---

## Documentation Map

1. **[Get Started](get-started/overview.md)** — Core philosophy, Dependency DAG overview, installation, and your first `validate -> plan -> apply -> verify` loop.
2. **[User Guide](user-guide/repo-layout.md)** — Config repo structure, 4-layer YAML merging, pluggable secret backends, daily reconciliation workflow, brownfield `carve import`, and operator reporting.
3. **[Configuration Reference (Cisco ASA)](asa-reference/index.md)** — Complete syntax, field tables, validated YAML examples, generated ASA CLI, ASA 9.20 quirks, and [Task Recipes](asa-reference/recipes.md) for all 65 ASA sections.
4. **[Platforms & Sections](platforms/raw-cli.md)** — Tier-0 raw-CLI base layer (`raw`), Cisco ASA Tier-1 declarative specs (35 sections), Tier-2 specialized plugins (19 sections), and Cisco IOS / IOS-XE roadmap.
5. **[GitOps & MCP](gitops-mcp/deployment-models.md)** — Deployment models, GitHub Actions / GitLab / Jenkins PR gates, MCP server (`stdio` & HTTP/SSE), 12 MCP tools, forced-command deploy RPC, and JSON contracts.
6. **[Integrations & Extras](extras/index.md)** — GPG, SOPS, and HashiCorp Vault KV v2 secret workflows, VS Code JSON Schema validation, companion autodocumentation & network-map recipes, and full GitHub Actions / GitLab CI / Jenkins helpers.
7. **[Lab & Testing](lab/single-asav.md)** — Single ASAv setup on macOS, 5-VM reference lab architecture, numbered multi-platform lab tutorial, and Reproducible Lab Kit status.
8. **[Reference](reference/cli.md)** — CLI flags, configuration schema, 12 MCP tools, environment variables and server paths, exit codes and error hints, and glossary.
9. **[Developer](developer/architecture.md)** — Package layout, `SectionPlugin` interface, Two-Phase DAG internals, writing Tier-1 specs and Tier-2 plugins, and contributing.
10. **[About](about/roadmap.md)** — Build milestones, roadmap beyond `v1.0.0`, [coverage roadmap](about/coverage-roadmap.md) for broader ASA, IOS / IOS-XE and multi-vendor support, changelog, Apache-2.0 license, and Cisco trademark disclaimer.

!!! note "Trademark Disclaimer"
    CARVE is an independent open-source project licensed under the [Apache-2.0 License](about/license.md). It is **not affiliated with, endorsed by, or supported by Cisco Systems, Inc.** Cisco, ASA, ASAv, IOS, IOS-XE, AnyConnect, and CML are trademarks or registered trademarks of Cisco Systems, Inc.
