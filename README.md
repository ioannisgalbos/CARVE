# CARVE — Cisco Automated Reconciliation and Verification Engine

**Declarative, GitOps-native, AI-native Infrastructure-as-Code for Cisco network devices.**

CARVE manages **Cisco ASA 9.16–9.22** firewalls (with multi-platform architecture ready for **Cisco IOS / IOS-XE**) from layered YAML configuration files in Git. It computes deterministic CLI diffs against live running-config, applies changes in Two-Phase Dependency DAG order with automatic ASA snapshots and verified `write memory`, and exposes the exact same guardrails to humans, CI pipelines, and AI assistants over MCP.

> **Supported ASA versions:** Live-tested on ASAv 9.20(4)54; ASA 9.22 is compatible by Cisco release-note review. See [Cisco ASA Supported Versions](docs/platforms/cisco-asa-versions.md).

> **Documentation Site:** Live at **[https://ioannisgalbos.se/CARVE/](https://ioannisgalbos.se/CARVE/)** (built with [Zensical](https://zensical.org/) from [`docs/`](docs/index.md) via GitHub Pages). Start with the **[Cisco ASA Configuration Reference](docs/asa-reference/index.md)** and **[Task Recipes](docs/asa-reference/recipes.md)** for all 65 ASA sections.

---

## Key Features

- **Declarative & Read-Only by Default:** `validate`, `plan`, `verify`, `import`, `schema`, and `sections` never mutate a device.
- **Two-Phase Dependency DAG:** Additions run dependencies-first; removals run dependants-first so Cisco ASA reference locks unwind cleanly.
- **60 Cisco ASA Sections in `v1.0.0`:** 1 Tier-0 raw-CLI base layer (`raw`) + 36 declarative Tier-1 YAML specs + 23 specialized Tier-2 Python plugins (`interface`, `access-list`, `access-group`, `nat`, `policy-map`, `group-policy`, `tunnel-group`, `dap`, `webvpn`, `crypto-pki`, `failover`, `boot-image`, `username`, `banner`, `crypto-ikev1`, `crypto-ikev2`, `crypto-ipsec`, `crypto-map`, `router-ospf`, `router-eigrp`, `router-bgp`, `multicast-routing`, `bfd`).
- **4-Layer YAML Merging & Pluggable Secrets:** Merge `defaults/` &rarr; `envs/` &rarr; `groups/` &rarr; `devices/`, with `{{ secret:<KEY> }}` resolved from `env`, `sops`, `vault`, or `gpg` and automatically scrubbed as `<REDACTED>`.
- **Brownfield Onboarding:** `carve import` (single-file or `--split`) exports live running-config into schema-valid YAML with secret placeholders.
- **AI-Native & GitOps Ready:** Deterministic `--json` contracts, `plan_hash` locking, operator summary tables (`--out`, `--log-dir`), and **12 MCP tools** (7 core + 5 opt-in GitOps tools with forced-command deploy RPC).

---

## Quick Install & Workflow

```bash
# Install CARVE (Python 3.11+)
git clone https://github.com/ioannisgalbos/CARVE.git
cd CARVE
python3 -m venv .venv && source .venv/bin/activate
pip install -e .            # Core CLI
pip install -e ".[mcp]"     # Optional MCP server
pip install -e ".[dev]"     # Tests & linters

# Core reconciliation loop
carve validate -c /path/to/config-repo --host fw-01
carve plan     -c /path/to/config-repo --host fw-01 --out /tmp/plan.json
carve apply    -c /path/to/config-repo --host fw-01 --plan-file /tmp/plan.json --log-dir ./logs
carve verify   -c /path/to/config-repo --host fw-01
```

---

## Documentation Map

Browse the full documentation locally in `docs/` or on the published GitHub Pages site:

| Section | Topics |
|---|---|
| **[Home](docs/index.md)** | Overview and quick links by audience |
| **[1. Get Started](docs/get-started/overview.md)** | [Overview & DAG](docs/get-started/overview.md) · [Installation](docs/get-started/installation.md) · [Quickstart](docs/get-started/quickstart.md) |
| **[2. User Guide](docs/user-guide/repo-layout.md)** | [Repo Layout](docs/user-guide/repo-layout.md) · [Layering](docs/user-guide/layering.md) · [Secrets](docs/user-guide/secrets.md) · [Workflow](docs/user-guide/workflow.md) · [Import](docs/user-guide/importing.md) · [Reporting](docs/user-guide/reporting.md) |
| **[3. Configuration Reference (Cisco ASA)](docs/asa-reference/index.md)** | [Overview & Where Config Goes](docs/asa-reference/index.md) · [Task Recipes](docs/asa-reference/recipes.md) · all 65 ASA sections |
| **[4. Platforms & Sections](docs/platforms/cisco-asa-tier1.md)** | [ASA Tier-1 Specs](docs/platforms/cisco-asa-tier1.md) · [ASA Tier-2 Plugins](docs/platforms/cisco-asa-tier2.md) · [Cisco IOS Status](docs/platforms/cisco-ios.md) |
| **[5. GitOps & MCP](docs/gitops-mcp/deployment-models.md)** | [Deploy Models](docs/gitops-mcp/deployment-models.md) · [CI Gates](docs/gitops-mcp/ci-gates.md) · [MCP Server](docs/gitops-mcp/mcp-server.md) · [GitOps Workflow](docs/gitops-mcp/mcp-workflow.md) · [Deploy RPC](docs/gitops-mcp/deploy-rpc.md) · [JSON Contracts](docs/gitops-mcp/json-contracts.md) |
| **[6. Integrations & Extras](docs/extras/index.md)** | [Overview](docs/extras/index.md) · [GPG](docs/extras/secrets-gpg.md) · [Vault](docs/extras/secrets-vault.md) · [SOPS](docs/extras/secrets-sops.md) · [JSON Schema](docs/extras/json-schema-ide.md) · [Autodoc & Maps](docs/extras/autodoc-network-maps.md) · [GitHub Actions](docs/extras/ci-github-actions.md) · [GitLab CI](docs/extras/ci-gitlab.md) · [Jenkins](docs/extras/ci-jenkins.md) |
| **[7. Lab & Testing](docs/lab/single-asav.md)** | [Single ASAv](docs/lab/single-asav.md) · [5-VM Architecture](docs/lab/five-vm-overview.md) · [Lab Tutorial](docs/lab/tutorial.md) · [Lab Kit Status](docs/lab/lab-kit.md) |
| **[8. Reference](docs/reference/cli.md)** | [CLI](docs/reference/cli.md) · [Config Schema](docs/reference/config-schema.md) · [MCP Tools](docs/reference/mcp-tools.md) · [Env Vars & Paths](docs/reference/env-vars.md) · [Exit Codes](docs/reference/exit-codes.md) · [Glossary](docs/reference/glossary.md) |
| **[9. Developer](docs/developer/architecture.md)** | [Architecture & DAG](docs/developer/architecture.md) · [Writing Specs](docs/developer/writing-specs.md) · [Writing Plugins](docs/developer/writing-plugins.md) · [Contributing](docs/developer/contributing.md) |
| **[10. About](docs/about/roadmap.md)** | [Roadmap](docs/about/roadmap.md) · [Coverage Roadmap](docs/about/coverage-roadmap.md) · [Changelog](docs/about/changelog.md) · [License & Disclaimer](docs/about/license.md) |

---

## License & Disclaimer

Licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE) and [License & Trademark Disclaimer](docs/about/license.md)).

CARVE is an independent open-source project and is **not affiliated with, endorsed by, or supported by Cisco Systems, Inc.** Cisco, ASA, ASAv, IOS, IOS-XE, AnyConnect, and CML are trademarks or registered trademarks of Cisco Systems, Inc.
