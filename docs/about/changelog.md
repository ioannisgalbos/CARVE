# Changelog

All notable changes to CARVE are summarized below.

## Unreleased (Post-`v1.0.0` Docs & GitOps Enhancements)

- **Coverage roadmap:** Added a [Coverage Roadmap](coverage-roadmap.md) page describing the phased plan for broader Cisco ASA coverage, Cisco IOS / IOS-XE and other vendors, with an ASA coverage matrix, YAML examples and links to official vendor documentation.
- **Public CA & SAML IdP certificate installation (`crypto-pki`):** Added zero-dependency ASN.1 DER X.509 serial-number drift detection, interactive prompt handling (`crypto ca authenticate` / `crypto ca import`), automatic unbind/rebind of `webvpn` SAML IdP and `ssl trust-point` references, and strict private-key rejection in `carve validate`.
- **Documentation site:** Split the single `README.md` into a structured 8-section [Zensical](https://zensical.org/) documentation site under `docs/` with automated GitHub Pages deployment (`.github/workflows/docs.yml`).
- **GitOps MCP Actions fallback:** Added automatic fallback from GitHub `/check-runs` to `/actions/runs` in `carve_pr_status` when a Fine-Grained PAT receives HTTP `403` on check runs.
- **Opt-in GitOps MCP toolkit:** Added 5 opt-in GitOps tools (`carve_propose_change`, `carve_open_pr`, `carve_pr_status`, `carve_deploy`, `carve_merge_and_deploy`) and SSH forced-command RPC integration (`carve-deploy-rpc`).
- **Operator reporting & deploy models:** Added aligned terminal summary tables (`DeployTable`), `carve plan --out`, `carve apply --log-dir`, ANSI auto-stripping, ASA `copy /noconfirm` snapshot handling, and dedicated deploy server documentation.

## `v1.0.0` — Cisco ASA Complete MVP

- **Milestone 4:** Brownfield `carve import` (single-file & `--split`), 7-tool `carve mcp` server (`stdio` & HTTP/SSE), and AI-native `--json` contracts.
- **Milestone 3:** All 11 Cisco ASA Tier-2 specialized plugins (`interface`, `access-list`, `access-group`, `nat`, `group-policy`, `tunnel-group`, `dap`, `webvpn`, `crypto-pki`, `failover`, `boot-image`).
- **Milestone 2:** Tier-1 declarative spec engine (`carve/generic/`) covering 23 Cisco ASA sections with Draft 2020-12 JSON Schema generation.
- **Milestone 1:** Core engine, 4-layer YAML merging, Two-Phase Dependency DAG, pluggable secret backends (`env`, `sops`, `vault`, `gpg`), Netmiko session & ASA snapshot/verified save.
