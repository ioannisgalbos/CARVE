# Changelog

All notable changes to CARVE are summarized below.

## Unreleased (Post-`v1.0.0` Docs & GitOps Enhancements)

- **Phase 2 platform-neutral Tier-0 raw-CLI base layer (`raw`, 46 → 47 ASA sections):** Added `carve/raw/` (indentation-based running-config tree parser, `RawPlatformProfile` contract, and Tier-0 `RawCliPlugin`) plus the Cisco ASA profile (`carve/platforms/cisco_asa/raw.py`). Supports top-level `lines`, arbitrarily nested owned `blocks`, and explicit `absent` removals; Draft 2020-12 JSON Schema; auto-derived Tier-1 + explicit Tier-2 ownership checks in `validate`; ASA 9.20 negation override table and remove-before-add child reconciliation; high-severity `MGMT_ACCESS` guards; `{{ secret:... }}` resolution, masking, and ASA `*****` drift prevention; and full `carve import` 0-drift round-trip.
- **Phase 1 ASA day-0 and common-gap coverage (12 new sections, 34 → 46 total):** Added 10 Tier-1 declarative specs (`hostname`, `clock`, `icmp`, `mtu`, `dhcpd`, `dhcprelay`, `threat-detection`, `aaa`, `sysopt`, `fragment`) and 2 Tier-2 plugins (`username`, `banner`). Includes ASA 9.20 `pbkdf2`/`encrypted` hashed-password drift prevention, full secret masking, negate-then-replace multi-line banner handling, high-severity `MGMT_ACCESS` risk rails on removing the last management user or changing management AAA (`aaa authentication ssh console`), Draft 2020-12 JSON Schemas, and `carve import` round-trip support.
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
