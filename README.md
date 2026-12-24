# CARVE — Cisco Automated Reconciliation and Verification Engine

> **Open-source, Git-backed, YAML-declarative Infrastructure-as-Code for Cisco ASA.** CARVE reads the live `show running-config`, compares it with the desired state in Git, validates every cross-reference before it touches a device, plans the exact CLI in dependency order, snapshots the device, applies the change, and verifies that the device really ended up where the YAML says it should be.

**Status:** pre-release. CARVE is developed from scratch as **`v1.0.0`** and stays at `v1.0.0` until it is fully ready for public release. No intermediate public versions are published.

**Badges:** `v1.0.0` · `Tier 1: Generic Spec Engine` · `Tier 2: Specialized Plugins` · `AI-Native` · `Cisco ASA 9.16+` · `Multi-Platform Ready`

---

## Table of Contents

1. [Project Overview and Philosophy](#1-project-overview-and-philosophy)
2. [Package Layout and Config Repository](#2-package-layout-and-config-repository)
   - [Organising Your Configuration (Shared & Device-Specific Layering)](#25-organising-your-configuration-shared--device-specific-layering)
3. [Plugin Interface and Two-Phase Dependency DAG](#3-plugin-interface-and-two-phase-dependency-dag)
4. [Tier-1 Declarative Spec Schema](#4-tier-1-declarative-spec-schema)
5. [Tier-2 Specialized Plugins, MVP Sections and Milestones](#5-tier-2-specialized-plugins-mvp-sections-and-milestones)
6. [Local Test ASA Setup on macOS](#6-local-test-asa-setup-on-macos)
7. [Deployment Models and Automation Options](#7-deployment-models-and-automation-options)
   - [Choosing a CI/CD Runner: GitHub Actions vs. GitLab Runner vs. Jenkins](#73-choosing-a-cicd-runner-github-actions-vs-gitlab-runner-vs-jenkins)
   - [MCP Server for AI-Assisted Operations](#77-mcp-server-for-ai-assisted-operations)
8. [Multi-Platform Local Lab Setup Guide](#8-multi-platform-local-lab-setup-guide)
   - [macOS (Apple Silicon & Intel)](#83-macos-apple-silicon--intel)
   - [Linux (x86_64 & ARM64 Hosts)](#84-linux-x86_64--arm64-hosts)
   - [Windows (Windows 10 & 11)](#85-windows-windows-10--11)
9. [Roadmap Beyond v1.0.0](#9-roadmap-beyond-v100)
10. [License, Contributing and Disclaimer](#10-license-contributing-and-disclaimer)

---

## 1. Project Overview and Philosophy

### 1.1 What CARVE is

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

### 1.2 Why CARVE exists

| Approach | Strengths | Limitations for real ASA automation |
|---|---|---|
| **Cisco Security Manager (CSM)** | Broad feature coverage, GUI policy model | Legacy monolith platform; heavy server footprint; GUI-centric; not Git-native or declarative; hard to integrate into CI/CD; not designed for AI-assisted workflows. |
| **ASA REST API** | Programmatic access without screen-scraping | Limited and incomplete coverage of ASA features; deprecated on newer releases; no transactional config replace; inconsistent behaviour across versions. |
| **Generic config tools (Ansible, Terraform, NAPALM, Netmiko scripts)** | Familiar tooling, good for pushing lines | Mostly "push lines" rather than reconcile; weak or no cross-section dependency handling; limited understanding of ASA ordering (ACLs, NAT) and reference locks; drift detection is bolted on. |
| **CARVE** | Git + YAML, live reconciliation, dependency DAG, pre-flight validation, snapshots, post-deploy verification, structured output | New project; `v1.0.0` in development. |

CARVE treats the ASA CLI as the complete, authoritative interface to the device, because it is the one interface that covers every feature, and builds a reconciliation engine around it.

### 1.3 Core design principles

1. **Desired state lives in Git.** The YAML is the truth; the device is converged toward it.
2. **Always diff against live state.** Never assume the device matches the last commit.
3. **Validate before connecting, verify after changing.** Fail early, prove success.
4. **Dependencies are declared, not hardcoded.** Sections declare what they need; the engine computes the order.
5. **Specs over scripts where possible.** Most sections are data (a declarative spec), not code.
6. **Safe by default.** `plan` is read-only, risky changes are flagged, snapshots are taken automatically, `write memory` is verified.
7. **Machine-readable everywhere.** Every command can emit deterministic JSON.
8. **Platform-agnostic core.** ASA first, IOS/IOS-XE next, without rewriting the engine.

### 1.4 AI-Native by design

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

### 1.5 Multi-platform ready

CARVE separates *engine* from *platform*:

- **`carve/core/`** is platform-agnostic: layered config merge, secrets, dependency DAG, planning, risk evaluation, reporting, snapshots orchestration.
- **`carve/transport/`** provides SSH (Netmiko) and SCP sessions shared by all platforms.
- **`carve/generic/`** is the Tier-1 spec engine, driven by per-platform spec files.
- **`carve/platforms/cisco_asa/`** contains everything ASA-specific: Tier-1 specs, Tier-2 plugins, parsers, the ASA session behaviour (enable mode, `terminal pager 0`, `write memory`), and `disk0:` snapshots.
- **`carve/platforms/cisco_ios/`** is reserved for IOS/IOS-XE routers. IOS shares the same routine baseline (SSH CLI, running-config, `show` commands), so adding it later means adding specs and plugins, not changing the core.

---

## 2. Package Layout and Config Repository

CARVE deliberately separates two repositories (or two top-level directories):

1. **The CARVE tool** — the Python package that is installed (`pip install carve` once released).
2. **The GitOps config repository** — owned by the user, holding YAML desired state, schemas lock, secrets references and the CI pipeline.

### 2.1 The `carve` Python package

```text
carve/                                   # CARVE tool repository
├── pyproject.toml
├── README.md
├── LICENSE
├── docs/
│   ├── architecture.md
│   ├── specs.md                         # how to write a Tier-1 spec
│   ├── plugins.md                       # how to write a Tier-2 plugin
│   ├── lab-macos.md                     # local ASAv test lab
│   └── ai-contracts.md                  # JSON output contracts for agents / MCP
├── src/
│   └── carve/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py                       # carve validate | plan | apply | verify | import | schema | snapshot
│       ├── core/
│       │   ├── config_merge.py          # defaults -> envs -> groups -> devices layering
│       │   ├── inventory.py             # hosts, platforms, connection settings
│       │   ├── registry.py              # discovers section plugins per platform
│       │   ├── plugin.py                # SectionPlugin protocol + base classes
│       │   ├── dag.py                   # two-phase dependency DAG (topological ordering)
│       │   ├── models.py                # Plan, SectionPlan, Change, RiskFlag, VerifyResult
│       │   ├── validation.py            # schema validation + cross-reference checks
│       │   ├── risk.py                  # risk flag rules
│       │   ├── snapshot.py              # pre-apply snapshot orchestration + pruning
│       │   ├── secrets.py               # secret backend interface + resolvers
│       │   ├── report.py                # human text and deterministic JSON renderers
│       │   └── redact.py                # secret masking for logs and output
│       ├── transport/
│       │   ├── ssh.py                   # one persistent Netmiko session per device per run
│       │   └── scp.py                   # SCP upload/download (dap.xml, profiles, images)
│       ├── generic/
│       │   ├── spec.py                  # Tier-1 spec loader + spec meta-schema
│       │   ├── engine.py                # GenericSectionPlugin (flat_lines, hierarchical_block)
│       │   ├── parser.py                # running-config -> structured records
│       │   ├── renderer.py              # structured records -> CLI (add / update / remove)
│       │   └── importer.py              # reverse parsing for "carve import"
│       └── platforms/
│           ├── cisco_asa/
│           │   ├── __init__.py
│           │   ├── session.py           # ASA login, enable, pager, error detection, write memory
│           │   ├── version.py           # "show version" parsing, version constraints
│           │   ├── specs/               # Tier-1 declarative specs
│           │   │   ├── ntp.yaml
│           │   │   ├── ssh.yaml
│           │   │   ├── http.yaml
│           │   │   ├── ssl.yaml
│           │   │   ├── logging.yaml
│           │   │   ├── snmp.yaml
│           │   │   ├── dns.yaml
│           │   │   ├── timeout.yaml
│           │   │   ├── same_security_traffic.yaml
│           │   │   ├── route.yaml
│           │   │   ├── object_network.yaml
│           │   │   ├── object_service.yaml
│           │   │   ├── object_group.yaml
│           │   │   ├── class_map.yaml
│           │   │   ├── policy_map.yaml
│           │   │   ├── service_policy.yaml
│           │   │   ├── aaa_server.yaml
│           │   │   ├── ldap.yaml
│           │   │   └── cert_map.yaml
│           │   ├── plugins/             # Tier-2 specialized plugins
│           │   │   ├── interface.py
│           │   │   ├── access_list.py
│           │   │   ├── nat.py
│           │   │   ├── group_policy.py
│           │   │   ├── tunnel_group.py
│           │   │   ├── dap.py
│           │   │   ├── webvpn.py
│           │   │   ├── crypto_pki.py
│           │   │   ├── failover.py
│           │   │   └── boot_image.py
│           │   └── schemas/             # exported JSON Schemas (generated from specs + plugins)
│           └── cisco_ios/               # planned after v1.0.0 (placeholder)
│               └── __init__.py
└── tests/
    ├── unit/
    ├── fixtures/                        # captured running-configs from lab ASAvs
    └── integration/                     # runs against the local ASAv lab
```

### 2.2 The user's GitOps config repository

```text
carve-config/                            # user's Git repository (desired state)
├── carve.yaml                           # project settings: platform, secret backend, snapshot retention
├── inventory.yaml                       # devices: hostname, mgmt address, port, env, groups, platform
├── config/
│   ├── defaults/                        # baseline shared by every device
│   │   ├── ntp.yaml
│   │   ├── ssh.yaml
│   │   ├── logging.yaml
│   │   ├── snmp.yaml
│   │   └── objects.yaml
│   ├── envs/                            # per-environment overrides
│   │   ├── lab/
│   │   │   ├── ntp.yaml
│   │   │   └── logging.yaml
│   │   ├── staging/
│   │   └── prod/
│   ├── groups/                          # per-role or per-site overrides
│   │   ├── vpn-edge/
│   │   │   ├── group-policies.yaml
│   │   │   ├── tunnel-groups.yaml
│   │   │   └── dap.yaml
│   │   └── dc-firewall/
│   │       ├── access-lists.yaml
│   │       └── nat.yaml
│   └── devices/                         # per-device configuration (highest precedence)
│       ├── lab-asav1.yaml
│       └── vpn-prod-01.yaml
├── files/                               # artefacts pushed over SCP
│   ├── dap/dap.xml
│   ├── anyconnect-profiles/
│   └── images/
├── secrets/
│   ├── secrets.gpg.yaml                 # or secrets.sops.yaml; never plaintext
│   └── README.md
├── schemas/                             # pinned copy of CARVE JSON Schemas for editor support
├── plans/                               # optional: reviewed plan files for "apply --plan"
├── .github/workflows/carve.yml          # CI: validate on every PR, plan on PR, apply on merge
└── README.md
```

### 2.3 Layered config merge order

Each section is assembled for each device by merging four layers, lowest precedence first:

```text
config/defaults/  ->  config/envs/<env>/  ->  config/groups/<role|site>/  ->  config/devices/<hostname>/
   (lowest)                                                                              (highest)
```

| Layer | Purpose | Example |
|---|---|---|
| `defaults` | Baseline identical for all devices | NTP servers, logging defaults, standard objects |
| `envs/<env>` | Environment differences | Lab uses `192.0.2.123` as NTP, prod uses internal NTP servers |
| `groups/<role\|site>` | Role or site differences | `vpn-edge` group-policies and tunnel-groups; `dc-firewall` ACLs and NAT |
| `devices/<hostname>` | Device-specific values | Hostname, interfaces, management IP, local pools |

Merge rules:

- **Mappings** merge recursively; a higher layer overrides only the keys it defines.
- **Named lists** (for example objects, ACLs, group-policies) merge by their identity key (`name`), so a device can override a single object without repeating all of them.
- **Ordered lists** (ACL entries, manual NAT rules) are replaced as a whole when overridden, because partial merges would change ordering semantics.
- **Explicit removal:** a higher layer can delete an inherited named item with `_state: absent`.
- **Ownership:** by default CARVE only manages items declared in YAML. Unmanaged device configuration is reported as drift but left alone unless a section is set to `mode: enforce`, which removes undeclared items.

### 2.4 Pluggable secret backends

Secrets are referenced from YAML by name, for example `password: "{{ secret:snmp_v3_auth }}"`, and resolved at runtime. The backend is chosen in `carve.yaml`:

| Backend | How it works | Best for |
|---|---|---|
| **GPG** | Encrypted `secrets.gpg.yaml`, decrypted with the user's or CI's private key | Small teams already using GPG |
| **SOPS** | `secrets.sops.yaml` encrypted with age, GPG or a cloud KMS | GitOps teams, multi-recipient encryption |
| **HashiCorp Vault** | Secrets read at runtime from Vault paths using AppRole or token auth | Centralised enterprise secret management |
| **Environment variables** | `CARVE_SECRET_<NAME>` | CI runners, quick lab setups |

Resolved secrets are kept in memory only, masked in all logs and in `--json` output (`"********"`), and never written back to Git.

### 2.5 Organising Your Configuration (Shared & Device-Specific Layering)

CARVE is **YAML only**: no templating language is needed to share configuration across a fleet. Every device's desired state is built by merging plain YAML files from the layers described in [2.3](#23-layered-config-merge-order). This section shows three practical ways to organise a config repository, from one lab firewall to a fleet. Every example below passes `carve validate` against the current codebase.

#### Pattern 1 — Single-firewall quickstart

For a first test or a local lab, put everything in one device file. No `inventory.yaml`, `defaults/`, `envs/` or `groups/` are required: every `config/devices/<hostname>.yaml` file is discovered automatically and its file name becomes the hostname.

```text
carve-config/
├── carve.yaml
└── config/
    └── devices/
        └── fw-lab-01.yaml
```

```yaml
# config/devices/fw-lab-01.yaml
device:
  platform: cisco_asa
  environment: lab
  connection:
    host: 192.0.2.10
    port: 22
    username: carve
    password: "{{ secret:fw_lab_01_password }}"
    enable_password: "{{ secret:fw_lab_01_enable }}"

management_interface: management   # top-level key, not inside "device:"

ntp:
  servers:
    - address: 192.0.2.123
      source_if: outside

object-network:
  - name: obj-web-01
    description: Lab web server
    host:
      address: 192.0.2.80
```

Any top-level key other than `device:` / `metadata:` (device metadata) and `management_interface:` (a setting) is a configuration section, named exactly as listed by `carve sections`.

#### Pattern 2 — Multi-firewall fleet (defaults + environment + group + device)

When several ASAs share most of their configuration, move shared parts into lower layers and keep only what is unique in the device file:

```text
carve-config/
├── carve.yaml
├── inventory.yaml                       # optional: env/groups per host (can also live in device files)
└── config/
    ├── defaults/                        # every firewall
    │   ├── dns.yaml
    │   ├── logging.yaml
    │   ├── ntp.yaml
    │   └── objects.yaml
    ├── envs/
    │   ├── staging/                     # devices with environment: staging
    │   │   ├── logging.yaml
    │   │   └── vpn-pool.yaml
    │   └── production/                  # devices with environment: production
    │       ├── logging.yaml
    │       └── vpn-pool.yaml
    ├── groups/
    │   └── vpn-edge/                    # devices with groups: [vpn-edge]
    │       └── group-policies.yaml
    └── devices/                         # one file (or folder) per firewall
        ├── fw-stg-01.yaml
        ├── fw-prd-01.yaml
        └── fw-prd-02.yaml
```

How CARVE picks the layers for a host (`carve/core/config.py`):

- **Every** `*.yaml` / `*.yml` file directly inside `config/defaults/`, `config/envs/<env>/` and `config/groups/<group>/` is loaded in alphabetical order. File names are free: split by topic however you like.
- The host's `environment` (or `env`) and `groups` (a list, or a single string) are read from its `inventory.yaml` entry and/or the `device:` block of its device file.
- The device layer is `config/devices/<hostname>.yaml`, plus every YAML file in a `config/devices/<hostname>/` folder, plus an optional `file:` path set in `inventory.yaml`.
- If your repository has no `config/` folder, CARVE looks for `defaults/`, `envs/`, `groups/` and `devices/` directly in the repository root.

**Inventory** (assigning environments and groups in one place):

```yaml
# inventory.yaml
devices:
  fw-stg-01:
    environment: staging
    groups: [vpn-edge]
  fw-prd-01:
    environment: production
    groups: [vpn-edge]
  fw-prd-02:
    environment: production
    groups: [vpn-edge]
```

**Shared fleet baseline** (`defaults/`):

```yaml
# config/defaults/ntp.yaml
ntp:
  servers:
    - address: 192.0.2.123
      source_if: outside
    - address: 192.0.2.124
      source_if: outside
```

```yaml
# config/defaults/logging.yaml
logging:
  enable: true
  timestamp: true
  buffered:
    level: warnings
  trap:
    level: informational
```

```yaml
# config/defaults/dns.yaml
dns:
  domain_lookup:
    - interface: outside
  server_groups:
    - name: DefaultDNS
      domain_name:
        domain: corp.example.com
      name_servers:
        - address: 192.0.2.53
        - address: 192.0.2.54
```

```yaml
# config/defaults/objects.yaml
object-network:
  - name: obj-corp-dns-01
    description: Corporate DNS server 1
    host:
      address: 192.0.2.53
  - name: obj-corp-dns-02
    description: Corporate DNS server 2
    host:
      address: 192.0.2.54
  - name: obj-corp-lan
    description: Corporate LAN
    subnet:
      network: 10.10.0.0
      netmask: 255.255.0.0
  - name: obj-corp-proxy
    description: Corporate web proxy
    host:
      address: 192.0.2.80

object-group-network:
  - name: grp-corp-dns
    description: Corporate DNS servers
    objects:
      - name: obj-corp-dns-01
      - name: obj-corp-dns-02
```

**Environment differences** (`envs/staging` vs. `envs/production`): different syslog targets and VPN address pools.

```yaml
# config/envs/staging/logging.yaml
logging:
  trap:
    level: debugging
  hosts:
    - interface: inside
      address: 10.10.20.50
```

```yaml
# config/envs/production/logging.yaml
logging:
  hosts:
    - interface: inside
      address: 10.10.10.50
    - interface: inside
      address: 10.10.10.51
```

```yaml
# config/envs/staging/vpn-pool.yaml
ip-local-pool:
  - name: pool-vpn-users
    start: 10.10.150.10
    end: 10.10.150.250
    netmask: 255.255.255.0
```

```yaml
# config/envs/production/vpn-pool.yaml
ip-local-pool:
  - name: pool-vpn-users
    start: 10.10.100.10
    end: 10.10.103.250
    netmask: 255.255.252.0
```

**Role group** (`groups/vpn-edge`): a common VPN group-policy for every VPN headend.

```yaml
# config/groups/vpn-edge/group-policies.yaml
group-policy:
  - name: GP-CORP-VPN
    type: internal
    dns_servers: [192.0.2.53, 192.0.2.54]
    default_domain: corp.example.com
    vpn_tunnel_protocol: [ssl-client]
    split_tunnel_policy: tunnelall
    address_pools: [pool-vpn-users]
    vpn_idle_timeout: 30
```

**Device-specific config** (`devices/<hostname>.yaml`): connection details, interface IPs, local routes and overrides.

```yaml
# config/devices/fw-stg-01.yaml
device:
  platform: cisco_asa
  connection:
    host: 192.0.2.10
    port: 22
    username: carve
    password: "{{ secret:fw_stg_01_password }}"
    enable_password: "{{ secret:fw_stg_01_enable }}"

management_interface: management

interface:
  - name: GigabitEthernet0/0
    nameif: outside
    security_level: 0
    ip_address: 198.51.100.2
    netmask: 255.255.255.0
    shutdown: false
  - name: GigabitEthernet0/1
    nameif: inside
    security_level: 100
    ip_address: 10.10.1.1
    netmask: 255.255.255.0
    shutdown: false

route:
  - interface: outside
    network: 0.0.0.0
    netmask: 0.0.0.0
    gateway: 198.51.100.1
    metric: 1

group-policy:
  - name: GP-CORP-VPN
    vpn_idle_timeout: 120
```

```yaml
# config/devices/fw-prd-01.yaml
device:
  platform: cisco_asa
  connection:
    host: 192.0.2.21
    port: 22
    username: carve
    password: "{{ secret:fw_prd_01_password }}"
    enable_password: "{{ secret:fw_prd_01_enable }}"

management_interface: management

interface:
  - name: GigabitEthernet0/0
    nameif: outside
    security_level: 0
    ip_address: 203.0.113.2
    netmask: 255.255.255.0
    shutdown: false
  - name: GigabitEthernet0/1
    nameif: inside
    security_level: 100
    ip_address: 10.10.2.1
    netmask: 255.255.255.0
    shutdown: false

route:
  - interface: outside
    network: 0.0.0.0
    netmask: 0.0.0.0
    gateway: 203.0.113.1
    metric: 1
  - interface: inside
    network: 10.10.200.0
    netmask: 255.255.255.0
    gateway: 10.10.2.254
    metric: 1

object-network:
  - name: obj-corp-proxy        # inherited from defaults, not wanted here
    _state: absent
  - name: obj-prd-01-dmz
    description: DMZ behind fw-prd-01 only
    subnet:
      network: 10.10.200.0
      netmask: 255.255.255.0
```

Result after merging:

| Host | NTP / DNS / logging baseline | Syslog hosts | `pool-vpn-users` | `GP-CORP-VPN` idle timeout | Extra objects |
|---|---|---|---|---|---|
| `fw-stg-01` | from `defaults` (trap level `debugging` from `envs/staging`) | `10.10.20.50` | `10.10.150.10-10.10.150.250` | `120` (device override) | — |
| `fw-prd-01` | from `defaults` | `10.10.10.50`, `10.10.10.51` | `10.10.100.10-10.10.103.250` | `30` (from group) | `obj-prd-01-dmz` added, `obj-corp-proxy` removed |
| `fw-prd-02` | from `defaults` | `10.10.10.50`, `10.10.10.51` | `10.10.100.10-10.10.103.250` | `30` (from group) | — |

Run `carve validate -c carve-config` to check the merged result for every host, or limit it with `--env production` or `--host fw-prd-01`.

#### How YAML merging works

Layers are applied in this order, and **the most specific layer wins**:

```text
inventory.yaml (metadata only) -> defaults/ -> envs/<env>/ -> groups/<group>/ (in listed order) -> devices/<hostname>
```

1. **Mappings deep-merge.** A higher layer only overrides the keys it sets. In the example, `envs/staging/logging.yaml` changes `logging.trap.level` and adds `logging.hosts`; `enable`, `timestamp` and `buffered` still come from `defaults`.
2. **Named lists merge by identity key.** For the section names (and nested keys) in `DEFAULT_MERGE_BY_KEY`, list items are matched by their key instead of replacing the whole list:
   - by `name`: `object-network`, `object-service`, `object-group-network`, `object-group-service`, `object-group-protocol`, `object-group-icmp-type`, `ip-local-pool`, `interface`, `access-list`, `group-policy`, `tunnel-group`, `dap`, `class-map`, `policy-map`, `ldap`, `cert-map`, plus nested `trustpoints` and `records`;
   - by `tag`: `aaa-server`;
   - by `object`: `object_nat` (inside `nat`).

   A matching item is deep-merged (the device file above changes only `vpn_idle_timeout` of `GP-CORP-VPN` and keeps every other attribute), and a new name is appended (`obj-prd-01-dmz`). You never need to copy the whole list to change one entry.
3. **Remove an inherited item** with `_state: absent` in a higher layer (as `fw-prd-01` does for `obj-corp-proxy`). `carve validate` still checks cross-references, so removing an object that a group or ACL references fails validation before anything touches the firewall.
4. **All other lists are replaced as a whole.** For example `ntp.servers`, `logging.hosts`, `route` and the `entries` of an ACL: the most specific layer that defines them provides the complete list. This keeps ordered data (ACL lines, NAT order) predictable. That is why `envs/production/logging.yaml` lists both syslog hosts.
5. **Scalars** (strings, numbers, booleans) from the higher layer simply replace the lower value.

Merge behaviour can be tuned in `carve.yaml`:

```yaml
# carve.yaml
platform: cisco_asa
merge:
  default_list_policy: replace          # or merge_by_key (match every list by "name")
  policies:
    route: merge_by_key                 # shorthand: identity key "name"
    hosts: { policy: merge_by_key, key: address }
    access-list: replace                # turn off a built-in merge_by_key rule
```

Policy keys are matched by name at any nesting level, and a named list is only merged by key when **every** item in both layers has the identity key; otherwise the higher layer replaces it.

#### Pattern 3 — Split per-section files (`carve import --split`)

Even for a single firewall, one file per section keeps Git pull requests small and lets different teams own different files. Frequently changed sections (objects, object-groups, ACLs, VPN policies) live apart from rarely changed baseline sections (NTP, SSH, logging, timeouts):

```text
config/
├── defaults/
│   ├── ntp.yaml                 # baseline: rarely changes (platform team)
│   ├── ssh.yaml
│   ├── logging.yaml
│   └── timeout.yaml
└── devices/
    └── fw-prd-01/               # a folder instead of a single fw-prd-01.yaml
        ├── device.yaml          # device: metadata + management_interface
        ├── interface.yaml
        ├── route.yaml
        ├── object-network.yaml  # changes often (security team)
        ├── object-group-network.yaml
        ├── access-list.yaml
        ├── access-group.yaml
        ├── group-policy.yaml
        └── dap.yaml
```

`carve import --host fw-prd-01 --split --out imported` writes exactly this per-host layout (`imported/fw-prd-01/device.yaml` plus one `<section>.yaml` per populated section), so a brownfield firewall can be copied into `config/devices/fw-prd-01/` and then gradually refactored: move sections that are identical across firewalls up into `defaults/`, `envs/` or `groups/`, and re-run `carve plan` until it shows zero changes. Files inside one layer folder are merged in alphabetical order, and it is all plain YAML: no templating required.

> **Tip — unmanaged sections are left alone.** CARVE only manages sections that appear in a device's merged YAML. If you omit a section key entirely (for example `snmp` or `webvpn`), CARVE does not read, change or delete that part of the firewall. Adopt CARVE incrementally: start with one section, confirm `carve plan` shows what you expect, then add the next.

---

## 3. Plugin Interface and Two-Phase Dependency DAG

### 3.1 Section plugin interface

Every ASA section, whether served by the generic Tier-1 engine or implemented as a Tier-2 plugin, satisfies the same interface:

```python
# carve/core/plugin.py
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal, Protocol, runtime_checkable

from carve.core.models import (
    ApplyResult,
    DeviceState,
    PlanContext,
    SectionConfig,
    SectionPlan,
    ValidationContext,
    ValidationIssue,
    VerifyResult,
)
from carve.transport.ssh import DeviceSession


@runtime_checkable
class SectionPlugin(Protocol):
    """Contract implemented by every CARVE configuration section."""

    name: str                                   # e.g. "ntp", "access-list", "dap"
    platform: str                               # e.g. "cisco_asa"
    tier: Literal[1, 2]                         # 1 = generic spec engine, 2 = specialized plugin
    depends_on: tuple[str, ...]                 # sections that must be applied before this one

    def schema(self) -> dict[str, Any]:
        """Return the JSON Schema for this section's YAML."""
        ...

    def validate(
        self, desired: SectionConfig, context: ValidationContext
    ) -> list[ValidationIssue]:
        """Offline checks: schema, value ranges, cross-references to other sections."""
        ...

    def fetch(self, session: DeviceSession) -> DeviceState:
        """Read and parse the live state of this section from the device."""
        ...

    def plan(
        self, desired: SectionConfig, current: DeviceState, context: PlanContext
    ) -> SectionPlan:
        """Compute the ordered CLI changes (adds, updates, deletes) and risk flags."""
        ...

    def apply(self, plan: SectionPlan, session: DeviceSession) -> ApplyResult:
        """Send the planned CLI (and any SCP file transfers) to the device."""
        ...

    def verify(self, desired: SectionConfig, session: DeviceSession) -> VerifyResult:
        """Re-read live state and report any remaining drift. Read-only."""
        ...


class BaseSectionPlugin(ABC):
    """Optional convenience base class with shared defaults."""

    name: str
    platform: str = "cisco_asa"
    tier: Literal[1, 2] = 2
    depends_on: tuple[str, ...] = ()

    @abstractmethod
    def schema(self) -> dict[str, Any]: ...

    def validate(self, desired, context) -> list[ValidationIssue]:
        return []                               # schema validation is done by the core

    @abstractmethod
    def fetch(self, session: DeviceSession) -> DeviceState: ...

    @abstractmethod
    def plan(self, desired, current, context) -> SectionPlan: ...

    def apply(self, plan: SectionPlan, session: DeviceSession) -> ApplyResult:
        return session.send_config(plan.commands())

    @abstractmethod
    def verify(self, desired, session: DeviceSession) -> VerifyResult: ...
```

A Tier-1 section does not need its own class at all: `GenericSectionPlugin` implements this interface once and is instantiated per spec file.

### 3.2 Plan, Change and RiskFlag models

```python
# carve/core/models.py
from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Action(str, Enum):
    ADD = "add"
    UPDATE = "update"
    DELETE = "delete"
    REORDER = "reorder"


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    HIGH = "high"


class RiskFlag(BaseModel):
    code: str                     # e.g. "MGMT_ACCESS", "REMOVAL", "ACL_REORDER", "REQUIRES_RELOAD"
    severity: Severity
    message: str
    section: str
    commands: list[str] = Field(default_factory=list)


class Change(BaseModel):
    action: Action
    section: str
    target: str                   # identity of the affected item, e.g. "object network WEB-01"
    commands: list[str]           # exact CLI to send, secrets masked
    before: list[str] = Field(default_factory=list)   # current CLI on the device
    after: list[str] = Field(default_factory=list)    # desired CLI
    phase: Literal["forward", "reverse"] = "forward"
    risks: list[RiskFlag] = Field(default_factory=list)


class SectionPlan(BaseModel):
    section: str
    tier: Literal[1, 2]
    order: int                    # position in the execution sequence
    phase: Literal["forward", "reverse"]
    changes: list[Change] = Field(default_factory=list)

    def commands(self) -> list[str]:
        return [cmd for change in self.changes for cmd in change.commands]


class PlanSummary(BaseModel):
    add: int = 0
    update: int = 0
    delete: int = 0
    reorder: int = 0
    risks: int = 0


class Plan(BaseModel):
    carve_version: str
    platform: str
    host: str
    asa_version: str | None = None
    sections: list[SectionPlan] = Field(default_factory=list)   # in execution order
    summary: PlanSummary = Field(default_factory=PlanSummary)
    risks: list[RiskFlag] = Field(default_factory=list)
    requires_approval: bool = False
```

### 3.3 Example operator output and `carve plan --json`

By default, `carve` renders aligned operator tables with status badges, durations, snapshot/restore hints, and automatic ANSI stripping when piped or redirected. Pass `--out <path>` on `carve plan` to read the summary table on screen while saving the exact hash-verified plan JSON to disk:

```bash
carve plan --host fw-stg-01 --out /var/log/carve/plan-20261223_220000.json
```

```text
fw-stg-01 (cisco_asa)  [staging]  ───────────────────────  2026-12-23 22:00:00
CARVE v1.0.0  |  hash=sha256:1f351e54d954454baf0d953338d3e8ec1b735fecb5130bf71f6e3288aabeb35c

PLAN
Order   Phase     Section          + add   ~ upd   - del     Status
─────────────────────────────────────────────────────────────────────
    1   forward   object-network       1       0       0   [  PLAN  ]
    2   forward   access-list          1       0       0   [  PLAN  ]
[1] forward: object-network
  add     object network WEB-01
      + object network WEB-01
      +  host 198.51.100.10
      +  description Staging web
[2] forward: access-list
  add     access-list OUTSIDE_IN
      + access-list OUTSIDE_IN remark Allow HTTPS to WEB-01
      + access-list OUTSIDE_IN extended permit tcp any object WEB-01 eq https
──────────────────────────────────────────────────────────────────────────────
Totals:    Add: 2   Update: 0   Delete: 0   Reorder: 0   Risks: 0
Duration:  2.4s
Plan file: /var/log/carve/plan-20261223_220000.json
PLAN READY  |  fw-stg-01  |  +2 ~0 -0  |  review before apply
```

Applying that plan with `--log-dir` prints the deploy and verification tables, writes a plain-text secret-redacted log, and prints the exact ASA rollback command:

```bash
carve apply --host fw-stg-01 --plan-file /var/log/carve/plan-20261223_220000.json --log-dir /var/log/carve
```

```text
fw-stg-01  ──────────────────────────────────────────────  2026-12-23 22:00:15
CARVE v1.0.0  |  hash=sha256:1f351e54d954454baf0d953338d3e8ec1b735fecb5130bf71f6e3288aabeb35c

DEPLOY
Section          Phase     Cmds     Status
────────────────────────────────────────────
object-network   forward      3   [   OK   ]
access-list      forward      2   [   OK   ]

VERIFY
Check                Result      Status
─────────────────────────────────────────
Post-deploy verify   in sync   [   OK   ]
Write memory         saved     [   OK   ]
──────────────────────────────────────────────────────────────────────────────
Sections:  Succeeded: 2   Failed: 0   Unchanged: 0
Duration:  6.8s
Log:       /var/log/carve/deploy_20261223_220015.log
Snapshot:  disk0:/carve-backup-20261223_220015.cfg
Restore:   copy disk0:/carve-backup-20261223_220015.cfg startup-config && reload
DEPLOYMENT COMPLETE + VERIFIED  |  fw-stg-01
```

For CI pipelines and AI agents, pass `--json` to emit the deterministic machine-readable payload directly to stdout:

```bash
carve plan --host lab-asav1 --json
```

```json
{
  "carve_version": "1.0.0",
  "host": "lab-asav1",
  "platform": "cisco_asa",
  "asa_version": "9.20(3)",
  "requires_approval": true,
  "risks": [
    {
      "code": "MGMT_ACCESS",
      "commands": ["no ssh 192.0.2.0 255.255.255.0 management"],
      "message": "Removes an SSH management access rule; confirm the deployment host keeps access.",
      "section": "ssh",
      "severity": "high"
    }
  ],
  "sections": [
    {
      "changes": [
        {
          "action": "add",
          "after": ["object network WEB-01", " host 192.0.2.80"],
          "before": [],
          "commands": ["object network WEB-01", "host 192.0.2.80"],
          "phase": "forward",
          "risks": [],
          "section": "object",
          "target": "object network WEB-01"
        }
      ],
      "order": 1,
      "phase": "forward",
      "section": "object",
      "tier": 1
    },
    {
      "changes": [
        {
          "action": "add",
          "after": ["access-list OUTSIDE-IN line 10 extended permit tcp any object WEB-01 eq https"],
          "before": [],
          "commands": ["access-list OUTSIDE-IN line 10 extended permit tcp any object WEB-01 eq https"],
          "phase": "forward",
          "risks": [],
          "section": "access-list",
          "target": "access-list OUTSIDE-IN line 10"
        }
      ],
      "order": 2,
      "phase": "forward",
      "section": "access-list",
      "tier": 2
    },
    {
      "changes": [
        {
          "action": "delete",
          "after": [],
          "before": ["ssh 192.0.2.0 255.255.255.0 management"],
          "commands": ["no ssh 192.0.2.0 255.255.255.0 management"],
          "phase": "reverse",
          "risks": [
            {
              "code": "MGMT_ACCESS",
              "commands": ["no ssh 192.0.2.0 255.255.255.0 management"],
              "message": "Removes an SSH management access rule; confirm the deployment host keeps access.",
              "section": "ssh",
              "severity": "high"
            }
          ],
          "section": "ssh",
          "target": "ssh 192.0.2.0 255.255.255.0 management"
        }
      ],
      "order": 3,
      "phase": "reverse",
      "section": "ssh",
      "tier": 1
    }
  ],
  "summary": {"add": 2, "delete": 1, "reorder": 0, "risks": 1, "update": 0}
}
```

### 3.4 Two-phase dependency DAG

ASA refuses to remove configuration that something else still references. For example:

- an **object** cannot be deleted while an **object-group**, **ACL** or **NAT** rule uses it;
- an **object-group** cannot be deleted while an **ACL** uses it;
- an **ACL** cannot be deleted while a **DAP**, **group-policy** (VPN filter / split tunnel), **access-group**, **class-map** or **crypto map** uses it;
- a **group-policy** cannot be deleted while a **tunnel-group** or **DAP** assigns it;
- an **interface** `nameif` cannot be removed while routes, ACLs, NAT or SSH/HTTP rules bind to it.

So adds must happen *before* the things that depend on them, and deletes must happen *after* the things that depend on them are gone. CARVE models this once as a directed acyclic graph in which each section declares `depends_on`, then runs it in two phases:

```text
DEPENDENCIES (each line:  section  <--  sections it depends on)

  interface
  object
  object-group     <--  object
  ldap
  aaa-server       <--  ldap, interface
  access-list      <--  object, object-group
  nat              <--  object, object-group, interface
  access-group     <--  access-list, interface
  class-map        <--  access-list
  policy-map       <--  class-map
  service-policy   <--  policy-map, interface
  group-policy     <--  access-list
  tunnel-group     <--  group-policy, aaa-server
  dap              <--  access-list, group-policy, tunnel-group


PHASE 1 - FORWARD: topological order (dependencies first), adds and updates

  interface -> object -> object-group -> ldap -> aaa-server -> access-list
    -> nat -> access-group -> class-map -> policy-map -> service-policy
    -> group-policy -> tunnel-group -> dap -> ...

  parents are created before the children that reference them


PHASE 2 - REVERSE: reverse topological order (dependants first), deletes

  ... -> dap -> tunnel-group -> group-policy -> service-policy -> policy-map
    -> class-map -> access-group -> nat -> access-list -> aaa-server -> ldap
    -> object-group -> object -> interface

  children are removed before the parents they reference
```

| Phase | Order | What runs | Why |
|---|---|---|---|
| **1. Forward** | Topological order (dependencies first) | Adds and updates of every section; file uploads that new config references | A child item can only be created once its parents exist |
| **2. Reverse** | Reverse topological order (dependants first) | Deletes of every section; file removals | A parent item can only be removed once nothing references it |

This generalises the well-known "two-pass" pattern (apply ACLs, then DAPs, then clean up ACLs) to **every** ASA dependency chain: interfaces, objects, object-groups, ACLs, NAT, service-policy, group-policies, tunnel-groups and DAPs. A section that both adds and deletes is simply visited in both phases: its adds in phase 1, its deletes in phase 2. Cycles (for example webvpn profiles registered early but bound late) are handled by allowing a section to declare ordered **stages**, each with its own dependencies, so the DAG stays acyclic.

Example execution sequence for a change that adds a new web server and retires an old VPN ACL:

```text
FORWARD : interface -> object (+ WEB-01) -> object-group -> access-list (+ OUTSIDE-IN line 10)
          -> nat -> group-policy -> tunnel-group -> dap
REVERSE : dap -> tunnel-group -> group-policy (- vpn-filter OLD-VPN-FILTER)
          -> access-list (- OLD-VPN-FILTER) -> object-group -> object -> ssh (- old mgmt rule)
```

### 3.5 Session layer, SCP, snapshots and verified save

- **One persistent SSH session per device per run.** CARVE opens a single Netmiko connection to each device and reuses it for `fetch`, snapshot, `apply` and `verify` across all sections. This avoids one login per section and keeps device-side AAA/accounting load low.
- **SCP wrapper.** Files that are not CLI (`dap.xml`, AnyConnect profiles, images) are transferred over SCP. SCP on ASA requires `ssh scopy enable` in the bootstrap.
- **ASA-native snapshots.** Before the first change, CARVE saves the running-config on the device:

```text
copy running-config disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg
```

  After a successful run, CARVE keeps the newest N snapshots (default 10) and prunes older `carve-backup-*.cfg` files; files with other names are never touched. Restore is done by copying the snapshot to startup-config and reloading (copying it to running-config would merge rather than replace):

```text
copy disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg startup-config
reload
```

- **Fail-fast.** If any section fails, CARVE stops, reports which commands were applied, and prints the snapshot restore instructions.
- **Verified `write memory`.** After a successful apply and verify, CARVE saves to startup-config and confirms the save: the ASA must report `[OK]`, or the running-config and startup-config checksums (`show checksum`) must match if the prompt was late. A slow save is not treated as failure when it actually completed.

---

## 4. Tier-1 Declarative Spec Schema

### 4.1 One engine, many specs

Most ASA sections are regular: a set of independent command lines, or a named parent command with indented sub-commands. For these, CARVE uses **one shared generic engine** (`carve/generic/`) driven by **declarative YAML specs** derived from the syntax in the *Cisco ASA Series Command Reference*. Roughly **70–80%** of ASA sections fit this model.

Each spec is used for all of the following, so there is only one description of a section's syntax:

| Use | How the spec drives it |
|---|---|
| **Forward CLI rendering** | Turns YAML desired state into exact ASA CLI for adds, updates and deletes |
| **Validation** | Generates a Pydantic model and a JSON Schema (`carve schema <section>`) for YAML and editor support |
| **Version constraints** | `min_asa_version` / `max_asa_version` at spec or field level; unsupported keywords are rejected in `validate` with the detected ASA version |
| **Secret masking** | Fields marked `secret: true` are masked in plans, logs and JSON output |
| **Negation rules** | Describes how each command is removed (`no <line>`, `no <parent>`, or a specific inverse) |
| **Reverse onboarding** | `carve import` parses `show running-config` with the same spec and writes YAML |

### 4.2 Spec modes

| Mode | Shape on the ASA | Examples |
|---|---|---|
| `flat_lines` | Independent global command lines, optionally repeated | `ntp server ...`, `ssh ...`, `logging ...`, `route ...`, `timeout ...` |
| `hierarchical_block` | A named parent line followed by indented sub-commands | `object network X`, `object-group ...`, `class-map ...`, `policy-map ...`, `aaa-server ...`, `crypto ca certificate map ...` |

### 4.3 Example: `flat_lines` spec (`ntp.yaml`)

```yaml
# carve/platforms/cisco_asa/specs/ntp.yaml
spec_version: 1
section: ntp
platform: cisco_asa
mode: flat_lines
config_key: ntp                     # key used in the user's YAML
min_asa_version: "9.16"
depends_on: [interface]

commands:
  - id: ntp_server
    syntax: "ntp server {address} [key {key_id}] [source {source_if}] [prefer]"
    match: '^ntp server (?P<address>\S+)(?: key (?P<key_id>\d+))?(?: source (?P<source_if>\S+))?(?P<prefer> prefer)?$'
    identity: [address]             # one entry per NTP server
    repeatable: true
    negate: "no ntp server {address}"
    fields:
      address:   { type: [ipv4, ipv6, hostname], required: true }
      key_id:    { type: integer, min: 1, max: 4294967295 }
      source_if: { type: string, references: interface.nameif }
      prefer:    { type: boolean, default: false }

  - id: ntp_authenticate
    syntax: "ntp authenticate"
    match: '^ntp authenticate$'
    negate: "no ntp authenticate"
    fields:
      enabled: { type: boolean, default: false }

  - id: ntp_trusted_key
    syntax: "ntp trusted-key {key_id}"
    match: '^ntp trusted-key (?P<key_id>\d+)$'
    identity: [key_id]
    repeatable: true
    negate: "no ntp trusted-key {key_id}"
    fields:
      key_id: { type: integer, min: 1, max: 4294967295 }

  - id: ntp_authentication_key
    syntax: "ntp authentication-key {key_id} {algorithm} {key_value}"
    match: '^ntp authentication-key (?P<key_id>\d+) (?P<algorithm>md5|sha1|sha256|sha512|cmac) (?P<key_value>\S+)$'
    identity: [key_id]
    repeatable: true
    negate: "no ntp authentication-key {key_id}"
    fields:
      key_id:    { type: integer, min: 1, max: 4294967295 }
      algorithm: { type: enum, values: [md5, sha1, sha256, sha512, cmac], default: md5 }
      key_value: { type: secret_ref, secret: true }
```

Corresponding user config:

```yaml
# config/defaults/ntp.yaml
ntp:
  authenticate: true
  servers:
    - address: 192.0.2.123
      key_id: 1
      source_if: management
      prefer: true
    - address: 198.51.100.123
      key_id: 1
      source_if: management
  trusted_keys: [1]
  authentication_keys:
    - key_id: 1
      algorithm: sha256
      key_value: "{{ secret:ntp_key_1 }}"
```

Rendered CLI:

```text
ntp authenticate
ntp trusted-key 1
ntp authentication-key 1 sha256 ********
ntp server 192.0.2.123 key 1 source management prefer
ntp server 198.51.100.123 key 1 source management
```

### 4.4 Example: `hierarchical_block` spec (`object_network.yaml`)

```yaml
# carve/platforms/cisco_asa/specs/object_network.yaml
spec_version: 1
section: object
subsection: network
platform: cisco_asa
mode: hierarchical_block
config_key: objects.network
min_asa_version: "9.16"
depended_on_by: [object-group, access-list, nat]   # informational; children declare depends_on

block:
  parent:
    syntax: "object network {name}"
    match: '^object network (?P<name>\S+)$'
    identity: [name]
    negate: "no object network {name}"            # ASA refuses while the object is referenced
  fields:
    name:        { type: string, pattern: '^[A-Za-z0-9._-]{1,64}$', required: true }
    description: { type: string, max_length: 200 }
  children:
    - id: host
      syntax: "host {address}"
      match: '^ host (?P<address>\S+)$'
      group: address_form                         # exactly one address form per object
      fields:
        address: { type: [ipv4, ipv6], required: true }

    - id: subnet
      syntax: "subnet {network} {netmask}"
      match: '^ subnet (?P<network>\S+) (?P<netmask>\S+)$'
      group: address_form
      fields:
        network: { type: [ipv4, ipv6], required: true }
        netmask: { type: [netmask, prefix_length], required: true }

    - id: range
      syntax: "range {start} {end}"
      match: '^ range (?P<start>\S+) (?P<end>\S+)$'
      group: address_form
      fields:
        start: { type: [ipv4, ipv6], required: true }
        end:   { type: [ipv4, ipv6], required: true }

    - id: fqdn
      syntax: "fqdn [v4|v6] {fqdn}"
      match: '^ fqdn(?: (?P<family>v4|v6))? (?P<fqdn>\S+)$'
      group: address_form
      fields:
        fqdn:   { type: hostname, required: true }
        family: { type: enum, values: [v4, v6] }

  rules:
    exactly_one_of_group: address_form
```

Corresponding user config:

```yaml
# config/defaults/objects.yaml
objects:
  network:
    - name: WEB-01
      description: Lab web server
      host: 192.0.2.80
    - name: APP-SUBNET
      subnet: { network: 198.51.100.0, netmask: 255.255.255.0 }
    - name: DHCP-POOL-RANGE
      range: { start: 203.0.113.100, end: 203.0.113.150 }
    - name: PORTAL
      fqdn: { fqdn: vpn-prod-01.example.com, family: v4 }
```

Rendered CLI:

```text
object network WEB-01
 description Lab web server
 host 192.0.2.80
object network APP-SUBNET
 subnet 198.51.100.0 255.255.255.0
object network DHCP-POOL-RANGE
 range 203.0.113.100 203.0.113.150
object network PORTAL
 fqdn v4 vpn-prod-01.example.com
```

### 4.5 Keyword protection

A typo in a command keyword is dangerous: the engine would see the correct line on the device as "stale" and remove it, then fail to add the misspelled line. Tier-1 specs make this class of error impossible for users, because users write structured YAML, and the CLI keywords come only from the spec. Specs themselves are checked in CI against their meta-schema and against captured lab running-configs.

---

## 5. Tier-2 Specialized Plugins, MVP Sections and Milestones

### 5.1 Why Tier 2 exists

Some ASA behaviour cannot be derived from CLI syntax alone:

- **Ordering matters:** firewall ACL entries (a `deny` must precede a later `permit`), `access-group` bindings, and manual NAT sections and sequence numbers.
- **Reference locks and multi-step flows:** objects, ACLs, group-policies and tunnel-groups cannot be removed while referenced.
- **State outside running-config:** DAP policies live in `disk0:/dap.xml` and are referenced from CLI.
- **Interactive or file-based operations:** crypto/PKI enrolment and certificate import, boot image changes.
- **High-impact operations:** interfaces, failover.

These sections get dedicated Tier-2 plugins that still implement the same `SectionPlugin` interface and export JSON Schemas.

### 5.2 `v1.0.0` MVP section list

| Tier | Section | Mode / handling | Key dependencies | Notes |
|---|---|---|---|---|
| **Tier 1** | `ntp` | flat_lines | interface | Servers, authentication keys (secret) |
| **Tier 1** | `ssh` | flat_lines | interface | Management access; removals raise `MGMT_ACCESS` risk |
| **Tier 1** | `http` | flat_lines | interface | ASDM/HTTPS management access |
| **Tier 1** | `ssl` | flat_lines | – | TLS versions, ciphers, DH group |
| **Tier 1** | `logging` | flat_lines | interface | Buffered, host, trap levels, logging lists |
| **Tier 1** | `snmp` | flat_lines | interface | Hosts, groups, users; community strings masked |
| **Tier 1** | `dns` | hierarchical_block (`dns server-group`) + flat_lines | interface | Domain lookup per interface |
| **Tier 1** | `timeout` | flat_lines | – | Connection and session timeouts |
| **Tier 1** | `same-security-traffic` | flat_lines | – | Intra/inter-interface permit |
| **Tier 1** | `route` | flat_lines | interface | Static routes |
| **Tier 1** | `object` | hierarchical_block | – | Network and service objects |
| **Tier 1** | `object-group` | hierarchical_block | object, object-group | Network, service, protocol, ICMP-type groups; nested groups |
| **Tier 1** | `class-map` | hierarchical_block | access-list | Traffic classification |
| **Tier 1** | `policy-map` | hierarchical_block | class-map | Inspection and QoS policies |
| **Tier 1** | `service-policy` | flat_lines | policy-map, interface | Global or per-interface binding |
| **Tier 1** | `aaa-server` | hierarchical_block | ldap, interface | Server groups and hosts; keys masked |
| **Tier 1** | `ldap` | hierarchical_block (`ldap attribute-map`) | – | Attribute maps referenced by AAA servers |
| **Tier 1** | `cert-map` | hierarchical_block (`crypto ca certificate map`) | – | Certificate-to-tunnel-group mapping |
| **Tier 2** | `interface` | Specialized | – | Nameif, security level, IP, shutdown state; `MGMT_INTERFACE` risk |
| **Tier 2** | `access-list` + `access-group` | Specialized, two modes | object, object-group, interface | **Ordered firewall mode** with `line <N>` to keep exact ACE order; **unordered VPN-filter mode** for permit-only filter/split-tunnel ACLs |
| **Tier 2** | `nat` | Specialized, ordered | object, object-group, interface | Auto NAT (object NAT) and manual NAT (twice NAT) with section and sequence ordering |
| **Tier 2** | `group-policy` | Specialized | access-list, address pools | Internal attributes, VPN filters, split tunnelling |
| **Tier 2** | `tunnel-group` | Specialized | group-policy, aaa-server, address pools | General and webvpn attributes, aliases |
| **Tier 2** | `dap` | Specialized, CLI + `dap.xml` via SCP | access-list, group-policy, tunnel-group | Manages `dap.xml` on `disk0:` and the `dynamic-access-policy-record` CLI |
| **Tier 2** | `webvpn` | Specialized, staged | tunnel-group, cert-map, group-policy | Enable per interface, AnyConnect images and profiles (SCP) |
| **Tier 2** | `crypto-pki` | Specialized | interface | Trustpoints and certificate presence; private keys never exported |
| **Tier 2** | `failover` | Specialized | interface | HA settings; high-risk, plan-only by default |
| **Tier 2** | `boot-image` | Specialized | – | `boot system` selection; `REQUIRES_RELOAD` risk |

### 5.3 Phased build milestones

The version stays at **`v1.0.0`** through all milestones; milestones are internal and are not published as releases.

| Milestone | Scope | Exit criteria |
|---|---|---|
| **Milestone 1 — Core Engine and Session Layer** | CLI skeleton, layered config merge, secret backend interface, plugin registry, two-phase DAG, Plan/Change/RiskFlag models, text + JSON reporting, single persistent Netmiko session, SCP wrapper, `disk0:/carve-backup-*` snapshots, verified `write memory`, local ASAv lab | `carve plan` connects to the lab ASAv over one session, takes a snapshot, and prints an empty plan in text and JSON |
| **Milestone 2 — Tier-1 Generic Engine and Specs** | Spec meta-schema, `flat_lines` and `hierarchical_block` modes, parser, renderer, negation rules, version constraints, secret masking, generated JSON Schemas, all 18 Tier-1 sections, cross-reference validation | All Tier-1 sections converge the lab ASAv from YAML and report zero drift in `verify` |
| **Milestone 3 — Tier-2 Stateful Plugins** | interface, ordered/unordered access-list + access-group, nat, group-policy, tunnel-group, dap (CLI + `dap.xml`), webvpn, crypto-pki, failover, boot-image; two-phase add/delete handling across all dependencies | Reference-lock scenarios (delete referenced objects/ACLs) succeed without ASA errors; DAP round-trips through SCP |
| **Milestone 4 — `carve import`, Docs, AI/JSON Contracts and `v1.0.0` Release** | Reverse onboarding with the same specs, brownfield import tests, documentation site/README, stable JSON contracts, optional MCP wrapper, packaging and public release | Existing lab ASA imported into YAML, re-planned with zero diff; docs complete; **`v1.0.0`** published |

---

## 6. Local Test ASA Setup on macOS

CARVE is developed and tested against a local **Cisco ASAv** virtual firewall (`x86_64`, distributed as a `qcow2` image).

### 6.1 Getting the ASAv image legally

- **Easiest official option: Cisco Modeling Labs (CML) Personal / Personal Plus.** A paid personal subscription that includes downloadable reference platform images, including **ASAv**, and also **IOSv / IOS-XEv / CSR1000v**, which will be useful later when CARVE adds IOS support.
- **Cisco Software Download** also offers ASAv images, but typically requires a Cisco service contract or entitlement.
- Do not use images from unofficial sources.

Extract the downloaded reference platform bundle and locate the ASAv disk image, for example `asav-9-20-3.qcow2` (the exact name depends on the version).

### 6.2 Which option to choose

| Option | Best for | Apple Silicon (M1/M2/M3/M4) | Intel Mac |
|---|---|---|---|
| **A. UTM** (recommended for development) | Fastest loop with a single ASAv; VM snapshots for instant resets | Works by **emulating** `x86_64` (slower boot, fine for config testing) | Works by **virtualizing** `x86_64` (fast) |
| **B. GNS3 + GNS3 VM**, or **CML Personal** | Multi-device topologies: HA failover pairs, ASA + IOS routers | GNS3 VM runs `x86_64` guests under emulation or via a supported hypervisor | Native-speed virtualization |

### 6.3 Option A — UTM (recommended)

1. **Install UTM:**

```bash
brew install --cask utm
```

2. **Create the VM:** UTM → **Create a New Virtual Machine** → **Emulate** on Apple Silicon, **Virtualize** on Intel → **Other**.
3. **Import the disk:** skip ISO boot, then attach `asav-*.qcow2` as an IDE or SATA drive (IDE is the most compatible for first boot). Use the `qcow2` directly; conversion is not required.
4. **Resources:** **2 vCPU**, **2048 MB RAM**.
5. **Serial console:** enable a serial port shown in a terminal window. ASAv boots to its console here; this is where the bootstrap is typed.
6. **Networking:** add at least the management NIC.
   - **Port forwarding (simplest):** Shared Network mode, forward host `127.0.0.1:2222` → guest port `22`. CARVE then connects to `127.0.0.1:2222`.
   - **Host-only or bridged:** give Management0/0 a reachable address (for example `192.0.2.10/24` in a host-only lab network).
   - Add further NICs (GigabitEthernet0/0, 0/1, …) if you want to test inside/outside interfaces, ACLs and NAT.
7. **Snapshots:** once the bootstrap is done, take a UTM snapshot named `clean-bootstrap`. Restoring it resets the ASAv to a known state in seconds, which is ideal between CARVE test runs.

> Apple Silicon note: `x86_64` emulation is noticeably slower than native virtualization, but ASAv only needs to answer SSH and apply configuration, so it is perfectly usable for CARVE development.

### 6.4 Option B — GNS3 or CML for multi-device topologies

**GNS3:**

```bash
brew install --cask gns3
```

- Install the **GNS3 VM** in a hypervisor. **VMware Fusion** is free for personal use; UTM or VirtualBox can also be used depending on your Mac.
- In GNS3 → Preferences → **QEMU VMs** → add a new QEMU VM of type **Cisco ASAv**, using the GNS3 VM as the server, and select the `asav-*.qcow2` image.
- Build topologies such as an active/standby failover pair or ASA + IOSv routers, and connect to each node's console from GNS3.

**CML Personal:** import the CML VM into your hypervisor, or use CML's own topology UI to start ASAv (and IOSv) nodes directly. This is convenient if you already use CML to obtain the images.

### 6.5 Minimal ASAv bootstrap for CARVE

On the ASAv console (default login `admin` with an empty or default password on first boot; set your own immediately):

```text
enable
configure terminal
hostname lab-asav1

interface Management0/0
 nameif management
 security-level 100
 ip address 192.0.2.10 255.255.255.0
 no shutdown

username carve password <choose-a-strong-password> privilege 15
enable password <choose-a-strong-enable-password>

aaa authentication ssh console LOCAL

crypto key generate rsa modulus 2048
ssh version 2
ssh 192.0.2.0 255.255.255.0 management
ssh timeout 30
ssh scopy enable

write memory
```

Notes:

- `ssh scopy enable` is required for SCP transfers (`dap.xml`, profiles, images).
- If you use UTM port forwarding, the source address the ASAv sees may be the Shared Network gateway rather than your Mac. Either allow the Shared Network subnet in the `ssh` line or use host-only/bridged networking.
- If you use port forwarding, test with: `ssh -p 2222 carve@127.0.0.1`.
- Replace `<choose-a-strong-password>` with real lab passwords and store them through a CARVE secret backend, never in Git.

### 6.6 Sample device file

```yaml
# config/devices/lab-asav1.yaml
device:
  hostname: lab-asav1
  platform: cisco_asa
  environment: lab
  groups: [vpn-edge]
  connection:
    host: 127.0.0.1          # UTM port forwarding; use 192.0.2.10 for host-only/bridged
    port: 2222               # 22 for host-only/bridged
    username: carve
    password: "{{ secret:lab_asav1_password }}"
    enable_password: "{{ secret:lab_asav1_enable }}"

management_interface: management   # top-level setting, not part of device metadata

interfaces:
  - name: Management0/0
    nameif: management
    security_level: 100
    ip_address: 192.0.2.10
    netmask: 255.255.255.0
    management_only: true
    shutdown: false
```

```yaml
# inventory.yaml
devices:
  lab-asav1:
    file: config/devices/lab-asav1.yaml
```

### 6.7 Smoke-test commands

```bash
# 1. Install CARVE (from source during development)
git clone https://github.com/<your-org>/carve.git carve && cd carve
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# 2. Point CARVE at your config repository
cd ../carve-config
export CARVE_SECRET_LAB_ASAV1_PASSWORD='...'     # env-var backend for the lab
export CARVE_SECRET_LAB_ASAV1_ENABLE='...'

# 3. Offline validation: schemas + cross-references
carve validate

# 4. Read-only plan: operator summary table + saved hash-verified JSON plan
carve plan --host lab-asav1 --out plans/lab-asav1.json

# 5. Apply: snapshot -> two-phase apply -> verify -> write memory (+ plain-text deploy log)
carve apply --host lab-asav1 --plan-file plans/lab-asav1.json --log-dir ./logs/deploy

# 6. Read-only drift check
carve verify --host lab-asav1

# 7. Brownfield onboarding test
carve import --host lab-asav1 --out imported/
```

A successful smoke test ends with `verify` reporting **no drift** for every section, and a new `disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg` visible in `dir disk0:`.

---

## 7. Deployment Models and Automation Options

CARVE separates the **engine** (installed as a Python CLI) from the **configuration repository** (your team's private Git repo). That separation supports both lightweight local runs and strict enterprise change control with CI/CD validation gates, a dedicated deployment server, and an optional Model Context Protocol (MCP) server for AI-assisted operations.

### 7.1 Model A — Local or CI-driven

For labs, small teams, or automated pipelines whose runners already have management-plane reachability to the firewalls:

- Engineers (or CI runners) run `carve validate`, `carve plan --out <file>`, `carve apply --plan-file <file>`, and `carve verify` directly from a checkout of the config repository.
- Secrets are injected via environment variables (`CARVE_SECRET_*`) or a configured backend (`vault`, `sops`, `gpg`).

### 7.2 Model B — Dedicated Deploy Server + PR Gate (Recommended for Teams)

In production network environments, engineers' laptops and shared CI runners typically **cannot** reach firewall management interfaces and should **never** hold firewall credentials. Instead, changes flow through a PR validation gate and are deployed from a hardened bastion/deploy server:

```text
  Engineer Laptop                 Git + CI Gate                     Dedicated Deploy Server
  (no firewall access,            (offline validation only,         (deploy01.example.com — holds
   no credentials)                 no credentials)                   SSH path + secrets)
  ─────────────────────           ─────────────────────────         ─────────────────────────────
  git clone / branch
  edit config/*.yaml
  carve validate                  PR opened against main
  git push & open PR  ──────────► GitHub Actions / GitLab / Jenkins
                                  runs: carve validate
                                  blocks merge on error
                                  peer review & merge  ───────────► SSH to deploy01.example.com
                                                                    cd /opt/carve-config
                                                                    git pull origin main
                                                                    ./bin/deploy --env staging
                                                                      ├─ carve validate
                                                                      ├─ carve plan --out ...
                                                                      ├─ operator confirms [y/N]
                                                                      ├─ carve apply --plan-file ...
                                                                      └─ carve verify + log file
```

#### Deploy server directory layout

Keep the CARVE runtime, the config repo checkout, credentials, and audit logs cleanly separated on `<DEPLOY_HOST>`:

| Path | Owner / Mode | Purpose |
|---|---|---|
| `/opt/carve/venv` | `root:netops` `0755` | Dedicated Python virtual environment with `carve` installed |
| `/opt/carve-config` | `netops:netops` `0750` | Clean Git clone of your team's private firewall config repository (tracks `main`) |
| `/etc/carve/secrets.env` | `root:netops` `0640` (or `netops:netops` `0600`) | Restricted `CARVE_SECRET_*` environment file — never inside Git |
| `/var/log/carve` | `netops:netops` `0750` | Saved plan JSONs and plain-text, secret-redacted `deploy_YYYYMMDD_HHMMSS.log` files |

#### Dedicated deployment server manual setup

1. **Create the virtual environment and install CARVE:**

```bash
sudo mkdir -p /opt/carve /etc/carve /var/log/carve
sudo chown -R "$USER":"$USER" /opt/carve /var/log/carve
python3 -m venv /opt/carve/venv
/opt/carve/venv/bin/pip install --upgrade pip
/opt/carve/venv/bin/pip install carve
```

2. **Generate a read-only Git deploy key** for your private config repository (do not copy personal SSH keys onto the deploy server):

```bash
ssh-keygen -t ed25519 -C "carve-deploy-readonly" -f ~/.ssh/carve_deploy_ed25519 -N ""
cat ~/.ssh/carve_deploy_ed25519.pub
# Add this public key as a read-only Deploy Key in <YOUR_ORG>/<YOUR_CONFIG_REPO>
```

Configure `~/.ssh/config` (`chmod 600`) to use the deploy key for your Git host, pin the host's published SSH keys in `~/.ssh/known_hosts`, and clone the repository:

```bash
cat <<'EOF' > ~/.ssh/config
Host github.com
  HostName github.com
  User git
  IdentityFile ~/.ssh/carve_deploy_ed25519
  IdentitiesOnly yes
EOF
chmod 600 ~/.ssh/config

# Example: pin GitHub's published SSH host keys (adjust for GitLab/self-hosted Git)
python3 - <<'PY'
import json, os, urllib.request
meta = json.loads(urllib.request.urlopen("https://api.github.com/meta").read())
with open(os.path.expanduser("~/.ssh/known_hosts"), "a") as fh:
    for key in meta["ssh_keys"]:
        fh.write("github.com " + key + "\n")
PY
chmod 600 ~/.ssh/known_hosts

git clone git@github.com:<YOUR_ORG>/<YOUR_CONFIG_REPO>.git /opt/carve-config
```

3. **Create `/etc/carve/secrets.env` with mode `0600`** (outside Git):

```bash
sudo install -m 0600 -o "$USER" -g "$USER" /dev/null /etc/carve/secrets.env
cat <<'EOF' > /etc/carve/secrets.env
# /etc/carve/secrets.env  (chmod 600, outside Git)
export CARVE_SECRET_FW_STG_01_PASSWORD='<STAGING_PASSWORD>'
export CARVE_SECRET_FW_STG_01_ENABLE='<STAGING_ENABLE>'
export CARVE_SECRET_FW_PRD_01_PASSWORD='<PROD_PASSWORD>'
export CARVE_SECRET_FW_PRD_01_ENABLE='<PROD_ENABLE>'
EOF
# Optional: symlink if your repo-local wrapper defaults to ~/.carve-secrets.env
# ln -sfn /etc/carve/secrets.env ~/.carve-secrets.env
```

4. **Place a thin operator wrapper script (`bin/deploy`, `chmod +x`)** in your config repository so operators follow the exact same guarded flow (`validate` → `plan --out` → human confirm → `apply --plan-file --log-dir` → `verify`) after `git pull`:

```bash
#!/usr/bin/env bash
set -euo pipefail

CARVE_BIN="${CARVE_BIN:-/opt/carve/venv/bin/carve}"
SECRETS_FILE="${CARVE_SECRETS_FILE:-/etc/carve/secrets.env}"
LOG_DIR="${CARVE_LOG_DIR:-/var/log/carve}"
CONFIG_DIR="$(cd "$(dirname "$0")/.." && pwd)"

ENV_NAME=""
HOST_NAME=""
DRY_RUN=0

usage() {
  echo "Usage: $0 (--env <env> | --host <hostname>) [--dry-run]"
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env|-e)   ENV_NAME="$2"; shift 2 ;;
    --host|-H)  HOST_NAME="$2"; shift 2 ;;
    --dry-run)  DRY_RUN=1; shift ;;
    -h|--help)  usage ;;
    *)          echo "Unknown option: $1"; usage ;;
  esac
done

[[ -n "$ENV_NAME" || -n "$HOST_NAME" ]] || usage

if [[ -f "$SECRETS_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$SECRETS_FILE"
else
  echo "Error: secrets file not found at $SECRETS_FILE" >&2
  exit 1
fi

mkdir -p "$LOG_DIR"
STAMP="$(date +%Y%m%d_%H%M%S)"
PLAN_FILE="${LOG_DIR}/plan_${STAMP}.json"

TARGET_ARGS=(--config-dir "$CONFIG_DIR")
[[ -n "$ENV_NAME"  ]] && TARGET_ARGS+=(--env "$ENV_NAME")
[[ -n "$HOST_NAME" ]] && TARGET_ARGS+=(--host "$HOST_NAME")

echo "==> Step 1/4: Offline validation"
"$CARVE_BIN" validate "${TARGET_ARGS[@]}"

echo ""
echo "==> Step 2/4: Computing plan against live firewall(s)"
"$CARVE_BIN" plan "${TARGET_ARGS[@]}" --out "$PLAN_FILE"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo ""
  echo "Dry-run requested; plan saved to $PLAN_FILE. No changes applied."
  exit 0
fi

echo ""
read -r -p "Apply this plan to the target firewall(s)? [y/N] " CONFIRM
if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
  echo "Aborted. No changes applied."
  exit 0
fi

echo ""
echo "==> Step 3/4: Applying reviewed plan"
if ! "$CARVE_BIN" apply "${TARGET_ARGS[@]}" --plan-file "$PLAN_FILE" --log-dir "$LOG_DIR"; then
  echo ""
  echo "Deployment failed. Check the Restore command in the footer above and the log in $LOG_DIR." >&2
  exit 1
fi

echo ""
echo "==> Step 4/4: Post-apply drift verification"
"$CARVE_BIN" verify "${TARGET_ARGS[@]}"
```

5. **(Optional) Install a host-level `/usr/local/bin/carve-deploy` shortcut** outside the Git checkout so operators can pull the latest merged `main` commit and run `./bin/deploy` from any directory:

```bash
sudo tee /usr/local/bin/carve-deploy >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${CARVE_REPO_DIR:-/opt/carve-config}"
DO_PULL=1
PASS_ARGS=()
HAS_TARGET=0

usage() {
  cat <<USAGE
Usage: carve-deploy [<hostname>] [--no-pull] [--host H | --env E] [--section S]... [--dry-run] [--yes]
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-pull) DO_PULL=0; shift ;;
    --host|-H|--env|-e|--section|-s)
      [[ $# -ge 2 ]] || { echo "Error: $1 requires a value." >&2; exit 2; }
      [[ "$1" == "--host" || "$1" == "-H" || "$1" == "--env" || "$1" == "-e" ]] && HAS_TARGET=1
      PASS_ARGS+=("$1" "$2"); shift 2 ;;
    --dry-run|--yes|-y) PASS_ARGS+=("$1"); shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)
      [[ "$HAS_TARGET" -eq 0 ]] || { echo "Unexpected argument: $1" >&2; usage >&2; exit 2; }
      HAS_TARGET=1; PASS_ARGS+=(--host "$1"); shift ;;
  esac
done

[[ "$HAS_TARGET" -eq 1 ]] || { usage; exit 2; }
cd "$REPO_DIR"

[[ "$(git rev-parse --abbrev-ref HEAD)" == "main" ]] || { echo "Error: checkout must be on 'main'." >&2; exit 1; }
[[ -z "$(git status --porcelain)" ]] || { echo "Error: uncommitted changes present." >&2; exit 1; }

if [[ "$DO_PULL" -eq 1 ]]; then
  git pull --ff-only origin main
fi
echo "==> Deploying commit: $(git log -1 --oneline)"
exec ./bin/deploy "${PASS_ARGS[@]}"
EOF
sudo chmod 755 /usr/local/bin/carve-deploy
```

Operators can then run `carve-deploy fw-stg-01 --dry-run` or `carve-deploy fw-stg-01` (or pass `--no-pull` to re-run without pulling).

#### Why live-state reconciliation beats `git diff` deploys

Tools that compute firewall changes from `git diff` between commits can lose track of partial failures: if a deploy fails halfway through and the commit pointer moves on, the next run may silently skip the failed items. Because CARVE always reads the live `show running-config` and diffs it against the merged YAML in `main`, re-running after a partial failure automatically converges every remaining item, and re-running against an already-converged firewall cleanly reports zero changes.

#### Secrets progression

Starting with `CARVE_SECRET_*` environment variables in a restricted `/etc/carve/secrets.env` file (`chmod 600`) requires zero extra infrastructure. When your team is ready for centralised or encrypted secret management, switch the `secrets.backend` setting in `carve.yaml` to one of CARVE's built-in backends (`vault`, `sops`, or `gpg`) without changing any device YAML files.

---

### 7.3 Choosing a CI/CD Runner: GitHub Actions vs. GitLab Runner vs. Jenkins

Because `carve validate` is 100% offline, your CI runner needs **zero firewall credentials** and **zero network reachability to firewall management interfaces**. Pick the runner that matches where your config repository lives:

| Option | RAM & Runtime Footprint | Networking Model | Secrets Exposure | Pipeline File | Best Fit |
|---|---|---|---|---|---|
| **GitHub Actions self-hosted runner** | Light (~1–1.5 GB RAM; .NET/Node agent, no web UI) | Outbound HTTPS only (polls GitHub; no inbound ports) | None required for `carve validate` | `.github/workflows/validate.yml` | Teams hosting configs on GitHub who want native PR status checks with minimal overhead |
| **GitLab Runner** | Very light (~512 MB–1 GB RAM; single Go binary) | Outbound HTTPS only (polls GitLab; no inbound ports) | None required for `carve validate` | `.gitlab-ci.yml` | Teams using GitLab.com or self-hosted GitLab with shell or Docker executors |
| **Jenkins** | Heavier (~2 GB+ RAM; JVM controller + web UI + plugins) | Inbound HTTP/HTTPS UI + webhook or SCM polling | None required for `carve validate` | `Jenkinsfile` | Enterprises already standardized on Jenkins pipelines and RBAC |

---

### 7.4 CI PR Gate — GitHub Actions Self-Hosted Runner

If your config repository is on GitHub and you want validation to run on your own Linux VM (or in a private network without opening inbound ports), install the GitHub Actions self-hosted runner on a dedicated `carve-ci` host with **no firewall secrets**:

1. **Download and extract the runner** (pick `arm64` or `x64` to match your VM architecture; check the latest release version in GitHub under **Settings → Actions → Runners → New self-hosted runner**):

```bash
sudo mkdir -p /opt/actions-runner && sudo chown "$USER":"$USER" /opt/actions-runner
cd /opt/actions-runner

# Example for Linux x64 (replace x64 with arm64 on ARM64 hosts, and use the current version)
RUNNER_VER="2.323.0"
curl -fsSLO "https://github.com/actions/runner/releases/download/v${RUNNER_VER}/actions-runner-linux-x64-${RUNNER_VER}.tar.gz"
tar xzf "actions-runner-linux-x64-${RUNNER_VER}.tar.gz"
sudo ./bin/installdependencies.sh
```

2. **Register the runner and start it as a `systemd` service** using the short-lived registration token from GitHub:

```bash
./config.sh \
  --url https://github.com/<YOUR_ORG>/<YOUR_CONFIG_REPO> \
  --token <RUNNER_TOKEN> \
  --name carve-ci \
  --labels self-hosted,linux,carve-ci \
  --unattended

sudo ./svc.sh install "$USER"
sudo ./svc.sh start
```

3. **Add `.github/workflows/validate.yml` to your config repository.** To run on your self-hosted VM, set `runs-on: [self-hosted, linux, carve-ci]` (or use `runs-on: ubuntu-latest` for GitHub-hosted runners):

```yaml
name: Validate Firewall Config
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  validate:
    runs-on: [self-hosted, linux, carve-ci]
    steps:
      - uses: actions/checkout@v4
      - name: Install CARVE and validate
        run: |
          python3 -m venv .ci-venv
          .ci-venv/bin/pip install --quiet carve
          .ci-venv/bin/carve validate --config-dir .
      - name: Clean up venv
        if: always()
        run: rm -rf .ci-venv
```

> **Security note:** Keep `/etc/carve/secrets.env` off the `carve-ci` runner. Only use self-hosted runners with **private** repositories so untrusted fork pull requests cannot execute arbitrary code on your VM.

---

### 7.5 CI PR Gate — GitLab Runner

For GitLab.com or self-hosted GitLab instances, `gitlab-runner` runs as a single lightweight Go binary with either a `shell` or `docker` executor and **zero firewall secrets**:

1. **Install GitLab Runner** (Debian/Ubuntu example):

```bash
curl -fsSL https://packages.gitlab.com/install/repositories/runner/gitlab-runner/script.deb.sh | sudo bash
sudo apt-get install -y gitlab-runner
```

2. **Register the runner** using an authentication token created under **Settings → CI/CD → Runners → New project runner**:

```bash
# Shell executor (uses python3 installed on the VM)
sudo gitlab-runner register \
  --non-interactive \
  --url https://gitlab.example.com/ \
  --token <GITLAB_TOKEN> \
  --executor shell \
  --description "carve-ci"

# Or Docker executor (clean container per job):
# sudo gitlab-runner register --non-interactive --url https://gitlab.example.com/ \
#   --token <GITLAB_TOKEN> --executor docker --docker-image python:3.12-slim \
#   --description "carve-ci-docker"

sudo systemctl enable --now gitlab-runner
```

3. **Add `.gitlab-ci.yml` to your config repository:**

```yaml
stages:
  - validate

validate_config:
  stage: validate
  image: python:3.12-slim
  tags:
    - carve-ci
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == "main"'
  script:
    - python3 -m venv .ci-venv
    - .ci-venv/bin/pip install --quiet carve
    - .ci-venv/bin/carve validate --config-dir .
  after_script:
    - rm -rf .ci-venv
```

---

### 7.6 CI PR Gate — Jenkins

If your organisation already runs Jenkins, size the controller VM with at least **2 GB RAM** for the JVM and plugins, create a **Pipeline** (or **Multibranch Pipeline**) job pointed at `<YOUR_ORG>/<YOUR_CONFIG_REPO>`, and keep firewall credentials out of Jenkins.

Add a declarative `Jenkinsfile` at the root of your config repository:

```groovy
pipeline {
    agent any
    stages {
        stage('Setup CARVE') {
            steps {
                sh '''
                    python3 -m venv .ci-venv
                    .ci-venv/bin/pip install --quiet carve
                '''
            }
        }
        stage('Validate Config Repo') {
            steps {
                sh '.ci-venv/bin/carve validate --config-dir .'
            }
        }
    }
    post {
        always {
            sh 'rm -rf .ci-venv'
        }
    }
}
```

---

### 7.7 MCP Server for AI-Assisted Operations

CARVE includes an optional **Model Context Protocol (MCP)** server (`carve mcp`) so AI assistants and IDE agents can inspect schemas, validate YAML, compute plans, check live drift, import brownfield configs, and — when explicitly opted in — run the full **GitOps PR & deploy workflow** without ever sending raw CLI to a firewall.

- **Default mode (7 core tools):** read-only inspection, validation, planning, drift verification, brownfield import, plus plan-gated `carve_apply`.
- **Opt-in GitOps mode (12 tools total):** set `CARVE_GITOPS_REPO` (and deploy-server SSH variables) to register 5 additional GitOps tools that stage allowlisted YAML edits, open pull requests, poll CI checks, and trigger deployments on your dedicated deploy server over forced-command SSH.

#### At a Glance: Hosts, Users, Credentials & Tools

**Hosts and roles**

| Role / Host | What it does | Credentials it holds | What it does NOT hold |
|---|---|---|---|
| **Config Git repo** (`<org>/<config-repo>`) | Source of truth for YAML desired state; enforces branch protection and PR checks on `main` | GitHub branch protection rules and deploy keys | No firewall passwords |
| **CI runner** (`carve-ci`) | Runs offline `carve validate` on every pull request | Runner registration token only | **Zero** firewall secrets, **zero** SSH keys to devices |
| **MCP server** (`carve-mcp`) | Serves MCP over `stdio` or HTTP/SSE; validates, plans, opens PRs, polls CI, and triggers the deploy server | Scoped GitHub PAT (`/etc/carve/github.env`), Git SSH key for PR branches, forced-command SSH key to deploy server, and optional **read-only** firewall credentials | No firewall write credentials (when using a read-only firewall user), no interactive shell on the deploy server |
| **Deploy server** (`deploy.example.internal`) | Pulls merged `main`, runs `validate -> plan -> snapshot -> apply -> verify`, saves `startup-config` | Read-only Git deploy key, firewall admin credentials (`/etc/carve/secrets.env`, mode `0600`) | No GitHub PAT, no write access to Git |
| **Target firewalls** (`fw-staging-01`, `fw-prod-01`) | Run live Cisco ASA configuration reconciled by CARVE | Local/AAA admin user (for deploy server) and optional read-only user (for MCP) | Never receive free-form AI CLI |

**Users, keys and tokens**

| Credential / Key | Location | Scope |
|---|---|---|
| Git deploy key (read-only) | Deploy server (`~/.ssh/config_repo_ro_ed25519`) | `git fetch` / `git pull` from `<org>/<config-repo>` only |
| Git deploy key (read-write) | MCP server (`~/.ssh/config_repo_rw_ed25519`) | Push PR branches (`mcp/*`); cannot bypass branch protection on `main` |
| Fine-grained GitHub PAT (`CARVE_GITHUB_TOKEN`) | MCP server (`/etc/carve/github.env`, mode `0600`) | Open PRs, read PR/Actions status, merge approved PRs on the single config repo |
| Forced-command SSH RPC keypair | Private key on MCP server; public key in deploy server `~carve/.ssh/authorized_keys` | Restricted to `command="/usr/local/bin/carve-deploy-rpc"` with no PTY or forwarding |
| Pinned `known_hosts` | MCP server (`CARVE_DEPLOY_KNOWN_HOSTS`) | Strict host-key verification (`StrictHostKeyChecking=yes`) for the deploy server |
| Firewall secrets (`CARVE_SECRET_*`) | Deploy server (`/etc/carve/secrets.env`, mode `0600`) | Admin credentials used only by the deploy server |

**All 12 MCP tools (7 core + 5 opt-in GitOps)**

| Group | Tool | Access | Purpose |
|---|---|---|---|
| Core | `carve_sections(platform="cisco_asa", tier=None)` | Read-only | List registered CARVE sections, tiers, and DAG dependencies |
| Core | `carve_schema(section=None, platform="cisco_asa")` | Read-only | Export Draft 2020-12 JSON Schema for one or all sections |
| Core | `carve_validate(env=None, host=None, sections=None)` | Read-only | Offline YAML schema and cross-reference validation |
| Core | `carve_plan(env=None, host=None, sections=None)` | Read-only | Compute exact CLI diff, risk flags, and deterministic `plan_hash` (returns JSON; does not write a file) |
| Core | `carve_verify(env=None, host=None, sections=None)` | Read-only | Read-only drift check against live device state |
| Core | `carve_import(out_dir="imported", env=None, host=None, sections=None, split=False)` | Read-only | Brownfield export of live device config to YAML |
| Core | `carve_apply(plan_file, host=None, approved=False, dry_run=True, snapshot=True, write_memory=True)` | Plan-gated | Applies an existing `plan_file` on the MCP host (verified against `plan_hash`; requires `dry_run=False` and `approved=True`) |
| GitOps | `carve_propose_change(host, changes, summary, branch=None, env=None, run_plan=True)` | Local staging | Stages allowlisted YAML edits (`config/**/*.yaml`), validates, optionally runs live plan, and saves pinned `proposal_hash` + `plan_hash` in `CARVE_GITOPS_STATE_DIR` |
| GitOps | `carve_open_pr(proposal_id, proposal_hash, approved=False)` | Approval-gated | Verifies `proposal_hash`, commits allowlisted files to `mcp/...`, pushes, and opens a GitHub PR (requires `approved=True`) |
| GitOps | `carve_pr_status(pr_number)` | Read-only | Returns PR mergeability, `head_sha`, and CI check status (falls back to GitHub Actions runs if `check-runs` returns HTTP `403`) |
| GitOps | `carve_deploy(host, commit_sha, dry_run=True, approved=False)` | Approval-gated | Triggers an allowlisted host deploy on the deploy server over forced-command SSH (`dry_run=False` requires `approved=True`) |
| GitOps | `carve_merge_and_deploy(pr_number, host, expected_head_sha, dry_run=True, approved=False, merge_method=None)` | Approval-gated | Verifies `expected_head_sha` and passing CI; `dry_run=True` previews only; `dry_run=False, approved=True` merges and triggers deploy for the merge commit |

#### End-to-End GitOps MCP Flow

```text
AI Assistant / Operator
   │
   │ 1. carve_schema / carve_validate / carve_verify (read-only)
   │ 2. carve_propose_change(host, changes, summary)
   │      -> stages allowlisted YAML in CARVE_GITOPS_STATE_DIR (0600)
   │      -> validates offline + computes live plan_hash & proposal_hash
   ▼
Human reviews diff, risk flags, and hashes
   │
   │ 3. carve_open_pr(proposal_id, proposal_hash, approved=True)
   │      -> pushes branch mcp/... and opens GitHub PR
   ▼
GitHub PR + CI Runner (carve validate, zero secrets)
   │
   │ 4. carve_pr_status(pr_number) -> polls until checks_status == "success"
   │ 5. carve_merge_and_deploy(..., dry_run=True) -> preview only
   ▼
Human approves merge + deploy
   │
   │ 6. carve_merge_and_deploy(..., dry_run=False, approved=True)
   │      -> verifies expected_head_sha & green CI, merges PR
   │      -> triggers Deploy Server via forced-command SSH (JSON over stdin)
   ▼
Deploy Server (carve-deploy-rpc)
   │      -> git fetch, checkout exact commit_sha, validate, plan
   │      -> snapshot to disk0:, apply CLI, write memory, verify 0 drift
   ▼
Target Cisco ASA (in sync with Git main)
```

> **Core requirements vs. optional local-lab plumbing.** A production GitOps MCP deployment only needs **four core pieces**: (1) `carve-mcp` configured with a scoped GitHub PAT and PR-branch SSH key, (2) forced-command `carve-deploy-rpc` on the dedicated deploy server, (3) an optional read-only firewall user for `carve-mcp`, and (4) GitHub branch protection plus a CI runner on `main`. Localhost port forwarders or VM NAT relays are only needed in local single-host virtualization labs where VMs cannot route directly to firewall management IPs.

#### Installation & `mcp` compatibility note

Install CARVE with the optional `mcp` extra. Note that `carve.mcp.server` uses `mcp.server.fastmcp.FastMCP`; because `mcp` `2.x` renamed `FastMCP` to `MCPServer`, pin `mcp>=1.0.0,<2` until CARVE updates its MCP SDK target:

```bash
python3 -m venv /opt/carve/venv
/opt/carve/venv/bin/pip install --upgrade pip
/opt/carve/venv/bin/pip install "carve[mcp]" "mcp>=1.0.0,<2"
```

#### Option 1 — `stdio` transport (local workstation or SSH)

For local editors and desktop MCP clients (or over SSH to a deploy host), `stdio` requires no open listening port:

```bash
source /etc/carve/secrets.env
/opt/carve/venv/bin/carve mcp --config-dir /opt/carve-config --transport stdio
```

Example MCP client configuration (`mcp.json`):

```json
{
  "mcpServers": {
    "carve": {
      "command": "/opt/carve/venv/bin/carve",
      "args": ["mcp", "--config-dir", "/opt/carve-config", "--transport", "stdio"],
      "env": {
        "CARVE_SECRET_FW_STG_01_PASSWORD": "<STAGING_PASSWORD>",
        "CARVE_SECRET_FW_STG_01_ENABLE": "<STAGING_ENABLE>"
      }
    }
  }
}
```

#### Option 2 — HTTP/SSE transport as a `systemd` service

When running MCP on a dedicated `carve-mcp` host or VM, bind the SSE listener to localhost (or behind an SSH tunnel / authenticated reverse proxy) and load credentials from root-owned or service-owned `0600` environment files.

The CLI supports `carve mcp --config-dir /opt/carve-config --transport sse` directly (defaulting to `127.0.0.1:8000`). To bind a custom host/port and automatically enable the 5 opt-in GitOps tools whenever `CARVE_GITOPS_REPO` is set, use a thin launcher script `/opt/carve/run_mcp_sse.py`:

```python
#!/usr/bin/env python3
import os
from carve.mcp import GitOpsConfig, create_mcp_server

config_dir = os.environ.get("CARVE_CONFIG_DIR", "/opt/carve-config")
host = os.environ.get("CARVE_MCP_HOST", "127.0.0.1")
port = int(os.environ.get("CARVE_MCP_PORT", "8080"))

gitops = GitOpsConfig.from_env(config_dir)
server = create_mcp_server(config_dir=config_dir, gitops=gitops)
server.settings.host = host
server.settings.port = port
server.run(transport="sse")
```

Run it under `systemd` (`/etc/systemd/system/carve-mcp.service`):

```ini
[Unit]
Description=CARVE MCP SSE Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=carve
Group=carve
WorkingDirectory=/opt/carve-config
Environment=CARVE_CONFIG_DIR=/opt/carve-config
Environment=CARVE_MCP_HOST=127.0.0.1
Environment=CARVE_MCP_PORT=8080
EnvironmentFile=/etc/carve/secrets.env
ExecStart=/opt/carve/venv/bin/python3 /opt/carve/run_mcp_sse.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Enable and verify the endpoint:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now carve-mcp.service
curl -sS -I --max-time 2 http://127.0.0.1:8080/sse
```

Example SSE client entry:

```json
{
  "mcpServers": {
    "carve": {
      "url": "http://127.0.0.1:8080/sse"
    }
  }
}
```

#### Enabling the Opt-In GitOps MCP Tools

The 5 GitOps tools stay disabled until `CARVE_GITOPS_REPO` is set. `GitOpsConfig.from_env(config_dir)` reads the following environment variables:

| Environment variable | Required | Default | Purpose |
|---|---|---|---|
| `CARVE_GITOPS_REPO` | Yes (enables GitOps) | *(unset)* | Target GitHub repository in `owner/repo` format |
| `CARVE_GITOPS_REPO_DIR` | No | `config_dir` | Local Git clone of the config repository on the MCP server |
| `CARVE_GITOPS_BASE_BRANCH` | No | `main` | Base branch for PRs and staging archives |
| `CARVE_GITOPS_ALLOWED_HOSTS` | Yes (for deploy) | *(empty)* | Comma-separated host allowlist for `carve_deploy` and `carve_merge_and_deploy` |
| `CARVE_GITOPS_ALLOWED_GLOBS` | No | `config/**/*.yaml,config/**/*.yml` | Allowlisted repo-relative path globs that `carve_propose_change` may edit |
| `CARVE_GITOPS_STATE_DIR` | No | `<tmpdir>/carve-mcp-state` | Directory (`0700`) storing staged proposals and plan hashes (`0600` JSON) |
| `CARVE_GITOPS_AUTO_FETCH` | No | `true` | Fetch `origin/<base_branch>` before staging proposals |
| `CARVE_GITOPS_BRANCH_PREFIX` | No | `mcp/` | Prefix for auto-generated PR branch names |
| `CARVE_GITOPS_MERGE_METHOD` | No | `squash` | Default GitHub merge method (`merge`, `squash`, or `rebase`) |
| `CARVE_GITOPS_AUTHOR_NAME` | No | `CARVE MCP` | Git commit author name for PR commits |
| `CARVE_GITOPS_AUTHOR_EMAIL` | No | `carve-mcp@localhost` | Git commit author email for PR commits |
| `CARVE_GITHUB_TOKEN` | Yes (for PR/merge) | *(unset)* | Scoped GitHub PAT (stored in `/etc/carve/github.env`, mode `0600`) |
| `CARVE_GITHUB_TOKEN_ENV` | No | `CARVE_GITHUB_TOKEN` | Override the env var name holding the GitHub token |
| `CARVE_GITHUB_API_URL` | No | `https://api.github.com` | GitHub REST API base URL (override for GitHub Enterprise Server) |
| `CARVE_DEPLOY_SSH` | Yes (for deploy) | *(unset)* | SSH target for the deploy server, e.g. `carve@deploy.example.internal` |
| `CARVE_DEPLOY_SSH_PORT` | No | `22` | SSH port on the deploy server |
| `CARVE_DEPLOY_SSH_KEY` | Recommended | *(SSH default)* | Path to the dedicated forced-command SSH private key |
| `CARVE_DEPLOY_KNOWN_HOSTS` | Recommended | *(SSH default)* | Path to a pinned `known_hosts` file (verified with `StrictHostKeyChecking=yes`) |

**Step 1 — Create a scoped fine-grained GitHub PAT (click-by-click)**

1. In GitHub, open **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**.
2. Set a short expiration (for example 90 days) and select **Resource owner** for your config repository.
3. Under **Repository access**, choose **Only select repositories** and select `<org>/<config-repo>`.
4. Under **Repository permissions**, grant only:
   - **Contents:** `Read and write` (push PR branches and merge)
   - **Pull requests:** `Read and write` (open, inspect, and merge PRs)
   - **Actions:** `Read-only` (read workflow runs for CI status)
   - **Commit statuses:** `Read-only` (read legacy commit statuses if used)
   - **Metadata:** `Read-only` (selected automatically)
5. Click **Generate token** and copy it once.

> **Why no `Checks` permission is needed:** GitHub's fine-grained PAT UI does not offer a repository `Checks` permission, so `GET /repos/<owner>/<repo>/commits/<sha>/check-runs` returns HTTP `403` for fine-grained PATs. CARVE handles this automatically: on HTTP `403`, `carve_pr_status` and `carve_merge_and_deploy` fall back to `GET /repos/<owner>/<repo>/actions/runs?head_sha=<sha>&per_page=100`, deduplicate reruns by keeping the latest `(id, run_attempt)` per workflow, and report `"source": "actions_run"`.

**Step 2 — Save the token safely on the MCP server (never echo or paste in chat)**

```bash
sudo mkdir -p /etc/carve
sudo install -o carve -g carve -m 0600 /dev/null /etc/carve/github.env
read -rs -p "Paste GitHub PAT: " PAT && echo
printf 'CARVE_GITHUB_TOKEN=%s\n' "$PAT" | sudo tee /etc/carve/github.env >/dev/null
unset PAT
sudo chown carve:carve /etc/carve/github.env && sudo chmod 0600 /etc/carve/github.env
```

**Step 3 — Add a `systemd` drop-in on the MCP server**

```bash
sudo install -d -o carve -g carve -m 0700 /var/lib/carve-mcp
sudo mkdir -p /etc/systemd/system/carve-mcp.service.d
sudo tee /etc/systemd/system/carve-mcp.service.d/20-gitops.conf >/dev/null <<'EOF'
[Service]
Environment=CARVE_GITOPS_REPO=<org>/<config-repo>
Environment=CARVE_GITOPS_REPO_DIR=/opt/carve-config
Environment=CARVE_GITOPS_BASE_BRANCH=main
Environment=CARVE_GITOPS_ALLOWED_HOSTS=fw-staging-01,fw-prod-01
Environment=CARVE_GITOPS_STATE_DIR=/var/lib/carve-mcp
Environment=CARVE_DEPLOY_SSH=carve@deploy.example.internal
Environment=CARVE_DEPLOY_SSH_PORT=22
Environment=CARVE_DEPLOY_SSH_KEY=/home/carve/.ssh/carve_deploy_rpc_ed25519
Environment=CARVE_DEPLOY_KNOWN_HOSTS=/home/carve/.ssh/carve_deploy_known_hosts
EnvironmentFile=-/etc/carve/github.env
EOF
sudo systemctl daemon-reload
sudo systemctl restart carve-mcp.service
```

#### Deploy Server Forced-Command RPC Contract (`carve-deploy-rpc`)

`carve_deploy` and `carve_merge_and_deploy` never run arbitrary shell commands on the deploy server. `ForcedCommandSshDeployTrigger` invokes `ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes ...` with **no remote command arguments** and sends a single JSON line on `stdin`:

```json
{"host": "fw-staging-01", "commit_sha": "0123456789abcdef0123456789abcdef01234567", "mode": "dry-run"}
```

On the deploy server, pin the MCP server's public key in `~carve/.ssh/authorized_keys` with a forced command and all forwarding disabled:

```text
command="/usr/local/bin/carve-deploy-rpc",no-agent-forwarding,no-port-forwarding,no-pty,no-X11-forwarding,no-user-rc ssh-ed25519 AAAA... carve-mcp-deploy-rpc
```

Your `/usr/local/bin/carve-deploy-rpc` script (owned by `root:root`, mode `0755`) should:

1. Acquire an exclusive lock (for example `flock` on `/tmp/carve-deploy-rpc.lock`) so concurrent deploys cannot overlap.
2. Parse and validate `host` (against a server-side allowlist), `commit_sha` (40-hex commit on `origin/main`), and `mode` (`"dry-run"` or `"deploy"`).
3. Load firewall credentials from `/etc/carve/secrets.env` (`0600`), fetch `origin`, verify `commit_sha` is an ancestor of `origin/main`, and fast-forward or archive that exact commit.
4. Run CARVE `validate`, `plan`, and (when `mode == "deploy"`) `apply` with snapshot + `write memory` + `verify`, then print a single JSON object to `stdout`.

> **Important `Plan` JSON structure note for RPC wrappers:** `Plan.model_dump(mode="json")` does **not** contain top-level `cli_commands` or `has_changes` keys. Collect planned CLI commands from the nested sections list and check `not plan.is_empty`:
>
> ```python
> cli_commands = [
>     cmd
>     for sec in plan_dict.get("sections", [])
>     for ch in sec.get("changes", [])
>     for cmd in ch.get("commands", [])
> ]
> has_changes = not plan.is_empty
> ```
>
> Also gate both the JSON `"ok"` field and the process exit code on **both** apply success and post-apply verification: `ok = all(r.success for r in apply_results) and all(v.in_sync for v in verify_results)`.

#### Connecting AI assistants over SSE (including Grok Bot)

Any MCP client that supports HTTP/SSE can connect to CARVE's SSE endpoint at `http://127.0.0.1:8080/sse` (same machine) or `http://<mcp-host>:8080/sse` through an SSH tunnel or authenticated proxy. Keep the endpoint off untrusted networks (see the network exposure note below).

**Grok Bot:** add a custom connector, give it a name (for example `carve`) and the SSE URL `http://127.0.0.1:8080/sse`, and choose **This computer** as the execution target when the endpoint is `127.0.0.1` on your workstation. Custom connectors are account-wide, so the connector is available to all of your Grok Bot agents. Optionally, create a dedicated operator agent for a least-distraction workflow: it starts with the read-only tools, drafts schema-valid YAML for review, and never calls mutating tools (`carve_open_pr`, `carve_deploy`, `carve_merge_and_deploy`, or `carve_apply`) without explicit human confirmation of the exact host, diff, and hash.

> **Refreshing the tool cache:** After enabling the 5 opt-in GitOps tools on `carve-mcp`, refresh or restart your MCP client connector so its cached tool list updates from 7 tools to all 12 tools.

**Operational notes & caveats:**

- **Plan files and `carve_apply`:** `carve_plan` returns the plan as JSON directly (no `out_file` parameter). `carve_apply` requires an explicit `plan_file` on the MCP host whose `plan_hash` still matches the live device, plus `dry_run=False` and `approved=True`. In GitOps mode, prefer `carve_propose_change` → `carve_open_pr` → `carve_merge_and_deploy` so every live change goes through Git and the dedicated deploy server.
- **YAML formatting diffs:** `carve_propose_change` writes modified YAML files with `yaml.safe_dump`, which may normalize quotes or indentation across the edited file. The resulting YAML is schema-valid and deploys cleanly, though PR diffs can include formatting lines alongside the semantic edit.
- **Optional read-only firewall user:** For strict least privilege, configure `carve-mcp` with a read-only firewall account (enough for `show running-config`) so only the deploy server holds privilege-15 write credentials. On Cisco ASA 9.20+, note that lower-privilege local users require explicit `privilege show level <N> mode exec command ...` entries and may trigger a forced first-login password change under local password policies — test the account interactively before wiring it into `carve-mcp`.
- **Keep MCP config in sync with Git:** Point `CARVE_CONFIG_DIR` (and `CARVE_GITOPS_REPO_DIR`) at a Git checkout of your configuration repository so validation, plans, and drift checks reflect merged pull requests rather than a stale static copy.
- **Network exposure note:** CARVE's SSE transport does not implement its own authentication layer. Never bind it to a public or untrusted network interface; keep it bound to `127.0.0.1` or behind an authenticated reverse proxy / SSH tunnel.

---

## 8. Multi-Platform Local Lab Setup Guide

Section 6 covers spinning up a single ASAv quickly on macOS with UTM. To practice the complete **Model B** workflow end to end — two firewalls (`staging` and `prod`), a dedicated deployment server, an isolated CI runner with zero secrets, and an MCP server — you can run a self-contained **5-VM local lab** on **macOS**, **Linux**, or **Windows**.

> **Image licensing & sanitization reminder:** Cisco ASAv disk images (`asav-*.qcow2`) are proprietary and must be obtained legally from Cisco (via **Cisco Modeling Labs Personal** or **Cisco Software Download** with an active entitlement — see Section 6.1). Ubuntu 24.04 LTS cloud images (`noble-server-cloudimg-amd64.img` and `noble-server-cloudimg-arm64.img`) are freely available from [Ubuntu Cloud Images](https://cloud-images.ubuntu.com/noble/current/). Always use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918 lab addresses and placeholder credentials (`<LAB_PASSWORD>`) in shared configs.

### 8.1 Reference 5-VM Lab Architecture, Sizing & Ports

```text
                        ┌──────────────────────────────────────────────┐
                        │        Host Workstation (127.0.0.1)          │
                        │   SSH: :2221,:2222 (ASAv)  :2231-:2233 (VM)  │
                        │   MCP SSE: http://127.0.0.1:8080/sse         │
                        └──────┬───────────────┬───────────────┬───────┘
                               │               │               │
           ┌───────────────────┘               │               └───────────────────┐
           ▼                                   ▼                                   ▼
  ┌──────────────────┐               ┌──────────────────┐               ┌──────────────────┐
  │   carve-deploy   │               │     carve-ci     │               │    carve-mcp     │
  │ Ubuntu 24.04 LTS │               │ Ubuntu 24.04 LTS │               │ Ubuntu 24.04 LTS │
  │ :2231 -> 22      │               │ :2232 -> 22      │               │ :2233 -> 22      │
  │ /etc/carve/      │               │ Runner agent     │               │ :8080 -> 8080    │
  │   secrets.env    │               │ ZERO secrets     │               │ carve-mcp.service│
  └────────┬─────────┘               │ Outbound HTTPS   │               └────────┬─────────┘
           │                         └──────────────────┘                        │
           │   via host loopback 10.0.2.2:2221 / 10.0.2.2:2222                   │
           └──────────────────────────┬──────────────────┬───────────────────────┘
                                      ▼                  ▼
                            ┌──────────────────┐ ┌──────────────────┐
                            │   asav-staging   │ │    asav-prod     │
                            │  Cisco ASAv x64  │ │  Cisco ASAv x64  │
                            │   :2221 -> 22    │ │   :2222 -> 22    │
                            │  Day-0 seed ISO  │ │  Day-0 seed ISO  │
                            └──────────────────┘ └──────────────────┘
```

| VM | OS / Base Image | Sizing (vCPU / RAM / Disk) | Host Port Forwards | Role & Secrets |
|---|---|---|---|---|
| `asav-staging` | Cisco ASAv (`x86_64`, `qcow2`) | 1 vCPU / 2048 MB / CoW overlay | `127.0.0.1:2221 → 22`, serial `:5001` | Staging firewall bootstrapped via Day-0 ISO |
| `asav-prod` | Cisco ASAv (`x86_64`, `qcow2`) | 1 vCPU / 2048 MB / CoW overlay | `127.0.0.1:2222 → 22`, serial `:5002` | Production firewall (can be stopped when RAM is tight) |
| `carve-deploy` | Ubuntu 24.04 LTS Cloud Image | 1 vCPU / 1024 MB / 10 GB CoW | `127.0.0.1:2231 → 22`, serial `:5011` | Dedicated deploy host; holds `/etc/carve/secrets.env` (`0600`) |
| `carve-ci` | Ubuntu 24.04 LTS Cloud Image | 2 vCPU / 1536 MB / 10 GB CoW | `127.0.0.1:2232 → 22`, serial `:5012` | Offline CI runner (2048 MB+ if using Jenkins); **zero secrets** |
| `carve-mcp` | Ubuntu 24.04 LTS Cloud Image | 1 vCPU / 1024 MB / 8 GB CoW | `127.0.0.1:2233 → 22`, `127.0.0.1:8080 → 8080` | MCP SSE server (`carve-mcp.service`); holds `/etc/carve/secrets.env` |

**Two key bootstrap concepts shared across all platforms:**

1. **ASAv Day-0 ISO (`day0-config`):** Attaching a small ISO9660 volume containing a single `day0-config` file lets ASAv auto-configure `Management0/0`, SSH, local credentials, and `enable` password on first boot without manual console typing.
2. **Linux `NoCloud` cloud-init ISO (`cidata`):** Ubuntu cloud images read `user-data` and `meta-data` from an attached ISO labeled `cidata`, creating the `carve` user, injecting your lab SSH key, and installing Python and Git automatically on first boot.
3. **QEMU user-mode (`SLIRP`) networking:** Each VM runs unprivileged behind QEMU's built-in NAT (`10.0.2.0/24`). From inside any guest VM, `10.0.2.2` reaches the host's loopback interface — so `carve-deploy` and `carve-mcp` reach `asav-staging` at `10.0.2.2:2221` and `asav-prod` at `10.0.2.2:2222` without requiring root privileges, bridges, or TUN/TAP setup.

### 8.2 Shared Cloud-Init & Overlay Templates

Create a dedicated lab SSH key (never reuse your personal SSH key inside lab VMs) and thin copy-on-write overlays so all three Linux VMs share one read-only base image:

```bash
mkdir -p lab/{images,overlays,seed,ssh}
ssh-keygen -t ed25519 -C "carve-lab" -f lab/ssh/carve_lab_ed25519 -N ""
chmod 600 lab/ssh/carve_lab_ed25519

# Create thin copy-on-write overlays backed by the read-only base image
qemu-img create -f qcow2 -F qcow2 -b ../images/noble-server-cloudimg-amd64.img lab/overlays/carve-deploy.qcow2 10G
qemu-img create -f qcow2 -F qcow2 -b ../images/noble-server-cloudimg-amd64.img lab/overlays/carve-ci.qcow2 10G
qemu-img create -f qcow2 -F qcow2 -b ../images/noble-server-cloudimg-amd64.img lab/overlays/carve-mcp.qcow2 8G
```

Example `NoCloud` `meta-data` and `user-data` (repeat per VM with `carve-deploy`, `carve-ci`, `carve-mcp`):

```yaml
# lab/seed/carve-deploy/meta-data
instance-id: carve-deploy-01
local-hostname: carve-deploy
```

```yaml
# lab/seed/carve-deploy/user-data
#cloud-config
hostname: carve-deploy
manage_etc_hosts: true
users:
  - name: carve
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ssh-ed25519 AAAA...<YOUR_LAB_PUBLIC_KEY>... carve-lab
package_update: true
packages:
  - git
  - python3
  - python3-venv
  - python3-pip
  - curl
  - openssh-server
```

### 8.3 macOS (Apple Silicon & Intel)

1. **Install QEMU via Homebrew:**

```bash
brew install qemu
```

2. **Choose the right Ubuntu 24.04 cloud image for your Mac:**
   - **Apple Silicon (M1–M4):** download `noble-server-cloudimg-arm64.img` so all three Linux VMs run at native speed using Apple's Hypervisor Framework (`-accel hvf`). ASAv (`x86_64`) runs under `qemu-system-x86_64` TCG emulation.
   - **Intel Mac:** download `noble-server-cloudimg-amd64.img` and use `qemu-system-x86_64 -accel hvf -cpu host` for both Linux VMs and ASAv.

3. **Build the `cidata` cloud-init ISO using `hdiutil`:**

```bash
hdiutil makehybrid -o lab/seed/carve-deploy.iso \
  -joliet -iso -default-volume-name cidata \
  lab/seed/carve-deploy/
```

> **Important macOS note:** Do **not** pass `-hfs` to `hdiutil makehybrid`. Adding HFS+ hybrid metadata can prevent Linux `cloud-init` from recognizing the `cidata` ISO9660/Joliet filesystem on boot.

4. **Prepare UEFI NVRAM and launch a Linux VM on Apple Silicon:**

```bash
QEMU_SHARE="$(brew --prefix qemu)/share/qemu"
cp "$QEMU_SHARE/edk2-arm-vars.fd" lab/overlays/carve-deploy-vars.fd

qemu-system-aarch64 \
  -name carve-deploy \
  -machine virt,highmem=on -accel hvf -cpu host \
  -smp 1 -m 1024 \
  -drive if=pflash,format=raw,readonly=on,file="$QEMU_SHARE/edk2-aarch64-code.fd" \
  -drive if=pflash,format=raw,file=lab/overlays/carve-deploy-vars.fd \
  -drive if=virtio,format=qcow2,file=lab/overlays/carve-deploy.qcow2 \
  -drive if=virtio,format=raw,readonly=on,media=cdrom,file=lab/seed/carve-deploy.iso \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2231-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic -serial telnet:127.0.0.1:5011,server=on,wait=off
```

*(On `carve-mcp`, add `,hostfwd=tcp:127.0.0.1:8080-:8080` to `-netdev user` so the host can reach the SSE endpoint at `http://127.0.0.1:8080/sse`.)*

### 8.4 Linux (x86_64 & ARM64 Hosts)

Linux hosts with hardware virtualization (`/dev/kvm`) run both ASAv (on `x86_64`) and Ubuntu cloud images at near-native speed.

1. **Install QEMU, cloud-init ISO tools, and UEFI firmware** (Debian/Ubuntu example; adjust package names for Fedora/RHEL):

```bash
# x86_64 Linux host
sudo apt-get update
sudo apt-get install -y qemu-system-x86 qemu-utils cloud-image-utils xorriso ovmf

# ARM64 Linux host (native Linux VMs + emulated x86_64 ASAv)
# sudo apt-get install -y qemu-system-arm qemu-system-x86 qemu-utils cloud-image-utils xorriso qemu-efi-aarch64

# Ensure your user can access /dev/kvm
sudo usermod -aG kvm "$USER"
newgrp kvm
```

2. **Build the `cidata` seed ISO** with `cloud-localds` (or `xorriso`):

```bash
cloud-localds lab/seed/carve-deploy.iso \
  lab/seed/carve-deploy/user-data \
  lab/seed/carve-deploy/meta-data

# Equivalent with xorriso (also works for ASAv Day-0 ISOs):
# xorriso -as mkisofs -output lab/seed/carve-deploy.iso -volid cidata -joliet -rock \
#   lab/seed/carve-deploy/user-data lab/seed/carve-deploy/meta-data
```

3. **Launch a Linux VM with KVM** (`x86_64` host example — `amd64` Ubuntu cloud images boot directly via SeaBIOS without needing UEFI pflash; on ARM64 hosts use `qemu-system-aarch64 -machine virt -accel kvm -cpu host` with `/usr/share/AAVMF/AAVMF_CODE.fd` or `/usr/share/qemu-efi-aarch64/QEMU_EFI.fd`):

```bash
qemu-system-x86_64 \
  -name carve-deploy \
  -machine q35 -accel kvm -cpu host \
  -smp 1 -m 1024 \
  -drive if=virtio,format=qcow2,file=lab/overlays/carve-deploy.qcow2 \
  -drive if=virtio,format=raw,readonly=on,media=cdrom,file=lab/seed/carve-deploy.iso \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2231-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic -serial telnet:127.0.0.1:5011,server=on,wait=off
```

4. **Networking choice:** User-mode networking (`10.0.2.2` loopback) requires zero root privileges and works identically across all platforms. If you need multi-interface firewall topologies (inside/outside/DMZ), attach VMs to a `libvirt` virtual network or Linux bridge instead.

### 8.5 Windows (Windows 10 & 11)

Windows users have two practical paths depending on whether you prefer a scriptable QEMU workflow or a native Windows hypervisor GUI.

#### Option 1 — WSL2 with Ubuntu + QEMU (Recommended)

Running QEMU inside **WSL2** lets you reuse the exact Linux `cloud-localds` and QEMU commands from Section 8.4 without manual disk conversions:

1. **Install WSL2 and Ubuntu 24.04** from an elevated PowerShell prompt:

```bash
wsl --install -d Ubuntu-24.04
```

2. **Optional nested KVM (Windows 11 on supported `x86_64` CPUs):** Create or edit `%USERPROFILE%\.wslconfig` on Windows, then run `wsl --shutdown`:

```ini
[wsl2]
nestedVirtualization=true
memory=8GB
```

   Inside Ubuntu, verify `ls -l /dev/kvm`. If `/dev/kvm` is present, use `-accel kvm -cpu host` from Section 8.4; if your CPU/Windows edition does not expose nested KVM, simply omit `-accel kvm -cpu host` (QEMU falls back to TCG software emulation, which is still fine for lab SSH and config tests).

3. **Port forwarding:** WSL2 automatically forwards `127.0.0.1` listeners from Ubuntu to the Windows host, so `ssh -p 2231 carve@127.0.0.1` and `http://127.0.0.1:8080/sse` are reachable directly from Windows Terminal and Windows editors.

#### Option 2 — Native Hyper-V, VMware Workstation, or VirtualBox

If you prefer a native Windows hypervisor:

1. **Convert `qcow2` disk images** using `qemu-img` (via WSL2 or QEMU for Windows):

```bash
# For Hyper-V (.vhdx)
qemu-img convert -f qcow2 -O vhdx noble-server-cloudimg-amd64.img carve-deploy.vhdx
qemu-img convert -f qcow2 -O vhdx asav-9-20.qcow2 asav-staging.vhdx

# For VMware Workstation (.vmdk)
# qemu-img convert -f qcow2 -O vmdk noble-server-cloudimg-amd64.img carve-deploy.vmdk
```

2. **Create VMs:**
   - **Hyper-V:** Use **Generation 2** VMs for Ubuntu 24.04 (disable Secure Boot if booting unsigned kernels) and **Generation 1** VMs for Cisco ASAv (legacy BIOS/IDE boot).
   - **VMware Workstation / VirtualBox:** Import the converted disk and attach a serial port for ASAv console access.

3. **Create the `cidata` NoCloud seed ISO:** Build `seed.iso` inside WSL2 using `cloud-localds` or `xorriso` (Section 8.4), or on Windows with the Windows ADK `oscdimg` tool (`oscdimg -lcidata -j1 <seed_dir> seed.iso`), and attach it as the VM's virtual DVD drive.

4. **Networking:** Attach all five VMs to a Hyper-V **Default Switch** or an **Internal Switch** backed by Windows NAT (`New-NetNat`) — or a VMware/VirtualBox host-only/NAT network — so `carve-deploy` and `carve-mcp` can reach `asav-staging` and `asav-prod` directly on their management IPs.

### 8.6 Verifying the 5-VM Lab

Once all VMs are up and CARVE is installed on `carve-deploy`, `carve-ci`, and `carve-mcp`, run three quick checks from your host:

```bash
# 1. Dedicated deploy server: read-only drift check against asav-staging (via 10.0.2.2:2221)
ssh -i lab/ssh/carve_lab_ed25519 -p 2231 carve@127.0.0.1 \
  'source /etc/carve/secrets.env && /opt/carve/venv/bin/carve verify --config-dir /opt/carve-config --env staging'

# 2. Isolated CI runner: offline validation only (confirm no secrets file exists)
ssh -i lab/ssh/carve_lab_ed25519 -p 2232 carve@127.0.0.1 \
  'test ! -e /etc/carve/secrets.env && /opt/carve/venv/bin/carve validate --config-dir /opt/carve-config'

# 3. MCP server: verify SSE endpoint responds on localhost
curl -sS -I --max-time 2 http://127.0.0.1:8080/sse
```

---

## 9. Roadmap Beyond `v1.0.0`

- **Cisco IOS / IOS-XE platform module** (`platforms/cisco_ios/`) reusing the core, session layer, DAG and Tier-1 engine.
- **Expanded MCP server transports and authentication** (e.g., OAuth / mTLS) beyond `stdio` and local SSE, plus compatibility with `mcp` `2.x`.
- **More secret backends** and external inventory sources.
- **Additional ASA sections** beyond the MVP list (for example VPN load balancing, threat detection, dynamic routing).

---

## 10. License, Contributing and Disclaimer

- **License:** Apache-2.0 (see `LICENSE`).
- **Contributing:** guidelines will be published with `v1.0.0`. New Tier-1 sections should be added as specs; Tier-2 plugins must implement `SectionPlugin` and ship JSON Schemas and lab tests.
- **Disclaimer:** CARVE is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Cisco Systems, Inc. Cisco, ASA and IOS are trademarks of Cisco Systems, Inc. Always review `carve plan` output and keep snapshots before applying changes to production devices.
