# CARVE Architecture

CARVE (**Cisco Automated Reconciliation and Verification Engine**) is a declarative, GitOps-native, AI-native Infrastructure-as-Code tool for Cisco network devices (Cisco ASA 9.16–9.22, see [supported versions](../platforms/cisco-asa-versions.md) in `v1.0.0`, with multi-platform support for Cisco IOS/IOS-XE).

## Core Design Principles

1. **Declarative desired state:** Configuration is defined in layered YAML files, never imperative CLI scripts.
2. **Read-only by default:** `validate`, `plan`, `verify`, `import`, `schema`, and `sections` never mutate a device.
3. **Three-tier plugin architecture:**
   - **Tier 0 (`carve/raw/`):** A generic raw-CLI base layer for configuration lines that have no dedicated spec or plugin. Covers 1 Cisco ASA section (`raw`).
   - **Tier 1 (`carve/generic/`):** A single spec-driven engine that turns declarative YAML specs into parsers, CLI renderers, diff engines, JSON Schemas, and brownfield exporters. Covers 35 Cisco ASA sections.
   - **Tier 2 (`carve/platforms/cisco_asa/plugins/`):** Specialized Python plugins for stateful, ordered, or file-backed sections (`interface`, `access-list`, `access-group`, `nat`, `group-policy`, `tunnel-group`, `dap`, `webvpn`, `crypto-pki`, `failover`, `boot-image`, `username`, `banner`, `crypto-ikev1`, `crypto-ikev2`, `crypto-ipsec`, `crypto-map`, `router-ospf`, `router-bgp`). Covers 19 Cisco ASA sections.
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

---

## Python Package Layout

## 2.1 The `carve` Python package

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

---

## Section Plugin Interface

## 3.1 Section plugin interface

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

---

## Two-Phase Dependency DAG

```mermaid
flowchart LR
    INT["interface"] --> OBJ["object-network / object-service"]
    OBJ --> GRP["object-group-*"]
    INT --> ACL["access-list"]
    GRP --> ACL
    ACL --> AG["access-group"]
    INT --> AG
    OBJ --> NAT["nat"]
    INT --> NAT
    INT --> RT["route"]
    INT --> NTP["ntp / ssh / snmp / logging"]
```

*Phase 1 (Additions/Updates) traverses left-to-right (dependencies first). Phase 2 (Removals) traverses right-to-left (dependants first).*

## 3.4 Two-phase dependency DAG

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
