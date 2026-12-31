# Cisco IOS / IOS-XE Status & Multi-Platform Architecture

CARVE is **multi-platform by design**. [Cisco ASA 9.16–9.22](cisco-asa-versions.md) is the first complete platform (`v1.0.0`, 65 sections), and the package structure already includes `carve/platforms/cisco_ios/` for the upcoming **Milestone 5: Cisco IOS / IOS-XE Pilot**.

## What Is Shared vs. Platform-Specific

| Layer | Location | Reused Across Platforms? |
|---|---|---|
| Core engine, layering, DAG, models, redaction | `carve/core/` | **Yes — 100% shared** |
| Tier-1 declarative spec engine | `carve/generic/` | **Yes — 100% shared** |
| Secret backends (`env`, `sops`, `vault`, `gpg`) | `carve/secrets/` | **Yes — 100% shared** |
| Netmiko transport & mock sessions | `carve/transport/` | **Yes — shared with platform drivers** |
| CLI & MCP server (12 tools) | `carve/cli.py`, `carve/mcp/` | **Yes — 100% shared** |
| Platform specs & Tier-2 plugins | `carve/platforms/<platform>/` | Platform-specific (`cisco_asa`, `cisco_ios`, ...) |

## Cisco IOS / IOS-XE Pilot Scope (Milestone 5)

The planned IOS / IOS-XE pilot adds a `cisco_ios` platform module registering:

- Core Tier-1 declarative specs (e.g., `ntp`, `logging`, `snmp`, `ssh`, `route`, `banner`, `aaa`)
- Initial Tier-2 plugins for ordered and stateful sections (e.g., `interface`, `vlan`, `access-list`)
- IOS/IOS-XE snapshot (`flash:` / `bootflash:`) and `write memory` / `copy running-config startup-config` verification

See [Roadmap & Milestones](../about/roadmap.md) and [Writing Tier-2 Plugins & Platforms](../developer/writing-plugins.md) if you want to contribute to the IOS / IOS-XE platform.
