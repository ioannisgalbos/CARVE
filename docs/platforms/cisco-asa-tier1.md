# Cisco ASA Tier-1 Declarative Specs

See [Cisco ASA Supported Versions](cisco-asa-versions.md) for tested and reviewed ASA releases.

CARVE's **Tier-1 generic engine** (`carve/generic/`) drives **36 Cisco ASA configuration sections** purely from declarative YAML spec files under `carve/platforms/cisco_asa/specs/`.

## 4.1 One engine, many specs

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

## 4.2 Spec modes

| Mode | Shape on the ASA | Examples |
|---|---|---|
| `flat_lines` | Independent global command lines, optionally repeated | `ntp server ...`, `ssh ...`, `logging ...`, `route ...`, `timeout ...` |
| `hierarchical_block` | A named parent line followed by indented sub-commands | `object network X`, `object-group ...`, `class-map ...`, `priority-queue ...`, `aaa-server ...`, `crypto ca certificate map ...` |

## Keyword Protection

A typo in a command keyword is dangerous: the engine would see the correct line on the device as "stale" and remove it, then fail to add the misspelled line. Tier-1 specs make this class of error impossible for users, because users write structured YAML, and the CLI keywords come only from the spec. Specs themselves are checked in CI against their meta-schema and against captured lab running-configs.

---

## Cisco ASA Tier-1 Sections (`v1.0.0`)

The following 35 sections are implemented as Tier-1 declarative YAML specs in `v1.0.0`:

- `aaa`
- `aaa-server`
- `clock`
- `dhcpd`
- `dhcprelay`
- `fragment`
- `hostname`
- `icmp`
- `mtu`
- `sysopt`
- `threat-detection`
- `cert-map`
- `class-map`
- `dns`
- `http`
- `ip-local-pool`
- `ldap`
- `logging`
- `ntp`
- `object-group-icmp-type`
- `object-group-network`
- `object-group-protocol`
- `object-group-service`
- `object-network`
- `object-service`
- `policy-map`
- `route`
- `same-security-traffic`
- `prefix-list`
- `route-map`
- `service-policy`
- `snmp`
- `ssh`
- `ssl`
- `timeout`

Run `carve sections` for the live list with exact DAG dependencies, or `carve schema <section>` to inspect the generated Draft 2020-12 JSON Schema for any section.

## Full `v1.0.0` MVP Section Matrix

## 5.2 `v1.0.0` MVP section list

| Tier | Section | Mode / handling | Key dependencies | Notes |
|---|---|---|---|---|
| **Tier 1** | `hostname` | flat_lines | – | Device `hostname` and `domain-name` |
| **Tier 1** | `clock` | flat_lines | – | `clock timezone` and `clock summer-time` |
| **Tier 1** | `icmp` | flat_lines | interface | Management-plane ICMP permit/deny rules and unreachable rate-limit |
| **Tier 1** | `mtu` | flat_lines | interface | Per-interface MTU settings |
| **Tier 1** | `dhcpd` | flat_lines | interface | Built-in DHCP server pools, DNS/domain/lease options and interface enable |
| **Tier 1** | `dhcprelay` | flat_lines | interface | DHCP relay servers, enabled interfaces, setroute and timeout |
| **Tier 1** | `threat-detection` | flat_lines | – | Basic threat detection, statistics, scanning-threat and TCP intercept |
| **Tier 1** | `aaa` | flat_lines | aaa-server | Management AAA authentication/authorization/accounting; raises `MGMT_ACCESS` risk |
| **Tier 1** | `sysopt` | flat_lines | interface | VPN ACL bypass (`permit-vpn`), TCP MSS clamping and `noproxyarp` |
| **Tier 1** | `fragment` | flat_lines | interface | Per-interface IP fragment size, chain and timeout limits |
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
| **Tier 1** | `prefix-list` | flat_lines | – | IPv4 prefix lists with sequence numbers and optional `ge`/`le` bounds |
| **Tier 1** | `route-map` | hierarchical_block | prefix-list, access-list | Route maps with `match`/`set` clauses for OSPF and BGP policy |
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
| **Tier 2** | `username` | Specialized | – | Local users and `enable password` (PBKDF2/encrypted hash drift prevention, secret masking, `MGMT_ACCESS` risk) |
| **Tier 2** | `banner` | Specialized | – | Multi-line `login`, `motd`, `exec`, and `asdm` banners (negate-then-replace updates) |

## Next Steps

- Learn how to author your own Tier-1 specs in [Writing Tier-1 Specs](../developer/writing-specs.md).
- See the 19 stateful/ordered sections in [Cisco ASA Tier-2 Plugins](cisco-asa-tier2.md).
