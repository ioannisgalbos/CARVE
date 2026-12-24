# Cisco ASA Tier-2 Specialized Plugins

## 5.1 Why Tier 2 exists

Some ASA behaviour cannot be derived from CLI syntax alone:

- **Ordering matters:** firewall ACL entries (a `deny` must precede a later `permit`), `access-group` bindings, and manual NAT sections and sequence numbers.
- **Reference locks and multi-step flows:** objects, ACLs, group-policies and tunnel-groups cannot be removed while referenced.
- **State outside running-config:** DAP policies live in `disk0:/dap.xml` and are referenced from CLI.
- **Interactive or file-based operations:** crypto/PKI enrolment and certificate import, boot image changes.
- **High-impact operations:** interfaces, failover.

These sections get dedicated Tier-2 plugins that still implement the same `SectionPlugin` interface and export JSON Schemas.

## Built-In Safety Rails (11 Tier-2 Plugins)

| Plugin | Why Tier 2? | Key Safety Rails |
|---|---|---|
| `interface` | Physical/sub-interface state, `nameif`, `security-level`, IPv4/IPv6 | Protects `Management0/0` from accidental shutdown or deletion; warns on `security-level` or IP changes |
| `access-list` | Ordered rule tables where insertion position changes security semantics | Computes exact line-numbered additions/removals and preserves order |
| `access-group` | Binds ACLs to interfaces/directions | Enforces DAG dependency on `interface` and `access-list`; unbinds first during Phase 2 removals |
| `nat` | Manual/twice NAT and auto-NAT precedence rules | Tracks section order (before/after-auto) and references to network/service objects |
| `group-policy` | AnyConnect/VPN group policies with inherited attributes | Protects built-in `DfltGrpPolicy` from deletion |
| `tunnel-group` | VPN connection profiles & pre-shared keys | Protects built-in `DefaultWEBVPNGroup` and `DefaultRAGroup`; masks PSKs as `secret_ref` |
| `dap` | Dynamic Access Policies backed by `dap.xml` on `disk0:` | Manages out-of-band SCP upload and checksum verification |
| `webvpn` | AnyConnect packages, client profiles, and portal settings | Coordinates SCP file transfers and XML profiles |
| `crypto-pki` | Trustpoints, CA certificates, and enrollment settings | Guards against deleting active trustpoints referenced by SSL/VPN |
| `failover` | Active/Standby HA configuration | Defaults to **plan-only** guard so HA changes require explicit confirmation |
| `boot-image` | Boot system image selection | Emits `REQUIRES_RELOAD` risk flag and verifies image presence on flash |

## Next Steps

- Build a custom Tier-2 plugin in [Writing Tier-2 Plugins & Platforms](../developer/writing-plugins.md).
- Inspect section schemas dynamically via `carve schema <section>`.
