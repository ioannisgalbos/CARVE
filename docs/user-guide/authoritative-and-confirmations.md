# Authoritative Sections & Confirmations

CARVE manages Cisco ASA configuration sections with two safety tiers for removals:

1. **Authoritative sections** — undeclared items on the device are automatically planned for removal, protected by cross-section reference checks and ASA built-in exclusions.
2. **Confirmation-guarded sections** — service-affecting removals and HA-disrupting changes require explicit, reviewable confirmation before `carve plan` or `carve apply` will proceed.

---

## Authoritative Sections

The following Tier-2 sections are **authoritative by default**:

| Section | Delete command | Protected ASA built-ins | Reference safety |
|---|---|---|---|
| `access-list` | `clear configure access-list <name>` | — | Blocked if referenced by `access-group`, `crypto-map`, `class-map`, `route-map`, `group-policy`, `dap`, `webvpn`, `nat`, `capture`, `aaa`, or `router` |
| `access-group` | `no access-group <acl> <dir> interface <if>` | — | Offline validation ensures target `access-list` exists |
| `group-policy` | `clear configure group-policy <name>` | `DfltGrpPolicy` | Blocked if referenced by `tunnel-group` or `webvpn` |
| `tunnel-group` | `clear configure tunnel-group <name>` | `DefaultL2LGroup`, `DefaultRAGroup`, `DefaultWEBVPNGroup` | Blocked if referenced by `webvpn` |
| `dap` | `no dynamic-access-policy-record <name>` | `DfltAccessPolicy` | Offline validation checks ACL references inside DAP records |

### Opting Out (`prune_unmanaged: false` and `ignore`)

Every authoritative section accepts either a plain list (authoritative) or a mapping with `prune_unmanaged` and `ignore` glob patterns:

```yaml
group-policy:
  prune_unmanaged: false   # Keep undeclared group-policies on the device
  ignore:
    - "LEGACY_*"           # Skip matching names even when prune_unmanaged: true
  policies:
    - name: GP_CORP_VPN
      dns_servers:
        - 198.51.100.10
```

The list key in mapping form is:

- `access-list` → `acls`
- `access-group` → `bindings`
- `group-policy` → `policies`
- `tunnel-group` → `groups`
- `dap` → `records`

---

## Confirmation-Guarded Service-Affecting Sections

Four high-impact sections support full add/update/remove lifecycle, where **add and update work without confirmation**, while **removals and HA-disrupting changes are guarded**:

| Section | Guarded operations | Hard-blocked (even with confirmation) |
|---|---|---|
| `interface` | Defaulting undeclared physical interfaces (`clear configure interface <name>`) or deleting undeclared subinterfaces / VLANs (`no interface <name>`) | Management interface (`Management*`, `management-only`, `settings.management_interface`) and any interface carrying CARVE's SSH session |
| `nat` (`object_nat`) | Removing undeclared object auto-NAT rules (`no nat ...`) | — |
| `crypto-pki` | Removing undeclared or `state: absent` trustpoints (`no crypto ca trustpoint <name> noconfirm`) | Any trustpoint still referenced by `ssl trust-point`, a SAML IdP, or a `tunnel-group` (unless the reference is removed in the same plan) |
| `failover` | Clearing (`state: absent`) or disabling (`enabled: false`) failover, removing undeclared `interface_ips`, or modifying `lan_unit`, `lan_interface`, `link_interface`, `key`, or active `interface_ips` | Still plan-only unless `allow_apply: true` is explicitly set |

When a guarded operation is detected without confirmation, `carve plan` fails with a clear list of every guarded item and exact instructions for confirming it. When confirmed, the resulting plan change carries a `CRITICAL` risk flag.

### Partial interface management

The `interface` section as a whole is confirmation-guarded: a configured live interface that is not declared at all is planned for removal or defaulting, unless `prune_unmanaged: false` or `ignore` excludes it. **Within a declared interface, several fields are partially managed.** Keeping a field out of YAML is intentional and lets you manage, for example, only an interface's administrative state.

To shut down an existing interface while keeping its name and addresses:

```yaml
interface:
  - name: GigabitEthernet0/2
    shutdown: true
```

| Desired YAML | Result |
||---|
| `name` and `shutdown: true` only | Shuts the interface down. Keeps the live `nameif`, security level, IP addresses and description. |
| `nameif: null` | Removes the nameif with `no nameif`. If the interface has a security level, CARVE also sends `no security-level`. |
| `ip_address: null` | Removes the static IPv4 address with `no ip address`. Set this together with `nameif: null` to remove both. |
| `state: absent` | Resets the whole physical interface (`clear configure interface <name>`) or deletes a logical interface (`no interface <name>`). Requires confirmation. |

To return a previously named interface to an unnamed, shut-down state:

```yaml
interface:
  - name: GigabitEthernet0/2
    nameif: null
    ip_address: null
    description: null
    shutdown: true
```

After applying this change, you can remove the `null` fields from YAML and keep only `name` and `shutdown: true`. Include all other live interfaces in the same list, or use `prune_unmanaged: false`, because the examples above show only one interface.

Omitting these fields preserves their live values: `nameif`, `ip_address` (and `dhcp`), `description`, `vlan`, `management_only`, `bridge_group`, `channel_group`, `ipv6_addresses`, LACP and port-channel settings, and per-interface OSPF settings. If `nameif` is declared without `security_level`, CARVE enforces the ASA default security level: 100 for `inside` and 0 for other names, except on tunnel interfaces.

Not every interface field is partial. Omitting `shutdown` means `shutdown: false`, so CARVE enables the interface. Omitting VTI tunnel settings, `policy_route_map`, EIGRP, PIM, IGMP (except `igmp_enabled`) or BFD settings removes or resets those settings. Changing or removing `bridge_group` also temporarily removes the nameif, because ASA requires this; CARVE restores the nameif afterwards if it is declared.

To see how CARVE will treat an interface before applying anything, run `carve plan`. For the full field list, see the [interface reference](../asa-reference/interfaces.md#interface).

### Confirming in YAML (Recommended for GitOps / PR Review)

Declare top-level `confirm_removals` in the host or environment YAML so confirmations are auditable in pull requests:

```yaml
confirm_removals:
  interface:
    - GigabitEthernet0/3
  crypto-pki:
    - OLD_CA_TP
  nat:
    - OBJ_LEGACY_WEB
  failover:
    - failover
```

You can also confirm inline inside a section mapping with `confirm_remove: [...]`:

```yaml
interface:
  confirm_remove:
    - GigabitEthernet0/3
  interfaces:
    - name: Management0/0
      management_only: true
      nameif: management
      security_level: 100
      ip_address: 198.51.100.1
      netmask: 255.255.255.0
      shutdown: false
```

### Confirming on the CLI

Pass repeatable `--confirm SECTION:ITEM` flags to `validate`, `plan`, or `apply`:

```bash
carve plan --host fw-prod-01 --confirm interface:GigabitEthernet0/3 --confirm crypto-pki:OLD_CA_TP
```

### Confirming via MCP

The `carve_validate` and `carve_plan` MCP tools accept an optional `confirm_removals` mapping (`{"interface": ["GigabitEthernet0/3"]}`), which merges with any YAML confirmations.

### Stale Confirmation Warnings

Once a confirmed removal has been applied, leaving the entry in `confirm_removals` produces a warning during `carve validate` (when the section is absent) and `carve plan` (when the confirmation matched no live guarded operation) so teams remember to clean up old acknowledgements.
