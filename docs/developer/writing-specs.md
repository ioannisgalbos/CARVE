# Writing Tier-1 Declarative Specs

CARVE's Tier-1 generic engine (`carve/generic/`) drives 23 Cisco ASA sections from YAML spec files in `carve/platforms/cisco_asa/specs/`. Custom spec directories can also be registered via `spec_dirs` in `carve.yaml`.

## Spec Structure

Every Tier-1 spec is validated against `Tier1Spec` (Pydantic v2) at load time:

```yaml
spec_version: 1
section: ntp
platform: cisco_asa
mode: flat_lines              # flat_lines | hierarchical_block
description: Cisco ASA NTP servers and authentication
show_command: show running-config ntp
min_asa_version: "9.16"
depends_on:
  - interface
risks:
  - action: delete
    code: NTP_REMOVAL
    severity: MEDIUM
    message: "Removing NTP configuration ({target})"
commands:
  - id: server
    key: servers
    repeatable: true
    syntax: "ntp server {host} [source {interface}] [key {key_id}] [prefer]"
    identity: [host]
    fields:
      host:
        type: [ipv4, ipv6]
        required: true
      interface:
        type: string
      key_id:
        type: integer
        min: 1
        max: 4294967295
      prefer:
        type: boolean
```

## Supported Modes

| Mode | Use Case | Example |
|---|---|---|
| `flat_lines` | Independent top-level CLI lines | `ntp`, `ssh`, `route`, `ip-local-pool`, `timeout` |
| `hierarchical_block` | Named parent command with indented sub-commands | `object-network`, `object-group-network`, `class-map` |
| Hybrid (`hierarchical_block` + `commands`) | Both top-level lines and indented blocks in one section | `policy-map`, `aaa-server` |

## Field Types & Validation

Supported semantic field types:

- `string`, `integer`, `boolean`, `enum`
- `ipv4`, `ipv6`, `netmask`, `prefix_length`
- `secret_ref` (automatically masked in `plan`, matched against ASA `*****` output, and exported as `{{ secret:... }}` during `carve import`)

Fields also support `required`, `default`, `min`, `max`, `max_length`, `pattern`, `values` (for `enum`), `min_asa_version`, `max_asa_version`, and `references` (cross-section reference validation such as `object-network.name`).

## Automatic Capabilities from One Spec

Writing a single Tier-1 YAML spec automatically provides:

1. **Draft 2020-12 JSON Schema** (`carve schema <section>`)
2. **Offline validation** (`carve validate`)
3. **Running-config parser** (`fetch()`)
4. **Declarative CLI renderer & negation** (`plan()` and `apply()`)
5. **Post-deploy drift check** (`verify()`)
6. **Brownfield reverse-export** (`carve import`)

---

## Complete Spec Examples

## 4.3 Example: `flat_lines` spec (`ntp.yaml`)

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
    - address: 192.0.2.20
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
ntp server 192.0.2.20 key 1 source management prefer
ntp server 198.51.100.123 key 1 source management
```

## 4.4 Example: `hierarchical_block` spec (`object_network.yaml`)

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
