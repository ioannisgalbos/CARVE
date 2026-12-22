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
