# Raw-CLI Base Layer (Tier 0)

CARVE's **Tier-0 raw-CLI base layer** (`carve/raw/`) lets you declare, plan, apply, verify, and import **any** CLI configuration line or parent/child block that does not have a dedicated Tier-1 spec or Tier-2 plugin yet.

Structured YAML (Tier-1 specs and Tier-2 plugins) remains the preferred interface because it provides field-level validation and semantic rules. The `raw` section is the safety net that fills the remaining gaps so CARVE can manage an entire device configuration end to end.

---

## 1. YAML Schema

The `raw` section accepts three optional keys, validated by a Draft 2020-12 JSON Schema (`carve schema --section raw`):

| Key | Type | Behaviour |
|---|---|---|
| `lines` | `list[str]` | Top-level single-line CLI commands to ensure are present. Missing lines are added; unrelated top-level lines on the device are **never** removed. |
| `blocks` | `list[RawBlock]` | Parent configuration blocks whose children CARVE owns. Missing parents and children are added; extra children inside a declared parent are removed (negated). Unrelated parents on the device are left untouched. Supports arbitrary nesting depth. |
| `absent` | `list[str]` | Top-level CLI lines or parent headers to ensure are absent. If present on the device, CARVE negates them in the reverse (delete) phase. |

Each `RawBlock` object has:

- `parent` (`string`, required): exact top-level or submode parent line.
- `children` (`list[string | RawBlock]`, optional, default `[]`): child CLI lines or nested sub-blocks.

---

## 2. Examples

### Flat lines and a 2-level parent/child block

```yaml
raw:
  lines:
    - "ftp mode passive"
    - "arp timeout 14400"
    - "no arp permit-nonconnected"
    - "prompt hostname context"

  blocks:
    - parent: "crypto ikev2 policy 10"
      children:
        - "encryption aes-256"
        - "integrity sha256"
        - "group 14"
        - "prf sha256"
        - "lifetime seconds 86400"

  absent:
    - "crypto ikev2 policy 99"
```

### Multi-level nested blocks (3+ levels)

Blocks can nest arbitrarily deep. For example, Cisco ASA `call-home` profiles:

```yaml
raw:
  blocks:
    - parent: "call-home"
      children:
        - parent: "profile License"
          children:
            - "destination address http https://tools.cisco.com/its/service/oddce/services/DDCEService"
            - "destination transport-method http"
        - parent: "profile CiscoTAC-1"
          children:
            - "no active"
            - "destination transport-method http"
```

### Secrets with `{{ secret:... }}`

Raw lines and block children support the same `{{ secret:<KEY> }}` and `${secret:<backend>:<KEY>}` references as every other CARVE section:

```yaml
raw:
  lines:
    - "crypto ikev1 key {{ secret:SITE_A_PSK }}"
  blocks:
    - parent: "crypto ikev2 policy 20"
      children:
        - "pre-shared-key {{ secret:SITE_B_PSK }}"
```

Secret values following keywords such as `password`, `secret`, `key`, `community`, and `pre-shared-key` are automatically masked as `********` in plans, terminal output, logs, and JSON reports while the resolved value is sent to the device during `apply`. If the ASA prints a live secret as `*****`, CARVE recognises it as matching so it does not cause perpetual drift.

---

## 3. Ownership Rules

A raw block **never** overrides a line owned by a Tier-1 spec or a Tier-2 plugin. During `carve validate`, every entry in `raw.lines`, `raw.blocks[*].parent`, and `raw.absent` is checked against the platform's ownership rules:

- Tier-1 ownership rules are auto-derived directly from every loaded Tier-1 YAML spec (including custom user specs).
- Tier-2 ownership rules cover all 19 specialized ASA plugins (`interface`, `access-list`, `access-group`, `nat`, `group-policy`, `tunnel-group`, `dap`, `webvpn`, `crypto-pki`, `failover`, `boot-image`, `username`, `banner`, `crypto-ikev1`, `crypto-ikev2`, `crypto-ipsec`, `crypto-map`, `router-ospf`, `router-bgp`).

If a raw entry overlaps an owned section, `carve validate` fails with an error naming the owning section:

```text
ERROR  raw  lines[0]  Line 'hostname fw-edge-01' is owned by section 'hostname'; manage it in the 'hostname' section instead of 'raw'.
```

Ephemeral lines (`:`, `!`, `ASA Version ...`, `Cryptochecksum:...`, `terminal width ...`) and conflicts where the same line appears in both `lines`/`blocks` and `absent` are also rejected during `validate`.

---

## 4. Diff and Negation

- **Adding:** missing top-level `lines` and missing `blocks` are applied in the `forward` phase.
- **Updating an owned block:** CARVE enters the parent, negates removed children **before** adding replacements (preventing single-value submode conflicts on ASA 9.20 such as `crypto ikev2 policy` `encryption`), and exits the submode.
- **Removing:** entries in `absent` that exist on the device are negated in the `reverse` phase.
- **Negation defaults and overrides:** by default CARVE negates `<line>` as `no <line>` (and strips `no ` when negating a line that already begins with `no `). Platform-specific quirks are handled by an explicit override table. On Cisco ASA 9.20:
  - `sysopt connection tcpmss <bytes>` &rarr; `no sysopt connection tcpmss <bytes>` (value required on 9.20)
  - `fragment <size|chain|timeout> <value> <if>` &rarr; `no fragment <type> <value> <if>` (value required on 9.20)
  - `description <text>` &rarr; `no description`
  - `lifetime seconds <n>` &rarr; `no lifetime seconds`
  - `lifetime kilobytes <n>` &rarr; `no lifetime kilobytes`

---

## 5. Management-Access Safety Guards

Any raw change (add, update, or delete) touching any of the following raises a **`HIGH`** severity `MGMT_ACCESS` risk flag in the plan:

- `ssh`
- `http`
- `aaa authentication`
- `username`
- `enable` (`enable password` / `enable secret`)
- Management interfaces (`interface Management*`, `interface Mgmt*`, `management-only`, `nameif management`)
- `crypto key`

All other raw deletions raise a `MEDIUM` severity `REMOVAL` risk flag.

---

## 6. Brownfield Import Round-Trip

Running `carve import` automatically runs the Tier-0 `raw` plugin alongside all Tier-1 and Tier-2 sections. It parses `show running-config` into an indentation tree, skips ephemeral lines and every root node owned by a Tier-1 spec or Tier-2 plugin, and exports all remaining unmodelled lines and nested blocks into `raw:`.

Re-planning immediately after `carve import` produces **zero drift** across all imported sections.

---

## 7. Platform-Neutral Design

The core tree parser (`carve/raw/tree.py`), profile contract (`carve/raw/profile.py`), and plugin (`carve/raw/plugin.py`) have zero Cisco ASA dependencies. Cisco ASA specifics live in `carve/platforms/cisco_asa/raw.py`, so Cisco IOS / IOS-XE (Phase 4) and other SSH-based vendors (Phase 5) reuse the exact same engine with a small platform profile.
