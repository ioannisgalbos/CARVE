# Configuration Layering & Merging

![CARVE 4-Layer YAML Merge Order & Runtime Secret Redaction](../assets/images/config-layering.svg#only-light)
![CARVE 4-Layer YAML Merge Order & Runtime Secret Redaction](../assets/images/config-layering-dark.svg#only-dark)

## Layered config merge order

Each section is assembled for each device by merging four layers, lowest precedence first:

```text
config/defaults/  ->  config/envs/<env>/  ->  config/groups/<role|site>/  ->  config/devices/<hostname>/
   (lowest)                                                                              (highest)
```

| Layer | Purpose | Example |
|---|---|---|
| `defaults` | Baseline identical for all devices | NTP servers, logging defaults, standard objects |
| `envs/<env>` | Environment differences | Lab uses `192.0.2.20` as NTP, prod uses internal NTP servers |
| `groups/<role\|site>` | Role or site differences | `vpn-edge` group-policies and tunnel-groups; `dc-firewall` ACLs and NAT |
| `devices/<hostname>` | Device-specific values | Hostname, interfaces, management IP, local pools |

Merge rules:

- **Mappings** merge recursively; a higher layer overrides only the keys it defines.
- **Named lists** (for example objects, ACLs, group-policies) merge by their identity key (`name`), so a device can override a single object without repeating all of them.
- **Ordered lists** (ACL entries, manual NAT rules) are replaced as a whole when overridden, because partial merges would change ordering semantics.
- **Explicit removal:** a higher layer can delete an inherited named item with `_state: absent`.
- **Ownership:** by default CARVE only manages items declared in YAML. Unmanaged device configuration is reported as drift but left alone unless a section is set to `mode: enforce`, which removes undeclared items.

---

## 2.5 Organising Your Configuration (Shared & Device-Specific Layering)

CARVE is **YAML only**: no templating language is needed to share configuration across a fleet. Every device's desired state is built by merging plain YAML files from the layers described in [Layered config merge order](#layered-config-merge-order). This section shows three practical ways to organise a config repository, from one lab firewall to a fleet. Every example below passes `carve validate` against the current codebase.

### Pattern 1 — Single-firewall quickstart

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
    - address: 192.0.2.20
      source_if: outside

object-network:
  - name: obj-web-01
    description: Lab web server
    host:
      address: 192.0.2.80
```

Any top-level key other than `device:` / `metadata:` (device metadata) and `management_interface:` (a setting) is a configuration section, named exactly as listed by `carve sections`.

### Pattern 2 — Multi-firewall fleet (defaults + environment + group + device)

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
    - address: 192.0.2.20
      source_if: outside
    - address: 192.0.2.124
      source_if: outside
```

```yaml
# config/defaults/logging.yaml
logging:
  enable: true
  timestamp: true
  device_id:
    type: hostname
  buffered: warnings
  trap: informational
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
  trap: debugging
  hosts:
    - name: staging-syslog
      collector: generic
      interface: inside
      address: 10.10.20.50
```

```yaml
# config/envs/production/logging.yaml
logging:
  permit_hostdown: true
  hosts:
    - name: splunk-hf-01
      collector: splunk
      interface: inside
      address: 10.10.10.50
      protocol: tcp
      port: 6514
      secure: true
    - name: archive-syslog
      collector: rsyslog
      interface: inside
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

### How YAML merging works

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

### Pattern 3 — Split per-section files (`carve import --split`)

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
