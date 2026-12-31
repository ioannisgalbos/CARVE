# Cisco ASA Modes, Contexts, Clustering & Overlays

This guide documents how CARVE models Cisco ASA 9.20 operating modes, multiple context mode, transparent firewall mode, clustering, EtherChannel, and VXLAN — including which operations are **destructive**, which features are supported on **ASA Virtual (ASAv)**, and how to run safe mode conversions.

---

This guide records the ASAv 9.20 baseline. For later releases, see [Cisco ASA Supported Versions](cisco-asa-versions.md).

## 1. ASA Virtual (ASAv 9.20) Support Matrix

All facts below are verified against Cisco's official ASA 9.20 documentation and the [ASA Virtual 9.20 Getting Started Guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/asav/getting-started/asa-virtual-920-gsg/asav_intro.html).

| Feature | CARVE Section(s) | Management Model | Destructive? | ASAv 9.20 Support | Official Cisco 9.20 Docs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Multiple context mode** | `device-mode` + `multi-context` + `metadata.context` | Mode switch: **verify-only by default**; system & per-context configs: **managed** (context delete guarded) | **YES (CRITICAL):** `mode multiple` converts config, discards startup-config, **reloads**, and requires console RSA key regen | **Not supported** on ASAv (any hypervisor or entitlement). Hardware ASA / Firepower only. | [Multiple Context Mode](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/ha-contexts.html), [ASAv 9.20 GSG](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/asav/getting-started/asa-virtual-920-gsg/asav_intro.html) |
| **Transparent firewall mode** | `device-mode` + `interface` (`BVI`, `bridge_group`) | Mode switch: **verify-only by default**; BVI & bridge-group: **managed** | **YES (CRITICAL)** for mode switch: `firewall transparent` **immediately clears running-config** with no prompt and drops SSH. BVI/bridge-group edits are non-destructive. | **Partial:** Supported on 100M / 1G / 2G entitlements on ESXi/KVM/Hyper-V with non-SR-IOV NICs (`virtio`, `e1000`, `vmxnet3`). **Not supported** on 10G/20G entitlements or SR-IOV `ixgbe-vf`. | [Transparent or Routed Mode](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/intro-fw.html), [Routed & Transparent Interfaces](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-routed-tfw.html) |
| **Clustering** | `cluster` | **Managed, plan-only by default** (`allow_apply: true` required) | **Partially / CRITICAL:** `cluster-interface` wipes non-cluster config on that port; joining as data node overwrites local config from control node; disabling/deleting ejects node. | **Supported on KVM (9.17+), VMware ESXi (9.17+), and AWS** (routed mode, L3 Individual Interfaces, VXLAN CCL). Not supported on Hyper-V or other ASAv platforms. | [ASA Cluster](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/ha-cluster.html), [ASAv Private Cloud Cluster](https://www.cisco.com/c/en/us/td/docs/security/asa/special/cluster-asav/asav-cluster.html) |
| **EtherChannel & LACP** | `interface` (`Port-channel`, `channel_group`, LACP fields) + `lacp` | **Managed** | **No** (no config wipe or reload; adding a port to a channel-group clears its standalone L3 config; deleting a Port-channel is HIGH risk) | **Not supported** on ASAv (any hypervisor or entitlement). Hardware ASA / Firepower only. | [EtherChannel Interfaces](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-echannel.html), [ASAv 9.20 GSG](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/asav/getting-started/asa-virtual-920-gsg/asav_intro.html) |
| **VXLAN** | `vxlan` (`vxlan port`, `nve 1`, `interface vniN`) | **Managed** | **No** (no config wipe or reload; changing `vxlan port` or removing `nve 1` / `vni` disrupts overlay traffic — HIGH risk) | **Supported** on ASAv (KVM, VMware ESXi, AWS, Azure, Hyper-V). Also used for ASAv private-cloud cluster control links. | [VXLAN Interfaces](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-vxlan.html) |

---

## 2. Destructive Mode Switches (`device-mode`)

Switching an ASA between routed and transparent firewall mode, or between single and multiple context mode, is **not** a normal idempotent reconciliation operation:

- **Firewall mode (`firewall transparent` / `no firewall transparent`):**
  - Immediately erases the running configuration with **no confirmation prompt**.
  - Immediately disconnects SSH and ASDM sessions because management interfaces, IPs, and SSH rules are wiped.
  - Cisco explicitly instructs executing this command from the **serial console**.
- **Context mode (`mode multiple` / `mode single`):**
  - Converts the running configuration into a new system startup-config plus `disk0:/admin.cfg`, writes the previous running-config to `disk0:/old_running.cfg`, and **does not save** the original startup-config.
  - Immediately **reloads** the appliance.
  - After reload, SSH access is unavailable until you connect over console and regenerate the RSA key pair (`crypto key generate rsa modulus 2048`) inside the admin context.

### CARVE's Safety Model

1. **Verify-only by default (`allow_mode_switch: false`):**
   - Declare `device-mode:` in YAML so CARVE continuously verifies that the appliance is in the expected `firewall_mode` and `context_mode`.
   - If the live device matches, `carve plan` reports zero drift.
   - If the live device differs, `carve plan` raises a **`CRITICAL` `MODE_MISMATCH`** risk flag and `carve apply` **refuses to run**, failing safely before touching any other section.
2. **Explicit dangerous opt-in (`allow_mode_switch: true`):**
   - Only set `allow_mode_switch: true` for a planned maintenance window where you have out-of-band console access.
   - CARVE still raises **`CRITICAL` `DESTRUCTIVE_MODE_SWITCH`** and/or **`CRITICAL` `REQUIRES_RELOAD`** risk flags.

### Mode-Conversion Runbook

1. **Snapshot & off-box backup:** Run `carve plan` and save an off-box copy of both `running-config` and `startup-config` (not only `disk0:`, since `mode multiple` overwrites startup-config).
2. **Verify console access:** Confirm working serial/out-of-band console access before starting; SSH will drop.
3. **Execute mode switch:** Apply `firewall transparent` / `no firewall transparent` or `mode multiple` / `mode single` from console (or via CARVE with `allow_mode_switch: true` only when console recovery is ready).
4. **Wait for reload (context mode only):** Wait for the ASA to finish rebooting into multiple/single context mode.
5. **Re-bootstrap management access from console:**
   - For transparent mode: configure `interface BVI1` with management IP, `ssh` access, `username`, and `crypto key generate rsa modulus 2048` if needed.
   - For multiple context mode: enter the admin context (`changeto context admin`), run `crypto key generate rsa modulus 2048`, verify `Management0/0` IP and `ssh` access, and save (`write memory`).
6. **Re-enable CARVE reconciliation:** Set `allow_mode_switch: false` (or remove the flag), run `carve plan` to confirm `device-mode` is in sync, and reconcile the remaining sections.

---

## 3. Multiple Context Mode Architecture

CARVE models a multiple-context ASA using **one CARVE device file per context**, all pointing to the same management IP (or per-context management IPs) with `metadata.context`:

```yaml
# config/devices/asa01-system.yaml (system execution space)
metadata:
  hostname: asa01-system
  ip: 192.0.2.5
  context: system
  username: carve
  password: "{{ secret:ASA_PASSWORD }}"
  enable_password: "{{ secret:ASA_ENABLE }}"

device-mode:
  context_mode: multiple

multi-context:
  admin_context: admin
  classes:
    - name: silver
      limits:
        All: 0
        Conns: "15%"
  contexts:
    - name: admin
      allocate_interfaces:
        - physical: Management0/0
      config_url: disk0:/admin.cfg
    - name: tenant-a
      member: silver
      allocate_interfaces:
        - physical: GigabitEthernet0/1
          mapped: inside
          visibility: visible
      config_url: disk0:/tenant-a.cfg
```

```yaml
# config/devices/asa01-tenant-a.yaml (per-context policy using all existing CARVE sections)
metadata:
  hostname: asa01-tenant-a
  ip: 192.0.2.5
  context: tenant-a
  username: carve
  password: "{{ secret:ASA_PASSWORD }}"
  enable_password: "{{ secret:ASA_ENABLE }}"

interface:
  - name: inside
    nameif: inside
    security_level: 100
    ip_address: 192.0.2.1
    netmask: 255.255.255.0
    shutdown: false
```

When `metadata.context` is set, `NetmikoSession.connect()` automatically sends `changeto system` (when `context: system`) or `changeto context <name>`, checks for ASA errors, and refreshes the CLI prompt before running any plugin commands.

---

## 4. Live-Test Plan (Lab ASAvs)

The lab runs two ASAv 9.20 VMs under QEMU on an arm64 host, currently on isolated networks with no direct L2/L3 connectivity between them:

| Feature | Testable on Lab ASAv? | Plan & Required Lab Changes |
| :--- | :--- | :--- |
| **VXLAN** (`vxlan`) | **Yes (config + verify as-is; data-plane needs link)** | Can be live-tested immediately on `asav-staging`: configure `vxlan port`, `nve 1` (`source-interface`), and `interface vni1` (`segment-id`, `vtep-nve`, `nameif`, IP), verify zero-drift re-plan, import round-trip, and revert. Testing actual VXLAN encapsulation between both ASAvs requires linking them on a shared QEMU network in `lab.sh`. |
| **Device mode verification** (`device-mode`) | **Yes (verify-only as-is)** | Live-test `show firewall` (`Router` -> `routed`) and `show mode` (`single`) on `asav-staging`: verify zero-drift match, verify `MODE_MISMATCH` blocks apply when YAML declares `transparent` or `multiple`. |
| **Transparent mode** (`interface` BVI + `bridge_group`) | **Partial on ASAv (IRB as-is; full transparent switch requires console)** | In routed mode, ASA 9.20 supports IRB bridge groups (`interface BVI1` + `bridge-group 1` on unused data interfaces `GigabitEthernet0/2`–`0/3`), testable non-destructively on `asav-staging`. Testing `firewall transparent` requires a dedicated disposable ASAv or serial console access because it wipes running-config and drops SSH. |
| **Clustering** (`cluster`) | **Config test possible; real 2-node cluster requires lab changes** | ASAv on KVM supports clustering (routed mode + VXLAN CCL). Testing `cluster group` parse/plan/apply-guard on `asav-staging` works with a snapshot, but forming a real 2-node cluster requires: (1) linking both ASAvs on a shared QEMU network for the VXLAN CCL, (2) dedicated unused data interfaces on both VMs, and (3) identical VM interface ordering and licensing. |
| **Multiple context mode** (`multi-context`, `changeto`) | **No (ASAv unsupported)** | Cisco ASAv does not support multiple context mode. Covered by offline fixture unit tests; live testing requires a hardware ASA or Firepower appliance. |
| **EtherChannel & LACP** (`Port-channel`, `lacp`) | **No (ASAv unsupported)** | Cisco ASAv does not support EtherChannel/LACP. Covered by offline fixture unit tests; live testing requires a hardware ASA or Firepower appliance. |
