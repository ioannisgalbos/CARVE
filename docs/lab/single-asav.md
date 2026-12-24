# Single ASAv Local Setup

CARVE is developed and tested against a local **Cisco ASAv** virtual firewall (`x86_64`, distributed as a `qcow2` image).

## 6.1 Getting the ASAv image legally

- **Easiest official option: Cisco Modeling Labs (CML) Personal / Personal Plus.** A paid personal subscription that includes downloadable reference platform images, including **ASAv**, and also **IOSv / IOS-XEv / CSR1000v**, which will be useful later when CARVE adds IOS support.
- **Cisco Software Download** also offers ASAv images, but typically requires a Cisco service contract or entitlement.
- Do not use images from unofficial sources.

Extract the downloaded reference platform bundle and locate the ASAv disk image, for example `asav-9-20-3.qcow2` (the exact name depends on the version).

## 6.2 Which option to choose

| Option | Best for | Apple Silicon (M1/M2/M3/M4) | Intel Mac |
|---|---|---|---|
| **A. UTM** (recommended for development) | Fastest loop with a single ASAv; VM snapshots for instant resets | Works by **emulating** `x86_64` (slower boot, fine for config testing) | Works by **virtualizing** `x86_64` (fast) |
| **B. GNS3 + GNS3 VM**, or **CML Personal** | Multi-device topologies: HA failover pairs, ASA + IOS routers | GNS3 VM runs `x86_64` guests under emulation or via a supported hypervisor | Native-speed virtualization |

## 6.3 Option A — UTM (recommended)

1. **Install UTM:**

```bash
brew install --cask utm
```

2. **Create the VM:** UTM → **Create a New Virtual Machine** → **Emulate** on Apple Silicon, **Virtualize** on Intel → **Other**.
3. **Import the disk:** skip ISO boot, then attach `asav-*.qcow2` as an IDE or SATA drive (IDE is the most compatible for first boot). Use the `qcow2` directly; conversion is not required.
4. **Resources:** **2 vCPU**, **2048 MB RAM**.
5. **Serial console:** enable a serial port shown in a terminal window. ASAv boots to its console here; this is where the bootstrap is typed.
6. **Networking:** add at least the management NIC.
   - **Port forwarding (simplest):** Shared Network mode, forward host `127.0.0.1:2222` → guest port `22`. CARVE then connects to `127.0.0.1:2222`.
   - **Host-only or bridged:** give Management0/0 a reachable address (for example `192.0.2.10/24` in a host-only lab network).
   - Add further NICs (GigabitEthernet0/0, 0/1, …) if you want to test inside/outside interfaces, ACLs and NAT.
7. **Snapshots:** once the bootstrap is done, take a UTM snapshot named `clean-bootstrap`. Restoring it resets the ASAv to a known state in seconds, which is ideal between CARVE test runs.

> Apple Silicon note: `x86_64` emulation is noticeably slower than native virtualization, but ASAv only needs to answer SSH and apply configuration, so it is perfectly usable for CARVE development.

## 6.4 Option B — GNS3 or CML for multi-device topologies

**GNS3:**

```bash
brew install --cask gns3
```

- Install the **GNS3 VM** in a hypervisor. **VMware Fusion** is free for personal use; UTM or VirtualBox can also be used depending on your Mac.
- In GNS3 → Preferences → **QEMU VMs** → add a new QEMU VM of type **Cisco ASAv**, using the GNS3 VM as the server, and select the `asav-*.qcow2` image.
- Build topologies such as an active/standby failover pair or ASA + IOSv routers, and connect to each node's console from GNS3.

**CML Personal:** import the CML VM into your hypervisor, or use CML's own topology UI to start ASAv (and IOSv) nodes directly. This is convenient if you already use CML to obtain the images.

## 6.5 Minimal ASAv bootstrap for CARVE

On the ASAv console (default login `admin` with an empty or default password on first boot; set your own immediately):

```text
enable
configure terminal
hostname lab-asav1

interface Management0/0
 nameif management
 security-level 100
 ip address 192.0.2.10 255.255.255.0
 no shutdown

username carve password <choose-a-strong-password> privilege 15
enable password <choose-a-strong-enable-password>

aaa authentication ssh console LOCAL

crypto key generate rsa modulus 2048
ssh version 2
ssh 192.0.2.0 255.255.255.0 management
ssh timeout 30
ssh scopy enable

write memory
```

Notes:

- `ssh scopy enable` is required for SCP transfers (`dap.xml`, profiles, images).
- If you use UTM port forwarding, the source address the ASAv sees may be the Shared Network gateway rather than your Mac. Either allow the Shared Network subnet in the `ssh` line or use host-only/bridged networking.
- If you use port forwarding, test with: `ssh -p 2222 carve@127.0.0.1`.
- Replace `<choose-a-strong-password>` with real lab passwords and store them through a CARVE secret backend, never in Git.

## 6.6 Sample device file

```yaml
# config/devices/lab-asav1.yaml
device:
  hostname: lab-asav1
  platform: cisco_asa
  environment: lab
  groups: [vpn-edge]
  connection:
    host: 127.0.0.1          # UTM port forwarding; use 192.0.2.10 for host-only/bridged
    port: 2222               # 22 for host-only/bridged
    username: carve
    password: "{{ secret:lab_asav1_password }}"
    enable_password: "{{ secret:lab_asav1_enable }}"

management_interface: management   # top-level setting, not part of device metadata

interfaces:
  - name: Management0/0
    nameif: management
    security_level: 100
    ip_address: 192.0.2.10
    netmask: 255.255.255.0
    management_only: true
    shutdown: false
```

```yaml
# inventory.yaml
devices:
  lab-asav1:
    file: config/devices/lab-asav1.yaml
```

## 6.7 Smoke-test commands

```bash
# 1. Install CARVE (from source during development)
git clone https://github.com/<your-org>/carve.git carve && cd carve
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# 2. Point CARVE at your config repository
cd ../carve-config
export CARVE_SECRET_LAB_ASAV1_PASSWORD='...'     # env-var backend for the lab
export CARVE_SECRET_LAB_ASAV1_ENABLE='...'

# 3. Offline validation: schemas + cross-references
carve validate

# 4. Read-only plan: operator summary table + saved hash-verified JSON plan
carve plan --host lab-asav1 --out plans/lab-asav1.json

# 5. Apply: snapshot -> two-phase apply -> verify -> write memory (+ plain-text deploy log)
carve apply --host lab-asav1 --plan-file plans/lab-asav1.json --log-dir ./logs/deploy

# 6. Read-only drift check
carve verify --host lab-asav1

# 7. Brownfield onboarding test
carve import --host lab-asav1 --out imported/
```

A successful smoke test ends with `verify` reporting **no drift** for every section, and a new `disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg` visible in `dir disk0:`.

---
