# Multi-Platform Lab Tutorial

This tutorial provides numbered, platform-specific instructions to build and verify the 5-VM CARVE reference lab on **macOS (Apple Silicon & Intel)**, **Linux (x86_64 & ARM64)**, or **Windows (WSL2 / Hyper-V / VMware / VirtualBox)**.

!!! note "Prerequisites"
    - **16 GB RAM** recommended for all 5 VMs simultaneously (8 GB minimum for a reduced 3-VM lab: `asav-staging`, `deploy-host`, `mcp-host`).
    - **~15 GB free disk space** for base Ubuntu 24.04 cloud image, qcow2 overlays, and your own licensed Cisco ASAv image.
    - **Python 3.11+**, **QEMU** (or your chosen hypervisor), and a **GitHub** (or GitLab) account for your private config repository.

## 1. Shared Cloud-Init & Overlay Templates

Create a dedicated lab SSH key (never reuse your personal SSH key inside lab VMs) and thin copy-on-write overlays so all three Linux VMs share one read-only base image:

```bash
mkdir -p lab/{images,overlays,seed,ssh}
ssh-keygen -t ed25519 -C "carve-lab" -f lab/ssh/carve_lab_ed25519 -N ""
chmod 600 lab/ssh/carve_lab_ed25519

# Create thin copy-on-write overlays backed by the read-only base image
qemu-img create -f qcow2 -F qcow2 -b ../images/noble-server-cloudimg-amd64.img lab/overlays/carve-deploy.qcow2 10G
qemu-img create -f qcow2 -F qcow2 -b ../images/noble-server-cloudimg-amd64.img lab/overlays/carve-ci.qcow2 10G
qemu-img create -f qcow2 -F qcow2 -b ../images/noble-server-cloudimg-amd64.img lab/overlays/carve-mcp.qcow2 8G
```

Example `NoCloud` `meta-data` and `user-data` (repeat per VM with `carve-deploy`, `carve-ci`, `carve-mcp`):

```yaml
# lab/seed/carve-deploy/meta-data
instance-id: carve-deploy-01
local-hostname: carve-deploy
```

```yaml
# lab/seed/carve-deploy/user-data
#cloud-config
hostname: carve-deploy
manage_etc_hosts: true
users:
  - name: carve
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ssh-ed25519 <YOUR_LAB_PUBLIC_KEY> carve-lab
package_update: true
packages:
  - git
  - python3
  - python3-venv
  - python3-pip
  - curl
  - openssh-server
```

## 2. Host Platform Setup

### 2.1 macOS (Apple Silicon & Intel)

1. **Install QEMU via Homebrew:**

```bash
brew install qemu
```

2. **Choose the right Ubuntu 24.04 cloud image for your Mac:**
   - **Apple Silicon (M1–M4):** download `noble-server-cloudimg-arm64.img` so all three Linux VMs run at native speed using Apple's Hypervisor Framework (`-accel hvf`). ASAv (`x86_64`) runs under `qemu-system-x86_64` TCG emulation.
   - **Intel Mac:** download `noble-server-cloudimg-amd64.img` and use `qemu-system-x86_64 -accel hvf -cpu host` for both Linux VMs and ASAv.

3. **Build the `cidata` cloud-init ISO using `hdiutil`:**

```bash
hdiutil makehybrid -o lab/seed/carve-deploy.iso \
  -joliet -iso -default-volume-name cidata \
  lab/seed/carve-deploy/
```

> **Important macOS note:** Do **not** pass `-hfs` to `hdiutil makehybrid`. Adding HFS+ hybrid metadata can prevent Linux `cloud-init` from recognizing the `cidata` ISO9660/Joliet filesystem on boot.

4. **Prepare UEFI NVRAM and launch a Linux VM on Apple Silicon:**

```bash
QEMU_SHARE="$(brew --prefix qemu)/share/qemu"
cp "$QEMU_SHARE/edk2-arm-vars.fd" lab/overlays/carve-deploy-vars.fd

qemu-system-aarch64 \
  -name carve-deploy \
  -machine virt,highmem=on -accel hvf -cpu host \
  -smp 1 -m 1024 \
  -drive if=pflash,format=raw,readonly=on,file="$QEMU_SHARE/edk2-aarch64-code.fd" \
  -drive if=pflash,format=raw,file=lab/overlays/carve-deploy-vars.fd \
  -drive if=virtio,format=qcow2,file=lab/overlays/carve-deploy.qcow2 \
  -drive if=virtio,format=raw,readonly=on,media=cdrom,file=lab/seed/carve-deploy.iso \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2231-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic -serial telnet:127.0.0.1:5011,server=on,wait=off
```

*(On `carve-mcp`, add `,hostfwd=tcp:127.0.0.1:8080-:8080` to `-netdev user` so the host can reach the SSE endpoint at `http://127.0.0.1:8080/sse`.)*

### 2.2 Linux (x86_64 & ARM64 Hosts)

Linux hosts with hardware virtualization (`/dev/kvm`) run both ASAv (on `x86_64`) and Ubuntu cloud images at near-native speed.

1. **Install QEMU, cloud-init ISO tools, and UEFI firmware** (Debian/Ubuntu example; adjust package names for Fedora/RHEL):

```bash
# x86_64 Linux host
sudo apt-get update
sudo apt-get install -y qemu-system-x86 qemu-utils cloud-image-utils xorriso ovmf

# ARM64 Linux host (native Linux VMs + emulated x86_64 ASAv)
# sudo apt-get install -y qemu-system-arm qemu-system-x86 qemu-utils cloud-image-utils xorriso qemu-efi-aarch64

# Ensure your user can access /dev/kvm
sudo usermod -aG kvm "$USER"
newgrp kvm
```

2. **Build the `cidata` seed ISO** with `cloud-localds` (or `xorriso`):

```bash
cloud-localds lab/seed/carve-deploy.iso \
  lab/seed/carve-deploy/user-data \
  lab/seed/carve-deploy/meta-data

# Equivalent with xorriso (also works for ASAv Day-0 ISOs):
# xorriso -as mkisofs -output lab/seed/carve-deploy.iso -volid cidata -joliet -rock \
#   lab/seed/carve-deploy/user-data lab/seed/carve-deploy/meta-data
```

3. **Launch a Linux VM with KVM** (`x86_64` host example — `amd64` Ubuntu cloud images boot directly via SeaBIOS without needing UEFI pflash; on ARM64 hosts use `qemu-system-aarch64 -machine virt -accel kvm -cpu host` with `/usr/share/AAVMF/AAVMF_CODE.fd` or `/usr/share/qemu-efi-aarch64/QEMU_EFI.fd`):

```bash
qemu-system-x86_64 \
  -name carve-deploy \
  -machine q35 -accel kvm -cpu host \
  -smp 1 -m 1024 \
  -drive if=virtio,format=qcow2,file=lab/overlays/carve-deploy.qcow2 \
  -drive if=virtio,format=raw,readonly=on,media=cdrom,file=lab/seed/carve-deploy.iso \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2231-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic -serial telnet:127.0.0.1:5011,server=on,wait=off
```

4. **Networking choice:** User-mode networking (user-mode NAT loopback) requires zero root privileges and works identically across all platforms. If you need multi-interface firewall topologies (inside/outside/DMZ), attach VMs to a `libvirt` virtual network or Linux bridge instead.

### 2.3 Windows (Windows 10 & 11)

Windows users have two practical paths depending on whether you prefer a scriptable QEMU workflow or a native Windows hypervisor GUI.

#### Option 1 — WSL2 with Ubuntu + QEMU (Recommended)

Running QEMU inside **WSL2** lets you reuse the exact Linux `cloud-localds` and QEMU commands from Section 2.2 (Linux) without manual disk conversions:

1. **Install WSL2 and Ubuntu 24.04** from an elevated PowerShell prompt:

```bash
wsl --install -d Ubuntu-24.04
```

2. **Optional nested KVM (Windows 11 on supported `x86_64` CPUs):** Create or edit `%USERPROFILE%\.wslconfig` on Windows, then run `wsl --shutdown`:

```ini
[wsl2]
nestedVirtualization=true
memory=8GB
```

   Inside Ubuntu, verify `ls -l /dev/kvm`. If `/dev/kvm` is present, use `-accel kvm -cpu host` from Section 2.2 (Linux); if your CPU/Windows edition does not expose nested KVM, simply omit `-accel kvm -cpu host` (QEMU falls back to TCG software emulation, which is still fine for lab SSH and config tests).

3. **Port forwarding:** WSL2 automatically forwards `127.0.0.1` listeners from Ubuntu to the Windows host, so `ssh -p 2231 carve@127.0.0.1` and `http://127.0.0.1:8080/sse` are reachable directly from Windows Terminal and Windows editors.

#### Option 2 — Native Hyper-V, VMware Workstation, or VirtualBox

If you prefer a native Windows hypervisor:

1. **Convert `qcow2` disk images** using `qemu-img` (via WSL2 or QEMU for Windows):

```bash
# For Hyper-V (.vhdx)
qemu-img convert -f qcow2 -O vhdx noble-server-cloudimg-amd64.img carve-deploy.vhdx
qemu-img convert -f qcow2 -O vhdx asav-9-20.qcow2 asav-staging.vhdx

# For VMware Workstation (.vmdk)
# qemu-img convert -f qcow2 -O vmdk noble-server-cloudimg-amd64.img carve-deploy.vmdk
```

2. **Create VMs:**
   - **Hyper-V:** Use **Generation 2** VMs for Ubuntu 24.04 (disable Secure Boot if booting unsigned kernels) and **Generation 1** VMs for Cisco ASAv (legacy BIOS/IDE boot).
   - **VMware Workstation / VirtualBox:** Import the converted disk and attach a serial port for ASAv console access.

3. **Create the `cidata` NoCloud seed ISO:** Build `seed.iso` inside WSL2 using `cloud-localds` or `xorriso` (see Section 2.2), or on Windows with the Windows ADK `oscdimg` tool (`oscdimg -lcidata -j1 <seed_dir> seed.iso`), and attach it as the VM's virtual DVD drive.

4. **Networking:** Attach all five VMs to a Hyper-V **Default Switch** or an **Internal Switch** backed by Windows NAT (`New-NetNat`) — or a VMware/VirtualBox host-only/NAT network — so `carve-deploy` and `carve-mcp` can reach `asav-staging` and `asav-prod` directly on their management IPs.

## 3. Configure Deploy Keys, Secrets & Services

Once all 5 VMs are booted and reachable over SSH, complete the service wiring in order:

### 3.1 Generate Separate SSH Keys per Role

1. On `deploy-host`, generate a dedicated **read-only Git deploy key** for pulling your config repository and add its public key to your repository's Deploy Keys (read-only).
2. On `mcp-host`, generate a **read-write Git deploy key** (so `carve_open_pr` can push feature branches) and add its public key to your repository's Deploy Keys (allow write access).
3. On `mcp-host`, generate a dedicated **deploy-RPC SSH key** and pin its public key in `deploy-host`'s `~/.ssh/authorized_keys` with the forced command `command="/usr/local/bin/carve-deploy-rpc",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`.

### 3.2 Store Secrets Safely (Hidden Prompt)

On `mcp-host`, store your Fine-Grained GitHub PAT in `/etc/carve/github.env` (`0600`) without echoing it into shell history:

```bash
sudo mkdir -p /etc/carve
read -rsp "Paste GitHub PAT: " GH_PAT && echo
printf 'CARVE_GITHUB_TOKEN=%s\n' "$GH_PAT" | sudo tee /etc/carve/github.env >/dev/null
unset GH_PAT
sudo chmod 0600 /etc/carve/github.env
```

On `deploy-host`, store your ASAv SSH/enable credentials in `/etc/carve/secrets.env` (`0600`) using the same hidden-input pattern.

### 3.3 Start Services

1. Enable and start `carve-mcp.service` on `mcp-host` (see [MCP Server & Client Setup](../gitops-mcp/mcp-server.md)).
2. Register the self-hosted CI runner on `ci-runner` (see [CI Validation Gates](../gitops-mcp/ci-gates.md)).
3. Install `/usr/local/bin/carve-deploy-rpc` on `deploy-host` (see [Deploy Server RPC Contract](../gitops-mcp/deploy-rpc.md)).

## 4. Verify the 5-VM Lab

Once all VMs are up and CARVE is installed on `carve-deploy`, `carve-ci`, and `carve-mcp`, run three quick checks from your host:

```bash
# 1. Dedicated deploy server: read-only drift check against asav-staging (via your lab management port)
ssh -i lab/ssh/carve_lab_ed25519 -p 2231 carve@127.0.0.1 \
  'source /etc/carve/secrets.env && /opt/carve/venv/bin/carve verify --config-dir /opt/carve-config --env staging'

# 2. Isolated CI runner: offline validation only (confirm no secrets file exists)
ssh -i lab/ssh/carve_lab_ed25519 -p 2232 carve@127.0.0.1 \
  'test ! -e /etc/carve/secrets.env && /opt/carve/venv/bin/carve validate --config-dir /opt/carve-config'

# 3. MCP server: verify SSE endpoint responds on localhost
curl -sS -I --max-time 2 http://127.0.0.1:8080/sse
```

---

## 5. Run an End-to-End GitOps MCP Smoke Test

1. Connect your MCP client to `http://<mcp-host>:8080/sse` and confirm all **12 tools** are listed.
2. Ask your AI assistant to propose adding a test network object (e.g., `LAB_SMOKE_HOST` at `192.0.2.55`) on `asav-staging`.
3. Review the YAML diff and live CLI plan returned by `carve_propose_change`.
4. Approve opening the Pull Request (`carve_open_pr`) and verify `carve_pr_status` reports `checks_status: "success"`.
5. Approve `carve_merge_and_deploy` and confirm `deploy-host` takes an ASA snapshot, applies the commands, runs `write memory`, and verifies `in_sync: true` with `0 drift`.

## 6. Troubleshooting & Operational Notes

### 6.1 ASAv Serial Console & SSH First-Boot Delay
- On Apple Silicon (TCG software emulation), Cisco ASAv 9.20 takes approximately **3–5 minutes** to complete its first boot, generate RSA/ECDSA host keys, and bring up `Management0/0`. Watch the serial console (`telnet 127.0.0.1 5001`) until the `asav-staging>` prompt appears before running `carve plan`.
- On Linux `x86_64` with KVM (`-accel kvm -cpu host`), ASAv boots in under 60 seconds.

### 6.2 Cloud-Init `cidata` ISO Not Detected on macOS
- Never pass `-hfs` to `hdiutil makehybrid` when generating `seed.iso`. Linux `cloud-init` expects a pure ISO9660/Joliet volume labeled `cidata`.

### 6.3 Verifying Forced-Command Isolation on `deploy-host`
- Confirm that `mcp-host` cannot open an interactive shell on `deploy-host`:
  ```bash
  ssh -i ~/.ssh/carve_deploy_rpc_ed25519 carve@<DEPLOY_HOST> "id"
  ```
  Because `authorized_keys` pins `command="/usr/local/bin/carve-deploy-rpc"`, `deploy-host` executes only the JSON RPC wrapper and rejects arbitrary shell commands.

### 6.4 Keeping Secrets Out of Logs and Git
- Use `read -rsp` (hidden input) whenever writing tokens or passwords into `/etc/carve/*.env` (`0600`).
- Confirm `/var/lib/carve-mcp` contains zero tokens or passwords after running an end-to-end test.
- See [Integrations & Extras](../extras/index.md) to upgrade from `env` files to [GPG](../extras/secrets-gpg.md), [SOPS](../extras/secrets-sops.md), or [HashiCorp Vault](../extras/secrets-vault.md).
