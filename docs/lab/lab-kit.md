# Reproducible Lab Kit & Archive Status

A common question is whether CARVE can distribute a single pre-built VM disk archive of the 5-VM lab for instant download. **A pre-built disk archive cannot be redistributed publicly**, and instead CARVE plans a lightweight, reproducible **Lab Kit** script bundle.

## Why a Pre-Built VM Disk Archive Cannot Be Distributed

1. **Proprietary Cisco ASAv licensing:** Cisco ASAv (`asav*.qcow2`) is proprietary, non-transferable software. Users must supply their own legally obtained ASAv image (for example, via Cisco Modeling Labs Personal or an entitled Cisco download).
2. **Embedded secrets and state:** Live VM disk overlays contain SSH host keys, deploy keys, GitHub tokens, runner registrations, and running configurations that must never be bundled or shared.
3. **Size and host architecture mismatch:** Full VM overlays exceed 10 GB and are tied to a single host OS/CPU architecture (e.g., macOS `arm64` HVF/TCG vs. Linux `x86_64` KVM).

## Planned Reproducible Lab Kit (~50–150 KB)

Rather than shipping opaque disk images, the planned **CARVE Lab Kit** will be a small, auditable bundle of scripts and templates that builds the 5-VM lab cleanly on any supported workstation:

- `bootstrap.sh` — Detects host OS/CPU (`macos-arm64`, `macos-x86_64`, `linux-x86_64-kvm`, `linux-arm64`), verifies prerequisites, downloads the matching Ubuntu 24.04 cloud image with SHA-256 verification, prompts for the path to your own ASAv `qcow2`, and generates fresh SSH keys and hidden-prompt secret files.
- Parameterized `lab.sh` — Starts, stops, and inspects all 5 VMs using the native hypervisor accelerator (HVF on macOS, KVM on Linux).
- Sanitized cloud-init & Day-0 ISO templates — Clean placeholder templates with zero hard-coded credentials.
- Guest service units & scripts — `carve-deploy`, `carve-deploy-rpc`, `carve-mcp.service`, and a starter config repository.
- `verify.sh` & `SHA256SUMS` — End-to-end health checks across all 5 VMs.

## Host Prerequisites

| Requirement | Minimum | Recommended |
|---|---|---|
| **RAM** | 8 GB (3-VM subset) | 16 GB (full 5-VM lab) |
| **Free disk** | 10 GB | 15+ GB |
| **OS** | macOS 13+, Ubuntu 22.04+, Debian 12+, Rocky/Alma 9+, or Windows 10/11 + WSL2 | macOS Apple Silicon or Linux `x86_64` with KVM |
| **Software** | QEMU, Python 3.11+, Git, GitHub/GitLab account | Same + Cisco CML Personal / entitled ASAv image |

!!! note "Using the Lab Today"
    Until the automated Lab Kit is published, follow the [Multi-Platform Lab Tutorial](tutorial.md) or [Single ASAv Quickstart](single-asav.md) to set up your local lab step by step.

## Personal Migration Backup (Private, Local-Only)

If you want to move **your own** local lab between two personal workstations of the same OS and CPU architecture (never for public sharing):

1. Stop all 5 VMs cleanly so qcow2 overlays are quiescent.
2. Exclude `/etc/carve/*.env`, SSH private keys, and CI runner registrations (or rotate them immediately after restoring).
3. Archive and encrypt locally with `tar` + `age` or `gpg`, and record a `SHA256SUMS` manifest:
   ```bash
   tar -cf - <LAB_DIR>/overlays <LAB_DIR>/seed | age -p -o carve-lab-backup.tar.age
   sha256sum carve-lab-backup.tar.age > carve-lab-backup.tar.age.sha256
   ```
4. Remember that qcow2 overlays reference their backing base image path (`qemu-img info <overlay>.qcow2`), and Cisco ASAv images remain subject to your Cisco license terms.
