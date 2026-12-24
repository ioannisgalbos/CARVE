# 5-VM Reference Lab Architecture

To test the complete GitOps + CI + Deploy Server + MCP workflow locally on a single laptop or Linux workstation, CARVE defines a **5-VM reference lab** that mirrors a segmented production topology.

## Topology Diagram

```mermaid
flowchart LR
    subgraph Host["Workstation / Laptop (macOS, Linux, or Windows WSL2)"]
        AI["AI Assistant / MCP Client"]
    end

    subgraph VMs["5-VM Reference Lab"]
        MCP["mcp-host<br/>carve-mcp (HTTP/SSE :8080)<br/>No firewall SSH keys"]
        CI["ci-runner<br/>Self-hosted CI runner<br/>Offline carve validate only"]
        DEPLOY["deploy-host<br/>carve-deploy + carve-deploy-rpc<br/>Holds ASA write creds"]
        STG["asav-staging<br/>Cisco ASAv 9.20<br/>Staging firewall"]
        PRD["asav-prod<br/>Cisco ASAv 9.20<br/>Production firewall"]
    end

    GH[("GitHub / GitLab<br/>Config Repo + PRs")]

    AI -->|HTTP/SSE| MCP
    MCP -->|PRs & Status| GH
    GH -->|PR Trigger| CI
    MCP -->|SSH Forced Command<br/>carve-deploy-rpc| DEPLOY
    DEPLOY -->|Git Pull| GH
    DEPLOY -->|SSH / SCP| STG
    DEPLOY -->|SSH / SCP| PRD
```

!!! info "Core Production Requirements vs. Local QEMU Lab Plumbing"
    In a real routed network, each host reaches the others directly over standard routable IPs and ports (`22`, `8080`, `443`).
    When running all 5 VMs inside user-mode QEMU SLIRP networking on a single laptop, local port-forwarding bridges are used purely to let isolated VMs talk to one another through the host loopback. **Do not replicate localhost port forwarders in production** — use normal routed network ACLs and firewalls instead.

## 8.1 Reference 5-VM Lab Architecture, Sizing & Ports

```text
                        ┌──────────────────────────────────────────────┐
                        │        Host Workstation (127.0.0.1)          │
                        │   SSH: :2221,:2222 (ASAv)  :2231-:2233 (VM)  │
                        │   MCP SSE: http://127.0.0.1:8080/sse         │
                        └──────┬───────────────┬───────────────┬───────┘
                               │               │               │
           ┌───────────────────┘               │               └───────────────────┐
           ▼                                   ▼                                   ▼
  ┌──────────────────┐               ┌──────────────────┐               ┌──────────────────┐
  │   carve-deploy   │               │     carve-ci     │               │    carve-mcp     │
  │ Ubuntu 24.04 LTS │               │ Ubuntu 24.04 LTS │               │ Ubuntu 24.04 LTS │
  │ :2231 -> 22      │               │ :2232 -> 22      │               │ :2233 -> 22      │
  │ /etc/carve/      │               │ Runner agent     │               │ :8080 -> 8080    │
  │   secrets.env    │               │ ZERO secrets     │               │ carve-mcp.service│
  └────────┬─────────┘               │ Outbound HTTPS   │               └────────┬─────────┘
           │                         └──────────────────┘                        │
           │   via your hypervisor bridge or host port forward                          │
           └──────────────────────────┬──────────────────┬───────────────────────┘
                                      ▼                  ▼
                            ┌──────────────────┐ ┌──────────────────┐
                            │   asav-staging   │ │    asav-prod     │
                            │  Cisco ASAv x64  │ │  Cisco ASAv x64  │
                            │   :2221 -> 22    │ │   :2222 -> 22    │
                            │  Day-0 seed ISO  │ │  Day-0 seed ISO  │
                            └──────────────────┘ └──────────────────┘
```

| VM | OS / Base Image | Sizing (vCPU / RAM / Disk) | Host Port Forwards | Role & Secrets |
|---|---|---|---|---|
| `asav-staging` | Cisco ASAv (`x86_64`, `qcow2`) | 1 vCPU / 2048 MB / CoW overlay | `127.0.0.1:2221 → 22`, serial `:5001` | Staging firewall bootstrapped via Day-0 ISO |
| `asav-prod` | Cisco ASAv (`x86_64`, `qcow2`) | 1 vCPU / 2048 MB / CoW overlay | `127.0.0.1:2222 → 22`, serial `:5002` | Production firewall (can be stopped when RAM is tight) |
| `carve-deploy` | Ubuntu 24.04 LTS Cloud Image | 1 vCPU / 1024 MB / 10 GB CoW | `127.0.0.1:2231 → 22`, serial `:5011` | Dedicated deploy host; holds `/etc/carve/secrets.env` (`0600`) |
| `carve-ci` | Ubuntu 24.04 LTS Cloud Image | 2 vCPU / 1536 MB / 10 GB CoW | `127.0.0.1:2232 → 22`, serial `:5012` | Offline CI runner (2048 MB+ if using Jenkins); **zero secrets** |
| `carve-mcp` | Ubuntu 24.04 LTS Cloud Image | 1 vCPU / 1024 MB / 8 GB CoW | `127.0.0.1:2233 → 22`, `127.0.0.1:8080 → 8080` | MCP SSE server (`carve-mcp.service`); holds `/etc/carve/secrets.env` |

**Two key bootstrap concepts shared across all platforms:**

1. **ASAv Day-0 ISO (`day0-config`):** Attaching a small ISO9660 volume containing a single `day0-config` file lets ASAv auto-configure `Management0/0`, SSH, local credentials, and `enable` password on first boot without manual console typing.
2. **Linux `NoCloud` cloud-init ISO (`cidata`):** Ubuntu cloud images read `user-data` and `meta-data` from an attached ISO labeled `cidata`, creating the `carve` user, injecting your lab SSH key, and installing Python and Git automatically on first boot.
3. **QEMU user-mode (`SLIRP`) networking:** Each VM runs unprivileged behind QEMU's built-in NAT (`10.0.2.0/24`). From inside any guest VM, the hypervisor's user-mode gateway reaches the host's loopback interface — so `carve-deploy` and `carve-mcp` reach `asav-staging` at `<HOST_GATEWAY>:2221` and `asav-prod` at `<HOST_GATEWAY>:2222` without requiring root privileges, bridges, or TUN/TAP setup.

## Next Steps

- Follow the numbered step-by-step build instructions in [Multi-Platform Lab Tutorial](tutorial.md).
- Read about redistribution constraints and the planned Lab Kit in [Reproducible Lab Kit Status](lab-kit.md).
