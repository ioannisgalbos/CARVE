# 5-VM Reference Lab Architecture

To test the complete GitOps + CI + Deploy Server + MCP workflow locally on a single laptop or Linux workstation, CARVE defines a **5-VM reference lab** that mirrors a segmented production topology.

![CARVE 5-VM Reference Lab Topology and Trust Boundaries](../assets/images/lab-topology.svg#only-light)
![CARVE 5-VM Reference Lab Topology and Trust Boundaries](../assets/images/lab-topology-dark.svg#only-dark)

## Trust Boundaries & Secret Isolation Matrix

| VM | Role | Holds Firewall SSH Write Creds? | Holds Git Push / PAT? | Reaches Live Firewalls? |
|---|---|---|---|---|
| **`asav-staging`** | Pre-production Cisco ASAv 9.20 firewall | Target device | No | — |
| **`asav-prod`** | Production-simulation Cisco ASAv 9.20 firewall | Target device | No | — |
| **`deploy-host`** | Privileged deploy server (`carve-deploy` & `carve-deploy-rpc`) | **Yes** (`0600` env / GPG / SOPS / Vault) | Read-only Git deploy key | **Yes** (SSH/SCP) |
| **`ci-runner`** | Unprivileged self-hosted CI runner (`carve validate`) | **No (zero secrets)** | Runner registration only | **No** |
| **`mcp-host`** | AI / MCP SSE server (`carve-mcp`, 12 tools) | **No** (calls `carve-deploy-rpc` over forced-command SSH) | Read-write Git deploy key + Fine-Grained PAT | **No** (or optional read-only user) |

!!! info "Core CARVE Architecture vs. Local QEMU Lab Scaffolding"
    In a routed production network, each host reaches the others directly over private IPs and standard ports (`22`, `8080`, `443`) controlled by firewall ACLs.
    When running all 5 VMs inside user-mode QEMU SLIRP networking on a single laptop, host loopback port forwards (`:2221`, `:2222`, `:2251–2253`, `:8080`) are used purely as local lab scaffolding. **Do not replicate localhost port forwarders in production.**


