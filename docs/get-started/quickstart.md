# Quickstart

!!! tip "Start here for ASA YAML syntax"
    Need to see how a specific ASA feature (interfaces, OSPF, NAT, ACLs, site-to-site or remote-access VPN) is written in YAML and where to place it? Open the **[Cisco ASA Configuration Reference](../asa-reference/index.md)** or jump straight to **[Task Recipes](../asa-reference/recipes.md)**.

This quickstart walks through the core CARVE loop on a single Cisco ASA firewall: **validate &rarr; plan &rarr; apply &rarr; verify &rarr; re-plan (idempotency)**.

## 1. Create a Minimal Config Repository

```text
my-asa-config/
├── carve.yaml
└── config/
    └── devices/
        └── fw-01.yaml
```

`carve.yaml`:

```yaml
platform: cisco_asa
secrets:
  backend: env
snapshot:
  enabled: true
  keep: 10
```

`config/devices/fw-01.yaml`:

```yaml
metadata:
  hostname: fw-01
  host: 192.0.2.10
  port: 22
  platform: cisco_asa
  asa_version: "9.20"
  environment: lab
  username: "{{ secret:ASA_USER }}"
  password: "{{ secret:ASA_PASS }}"
  enable_secret: "{{ secret:ASA_ENABLE }}"

ntp:
  servers:
    - host: 192.0.2.20
      interface: management
      prefer: true

object-network:
  objects:
    - name: APP_WEB_VIP
      type: host
      value: 192.0.2.50
      description: Managed by CARVE
```

Export the credentials into your shell environment (never commit plaintext secrets to Git):

```bash
export CARVE_SECRET_ASA_USER="carve"
export CARVE_SECRET_ASA_PASS="your-ssh-password"
export CARVE_SECRET_ASA_ENABLE="your-enable-secret"
```

## 2. Validate Offline

Check YAML syntax, Draft 2020-12 JSON Schemas, and cross-section references without touching the firewall:

```bash
carve validate -c ./my-asa-config --host fw-01
```

## 3. Compute a Read-Only Plan

Connect over SSH, fetch only the managed sections, compute the exact CLI diff, and save a hash-locked plan file:

```bash
carve plan -c ./my-asa-config --host fw-01 --out /tmp/fw-01-plan.json
```

Review the operator summary table, risk flags, and exact ASA CLI commands before changing anything.

## 4. Apply the Reviewed Plan

First preview with `--dry-run`, then apply for real. CARVE takes a snapshot on `disk0:`, applies commands in Two-Phase DAG order, verifies zero drift, and runs verified `write memory`:

```bash
# Preview without mutating the firewall
carve apply -c ./my-asa-config --host fw-01 --plan-file /tmp/fw-01-plan.json --dry-run

# Execute live apply with audit logging
carve apply -c ./my-asa-config --host fw-01 --plan-file /tmp/fw-01-plan.json --log-dir ./logs
```

## 5. Verify & Prove Idempotency

```bash
# Confirm live running-config matches YAML with zero drift
carve verify -c ./my-asa-config --host fw-01

# Re-plan to confirm 0 adds, 0 updates, 0 deletes
carve plan -c ./my-asa-config --host fw-01
```

## Next Steps

- Scale to multiple environments and device groups in [Layering & Merging](../user-guide/layering.md).
- Onboard an existing firewall with [Brownfield Import](../user-guide/importing.md).
- Set up automated PR gates and AI-assisted workflows in [GitOps & MCP](../gitops-mcp/deployment-models.md).
