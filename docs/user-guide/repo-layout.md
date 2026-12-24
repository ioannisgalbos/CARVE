# Config Repository Layout

CARVE separates the `carve` Python engine from your organization's declarative configuration repository. Keep the configuration repository private in Git with branch protection and PR reviews.

## 2.2 The user's GitOps config repository

```text
carve-config/                            # user's Git repository (desired state)
├── carve.yaml                           # project settings: platform, secret backend, snapshot retention
├── inventory.yaml                       # devices: hostname, mgmt address, port, env, groups, platform
├── config/
│   ├── defaults/                        # baseline shared by every device
│   │   ├── ntp.yaml
│   │   ├── ssh.yaml
│   │   ├── logging.yaml
│   │   ├── snmp.yaml
│   │   └── objects.yaml
│   ├── envs/                            # per-environment overrides
│   │   ├── lab/
│   │   │   ├── ntp.yaml
│   │   │   └── logging.yaml
│   │   ├── staging/
│   │   └── prod/
│   ├── groups/                          # per-role or per-site overrides
│   │   ├── vpn-edge/
│   │   │   ├── group-policies.yaml
│   │   │   ├── tunnel-groups.yaml
│   │   │   └── dap.yaml
│   │   └── dc-firewall/
│   │       ├── access-lists.yaml
│   │       └── nat.yaml
│   └── devices/                         # per-device configuration (highest precedence)
│       ├── lab-asav1.yaml
│       └── vpn-prod-01.yaml
├── files/                               # artefacts pushed over SCP
│   ├── dap/dap.xml
│   ├── anyconnect-profiles/
│   └── images/
├── secrets/
│   ├── secrets.gpg.yaml                 # or secrets.sops.yaml; never plaintext
│   └── README.md
├── schemas/                             # pinned copy of CARVE JSON Schemas for editor support
├── plans/                               # optional: reviewed plan files for "apply --plan"
├── .github/workflows/carve.yml          # CI: validate on every PR, plan on PR, apply on merge
└── README.md
```

## Related Guides

- [Layering & Merging](layering.md) — How `defaults/`, `envs/`, `groups/`, and `devices/` combine at runtime.
- [Secrets & Backends](secrets.md) — Keeping credentials out of Git with `{{ secret:<KEY> }}`.
- [Configuration Schema](../reference/config-schema.md) — Full `carve.yaml` and device `metadata` reference.
