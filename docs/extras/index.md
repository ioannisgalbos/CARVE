# Integrations & Extras

CARVE's core engine ships with built-in pluggable secret backends (`env`, `gpg`, `sops`, `vault`) and Draft 2020-12 JSON Schema export (`carve schema`), and pairs cleanly with external CI/CD runners, editors, and post-merge documentation pipelines.

![End-to-End GitOps, Secrets, CI/CD & Autodocumentation Flow](../assets/images/gitops-secrets-flow.svg#only-light)
![End-to-End GitOps, Secrets, CI/CD & Autodocumentation Flow](../assets/images/gitops-secrets-flow-dark.svg#only-dark)

## Scenario Matrix: Which Integration Should You Use?

| Guide | Type | Problem Solved | Best Fit | Security Boundary |
|---|---|---|---|---|
| **[GPG Secrets Workflow](secrets-gpg.md)** | Built-in backend (`gpg`) | Encrypt a YAML secrets file in Git with no external secret server | Solo operators & small teams already using GnuPG | Decryption key lives only on operator workstations / `deploy-host`; CI never decrypts |
| **[SOPS Secrets Workflow](secrets-sops.md)** | Built-in backend (`sops`) | Encrypt only values (keeping keys readable) for clean PR diffs with `age` or GPG | Small-to-mid GitOps teams wanting reviewable encrypted diffs | `age`/GPG/KMS decryption key stays on `deploy-host`; CI validates YAML without decrypting |
| **[HashiCorp Vault Workflow](secrets-vault.md)** | Built-in backend (`vault`) | Centralize secret storage, audit trails, and AppRole rotation via KV v2 | Multi-team & enterprise production environments | Short-lived AppRole token on `deploy-host` with read-only KV v2 policy |
| **[JSON Schema & Editor Validation](json-schema-ide.md)** | Built-in `carve schema` + IDE companion | Real-time autocomplete & typo detection in VS Code and pre-flight CI checks | Every CARVE user authoring YAML | 100% offline; zero secrets or device access |
| **[Autodocumentation & Network Maps](autodoc-network-maps.md)** | Companion Python recipe | Auto-generate Markdown inventories, zone matrices, and Mermaid/Graphviz maps from Git YAML | Teams wanting always-up-to-date network docs in GitHub Pages / Zensical | Runs offline against Git YAML only; never touches live devices or secrets |
| **[GitHub Actions Helper](ci-github-actions.md)** | Companion CI workflow | Automated PR validation, self-hosted runner isolation, and guarded deploy jobs | Teams hosting config repos on GitHub | Unprivileged CI validates PRs; separate protected environment triggers deploys |
| **[GitLab CI Helper](ci-gitlab.md)** | Companion CI workflow | Validate/plan stages, protected environments, manual apply gates, and artifact reports | Teams hosting config repos on GitLab | Runner tags isolate untrusted PR jobs from privileged deploy runners |
| **[Jenkins Helper](ci-jenkins.md)** | Companion `Jenkinsfile` | Declarative pipeline with credentials binding, interactive `input` approval gate, and archived logs | Enterprise networks standardized on Jenkins | Separate unprivileged validate agent and credentialed deploy agent |

!!! note "Built-In Features vs. Companion Recipes"
    The **secret backends** (`env`, `gpg`, `sops`, `vault`) and **`carve schema`** are built directly into CARVE. The **editor wiring**, **autodocumentation script**, and **CI/CD pipeline templates** are companion workflows showing how to combine CARVE with standard external tools.
