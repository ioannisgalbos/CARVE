# GitHub Actions Helper

This companion workflow shows a complete, production-ready **GitHub Actions** pipeline for your private CARVE config repository:

1. **Pull Request validation (`validate`)** — runs offline `carve validate` with **zero firewall access and zero secrets**.
2. **Guarded deployment (`deploy`)** — runs only on `main` inside a protected GitHub Environment (requiring human approval) on an isolated self-hosted deploy runner, archiving the redacted `plan.json` and audit log.

## GitHub-Hosted vs. Self-Hosted Runners

| Job | Recommended Runner | Why? |
|---|---|---|
| **`validate` (PR gate)** | `ubuntu-latest` **or** isolated `[self-hosted, carve-ci]` | `carve validate` is 100% offline. Use `ubuntu-latest` if your repo is allowed to install `carve` from GitHub/PyPI; use a dedicated `ci-runner` VM if you require private PyPI mirrors or air-gapped networks. |
| **`deploy` (post-merge)** | `[self-hosted, carve-deploy]` | Must reach private ASA management interfaces and read secrets on `deploy-host`. Never run untrusted PR jobs on this runner. |

## Complete Companion Workflow (`.github/workflows/carve-gitops.yml`)

```yaml
name: CARVE GitOps Pipeline

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
  workflow_dispatch:
    inputs:
      host:
        description: "Target firewall hostname (e.g. asav-staging)"
        required: true
        default: "asav-staging"

permissions:
  contents: read

concurrency:
  group: carve-${{ github.ref }}
  cancel-in-progress: false

jobs:
  validate:
    name: Validate CARVE Config (Offline)
    runs-on: ubuntu-latest   # Or: [self-hosted, linux, carve-ci]
    steps:
      - uses: actions/checkout@v7

      - uses: actions/setup-python@v7
        with:
          python-version: "3.13"

      - name: Install CARVE
        run: |
          python -m pip install --upgrade pip
          pip install "git+https://github.com/ioannisgalbos/CARVE.git@main"

      - name: Validate all layered YAML configs
        run: carve validate -c . --json

  plan-and-deploy:
    name: Plan & Apply (Protected Environment)
    needs: validate
    if: github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch')
    runs-on: [self-hosted, linux, carve-deploy]
    environment:
      name: staging   # Configure Required Reviewers in Settings -> Environments
    steps:
      - uses: actions/checkout@v7

      - name: Compute hash-locked plan
        env:
          TARGET_HOST: ${{ github.event.inputs.host || 'asav-staging' }}
        run: |
          mkdir -p artifacts logs
          /srv/carve/.venv/bin/carve plan -c . --host "$TARGET_HOST" --out artifacts/plan.json

      - name: Apply reviewed plan with audit log
        env:
          TARGET_HOST: ${{ github.event.inputs.host || 'asav-staging' }}
        run: |
          /srv/carve/.venv/bin/carve apply -c . \
            --host "$TARGET_HOST" \
            --plan-file artifacts/plan.json \
            --log-dir logs

      - name: Verify zero drift
        env:
          TARGET_HOST: ${{ github.event.inputs.host || 'asav-staging' }}
        run: /srv/carve/.venv/bin/carve verify -c . --host "$TARGET_HOST"

      - name: Retain redacted plan and audit logs
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: carve-deploy-${{ github.run_id }}
          path: |
            artifacts/plan.json
            logs/
          retention-days: 30
```

!!! note "See Also"
    For minimal PR-gate-only snippets across GitHub Actions, GitLab, and Jenkins, see [CI Validation Gates](../gitops-mcp/ci-gates.md).
