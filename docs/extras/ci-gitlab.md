# GitLab CI Helper

This companion `.gitlab-ci.yml` implements a three-stage GitOps pipeline on **GitLab CI**:

1. **`validate`** — runs offline on an unprivileged `carve-ci` runner (zero firewall credentials).
2. **`plan`** — runs on protected `main` on a dedicated `carve-deploy` runner and saves the redacted `plan.json` artifact.
3. **`apply`** — gated by `when: manual` inside a **Protected Environment**, applying the exact `plan.json` from the `plan` stage and running `carve verify`.

## Complete Companion Pipeline (`.gitlab-ci.yml`)

```yaml
stages:
  - validate
  - plan
  - apply

variables:
  TARGET_HOST: "asav-staging"

validate_config:
  stage: validate
  tags:
    - carve-ci          # Unprivileged runner: zero secrets, no firewall network access
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  script:
    - /srv/carve-ci/.venv/bin/carve validate -c . --json

plan_staging:
  stage: plan
  tags:
    - carve-deploy      # Privileged deploy runner inside management VLAN
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  script:
    - mkdir -p artifacts
    - /srv/carve/.venv/bin/carve plan -c . --host "$TARGET_HOST" --out artifacts/plan.json
  artifacts:
    paths:
      - artifacts/plan.json
    expire_in: 7 days

apply_staging:
  stage: apply
  tags:
    - carve-deploy
  environment:
    name: staging       # Protect this environment in Settings -> CI/CD -> Environments
  needs:
    - job: plan_staging
      artifacts: true
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
      when: manual
  script:
    - mkdir -p logs
    - /srv/carve/.venv/bin/carve apply -c . --host "$TARGET_HOST" --plan-file artifacts/plan.json --log-dir logs
    - /srv/carve/.venv/bin/carve verify -c . --host "$TARGET_HOST"
  artifacts:
    when: always
    paths:
      - logs/
    expire_in: 30 days
```

## Key Isolation Tips

- Lock the `carve-deploy` runner to **protected branches only** (`Protected: true` in GitLab Runner settings) so Merge Request pipelines can never schedule jobs on it.
- Keep secrets in [HashiCorp Vault](secrets-vault.md), [SOPS](secrets-sops.md), or [GPG](secrets-gpg.md) on `deploy-host` rather than unprotected project CI variables.
