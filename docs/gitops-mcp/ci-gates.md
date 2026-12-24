# CI Validation Gates

Running `carve validate` as a required Pull Request check guarantees that broken YAML, schema violations, or dangling cross-section references can never reach `main` — without giving CI any SSH access or firewall credentials.

## 7.3 Choosing a CI/CD Runner: GitHub Actions vs. GitLab Runner vs. Jenkins

Because `carve validate` is 100% offline, your CI runner needs **zero firewall credentials** and **zero network reachability to firewall management interfaces**. Pick the runner that matches where your config repository lives:

| Option | RAM & Runtime Footprint | Networking Model | Secrets Exposure | Pipeline File | Best Fit |
|---|---|---|---|---|---|
| **GitHub Actions self-hosted runner** | Light (~1–1.5 GB RAM; .NET/Node agent, no web UI) | Outbound HTTPS only (polls GitHub; no inbound ports) | None required for `carve validate` | `.github/workflows/validate.yml` | Teams hosting configs on GitHub who want native PR status checks with minimal overhead |
| **GitLab Runner** | Very light (~512 MB–1 GB RAM; single Go binary) | Outbound HTTPS only (polls GitLab; no inbound ports) | None required for `carve validate` | `.gitlab-ci.yml` | Teams using GitLab.com or self-hosted GitLab with shell or Docker executors |
| **Jenkins** | Heavier (~2 GB+ RAM; JVM controller + web UI + plugins) | Inbound HTTP/HTTPS UI + webhook or SCM polling | None required for `carve validate` | `Jenkinsfile` | Enterprises already standardized on Jenkins pipelines and RBAC |

---

## 7.4 CI PR Gate — GitHub Actions Self-Hosted Runner

If your config repository is on GitHub and you want validation to run on your own Linux VM (or in a private network without opening inbound ports), install the GitHub Actions self-hosted runner on a dedicated `carve-ci` host with **no firewall secrets**:

1. **Download and extract the runner** (pick `arm64` or `x64` to match your VM architecture; check the latest release version in GitHub under **Settings → Actions → Runners → New self-hosted runner**):

```bash
sudo mkdir -p /opt/actions-runner && sudo chown "$USER":"$USER" /opt/actions-runner
cd /opt/actions-runner

# Example for Linux x64 (replace x64 with arm64 on ARM64 hosts, and use the current version)
RUNNER_VER="2.323.0"
curl -fsSLO "https://github.com/actions/runner/releases/download/v${RUNNER_VER}/actions-runner-linux-x64-${RUNNER_VER}.tar.gz"
tar xzf "actions-runner-linux-x64-${RUNNER_VER}.tar.gz"
sudo ./bin/installdependencies.sh
```

2. **Register the runner and start it as a `systemd` service** using the short-lived registration token from GitHub:

```bash
./config.sh \
  --url https://github.com/<YOUR_ORG>/<YOUR_CONFIG_REPO> \
  --token <RUNNER_TOKEN> \
  --name carve-ci \
  --labels self-hosted,linux,carve-ci \
  --unattended

sudo ./svc.sh install "$USER"
sudo ./svc.sh start
```

3. **Add `.github/workflows/validate.yml` to your config repository.** To run on your self-hosted VM, set `runs-on: [self-hosted, linux, carve-ci]` (or use `runs-on: ubuntu-latest` for GitHub-hosted runners):

```yaml
name: Validate Firewall Config
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  validate:
    runs-on: [self-hosted, linux, carve-ci]
    steps:
      - uses: actions/checkout@v4
      - name: Install CARVE and validate
        run: |
          python3 -m venv .ci-venv
          .ci-venv/bin/pip install --quiet carve
          .ci-venv/bin/carve validate --config-dir .
      - name: Clean up venv
        if: always()
        run: rm -rf .ci-venv
```

> **Security note:** Keep `/etc/carve/secrets.env` off the `carve-ci` runner. Only use self-hosted runners with **private** repositories so untrusted fork pull requests cannot execute arbitrary code on your VM.

---

## 7.5 CI PR Gate — GitLab Runner

For GitLab.com or self-hosted GitLab instances, `gitlab-runner` runs as a single lightweight Go binary with either a `shell` or `docker` executor and **zero firewall secrets**:

1. **Install GitLab Runner** (Debian/Ubuntu example):

```bash
curl -fsSL https://packages.gitlab.com/install/repositories/runner/gitlab-runner/script.deb.sh | sudo bash
sudo apt-get install -y gitlab-runner
```

2. **Register the runner** using an authentication token created under **Settings → CI/CD → Runners → New project runner**:

```bash
# Shell executor (uses python3 installed on the VM)
sudo gitlab-runner register \
  --non-interactive \
  --url https://gitlab.example.com/ \
  --token <GITLAB_TOKEN> \
  --executor shell \
  --description "carve-ci"

# Or Docker executor (clean container per job):
# sudo gitlab-runner register --non-interactive --url https://gitlab.example.com/ \
#   --token <GITLAB_TOKEN> --executor docker --docker-image python:3.12-slim \
#   --description "carve-ci-docker"

sudo systemctl enable --now gitlab-runner
```

3. **Add `.gitlab-ci.yml` to your config repository:**

```yaml
stages:
  - validate

validate_config:
  stage: validate
  image: python:3.12-slim
  tags:
    - carve-ci
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == "main"'
  script:
    - python3 -m venv .ci-venv
    - .ci-venv/bin/pip install --quiet carve
    - .ci-venv/bin/carve validate --config-dir .
  after_script:
    - rm -rf .ci-venv
```

---

## 7.6 CI PR Gate — Jenkins

If your organisation already runs Jenkins, size the controller VM with at least **2 GB RAM** for the JVM and plugins, create a **Pipeline** (or **Multibranch Pipeline**) job pointed at `<YOUR_ORG>/<YOUR_CONFIG_REPO>`, and keep firewall credentials out of Jenkins.

Add a declarative `Jenkinsfile` at the root of your config repository:

```groovy
pipeline {
    agent any
    stages {
        stage('Setup CARVE') {
            steps {
                sh '''
                    python3 -m venv .ci-venv
                    .ci-venv/bin/pip install --quiet carve
                '''
            }
        }
        stage('Validate Config Repo') {
            steps {
                sh '.ci-venv/bin/carve validate --config-dir .'
            }
        }
    }
    post {
        always {
            sh 'rm -rf .ci-venv'
        }
    }
}
```

---

## Complete Companion CI/CD Pipeline Helpers

For full end-to-end pipelines combining offline PR validation with guarded deploy stages, runner isolation, and log retention, see:

- **[GitHub Actions Helper](../extras/ci-github-actions.md)**
- **[GitLab CI Helper](../extras/ci-gitlab.md)**
- **[Jenkins Helper](../extras/ci-jenkins.md)**
