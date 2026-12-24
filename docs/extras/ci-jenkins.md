# Jenkins Helper

This companion declarative `Jenkinsfile` integrates CARVE into **Jenkins** with strict agent separation, Jenkins credentials binding, an interactive human **`input` approval gate** between `plan` and `apply`, and archived audit logs.

## Complete Companion Pipeline (`Jenkinsfile`)

```groovy
pipeline {
  agent none

  options {
    disableConcurrentBuilds()
    timestamps()
    buildDiscarder(logRotator(numToKeepStr: '30'))
  }

  parameters {
    string(name: 'TARGET_HOST', defaultValue: 'asav-staging', description: 'Target CARVE firewall hostname')
  }

  stages {
    stage('Validate (Offline)') {
      agent { label 'carve-ci' }   // Unprivileged agent: zero firewall access or secrets
      steps {
        sh '/srv/carve-ci/.venv/bin/carve validate -c . --json'
      }
    }

    stage('Plan (Read-Only)') {
      when { branch 'main' }
      agent { label 'carve-deploy' }   // Isolated deploy agent with management-VLAN access
      environment {
        CARVE_SECRET_ASA_USER   = credentials('carve-asa-staging-user')
        CARVE_SECRET_ASA_PASS   = credentials('carve-asa-staging-pass')
        CARVE_SECRET_ASA_ENABLE = credentials('carve-asa-staging-enable')
      }
      steps {
        sh '''
          mkdir -p artifacts
          /srv/carve/.venv/bin/carve plan -c . --host "${TARGET_HOST}" --out artifacts/plan.json
        '''
        stash name: 'carve-plan', includes: 'artifacts/plan.json'
        archiveArtifacts artifacts: 'artifacts/plan.json', fingerprint: true
      }
    }

    stage('Approve Apply') {
      when { branch 'main' }
      steps {
        timeout(time: 30, unit: 'MINUTES') {
          input(
            message: "Review archived plan.json and approve apply to ${params.TARGET_HOST}?",
            ok: 'Apply Plan',
            submitter: 'netops-approvers'
          )
        }
      }
    }

    stage('Apply & Verify') {
      when { branch 'main' }
      agent { label 'carve-deploy' }
      environment {
        CARVE_SECRET_ASA_USER   = credentials('carve-asa-staging-user')
        CARVE_SECRET_ASA_PASS   = credentials('carve-asa-staging-pass')
        CARVE_SECRET_ASA_ENABLE = credentials('carve-asa-staging-enable')
      }
      steps {
        unstash 'carve-plan'
        sh '''
          mkdir -p logs
          /srv/carve/.venv/bin/carve apply -c . \
            --host "${TARGET_HOST}" \
            --plan-file artifacts/plan.json \
            --log-dir logs
          /srv/carve/.venv/bin/carve verify -c . --host "${TARGET_HOST}"
        '''
      }
      post {
        always {
          archiveArtifacts artifacts: 'logs/*.log', allowEmptyArchive: true
        }
      }
    }
  }
}
```

## Security & Operations Notes

- Notice `agent none` at the top level: the **`Approve Apply`** stage holds **zero build executors** while waiting for human approval.
- Use `plan_hash` locking (`--plan-file artifacts/plan.json`) so if someone modifies the firewall out-of-band during the approval window, `carve apply` refuses to proceed.
- For Vault or SOPS instead of Jenkins `credentials()`, configure `secrets.backend: vault` or `sops` in `carve.yaml` on the `carve-deploy` agent.
