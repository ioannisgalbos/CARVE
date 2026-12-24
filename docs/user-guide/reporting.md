# Operator Output, Logging & Reporting

CARVE provides two complementary output modes so human operators get scannable terminal tables while CI pipelines and AI agents get strict, deterministic JSON.

## Human-Readable Terminal Output (Default)

Without `--json`, CARVE renders aligned summary tables (`DeployTable`), status badges, elapsed durations, snapshot paths, restore instructions, and actionable error hints:

- **Automatic ANSI stripping:** Color and formatting codes are automatically stripped when stdout/stderr is not a TTY (such as CI logs or redirected files).
- **Plan file export (`--out <file>`):** `carve plan --out plan.json` prints the human-readable operator summary to stdout while writing the deterministic, secret-redacted plan JSON (with `plan_hash`) to `plan.json`.
- **Audit logging (`--log-dir <dir>`):** `carve apply --log-dir ./logs` writes a plain-text, ANSI-free, secret-redacted `deploy_YYYYMMDD_HHMMSS.log` file capturing the deploy and verify tables, exact commands sent, and rollback instructions.

---

## 3.3 Example operator output and `carve plan --json`

By default, `carve` renders aligned operator tables with status badges, durations, snapshot/restore hints, and automatic ANSI stripping when piped or redirected. Pass `--out <path>` on `carve plan` to read the summary table on screen while saving the exact hash-verified plan JSON to disk:

```bash
carve plan --host fw-stg-01 --out /var/log/carve/plan-20261223_220000.json
```

```text
fw-stg-01 (cisco_asa)  [staging]  ───────────────────────  2026-12-23 22:00:00
CARVE v1.0.0  |  hash=sha256:1f351e54d954454baf0d953338d3e8ec1b735fecb5130bf71f6e3288aabeb35c

PLAN
Order   Phase     Section          + add   ~ upd   - del     Status
─────────────────────────────────────────────────────────────────────
    1   forward   object-network       1       0       0   [  PLAN  ]
    2   forward   access-list          1       0       0   [  PLAN  ]
[1] forward: object-network
  add     object network WEB-01
      + object network WEB-01
      +  host 198.51.100.10
      +  description Staging web
[2] forward: access-list
  add     access-list OUTSIDE_IN
      + access-list OUTSIDE_IN remark Allow HTTPS to WEB-01
      + access-list OUTSIDE_IN extended permit tcp any object WEB-01 eq https
──────────────────────────────────────────────────────────────────────────────
Totals:    Add: 2   Update: 0   Delete: 0   Reorder: 0   Risks: 0
Duration:  2.4s
Plan file: /var/log/carve/plan-20261223_220000.json
PLAN READY  |  fw-stg-01  |  +2 ~0 -0  |  review before apply
```

Applying that plan with `--log-dir` prints the deploy and verification tables, writes a plain-text secret-redacted log, and prints the exact ASA rollback command:

```bash
carve apply --host fw-stg-01 --plan-file /var/log/carve/plan-20261223_220000.json --log-dir /var/log/carve
```

```text
fw-stg-01  ──────────────────────────────────────────────  2026-12-23 22:00:15
CARVE v1.0.0  |  hash=sha256:1f351e54d954454baf0d953338d3e8ec1b735fecb5130bf71f6e3288aabeb35c

DEPLOY
Section          Phase     Cmds     Status
────────────────────────────────────────────
object-network   forward      3   [   OK   ]
access-list      forward      2   [   OK   ]

VERIFY
Check                Result      Status
─────────────────────────────────────────
Post-deploy verify   in sync   [   OK   ]
Write memory         saved     [   OK   ]
──────────────────────────────────────────────────────────────────────────────
Sections:  Succeeded: 2   Failed: 0   Unchanged: 0
Duration:  6.8s
Log:       /var/log/carve/deploy_20261223_220015.log
Snapshot:  disk0:/carve-backup-20261223_220015.cfg
Restore:   copy disk0:/carve-backup-20261223_220015.cfg startup-config && reload
DEPLOYMENT COMPLETE + VERIFIED  |  fw-stg-01
```

For CI pipelines and AI agents, pass `--json` to emit the deterministic machine-readable payload directly to stdout:

```bash
carve plan --host lab-asav1 --json
```

```json
{
  "carve_version": "1.0.0",
  "host": "lab-asav1",
  "platform": "cisco_asa",
  "asa_version": "9.20(3)",
  "requires_approval": true,
  "risks": [
    {
      "code": "MGMT_ACCESS",
      "commands": ["no ssh 192.0.2.0 255.255.255.0 management"],
      "message": "Removes an SSH management access rule; confirm the deployment host keeps access.",
      "section": "ssh",
      "severity": "high"
    }
  ],
  "sections": [
    {
      "changes": [
        {
          "action": "add",
          "after": ["object network WEB-01", " host 192.0.2.80"],
          "before": [],
          "commands": ["object network WEB-01", "host 192.0.2.80"],
          "phase": "forward",
          "risks": [],
          "section": "object",
          "target": "object network WEB-01"
        }
      ],
      "order": 1,
      "phase": "forward",
      "section": "object",
      "tier": 1
    },
    {
      "changes": [
        {
          "action": "add",
          "after": ["access-list OUTSIDE-IN line 10 extended permit tcp any object WEB-01 eq https"],
          "before": [],
          "commands": ["access-list OUTSIDE-IN line 10 extended permit tcp any object WEB-01 eq https"],
          "phase": "forward",
          "risks": [],
          "section": "access-list",
          "target": "access-list OUTSIDE-IN line 10"
        }
      ],
      "order": 2,
      "phase": "forward",
      "section": "access-list",
      "tier": 2
    },
    {
      "changes": [
        {
          "action": "delete",
          "after": [],
          "before": ["ssh 192.0.2.0 255.255.255.0 management"],
          "commands": ["no ssh 192.0.2.0 255.255.255.0 management"],
          "phase": "reverse",
          "risks": [
            {
              "code": "MGMT_ACCESS",
              "commands": ["no ssh 192.0.2.0 255.255.255.0 management"],
              "message": "Removes an SSH management access rule; confirm the deployment host keeps access.",
              "section": "ssh",
              "severity": "high"
            }
          ],
          "section": "ssh",
          "target": "ssh 192.0.2.0 255.255.255.0 management"
        }
      ],
      "order": 3,
      "phase": "reverse",
      "section": "ssh",
      "tier": 1
    }
  ],
  "summary": {"add": 2, "delete": 1, "reorder": 0, "risks": 1, "update": 0}
}
```
