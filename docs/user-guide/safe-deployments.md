# Safe & Atomic-Style Deployments

Cisco ASA has **no native `configure replace` or Junos-style commit transaction**. Every configuration push merges line by line into the running configuration. Restoring a backup with `copy disk0:/backup.cfg running-config` also merges rather than replaces—which duplicates lines such as ACL remarks.

CARVE closes this gap with four layered deployment safety mechanisms:

1. **Automatic reverse-delta rollback on failure** (default `on_error: stop-and-rollback`)
2. **Commit-confirmed timer** (`--confirm-timeout` + `carve confirm`) with a detached watcher process and an opt-in on-device `reload in` fallback
3. **ASA transactional commit** (`asp rule-engine transactional-commit access-group|nat`)
4. **Local deployment history & one-command manual rollback** (`carve history`, `carve rollback <id>`)

---

## 1. Automatic Rollback on Failure

Before sending any configuration commands during `carve apply` (or its alias `carve deploy`), CARVE:

1. Takes an ASA-native snapshot on `disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg` (unless `--no-snapshot`).
2. Captures the structured pre-deploy live state of every section in the plan using each plugin's `export_state()` reader.
3. Applies sections in two-phase DAG order (`forward` adds/updates, then `reverse` deletes).
4. Runs a **post-deploy fresh-SSH connectivity check** (opens a brand-new SSH session to verify management access was not locked out).
5. Runs **post-deploy drift verification** across all touched sections.

If any command is rejected by the ASA, if the fresh-SSH connectivity check fails, or if post-deploy verification detects drift, CARVE's default `on_error: stop-and-rollback` policy immediately:

- Computes a **reverse delta** from the current device state back to the captured pre-deploy state using CARVE's own diff engine and two-phase DAG (**never** `copy <file> running-config`).
- Applies the reverse plan and re-verifies that the running configuration matches the pre-deploy snapshot.
- Skips `write memory` so `startup-config` remains untouched.
- Records the outcome (`status: rolled_back` or `rollback_failed`) in the local deployment history.

### On-Error Policies

| Policy | Behaviour on Error / Drift | Runs `write memory`? |
|---|---|---|
| `stop-and-rollback` *(default)* | Stop immediately, revert touched sections via CARVE's diff engine, and verify rollback | No |
| `stop` | Stop at the failing section without rolling back (leaves earlier sections applied in running-config) | No |
| `continue` | Record the error and continue applying remaining sections (similar to CSM's *Allow Download on Error*) | No (when any error occurred) |

---

## 2. Commit-Confirmed Timer (`--confirm-timeout`)

For risky changes (management ACLs, routing, VPN or interface changes), pass `--confirm-timeout` (or set `deployment.confirm_timeout` in YAML):

```bash
# Push changes without write memory; auto-revert in 10 minutes unless confirmed
carve apply -c . -H fw-edge-01 --confirm-timeout 10m

# Verify traffic & monitoring, then confirm and save to startup-config
carve confirm dep-20270102T123000Z-a1b2c3
# or confirm the latest pending deployment for a host:
carve confirm -c . -H fw-edge-01
```

### How the Timer Survives a Lost Session

| Layer | Mechanism | Outage? | Survives Lost SSH to ASA? | Survives Closed Terminal on Deploy Host? |
|---|---|---|---|---|
| **Default** | Detached CARVE watcher process (`start_new_session=True`) | **No** (clean reverse-delta rollback) | No (needs SSH to ASA to revert) | **Yes** |
| **Opt-in (`--reload-fallback`)** | On-device ASA `reload in <N> noconfirm reason ...` armed before push | **Yes** (device reboots to `startup-config`) | **Yes** | **Yes** |

- **Detached watcher (default):** `carve apply --confirm-timeout 10m` defers `write memory`, writes a `pending_confirm` record to `.carve/deployments/<id>.json`, and spawns a detached watcher process (`start_new_session=True`). Closing your terminal or losing SSH to the deploy server does not stop the watcher. If you do not run `carve confirm` before the deadline, the watcher connects to the ASA, reverts via CARVE's diff engine (zero reboot/outage), and marks the deployment `reverted`.
- **Opt-in on-device `reload in` fallback (`--reload-fallback`):** Cisco ASA Embedded Event Manager (`event manager applet` with `event timer countdown`) executes EXEC-mode commands only and cannot enter `configure terminal` to apply targeted `no` commands. The native on-device mechanism that survives a complete management lockout is `reload in`. Because a reload causes an outage, `--reload-fallback` is **strictly opt-in** and raises a `HIGH` `RELOAD_FALLBACK` risk flag in `carve plan`.
  - CARVE arms `reload in <timeout + 1m> noconfirm` *before* pushing changes (answering `n` if the ASA ever prompts to save running-config, so unconfirmed changes are never saved to `startup-config`).
  - If SSH still works at expiry, the detached watcher reverts cleanly first and runs `reload cancel` (zero outage).
  - If SSH was locked out, the ASA reloads ~1 minute later back to the pre-deploy `startup-config`.
  - Running `carve confirm` stops the watcher, runs `reload cancel`, and runs `write memory`.

---

## 3. ASA Transactional Commit (`asp rule-engine transactional-commit`)

Since Cisco ASA 9.1(5), the ASA supports compiling access-group and NAT rule changes into a background transaction and swapping the compiled ASP rule table atomically so transit packets never evaluate a half-built ACL or NAT table:

- `asp rule-engine transactional-commit access-group`
- `asp rule-engine transactional-commit nat`

Because DISA STIG guidance for Cisco ASA flags transactional-commit unless explicitly reviewed, CARVE keeps it **opt-in** with three modes:

| Mode | Behaviour |
|---|---|
| `off` *(default)* | CARVE does not modify `asp rule-engine transactional-commit` |
| `deploy` | Enables the requested targets before pushing, then restores the device's pre-deploy state in a `finally` block (including after rollback) |
| `persistent` | Enables the requested targets and leaves them enabled in running/startup config |

CLI example:

```bash
carve apply -c . -H fw-edge-01 --transactional-commit deploy
```

---

## 4. Deployment History & `carve rollback`

Every non-dry-run deployment is recorded atomically under `.carve/deployments/<id>.json` (add `.carve/` to `.gitignore`; secrets are redacted before writing). Each record stores the deployment ID, UTC timestamp, host, status, `plan_hash`, `disk0:` snapshot path, delta summary, touched sections, pre-deploy state, and any rollback result.

```bash
# List recent deployments
carve history -c . -H fw-edge-01

# Preview the reverse-delta rollback plan (read-only)
carve rollback dep-20270102T123000Z-a1b2c3 -c . --dry-run

# Execute the rollback (requires explicit --yes confirmation)
carve rollback dep-20270102T123000Z-a1b2c3 -c . --yes
```

---

## YAML Configuration Reference

Place `deployment:` in `carve.yaml` for repository-wide defaults and/or override it per environment, group, or device YAML layer:

```yaml
deployment:
  on_error: stop-and-rollback      # stop-and-rollback (default) | stop | continue
  connectivity_check: true         # re-open fresh SSH session after push (default: true)
  transactional_commit:
    mode: deploy                   # off (default) | deploy | persistent
    access_group: true
    nat: true
  confirm_timeout: 10m             # optional: e.g. 10m, 120s, 1h30m (default: null)
  confirm_reload_fallback: false   # opt-in on-device 'reload in' (causes outage if triggered)
  history_dir: .carve/deployments  # local deployment history store
  history_keep: 50                 # max records retained per host
```

---

## Comparison: CARVE vs Cisco Security Manager (CSM) vs Cisco FMC

| Capability | Cisco Security Manager (CSM) | Cisco Firewall Management Center (FMC) | CARVE |
|---|---|---|---|
| Push mechanism on ASA | Line-by-line delta over SSH/HTTPS (not atomic) | Policy push with device-side apply | Two-phase DAG delta over SSH |
| Automatic rollback on command error | No (aborting leaves partial config) | Yes (transactional policy deploy) | **Yes** — reverse delta via CARVE diff engine + post-rollback verify |
| Auto-rollback on lost connectivity | No | Yes (default 20-minute monitor) | **Yes** — fresh-SSH check + commit-confirmed watcher + opt-in `reload in` |
| Commit-confirmed timer | No | Connectivity monitor only | **Yes** — `--confirm-timeout` + `carve confirm` |
| ASP transactional commit | Yes (deployment setting) | Managed internally | **Yes** — `off`, `deploy` (temporary), or `persistent` |
| Error policy (stop vs continue) | *Allow Download on Error* | Stop on failure | `stop-and-rollback` (default), `stop`, or `continue` |
| Manual rollback of past deploy | Re-deploy archived job config | Policy revision deploy | `carve rollback <id>` (reverse-delta plan + `--yes` confirmation) |
| Out-of-band drift detection | Pre-deploy check | Out-of-band warning | `carve plan` / `carve verify` + authoritative sections |

---

## Official Cisco Documentation

- [Cisco ASA Series Command Reference — `asp rule-engine transactional-commit`](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/asa-command-ref-A-H_CLT_chapter.html)
- [Cisco ASA Embedded Event Manager (EEM) Configuration Example](https://www.cisco.com/c/en/us/support/docs/security/adaptive-security-appliance-asa-software/117883-config-eem-00.html)
- [Cisco Security Manager User Guide — Managing Deployment](https://www.cisco.com/c/en/us/td/docs/security/security_management/cisco_security_manager/security_manager/432/user_guide/csm-user-guide-432/chapter8-managing-deployment.html)
