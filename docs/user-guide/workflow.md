# Daily Workflow & Live-State Reconciliation

## Recommended Operator Loop

1. **Branch & edit YAML** in your GitOps configuration repository.
2. **Validate offline** with `carve validate` (locally and in CI).
3. **Plan against live state** with `carve plan --out plan.json`.
4. **Review the diff & risk flags** in a Pull Request.
5. **Apply the exact reviewed plan** with `carve apply --plan-file plan.json` (verified by `plan_hash`).
6. **Verify zero drift** with `carve verify`.

## Why Live-State Reconciliation Beats `git diff` Deploys

#### Why live-state reconciliation beats `git diff` deploys

Tools that compute firewall changes from `git diff` between commits can lose track of partial failures: if a deploy fails halfway through and the commit pointer moves on, the next run may silently skip the failed items. Because CARVE always reads the live `show running-config` and diffs it against the merged YAML in `main`, re-running after a partial failure automatically converges every remaining item, and re-running against an already-converged firewall cleanly reports zero changes.

---

## 3.5 Session layer, SCP, snapshots and verified save

- **One persistent SSH session per device per run.** CARVE opens a single Netmiko connection to each device and reuses it for `fetch`, snapshot, `apply` and `verify` across all sections. This avoids one login per section and keeps device-side AAA/accounting load low.
- **SCP wrapper.** Files that are not CLI (`dap.xml`, AnyConnect profiles, images) are transferred over SCP. SCP on ASA requires `ssh scopy enable` in the bootstrap.
- **ASA-native snapshots.** Before the first change, CARVE saves the running-config on the device:

```text
copy running-config disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg
```

  After a successful run, CARVE keeps the newest N snapshots (default 10) and prunes older `carve-backup-*.cfg` files; files with other names are never touched. Restore is done by copying the snapshot to startup-config and reloading (copying it to running-config would merge rather than replace):

```text
copy disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg startup-config
reload
```

- **Fail-fast.** If any section fails, CARVE stops, reports which commands were applied, and prints the snapshot restore instructions.
- **Verified `write memory`.** After a successful apply and verify, CARVE saves to startup-config and confirms the save: the ASA must report `[OK]`, or the running-config and startup-config checksums (`show checksum`) must match if the prompt was late. A slow save is not treated as failure when it actually completed.

---
