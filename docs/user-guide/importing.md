# Brownfield Onboarding (`carve import`)

CARVE's `carve import` command connects read-only to an existing Cisco ASA firewall, parses every registered section from live `show running-config` output, and writes schema-valid YAML ready for GitOps management.

## Single-File vs. Split Import

### Single-File Export

Exports all populated sections into one device YAML file plus a skeleton secrets file:

```bash
carve import \
  -c ./my-asa-config \
  --host fw-01 \
  --out ./imported-fw-01
```

### Split Per-Section Export (`--split`)

For large firewalls with hundreds of objects, ACLs, or NAT rules, pass `--split` to emit one YAML file per section (matching [Pattern 3 in Layering & Merging](layering.md#pattern-3-split-per-section-files-carve-import-split)):

```bash
carve import \
  -c ./my-asa-config \
  --host fw-01 \
  --out ./imported-fw-01 \
  --split
```

### Limiting Sections

To onboard incrementally (recommended for production brownfield firewalls), pass one or more `--section` flags:

```bash
carve import \
  -c ./my-asa-config \
  --host fw-01 \
  --section ntp \
  --section object-network \
  --section access-list \
  --out ./imported-fw-01
```

## What `carve import` Produces

- **Device YAML** (`device_file` or per-section files under `--out`) validated against CARVE's Draft 2020-12 JSON Schemas.
- **Secrets skeleton** (`secrets_file`) listing every masked ASA credential (`*****`) replaced with a `{{ secret:... }}` placeholder.
- **Warnings list** flagging any unsupported or complex lines that require manual review before enabling active management.
- **Deterministic `--json` summary** when `--json` is passed:
  `{schema_version, host, platform, out_dir, device_file, secrets_file, sections, secrets, warnings, summary}`.

## Post-Import Verification Checklist

1. Populate the referenced secrets in your chosen [secret backend](secrets.md).
2. Run `carve validate -c . --host fw-01` to confirm zero schema or cross-reference errors.
3. Run `carve plan -c . --host fw-01` — a clean import should show **0 adds, 0 updates, 0 deletes** (or only intentional normalization diffs you can review before applying).
