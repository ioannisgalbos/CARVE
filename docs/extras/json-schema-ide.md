# JSON Schema & Editor Validation

CARVE ships with a built-in `carve schema` command that exports strict **Draft 2020-12 JSON Schemas** (`additionalProperties: false`) for every Tier-1 spec and Tier-2 plugin. You can wire these schemas directly into **VS Code** (or any YAML language server) for real-time autocomplete and typo detection before you even run `carve validate`.

## 1. Export Real Schemas with `carve schema`

Export either a single section or the complete platform map:

```bash
# Export one section schema (valid Draft 2020-12 JSON Schema object)
carve schema ntp --json --out .schemas/ntp.schema.json

# Export all 34 Cisco ASA section schemas as a keyed JSON map
carve schema --platform cisco_asa --json --out .schemas/all-sections.json
```

### Build a Combined Device File Schema (Companion Script)

Because `carve schema --json` outputs a map of `{ "<section>": <Draft 2020-12 schema>, ... }`, you can wrap it into a single device-file JSON Schema for editor validation using a short companion Python script:

```python
# scripts/build_device_schema.py (companion helper)
import json
import subprocess
from pathlib import Path

raw = subprocess.check_output(
    ["carve", "schema", "--platform", "cisco_asa", "--json"],
    text=True,
)
sections = json.loads(raw)

device_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "CARVE Cisco ASA Device Configuration",
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "metadata": {
            "type": "object",
            "properties": {
                "hostname": {"type": "string"},
                "host": {"type": "string"},
                "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                "platform": {"type": "string", "enum": ["cisco_asa", "cisco_ios"]},
                "asa_version": {"type": "string"},
                "environment": {"type": "string"},
                "groups": {"type": "array", "items": {"type": "string"}},
                "username": {"type": "string"},
                "password": {"type": "string"},
                "enable_secret": {"type": "string"},
            },
            "required": ["hostname", "host", "platform"],
        },
        **sections,
    },
}

out = Path(".schemas/carve-device.schema.json")
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(device_schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"Wrote {out} ({len(sections)} sections)")
```

## 2. Wire into VS Code (`redhat.vscode-yaml`)

Install the **YAML** extension by Red Hat (`redhat.vscode-yaml`), then add `.vscode/settings.json` to your config repository:

```json
{
  "yaml.validate": true,
  "yaml.hover": true,
  "yaml.completion": true,
  "yaml.schemas": {
    "./.schemas/carve-device.schema.json": [
      "config/devices/*.yaml",
      "config/defaults/*.yaml",
      "config/envs/*/*.yaml",
      "config/groups/*/*.yaml"
    ]
  }
}
```

Now typos in section names, invalid enum values, missing required keys, or out-of-range integers are underlined immediately as you type.

## 3. CLI & Pre-Flight CI Schema Checks

You can also validate split per-section files or device files with `check-jsonschema` or Python's `jsonschema` package (already installed as a CARVE dependency) as a fast pre-commit / CI pre-flight check before `carve validate`:

```bash
# Companion pre-flight check using Python's jsonschema (Draft 2020-12)
python3 -c '
import json, pathlib, sys, yaml
from jsonschema import Draft202012Validator

schema = json.loads(pathlib.Path(".schemas/carve-device.schema.json").read_text())
validator = Draft202012Validator(schema)
errors = 0
for p in sorted(pathlib.Path("config/devices").glob("*.yaml")):
    doc = yaml.safe_load(p.read_text()) or {}
    for err in validator.iter_errors(doc):
        print(f"{p}: {err.message}", file=sys.stderr)
        errors += 1
sys.exit(1 if errors else 0)
'
```

!!! tip "Keep `carve validate` as Your Authoritative Gate"
    Editor JSON Schema validation catches syntax and field-level mistakes instantly, while `carve validate` additionally resolves 4-layer YAML merges and verifies **cross-section references** (such as ensuring an `access-list` or `nat` rule references an existing `object-network`).
