# Autodocumentation & Network Maps

Because your CARVE configuration repository is structured, schema-validated YAML in Git, it doubles as a **single source of truth for living network documentation**.

!!! info "Companion Workflow (Not a Built-In `carve` Command)"
    CARVE does not ship an `autodoc` subcommand. The Python script below is a **companion recipe** you can drop into your config repository (for example, `scripts/generate_network_docs.py`) and run on every merge to `main` to emit Markdown inventories, interface/zone matrices, and Mermaid or Graphviz topology maps automatically.

## 1. Companion Generator Script (`scripts/generate_network_docs.py`)

Save this script in your config repository. It reads `config/devices/*.yaml` offline (never touching live firewalls or decrypting secrets) and writes `generated-docs/network-inventory.md` with a device table, interface/security-level matrix, and a Mermaid zone/firewall map:

```python
#!/usr/bin/env python3
"""Companion recipe: generate Markdown firewall inventories and a Mermaid map from CARVE YAML."""

from __future__ import annotations

import pathlib
from typing import Any

import yaml


def load_devices(config_dir: pathlib.Path) -> list[tuple[str, dict[str, Any]]]:
    devices_dir = config_dir / "config" / "devices"
    devices: list[tuple[str, dict[str, Any]]] = []
    if not devices_dir.is_dir():
        return devices
    for path in sorted(devices_dir.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if isinstance(data, dict):
            devices.append((path.stem, data))
    return devices


def render_markdown(devices: list[tuple[str, dict[str, Any]]]) -> str:
    lines: list[str] = [
        "# Auto-Generated Firewall Inventory & Zone Map",
        "",
        "_Generated directly from CARVE YAML desired state in Git._",
        "",
        "## 1. Managed Firewalls",
        "",
        "| Hostname | Management IP | Platform | Version | Environment | Managed Sections |",
        "|---|---|---|---|---|---|",
    ]

    mermaid_edges: list[str] = []
    iface_rows: list[str] = []

    for stem, doc in devices:
        meta = doc.get("metadata") or {}
        host = str(meta.get("hostname") or stem)
        ip = str(meta.get("host") or "-")
        platform = str(meta.get("platform") or "-")
        ver = str(meta.get("asa_version") or "-")
        env = str(meta.get("environment") or "-")
        sections = sorted(k for k in doc.keys() if k != "metadata")
        lines.append(
            f"| `{host}` | `{ip}` | `{platform}` | `{ver}` | `{env}` | {len(sections)} |"
        )

        # Inspect optional interface section for zone table & Mermaid edges
        iface_sec = doc.get("interface") or {}
        ifaces = iface_sec.get("interfaces") if isinstance(iface_sec, dict) else []
        if isinstance(ifaces, list):
            for iface in ifaces:
                if not isinstance(iface, dict):
                    continue
                if_name = str(iface.get("name") or "-")
                nameif = str(iface.get("nameif") or "unnamed")
                sec_lvl = str(iface.get("security_level", "-"))
                ip_addr = str(iface.get("ip_address") or "-")
                iface_rows.append(
                    f"| `{host}` | `{if_name}` | `{nameif}` | `{sec_lvl}` | `{ip_addr}` |"
                )
                node_id = f"{host}_{nameif}".replace("-", "_").replace(".", "_")
                fw_id = f"fw_{host}".replace("-", "_")
                mermaid_edges.append(
                    f'    {fw_id}["{host}"] --- {node_id}["{nameif} (sec {sec_lvl})"]'
                )

    lines.extend([
        "",
        "## 2. Interface & Security-Zone Matrix",
        "",
        "| Firewall | Interface | Zone (`nameif`) | Security Level | IP Address |",
        "|---|---|---|---|---|",
    ])
    lines.extend(iface_rows or ["| _(no interfaces declared)_ | - | - | - | - |"])

    lines.extend([
        "",
        "## 3. Topology & Zone Map (Mermaid)",
        "",
        "```mermaid",
        "flowchart LR",
    ])
    lines.extend(mermaid_edges or ['    EMPTY["Declare interface sections to render zones"]'])
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    repo_root = pathlib.Path(".")
    devices = load_devices(repo_root)
    out_file = repo_root / "generated-docs" / "network-inventory.md"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(render_markdown(devices), encoding="utf-8")
    print(f"Generated {out_file} for {len(devices)} device(s).")


if __name__ == "__main__":
    main()
```

## 2. Publish Automatically on Every Merge

Run the companion script inside a post-merge GitHub Actions or GitLab CI job so your internal Zensical / GitHub Pages documentation site updates automatically whenever a firewall PR merges:

```yaml
# .github/workflows/autodoc.yml (companion workflow)
name: Generate Network Docs
on:
  push:
    branches: [main]
    paths:
      - "config/**"

permissions:
  contents: write

jobs:
  autodoc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.13"
      - run: pip install pyyaml
      - run: python3 scripts/generate_network_docs.py
      - name: Commit updated network inventory
        run: |
          git config user.name "github-actions[bot]"
          git config user.email "github-actions[bot]@users.noreply.github.com"
          git add generated-docs/network-inventory.md
          git diff --cached --quiet || git commit -m "docs: refresh auto-generated firewall inventory"
          git push
```

## 3. Optional Graphviz Export

If you prefer static SVG diagrams via Graphviz (`dot -Tsvg`), swap the Mermaid block in `render_markdown()` for a `.dot` file emitter:

```dot
graph network_zones {
  rankdir=LR;
  "asav-staging" [shape=box, style=filled, fillcolor="#eef2ff"];
  "asav-staging" -- "outside (sec 0)";
  "asav-staging" -- "inside (sec 100)";
}
```

Render in CI with `dot -Tsvg generated-docs/topology.dot -o generated-docs/topology.svg`.
