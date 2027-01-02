#!/usr/bin/env python3
"""Generate (or check) the Cisco ASA Configuration Reference docs from CARVE's live registry.

Usage:
    python scripts/gen_config_reference.py           # write docs/asa-reference/*.md
    python scripts/gen_config_reference.py --check   # verify committed docs match generated output
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from carve.core.dag import DependencyDAG  # noqa: E402
from carve.core.plugin import PlanContext, PluginRegistry, SectionPlugin, ValidationContext  # noqa: E402
from carve.platforms.cisco_asa import register as register_asa  # noqa: E402
from carve.transport.mock import MockSession  # noqa: E402

DATA_PATH = REPO_ROOT / "scripts" / "asa_reference_data.json"
OUT_DIR = REPO_ROOT / "docs" / "asa-reference"
BT = chr(96)
FENCE = BT * 3


def load_data() -> dict[str, Any]:
    return json.loads(DATA_PATH.read_text(encoding="utf-8"))


def build_registry() -> PluginRegistry:
    reg = PluginRegistry()
    register_asa(reg)
    return reg


def _yaml_dump(obj: Any) -> str:
    return yaml.safe_dump(obj, sort_keys=False, default_flow_style=False, width=100).rstrip()


def _format_type(prop: dict[str, Any]) -> str:
    if "anyOf" in prop:
        types = []
        for sub in prop["anyOf"]:
            t = sub.get("type")
            if t == "object":
                continue
            if t:
                types.append(t)
        base = " / ".join(dict.fromkeys(types)) if types else "any"
        enums = [sub["enum"] for sub in prop["anyOf"] if "enum" in sub]
        if enums:
            vals = ", ".join(f"{BT}{v}{BT}" for v in enums[0][:6])
            suffix = ", ..." if len(enums[0]) > 6 else ""
            return f"{base} ({vals}{suffix})"
        return base
    if "oneOf" in prop:
        parts = [_format_type(sub) for sub in prop["oneOf"]]
        return " or ".join(dict.fromkeys(parts))
    t = prop.get("type", "any")
    if isinstance(t, list):
        t = " | ".join(x for x in t if x != "null") or "any"
    if t == "array":
        items = prop.get("items", {})
        if "$ref" in items:
            return "list[block]"
        it = items.get("type", "any")
        if isinstance(it, list):
            it = " | ".join(x for x in it if x != "null")
        return f"list[{it}]"
    if "enum" in prop:
        vals = [v for v in prop["enum"] if v is not None]
        rendered = ", ".join(f"{BT}{v}{BT}" for v in vals[:6])
        suffix = ", ..." if len(vals) > 6 else ""
        return f"{t} ({rendered}{suffix})"
    return str(t)


def _tier1_cli_map(plugin: SectionPlugin) -> dict[str, tuple[str, str]]:
    """Extract (description, asa_cli_syntax) for every field in a Tier-1 spec."""
    spec = getattr(plugin, "spec", None)
    if spec is None:
        return {}
    mapping: dict[str, tuple[str, str]] = {}
    if getattr(spec, "commands", None):
        for cmd in spec.commands:
            ykey = cmd.yaml_key or cmd.id
            syntax = cmd.syntax
            mapping[ykey] = (f"Maps to {BT}{syntax}{BT}", syntax)
            for fname, fspec in (cmd.fields or {}).items():
                fdesc = f"Parameter {BT}{fname}{BT} in {BT}{syntax}{BT}"
                if getattr(fspec, "references", None):
                    fdesc += f" (references {BT}{fspec.references}{BT})"
                if getattr(fspec, "secret", False):
                    fdesc += f" — store via {BT}{{{{ secret:<KEY> }}}}{BT}"
                mapping[f"{ykey}[].{fname}"] = (fdesc, syntax)
                mapping[f"{ykey}.{fname}"] = (fdesc, syntax)
    if getattr(spec, "block", None):
        blk = spec.block
        psyn = blk.parent.syntax
        for fname, fspec in (blk.fields or {}).items():
            fdesc = f"Block identifier {BT}{fname}{BT}"
            if getattr(fspec, "references", None):
                fdesc += f" (references {BT}{fspec.references}{BT})"
            mapping[fname] = (fdesc, psyn)
        for child in blk.children or []:
            ckey = getattr(child, "yaml_key", None) or child.id
            csyn = child.syntax
            mapping[ckey] = (f"Child directive {BT}{csyn}{BT}", csyn)
            for fname, fspec in (child.fields or {}).items():
                fdesc = f"Parameter {BT}{fname}{BT} in {BT}{csyn}{BT}"
                if getattr(fspec, "references", None):
                    fdesc += f" (references {BT}{fspec.references}{BT})"
                if getattr(fspec, "secret", False):
                    fdesc += f" — store via {BT}{{{{ secret:<KEY> }}}}{BT}"
                mapping[f"{ckey}[].{fname}"] = (fdesc, csyn)
                mapping[f"{ckey}.{fname}"] = (fdesc, csyn)
    return mapping


def extract_field_rows(
    plugin: SectionPlugin,
    tier2_info: dict[str, dict[str, list[str]]],
) -> list[tuple[str, str, str, str, str, str]]:
    """Extract (field, type, required, default, description, asa_cli) rows from schema."""
    schema = plugin.schema()
    t1_map = _tier1_cli_map(plugin) if plugin.tier == 1 else {}
    t2_map = tier2_info.get(plugin.name, {})
    rows: list[tuple[str, str, str, str, str, str]] = []

    def lookup(path: str, prop: dict[str, Any]) -> tuple[str, str]:
        if path in t2_map:
            return t2_map[path][0], t2_map[path][1]
        if path in t1_map:
            return t1_map[path]
        desc = prop.get("description", "").strip()
        return (desc or f"Configuration field {BT}{path}{BT}"), "—"

    def walk_object(obj_schema: dict[str, Any], prefix: str = "") -> None:
        req = set(obj_schema.get("required", []))
        props = obj_schema.get("properties", {})
        for key, prop in props.items():
            full = f"{prefix}{key}"
            ftype = _format_type(prop)
            is_req = "Yes" if key in req else "No"
            default = f"{BT}{prop['default']!r}{BT}" if "default" in prop else "—"
            desc, cli = lookup(full, prop)
            cli_cell = f"{BT}{cli}{BT}" if cli != "—" else "—"
            rows.append((f"{BT}{full}{BT}", ftype, is_req, default, desc, cli_cell))

            pt = prop.get("type")
            if pt == "object" and "properties" in prop:
                walk_object(prop, f"{full}.")
            elif (
                pt == "array"
                and isinstance(prop.get("items"), dict)
                and prop["items"].get("type") == "object"
            ):
                walk_object(prop["items"], f"{full}[].")

    if "oneOf" in schema:
        first_obj = next((s for s in schema["oneOf"] if s.get("type") == "object"), None)
        if first_obj:
            walk_object(first_obj)
    elif schema.get("type") == "array":
        items = schema.get("items", {})
        if items.get("type") == "object":
            walk_object(items)
    elif schema.get("type") == "object":
        walk_object(schema)

    return rows


def validate_and_plan_section(
    plugin: SectionPlugin,
    desired: Any,
    sections_ctx: dict[str, Any] | None = None,
    running_config: str = "",
) -> list[str]:
    """Validate desired YAML against JSON Schema + plugin.validate, then plan offline CLI."""
    schema = plugin.schema()
    jsonschema.validate(instance=desired, schema=schema)
    all_secs = dict(sections_ctx or {})
    all_secs[plugin.name] = desired
    issues = plugin.validate(desired, ValidationContext(sections=all_secs))
    errors = [i for i in issues if getattr(i, "severity", "error") == "error"]
    if errors:
        msgs = "; ".join(f"{e.path}: {e.message}" for e in errors)
        raise ValueError(f"Validation failed for section '{plugin.name}': {msgs}")

    sess = MockSession(running_config=running_config)
    current = plugin.fetch(sess)
    plan = plugin.plan(desired, current, PlanContext(sections=all_secs))
    return plan.commands()


def render_section_md(
    plugin: SectionPlugin,
    meta: dict[str, Any],
    data: dict[str, Any],
    reg: PluginRegistry,
    section_to_page: dict[str, str],
) -> str:
    name = plugin.name
    tier_label = {
        0: "Tier 0 (Raw-CLI Base Layer)",
        1: "Tier 1 (Declarative YAML Spec)",
        2: "Tier 2 (Specialized Plugin)",
    }[plugin.tier]

    raw_fixture = "telnet timeout 5\n" if name == "raw" else ""
    validate_and_plan_section(plugin, meta["minimal"], running_config=raw_fixture)
    typical_cli = validate_and_plan_section(plugin, meta["typical"], running_config=raw_fixture)

    rows = extract_field_rows(plugin, data["tier2_field_info"])
    table_lines = [
        "| Field | Type | Required | Default | Description | ASA CLI |",
        "|---|---|---|---|---|---|",
    ]
    for field_col, type_col, req_col, def_col, desc_col, cli_col in rows:
        safe_type = type_col.replace("|", "\\|")
        safe_desc = desc_col.replace("|", "\\|")
        safe_cli = cli_col.replace("|", "\\|")
        table_lines.append(
            f"| {field_col} | {safe_type} | {req_col} | {def_col} | {safe_desc} | {safe_cli} |"
        )

    deps = list(plugin.depends_on)
    rev_deps = sorted(p.name for p in reg.list("cisco_asa") if name in p.depends_on)

    def link_sec(sec: str) -> str:
        page = section_to_page[sec]
        return f"[{BT}{sec}{BT}]({page}.md#{sec})"

    deps_str = ", ".join(link_sec(d) for d in deps) if deps else "None (no prerequisite sections)"
    rev_str = ", ".join(link_sec(r) for r in rev_deps) if rev_deps else "None"

    spec = getattr(plugin, "spec", None)
    spec_risks = getattr(spec, "risks", []) if spec is not None else []
    risk_lines = [meta["risks"]]
    for rk in spec_risks:
        risk_lines.append(
            f"- Spec risk rule: {BT}{rk.code}{BT} (**{rk.severity.value}**, "
            f"action: {BT}{rk.action}{BT}) — {rk.message}"
        )

    cisco_links = []
    for doc_key in meta["cisco_docs"]:
        title, url = data["cisco_docs"][doc_key]
        cisco_links.append(f"- [{title}]({url})")

    minimal_yaml = _yaml_dump({name: meta["minimal"]})
    typical_yaml = _yaml_dump({name: meta["typical"]})
    cli_text = "\n".join(typical_cli) if typical_cli else "! (no CLI emitted for this example)"
    quirks_md = "\n".join(f"- {q}" for q in meta["quirks"])

    parts = [
        f"## {BT}{name}{BT} {{#{name}}}",
        "",
        f"**Tier:** {tier_label}",
        "",
        f"**Purpose:** {meta['purpose']}",
        "",
        "### Where it goes",
        "",
        f"- **Top-level YAML key:** {BT}{name}:{BT}",
        f"- **Typical layer:** {meta['layer']}",
        f"- **Placement & relationships:** {meta['placement_note']}",
        "",
        "### Fields",
        "",
        *table_lines,
        "",
        "### Minimal example",
        "",
        f"{FENCE}yaml",
        minimal_yaml,
        FENCE,
        "",
        "### Typical real-world example",
        "",
        f"{FENCE}yaml",
        typical_yaml,
        FENCE,
        "",
        "### Generated ASA CLI (from typical example)",
        "",
        f"{FENCE}text",
        cli_text,
        FENCE,
        "",
        "### Removal behaviour & risk flags",
        "",
        f"- **Removal:** {meta['removal']}",
        f"- **Risk flags:** {risk_lines[0]}",
        *risk_lines[1:],
        "",
        "### ASA quirks & gotchas",
        "",
        quirks_md,
        "",
        "### Related sections & dependencies",
        "",
        f"- **Applies after (dependencies):** {deps_str}",
        f"- **Depended on by:** {rev_str}",
        "",
        "### Official Cisco documentation",
        "",
        *cisco_links,
        "",
        "---",
        "",
    ]
    return "\n".join(parts)


def render_page_md(
    page: dict[str, Any],
    data: dict[str, Any],
    reg: PluginRegistry,
    section_to_page: dict[str, str],
) -> str:
    sections_list = page["sections"]
    lines = [
        "<!-- Generated by scripts/gen_config_reference.py — do not edit by hand. -->",
        "",
        f"# {page['title']}",
        "",
        page["intro"],
        "",
        f"**Sections on this page ({len(sections_list)}):** "
        + ", ".join(f"[{BT}{s}{BT}](#{s})" for s in sections_list),
        "",
    ]
    if page.get("recipe_links"):
        lines.append('!!! tip "Task recipes"')
        for label, href in page["recipe_links"]:
            lines.append(f"    - [{label}]({href})")
        lines.append("")

    for sec_name in sections_list:
        plugin = reg.get("cisco_asa", sec_name)
        meta = data["sections"][sec_name]
        lines.append(render_section_md(plugin, meta, data, reg, section_to_page))

    return "\n".join(lines).rstrip() + "\n"


def render_recipes_md(
    data: dict[str, Any],
    reg: PluginRegistry,
    section_to_page: dict[str, str],
) -> str:
    lines = [
        "<!-- Generated by scripts/gen_config_reference.py — do not edit by hand. -->",
        "",
        '# Task Recipes ("How do I…")',
        "",
        "Complete, end-to-end YAML examples combining multiple ASA sections for common "
        f"real-world tasks. Every YAML block below passes {BT}carve validate{BT}, and every "
        "CLI block is generated directly by CARVE's offline planner in DAG apply order.",
        "",
    ]

    for recipe in data["recipes"]:
        cfg: dict[str, Any] = recipe["config"]
        sec_names = list(cfg.keys())
        deps_map = {
            s: [d for d in reg.get("cisco_asa", s).depends_on if d in cfg] for s in sec_names
        }
        ordered = DependencyDAG(deps_map).forward_order()

        cli_blocks: list[str] = []
        for s in ordered:
            plugin = reg.get("cisco_asa", s)
            raw_fixture = "telnet timeout 5\n" if s == "raw" else ""
            cmds = validate_and_plan_section(
                plugin, cfg[s], sections_ctx=cfg, running_config=raw_fixture
            )
            if cmds:
                cli_blocks.append(f"! --- section: {s} ---")
                cli_blocks.extend(cmds)

        sec_links = ", ".join(f"[{BT}{s}{BT}]({section_to_page[s]}.md#{s})" for s in ordered)
        lines.extend(
            [
                f"## {recipe['title']} {{#{recipe['id']}}}",
                "",
                recipe["summary"],
                "",
                f"**Where to put it:** {recipe['where_to_put']}",
                "",
                f"**Sections used (in DAG apply order):** {sec_links}",
                "",
                "### Complete YAML",
                "",
                f"{FENCE}yaml",
                _yaml_dump(cfg),
                FENCE,
                "",
                "### Generated ASA CLI",
                "",
                f"{FENCE}text",
                "\n".join(cli_blocks),
                FENCE,
                "",
                "---",
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"


def render_index_md(
    data: dict[str, Any],
    reg: PluginRegistry,
    section_to_page: dict[str, str],
) -> str:
    all_plugins = reg.list("cisco_asa")
    total = len(all_plugins)
    t0 = sum(1 for p in all_plugins if p.tier == 0)
    t1 = sum(1 for p in all_plugins if p.tier == 1)
    t2 = sum(1 for p in all_plugins if p.tier == 2)

    lines = [
        "<!-- Generated by scripts/gen_config_reference.py — do not edit by hand. -->",
        "",
        "# Cisco ASA Configuration Reference",
        "",
        f"This reference documents all **{total} Cisco ASA configuration sections** "
        f"supported by CARVE ({t0} Tier-0 raw-CLI base layer, {t1} Tier-1 declarative YAML "
        f"specs, and {t2} Tier-2 plugins), organised in the same order as Cisco's official "
        "ASA 9.20 CLI Configuration Guides.",
        "",
        "For every section you will find:",
        "",
        "- **Where it goes** — top-level YAML key, recommended repository layer, "
        "and parent/child relationships.",
        "- **Fields table** — generated directly from CARVE's Draft 2020-12 JSON Schema "
        "and specs, with the ASA CLI command each field maps to.",
        "- **Minimal and real-world YAML examples** — every example is validated by "
        f"{BT}carve validate{BT} in CI.",
        "- **Generated ASA CLI** — produced offline by CARVE's own planner, never hand-written.",
        "- **Removal behaviour, risk flags, ASA 9.20 quirks, and official Cisco docs links.**",
        "",
        '!!! tip "New to CARVE? Start with a recipe"',
        '    Jump to [Task Recipes ("How do I…")](recipes.md) for complete multi-section '
        "configurations (day-0 baseline, interfaces + OSPF, IKEv2 site-to-site VPN, "
        "AnyConnect remote-access VPN, publishing a server with NAT + ACL, and raw CLI blocks).",
        "",
        "---",
        "",
        "## Where Configuration Lives (Layering Model)",
        "",
        "CARVE merges plain YAML files from four layers (lowest to highest priority). "
        f"For a single firewall, put every section in {BT}config/devices/<hostname>.yaml{BT}. "
        "For a fleet, split sections by scope:",
        "",
        "| Layer path | Scope | Typical ASA sections |",
        "|---|---|---|",
        (
            f"| {BT}config/defaults/*.yaml{BT} | Identical across every firewall | "
            f"{BT}banner{BT}, {BT}clock{BT}, {BT}timeout{BT}, {BT}ssl{BT}, "
            f"{BT}threat-detection{BT}, {BT}class-map{BT}, {BT}policy-map{BT}, "
            f"shared {BT}object-network{BT} / {BT}object-service{BT} |"
        ),
        (
            f"| {BT}config/envs/<env>/*.yaml{BT} | Environment-specific (lab vs prod) | "
            f"{BT}ntp{BT}, {BT}dns{BT}, {BT}logging{BT}, {BT}snmp{BT}, "
            f"{BT}aaa-server{BT}, {BT}aaa{BT}, {BT}ssh{BT}, {BT}http{BT} |"
        ),
        (
            f"| {BT}config/groups/<role>/*.yaml{BT} | "
            f"Role or site-specific ({BT}vpn-edge{BT}, {BT}dc-fw{BT}) | "
            f"{BT}access-list{BT}, {BT}access-group{BT}, {BT}nat{BT}, {BT}group-policy{BT}, "
            f"{BT}tunnel-group{BT} (RA), {BT}webvpn{BT}, {BT}dap{BT}, "
            f"{BT}crypto-ikev2{BT}, {BT}crypto-ipsec{BT} |"
        ),
        (
            f"| {BT}config/devices/<hostname>.yaml{BT} | Unique to one firewall | "
            f"{BT}metadata{BT}, {BT}hostname{BT}, {BT}interface{BT} (incl. per-interface OSPF), "
            f"{BT}route{BT}, {BT}router-ospf{BT}, {BT}router-bgp{BT}, {BT}ip-local-pool{BT}, "
            f"{BT}crypto-map{BT}, {BT}crypto-pki{BT}, {BT}failover{BT}, {BT}boot-image{BT} |"
        ),
        "",
        "See [Layering & Merging](../user-guide/layering.md) and "
        "[Config Repository Layout](../user-guide/repo-layout.md) for merge rules and "
        f"{BT}_state: absent{BT}.",
        "",
        "---",
        "",
        "## Feature Areas & Section Index",
        "",
        "| Feature Area | Sections | Reference Page |",
        "|---|---|---|",
    ]

    for page in data["pages"]:
        sec_list = ", ".join(f"[{BT}{s}{BT}]({page['slug']}.md#{s})" for s in page["sections"])
        lines.append(
            f"| **{page['title']}** ({len(page['sections'])}) | {sec_list} | "
            f"[{page['title']}]({page['slug']}.md) |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## How CARVE Orders Changes (Dependency DAG)",
            "",
            "You can declare sections in any order inside your YAML files. Before planning or "
            "applying, CARVE resolves dependencies automatically using its Directed Acyclic Graph "
            f"(DAG) — for example, {BT}interface{BT} and {BT}object-network{BT} are always "
            f"applied before {BT}nat{BT}, {BT}access-list{BT}, {BT}access-group{BT}, "
            f"{BT}router-ospf{BT}, and {BT}crypto-map{BT}. Run "
            f"{BT}carve sections --platform cisco_asa{BT} to inspect the live DAG.",
            "",
        ]
    )

    return "\n".join(lines).rstrip() + "\n"


def generate_all() -> dict[Path, str]:
    data = load_data()
    reg = build_registry()

    registered_names = {p.name for p in reg.list("cisco_asa")}
    page_sections: list[str] = []
    section_to_page: dict[str, str] = {}
    for page in data["pages"]:
        for s in page["sections"]:
            if s in section_to_page:
                raise ValueError(
                    f"Duplicate section '{s}' across pages "
                    f"'{section_to_page[s]}' and '{page['slug']}'"
                )
            section_to_page[s] = page["slug"]
            page_sections.append(s)

    missing_in_pages = registered_names - set(page_sections)
    extra_in_pages = set(page_sections) - registered_names
    if missing_in_pages or extra_in_pages:
        raise ValueError(
            f"Section mismatch! missing={sorted(missing_in_pages)}, extra={sorted(extra_in_pages)}"
        )

    missing_meta = registered_names - set(data["sections"].keys())
    if missing_meta:
        raise ValueError(f"Missing section metadata for: {sorted(missing_meta)}")

    outputs: dict[Path, str] = {}
    outputs[OUT_DIR / "index.md"] = render_index_md(data, reg, section_to_page)
    outputs[OUT_DIR / "recipes.md"] = render_recipes_md(data, reg, section_to_page)
    for page in data["pages"]:
        outputs[OUT_DIR / f"{page['slug']}.md"] = render_page_md(page, data, reg, section_to_page)

    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify CARVE ASA Configuration Reference docs."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if committed docs differ from generated output.",
    )
    args = parser.parse_args()

    outputs = generate_all()

    if args.check:
        stale: list[str] = []
        for path, expected in sorted(outputs.items()):
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                stale.append(str(path.relative_to(REPO_ROOT)))
        if OUT_DIR.exists():
            for existing in sorted(OUT_DIR.glob("*.md")):
                if existing not in outputs:
                    stale.append(f"unexpected file: {existing.relative_to(REPO_ROOT)}")
        if stale:
            print("ASA Configuration Reference is stale or out of sync:", file=sys.stderr)
            for item in stale:
                print(f"  - {item}", file=sys.stderr)
            print("Run: python scripts/gen_config_reference.py", file=sys.stderr)
            return 1
        print(f"OK: {len(outputs)} ASA Configuration Reference pages are up to date.")
        return 0

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for path, content in sorted(outputs.items()):
        path.write_text(content, encoding="utf-8")
    print(f"Generated {len(outputs)} pages in {OUT_DIR.relative_to(REPO_ROOT)}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
