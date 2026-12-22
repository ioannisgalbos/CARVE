"""CARVE command-line interface."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from carve import __version__
from carve.core.engine import Engine, load_plan_file
from carve.core.errors import CarveError
from carve.core.models import ApplyResult, ImportResult, Plan, ValidationReport, VerifyResult
from carve.core.secrets import redact_structure

app = typer.Typer(
    name="carve",
    help="CARVE - Cisco Automated Reconciliation and Verification Engine.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)

ConfigDir = Annotated[
    Path,
    typer.Option(
        "--config-dir", "-c", help="Path to the CARVE config repository.", envvar="CARVE_CONFIG_DIR"
    ),
]
EnvOpt = Annotated[str | None, typer.Option("--env", "-e", help="Limit to one environment.")]
HostOpt = Annotated[
    list[str] | None, typer.Option("--host", "-H", help="Limit to host(s); repeatable.")
]
SectionOpt = Annotated[
    list[str] | None, typer.Option("--section", "-s", help="Limit to section(s); repeatable.")
]
JsonOpt = Annotated[bool, typer.Option("--json", help="Emit deterministic machine-readable JSON.")]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"carve {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", "-V", callback=_version_callback, is_eager=True, help="Show version."
        ),
    ] = False,
) -> None:
    pass


def emit_json(payload: Any, secrets: set[str] | None = None) -> None:
    if secrets:
        payload = redact_structure(payload, secrets)
    sys.stdout.write(json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n")


def _fail(exc: Exception, as_json: bool) -> None:
    if as_json:
        emit_json({"ok": False, "error": str(exc), "error_type": type(exc).__name__})
    else:
        Console(stderr=True).print(f"[red]Error:[/red] {exc}")
    raise typer.Exit(code=2)


def _console(as_json: bool) -> Console:
    return Console(stderr=as_json)


# ------------------------------------------------------------------ validate
@app.command()
def validate(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    json_output: JsonOpt = False,
) -> None:
    """Offline validation: metadata, schemas and cross-references."""
    try:
        report: ValidationReport = Engine(config_dir).validate(env=env, host=host, sections=section)
    except CarveError as exc:
        _fail(exc, json_output)
    if json_output:
        emit_json(report.model_dump(mode="json"))
    else:
        console = _console(False)
        for issue in report.issues:
            colour = "red" if issue.severity == "error" else "yellow"
            where = f"{issue.host}: " if issue.host else ""
            console.print(
                f"[{colour}]{issue.severity}[/{colour}] {where}{issue.section}: {issue.message}"
            )
        status = "[green]valid[/green]" if report.valid else "[red]invalid[/red]"
        console.print(f"Validation {status} for {len(report.hosts)} host(s).")
    raise typer.Exit(code=0 if report.valid else 1)


# ---------------------------------------------------------------------- plan
def render_plan(plan: Plan, console: Console) -> None:
    console.print(f"[bold]Plan for {plan.host}[/bold] ({plan.platform})  hash={plan.plan_hash}")
    if plan.is_empty:
        console.print("No changes. Device matches desired state.")
    for sp in plan.sections:
        console.print(f"\n[{sp.order}] {sp.phase}: {sp.section}")
        for change in sp.changes:
            console.print(f"  {change.action.value:<7} {change.target}")
            for cmd in change.commands:
                prefix = "-" if change.action.value == "delete" else "+"
                console.print(f"      {prefix} {cmd}")
    s = plan.summary
    console.print(
        f"\nSummary: add={s.add} update={s.update} delete={s.delete} "
        f"reorder={s.reorder} risks={s.risks}"
    )
    for risk in plan.risks:
        console.print(
            f"  [yellow]{risk.severity.value}[/yellow] {risk.code} ({risk.section}): {risk.message}"
        )


@app.command()
def plan(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    json_output: JsonOpt = False,
) -> None:
    """Read-only: compute the exact CLI diff against live state."""
    try:
        engine = Engine(config_dir)
        plans = engine.plan(env=env, host=host, sections=section)
    except CarveError as exc:
        _fail(exc, json_output)
    if json_output:
        payload = [p.model_dump(mode="json") for p in plans]
        emit_json(payload[0] if len(payload) == 1 else payload, engine.secret_values())
    else:
        console = _console(False)
        for p in plans:
            render_plan(p, console)
    raise typer.Exit(code=0)


# --------------------------------------------------------------------- apply
def render_apply(result: ApplyResult, console: Console) -> None:
    mode = " (dry-run)" if result.dry_run else ""
    status = "[green]success[/green]" if result.success else "[red]failed[/red]"
    console.print(f"Apply {status} for {result.host}{mode}")
    if result.snapshot:
        console.print(f"  snapshot: {result.snapshot}")
    for sr in result.sections:
        console.print(f"  {sr.phase}: {sr.section} ({len(sr.commands_sent)} command(s))")
        if result.dry_run:
            for cmd in sr.commands_sent:
                console.print(f"      {cmd}")
    if result.verified is not None:
        console.print(f"  verified: {result.verified}")
    if result.saved is not None:
        console.print(f"  saved: {result.saved}")
    for err in result.errors:
        console.print(f"  [red]{err}[/red]")
    if result.restore_hint:
        console.print(f"  restore: {result.restore_hint}")


@app.command()
def apply(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    json_output: JsonOpt = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show commands without changing the device.")
    ] = False,
    plan_file: Annotated[
        Path | None,
        typer.Option(
            "--plan-file", "--plan", help="Apply exactly this reviewed plan JSON (hash-verified)."
        ),
    ] = None,
    no_snapshot: Annotated[
        bool, typer.Option("--no-snapshot", help="Skip the pre-deploy snapshot.")
    ] = False,
    no_save: Annotated[
        bool, typer.Option("--no-save", help="Do not run write memory afterwards.")
    ] = False,
) -> None:
    """Snapshot, two-phase apply, verify, write memory."""
    try:
        if plan_file is not None:
            load_plan_file(plan_file)
        engine = Engine(config_dir)
        results = engine.apply(
            env=env,
            host=host,
            sections=section,
            dry_run=dry_run,
            plan_file=plan_file,
            snapshot=not no_snapshot,
            write_memory=not no_save,
        )
    except CarveError as exc:
        _fail(exc, json_output)
    ok = all(r.success for r in results)
    if json_output:
        emit_json([r.model_dump(mode="json") for r in results], engine.secret_values())
    else:
        console = _console(False)
        for r in results:
            render_apply(r, console)
    raise typer.Exit(code=0 if ok else 1)


# -------------------------------------------------------------------- verify
@app.command()
def verify(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    json_output: JsonOpt = False,
) -> None:
    """Read-only drift check."""
    try:
        engine = Engine(config_dir)
        results: list[VerifyResult] = engine.verify(env=env, host=host, sections=section)
    except CarveError as exc:
        _fail(exc, json_output)
    ok = all(r.in_sync for r in results)
    if json_output:
        emit_json([r.model_dump(mode="json") for r in results], engine.secret_values())
    else:
        console = _console(False)
        for r in results:
            state = "[green]in sync[/green]" if r.in_sync else "[red]drift[/red]"
            console.print(f"{r.host}: {state}")
            for s in r.sections:
                console.print(f"  {s.section}: {'in sync' if s.in_sync else 'drift'}")
    raise typer.Exit(code=0 if ok else 1)


# -------------------------------------------------------------------- import
def render_import(result: ImportResult, console: Console) -> None:
    s = result.summary
    console.print(
        f"Imported [bold]{result.host}[/bold] ({result.platform}): "
        f"{s.sections_imported}/{s.sections_scanned} section(s), "
        f"{s.secrets_detected} secret placeholder(s)"
    )
    if result.device_file:
        console.print(f"  device YAML: {result.device_file}")
    if result.secrets_file:
        console.print(f"  secrets template: {result.secrets_file}")
    for sec in result.sections:
        if sec.imported:
            loc = f" -> {sec.file}" if sec.file else ""
            console.print(
                f"  [green]+[/green] {sec.section} "
                f"(tier {sec.tier}, {sec.item_count} item(s)){loc}"
            )
    for warn in result.warnings:
        console.print(f"  [yellow]warning:[/yellow] {warn}")


@app.command("import")
def import_config(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    json_output: JsonOpt = False,
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Output directory for generated YAML.")
    ] = Path("imported"),
    split: Annotated[
        bool, typer.Option("--split", help="Write one YAML file per section under <out>/<host>/.")
    ] = False,
    include_empty: Annotated[
        bool, typer.Option("--include-empty", help="Include empty sections in the import report.")
    ] = False,
) -> None:
    """Brownfield onboarding: export live device config to schema-valid YAML."""
    try:
        engine = Engine(config_dir)
        results = engine.import_hosts(
            out_dir=out,
            env=env,
            host=host,
            sections=section,
            split=split,
            include_empty=include_empty,
        )
    except CarveError as exc:
        _fail(exc, json_output)
    if json_output:
        payload = [r.model_dump(mode="json") for r in results]
        emit_json(payload[0] if len(payload) == 1 else payload, engine.secret_values())
    else:
        console = _console(False)
        for r in results:
            render_import(r, console)
    raise typer.Exit(code=0)


# ------------------------------------------------------------------ snapshot
@app.command()
def snapshot(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    json_output: JsonOpt = False,
    prune: Annotated[
        bool, typer.Option("--prune", help="Prune old snapshots after creating.")
    ] = False,
    keep: Annotated[int, typer.Option("--keep", help="Snapshots to keep when pruning.")] = 10,
) -> None:
    """Create an ASA-native snapshot (disk0:/carve-backup-YYYYMMDD_HHMMSS.cfg)."""
    results = []
    try:
        engine = Engine(config_dir)
        for hostname in engine.hosts(env, host):
            device = engine._device(hostname)
            session = engine.session_factory(device)
            with session:
                name = session.create_snapshot()
                deleted = session.prune_snapshots(keep=keep) if prune else []
            results.append({"host": hostname, "snapshot": name, "pruned": deleted})
    except CarveError as exc:
        _fail(exc, json_output)
    if json_output:
        emit_json(results)
    else:
        console = _console(False)
        for r in results:
            console.print(f"{r['host']}: {r['snapshot']}")
            for d in r["pruned"]:
                console.print(f"  pruned {d}")
    raise typer.Exit(code=0)


# -------------------------------------------------------------------- schema
@app.command()
def schema(
    section: Annotated[str | None, typer.Argument(help="Section name; omit for all.")] = None,
    config_dir: ConfigDir = Path("."),
    platform: Annotated[str, typer.Option("--platform", help="Platform namespace.")] = "cisco_asa",
    json_output: JsonOpt = False,
    out: Annotated[
        Path | None, typer.Option("--out", "-o", help="Write schema JSON to this file.")
    ] = None,
) -> None:
    """Export JSON Schema(s) for configuration sections."""
    try:
        schemas = Engine(config_dir).schemas(platform=platform, section=section)
    except CarveError as exc:
        _fail(exc, json_output)
    payload: Any = schemas[section] if section else schemas
    text = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False)
    if out is not None:
        out.write_text(text + "\n", encoding="utf-8")
    sys.stdout.write(text + "\n")
    raise typer.Exit(code=0)



# ------------------------------------------------------------------ sections
@app.command()
def sections(
    config_dir: ConfigDir = Path("."),
    platform: Annotated[str, typer.Option("--platform", help="Platform namespace.")] = "cisco_asa",
    tier: Annotated[int | None, typer.Option("--tier", help="Filter by tier (1 or 2).")] = None,
    json_output: JsonOpt = False,
) -> None:
    """List registered configuration sections, tiers, and DAG dependencies."""
    try:
        infos = Engine(config_dir).list_sections(platform=platform, tier=tier)
    except CarveError as exc:
        _fail(exc, json_output)
    if json_output:
        emit_json([i.model_dump(mode="json") for i in infos])
    else:
        console = _console(False)
        table = Table(title=f"CARVE sections ({platform})")
        table.add_column("Section")
        table.add_column("Tier")
        table.add_column("Depends On")
        table.add_column("Description")
        for i in infos:
            table.add_row(
                i.name,
                str(i.tier),
                ", ".join(i.depends_on) or "-",
                i.description,
            )
        console.print(table)
    raise typer.Exit(code=0)


# ----------------------------------------------------------------------- mcp
@app.command()
def mcp(
    config_dir: ConfigDir = Path("."),
    transport: Annotated[
        str, typer.Option("--transport", help="MCP transport: stdio or sse.")
    ] = "stdio",
) -> None:
    """Run the optional CARVE Model Context Protocol (MCP) server."""
    from carve.mcp import create_mcp_server

    try:
        server = create_mcp_server(config_dir=config_dir)
    except CarveError as exc:
        _fail(exc, False)
    server.run(transport=transport)


if __name__ == "__main__":
    app()
