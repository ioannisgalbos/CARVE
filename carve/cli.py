"""CARVE command-line interface."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from carve import __version__
from carve.core.engine import Engine, load_plan_file
from carve.core.errors import CarveError
from carve.core.models import ValidationReport, VerifyResult
from carve.core.secrets import redact_structure
from carve.reporting import (
    make_console,
    render_apply,
    render_error,
    render_import,
    render_plan,
    render_snapshot,
    render_validate,
    render_verify,
    write_apply_log,
)

__all__ = [
    "app",
    "emit_json",
    "render_apply",
    "render_import",
    "render_plan",
]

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
ConfirmOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--confirm",
        help=(
            "Confirm a guarded service-affecting operation "
            "(repeatable, e.g. --confirm interface:GigabitEthernet0/3)."
        ),
    ),
]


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


def _serialize_json(payload: Any, secrets: set[str] | None = None) -> str:
    if secrets:
        payload = redact_structure(payload, secrets)
    return json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def emit_json(payload: Any, secrets: set[str] | None = None) -> None:
    sys.stdout.write(_serialize_json(payload, secrets))


def _fail(exc: Exception, as_json: bool) -> None:
    if as_json:
        emit_json({"ok": False, "error": str(exc), "error_type": type(exc).__name__})
    else:
        render_error(exc, make_console(stderr=True))
    raise typer.Exit(code=2)


def _console(as_json: bool) -> Console:
    return make_console(stderr=as_json)


# ------------------------------------------------------------------ validate
@app.command()
def validate(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    confirm: ConfirmOpt = None,
    json_output: JsonOpt = False,
) -> None:
    """Offline validation: metadata, schemas and cross-references."""
    t0 = time.monotonic()
    try:
        report: ValidationReport = Engine(config_dir).validate(
            env=env, host=host, sections=section, confirm=confirm
        )
    except CarveError as exc:
        _fail(exc, json_output)
    elapsed = time.monotonic() - t0
    if json_output:
        emit_json(report.model_dump(mode="json"))
    else:
        render_validate(report, _console(False), elapsed_s=elapsed)
    raise typer.Exit(code=0 if report.valid else 1)


# ---------------------------------------------------------------------- plan
@app.command()
def plan(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    confirm: ConfirmOpt = None,
    json_output: JsonOpt = False,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            "-o",
            help="Write the redacted, hash-verified plan JSON to this file.",
        ),
    ] = None,
) -> None:
    """Read-only: compute the exact CLI diff against live state."""
    t0 = time.monotonic()
    try:
        engine = Engine(config_dir)
        plans = engine.plan(env=env, host=host, sections=section, confirm=confirm)
    except CarveError as exc:
        _fail(exc, json_output)
    elapsed = time.monotonic() - t0

    secrets = engine.secret_values()
    payload_list = [p.model_dump(mode="json") for p in plans]
    payload: Any = payload_list[0] if len(payload_list) == 1 else payload_list

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(_serialize_json(payload, secrets), encoding="utf-8")

    if json_output:
        emit_json(payload, secrets)
    else:
        console = _console(False)
        for idx, p in enumerate(plans):
            if idx > 0:
                console.print("")
            render_plan(p, console, saved_to=out, elapsed_s=elapsed)
    raise typer.Exit(code=0)


# --------------------------------------------------------------------- apply
@app.command()
def apply(
    config_dir: ConfigDir = Path("."),
    env: EnvOpt = None,
    host: HostOpt = None,
    section: SectionOpt = None,
    confirm: ConfirmOpt = None,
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
    log_dir: Annotated[
        Path | None,
        typer.Option(
            "--log-dir",
            help="Directory for plain-text timestamped deploy logs (no ANSI, secrets redacted).",
        ),
    ] = None,
) -> None:
    """Snapshot, two-phase apply, verify, write memory."""
    t0 = time.monotonic()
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
            confirm=confirm,
        )
    except CarveError as exc:
        _fail(exc, json_output)
    elapsed = time.monotonic() - t0
    secrets = engine.secret_values()

    log_path: Path | None = None
    if log_dir is not None:
        log_path = write_apply_log(results, log_dir, elapsed_s=elapsed, secrets=secrets)

    ok = all(r.success for r in results)
    if json_output:
        emit_json([r.model_dump(mode="json") for r in results], secrets)
    else:
        console = _console(False)
        for idx, r in enumerate(results):
            if idx > 0:
                console.print("")
            render_apply(r, console, elapsed_s=elapsed, log_file=log_path)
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
    t0 = time.monotonic()
    try:
        engine = Engine(config_dir)
        results: list[VerifyResult] = engine.verify(env=env, host=host, sections=section)
    except CarveError as exc:
        _fail(exc, json_output)
    elapsed = time.monotonic() - t0
    ok = all(r.in_sync for r in results)
    if json_output:
        emit_json([r.model_dump(mode="json") for r in results], engine.secret_values())
    else:
        console = _console(False)
        for idx, r in enumerate(results):
            if idx > 0:
                console.print("")
            render_verify(r, console, elapsed_s=elapsed)
    raise typer.Exit(code=0 if ok else 1)


# -------------------------------------------------------------------- import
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
    t0 = time.monotonic()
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
    elapsed = time.monotonic() - t0
    if json_output:
        payload = [r.model_dump(mode="json") for r in results]
        emit_json(payload[0] if len(payload) == 1 else payload, engine.secret_values())
    else:
        console = _console(False)
        for idx, r in enumerate(results):
            if idx > 0:
                console.print("")
            render_import(r, console, elapsed_s=elapsed)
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
    t0 = time.monotonic()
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
    elapsed = time.monotonic() - t0
    if json_output:
        emit_json(results)
    else:
        render_snapshot(results, _console(False), elapsed_s=elapsed)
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
    tier: Annotated[int | None, typer.Option("--tier", help="Filter by tier (0, 1, or 2).")] = None,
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
