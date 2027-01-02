"""Operator-friendly terminal reporting and plain-text deploy logging."""

from __future__ import annotations

import io
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from carve import __version__
from carve.core.errors import PlanIntegrityError, SecretError, TransportError
from carve.core.models import (
    ApplyResult,
    ChangeAction,
    ConfirmResult,
    DeploymentRecord,
    ImportResult,
    Plan,
    RiskSeverity,
    RollbackResult,
    ValidationReport,
    VerifyResult,
)
from carve.core.secrets import redact

_RULE_WIDTH = 78
_SECRET_ENV_RE = re.compile(r"\b(CARVE_SECRET_[A-Z0-9_]+)\b")


def make_console(
    *,
    stderr: bool = False,
    stream: TextIO | None = None,
    no_color: bool | None = None,
) -> Console:
    """Create a Rich Console that automatically disables ANSI escape codes when not a TTY."""
    target = stream if stream is not None else (sys.stderr if stderr else sys.stdout)
    is_tty = bool(getattr(target, "isatty", lambda: False)())
    disable_color = (not is_tty) if no_color is None else no_color
    return Console(
        file=stream,
        stderr=stderr if stream is None else False,
        no_color=disable_color,
        force_terminal=False if disable_color else None,
        highlight=False,
        width=None if (is_tty and not disable_color) else 100,
    )


def format_duration(elapsed_s: float | None) -> str:
    """Format elapsed seconds into a compact human-readable string."""
    if elapsed_s is None:
        return "-"
    if elapsed_s < 0:
        elapsed_s = 0.0
    if elapsed_s < 60:
        return f"{elapsed_s:.1f}s"
    total_secs = int(elapsed_s)
    mins, secs = divmod(total_secs, 60)
    return f"{mins}m {secs:02d}s"


def _timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _print_header(console: Console, left: str, sub: str | None = None) -> None:
    ts = _timestamp()
    rule_len = max(6, _RULE_WIDTH - len(left) - len(ts) - 4)
    console.print(
        f"[bold]{escape(left)}[/bold]  [dim]{'─' * rule_len}[/dim]  [dim]{ts}[/dim]"
    )
    if sub:
        console.print(f"[dim]{escape(sub)}[/dim]")


def _print_rule(console: Console) -> None:
    console.print(f"[dim]{'─' * _RULE_WIDTH}[/dim]")


def _base_table() -> Table:
    return Table(
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        header_style="bold",
        padding=(0, 1),
    )


def _severity_badge(sev: RiskSeverity) -> str:
    label = f"[{sev.value.upper():^8}]"
    if sev in (RiskSeverity.CRITICAL, RiskSeverity.HIGH):
        return f"[bold red]{label}[/bold red]"
    if sev == RiskSeverity.MEDIUM:
        return f"[bold yellow]{label}[/bold yellow]"
    return f"[cyan]{label}[/cyan]"


# ------------------------------------------------------------------ validate
def render_validate(
    report: ValidationReport,
    console: Console,
    *,
    elapsed_s: float | None = None,
) -> None:
    """Render an offline validation report."""
    hosts_label = ", ".join(report.hosts) if report.hosts else "none"
    _print_header(
        console,
        "CARVE validate",
        sub=f"carve {__version__}  |  hosts: {hosts_label}",
    )

    if report.issues:
        table = _base_table()
        table.add_column("Host", style="bold")
        table.add_column("Section")
        table.add_column("Severity", justify="center")
        table.add_column("Message")
        for issue in report.issues:
            sev_badge = (
                "[bold red][ ERROR ][/bold red]"
                if issue.severity == "error"
                else "[bold yellow][  WARN ][/bold yellow]"
            )
            table.add_row(
                escape(issue.host or "-"),
                escape(issue.section),
                sev_badge,
                escape(issue.message),
            )
        console.print(table)

    err_count = sum(1 for i in report.issues if i.severity == "error")
    warn_count = sum(1 for i in report.issues if i.severity == "warning")
    _print_rule(console)
    parts = [f"Hosts: {len(report.hosts)}", f"Errors: {err_count}", f"Warnings: {warn_count}"]
    if elapsed_s is not None:
        parts.append(f"Duration: {format_duration(elapsed_s)}")
    console.print("   ".join(parts))

    dur_suffix = f"  |  {format_duration(elapsed_s)}" if elapsed_s is not None else ""
    if report.valid:
        console.print(
            f"[bold green]VALIDATION PASSED  |  {len(report.hosts)} host(s)"
            f"  |  0 errors{dur_suffix}[/bold green]"
        )
    else:
        console.print(
            f"[bold red]VALIDATION FAILED  |  {err_count} error(s), "
            f"{warn_count} warning(s){dur_suffix}[/bold red]"
        )


# ---------------------------------------------------------------------- plan
def render_plan(
    plan: Plan,
    console: Console,
    *,
    saved_to: str | Path | None = None,
    elapsed_s: float | None = None,
) -> None:
    """Render an operator-friendly plan summary table, CLI diff preview, and risks."""
    env_part = f"  [{plan.environment}]" if plan.environment else ""
    sub_parts = [f"CARVE v{plan.carve_version}", f"hash={plan.plan_hash or 'none'}"]
    if plan.requires_approval:
        sub_parts.append("approval required")
    _print_header(
        console,
        f"{plan.host} ({plan.platform}){env_part}",
        sub="  |  ".join(sub_parts),
    )

    if plan.sections:
        console.print("\n[bold]PLAN[/bold]")
        table = _base_table()
        table.add_column("Order", justify="right", style="dim")
        table.add_column("Phase", style="dim")
        table.add_column("Section", style="bold")
        table.add_column("+ add", justify="right")
        table.add_column("~ upd", justify="right")
        table.add_column("- del", justify="right")
        table.add_column("Status", justify="center")
        for sp in plan.sections:
            adds = sum(1 for c in sp.changes if c.action == ChangeAction.ADD)
            upds = sum(
                1 for c in sp.changes if c.action in (ChangeAction.UPDATE, ChangeAction.REORDER)
            )
            dels = sum(1 for c in sp.changes if c.action == ChangeAction.DELETE)
            badge = (
                "[bold cyan][  PLAN  ][/bold cyan]"
                if sp.has_changes
                else "[dim][UNCHANGED][/dim]"
            )
            table.add_row(
                str(sp.order),
                escape(sp.phase),
                escape(sp.section),
                f"[green]{adds}[/green]" if adds else "[dim]0[/dim]",
                f"[yellow]{upds}[/yellow]" if upds else "[dim]0[/dim]",
                f"[red]{dels}[/red]" if dels else "[dim]0[/dim]",
                badge,
            )
        console.print(table)

    if not plan.is_empty:
        for sp in plan.sections:
            if not sp.has_changes:
                continue
            console.print(f"[bold][{sp.order}] {escape(sp.phase)}: {escape(sp.section)}[/bold]")
            for change in sp.changes:
                if change.action == ChangeAction.NOOP:
                    continue
                console.print(f"  [dim]{change.action.value:<7}[/dim] {escape(change.target)}")
                for cmd in change.commands:
                    if change.action == ChangeAction.DELETE:
                        console.print(f"      [red]- {escape(cmd)}[/red]")
                    elif change.action in (ChangeAction.UPDATE, ChangeAction.REORDER):
                        console.print(f"      [yellow]~ {escape(cmd)}[/yellow]")
                    else:
                        console.print(f"      [green]+ {escape(cmd)}[/green]")

    if plan.risks:
        console.print("\n[bold]RISKS[/bold]")
        for risk in plan.risks:
            console.print(
                f"  {_severity_badge(risk.severity)} "
                f"[bold]{escape(risk.code)}[/bold] ({escape(risk.section)}): "
                f"{escape(risk.message)}"
            )

    s = plan.summary
    _print_rule(console)
    console.print(
        f"Totals:    Add: {s.add}   Update: {s.update}   Delete: {s.delete}   "
        f"Reorder: {s.reorder}   Risks: {s.risks}"
    )
    if elapsed_s is not None:
        console.print(f"Duration:  {format_duration(elapsed_s)}")
    if saved_to is not None:
        console.print(f"Plan file: {escape(str(saved_to))}")

    if plan.is_empty:
        console.print(
            f"[bold green]NO CHANGES  |  {escape(plan.host)} matches desired state[/bold green]"
        )
    else:
        console.print(
            f"[bold cyan]PLAN READY  |  {escape(plan.host)}  |  "
            f"+{s.add} ~{s.update} -{s.delete}  |  review before apply[/bold cyan]"
        )


# --------------------------------------------------------------------- apply
def render_apply(
    result: ApplyResult,
    console: Console,
    *,
    elapsed_s: float | None = None,
    log_file: str | Path | None = None,
) -> None:
    """Render an operator-friendly apply/deploy report with verify table and restore footer."""
    mode_tag = "  [DRY RUN]" if result.dry_run else ""
    sub_parts = [f"CARVE v{__version__}"]
    if result.deployment_id:
        sub_parts.append(f"id={result.deployment_id}")
    if result.plan_hash:
        sub_parts.append(f"hash={result.plan_hash}")
    if result.transactional_commit_used:
        sub_parts.append(f"tx-commit={','.join(result.transactional_commit_used)}")
    _print_header(console, f"{result.host}{mode_tag}", sub="  |  ".join(sub_parts))

    console.print("\n[bold]DEPLOY[/bold]")
    if result.sections:
        table = _base_table()
        table.add_column("Section", style="bold")
        table.add_column("Phase", style="dim")
        table.add_column("Cmds", justify="right")
        table.add_column("Status", justify="center")
        for sr in result.sections:
            if not sr.success:
                badge = "[bold red][  FAIL  ][/bold red]"
            elif result.dry_run:
                badge = "[bold cyan][DRY RUN][/bold cyan]"
            elif not sr.commands_sent:
                badge = "[dim][UNCHANGED][/dim]"
            else:
                badge = "[bold green][   OK   ][/bold green]"
            table.add_row(
                escape(sr.section),
                escape(sr.phase),
                str(len(sr.commands_sent)),
                badge,
            )
        console.print(table)

        if result.dry_run:
            for sr in result.sections:
                if not sr.commands_sent:
                    continue
                console.print(f"[bold]{escape(sr.phase)}: {escape(sr.section)}[/bold]")
                for cmd in sr.commands_sent:
                    console.print(f"      {escape(cmd)}")
    else:
        console.print("[dim]No section changes to apply.[/dim]")

    if (
        result.connectivity_ok is not None
        or result.verified is not None
        or result.saved is not None
        or result.rollback is not None
    ):
        console.print("\n[bold]VERIFY[/bold]")
        vtable = _base_table()
        vtable.add_column("Check", style="bold")
        vtable.add_column("Result")
        vtable.add_column("Status", justify="center")
        if result.connectivity_ok is not None:
            vtable.add_row(
                "SSH connectivity",
                "reachable" if result.connectivity_ok else "unreachable",
                "[bold green][   OK   ][/bold green]"
                if result.connectivity_ok
                else "[bold red][  FAIL  ][/bold red]",
            )
        if result.verified is not None:
            vtable.add_row(
                "Post-deploy verify",
                "in sync" if result.verified else "drift detected",
                "[bold green][   OK   ][/bold green]"
                if result.verified
                else "[bold yellow][ DRIFT  ][/bold yellow]",
            )
        if result.rollback is not None and result.rollback.attempted:
            rb = result.rollback
            rb_msg = (
                "reverted + verified"
                if rb.success
                else ("reverted with drift: " + ", ".join(rb.remaining_drift)
                      if rb.remaining_drift
                      else "rollback failed")
            )
            vtable.add_row(
                "Auto-rollback",
                rb_msg,
                "[bold green][   OK   ][/bold green]"
                if rb.success
                else "[bold red][  FAIL  ][/bold red]",
            )
        if result.saved is not None:
            if result.confirm_pending:
                vtable.add_row(
                    "Write memory",
                    "deferred (commit-confirmed pending)",
                    "[bold cyan][PENDING ][/bold cyan]",
                )
            else:
                vtable.add_row(
                    "Write memory",
                    "saved" if result.saved else "not saved",
                    "[bold green][   OK   ][/bold green]"
                    if result.saved
                    else "[bold red][  FAIL  ][/bold red]",
                )
        console.print(vtable)

    if result.errors:
        console.print("\n[bold red]ERRORS[/bold red]")
        for err in result.errors:
            console.print(f"  [red]- {escape(err)}[/red]")

    succeeded = sum(1 for sr in result.sections if sr.success and len(sr.commands_sent) > 0)
    failed = sum(1 for sr in result.sections if not sr.success)
    unchanged = sum(1 for sr in result.sections if sr.success and len(sr.commands_sent) == 0)

    _print_rule(console)
    console.print(f"Sections:  Succeeded: {succeeded}   Failed: {failed}   Unchanged: {unchanged}")
    if elapsed_s is not None:
        console.print(f"Duration:  {format_duration(elapsed_s)}")
    if log_file is not None:
        console.print(f"Log:       {escape(str(log_file))}")
    if result.snapshot:
        console.print(f"Snapshot:  {escape(result.snapshot)}")
        restore_cmd = result.restore_hint or f"copy {result.snapshot} startup-config && reload"
        console.print(f"Restore:   {escape(restore_cmd)}")

    if not result.success:
        if result.verified is False:
            console.print(
                f"[bold yellow]DEPLOYMENT COMPLETE — VERIFY FAILED  |  "
                f"{escape(result.host)}[/bold yellow]"
            )
        else:
            stopped = next((sr.section for sr in result.sections if not sr.success), None)
            suffix = f"  |  stopped at {escape(stopped)}" if stopped else ""
            console.print(
                f"[bold red]DEPLOYMENT FAILED  |  {escape(result.host)}{suffix}[/bold red]"
            )
    elif result.dry_run:
        console.print(
            f"[bold cyan]DRY RUN COMPLETE  |  {escape(result.host)}  |  "
            f"no changes applied[/bold cyan]"
        )
    elif result.confirm_pending:
        deadline = result.confirm_deadline or "timeout"
        fb = "  |  on-device reload fallback ARMED" if result.reload_fallback_armed else ""
        console.print(
            f"[bold cyan]COMMIT-CONFIRMED PENDING  |  {escape(result.host)}  |  "
            f"deadline {escape(deadline)}{fb}[/bold cyan]"
        )
        if result.deployment_id:
            console.print(
                f"Confirm with: [bold]carve confirm {escape(result.deployment_id)}[/bold]"
            )
    elif result.verified is True:
        console.print(
            f"[bold green]DEPLOYMENT COMPLETE + VERIFIED  |  {escape(result.host)}[/bold green]"
        )
    else:
        console.print(
            f"[bold green]DEPLOYMENT COMPLETE  |  {escape(result.host)}[/bold green]"
        )


def write_apply_log(
    results: list[ApplyResult],
    log_dir: Path,
    *,
    elapsed_s: float | None = None,
    secrets: set[str] | None = None,
) -> Path:
    """Write a plain-text (no ANSI), secret-redacted deploy log file and return its path."""
    log_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = log_dir / f"deploy_{stamp}.log"
    suffix = 1
    while log_path.exists():
        log_path = log_dir / f"deploy_{stamp}_{suffix}.log"
        suffix += 1

    buf = io.StringIO()
    log_console = make_console(stream=buf, no_color=True)
    for idx, res in enumerate(results):
        if idx > 0:
            log_console.print("")
        render_apply(res, log_console, elapsed_s=elapsed_s, log_file=log_path)
        cmds_sections = [sr for sr in res.sections if sr.commands_sent]
        if cmds_sections and not res.dry_run:
            log_console.print("\nCOMMANDS SENT")
            for sr in cmds_sections:
                log_console.print(f"  [{sr.phase}] {sr.section}")
                for cmd in sr.commands_sent:
                    log_console.print(f"      {cmd}")

    text = buf.getvalue()
    if secrets:
        text = redact(text, secrets)
    log_path.write_text(text, encoding="utf-8")
    return log_path


# -------------------------------------------------------------------- verify
def render_verify(
    result: VerifyResult,
    console: Console,
    *,
    elapsed_s: float | None = None,
) -> None:
    """Render an operator-friendly drift verification table."""
    _print_header(console, result.host, sub=f"CARVE v{__version__}  |  verify")

    console.print("\n[bold]VERIFY[/bold]")
    if result.sections:
        table = _base_table()
        table.add_column("Section", style="bold")
        table.add_column("Drift", justify="right")
        table.add_column("Status", justify="center")
        for sec in result.sections:
            drift_count = len(sec.drift)
            badge = (
                "[bold green][   OK   ][/bold green]"
                if sec.in_sync
                else "[bold yellow][ DRIFT  ][/bold yellow]"
            )
            table.add_row(
                escape(sec.section),
                str(drift_count),
                badge,
            )
        console.print(table)

        for sec in result.sections:
            if not sec.in_sync and sec.drift:
                console.print(f"[bold yellow]Drift in {escape(sec.section)}:[/bold yellow]")
                for ch in sec.drift:
                    console.print(
                        f"  [dim]{ch.action.value:<7}[/dim] {escape(ch.target)}"
                    )
    else:
        console.print("[dim]No sections verified.[/dim]")

    in_sync_cnt = sum(1 for s in result.sections if s.in_sync)
    drift_cnt = sum(1 for s in result.sections if not s.in_sync)
    _print_rule(console)
    parts = [f"Sections:  In sync: {in_sync_cnt}   Drift: {drift_cnt}"]
    if elapsed_s is not None:
        parts.append(f"Duration: {format_duration(elapsed_s)}")
    console.print("   ".join(parts))

    if result.in_sync:
        console.print(
            f"[bold green]VERIFY PASSED  |  {escape(result.host)}  |  0 drift[/bold green]"
        )
    else:
        console.print(
            f"[bold yellow]DRIFT DETECTED  |  {escape(result.host)}  |  "
            f"{drift_cnt} section(s) out of sync[/bold yellow]"
        )


# -------------------------------------------------------------------- import
def render_import(
    result: ImportResult,
    console: Console,
    *,
    elapsed_s: float | None = None,
) -> None:
    """Render a brownfield import summary table."""
    s = result.summary
    _print_header(
        console,
        f"{result.host} ({result.platform})",
        sub=f"CARVE v{__version__}  |  import -> {result.out_dir}",
    )

    imported_sections = [sec for sec in result.sections if sec.imported]
    if imported_sections:
        console.print("\n[bold]IMPORTED SECTIONS[/bold]")
        table = _base_table()
        table.add_column("Section", style="bold")
        table.add_column("Tier", justify="right")
        table.add_column("Items", justify="right")
        table.add_column("File")
        for sec in imported_sections:
            table.add_row(
                escape(sec.section),
                str(sec.tier),
                str(sec.item_count),
                escape(sec.file or "-"),
            )
        console.print(table)

    if result.warnings:
        console.print("\n[bold yellow]WARNINGS[/bold yellow]")
        for warn in result.warnings:
            console.print(f"  [yellow]- {escape(warn)}[/yellow]")

    _print_rule(console)
    console.print(
        f"Imported:  {s.sections_imported}/{s.sections_scanned} section(s)   "
        f"Secrets: {s.secrets_detected} placeholder(s)"
    )
    if result.device_file:
        console.print(f"Device:    {escape(result.device_file)}")
    if result.secrets_file:
        console.print(f"Secrets:   {escape(result.secrets_file)}")
    if elapsed_s is not None:
        console.print(f"Duration:  {format_duration(elapsed_s)}")

    console.print(
        f"[bold green]IMPORT COMPLETE  |  {escape(result.host)}  |  "
        f"{s.sections_imported} section(s)[/bold green]"
    )


# ------------------------------------------------------------------ snapshot
def render_snapshot(
    results: list[dict[str, Any]],
    console: Console,
    *,
    elapsed_s: float | None = None,
) -> None:
    """Render an ASA snapshot summary table."""
    _print_header(console, "CARVE snapshot", sub=f"carve {__version__}")

    if results:
        table = _base_table()
        table.add_column("Host", style="bold")
        table.add_column("Snapshot")
        table.add_column("Pruned", justify="right")
        table.add_column("Status", justify="center")
        for r in results:
            pruned = r.get("pruned") or []
            table.add_row(
                escape(str(r["host"])),
                escape(str(r["snapshot"])),
                str(len(pruned)),
                "[bold green][   OK   ][/bold green]",
            )
        console.print(table)

    _print_rule(console)
    parts = [f"Snapshots: {len(results)}"]
    if elapsed_s is not None:
        parts.append(f"Duration: {format_duration(elapsed_s)}")
    console.print("   ".join(parts))
    console.print(
        f"[bold green]SNAPSHOT COMPLETE  |  {len(results)} host(s)[/bold green]"
    )


# -------------------------------------------------------------------- errors
def format_error_hint(exc: Exception) -> str | None:
    """Return a concise, operator-friendly hint for common CARVE errors (never prints secrets)."""
    msg = str(exc)
    lower = msg.lower()

    if (
        isinstance(exc, SecretError)
        or "not found: environment variable" in lower
        or "{{ secret:" in lower
    ):
        m = _SECRET_ENV_RE.search(msg)
        if m:
            var = m.group(1)
            return (
                f"Export the missing secret variable (for example: export {var}='...') "
                "or verify your configured secrets backend."
            )
        return (
            "Verify that every {{ secret:... }} reference is populated in your "
            "configured secrets backend."
        )

    if (
        isinstance(exc, PlanIntegrityError)
        or "approved plan is stale" in lower
        or "plan_hash" in lower
    ):
        return (
            "Re-run 'carve plan --out <file>' to generate a fresh plan against "
            "the current device state."
        )

    if any(
        token in lower
        for token in (
            "authentication",
            "auth failed",
            "permission denied",
            "bad password",
            "login failed",
        )
    ):
        return (
            "Check device.connection.username, your SSH/enable password secret "
            "variables (CARVE_SECRET_*), and AAA settings on the firewall."
        )

    if isinstance(exc, TransportError) and any(
        token in lower
        for token in (
            "refused",
            "timed out",
            "timeout",
            "unreachable",
            "name or service not known",
            "could not resolve",
            "no route to host",
        )
    ):
        return (
            "Check device.connection.host and port, network or VPN reachability, "
            "and management 'ssh' access rules on the ASA."
        )

    return None


def render_error(exc: Exception, console: Console) -> None:
    """Render an error message plus an optional operator hint."""
    console.print(f"[bold red]Error:[/bold red] {escape(str(exc))}")
    hint = format_error_hint(exc)
    if hint:
        console.print(f"[cyan]Hint:[/cyan] {escape(hint)}")


# ---------------------------------------------- confirm / rollback / history
def render_confirm(result: ConfirmResult, console: Console) -> None:
    _print_header(console, f"Confirm {result.deployment_id}", sub=f"host={result.host}")
    table = _base_table()
    table.add_column("Step", style="bold")
    table.add_column("Result")
    table.add_row("Watcher stopped", "yes" if result.watcher_stopped else "no (not running)")
    table.add_row("Reload cancelled", "yes" if result.reload_cancelled else "not armed")
    table.add_row("Write memory", "saved" if result.saved else "skipped")
    console.print(table)
    if result.errors:
        console.print("\n[bold red]ERRORS[/bold red]")
        for err in result.errors:
            console.print(f"  [red]- {escape(err)}[/red]")
    if result.confirmed:
        console.print(
            f"[bold green]CONFIRMED  |  {escape(result.deployment_id)}  |  "
            f"{escape(result.host)}[/bold green]"
        )
    else:
        console.print(
            f"[bold red]CONFIRM FAILED  |  {escape(result.deployment_id)}[/bold red]"
        )


def render_rollback(
    record: DeploymentRecord,
    result: RollbackResult,
    console: Console,
    *,
    dry_run: bool = False,
) -> None:
    tag = "  [DRY RUN]" if dry_run else ""
    _print_header(
        console,
        f"Rollback {record.id}{tag}",
        sub=f"host={record.host}  |  sections={','.join(record.touched_sections)}",
    )
    if result.sections:
        table = _base_table()
        table.add_column("Section", style="bold")
        table.add_column("Phase", style="dim")
        table.add_column("Cmds", justify="right")
        table.add_column("Status", justify="center")
        for sr in result.sections:
            badge = (
                "[bold cyan][DRY RUN][/bold cyan]"
                if dry_run
                else (
                    "[bold green][   OK   ][/bold green]"
                    if sr.success
                    else "[bold red][  FAIL  ][/bold red]"
                )
            )
            table.add_row(escape(sr.section), escape(sr.phase), str(len(sr.commands_sent)), badge)
        console.print(table)
    else:
        console.print("[dim]Device already matches pre-deploy state (no rollback commands).[/dim]")
    if result.errors:
        console.print("\n[bold red]ERRORS[/bold red]")
        for err in result.errors:
            console.print(f"  [red]- {escape(err)}[/red]")
    if dry_run:
        console.print(
            f"[bold cyan]ROLLBACK PLAN READY  |  {escape(record.id)}  |  "
            f"re-run with --yes to apply[/bold cyan]"
        )
    elif result.success:
        saved_txt = " + saved" if result.saved else ""
        console.print(
            f"[bold green]ROLLBACK COMPLETE + VERIFIED{saved_txt}  |  "
            f"{escape(record.id)}[/bold green]"
        )
    else:
        console.print(f"[bold red]ROLLBACK FAILED  |  {escape(record.id)}[/bold red]")


def render_history(records: list[DeploymentRecord], console: Console) -> None:
    if not records:
        console.print("[dim]No deployment history recorded yet.[/dim]")
        return
    table = _base_table()
    table.add_column("Deployment ID", style="bold")
    table.add_column("Timestamp", style="dim")
    table.add_column("Host")
    table.add_column("Status")
    table.add_column("Delta")
    table.add_column("Sections")
    for r in records:
        s = r.delta_summary
        delta = f"+{s.add} ~{s.update} -{s.delete}"
        if r.status in ("succeeded", "confirmed"):
            st = f"[bold green]{r.status}[/bold green]"
        elif r.status == "pending_confirm":
            st = f"[bold cyan]{r.status}[/bold cyan]"
        elif r.status in ("rolled_back", "reverted"):
            st = f"[bold yellow]{r.status}[/bold yellow]"
        else:
            st = f"[bold red]{r.status}[/bold red]"
        table.add_row(
            escape(r.id),
            escape(r.timestamp),
            escape(r.host),
            st,
            delta,
            escape(", ".join(r.touched_sections)),
        )
    console.print(table)
