"""Tier-2 plugin for Cisco ASA local username accounts and enable password.

Handles ASA 9.20 hashed password output (pbkdf2 / encrypted / nt-encrypted / *****)
without causing perpetual drift, masks all secrets in plans and logs, and raises
a high-severity MGMT_ACCESS risk when removing the last management user or
deleting the enable password.
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.models import (
    REDACTED,
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
    secret_env_var,
    secret_placeholder,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, is_asa_masked
from carve.transport.session import SessionProtocol

_ENABLE_RE = re.compile(
    r"^enable password (?P<value>\S+)(?: (?P<hash_type>pbkdf2|encrypted|nt-encrypted))?$"
)
_USER_PW_RE = re.compile(
    r"^username (?P<name>\S+) password (?P<value>\S+)"
    r"(?: (?P<hash_type>pbkdf2|encrypted|nt-encrypted))?"
    r"(?: privilege (?P<privilege>\d+))?$"
)
_USER_NOPW_RE = re.compile(
    r"^username (?P<name>\S+) nopassword(?: privilege (?P<privilege>\d+))?$"
)


def parse_username_config(output: str) -> dict[str, Any]:
    """Parse 'show running-config username' and 'show running-config enable'."""
    enable: dict[str, Any] | None = None
    users: dict[str, dict[str, Any]] = {}

    for raw in (output or "").splitlines():
        line = " ".join(raw.strip().split())
        if not line:
            continue

        m = _ENABLE_RE.match(line)
        if m:
            val = m.group("value")
            ht = m.group("hash_type")
            enable = {
                "value": val,
                "hash_type": ht,
                "hashed": bool(ht) or is_asa_masked(val),
            }
            continue

        m = _USER_PW_RE.match(line)
        if m:
            name = m.group("name")
            val = m.group("value")
            ht = m.group("hash_type")
            priv = int(m.group("privilege")) if m.group("privilege") is not None else None
            users[name] = {
                "name": name,
                "password": val,
                "hash_type": ht,
                "hashed": bool(ht) or is_asa_masked(val),
                "nopassword": False,
                "privilege": priv,
            }
            continue

        m = _USER_NOPW_RE.match(line)
        if m:
            name = m.group("name")
            priv = int(m.group("privilege")) if m.group("privilege") is not None else None
            users[name] = {
                "name": name,
                "password": None,
                "hash_type": None,
                "hashed": False,
                "nopassword": True,
                "privilege": priv,
            }

    return {"enable": enable, "users": users}


def _passwords_match(desired_pw: str | None, live_val: str | None, live_hashed: bool) -> bool:
    if desired_pw is None and live_val is None:
        return True
    if desired_pw is None or live_val is None:
        return False
    if live_hashed or is_asa_masked(live_val):
        return True
    return desired_pw == live_val


def _priv_equal(want_priv: int | None, live_priv: int | None) -> bool:
    """Compare ASA user privilege levels (ASA omits default privilege 2 in show run)."""
    w = 2 if want_priv is None else want_priv
    lv = 2 if live_priv is None else live_priv
    return w == lv


class UsernamePlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA local users and enable password."""

    name = "username"
    depends_on: tuple[str, ...] = ()

    def __init__(self) -> None:
        self._unmasked_commands: dict[tuple[str, str], list[str]] = {}

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA username section",
            "description": "Local ASA user accounts and enable password (secrets masked).",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enable_password": {"type": ["string", "null"], "minLength": 1},
                "users": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "password": {"type": "string", "minLength": 1},
                            "nopassword": {"type": "boolean", "default": False},
                            "privilege": {"type": "integer", "minimum": 0, "maximum": 15},
                        },
                    },
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [
                ValidationIssue(section=self.name, message="username section must be a mapping")
            ]

        allowed_keys = {"enable_password", "users"}
        for k in desired:
            if k not in allowed_keys:
                issues.append(
                    ValidationIssue(
                        section=self.name, path=str(k), message=f"Unknown key {k!r} in username"
                    )
                )

        if "enable_password" in desired and desired["enable_password"] is not None:
            epw = desired["enable_password"]
            if not isinstance(epw, str) or not epw.strip():
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="enable_password",
                        message="enable_password must be a non-empty string or secret reference",
                    )
                )

        users = desired.get("users")
        if users is not None:
            if not isinstance(users, list):
                issues.append(
                    ValidationIssue(
                        section=self.name, path="users", message="users must be a list"
                    )
                )
                return issues

            seen: set[str] = set()
            for idx, item in enumerate(users):
                prefix = f"users[{idx}]"
                if not isinstance(item, dict):
                    issues.append(
                        ValidationIssue(
                            section=self.name, path=prefix, message="User entry must be a mapping"
                        )
                    )
                    continue
                name = item.get("name")
                if not isinstance(name, str) or not name.strip() or any(c.isspace() for c in name):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{prefix}.name",
                            message="User name must be a non-empty string without whitespace",
                        )
                    )
                elif name in seen:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{prefix}.name",
                            message=f"Duplicate username {name!r}",
                        )
                    )
                else:
                    seen.add(name)

                pw = item.get("password")
                nopw = bool(item.get("nopassword", False))
                if pw is not None and nopw:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=prefix,
                            message="Cannot specify both 'password' and 'nopassword: true'",
                        )
                    )
                elif pw is None and not nopw:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{prefix}.password",
                            message="User must specify 'password' (or 'nopassword: true')",
                        )
                    )
                elif pw is not None and (not isinstance(pw, str) or not pw.strip()):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{prefix}.password",
                            message="password must be a non-empty string or secret reference",
                        )
                    )

                if "privilege" in item and item["privilege"] is not None:
                    priv = item["privilege"]
                    if isinstance(priv, bool) or not isinstance(priv, int) or not (0 <= priv <= 15):
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=f"{prefix}.privilege",
                                message="privilege must be an integer between 0 and 15",
                            )
                        )

        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        user_out = session.send_command("show running-config username")
        enable_out = session.send_command("show running-config enable", check=False)
        return parse_username_config(f"{user_out}\n{enable_out}")

    def _render_user_cmd(self, item: dict[str, Any], *, mask: bool) -> str:
        name = item["name"]
        priv = item.get("privilege")
        priv_suffix = f" privilege {priv}" if priv is not None else ""
        if item.get("nopassword"):
            return f"username {name} nopassword{priv_suffix}"
        pw = REDACTED if mask else str(item["password"])
        return f"username {name} password {pw} pbkdf2{priv_suffix}"

    def _render_live_user_masked(self, live: dict[str, Any]) -> str:
        name = live["name"]
        priv = live.get("privilege")
        priv_suffix = f" privilege {priv}" if priv is not None else ""
        if live.get("nopassword"):
            return f"username {name} nopassword{priv_suffix}"
        ht = f" {live['hash_type']}" if live.get("hash_type") else ""
        return f"username {name} password {REDACTED}{ht}{priv_suffix}"

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        self._unmasked_commands = {}
        if desired is None:
            return self.empty_plan(self.name)

        cur = current or {"enable": None, "users": {}}
        live_enable: dict[str, Any] | None = cur.get("enable")
        live_users: dict[str, dict[str, Any]] = cur.get("users") or {}

        changes: list[Change] = []

        # 1. enable password
        if "enable_password" in desired:
            want_epw = desired.get("enable_password")
            if want_epw:
                if live_enable is None:
                    masked = f"enable password {REDACTED} pbkdf2"
                    unmasked = f"enable password {want_epw} pbkdf2"
                    self._unmasked_commands[("forward", "enable password")] = [unmasked]
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target="enable password",
                            commands=[masked],
                            before=[],
                            after=[masked],
                            phase="forward",
                        )
                    )
                elif not _passwords_match(want_epw, live_enable["value"], live_enable["hashed"]):
                    masked = f"enable password {REDACTED} pbkdf2"
                    unmasked = f"enable password {want_epw} pbkdf2"
                    ht = f" {live_enable['hash_type']}" if live_enable.get("hash_type") else ""
                    before_line = f"enable password {REDACTED}{ht}"
                    self._unmasked_commands[("forward", "enable password")] = [unmasked]
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target="enable password",
                            commands=[masked],
                            before=[before_line],
                            after=[masked],
                            phase="forward",
                        )
                    )
            elif live_enable is not None:
                ht = f" {live_enable['hash_type']}" if live_enable.get("hash_type") else ""
                before_line = f"enable password {REDACTED}{ht}"
                cmd = "no enable password"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target="enable password",
                        commands=[cmd],
                        before=[before_line],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="MGMT_ACCESS",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    "Removing the enable password affects "
                                    "privileged management access."
                                ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        # 2. local users
        if "users" in desired and desired["users"] is not None:
            want_users: dict[str, dict[str, Any]] = {u["name"]: u for u in desired["users"]}

            for name, u in want_users.items():
                live = live_users.get(name)
                masked = self._render_user_cmd(u, mask=True)
                unmasked = self._render_user_cmd(u, mask=False)
                target = f"username {name}"

                if live is None:
                    if masked != unmasked:
                        self._unmasked_commands[("forward", target)] = [unmasked]
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target=target,
                            commands=[masked],
                            before=[],
                            after=[masked],
                            phase="forward",
                        )
                    )
                    continue

                want_nopw = bool(u.get("nopassword", False))
                live_nopw = bool(live.get("nopassword", False))
                pw_same = (
                    (want_nopw and live_nopw)
                    or (
                        not want_nopw
                        and not live_nopw
                        and _passwords_match(
                            u.get("password"), live.get("password"), live["hashed"]
                        )
                    )
                )
                priv_same = _priv_equal(u.get("privilege"), live.get("privilege"))
                if not (pw_same and priv_same):
                    if masked != unmasked:
                        self._unmasked_commands[("forward", target)] = [unmasked]
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=target,
                            commands=[masked],
                            before=[self._render_live_user_masked(live)],
                            after=[masked],
                            phase="forward",
                        )
                    )

            # Check if deletions would leave 0 management users or 0 privilege-15 admins
            remaining_total = len(want_users)
            remaining_priv15 = sum(
                1 for u in want_users.values() if u.get("privilege") == 15
            )
            had_priv15 = any(lu.get("privilege") == 15 for lu in live_users.values())

            for name, live in live_users.items():
                if name in want_users:
                    continue
                target = f"username {name}"
                cmd = f"no username {name}"
                risks: list[RiskFlag] = []
                if remaining_total == 0:
                    risks.append(
                        RiskFlag(
                            code="MGMT_ACCESS",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Removing local user '{name}' leaves no local management "
                                "users configured and may lock out SSH/console access."
                            ),
                            section=self.name,
                            commands=[cmd],
                        )
                    )
                elif had_priv15 and live.get("privilege") == 15 and remaining_priv15 == 0:
                    risks.append(
                        RiskFlag(
                            code="MGMT_ACCESS",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Removing privilege-15 user '{name}' leaves no privilege-15 "
                                "local management users configured."
                            ),
                            section=self.name,
                            commands=[cmd],
                        )
                    )
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=target,
                        commands=[cmd],
                        before=[self._render_live_user_masked(live)],
                        after=[],
                        phase="reverse",
                        risks=risks,
                    )
                )

        return SectionPlan(section=self.name, tier=self.tier, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        masked_commands = plan.commands()
        actual_commands: list[str] = []
        for change in plan.changes:
            key = (change.phase, change.target)
            actual_commands.extend(self._unmasked_commands.get(key, change.commands))
        try:
            output = session.send_config(actual_commands) if actual_commands else ""
        except Exception as exc:  # noqa: BLE001
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=masked_commands,
                error=str(exc),
            )
        return SectionApplyResult(
            section=plan.section,
            phase=plan.phase,
            commands_sent=masked_commands,
            output=output,
        )

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        live_enable = current.get("enable")
        live_users: dict[str, dict[str, Any]] = current.get("users") or {}
        if live_enable is None and not live_users:
            return None, [], []

        data: dict[str, Any] = {}
        secrets: list[ImportedSecret] = []

        if live_enable is not None:
            ph = secret_placeholder(host, self.name, "enable_password")
            data["enable_password"] = ph
            secrets.append(
                ImportedSecret(
                    section=self.name,
                    path="enable_password",
                    placeholder=ph,
                    env_var=secret_env_var(ph),
                )
            )

        if live_users:
            imported_users: list[dict[str, Any]] = []
            for idx, (name, u) in enumerate(sorted(live_users.items())):
                entry: dict[str, Any] = {"name": name}
                if u.get("nopassword"):
                    entry["nopassword"] = True
                else:
                    ph = secret_placeholder(host, self.name, f"{name}_password")
                    entry["password"] = ph
                    secrets.append(
                        ImportedSecret(
                            section=self.name,
                            path=f"users[{idx}].password",
                            placeholder=ph,
                            env_var=secret_env_var(ph),
                        )
                    )
                if u.get("privilege") is not None:
                    entry["privilege"] = u["privilege"]
                imported_users.append(entry)
            data["users"] = imported_users

        return data, secrets, []
