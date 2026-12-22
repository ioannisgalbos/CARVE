from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from carve.core.models import (
    Change,
    ChangeAction,
    RiskFlag,
    RiskSeverity,
    SectionPlan,
    SectionVerifyResult,
)
from carve.core.plugin import BaseSectionPlugin, PluginRegistry
from carve.transport.mock import MockSession


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


@pytest.fixture
def config_repo(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("CARVE_SECRET_LAB_ASAV1_PASSWORD", "lab-password")
    root = tmp_path / "carve-config"
    write(root / "carve.yaml", {"platform": "cisco_asa", "secrets": {"backend": "env"}})
    write(
        root / "inventory.yaml",
        {
            "devices": {
                "lab-asav1": {"file": "config/devices/lab-asav1.yaml"},
                "prod-fw1": {"file": "config/devices/prod-fw1.yaml"},
            }
        },
    )
    write(
        root / "config/defaults/ntp.yaml",
        {"ntp": {"servers": ["192.0.2.1"], "source": "management"}},
    )
    write(
        root / "config/defaults/objects.yaml",
        {"objects": [{"name": "A", "host": "192.0.2.10"}, {"name": "B", "host": "192.0.2.11"}]},
    )
    write(
        root / "config/defaults/logging.yaml",
        {"logging": {"level": "informational", "hosts": ["h1"]}},
    )
    write(root / "config/envs/lab/ntp.yaml", {"ntp": {"servers": ["192.0.2.123"]}})
    write(root / "config/envs/prod/logging.yaml", {"logging": {"level": "warnings"}})
    write(root / "config/groups/vpn-edge/logging.yaml", {"logging": {"hosts": ["h2"]}})
    write(
        root / "config/groups/vpn-edge/objects.yaml",
        {"objects": [{"name": "B", "_state": "absent"}, {"name": "C", "host": "192.0.2.12"}]},
    )
    write(
        root / "config/devices/lab-asav1.yaml",
        {
            "device": {
                "hostname": "lab-asav1",
                "platform": "cisco_asa",
                "environment": "lab",
                "groups": ["vpn-edge"],
                "connection": {
                    "host": "127.0.0.1",
                    "port": 2222,
                    "username": "carve",
                    "password": "{{ secret:lab_asav1_password }}",
                },
            },
            "objects": [{"name": "A", "description": "lab"}],
        },
    )
    write(
        root / "config/devices/prod-fw1.yaml",
        {"device": {"hostname": "prod-fw1", "environment": "prod", "ip": "192.0.2.50"}},
    )
    return root


class FakeConfig(MockSession):
    """MockSession whose running config is a list of lines shared via state."""


def make_state() -> dict[str, list[str]]:
    return {}


class LinePlugin(BaseSectionPlugin):
    """Dummy section: desired is a list of CLI lines; live state is stored per section."""

    tier = 1

    def __init__(self, name, depends_on=(), state=None, log=None, tier=1):
        self.name = name
        self.depends_on = tuple(depends_on)
        self.state = state if state is not None else {}
        self.log = log if log is not None else []
        self.tier = tier

    def schema(self):
        return {"type": "array", "items": {"type": "string"}}

    def _live(self):
        return list(self.state.get(self.name, []))

    def fetch(self, session):
        return self._live()

    def plan(self, desired, current, context):
        desired = list(desired or [])
        changes = []
        for line in desired:
            if line not in current:
                changes.append(
                    Change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=line,
                        commands=[line],
                        after=[line],
                    )
                )
        for line in current:
            if line not in desired:
                changes.append(
                    Change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=line,
                        commands=[f"no {line}"],
                        before=[line],
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.LOW,
                                message="removes",
                                section=self.name,
                            )
                        ]
                        if self.name == "ssh"
                        else [],
                    )
                )
        return SectionPlan(section=self.name, tier=self.tier, changes=changes)

    def apply(self, plan, session):
        self.log.append((plan.phase, self.name))
        live = self._live()
        for change in plan.changes:
            if change.action == ChangeAction.DELETE:
                live = [x for x in live if x != change.target]
            elif change.target not in live:
                live.append(change.target)
        self.state[self.name] = live
        return super().apply(plan, session)

    def verify(self, desired, session):
        drift = [c for c in self.plan(desired, self._live(), None).changes]
        return SectionVerifyResult(section=self.name, in_sync=not drift, drift=drift)


@pytest.fixture
def dummy_registry():
    state: dict[str, list[str]] = {}
    log: list[tuple[str, str]] = []
    registry = PluginRegistry()
    registry.register(LinePlugin("object", state=state, log=log))
    registry.register(LinePlugin("object-group", ["object"], state=state, log=log))
    registry.register(
        LinePlugin("access-list", ["object", "object-group"], state=state, log=log, tier=2)
    )
    registry.register(LinePlugin("ssh", ["object"], state=state, log=log))
    return registry, state, log
