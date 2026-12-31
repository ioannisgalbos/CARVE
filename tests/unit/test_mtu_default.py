from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from carve.core.engine import Engine
from carve.transport.mock import MockSession

BASE = """ASA Version 9.20(4)
!
interface GigabitEthernet0/2
{test_if}
!
interface GigabitEthernet0/3
 nameif link
 security-level 50
 ip address 203.0.113.1 255.255.255.252
!
interface Management0/0
 management-only
 nameif management
 security-level 100
 ip address 192.0.2.15 255.255.255.0
!
{mtu}
mtu management 1500
"""

LINK = {
    "name": "GigabitEthernet0/3",
    "nameif": "link",
    "security_level": 50,
    "ip_address": "203.0.113.1",
    "netmask": "255.255.255.252",
}
MGMT = {
    "name": "Management0/0",
    "management_only": True,
    "nameif": "management",
    "security_level": 100,
    "ip_address": "192.0.2.15",
    "netmask": "255.255.255.0",
}


def make_engine(tmp_path: Path, monkeypatch, running: str, interfaces: list, mtus: dict):
    monkeypatch.setenv("CARVE_SECRET_EDGE_FW_PASSWORD", "unused-test-value")
    root = tmp_path / "repo"
    (root / "config" / "devices").mkdir(parents=True, exist_ok=True)
    (root / "carve.yaml").write_text(yaml.safe_dump({"platform": "cisco_asa"}))
    device = {
        "device": {
            "hostname": "edge-fw",
            "platform": "cisco_asa",
            "connection": {
                "host": "192.0.2.15",
                "username": "carve",
                "password": "{{ secret:EDGE_FW_PASSWORD }}",
            },
        },
        "interface": interfaces,
        "mtu": {"interfaces": [{"interface": name, "mtu": value} for name, value in mtus.items()]},
    }
    (root / "config" / "devices" / "edge-fw.yaml").write_text(yaml.safe_dump(device))
    return Engine(root, session_factory=lambda d: MockSession(running_config=running))


def scenario(
    tmp_path,
    monkeypatch,
    *,
    desired_test=None,
    mtus=None,
    live_test_mtu=None,
    live_link_mtu=1500,
):
    if live_test_mtu is None:
        test_if = " shutdown"
        mtu_lines = [f"mtu link {live_link_mtu}"]
    else:
        test_if = " nameif spare\n security-level 0"
        mtu_lines = [f"mtu spare {live_test_mtu}", f"mtu link {live_link_mtu}"]
    running = BASE.format(test_if=test_if, mtu="\n".join(mtu_lines))
    test = desired_test or (
        {"name": "GigabitEthernet0/2", "shutdown": True}
        if live_test_mtu is None
        else {"name": "GigabitEthernet0/2", "nameif": "spare", "security_level": 0}
    )
    desired = {"management": 1500} if mtus is None else mtus
    return make_engine(tmp_path, monkeypatch, running, [test, dict(LINK), dict(MGMT)], desired)


def commands(engine):
    plan = engine.plan(confirm=["interface:GigabitEthernet0/2"])[0]
    return [
        (sp.phase, c.strip())
        for sp in plan.sections
        if sp.section == "mtu"
        for ch in sp.changes
        for c in ch.commands
    ]


def test_unlisted_default_mtu_is_not_drift(tmp_path, monkeypatch):
    engine = scenario(tmp_path, monkeypatch, live_test_mtu=1500)
    assert commands(engine) == []
    assert engine.plan()[0].sections == []
    result = engine.verify()[0]
    assert result.in_sync


def test_new_nameif_does_not_plan_mtu_deletion(tmp_path, monkeypatch):
    engine = scenario(
        tmp_path,
        monkeypatch,
        desired_test={
            "name": "GigabitEthernet0/2",
            "nameif": "spare",
            "security_level": 0,
            "shutdown": True,
        },
    )
    plan = engine.plan()[0]
    assert any(sp.section == "interface" for sp in plan.sections)
    assert commands(engine) == []


def test_unlisted_custom_mtu_resets_to_default(tmp_path, monkeypatch):
    engine = scenario(tmp_path, monkeypatch, live_link_mtu=1400)
    assert commands(engine) == [("reverse", "mtu link 1500")]


@pytest.mark.parametrize(
    ("live", "wanted", "expected"),
    [
        (1500, 1400, [("forward", "mtu link 1400")]),
        (1400, 1500, [("forward", "mtu link 1500")]),
        (1400, 1400, []),
        (1500, 1500, []),
    ],
)
def test_listed_mtu_is_enforced(tmp_path, monkeypatch, live, wanted, expected):
    engine = scenario(
        tmp_path, monkeypatch, live_link_mtu=live, mtus={"management": 1500, "link": wanted}
    )
    assert commands(engine) == expected


@pytest.mark.parametrize("live", [1500, 1400])
@pytest.mark.parametrize(
    "desired_test",
    [
        {"name": "GigabitEthernet0/2", "state": "absent"},
        {"name": "GigabitEthernet0/2", "nameif": None, "shutdown": True},
    ],
)
def test_removing_nameif_drops_mtu_changes(tmp_path, monkeypatch, live, desired_test):
    engine = scenario(tmp_path, monkeypatch, live_test_mtu=live, desired_test=desired_test)
    plan = engine.plan(confirm=["interface:GigabitEthernet0/2"])[0]
    iface = [
        line.strip()
        for sp in plan.sections
        if sp.section == "interface"
        for ch in sp.changes
        for line in ch.commands
    ]
    assert "no nameif" in iface or "clear configure interface GigabitEthernet0/2" in iface
    assert commands(engine) == []


@pytest.mark.parametrize(
    ("mtus", "expected"),
    [
        ({"management": 1500}, [("reverse", "mtu renamed 1500")]),
        ({"management": 1500, "renamed": 1400}, [("forward", "mtu renamed 1400")]),
        ({"management": 1500, "renamed": 1500}, [("forward", "mtu renamed 1500")]),
    ],
)
def test_renaming_nameif_retargets_mtu(tmp_path, monkeypatch, mtus, expected):
    engine = scenario(
        tmp_path,
        monkeypatch,
        live_test_mtu=1400,
        desired_test={"name": "GigabitEthernet0/2", "nameif": "renamed", "security_level": 0},
        mtus=mtus,
    )
    assert commands(engine) == expected
