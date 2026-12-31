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


LIVE = [
    " shutdown",
    " nameif spare",
    " security-level {level}",
    " ip address 198.51.100.1 255.255.255.252",
]
REMOVE = {
    "name": "GigabitEthernet0/2",
    "nameif": None,
    "ip_address": None,
    "shutdown": True,
}


def engine(tmp_path, monkeypatch, desired, lines):
    running = BASE.format(test_if=chr(10).join(lines), mtu="mtu link 1500")
    return make_engine(
        tmp_path, monkeypatch, running, [desired, dict(LINK), dict(MGMT)], {"management": 1500}
    )


def live(level):
    if level is None:
        return [
            " shutdown",
            " nameif spare",
            " ip address 198.51.100.1 255.255.255.252",
        ]
    return [line.format(level=level) for line in LIVE]


def planned(e):
    plan = e.plan()[0]
    return [c.strip() for sp in plan.sections for ch in sp.changes for c in ch.commands]


@pytest.mark.parametrize("level", [0, 50, 100])
@pytest.mark.parametrize("extra", [{}, {"security_level": None}])
def test_remove_nameif_clears_security_level(tmp_path, monkeypatch, level, extra):
    cmds = planned(engine(tmp_path, monkeypatch, {**REMOVE, **extra}, live(level)))
    assert cmds == [
        "interface GigabitEthernet0/2",
        "no nameif",
        "no security-level",
        "no ip address",
        "exit",
    ]


def test_remove_nameif_without_security_level(tmp_path, monkeypatch):
    cmds = planned(engine(tmp_path, monkeypatch, dict(REMOVE), live(None)))
    assert "no nameif" in cmds
    assert "no security-level" not in cmds


def test_default_interface_after_removal_has_no_drift(tmp_path, monkeypatch):
    for desired in (dict(REMOVE), {"name": "GigabitEthernet0/2", "shutdown": True}):
        e = engine(
            tmp_path,
            monkeypatch,
            desired,
            [" shutdown", " no nameif", " no security-level", " no ip address"],
        )
        assert planned(e) == []
        assert e.verify()[0].in_sync


def test_shutdown_only_preserves_name_and_address(tmp_path, monkeypatch):
    desired = {"name": "GigabitEthernet0/2", "shutdown": True}
    assert planned(engine(tmp_path, monkeypatch, desired, live(50))) == []
    assert planned(engine(tmp_path, monkeypatch, desired, live(50)[1:])) == [
        "interface GigabitEthernet0/2",
        "shutdown",
        "exit",
    ]


@pytest.mark.parametrize(
    ("nameif", "level", "expected"),
    [
        ("spare", 50, []),
        ("renamed", 50, ["interface GigabitEthernet0/2", "nameif renamed", "exit"]),
        (
            "renamed",
            0,
            [
                "interface GigabitEthernet0/2",
                "nameif renamed",
                "security-level 0",
                "exit",
            ],
        ),
    ],
)
def test_keeping_or_renaming_nameif_keeps_security_level(
    tmp_path, monkeypatch, nameif, level, expected
):
    desired = {
        "name": "GigabitEthernet0/2",
        "nameif": nameif,
        "security_level": level,
        "shutdown": True,
    }
    assert planned(engine(tmp_path, monkeypatch, desired, live(50))) == expected


def test_bridge_group_change_respects_desired_nameif(tmp_path, monkeypatch):
    removed = planned(
        engine(
            tmp_path,
            monkeypatch,
            {**REMOVE, "bridge_group": 1},
            [" shutdown", " nameif spare", " security-level 50"],
        )
    )
    assert removed == [
        "interface GigabitEthernet0/2",
        "no nameif",
        "bridge-group 1",
        "no security-level",
        "exit",
    ]
    restored = planned(
        engine(
            tmp_path,
            monkeypatch,
            {
                "name": "GigabitEthernet0/2",
                "nameif": "spare",
                "security_level": 50,
                "bridge_group": 1,
                "shutdown": True,
            },
            [" shutdown", " nameif spare", " security-level 50"],
        )
    )
    assert "no security-level" not in restored
    assert "security-level 50" in restored


def test_defaulting_whole_interface_uses_clear(tmp_path, monkeypatch):
    e = engine(
        tmp_path,
        monkeypatch,
        {"name": "GigabitEthernet0/2", "state": "absent"},
        live(50),
    )
    plan = e.plan(confirm=["interface:GigabitEthernet0/2"])[0]
    cmds = [c.strip() for sp in plan.sections for ch in sp.changes for c in ch.commands]
    assert cmds == ["clear configure interface GigabitEthernet0/2"]
