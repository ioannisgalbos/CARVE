"""Regression tests: lowering an MTU while removing the VXLAN VTEP.

ASA 9.20 raises the MTU of a VXLAN source interface to 1554 and rejects lowering
it while ``nve 1`` still uses that interface. The MTU decrease must therefore be
applied in the reverse phase, after the VXLAN deletes.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from carve.core.engine import Engine
from carve.core.models import ChangeAction
from carve.transport.mock import MockSession

RUNNING = """\
ASA Version 9.20(4)
!
interface GigabitEthernet0/3
 nameif link
 security-level 50
 ip address 203.0.113.2 255.255.255.252
!
interface Management0/0
 management-only
 nameif management
 security-level 100
 ip address 192.0.2.15 255.255.255.0
!
mtu link 1554
mtu management 1500
!
nve 1
 encapsulation vxlan
 source-interface link
 peer ip 203.0.113.1
!
interface vni1
 segment-id 10000
 nameif vni-link
 security-level 50
 ip address 192.0.2.2 255.255.255.0
 vtep-nve 1
"""


def _repo(tmp_path: Path, monkeypatch, mtu_link: int, keep_vxlan: bool) -> Path:
    monkeypatch.setenv("CARVE_SECRET_EDGE_FW_PASSWORD", "unused-test-value")
    root = tmp_path / "repo"
    (root / "config" / "devices").mkdir(parents=True)
    (root / "carve.yaml").write_text(yaml.safe_dump({"platform": "cisco_asa"}))
    device: dict = {
        "device": {
            "hostname": "edge-fw",
            "platform": "cisco_asa",
            "connection": {
                "host": "192.0.2.15",
                "username": "carve",
                "password": "{{ secret:EDGE_FW_PASSWORD }}",
            },
        },
        "interface": [
            {
                "name": "GigabitEthernet0/3",
                "nameif": "link",
                "security_level": 50,
                "ip_address": "203.0.113.2",
                "netmask": "255.255.255.252",
            },
            {
                "name": "Management0/0",
                "management_only": True,
                "nameif": "management",
                "security_level": 100,
                "ip_address": "192.0.2.15",
                "netmask": "255.255.255.0",
            },
        ],
        "mtu": {
            "interfaces": [
                {"interface": "link", "mtu": mtu_link},
                {"interface": "management", "mtu": 1500},
            ]
        },
    }
    if keep_vxlan:
        device["vxlan"] = {
            "nve": {
                "id": 1,
                "encapsulation": "vxlan",
                "source_interface": "link",
                "peer_ip": "203.0.113.1",
            },
            "vni_interfaces": [
                {
                    "id": 1,
                    "segment_id": 10000,
                    "vtep_nve": 1,
                    "nameif": "vni-link",
                    "security_level": 50,
                    "ip_address": "192.0.2.2",
                    "netmask": "255.255.255.0",
                }
            ],
        }
    else:
        device["vxlan"] = {
            "nve": {"id": 1, "state": "absent"},
            "vni_interfaces": [{"id": 1, "state": "absent"}],
        }
    (root / "config" / "devices" / "edge-fw.yaml").write_text(yaml.safe_dump(device))
    return root


def _plan(root: Path):
    engine = Engine(root, session_factory=lambda d: MockSession(running_config=RUNNING))
    plans = engine.plan(confirm=["vxlan:nve1", "vxlan:vni1"])
    assert len(plans) == 1
    return plans[0]


def _flat(plan):
    out = []
    for sp in plan.sections:
        for c in sp.changes:
            out.append((sp.phase, sp.section, c))
    return out


def test_mtu_decrease_runs_after_vxlan_removal(tmp_path: Path, monkeypatch) -> None:
    plan = _plan(_repo(tmp_path, monkeypatch, 1500, keep_vxlan=False))
    flat = _flat(plan)
    mtu = [(i, ph) for i, (ph, sec, c) in enumerate(flat) if sec == "mtu"]
    vxlan_del = [i for i, (ph, sec, c) in enumerate(flat) if sec == "vxlan"]
    assert len(mtu) == 1
    assert vxlan_del
    assert mtu[0][1] == "reverse"
    assert max(vxlan_del) < mtu[0][0]
    change = flat[mtu[0][0]][2]
    assert change.action == ChangeAction.UPDATE
    assert change.commands == ["mtu link 1500"]


def test_mtu_decrease_stays_forward_when_vxlan_kept(tmp_path: Path, monkeypatch) -> None:
    plan = _plan(_repo(tmp_path, monkeypatch, 1500, keep_vxlan=True))
    phases = [ph for ph, sec, c in _flat(plan) if sec == "mtu"]
    assert phases == ["forward"]
