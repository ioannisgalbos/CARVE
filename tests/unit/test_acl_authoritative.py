"""Unit tests for authoritative ASA access-list pruning and cross-section ACL validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from carve.core.engine import Engine
from carve.core.errors import CarveError, ConfigError
from carve.core.models import ChangeAction, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.platforms.cisco_asa.plugins.access_list import (
    AclDeviceState,
    find_acl_references,
    parse_access_lists,
)
from carve.transport.mock import MockSession


def _make_repo(tmp_path: Path, sections: dict[str, Any]) -> Path:
    root = tmp_path / "cfg"
    (root / "devices").mkdir(parents=True, exist_ok=True)
    (root / "carve.yaml").write_text(
        yaml.safe_dump({"secrets": {"backend": "env"}}), encoding="utf-8"
    )
    (root / "inventory.yaml").write_text(
        yaml.safe_dump(
            {
                "hosts": {
                    "fw-01": {
                        "platform": "cisco_asa",
                        "environment": "staging",
                        "connection": {
                            "host": "192.0.2.1",
                            "username": "carve",
                            "password": "test-password",
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (root / "devices" / "fw-01.yaml").write_text(
        yaml.safe_dump(sections, sort_keys=False), encoding="utf-8"
    )
    return root


# ------------------------------------------------------------------
# 1. Authoritative pruning & entry-level drift
# ------------------------------------------------------------------


def test_undeclared_acl_removed_by_default():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "access-list")

    live = AclDeviceState(
        {
            "MANAGED_ACL": ["extended permit tcp any any eq https"],
            "MANUAL_ROGUE_ACL": [
                "extended permit ip any any",
                "extended deny ip any any log",
            ],
        }
    )
    desired = [
        {
            "name": "MANAGED_ACL",
            "mode": "ordered",
            "entries": ["extended permit tcp any any eq https"],
        }
    ]
    sp = plugin.plan(desired, live, PlanContext())
    assert len(sp.changes) == 1
    chg = sp.changes[0]
    assert chg.action == ChangeAction.DELETE
    assert chg.phase == "reverse"
    assert chg.target == "access-list MANUAL_ROGUE_ACL"
    assert chg.commands == ["clear configure access-list MANUAL_ROGUE_ACL"]
    assert any(
        r.code == "ACL_DELETE" and r.severity == RiskSeverity.HIGH for r in chg.risks
    )


def test_entry_level_drift_authoritative_ordered_and_unordered():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "access-list")

    live = {
        "ORD": [
            "extended permit tcp any any eq https",
            "extended permit tcp any any eq ssh",
            "extended deny ip any any",
        ],
        "UNORD": [
            "standard permit 192.0.2.0 255.255.255.0",
            "standard permit 198.51.100.0 255.255.255.0",
        ],
    }
    desired = [
        {
            "name": "ORD",
            "mode": "ordered",
            "entries": [
                "extended permit tcp any any eq https",
                "extended deny ip any any",
            ],
        },
        {
            "name": "UNORD",
            "mode": "unordered",
            "entries": [
                "standard permit 192.0.2.0 255.255.255.0",
            ],
        },
    ]
    sp = plugin.plan(desired, live, PlanContext())
    cmds = sp.commands()
    assert "no access-list ORD line 2 extended permit tcp any any eq ssh" in cmds
    assert "no access-list UNORD standard permit 198.51.100.0 255.255.255.0" in cmds


# ------------------------------------------------------------------
# 2. Opt-out: prune_unmanaged: false & ignore list
# ------------------------------------------------------------------


def test_opt_out_prune_unmanaged_false():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "access-list")

    live = {
        "MANAGED_ACL": ["extended permit tcp any any eq https"],
        "LEGACY_ACL": ["extended permit ip any any"],
    }
    desired = {
        "prune_unmanaged": False,
        "acls": [
            {
                "name": "MANAGED_ACL",
                "mode": "ordered",
                "entries": ["extended permit tcp any any eq https"],
            }
        ],
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, live, PlanContext())
    assert not sp.has_changes


def test_opt_out_ignore_exact_and_regex():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "access-list")

    live = {
        "MANAGED_ACL": ["extended permit tcp any any eq https"],
        "EXACT_KEEP": ["extended permit ip any any"],
        "EXACT_KEEP_2": ["extended permit ip any any"],
        "LEGACY_CORE": ["extended permit ip any any"],
        "ROGUE_ACL": ["extended permit ip any any"],
    }
    desired = {
        "ignore": ["EXACT_KEEP", "^LEGACY_.*"],
        "acls": [
            {
                "name": "MANAGED_ACL",
                "mode": "ordered",
                "entries": ["extended permit tcp any any eq https"],
            }
        ],
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, live, PlanContext())
    deleted_cmds = sp.commands()
    assert "clear configure access-list EXACT_KEEP_2" in deleted_cmds
    assert "clear configure access-list ROGUE_ACL" in deleted_cmds
    assert "clear configure access-list EXACT_KEEP" not in deleted_cmds
    assert "clear configure access-list LEGACY_CORE" not in deleted_cmds


def test_invalid_ignore_regex_fails_validate():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "access-list")
    issues = plugin.validate({"ignore": ["[unclosed"], "acls": []}, ValidationContext())
    assert len(issues) == 1
    assert "Invalid ignore regex" in issues[0].message


# ------------------------------------------------------------------
# 3. Offline cross-section YAML validation for every referencing section
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("section_name", "section_cfg", "expected_item", "expected_field", "acl_name"),
    [
        (
            "access-group",
            [{"access_list": "MISSING_AG", "direction": "in", "interface": "outside"}],
            "in interface outside",
            "access_list",
            "MISSING_AG",
        ),
        (
            "class-map",
            [{"name": "CM_WEB", "match_access_list": {"acl_name": "MISSING_CM"}}],
            "CM_WEB",
            "match_access_list",
            "MISSING_CM",
        ),
        (
            "route-map",
            [
                {
                    "name": "RM_BGP",
                    "action": "permit",
                    "sequence": 10,
                    "match_ip_address": [{"acl": "MISSING_RM"}],
                }
            ],
            "RM_BGP seq 10",
            "match_ip_address",
            "MISSING_RM",
        ),
        (
            "crypto-map",
            {
                "maps": [
                    {
                        "name": "S2S_MAP",
                        "sequence": 10,
                        "match_address": "MISSING_CRYPTO",
                        "set_peer": ["198.51.100.1"],
                    }
                ]
            },
            "S2S_MAP seq 10",
            "match_address",
            "MISSING_CRYPTO",
        ),
        (
            "group-policy",
            [{"name": "GP_CORP", "vpn_filter": "MISSING_GP_VF"}],
            "GP_CORP",
            "vpn_filter",
            "MISSING_GP_VF",
        ),
        (
            "group-policy",
            [{"name": "GP_CORP", "split_tunnel_network_list": "MISSING_GP_ST"}],
            "GP_CORP",
            "split_tunnel_network_list",
            "MISSING_GP_ST",
        ),
        (
            "group-policy",
            [{"name": "GP_WEB", "webvpn": ["filter value MISSING_WEBVPN"]}],
            "GP_WEB",
            "webvpn",
            "MISSING_WEBVPN",
        ),
        (
            "dap",
            {"records": [{"name": "DAP_STAFF", "network_acls": ["MISSING_DAP"]}]},
            "DAP_STAFF",
            "network_acls",
            "MISSING_DAP",
        ),
        (
            "nat",
            {
                "before_auto": [
                    "nat (inside,outside) source static any any access-list MISSING_NAT"
                ]
            },
            "before_auto[0]",
            "before_auto",
            "MISSING_NAT",
        ),
        (
            "tunnel-group",
            [
                {
                    "name": "TG_VPN",
                    "type": "remote-access",
                    "general_attributes": ["vpn-filter value MISSING_TG"],
                }
            ],
            "TG_VPN",
            "general_attributes",
            "MISSING_TG",
        ),
    ],
)
def test_offline_cross_section_acl_validation(
    tmp_path: Path,
    section_name: str,
    section_cfg: Any,
    expected_item: str,
    expected_field: str,
    acl_name: str,
):
    root = _make_repo(
        tmp_path,
        {
            "access-list": [
                {
                    "name": "OTHER_ACL",
                    "mode": "ordered",
                    "entries": ["extended permit ip any any"],
                }
            ],
            section_name: section_cfg,
        },
    )

    connect_called = False

    def fail_if_connect(_dev: Any) -> MockSession:
        nonlocal connect_called
        connect_called = True
        return MockSession()

    engine = Engine(root, session_factory=fail_if_connect)
    report = engine.validate(host="fw-01")
    assert not report.valid
    matching = [i for i in report.issues if i.section == section_name and acl_name in i.message]
    assert matching, [i.message for i in report.issues]
    msg = matching[0].message
    assert section_name in msg
    assert expected_item in msg
    assert expected_field in msg

    # Engine.plan() must ALSO fail offline before opening an SSH session
    with pytest.raises(ConfigError) as exc_info:
        engine.plan(host="fw-01")
    assert acl_name in str(exc_info.value)
    assert not connect_called


def test_offline_validation_fails_when_referenced_acl_is_state_absent(tmp_path: Path):
    root = _make_repo(
        tmp_path,
        {
            "access-list": [{"name": "OLD_ACL", "state": "absent"}],
            "access-group": [
                {"access_list": "OLD_ACL", "direction": "in", "interface": "outside"}
            ],
        },
    )
    report = Engine(root).validate(host="fw-01")
    assert not report.valid
    assert any("OLD_ACL" in i.message and "access-group" in i.message for i in report.issues)


def test_offline_validation_allows_ignored_acl(tmp_path: Path):
    root = _make_repo(
        tmp_path,
        {
            "access-list": {
                "ignore": ["LEGACY_EXT_ACL"],
                "acls": [],
            },
            "access-group": [
                {"access_list": "LEGACY_EXT_ACL", "direction": "in", "interface": "outside"}
            ],
        },
    )
    report = Engine(root).validate(host="fw-01")
    assert report.valid, [i.message for i in report.issues]


# ------------------------------------------------------------------
# 4. Device-side reference safety (references outside CARVE YAML)
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ref_cfg", "expected_kind"),
    [
        ("access-group REF_ACL in interface outside", "access-group"),
        ("crypto map OUTSIDE_MAP 10 match address REF_ACL", "crypto-map"),
        ("class-map CM_1\n match access-list REF_ACL", "class-map"),
        ("route-map RM_1 permit 10\n match ip address REF_ACL", "route-map"),
        ("group-policy GP_1 attributes\n vpn-filter value REF_ACL", "group-policy"),
        (
            "group-policy GP_1 attributes\n split-tunnel-network-list value REF_ACL",
            "group-policy",
        ),
        ("dynamic-access-policy-record DAP_1\n network-acl REF_ACL", "dap"),
        ("webvpn\n filter value REF_ACL", "webvpn"),
        ("capture CAP_1 access-list REF_ACL interface outside", "capture"),
        ("aaa authentication match REF_ACL outside LOCAL", "aaa"),
        ("router ospf 1\n distribute-list REF_ACL in", "router"),
    ],
)
def test_device_side_reference_blocks_undeclared_acl_deletion(
    ref_cfg: str, expected_kind: str
):
    running = f"access-list REF_ACL extended permit ip any any\n{ref_cfg}\n"
    acls = parse_access_lists(running)
    refs = find_acl_references(running, acls.keys())
    assert "REF_ACL" in refs
    assert refs["REF_ACL"][0].kind == expected_kind

    reg = default_registry()
    plugin = reg.get("cisco_asa", "access-list")
    state = AclDeviceState(acls, references=refs, running_config=running)

    with pytest.raises(CarveError) as exc_info:
        plugin.plan([], state, PlanContext(sections={"access-list": []}))
    err = str(exc_info.value)
    assert "REF_ACL" in err
    assert expected_kind in err


def test_referenced_acl_deleted_when_access_group_unbound_in_same_plan(tmp_path: Path):
    running = (
        "access-list KEEP_ACL extended permit tcp any any eq https\n"
        "access-list OLD_BOUND extended permit ip any any\n"
        "access-group OLD_BOUND in interface outside\n"
    )
    root = _make_repo(
        tmp_path,
        {
            "access-list": [
                {
                    "name": "KEEP_ACL",
                    "mode": "ordered",
                    "entries": ["extended permit tcp any any eq https"],
                }
            ],
            "access-group": [
                {
                    "access_list": "OLD_BOUND",
                    "direction": "in",
                    "interface": "outside",
                    "state": "absent",
                }
            ],
        },
    )
    session = MockSession(host="fw-01", running_config=running)
    engine = Engine(root, session_factory=lambda _dev: session)
    plan = engine.plan(host="fw-01")[0]

    # Phase 2 reverse order: access-group unbinds BEFORE access-list deletes OLD_BOUND
    rev_sections = [sp.section for sp in plan.sections if sp.phase == "reverse"]
    assert rev_sections.index("access-group") < rev_sections.index("access-list")

    all_cmds = [cmd for sp in plan.sections for cmd in sp.commands()]
    unbind_idx = all_cmds.index("no access-group OLD_BOUND in interface outside")
    del_idx = all_cmds.index("clear configure access-list OLD_BOUND")
    assert unbind_idx < del_idx

    # ACL delete carries BOTH HIGH ACL_DELETE and HIGH TRAFFIC risk flags
    acl_sp = next(sp for sp in plan.sections if sp.section == "access-list")
    acl_del = next(c for c in acl_sp.changes if c.target == "access-list OLD_BOUND")
    risk_codes = {(r.code, r.severity) for r in acl_del.risks}
    assert ("ACL_DELETE", RiskSeverity.HIGH) in risk_codes
    assert ("TRAFFIC", RiskSeverity.HIGH) in risk_codes


def test_partial_section_plan_blocks_referenced_acl_even_if_yaml_unbinds(tmp_path: Path):
    running = (
        "access-list OLD_BOUND extended permit ip any any\n"
        "access-group OLD_BOUND in interface outside\n"
    )
    root = _make_repo(
        tmp_path,
        {
            "access-list": [],
            "access-group": [
                {
                    "access_list": "OLD_BOUND",
                    "direction": "in",
                    "interface": "outside",
                    "state": "absent",
                }
            ],
        },
    )
    session = MockSession(host="fw-01", running_config=running)
    engine = Engine(root, session_factory=lambda _dev: session)

    # Running ONLY --section access-list won't execute access-group unbind -> must fail
    with pytest.raises(CarveError) as exc_info:
        engine.plan(host="fw-01", sections=["access-list"])
    assert "OLD_BOUND" in str(exc_info.value)


# ------------------------------------------------------------------
# 5. Import -> re-plan shows 0 drift
# ------------------------------------------------------------------


def test_import_then_replan_zero_drift(tmp_path: Path):
    running = (
        "access-list OUTSIDE_IN extended permit tcp any any eq https\n"
        "access-list OUTSIDE_IN extended deny ip any any log\n"
        "access-list VPN_SPLIT standard permit 192.0.2.0 255.255.255.0\n"
        "access-group OUTSIDE_IN in interface outside\n"
    )
    reg = default_registry()
    acl_plugin = reg.get("cisco_asa", "access-list")
    ag_plugin = reg.get("cisco_asa", "access-group")

    sess = MockSession(host="fw-01", running_config=running)
    live_acls = acl_plugin.fetch(sess)
    live_ags = ag_plugin.fetch(sess)

    exported_acls, _, _ = acl_plugin.export_state(live_acls, host="fw-01")
    exported_ags, _, _ = ag_plugin.export_state(live_ags, host="fw-01")

    root = _make_repo(
        tmp_path,
        {
            "access-list": exported_acls,
            "access-group": exported_ags,
        },
    )
    engine = Engine(
        root, session_factory=lambda _dev: MockSession(host="fw-01", running_config=running)
    )
    report = engine.validate(host="fw-01")
    assert report.valid, [i.message for i in report.issues]

    plan = engine.plan(host="fw-01", sections=["access-list", "access-group"])[0]
    assert plan.is_empty
