"""Unit & fixture tests for Cisco ASA Batch B features.

Covers:
- device-mode (routed/transparent, single/multiple verification & guarded switch)
- multi-context (system context classes/contexts + changeto context session layer)
- transparent firewall mode (bridge-group & BVI interfaces)
- clustering (cluster group, plan-only default, secret masking, CRITICAL flags)
- EtherChannel (Port-channel, channel-group, LACP attributes + lacp Tier-1 spec)
- VXLAN (vxlan port, nve 1, interface vniN + non-overlap with interface plugin)
- Raw-CLI ownership guards for all new sections
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from carve.core.dag import DependencyDAG
from carve.core.engine import Engine
from carve.core.errors import ConfigError
from carve.core.models import REDACTED, DeviceMetadata, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.core.references import validate_cross_references
from carve.platforms.cisco_asa import load_builtin_specs
from carve.platforms.cisco_asa.plugins.cluster import ClusterPlugin, parse_cluster
from carve.platforms.cisco_asa.plugins.device_mode import DeviceModePlugin, parse_device_mode
from carve.platforms.cisco_asa.plugins.interface import InterfacePlugin, parse_interfaces
from carve.platforms.cisco_asa.plugins.multi_context import (
    MultiContextPlugin,
    parse_multi_context,
)
from carve.platforms.cisco_asa.plugins.vxlan import VxlanPlugin, parse_vxlan
from carve.platforms.cisco_asa.raw import build_asa_raw_profile
from carve.raw.plugin import RawCliPlugin
from carve.transport.mock import MockSession

SYSTEM_CONTEXT_FIXTURE = """\
: Saved
ASA Version 9.20(2)
!
admin-context admin
!
class silver
 limit-resource All 0
 limit-resource Conns 15%
 limit-resource Mac-addresses 65535
!
context admin
 allocate-interface Management0/0
 config-url disk0:/admin.cfg
!
context tenant-a
 description Tenant A production firewall
 member silver
 allocate-interface GigabitEthernet0/1 inside visible
 allocate-interface GigabitEthernet0/2 outside
 config-url disk0:/tenant-a.cfg
 join-failover-group 1
!
"""

TRANSPARENT_IFACE_FIXTURE = """\
interface GigabitEthernet0/0
 description Inside bridge port
 nameif inside
 bridge-group 1
 security-level 100
!
interface GigabitEthernet0/1
 description Outside bridge port
 nameif outside
 bridge-group 1
 security-level 0
!
interface BVI1
 description Management BVI
 ip address 192.0.2.10 255.255.255.0 standby 192.0.2.11
!
"""

ETHERCHANNEL_FIXTURE = """\
lacp system-priority 12345
!
interface GigabitEthernet0/0
 description Member 1
 channel-group 1 mode active
 lacp port-priority 100
!
interface GigabitEthernet0/1
 description Member 2
 channel-group 1 mode active
 lacp port-priority 200
!
interface Port-channel1
 description Core Uplink EtherChannel
 lacp max-bundle 4
 port-channel min-bundle 2
 port-channel load-balance src-dst-ip
 nameif outside
 security-level 0
 ip address 198.51.100.1 255.255.255.0
!
"""

VXLAN_FIXTURE = """\
vxlan port 5678
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.10 255.255.255.0
!
nve 1
 encapsulation vxlan
 source-interface outside
 peer ip 198.51.100.20
 mcast-group 239.1.1.1
!
interface vni1
 description Tenant A VXLAN segment
 segment-id 10000
 vtep-nve 1
 nameif vxlan-tenant-a
 security-level 50
 ip address 192.0.2.1 255.255.255.0
!
"""

CLUSTER_FIXTURE = """\
cluster group pod1
 local-unit node1
 cluster-interface Port-channel2 ip 203.0.113.1 255.255.255.0
 priority 10
 site-id 1
 health-check holdtime 3
 key *****
 enable
!
"""


def test_device_mode_verify_only_match_and_mismatch():
    plugin = DeviceModePlugin()
    session = MockSession(
        responses={
            "show firewall": "Firewall mode: Router\n",
            "show mode": "Security context mode: single\n",
        }
    )
    current = plugin.fetch(session)
    assert current == {"firewall_mode": "routed", "context_mode": "single"}

    plan_ok = plugin.plan(
        {"firewall_mode": "routed", "context_mode": "single"},
        current,
        PlanContext(),
    )
    assert not plan_ok.has_changes

    plan_bad = plugin.plan(
        {"firewall_mode": "transparent", "context_mode": "multiple"},
        current,
        PlanContext(),
    )
    assert plan_bad.has_changes
    codes = {r.code for c in plan_bad.changes for r in c.risks}
    assert codes == {"MODE_MISMATCH"}
    assert all(r.severity == RiskSeverity.CRITICAL for c in plan_bad.changes for r in c.risks)

    apply_res = plugin.apply(plan_bad, session)
    assert apply_res.success is False
    assert "verify-only" in (apply_res.error or "").lower()
    assert session.config_commands == []


def test_device_mode_explicit_switch_and_export():
    plugin = DeviceModePlugin()
    current = parse_device_mode("Firewall mode: Transparent", "Security context mode: single")
    assert current == {"firewall_mode": "transparent", "context_mode": "single"}

    exported, secrets, warnings = plugin.export_state(current, host="asa-01")
    assert exported == {"firewall_mode": "transparent", "context_mode": "single"}
    assert secrets == [] and warnings == []

    with pytest.raises(ConfigError, match="confirm_removals"):
        plugin.plan(
            {
                "firewall_mode": "routed",
                "context_mode": "multiple",
                "allow_mode_switch": True,
            },
            current,
            PlanContext(),
        )
    plan = plugin.plan(
        {
            "firewall_mode": "routed",
            "context_mode": "multiple",
            "allow_mode_switch": True,
        },
        current,
        PlanContext(confirm_removals={"device-mode": {"firewall_mode", "context_mode"}}),
    )
    assert plan.commands() == ["no firewall transparent", "mode multiple"]
    codes = {r.code for c in plan.changes for r in c.risks}
    assert codes == {"DESTRUCTIVE_MODE_SWITCH", "REQUIRES_RELOAD"}

    session = MockSession(
        timing_handler=lambda _s, cmd: (
            "Proceed with change mode? [confirm]" if cmd == "mode multiple" else ""
        )
    )
    res = plugin.apply(plan, session)
    assert res.success is True
    assert "no firewall transparent" in session.config_commands
    assert "mode multiple" in session.timing_commands


def test_multi_context_parse_plan_delete_guard_and_roundtrip():
    plugin = MultiContextPlugin()
    current = parse_multi_context(SYSTEM_CONTEXT_FIXTURE)
    assert current["admin_context"] == "admin"
    assert "silver" in current["classes"]
    assert current["classes"]["silver"]["limits"]["Conns"] == "15%"
    assert current["contexts"]["tenant-a"]["member"] == "silver"
    assert current["contexts"]["tenant-a"]["join_failover_group"] == 1
    assert len(current["contexts"]["tenant-a"]["allocate_interfaces"]) == 2

    exported, _, _ = plugin.export_state(current, host="asa-sys")
    assert exported is not None
    replan = plugin.plan(exported, current, PlanContext())
    assert not replan.has_changes

    with pytest.raises(ConfigError, match="tenant-a"):
        plugin.plan(
            {"contexts": [{"name": "tenant-a", "state": "absent"}]},
            current,
            PlanContext(),
        )
    del_plan = plugin.plan(
        {"contexts": [{"name": "tenant-a", "state": "absent"}]},
        current,
        PlanContext(confirm_removals={"multi-context": {"tenant-a"}}),
    )
    assert del_plan.commands() == ["no context tenant-a"]
    assert del_plan.changes[0].risks[0].code == "CONTEXT_REMOVAL"
    assert del_plan.changes[0].risks[0].severity == RiskSeverity.CRITICAL

    session = MockSession()
    blocked = plugin.apply(del_plan, session)
    assert blocked.success is False
    assert "allow_delete: true" in (blocked.error or "")

    add_plan = plugin.plan(
        {
            "admin_context": "tenant-a",
            "classes": [{"name": "gold", "limits": {"All": 0, "Conns": "30%"}}],
            "contexts": [
                {
                    "name": "tenant-b",
                    "member": "gold",
                    "allocate_interfaces": [
                        {"physical": "GigabitEthernet0/3", "mapped": "dmz", "visibility": "visible"}
                    ],
                    "config_url": "disk0:/tenant-b.cfg",
                }
            ],
        },
        current,
        PlanContext(),
    )
    cmds = add_plan.commands()
    assert "class gold" in cmds
    assert " limit-resource Conns 30%" in cmds
    assert "context tenant-b" in cmds
    assert " allocate-interface GigabitEthernet0/3 dmz visible" in cmds
    assert "admin-context tenant-a" in cmds
    assert any(r.code == "ADMIN_CONTEXT_CHANGE" for c in add_plan.changes for r in c.risks)


def test_session_changeto_context_and_device_metadata(tmp_path: Path):
    meta = DeviceMetadata.model_validate(
        {
            "hostname": "asa01-tenant-a",
            "connection": {"host": "192.0.2.5", "username": "carve", "context": "tenant-a"},
        }
    )
    assert meta.context == "tenant-a"

    sess_ctx = MockSession(host="192.0.2.5", context="tenant-a")
    with sess_ctx:
        assert sess_ctx.current_context == "tenant-a"
        assert "changeto context tenant-a" in sess_ctx.commands

    sess_sys = MockSession(host="192.0.2.5", context="system")
    with sess_sys:
        assert sess_sys.current_context == "system"
        assert "changeto system" in sess_sys.commands

    (tmp_path / "config" / "devices").mkdir(parents=True)
    (tmp_path / "carve.yaml").write_text("platform: cisco_asa\n", encoding="utf-8")
    (tmp_path / "config" / "devices" / "asa01-tenant-a.yaml").write_text(
        yaml.safe_dump(
            {
                "metadata": {
                    "hostname": "asa01-tenant-a",
                    "ip": "192.0.2.5",
                    "context": "tenant-a",
                },
                "lacp": {"system_priority": {"priority": 12345}},
            }
        ),
        encoding="utf-8",
    )
    seen_contexts: list[str | None] = []

    def factory(dev):
        seen_contexts.append(dev.metadata.context)
        return MockSession(
            host=dev.metadata.hostname,
            context=dev.metadata.context,
            running_config="lacp system-priority 12345\n",
        )

    plans = Engine(tmp_path, session_factory=factory).plan(host="asa01-tenant-a")
    plan = plans[0]
    assert seen_contexts == ["tenant-a"]
    assert plan.is_empty


def test_transparent_mode_bvi_and_bridge_group():
    plugin = InterfacePlugin()
    current = parse_interfaces(TRANSPARENT_IFACE_FIXTURE)
    assert current["GigabitEthernet0/0"]["bridge_group"] == 1
    assert current["BVI1"]["ip_address"] == "192.0.2.10"
    assert current["BVI1"]["standby_ip"] == "192.0.2.11"

    exported, _, _ = plugin.export_state(current, host="asa-tfw")
    assert exported is not None
    replan = plugin.plan(exported, current, PlanContext())
    assert not replan.has_changes

    issues = plugin.validate(
        [
            {"name": "BVI1", "nameif": "mgmt", "security_level": 100},
            {
                "name": "GigabitEthernet0/2",
                "bridge_group": 1,
                "ip_address": "192.0.2.50",
                "netmask": "255.255.255.0",
            },
            {"name": "Management0/0", "bridge_group": 1},
        ],
        ValidationContext(),
    )
    assert len(issues) >= 3

    with pytest.raises(ConfigError, match="BVI1"):
        plugin.plan(
            {"prune_unmanaged": False, "interfaces": [{"name": "BVI1", "state": "absent"}]},
            current,
            PlanContext(),
        )
    del_plan = plugin.plan(
        {"prune_unmanaged": False, "interfaces": [{"name": "BVI1", "state": "absent"}]},
        current,
        PlanContext(confirm_removals={"interface": {"BVI1"}}),
    )
    assert del_plan.commands() == ["no interface BVI1"]


def test_cluster_parse_masking_plan_only_and_apply():
    plugin = ClusterPlugin()
    current = parse_cluster(CLUSTER_FIXTURE)
    assert current["group"] == "pod1"
    assert current["local_unit"] == "node1"
    assert current["cluster_interface"] == {
        "interface": "Port-channel2",
        "ip": "203.0.113.1",
        "netmask": "255.255.255.0",
    }
    assert current["priority"] == 10
    assert current["site_id"] == 1
    assert current["health_check_holdtime"] == 3.0
    assert current["enabled"] is True

    exported, secrets, _ = plugin.export_state(current, host="asa-c1")
    assert exported is not None
    assert len(secrets) == 1
    assert secrets[0].path == "key"
    replan = plugin.plan(exported, current, PlanContext())
    assert not replan.has_changes

    issues = plugin.validate(
        {
            "group": "pod1",
            "cluster_interface": {
                "interface": "Management0/0",
                "ip": "203.0.113.1",
                "netmask": "255.255.255.0",
            },
        },
        ValidationContext(),
    )
    assert any("Management" in i.message for i in issues)

    plan = plugin.plan(
        {
            "group": "pod1",
            "local_unit": "node1",
            "cluster_interface": {
                "interface": "Port-channel2",
                "ip": "203.0.113.1",
                "netmask": "255.255.255.0",
            },
            "priority": 10,
            "key": "SuperSecretClusterKey!",
            "enabled": True,
        },
        parse_cluster(""),
        PlanContext(),
    )
    assert f" key {REDACTED}" in plan.commands()
    assert "SuperSecretClusterKey!" not in " ".join(plan.commands())
    assert plan.changes[0].risks[0].severity == RiskSeverity.CRITICAL

    session = MockSession()
    blocked = plugin.apply(plan, session)
    assert blocked.success is False
    assert "plan-only" in (blocked.error or "").lower()

    plan_allow = plugin.plan(
        {
            "group": "pod1",
            "local_unit": "node1",
            "key": "SuperSecretClusterKey!",
            "enabled": True,
            "allow_apply": True,
        },
        parse_cluster(""),
        PlanContext(),
    )
    applied = plugin.apply(plan_allow, session)
    assert applied.success is True
    assert " key SuperSecretClusterKey!" in session.config_commands
    assert f" key {REDACTED}" in applied.commands_sent


def test_etherchannel_port_channel_and_lacp():
    iface_plugin = InterfacePlugin()
    current = parse_interfaces(ETHERCHANNEL_FIXTURE)
    assert current["GigabitEthernet0/0"]["channel_group"] == "1 mode active"
    assert current["GigabitEthernet0/0"]["lacp_port_priority"] == 100
    assert current["Port-channel1"]["lacp_max_bundle"] == 4
    assert current["Port-channel1"]["port_channel_min_bundle"] == 2
    assert current["Port-channel1"]["port_channel_load_balance"] == "src-dst-ip"

    exported, _, _ = iface_plugin.export_state(current, host="asa-ec")
    assert exported is not None
    replan = iface_plugin.plan(exported, current, PlanContext())
    assert not replan.has_changes

    issues = iface_plugin.validate(
        [
            {"name": "GigabitEthernet0/0", "channel_group": "99 mode bogus"},
            {"name": "GigabitEthernet0/1", "lacp_max_bundle": 4},
        ],
        ValidationContext(),
    )
    assert len(issues) == 2

    with pytest.raises(ConfigError, match="Port-channel1"):
        iface_plugin.plan(
            {
                "prune_unmanaged": False,
                "interfaces": [{"name": "Port-channel1", "state": "absent"}],
            },
            current,
            PlanContext(),
        )
    del_plan = iface_plugin.plan(
        {"prune_unmanaged": False, "interfaces": [{"name": "Port-channel1", "state": "absent"}]},
        current,
        PlanContext(confirm_removals={"interface": {"Port-channel1"}}),
    )
    assert del_plan.commands() == ["no interface Port-channel1"]

    reg = default_registry()
    lacp_plugin = reg.get("cisco_asa", "lacp")
    sess = MockSession(running_config=ETHERCHANNEL_FIXTURE)
    lacp_live = lacp_plugin.fetch(sess)
    assert lacp_live["commands"]["lacp_system_priority"] == [{"priority": 12345}]
    lacp_plan = lacp_plugin.plan({"system_priority": {"priority": 12345}}, lacp_live, PlanContext())
    assert not lacp_plan.has_changes


def test_vxlan_parse_plan_non_overlap_and_dag():
    vxlan_plugin = VxlanPlugin()

    ifaces = parse_interfaces(VXLAN_FIXTURE)
    assert "GigabitEthernet0/0" in ifaces
    assert "vni1" not in ifaces

    vxlan = parse_vxlan(VXLAN_FIXTURE)
    assert vxlan["port"] == 5678
    assert vxlan["nve"]["source_interface"] == "outside"
    assert vxlan["nve"]["peer_ip"] == "198.51.100.20"
    assert vxlan["nve"]["mcast_group"] == "239.1.1.1"
    assert vxlan["vni_interfaces"][1]["segment_id"] == 10000
    assert vxlan["vni_interfaces"][1]["vtep_nve"] == 1

    exported, _, _ = vxlan_plugin.export_state(vxlan, host="asa-vxlan")
    assert exported is not None
    replan = vxlan_plugin.plan(exported, vxlan, PlanContext())
    assert not replan.has_changes

    reg = default_registry()
    dag = DependencyDAG({p.name: tuple(p.depends_on) for p in reg.list("cisco_asa")})
    order = dag.forward_order(["cluster", "vxlan", "interface"])
    assert order.index("interface") < order.index("vxlan") < order.index("cluster")


def test_raw_cli_rejects_lines_owned_by_batch_b_sections():
    raw_plugin = RawCliPlugin(build_asa_raw_profile(load_builtin_specs()))
    issues = raw_plugin.validate(
        {
            "lines": [
                "firewall transparent",
                "admin-context admin",
                "vxlan port 5678",
                "lacp system-priority 12345",
            ],
            "blocks": [
                {"parent": "cluster group pod1", "children": ["local-unit node1"]},
                {"parent": "nve 1", "children": ["encapsulation vxlan"]},
                {"parent": "interface vni1", "children": ["segment-id 10000"]},
                {"parent": "context tenant-a", "children": ["config-url disk0:/tenant-a.cfg"]},
            ],
        },
        ValidationContext(),
    )
    msgs = " ".join(i.message for i in issues)
    for section in ("device-mode", "multi-context", "vxlan", "lacp", "cluster"):
        assert section in msgs, f"Expected raw overlap error naming {section!r}"


def test_asa920_live_quirks_vxlan_default_port_and_lacp_show_cmd():
    # Quirk 1: lacp uses 'show running-config' so ASAv doesn't reject 'show running-config lacp'.
    specs = {s.section: s for s in load_builtin_specs()}
    assert specs["lacp"].show_command == "show running-config"

    # Quirk 2: ASA 9.20 hides default vxlan port 4789 from 'show running-config'.
    vxlan_plugin = VxlanPlugin()
    live_default = parse_vxlan("")
    assert live_default["port"] is None
    # Declaring port 4789 when ASA is at default produces 0 drift.
    plan_default = vxlan_plugin.plan({"port": 4789}, live_default, PlanContext())
    assert not plan_default.has_changes
    # Declaring port: None when ASA is at default produces 0 drift.
    plan_none = vxlan_plugin.plan({"port": None}, live_default, PlanContext())
    assert not plan_none.has_changes
    # Changing to non-default port emits 'vxlan port 8472'.
    plan_custom = vxlan_plugin.plan({"port": 8472}, live_default, PlanContext())
    assert plan_custom.commands() == ["vxlan port 8472"]
    # Resetting non-default port back to default emits 'no vxlan port'.
    live_custom = parse_vxlan("vxlan port 8472\n")
    with pytest.raises(ConfigError, match="vxlan:port"):
        vxlan_plugin.plan({"port": None}, live_custom, PlanContext())
    plan_reset = vxlan_plugin.plan(
        {"port": None}, live_custom, PlanContext(confirm_removals={"vxlan": {"port"}})
    )
    assert plan_reset.commands() == ["no vxlan port"]


def test_asa920_live_quirks_bvi_no_shutdown_and_bridge_group_nameif_order():
    iface_plugin = InterfacePlugin()

    # Quirk 3: BVI interfaces reject shutdown / no shutdown on ASA 9.20.
    issues = iface_plugin.validate(
        [
            {
                "name": "BVI1",
                "ip_address": "192.0.2.10",
                "netmask": "255.255.255.0",
                "shutdown": True,
            }
        ],
        ValidationContext(),
    )
    assert any("shutdown" in i.message for i in issues)

    bvi_plan = iface_plugin.plan(
        [
            {
                "name": "BVI1",
                "description": "Test BVI1",
                "ip_address": "192.0.2.10",
                "netmask": "255.255.255.0",
                "shutdown": False,
            }
        ],
        {},
        PlanContext(),
    )
    bvi_cmds = bvi_plan.commands()
    assert " no shutdown" not in bvi_cmds
    assert " shutdown" not in bvi_cmds

    # Quirk 4a: bridge-group must be emitted BEFORE nameif on ASA 9.20.
    live_clean = parse_interfaces(
        "interface GigabitEthernet0/2\n shutdown\n no nameif\n no security-level\n no ip address\n"
    )
    add_bg = iface_plugin.plan(
        [
            {
                "name": "GigabitEthernet0/2",
                "nameif": "br-member",
                "security_level": 50,
                "bridge_group": 1,
                "shutdown": False,
            }
        ],
        live_clean,
        PlanContext(),
    )
    cmds = add_bg.commands()
    assert cmds.index(" bridge-group 1") < cmds.index(" nameif br-member")

    # Quirk 4b: removing or changing bridge-group when nameif is set must emit 'no nameif' first.
    live_with_bg = parse_interfaces(
        "interface GigabitEthernet0/2\n bridge-group 1\n nameif br-member\n security-level 50\n"
    )
    rem_bg = iface_plugin.plan(
        [
            {
                "name": "GigabitEthernet0/2",
                "nameif": None,
                "bridge_group": None,
                "shutdown": True,
            }
        ],
        live_with_bg,
        PlanContext(),
    )
    rem_cmds = rem_bg.commands()
    assert rem_cmds.index(" no nameif") < rem_cmds.index(" no bridge-group 1")

    # Changing bridge-group with nameif set removes nameif, updates bridge-group, re-applies nameif.
    chg_bg = iface_plugin.plan(
        [
            {
                "name": "GigabitEthernet0/2",
                "nameif": "br-member",
                "security_level": 50,
                "bridge_group": 2,
                "shutdown": False,
            }
        ],
        live_with_bg,
        PlanContext(),
    )
    chg_cmds = chg_bg.commands()
    assert (
        chg_cmds.index(" no nameif")
        < chg_cmds.index(" bridge-group 2")
        < chg_cmds.index(" nameif br-member")
    )


def test_batch_b_confirmations_and_cross_section_references():
    # 1. VXLAN vni1 & nve1 removals require confirmation
    vxlan_plugin = VxlanPlugin()
    live_vxlan = parse_vxlan(VXLAN_FIXTURE)
    del_vxlan_cfg = {
        "nve": {"id": 1, "state": "absent"},
        "vni_interfaces": [{"id": 1, "state": "absent"}],
    }
    with pytest.raises(ConfigError, match="vni1"):
        vxlan_plugin.plan(del_vxlan_cfg, live_vxlan, PlanContext())
    ok_vxlan = vxlan_plugin.plan(
        del_vxlan_cfg,
        live_vxlan,
        PlanContext(confirm_removals={"vxlan": {"nve1", "vni1"}}),
    )
    assert "no nve 1" in ok_vxlan.commands()
    assert "no interface vni1" in ok_vxlan.commands()

    # 2. Cluster removal & disable require confirmation
    cluster_plugin = ClusterPlugin()
    live_cluster = parse_cluster(CLUSTER_FIXTURE)
    with pytest.raises(ConfigError, match="pod1"):
        cluster_plugin.plan({"group": "pod1", "state": "absent"}, live_cluster, PlanContext())
    ok_del_cluster = cluster_plugin.plan(
        {"group": "pod1", "state": "absent"},
        live_cluster,
        PlanContext(confirm_removals={"cluster": {"pod1"}}),
    )
    assert ok_del_cluster.commands() == ["no cluster group pod1"]
    with pytest.raises(ConfigError, match="pod1"):
        cluster_plugin.plan({"group": "pod1", "enabled": False}, live_cluster, PlanContext())

    # 3. Multi-context context & class removals require confirmation
    mc_plugin = MultiContextPlugin()
    live_mc = parse_multi_context(
        "class gold\n limit-resource conns 10000\n"
        "context tenant-a\n member gold\n config-url disk0:/tenant-a.cfg\n"
    )
    del_mc_cfg = {
        "allow_delete": True,
        "classes": [{"name": "gold", "state": "absent"}],
        "contexts": [{"name": "tenant-a", "state": "absent"}],
    }
    with pytest.raises(ConfigError, match="tenant-a"):
        mc_plugin.plan(del_mc_cfg, live_mc, PlanContext())
    ok_mc = mc_plugin.plan(
        del_mc_cfg,
        live_mc,
        PlanContext(confirm_removals={"multi-context": {"gold", "tenant-a"}}),
    )
    assert "no context tenant-a" in ok_mc.commands()
    assert "no class gold" in ok_mc.commands()

    # 4. Cross-section interface references caught offline by validate_cross_references
    reg = default_registry()
    plugins = reg.list("cisco_asa")
    sections_broken = {
        "interface": [
            {
                "name": "GigabitEthernet0/0",
                "nameif": "outside",
                "security_level": 0,
                "ip_address": "198.51.100.2",
                "netmask": "255.255.255.0",
            },
            {
                "name": "GigabitEthernet0/2",
                "nameif": "br-member",
                "security_level": 50,
                "bridge_group": 1,
            },
        ],
        "cluster": {
            "group": "pod1",
            "cluster_interface": {
                "interface": "Port-channel99",
                "ip": "198.51.100.1",
                "netmask": "255.255.255.248",
            },
        },
        "vxlan": {
            "nve": {"id": 1, "encapsulation": "vxlan", "source_interface": "missing-nameif"},
        },
        "multi-context": {
            "contexts": [
                {
                    "name": "tenant-a",
                    "allocate_interfaces": [{"physical": "GigabitEthernet0/9"}],
                }
            ]
        },
    }
    ref_issues = validate_cross_references(plugins, sections_broken)
    msgs = " | ".join(i.message for i in ref_issues)
    assert "BVI1" in msgs
    assert "Port-channel99" in msgs
    assert "missing-nameif" in msgs
    assert "GigabitEthernet0/9" in msgs
