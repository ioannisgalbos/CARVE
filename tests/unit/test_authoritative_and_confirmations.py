"""Unit tests for authoritative sections (access-group, group-policy, tunnel-group, dap)
and confirmation-guarded service-affecting sections (interface, nat, crypto-pki, failover).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from carve.cli import app as cli
from carve.core.config import DeviceConfig
from carve.core.confirmations import (
    find_stale_confirmations,
    merge_confirmations,
    parse_confirmations,
)
from carve.core.engine import Engine
from carve.core.errors import CarveError, ConfigError
from carve.core.models import ChangeAction, DeviceMetadata, RiskSeverity
from carve.core.plugin import PlanContext
from carve.platforms.cisco_asa.plugins.access_list import AccessGroupPlugin
from carve.platforms.cisco_asa.plugins.crypto_pki import CryptoPkiPlugin, parse_crypto_pki
from carve.platforms.cisco_asa.plugins.dap import DapPlugin, parse_dap_records
from carve.platforms.cisco_asa.plugins.failover import FailoverPlugin, parse_failover
from carve.platforms.cisco_asa.plugins.group_policy import (
    GroupPolicyDeviceState,
    GroupPolicyPlugin,
    parse_group_policies,
)
from carve.platforms.cisco_asa.plugins.interface import InterfacePlugin, parse_interfaces
from carve.platforms.cisco_asa.plugins.nat import NatPlugin, parse_nat
from carve.platforms.cisco_asa.plugins.tunnel_group import (
    TunnelGroupDeviceState,
    TunnelGroupPlugin,
    parse_tunnel_groups,
)

# ---------------------------------------------------------------------------
# 1. Generic confirmation helpers
# ---------------------------------------------------------------------------


def test_parse_and_merge_confirmations():
    from_mapping = parse_confirmations(
        {"interface": ["GigabitEthernet0/2", "Vlan100"], "crypto-pki": ["OLD_TP"]}
    )
    from_cli = parse_confirmations(["interface:GigabitEthernet0/3", "failover:failover"])
    merged = merge_confirmations(from_mapping, from_cli)
    assert merged["interface"] == {"GigabitEthernet0/2", "Vlan100", "GigabitEthernet0/3"}
    assert merged["crypto-pki"] == {"OLD_TP"}
    assert merged["failover"] == {"failover"}

    stale = find_stale_confirmations(merged, {("interface", "GigabitEthernet0/2")})
    assert ("interface", "GigabitEthernet0/3") in stale
    assert ("crypto-pki", "OLD_TP") in stale
    assert ("failover", "failover") in stale
    assert ("interface", "GigabitEthernet0/2") not in stale

    with pytest.raises(ConfigError, match="SECTION:ITEM"):
        parse_confirmations(["bad-format-no-colon"])


# ---------------------------------------------------------------------------
# 2. Authoritative sections: access-group, group-policy, tunnel-group, dap
# ---------------------------------------------------------------------------


def test_access_group_authoritative_pruning_and_opt_out():
    plugin = AccessGroupPlugin()
    live = [
        {"access_list": "OUTSIDE_IN", "direction": "in", "interface": "outside"},
        {"access_list": "STALE_ACL", "direction": "in", "interface": "dmz"},
    ]
    # Authoritative by default: STALE_ACL on dmz is pruned
    sp = plugin.plan(
        [{"access_list": "OUTSIDE_IN", "direction": "in", "interface": "outside"}],
        live,
        PlanContext(),
    )
    assert len(sp.changes) == 1
    assert sp.changes[0].action == ChangeAction.DELETE
    assert sp.changes[0].commands == ["no access-group STALE_ACL in interface dmz"]

    # Opt-out via prune_unmanaged: false
    sp_opt = plugin.plan(
        {
            "prune_unmanaged": False,
            "bindings": [{"access_list": "OUTSIDE_IN", "direction": "in", "interface": "outside"}],
        },
        live,
        PlanContext(),
    )
    assert not sp_opt.has_changes

    # Ignore pattern skips matching binding
    sp_ign = plugin.plan(
        {
            "ignore": ["STALE_*"],
            "bindings": [{"access_list": "OUTSIDE_IN", "direction": "in", "interface": "outside"}],
        },
        live,
        PlanContext(),
    )
    assert not sp_ign.has_changes


def test_group_policy_authoritative_builtin_and_reference_safety():
    plugin = GroupPolicyPlugin()
    raw = (
        "group-policy DfltGrpPolicy attributes\n"
        " vpn-tunnel-protocol ikev2\n"
        "group-policy GP_KEEP internal\n"
        "group-policy GP_KEEP attributes\n"
        " dns-server value 198.51.100.10\n"
        "group-policy GP_ORPHAN internal\n"
        "group-policy GP_ORPHAN attributes\n"
        " dns-server value 198.51.100.20\n"
        "group-policy GP_IN_USE internal\n"
        "group-policy GP_IN_USE attributes\n"
        " dns-server value 198.51.100.30\n"
    )
    live = GroupPolicyDeviceState(
        parse_group_policies(raw),
        references={
            "GP_IN_USE": [
                (
                    "tunnel-group",
                    "tunnel-group TG_ACTIVE (default-group-policy GP_IN_USE)",
                    "TG_ACTIVE",
                )
            ]
        },
    )

    # DfltGrpPolicy is never pruned; GP_ORPHAN is pruned; GP_IN_USE raises CarveError
    with pytest.raises(CarveError, match="GP_IN_USE"):
        plugin.plan([{"name": "GP_KEEP", "dns_servers": ["198.51.100.10"]}], live, PlanContext())

    # When GP_IN_USE is declared, only GP_ORPHAN is pruned and DfltGrpPolicy is untouched
    sp = plugin.plan(
        [
            {"name": "GP_KEEP", "dns_servers": ["198.51.100.10"]},
            {"name": "GP_IN_USE", "dns_servers": ["198.51.100.30"]},
        ],
        live,
        PlanContext(),
    )
    assert len(sp.changes) == 1
    assert sp.changes[0].action == ChangeAction.DELETE
    assert sp.changes[0].commands == ["clear configure group-policy GP_ORPHAN"]
    assert "DfltGrpPolicy" not in " ".join(sp.commands())

    # Opt-out via prune_unmanaged: false leaves GP_ORPHAN alone
    sp_opt = plugin.plan(
        {
            "prune_unmanaged": False,
            "policies": [
                {"name": "GP_KEEP", "dns_servers": ["198.51.100.10"]},
                {"name": "GP_IN_USE", "dns_servers": ["198.51.100.30"]},
            ],
        },
        live,
        PlanContext(),
    )
    assert not sp_opt.has_changes


def test_tunnel_group_authoritative_builtins_and_refs():
    plugin = TunnelGroupPlugin()
    raw = (
        "tunnel-group DefaultRAGroup general-attributes\n"
        "tunnel-group DefaultL2LGroup general-attributes\n"
        "tunnel-group DefaultWEBVPNGroup general-attributes\n"
        "tunnel-group TG_KEEP type remote-access\n"
        "tunnel-group TG_KEEP general-attributes\n"
        " default-group-policy GP_KEEP\n"
        "tunnel-group TG_STALE type ipsec-l2l\n"
        "tunnel-group TG_STALE ipsec-attributes\n"
    )
    live = parse_tunnel_groups(raw)

    sp = plugin.plan(
        [{"name": "TG_KEEP", "type": "remote-access", "default_group_policy": "GP_KEEP"}],
        live,
        PlanContext(),
    )
    assert len(sp.changes) == 1
    assert sp.changes[0].action == ChangeAction.DELETE
    assert sp.changes[0].commands == ["clear configure tunnel-group TG_STALE"]
    for builtin in ("DefaultRAGroup", "DefaultL2LGroup", "DefaultWEBVPNGroup"):
        assert builtin not in " ".join(sp.commands())

    # Live reference blocks deletion
    live = TunnelGroupDeviceState(
        live,
        references={
            "TG_STALE": [("webvpn", "webvpn (tunnel-group-list TG_STALE)", "webvpn")]
        },
    )
    with pytest.raises(CarveError, match="TG_STALE"):
        plugin.plan(
            [{"name": "TG_KEEP", "type": "remote-access", "default_group_policy": "GP_KEEP"}],
            live,
            PlanContext(),
        )


def test_dap_authoritative_preserves_default_record():
    plugin = DapPlugin()
    raw = (
        "dynamic-access-policy-record DfltAccessPolicy\n"
        " action continue\n"
        "dynamic-access-policy-record DAP_KEEP\n"
        " network-acl ACL_KEEP\n"
        "dynamic-access-policy-record DAP_STALE\n"
        " network-acl ACL_STALE\n"
    )
    live = {"xml": "", "records": parse_dap_records(raw)}
    sp = plugin.plan(
        {"records": [{"name": "DAP_KEEP", "lines": ["network-acl ACL_KEEP"]}]},
        live,
        PlanContext(),
    )
    deletes = [c for c in sp.changes if c.action == ChangeAction.DELETE]
    assert len(deletes) == 1
    assert deletes[0].commands == ["no dynamic-access-policy-record DAP_STALE"]
    assert "DfltAccessPolicy" not in " ".join(sp.commands())

    # Opt-out
    sp_opt = plugin.plan(
        {
            "prune_unmanaged": False,
            "records": [{"name": "DAP_KEEP", "lines": ["network-acl ACL_KEEP"]}],
        },
        live,
        PlanContext(),
    )
    assert not any(c.action == ChangeAction.DELETE for c in sp_opt.changes)


def test_offline_cross_section_reference_check_group_policy_and_tunnel_group(tmp_path: Path):
    """Engine.validate() catches dangling group-policy and access-list refs offline."""
    (tmp_path / "carve.yaml").write_text("secrets:\n  backend: env\n")
    (tmp_path / "inventory.yaml").write_text(
        "hosts:\n  fw01:\n    platform: cisco_asa\n    environment: prod\n"
        "    connection:\n      host: 198.51.100.1\n      username: carve\n      password: pw\n"
    )
    (tmp_path / "devices").mkdir(parents=True, exist_ok=True)
    (tmp_path / "devices" / "fw01.yaml").write_text(
        """
group-policy:
  - name: GP_ONLY
    dns_servers: [198.51.100.10]
tunnel-group:
  - name: TG_CORP
    type: remote-access
    default_group_policy: GP_MISSING
"""
    )
    engine = Engine(tmp_path)
    res = engine.validate(host="fw01")
    assert not res.valid
    assert any(i.severity == "error" and "GP_MISSING" in i.message for i in res.issues)


# ---------------------------------------------------------------------------
# 3. Confirmation-guarded sections: interface, nat, crypto-pki, failover
# ---------------------------------------------------------------------------


def test_interface_guarded_removal_and_mgmt_hard_block():
    plugin = InterfacePlugin()
    raw = (
        "interface Management0/0\n"
        " management-only\n"
        " nameif management\n"
        " security-level 100\n"
        " ip address 198.51.100.1 255.255.255.0\n"
        "!\n"
        "interface GigabitEthernet0/0\n"
        " nameif outside\n"
        " security-level 0\n"
        " ip address 203.0.113.2 255.255.255.0\n"
        "!\n"
        "interface GigabitEthernet0/2\n"
        " nameif dmz\n"
        " security-level 50\n"
        " ip address 192.0.2.1 255.255.255.0\n"
        "!\n"
        "interface GigabitEthernet0/2.100\n"
        " vlan 100\n"
        " nameif dmz100\n"
        " security-level 50\n"
        " ip address 192.0.2.129 255.255.255.128\n"
        "!\n"
    )
    live = parse_interfaces(raw)
    base_desired = [
        {
            "name": "Management0/0",
            "management_only": True,
            "nameif": "management",
            "security_level": 100,
            "ip_address": "198.51.100.1",
            "netmask": "255.255.255.0",
            "shutdown": False,
        },
        {
            "name": "GigabitEthernet0/0",
            "nameif": "outside",
            "security_level": 0,
            "ip_address": "203.0.113.2",
            "netmask": "255.255.255.0",
            "shutdown": False,
        },
    ]

    # 1. Without confirmation -> blocked with clear instructions
    with pytest.raises(ConfigError, match="GigabitEthernet0/2"):
        plugin.plan(base_desired, live, PlanContext())

    # 2. With confirmation -> physical uses clear configure interface, subif uses no interface
    ctx = PlanContext(
        confirm_removals={"interface": {"GigabitEthernet0/2", "GigabitEthernet0/2.100"}}
    )
    sp = plugin.plan(base_desired, live, ctx)
    assert len(sp.changes) == 2
    cmds = sp.commands()
    assert "clear configure interface GigabitEthernet0/2" in cmds
    assert "no interface GigabitEthernet0/2.100" in cmds
    assert all(c.risks[0].severity == RiskSeverity.CRITICAL for c in sp.changes)

    # 3. Management interface is HARD-BLOCKED even when confirmed!
    only_outside = [base_desired[1]]
    ctx_all = PlanContext(
        confirm_removals={
            "interface": {
                "Management0/0",
                "GigabitEthernet0/2",
                "GigabitEthernet0/2.100",
            }
        }
    )
    with pytest.raises(ConfigError, match="(?s)Hard-blocked.*Management0/0"):
        plugin.plan(only_outside, live, ctx_all)

    # 4. SSH-carrying data interface (matching device.host IP) is also HARD-BLOCKED!
    dev = DeviceConfig(
        metadata=DeviceMetadata(
            hostname="fw01", ip="203.0.113.2", environment="prod", platform="cisco_asa"
        )
    )
    ctx_ssh = PlanContext(
        device=dev,
        confirm_removals={
            "interface": {
                "GigabitEthernet0/0",
                "GigabitEthernet0/2",
                "GigabitEthernet0/2.100",
            }
        },
    )
    with pytest.raises(ConfigError, match="(?s)Hard-blocked.*GigabitEthernet0/0"):
        plugin.plan([base_desired[0]], live, ctx_ssh)


def test_nat_object_nat_guarded_removal():
    plugin = NatPlugin()
    raw = (
        "object network OBJ_WEB\n"
        " nat (inside,outside) static 203.0.113.10\n"
        "object network OBJ_OLD\n"
        " nat (inside,outside) dynamic interface\n"
    )
    live = parse_nat(raw)
    desired = {
        "object_nat": [
            {
                "object": "OBJ_WEB",
                "rule": "nat (inside,outside) static 203.0.113.10",
            }
        ]
    }
    # Blocked without confirmation
    with pytest.raises(ConfigError, match="OBJ_OLD"):
        plugin.plan(desired, live, PlanContext())

    # Allowed with confirmation (per-section confirm_remove or top-level confirm_removals)
    ctx = PlanContext(confirm_removals={"nat": {"OBJ_OLD"}})
    sp = plugin.plan(desired, live, ctx)
    assert len(sp.changes) == 1
    assert sp.changes[0].action == ChangeAction.DELETE
    assert sp.changes[0].commands == [
        "object network OBJ_OLD",
        " no nat (inside,outside) dynamic interface",
        "exit",
    ]
    assert sp.changes[0].risks[0].severity == RiskSeverity.CRITICAL


def test_crypto_pki_guarded_removal_and_reference_hard_block():
    plugin = CryptoPkiPlugin()
    raw = (
        "crypto ca trustpoint TP_KEEP\n"
        " enrollment terminal\n"
        " fqdn vpn.example.com\n"
        "!\n"
        "crypto ca trustpoint TP_UNUSED\n"
        " enrollment self\n"
        "!\n"
        "crypto ca trustpoint TP_BOUND\n"
        " enrollment terminal\n"
        "!\n"
        "ssl trust-point TP_BOUND outside\n"
    )
    live = parse_crypto_pki(raw, raw)
    live["references"] = {
        "TP_BOUND": [("ssl-trustpoint", "ssl trust-point TP_BOUND outside", "outside")]
    }

    # 1. Removing TP_UNUSED blocked without confirmation
    desired_keep_bound = {
        "trustpoints": [
            {"name": "TP_KEEP", "enrollment": "terminal", "fqdn": "vpn.example.com"},
            {"name": "TP_BOUND", "enrollment": "terminal"},
        ],
        "ssl_trustpoints": [{"trustpoint": "TP_BOUND", "interface": "outside"}],
    }
    with pytest.raises(ConfigError, match="TP_UNUSED"):
        plugin.plan(desired_keep_bound, live, PlanContext())

    # 2. With confirmation, TP_UNUSED is removed with CRITICAL risk
    sp = plugin.plan(
        desired_keep_bound,
        live,
        PlanContext(confirm_removals={"crypto-pki": {"TP_UNUSED"}}),
    )
    assert len(sp.changes) == 1
    assert sp.changes[0].commands == ["no crypto ca trustpoint TP_UNUSED noconfirm"]
    assert sp.changes[0].risks[0].severity == RiskSeverity.CRITICAL

    # 3. Removing TP_BOUND while referenced by ssl_trustpoints is HARD-BLOCKED
    desired_drop_bound = {
        "trustpoints": [
            {"name": "TP_KEEP", "enrollment": "terminal", "fqdn": "vpn.example.com"},
        ],
        "ssl_trustpoints": [{"trustpoint": "TP_BOUND", "interface": "outside"}],
    }
    with pytest.raises(CarveError, match="TP_BOUND"):
        plugin.plan(
            desired_drop_bound,
            live,
            PlanContext(confirm_removals={"crypto-pki": {"TP_UNUSED", "TP_BOUND"}}),
        )

    # 4. Removing TP_BOUND and its ssl_trustpoint binding together succeeds when confirmed
    desired_drop_both = {
        "trustpoints": [
            {"name": "TP_KEEP", "enrollment": "terminal", "fqdn": "vpn.example.com"},
        ],
        "ssl_trustpoints": [
            {"trustpoint": "TP_BOUND", "interface": "outside", "state": "absent"}
        ],
    }
    sp2 = plugin.plan(
        desired_drop_both,
        live,
        PlanContext(confirm_removals={"crypto-pki": {"TP_UNUSED", "TP_BOUND"}}),
    )
    assert any("no crypto ca trustpoint TP_BOUND" in c for c in sp2.commands())


def test_failover_guarded_clear_and_ha_disruptive_changes():
    plugin = FailoverPlugin()
    raw = (
        "failover\n"
        "failover lan unit primary\n"
        "failover lan interface FO GigabitEthernet0/7\n"
        "failover link STATE GigabitEthernet0/6\n"
        "failover key *****\n"
        "failover interface ip FO 198.51.100.1 255.255.255.252 standby 198.51.100.2\n"
    )
    live = parse_failover(raw)

    # Clearing failover (state: absent) requires confirmation
    with pytest.raises(ConfigError, match="failover"):
        plugin.plan({"state": "absent"}, live, PlanContext())

    sp_clear = plugin.plan(
        {"state": "absent"},
        live,
        PlanContext(confirm_removals={"failover": {"failover"}}),
    )
    assert sp_clear.changes[0].action == ChangeAction.DELETE
    assert sp_clear.changes[0].commands[0] == "no failover"
    assert "no failover lan unit primary" in sp_clear.changes[0].commands
    assert sp_clear.changes[0].risks[0].severity == RiskSeverity.CRITICAL

    # Changing lan_unit requires confirmation
    with pytest.raises(ConfigError, match="failover"):
        plugin.plan({"enabled": True, "lan_unit": "secondary"}, live, PlanContext())

    # Removing an undeclared interface_ip requires confirmation
    with pytest.raises(ConfigError, match="interface_ip:FO"):
        plugin.plan({"enabled": True, "interface_ips": []}, live, PlanContext())

    sp_ip = plugin.plan(
        {"enabled": True, "interface_ips": []},
        live,
        PlanContext(confirm_removals={"failover": {"interface_ip:FO"}}),
    )
    assert any("no failover interface ip FO" in c for c in sp_ip.commands())


def test_stale_confirmation_warning_in_validate_and_cli_confirm_flag(tmp_path: Path):
    (tmp_path / "carve.yaml").write_text("secrets:\n  backend: env\n")
    (tmp_path / "inventory.yaml").write_text(
        "hosts:\n  fw01:\n    platform: cisco_asa\n    environment: prod\n"
        "    connection:\n      host: 198.51.100.1\n      username: carve\n      password: pw\n"
    )
    (tmp_path / "devices").mkdir(parents=True, exist_ok=True)
    (tmp_path / "devices" / "fw01.yaml").write_text(
        """
confirm_removals:
  interface:
    - GigabitEthernet0/9
hostname:
  name: fw01
"""
    )
    engine = Engine(tmp_path)
    res = engine.validate(host="fw01")
    assert res.valid
    assert any(
        i.severity == "warning"
        and "Stale confirmation" in i.message
        and "interface:GigabitEthernet0/9" in i.message
        for i in res.issues
    )

    # CLI --confirm flag works on validate
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "validate",
            "--config-dir",
            str(tmp_path),
            "--host",
            "fw01",
            "--confirm",
            "crypto-pki:OLD_TP",
        ],
    )
    assert cli_res.exit_code == 0
    assert "crypto-pki:OLD_TP" in cli_res.output


def test_batch_a_cross_section_references_and_smartcallhome_builtin(tmp_path: Path):
    """Batch A sections register ACL & route-map references; SmartCallHome TPs are built-in."""
    (tmp_path / "carve.yaml").write_text("secrets:\n  backend: env\n")
    (tmp_path / "inventory.yaml").write_text(
        "hosts:\n  fw01:\n    platform: cisco_asa\n    environment: prod\n"
        "    connection:\n      host: 198.51.100.1\n      username: carve\n      password: pw\n"
    )
    (tmp_path / "devices").mkdir(parents=True, exist_ok=True)
    (tmp_path / "devices" / "fw01.yaml").write_text(
        """
access-list:
  - name: ACL_DECLARED
    entries:
      - action: permit
        protocol: ip
        source: any
        destination: any
route-map:
  - name: RM_DECLARED
    action: permit
    sequence: 10
    match_ip_address:
      - acl: ACL_MISSING_PBR
class-map:
  - name: CM_TEST
    match_access_list:
      acl_name: ACL_MISSING_CM
interface:
  - name: GigabitEthernet0/1
    nameif: inside
    security_level: 100
    ip_address: 198.51.100.10
    netmask: 255.255.255.0
    policy_route_map: RM_MISSING_IF
router-eigrp:
  as_number: 100
  redistribute:
    - protocol: static
      route_map: RM_MISSING_EIGRP
"""
    )
    engine = Engine(tmp_path)
    res = engine.validate(host="fw01")
    assert not res.valid
    msgs = " ".join(i.message for i in res.issues if i.severity == "error")
    assert "ACL_MISSING_PBR" in msgs
    assert "ACL_MISSING_CM" in msgs
    assert "RM_MISSING_IF" in msgs
    assert "RM_MISSING_EIGRP" in msgs

    # SmartCallHome built-in trustpoints are never pruned
    pki_plugin = CryptoPkiPlugin()
    live_pki = parse_crypto_pki(
        "crypto ca trustpoint _SmartCallHome_ServerCA\n"
        " no validation-usage\n"
        "crypto ca trustpoint _SmartCallHome_ServerCA2\n"
        " no validation-usage\n",
        "",
    )
    sp = pki_plugin.plan({"trustpoints": []}, live_pki, PlanContext())
    assert not sp.has_changes
