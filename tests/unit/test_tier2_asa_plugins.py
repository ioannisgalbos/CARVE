"""Comprehensive tests for Milestone 3 Cisco ASA Tier-2 specialized plugins."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
from typer.testing import CliRunner

from carve.cli import app
from carve.core.dag import DependencyDAG
from carve.core.engine import Engine
from carve.core.models import ChangeAction, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.platforms.cisco_asa.plugins import TIER2_PLUGIN_CLASSES
from carve.platforms.cisco_asa.plugins.access_list import parse_access_groups, parse_access_lists
from carve.platforms.cisco_asa.plugins.boot_image import parse_boot_config
from carve.platforms.cisco_asa.plugins.crypto_pki import parse_crypto_pki
from carve.platforms.cisco_asa.plugins.failover import parse_failover
from carve.platforms.cisco_asa.plugins.group_policy import parse_group_policies
from carve.platforms.cisco_asa.plugins.interface import parse_interfaces
from carve.platforms.cisco_asa.plugins.nat import parse_nat
from carve.platforms.cisco_asa.plugins.tunnel_group import parse_tunnel_groups
from carve.platforms.cisco_asa.plugins.webvpn import parse_webvpn
from carve.transport.mock import MockSession
from tests.unit.conftest import write

ASA_920_TIER2_FIXTURE = """!
interface GigabitEthernet0/0
 description Outside uplink
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
!
interface GigabitEthernet0/1
 description Inside LAN
 nameif inside
 security-level 100
 ip address 10.10.1.1 255.255.255.0
!
interface GigabitEthernet0/2
 no nameif
 no security-level
 no ip address
 shutdown
!
interface Management0/0
 management-only
 nameif management
 security-level 100
 ip address 10.10.0.10 255.255.255.0
!
access-list OUTSIDE_IN remark Allow HTTPS to web servers
access-list OUTSIDE_IN extended permit tcp any object WEB-01 eq https
access-list OUTSIDE_IN extended deny ip any any log
access-list VPN_SPLIT standard permit 10.10.0.0 255.255.0.0
access-group OUTSIDE_IN in interface outside
!
nat (inside,outside) source static OBJ_A OBJ_A destination static OBJ_B OBJ_B
object network WEB-01
 nat (inside,outside) static 198.51.100.10
nat (inside,outside) after-auto source dynamic any interface
!
group-policy GP_CORP_VPN internal
group-policy GP_CORP_VPN attributes
 dns-server value 10.10.1.53 10.10.1.54
 vpn-tunnel-protocol ssl-client
 split-tunnel-policy tunnelspecified
 split-tunnel-network-list value VPN_SPLIT
 default-domain value corp.example.com
 address-pools value VPN-POOL-1
 vpn-idle-timeout 30
 webvpn
  anyconnect profiles value CORP_PROFILE type user
!
tunnel-group TG_CORP_VPN type remote-access
tunnel-group TG_CORP_VPN general-attributes
 address-pool VPN-POOL-1
 authentication-server-group CORP-LDAP
 default-group-policy GP_CORP_VPN
tunnel-group TG_CORP_VPN webvpn-attributes
 group-alias CorpVPN enable
tunnel-group 203.0.113.10 type ipsec-l2l
tunnel-group 203.0.113.10 ipsec-attributes
 ikev2 remote-authentication pre-shared-key *****
 ikev2 local-authentication pre-shared-key *****
!
dynamic-access-policy-record DfltAccessPolicy
 action continue
dynamic-access-policy-record DAP_CORP
 description Corporate laptops
 priority 10
 action continue
 network-acl OUTSIDE_IN
!
webvpn
 enable outside
 anyconnect image disk0:/anyconnect-win-4.10.pkg 1
 anyconnect profiles CORP_PROFILE disk0:/corp_profile.xml
 anyconnect enable
 tunnel-group-list enable
 certificate-group-map CERT_MAP_1 10 TG_CORP_VPN
!
crypto ca trustpoint TP_CORP_CA
 enrollment terminal
 fqdn vpn.example.com
 subject-name CN=vpn.example.com,O=Example Corp
 keypair RSA_2048
 crl configure
ssl trust-point TP_CORP_CA outside
!
failover
failover lan unit primary
failover lan interface folink GigabitEthernet0/7
failover key *****
failover link statelink GigabitEthernet0/6
failover interface ip folink 192.0.2.1 255.255.255.252 standby 192.0.2.2
!
boot system disk0:/asa9-20-4-54-smp-k8.bin
asdm image disk0:/asdm-7202.bin
!
"""


def test_all_tier2_plugins_registered_and_dag_valid():
    reg = default_registry()
    tier2 = [p for p in reg.list("cisco_asa") if p.tier == 2]
    assert len(tier2) == len(TIER2_PLUGIN_CLASSES) == 28
    expected_names = {
        "interface",
        "access-list",
        "access-group",
        "nat",
        "group-policy",
        "tunnel-group",
        "dap",
        "webvpn",
        "crypto-pki",
        "crypto-ikev1",
        "crypto-ikev2",
        "crypto-ipsec",
        "crypto-map",
        "router-ospf",
        "policy-map",
        "router-eigrp",
        "router-bgp",
        "multicast-routing",
        "bfd",
        "failover",
        "boot-image",
        "username",
        "banner",
        "logging",
        "cluster",
        "device-mode",
        "multi-context",
        "vxlan",
    }
    assert {p.name for p in tier2} == expected_names

    # Every Tier-2 plugin exports a valid Draft 2020-12 JSON Schema
    for plugin in tier2:
        schema = plugin.schema()
        jsonschema.Draft202012Validator.check_schema(schema)
        # Unmanaged (None) desired state produces zero changes
        sp = plugin.plan(
            None, plugin.fetch(MockSession(running_config=ASA_920_TIER2_FIXTURE)), PlanContext()
        )
        assert not sp.has_changes

    # Full 47-section DAG (1 Tier-0 + 33 Tier-1 + 13 Tier-2) has zero missing deps and zero cycles
    all_plugins = reg.list("cisco_asa")
    assert len(all_plugins) == 65
    dag = DependencyDAG.from_plugins(all_plugins, ignore_missing=False)
    fwd = dag.forward_order()
    pos = {name: i for i, name in enumerate(fwd)}

    assert pos["interface"] < pos["route"]
    assert pos["interface"] < pos["ssh"]
    assert pos["interface"] < pos["ntp"]
    assert pos["interface"] < pos["access-list"]
    assert pos["object-network"] < pos["object-group-network"] < pos["access-list"]
    assert pos["access-list"] < pos["access-group"]
    assert pos["access-list"] < pos["class-map"] < pos["policy-map"] < pos["service-policy"]
    assert pos["access-list"] < pos["group-policy"] < pos["tunnel-group"] < pos["dap"]
    assert pos["tunnel-group"] < pos["webvpn"]
    assert pos["object-network"] < pos["nat"]

    rev = dag.reverse_order()
    rpos = {name: i for i, name in enumerate(rev)}
    assert rpos["dap"] < rpos["tunnel-group"] < rpos["group-policy"] < rpos["access-list"]
    assert (
        rpos["access-group"]
        < rpos["access-list"]
        < rpos["object-group-network"]
        < rpos["object-network"]
    )


def test_interface_plugin_parse_mgmt_protection_and_no_shutdown():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "interface")

    parsed = parse_interfaces(ASA_920_TIER2_FIXTURE)
    assert set(parsed) == {
        "GigabitEthernet0/0",
        "GigabitEthernet0/1",
        "GigabitEthernet0/2",
        "Management0/0",
    }
    assert parsed["GigabitEthernet0/0"]["shutdown"] is False
    assert parsed["GigabitEthernet0/2"]["shutdown"] is True
    assert parsed["Management0/0"]["management_only"] is True

    # With prune_unmanaged: false, declaring ONLY GigabitEthernet0/0 leaves others untouched
    desired_exact = {
        "prune_unmanaged": False,
        "interfaces": [
            {
                "name": "GigabitEthernet0/0",
                "description": "Outside uplink",
                "nameif": "outside",
                "security_level": 0,
                "ip_address": "198.51.100.2",
                "netmask": "255.255.255.0",
                "shutdown": False,
            }
        ],
    }
    sp_noop = plugin.plan(desired_exact, parsed, PlanContext())
    assert not sp_noop.has_changes

    # Updating Management0/0 raises MGMT_INTERFACE HIGH risk (CRITICAL if shutdown)
    sp_mgmt = plugin.plan(
        {
            "prune_unmanaged": False,
            "interfaces": [
                {
                    "name": "Management0/0",
                "management_only": True,
                "nameif": "management",
                "security_level": 100,
                "ip_address": "10.10.0.10",
                "netmask": "255.255.255.0",
                    "shutdown": True,
                }
            ],
        },
        parsed,
        PlanContext(),
    )
    assert len(sp_mgmt.changes) == 1
    assert sp_mgmt.changes[0].risks[0].code == "MGMT_INTERFACE"
    assert sp_mgmt.changes[0].risks[0].severity == RiskSeverity.CRITICAL

    # Validation catches invalid IP, netmask, security-level without nameif, vlan on physical
    issues = plugin.validate(
        [
            {
                "name": "GigabitEthernet0/3",
                "security_level": 50,
                "ip_address": "999.0.0.1",
                "netmask": "not-a-mask",
                "vlan": 100,
            }
        ],
        ValidationContext(),
    )
    assert len(issues) >= 4


def test_access_list_ordered_unordered_and_access_group():
    reg = default_registry()
    acl_plugin = reg.get("cisco_asa", "access-list")
    ag_plugin = reg.get("cisco_asa", "access-group")

    live_acls_all = parse_access_lists(ASA_920_TIER2_FIXTURE)
    assert len(live_acls_all["OUTSIDE_IN"]) == 3
    live_acls = {"OUTSIDE_IN": live_acls_all["OUTSIDE_IN"]}
    live_ags = parse_access_groups(ASA_920_TIER2_FIXTURE)
    assert live_ags == [
        {"access_list": "OUTSIDE_IN", "direction": "in", "interface": "outside", "global": False}
    ]

    # Exact match -> 0 changes
    desired_exact = [
        {
            "name": "OUTSIDE_IN",
            "mode": "ordered",
            "entries": [
                {"type": "remark", "text": "Allow HTTPS to web servers"},
                {
                    "type": "extended",
                    "action": "permit",
                    "protocol": "tcp",
                    "source": "any",
                    "destination": "object WEB-01",
                    "destination_port": "eq https",
                },
                "extended deny ip any any log",
            ],
        }
    ]
    assert not acl_plugin.plan(desired_exact, live_acls, PlanContext()).has_changes

    # Insert new ACE at line 2 -> uses 'line 2', never 'clear configure access-list'
    desired_insert = [
        {
            "name": "OUTSIDE_IN",
            "mode": "ordered",
            "entries": [
                "remark Allow HTTPS to web servers",
                "extended permit tcp any object WEB-01 eq http",
                "extended permit tcp any object WEB-01 eq https",
                "extended deny ip any any log",
            ],
        }
    ]
    sp_ins = acl_plugin.plan(desired_insert, live_acls, PlanContext())
    assert len(sp_ins.changes) == 1
    assert sp_ins.changes[0].action == ChangeAction.UPDATE
    assert sp_ins.changes[0].commands == [
        "access-list OUTSIDE_IN line 2 extended permit tcp any object WEB-01 eq http"
    ]

    # Reorder existing ACEs -> ChangeAction.REORDER + HIGH ACL_REORDER risk, no clear configure
    desired_reorder = [
        {
            "name": "OUTSIDE_IN",
            "mode": "ordered",
            "entries": [
                "extended deny ip any any log",
                "remark Allow HTTPS to web servers",
                "extended permit tcp any object WEB-01 eq https",
            ],
        }
    ]
    sp_reord = acl_plugin.plan(desired_reorder, live_acls, PlanContext())
    assert len(sp_reord.changes) == 1
    assert sp_reord.changes[0].action == ChangeAction.REORDER
    assert sp_reord.changes[0].risks[0].code == "ACL_REORDER"
    assert not any("clear configure" in c for c in sp_reord.changes[0].commands)

    # Unordered mode ignores order
    live_unord = {
        "VPN_SPLIT": [
            "standard permit 10.10.0.0 255.255.0.0",
            "standard permit 10.20.0.0 255.255.0.0",
        ]
    }
    desired_unord = [
        {
            "name": "VPN_SPLIT",
            "mode": "unordered",
            "entries": [
                "standard permit 10.20.0.0 255.255.0.0",
                "standard permit 10.10.0.0 255.255.0.0",
            ],
        }
    ]
    assert not acl_plugin.plan(desired_unord, live_unord, PlanContext()).has_changes

    # Access-group replacement raises ACL_REPLACEMENT HIGH risk
    sp_ag = ag_plugin.plan(
        [{"access_list": "OUTSIDE_IN_V2", "direction": "in", "interface": "outside"}],
        live_ags,
        PlanContext(),
    )
    assert len(sp_ag.changes) == 1
    assert sp_ag.changes[0].risks[0].code == "ACL_REPLACEMENT"


def test_nat_plugin_manual_ordering_and_object_nat():
    reg = default_registry()
    nat_plugin = reg.get("cisco_asa", "nat")

    live = parse_nat(ASA_920_TIER2_FIXTURE)
    assert len(live["before_auto"]) == 1
    assert len(live["after_auto"]) == 1
    assert live["object_nat"]["WEB-01"] == "nat (inside,outside) static 198.51.100.10"

    # Idempotent no-op
    desired_same = {
        "before_auto": [
            "nat (inside,outside) source static OBJ_A OBJ_A destination static OBJ_B OBJ_B"
        ],
        "after_auto": ["nat (inside,outside) after-auto source dynamic any interface"],
        "object_nat": [{"object": "WEB-01", "rule": "nat (inside,outside) static 198.51.100.10"}],
    }
    assert not nat_plugin.plan(desired_same, live, PlanContext()).has_changes

    # Reorder before_auto rules -> NAT_REORDER HIGH risk
    live_two = parse_nat(
        "nat (inside,outside) source static OBJ_A OBJ_A\n"
        "nat (inside,outside) source static OBJ_B OBJ_B\n"
    )
    sp_reord = nat_plugin.plan(
        {
            "before_auto": [
                "nat (inside,outside) source static OBJ_B OBJ_B",
                "nat (inside,outside) source static OBJ_A OBJ_A",
            ]
        },
        live_two,
        PlanContext(),
    )
    assert len(sp_reord.changes) == 1
    assert sp_reord.changes[0].action == ChangeAction.REORDER
    assert sp_reord.changes[0].risks[0].code == "NAT_REORDER"
    assert sp_reord.changes[0].risks[0].severity == RiskSeverity.HIGH


def test_group_policy_and_tunnel_group_and_psk_masking():
    reg = default_registry()
    gp_plugin = reg.get("cisco_asa", "group-policy")
    tg_plugin = reg.get("cisco_asa", "tunnel-group")

    live_gp = parse_group_policies(ASA_920_TIER2_FIXTURE)
    assert "GP_CORP_VPN" in live_gp

    # Exact match for GP_CORP_VPN
    desired_gp = [
        {
            "name": "GP_CORP_VPN",
            "type": "internal",
            "dns_servers": ["10.10.1.53", "10.10.1.54"],
            "vpn_tunnel_protocol": "ssl-client",
            "split_tunnel_policy": "tunnelspecified",
            "split_tunnel_network_list": "VPN_SPLIT",
            "default_domain": "corp.example.com",
            "address_pools": ["VPN-POOL-1"],
            "vpn_idle_timeout": 30,
            "webvpn": ["anyconnect profiles value CORP_PROFILE type user"],
        }
    ]
    assert not gp_plugin.plan(desired_gp, live_gp, PlanContext()).has_changes

    # Built-in DfltGrpPolicy protected from deletion
    gp_issues = gp_plugin.validate(
        [{"name": "DfltGrpPolicy", "state": "absent"}], ValidationContext()
    )
    assert any("DfltGrpPolicy" in i.message for i in gp_issues)

    # Tunnel-group: ASA '*****' PSK matches desired secret without false drift
    live_tg = parse_tunnel_groups(ASA_920_TIER2_FIXTURE)
    desired_tg_existing = {
        "prune_unmanaged": False,
        "groups": [
            {
                "name": "203.0.113.10",
                "type": "ipsec-l2l",
                "ikev2_remote_psk": "SuperSecretPsk123",
                "ikev2_local_psk": "SuperSecretPsk123",
            }
        ],
    }
    assert not tg_plugin.plan(desired_tg_existing, live_tg, PlanContext()).has_changes

    # Adding new L2L tunnel masks PSK in plan commands, but sends real PSK on apply
    sp_new = tg_plugin.plan(
        {
            "prune_unmanaged": False,
            "groups": [
                {
                    "name": "203.0.113.20",
                    "type": "ipsec-l2l",
                    "ikev2_remote_psk": "NewSecretPsk999",
                }
            ],
        },
        live_tg,
        PlanContext(),
    )
    assert len(sp_new.changes) == 1
    assert "NewSecretPsk999" not in " ".join(sp_new.commands())
    assert "********" in " ".join(sp_new.commands())

    session = MockSession()
    res = tg_plugin.apply(sp_new, session)
    assert res.success
    assert any("NewSecretPsk999" in c for c in session.config_commands)


def test_dap_scp_roundtrip_and_xml_validation():
    reg = default_registry()
    dap_plugin = reg.get("cisco_asa", "dap")

    # Invalid XML rejected offline
    issues = dap_plugin.validate({"dap_xml_content": "<dap><unclosed>"}, ValidationContext())
    assert issues

    valid_xml = "<dapRecordList><dapRecord><name>DAP_CORP</name></dapRecord></dapRecordList>"
    session = MockSession(running_config=ASA_920_TIER2_FIXTURE)
    live = dap_plugin.fetch(session)
    assert "DAP_CORP" in live["records"]

    desired = {
        "dap_xml_content": valid_xml,
        "records": [
            {
                "name": "DAP_CORP",
                "description": "Corporate laptops",
                "priority": 10,
                "action": "continue",
                "network_acls": ["OUTSIDE_IN"],
            }
        ],
    }
    sp = dap_plugin.plan(desired, live, PlanContext())
    # Only disk0:/dap.xml should need SCP upload; DAP_CORP CLI is already in sync
    assert len(sp.changes) == 1
    assert sp.changes[0].target == "disk0:/dap.xml"
    assert sp.changes[0].risks[0].code == "SCP_TRANSFER"

    res = dap_plugin.apply(sp, session)
    assert res.success
    assert len(session.transfers) == 1
    assert session.transfers[0]["dest"] == "dap.xml"
    assert session.transfers[0]["direction"] == "put"


def test_webvpn_crypto_pki_failover_and_boot_image(tmp_path: Path):
    reg = default_registry()

    # 1. WebVPN parse + SCP staging
    wv_plugin = reg.get("cisco_asa", "webvpn")
    wv_live = parse_webvpn(ASA_920_TIER2_FIXTURE)
    wv_live["disk_listing"] = "anyconnect-win-4.10.pkg"
    local_prof = tmp_path / "corp_profile.xml"
    local_prof.write_text("<AnyConnectProfile/>", encoding="utf-8")
    sp_wv = wv_plugin.plan(
        {
            "enable_interfaces": ["outside"],
            "anyconnect_enable": True,
            "tunnel_group_list_enable": True,
            "anyconnect_images": [{"path": "disk0:/anyconnect-win-4.10.pkg", "order": 1}],
            "anyconnect_profiles": [
                {
                    "name": "CORP_PROFILE",
                    "path": "disk0:/corp_profile.xml",
                    "local_path": str(local_prof),
                }
            ],
            "certificate_group_maps": [
                {"cert_map": "CERT_MAP_1", "priority": 10, "tunnel_group": "TG_CORP_VPN"}
            ],
        },
        wv_live,
        PlanContext(),
    )
    # Profile not in disk_listing -> triggers SCP upload
    assert len(sp_wv.changes) == 1
    assert sp_wv.changes[0].risks[0].code == "SCP_TRANSFER"
    sess = MockSession()
    assert wv_plugin.apply(sp_wv, sess).success
    assert sess.transfers[0]["dest"] == "corp_profile.xml"

    # 2. Crypto PKI
    pki_plugin = reg.get("cisco_asa", "crypto-pki")
    pki_live = parse_crypto_pki(ASA_920_TIER2_FIXTURE, ASA_920_TIER2_FIXTURE)
    assert "TP_CORP_CA" in pki_live["trustpoints"]
    assert pki_live["ssl_trustpoints"]["outside"] == "TP_CORP_CA"
    assert not pki_plugin.plan(
        {
            "trustpoints": [
                {
                    "name": "TP_CORP_CA",
                    "enrollment": "terminal",
                    "fqdn": "vpn.example.com",
                    "subject_name": "CN=vpn.example.com,O=Example Corp",
                    "keypair": "RSA_2048",
                    "crl_configure": True,
                }
            ],
            "ssl_trustpoints": [{"trustpoint": "TP_CORP_CA", "interface": "outside"}],
        },
        pki_live,
        PlanContext(),
    ).has_changes

    # 3. Failover: plan-only by default, CRITICAL risk
    fo_plugin = reg.get("cisco_asa", "failover")
    fo_live = parse_failover(ASA_920_TIER2_FIXTURE)
    assert fo_live["enabled"] is True
    assert fo_live["lan_unit"] == "primary"

    sp_fo = fo_plugin.plan(
        {"enabled": True, "lan_unit": "secondary", "key": "HaSecretKey"},
        fo_live,
        PlanContext(confirm_removals={"failover": {"failover"}}),
    )
    assert len(sp_fo.changes) == 1
    assert sp_fo.changes[0].risks[0].code == "FAILOVER_CHANGE"
    assert sp_fo.changes[0].risks[0].severity == RiskSeverity.CRITICAL
    # Refuses apply without allow_apply: true
    res_blocked = fo_plugin.apply(sp_fo, MockSession())
    assert not res_blocked.success
    assert "plan-only" in (res_blocked.error or "")

    # Allows apply when allow_apply: true (with failover confirmation)
    sp_fo_ok = fo_plugin.plan(
        {"enabled": True, "lan_unit": "secondary", "allow_apply": True},
        fo_live,
        PlanContext(confirm_removals={"failover": {"failover"}}),
    )
    res_ok = fo_plugin.apply(sp_fo_ok, MockSession())
    assert res_ok.success

    # 4. Boot-image: REQUIRES_RELOAD HIGH risk
    bi_plugin = reg.get("cisco_asa", "boot-image")
    bi_live = parse_boot_config(ASA_920_TIER2_FIXTURE)
    assert bi_live["boot_system"] == ["disk0:/asa9-20-4-54-smp-k8.bin"]
    sp_bi = bi_plugin.plan(
        {"boot_system": ["disk0:/asa9-20-5-1-smp-k8.bin"]},
        bi_live,
        PlanContext(),
    )
    assert len(sp_bi.changes) == 1
    assert sp_bi.changes[0].risks[0].code == "REQUIRES_RELOAD"
    assert sp_bi.changes[0].risks[0].severity == RiskSeverity.HIGH


def test_two_phase_reference_lock_delete_and_cli_e2e(tmp_path: Path):
    """Deleting referenced objects + ACL + access-group executes in safe reverse order."""
    root = tmp_path / "repo"
    write(root / "carve.yaml", {"platform": "cisco_asa"})
    write(
        root / "inventory.yaml",
        {
            "devices": {
                "asav-staging": {
                    "ip": "192.0.2.10",
                    "environment": "staging",
                    "platform": "cisco_asa",
                    "asa_version": "9.20(4)54",
                }
            }
        },
    )
    write(
        root / "config/devices/asav-staging.yaml",
        {
            "interface": [
                {
                    "name": "GigabitEthernet0/0",
                    "description": "Outside uplink",
                    "nameif": "outside",
                    "security_level": 0,
                    "ip_address": "198.51.100.2",
                    "netmask": "255.255.255.0",
                }
            ],
            "object-network": [],
            "access-list": [
                {"name": "OUTSIDE_IN", "state": "absent"},
            ],
            "access-group": [
                {
                    "access_list": "OUTSIDE_IN",
                    "direction": "in",
                    "interface": "outside",
                    "state": "absent",
                },
            ],
        },
    )

    live_cfg = """!
interface GigabitEthernet0/0
 description Outside uplink
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
!
object network WEB-01
 host 192.0.2.80
!
access-list OUTSIDE_IN extended permit tcp any object WEB-01 eq https
access-group OUTSIDE_IN in interface outside
!
"""
    session = MockSession(running_config=live_cfg)
    engine = Engine(root, session_factory=lambda _dev: session)

    report = engine.validate(host="asav-staging")
    assert report.valid, [i.message for i in report.issues]

    plan = engine.plan(host="asav-staging")[0]
    rev_sections = [s.section for s in plan.sections if s.phase == "reverse"]
    # Phase 2 must unbind access-group -> delete access-list -> delete object-network
    assert rev_sections == ["access-group", "access-list", "object-network"]

    # Also test CLI validate --json with Tier-2 sections
    runner = CliRunner()
    res = runner.invoke(
        app, ["validate", "--config-dir", str(root), "--host", "asav-staging", "--json"]
    )
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert payload["valid"] is True


def test_end_to_end_plan_apply_verify_idempotency(tmp_path: Path):
    """Full plan -> apply -> verify -> second plan (0 changes) across Tier-1 + Tier-2."""
    root = tmp_path / "e2e_repo"
    write(root / "carve.yaml", {"platform": "cisco_asa"})
    write(
        root / "inventory.yaml",
        {
            "devices": {
                "asav-staging": {
                    "ip": "192.0.2.10",
                    "environment": "staging",
                    "platform": "cisco_asa",
                    "asa_version": "9.20(4)54",
                }
            }
        },
    )
    write(
        root / "config/devices/asav-staging.yaml",
        {
            "interface": [
                {
                    "name": "GigabitEthernet0/0",
                    "description": "Outside uplink",
                    "nameif": "outside",
                    "security_level": 0,
                    "ip_address": "198.51.100.2",
                    "netmask": "255.255.255.0",
                }
            ],
            "object-network": [
                {"name": "WEB-01", "host": {"address": "192.0.2.80"}},
            ],
            "access-list": [
                {
                    "name": "OUTSIDE_IN",
                    "mode": "ordered",
                    "entries": [
                        "remark Allow HTTPS",
                        "extended permit tcp any object WEB-01 eq https",
                        "extended deny ip any any log",
                    ],
                }
            ],
            "access-group": [
                {"access_list": "OUTSIDE_IN", "direction": "in", "interface": "outside"},
            ],
            "nat": {
                "object_nat": [
                    {"object": "WEB-01", "rule": "nat (inside,outside) static 198.51.100.10"}
                ]
            },
        },
    )

    converged_cfg = """!
interface GigabitEthernet0/0
 description Outside uplink
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
!
object network WEB-01
 host 192.0.2.80
 nat (inside,outside) static 198.51.100.10
!
access-list OUTSIDE_IN remark Allow HTTPS
access-list OUTSIDE_IN extended permit tcp any object WEB-01 eq https
access-list OUTSIDE_IN extended deny ip any any log
access-group OUTSIDE_IN in interface outside
!
"""

    class ConvergingSession(MockSession):
        def send_config(self, commands: list[str], check: bool = True) -> str:
            out = super().send_config(commands, check=check)
            self.running_config = converged_cfg
            return out

    session = ConvergingSession(running_config="!\n")
    engine = Engine(root, session_factory=lambda _dev: session)

    plan1 = engine.plan(host="asav-staging")[0]
    fwd_sections = [s.section for s in plan1.sections if s.phase == "forward"]
    assert fwd_sections == ["interface", "object-network", "access-list", "access-group", "nat"]
    assert plan1.summary.add == 5

    device = engine._device("asav-staging")
    apply_res = engine.apply_plan(device, session, plan1)
    assert apply_res.success is True
    assert apply_res.verified is True
    assert apply_res.saved is True

    # Second plan against converged device must be completely idempotent (0 changes)
    plan2 = engine.plan(host="asav-staging")[0]
    assert plan2.is_empty
    assert plan2.summary.add == 0
    assert plan2.summary.update == 0
    assert plan2.summary.delete == 0
