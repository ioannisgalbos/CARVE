"""Unit tests for CARVE Phase 3: Cisco ASA site-to-site VPN & dynamic routing."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import yaml

from carve.core.engine import Engine, default_registry
from carve.core.models import REDACTED, ChangeAction, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins.crypto_ike import (
    CryptoIkev1Plugin,
    CryptoIkev2Plugin,
    parse_crypto_ikev1,
    parse_crypto_ikev2,
)
from carve.platforms.cisco_asa.plugins.crypto_ipsec import (
    CryptoIpsecPlugin,
    parse_crypto_ipsec,
)
from carve.platforms.cisco_asa.plugins.crypto_map import (
    CryptoMapPlugin,
    parse_crypto_maps,
)
from carve.platforms.cisco_asa.plugins.interface import InterfacePlugin, parse_interfaces
from carve.platforms.cisco_asa.plugins.router_bgp import RouterBgpPlugin, parse_router_bgp
from carve.platforms.cisco_asa.plugins.router_ospf import RouterOspfPlugin, parse_router_ospf
from carve.platforms.cisco_asa.plugins.tunnel_group import TunnelGroupPlugin, parse_tunnel_groups
from carve.transport.mock import MockSession


# ---------------------------------------------------------------------------
# JSON Schema validity
# ---------------------------------------------------------------------------
def test_phase3_plugins_export_valid_json_schemas():
    for plugin in (
        CryptoIkev1Plugin(),
        CryptoIkev2Plugin(),
        CryptoIpsecPlugin(),
        CryptoMapPlugin(),
        RouterOspfPlugin(),
        RouterBgpPlugin(),
        TunnelGroupPlugin(),
        InterfacePlugin(),
    ):
        jsonschema.Draft202012Validator.check_schema(plugin.schema())


# ---------------------------------------------------------------------------
# IKEv1 & IKEv2
# ---------------------------------------------------------------------------
def test_crypto_ikev1_plan_roundtrip_and_risk():
    plugin = CryptoIkev1Plugin()
    desired = {
        "enable_interfaces": ["outside"],
        "policies": [
            {
                "priority": 10,
                "authentication": "pre-share",
                "encryption": "aes-256",
                "hash": "sha",
                "group": 14,
                "lifetime": 86400,
            }
        ],
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, parse_crypto_ikev1(""), PlanContext())
    assert len(sp.changes) == 2
    assert "crypto ikev1 policy 10" in sp.commands()
    assert "crypto ikev1 enable outside" in sp.commands()

    live = parse_crypto_ikev1(
        "crypto ikev1 enable outside\n"
        "crypto ikev1 policy 10\n"
        " authentication pre-share\n"
        " encryption aes-256\n"
        " hash sha\n"
        " group 14\n"
        " lifetime 86400\n"
    )
    assert not plugin.plan(desired, live, PlanContext()).has_changes

    exported, secrets, _ = plugin.export_state(live)
    assert secrets == []
    assert exported == desired

    # Disabling interface raises HIGH risk
    sp_del = plugin.plan({"enable_interfaces": [], "policies": []}, live, PlanContext())
    assert any(
        r.severity == RiskSeverity.HIGH and r.code == "VPN_CHANGE"
        for c in sp_del.changes
        for r in c.risks
    )


def test_crypto_ikev2_plan_update_and_zero_drift():
    plugin = CryptoIkev2Plugin()
    desired = {
        "enable_interfaces": ["outside"],
        "policies": [
            {
                "priority": 10,
                "encryption": ["aes-256"],
                "integrity": ["sha256"],
                "group": [14],
                "prf": ["sha256"],
                "lifetime": 86400,
            }
        ],
    }
    assert plugin.validate(desired, ValidationContext()) == []
    live = parse_crypto_ikev2(
        "crypto ikev2 policy 10\n"
        " encryption aes-256\n"
        " integrity sha256\n"
        " group 14\n"
        " prf sha256\n"
        " lifetime seconds 86400\n"
        "crypto ikev2 enable outside\n"
    )
    assert not plugin.plan(desired, live, PlanContext()).has_changes

    # Update encryption: negates old before adding new
    updated = {
        **desired,
        "policies": [{**desired["policies"][0], "encryption": ["aes-192"]}],
    }
    sp_upd = plugin.plan(updated, live, PlanContext())
    cmds = sp_upd.commands()
    assert cmds.index(" no encryption aes-256") < cmds.index(" encryption aes-192")


# ---------------------------------------------------------------------------
# IPsec proposals & transform sets
# ---------------------------------------------------------------------------
def test_crypto_ipsec_plan_and_export():
    plugin = CryptoIpsecPlugin()
    desired = {
        "ikev1_transform_sets": [
            {
                "name": "TSET_AES256_SHA",
                "encryption": "esp-aes-256",
                "authentication": "esp-sha-hmac",
            }
        ],
        "ikev2_proposals": [
            {
                "name": "PROP_AES256_SHA256",
                "protocol_esp_encryption": ["aes-256"],
                "protocol_esp_integrity": ["sha-256"],
            }
        ],
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, parse_crypto_ipsec(""), PlanContext())
    assert len(sp.changes) == 2

    live = parse_crypto_ipsec(
        "crypto ipsec ikev1 transform-set TSET_AES256_SHA esp-aes-256 esp-sha-hmac\n"
        "crypto ipsec ikev2 ipsec-proposal PROP_AES256_SHA256\n"
        " protocol esp encryption aes-256\n"
        " protocol esp integrity sha-256\n"
    )
    assert not plugin.plan(desired, live, PlanContext()).has_changes
    exported, _, _ = plugin.export_state(live)
    assert exported == desired


# ---------------------------------------------------------------------------
# Crypto map ordering and HIGH risk on unbind
# ---------------------------------------------------------------------------
def test_crypto_map_ordering_and_unbind_risk():
    plugin = CryptoMapPlugin()
    desired = {
        "maps": [
            {
                "name": "S2S_MAP",
                "sequence": 20,
                "match_address": "ACL_S2S_B",
                "set_peer": ["198.51.100.2"],
                "ikev2_ipsec_proposal": ["PROP_AES256_SHA256"],
            },
            {
                "name": "S2S_MAP",
                "sequence": 10,
                "match_address": "ACL_S2S_A",
                "set_peer": ["198.51.100.1"],
                "ikev2_ipsec_proposal": ["PROP_AES256_SHA256"],
                "pfs": "group14",
                "lifetime_seconds": 28800,
                "lifetime_kilobytes": 4608000,
            },
        ],
        "interfaces": [{"map": "S2S_MAP", "interface": "outside"}],
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, parse_crypto_maps(""), PlanContext())
    cmds = sp.commands()
    # Seq 10 emitted before seq 20, and interface binding emitted last
    assert cmds.index("crypto map S2S_MAP 10 match address ACL_S2S_A") < cmds.index(
        "crypto map S2S_MAP 20 match address ACL_S2S_B"
    )
    assert cmds.index("crypto map S2S_MAP 20 match address ACL_S2S_B") < cmds.index(
        "crypto map S2S_MAP interface outside"
    )

    live = parse_crypto_maps("\n".join(cmds))
    assert not plugin.plan(desired, live, PlanContext()).has_changes

    # Removing interface binding raises HIGH risk VPN_CRYPTO_MAP_UNBIND
    sp_unbind = plugin.plan(
        {"maps": desired["maps"], "interfaces": []},
        live,
        PlanContext(),
    )
    assert len(sp_unbind.changes) == 1
    assert sp_unbind.changes[0].action == ChangeAction.DELETE
    assert sp_unbind.changes[0].risks[0].severity == RiskSeverity.HIGH
    assert sp_unbind.changes[0].risks[0].code == "VPN_CRYPTO_MAP_UNBIND"


# ---------------------------------------------------------------------------
# Tunnel-group site-to-site L2L PSK masking & zero drift
# ---------------------------------------------------------------------------
def test_tunnel_group_l2l_ikev1_and_ikev2_psk_masking():
    plugin = TunnelGroupPlugin()
    desired = [
        {
            "name": "198.51.100.1",
            "type": "ipsec-l2l",
            "ikev2_local_psk": "LocalPskSuperSecret!",
            "ikev2_remote_psk": "RemotePskSuperSecret!",
            "ikev1_psk": "Ikev1PskSuperSecret!",
        }
    ]
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, parse_tunnel_groups(""), PlanContext())
    plan_json = json.dumps(sp.model_dump(mode="json"))
    assert "LocalPskSuperSecret!" not in plan_json
    assert "RemotePskSuperSecret!" not in plan_json
    assert "Ikev1PskSuperSecret!" not in plan_json
    assert REDACTED in plan_json

    # Live ASA masks all three PSKs as ***** -> zero drift
    live = parse_tunnel_groups(
        "tunnel-group 198.51.100.1 type ipsec-l2l\n"
        "tunnel-group 198.51.100.1 ipsec-attributes\n"
        " ikev1 pre-shared-key *****\n"
        " ikev2 remote-authentication pre-shared-key *****\n"
        " ikev2 local-authentication pre-shared-key *****\n"
    )
    assert not plugin.plan(desired, live, PlanContext()).has_changes

    exported, secrets, _ = plugin.export_state(live, host="fw-01")
    assert len(secrets) == 3
    assert exported is not None
    assert exported[0]["type"] == "ipsec-l2l"
    assert "ikev1_psk" in exported[0]
    assert "ikev2_local_psk" in exported[0]
    assert "ikev2_remote_psk" in exported[0]


# ---------------------------------------------------------------------------
# OSPF & Interface OSPF attributes
# ---------------------------------------------------------------------------
def test_router_ospf_single_and_risk_flags():
    plugin = RouterOspfPlugin()
    desired = {
        "process_id": 1,
        "router_id": "192.0.2.1",
        "networks": [{"prefix": "192.0.2.0", "netmask": "255.255.255.0", "area": 0}],
        "redistribute": [{"protocol": "static", "subnets": True, "route_map": "RM_OSPF_OUT"}],
        "default_information_originate": True,
        "log_adj_changes": True,
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, parse_router_ospf(""), PlanContext())
    assert len(sp.changes) == 1

    live = parse_router_ospf(
        "router ospf 1\n"
        " router-id 192.0.2.1\n"
        " network 192.0.2.0 255.255.255.0 area 0\n"
        " redistribute static subnets route-map RM_OSPF_OUT\n"
        " default-information originate\n"
        " log-adj-changes\n"
    )
    assert not plugin.plan(desired, live, PlanContext()).has_changes

    # Deleting process flags HIGH risk ROUTING
    sp_del = plugin.plan({"process_id": 1, "state": "absent"}, live, PlanContext())
    assert sp_del.changes[0].risks[0].severity == RiskSeverity.HIGH
    assert sp_del.changes[0].risks[0].code == "ROUTING"


def test_interface_ospf_attributes_roundtrip():
    plugin = InterfacePlugin()
    live = parse_interfaces(
        "interface GigabitEthernet0/1\n"
        " nameif inside\n"
        " security-level 100\n"
        " ip address 192.0.2.1 255.255.255.0\n"
        " ospf cost 10\n"
        " ospf network point-to-point non-broadcast\n"
        " ospf hello-interval 5\n"
        " ospf dead-interval 20\n"
    )
    desired = [
        {
            "name": "GigabitEthernet0/1",
            "nameif": "inside",
            "security_level": 100,
            "ip_address": "192.0.2.1",
            "netmask": "255.255.255.0",
            "ospf_cost": 10,
            "ospf_network": "point-to-point non-broadcast",
            "ospf_hello_interval": 5,
            "ospf_dead_interval": 20,
        }
    ]
    assert not plugin.plan(desired, live, PlanContext()).has_changes
    exported, _, _ = plugin.export_state(live)
    assert exported is not None
    assert exported[0]["ospf_cost"] == 10
    assert exported[0]["ospf_network"] == "point-to-point non-broadcast"


# ---------------------------------------------------------------------------
# BGP with nested address-family, neighbor ordering, and masked password
# ---------------------------------------------------------------------------
def test_router_bgp_plan_masking_and_risk():
    plugin = RouterBgpPlugin()
    desired = {
        "asn": 65001,
        "router_id": "192.0.2.1",
        "log_neighbor_changes": True,
        "ipv4_unicast": {
            "neighbors": [
                {
                    "address": "198.51.100.1",
                    "remote_as": 65002,
                    "description": "Branch-Peer",
                    "activate": True,
                    "password": "BgpMd5SecretValue!",
                    "route_map_in": "RM_BGP_IN",
                    "route_map_out": "RM_BGP_OUT",
                }
            ],
            "networks": [{"prefix": "192.0.2.0", "mask": "255.255.255.0"}],
        },
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, None, PlanContext())
    cmds = sp.commands()
    assert cmds.index("  neighbor 198.51.100.1 remote-as 65002") < cmds.index(
        "  neighbor 198.51.100.1 activate"
    )
    assert "BgpMd5SecretValue!" not in "\n".join(cmds)
    assert f"  neighbor 198.51.100.1 password {REDACTED}" in cmds

    live = parse_router_bgp(
        "router bgp 65001\n"
        " bgp log-neighbor-changes\n"
        " bgp router-id 192.0.2.1\n"
        " address-family ipv4 unicast\n"
        "  neighbor 198.51.100.1 remote-as 65002\n"
        "  neighbor 198.51.100.1 description Branch-Peer\n"
        "  neighbor 198.51.100.1 password *****\n"
        "  neighbor 198.51.100.1 activate\n"
        "  neighbor 198.51.100.1 route-map RM_BGP_IN in\n"
        "  neighbor 198.51.100.1 route-map RM_BGP_OUT out\n"
        "  network 192.0.2.0 mask 255.255.255.0\n"
        "  no auto-summary\n"
        "  no synchronization\n"
        " exit-address-family\n"
    )
    assert not plugin.plan(desired, live, PlanContext()).has_changes

    # Removing neighbor raises HIGH risk ROUTING
    sp_rm = plugin.plan(
        {
            "asn": 65001,
            "router_id": "192.0.2.1",
            "log_neighbor_changes": True,
            "ipv4_unicast": {"neighbors": [], "networks": desired["ipv4_unicast"]["networks"]},
        },
        live,
        PlanContext(),
    )
    assert sp_rm.changes[0].risks[0].severity == RiskSeverity.HIGH
    assert sp_rm.changes[0].risks[0].code == "ROUTING"


# ---------------------------------------------------------------------------
# Raw ownership rules reject all 8 Phase 3 sections
# ---------------------------------------------------------------------------
def test_raw_rejects_all_phase3_owned_lines():
    reg = default_registry()
    raw = reg.get("cisco_asa", "raw")
    desired = {
        "lines": [
            "crypto ikev1 enable outside",
            "crypto ikev2 enable outside",
            "crypto ipsec ikev1 transform-set TS esp-aes-256 esp-sha-hmac",
            "crypto map S2S_MAP interface outside",
            "prefix-list PL_BRANCH seq 10 permit 198.51.100.0/24",
        ],
        "blocks": [
            {"parent": "crypto ikev2 policy 10", "children": ["encryption aes-256"]},
            {"parent": "route-map RM_IN permit 10", "children": ["set metric 100"]},
            {"parent": "router ospf 1", "children": ["router-id 192.0.2.1"]},
            {"parent": "router bgp 65001", "children": ["bgp router-id 192.0.2.1"]},
        ],
    }
    issues = raw.validate(desired, ValidationContext())
    msgs = [i.message for i in issues]
    for expected in (
        "'crypto-ikev1'",
        "'crypto-ikev2'",
        "'crypto-ipsec'",
        "'crypto-map'",
        "'prefix-list'",
        "'route-map'",
        "'router-ospf'",
        "'router-bgp'",
    ):
        assert any(expected in m for m in msgs), (
            f"Expected ownership error for {expected}, got {msgs}"
        )


# ---------------------------------------------------------------------------
# End-to-end Engine validate + plan for S2S VPN + OSPF + BGP
# ---------------------------------------------------------------------------
def test_engine_e2e_phase3_s2s_vpn_and_routing(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SSH_PW", "LabPass123!")
    monkeypatch.setenv("CARVE_S2S_PSK", "SiteToSiteSecret99!")

    root = tmp_path / "cfg"
    (root / "devices").mkdir(parents=True)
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
                            "password": "{{ secret:CARVE_SSH_PW }}",
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (root / "devices" / "fw-01.yaml").write_text(
        yaml.safe_dump(
            {
                "crypto-ikev2": {
                    "enable_interfaces": ["outside"],
                    "policies": [
                        {
                            "priority": 10,
                            "encryption": ["aes-256"],
                            "integrity": ["sha256"],
                            "group": [14],
                            "prf": ["sha256"],
                        }
                    ],
                },
                "crypto-ipsec": {
                    "ikev2_proposals": [
                        {
                            "name": "PROP_AES256_SHA256",
                            "protocol_esp_encryption": ["aes-256"],
                            "protocol_esp_integrity": ["sha-256"],
                        }
                    ]
                },
                "tunnel-group": [
                    {
                        "name": "198.51.100.1",
                        "type": "ipsec-l2l",
                        "ikev2_local_psk": "{{ secret:CARVE_S2S_PSK }}",
                        "ikev2_remote_psk": "{{ secret:CARVE_S2S_PSK }}",
                    }
                ],
                "access-list": [
                    {
                        "name": "ACL_S2S_BRANCH",
                        "mode": "ordered",
                        "entries": [
                            "extended permit ip 192.0.2.0 255.255.255.0 198.51.100.0 255.255.255.0"
                        ],
                    }
                ],
                "crypto-map": {
                    "maps": [
                        {
                            "name": "S2S_MAP",
                            "sequence": 10,
                            "match_address": "ACL_S2S_BRANCH",
                            "set_peer": ["198.51.100.1"],
                            "ikev2_ipsec_proposal": ["PROP_AES256_SHA256"],
                        }
                    ],
                    "interfaces": [{"map": "S2S_MAP", "interface": "outside"}],
                },
                "prefix-list": [
                    {
                        "name": "PL_BRANCH",
                        "sequence": 10,
                        "action": "permit",
                        "prefix": "198.51.100.0/24",
                    }
                ],
                "route-map": [
                    {
                        "name": "RM_OSPF_IN",
                        "action": "permit",
                        "sequence": 10,
                        "match_ip_address_prefix_list": ["PL_BRANCH"],
                    }
                ],
                "router-ospf": {
                    "process_id": 1,
                    "router_id": "192.0.2.1",
                    "networks": [{"prefix": "192.0.2.0", "netmask": "255.255.255.0", "area": 0}],
                },
            }
        ),
        encoding="utf-8",
    )

    session = MockSession(host="fw-01", running_config="")
    engine = Engine(root, session_factory=lambda _dev: session)
    report = engine.validate(host="fw-01")
    assert report.valid, [i.message for i in report.issues]

    plans = engine.plan(host="fw-01")
    assert len(plans) == 1
    plan = plans[0]
    order = [s.section for s in plan.sections if s.has_changes]
    # Verify DAG dependency ordering:
    # crypto-ipsec & crypto-ikev2 & tunnel-group before crypto-map
    assert order.index("crypto-ipsec") < order.index("crypto-map")
    assert order.index("crypto-ikev2") < order.index("crypto-map")
    assert order.index("tunnel-group") < order.index("crypto-map")
    # prefix-list before route-map before router-ospf
    assert order.index("prefix-list") < order.index("route-map")
    assert order.index("route-map") < order.index("router-ospf")
    # Secret redacted everywhere in plan
    assert "SiteToSiteSecret99!" not in json.dumps(plan.model_dump(mode="json"))


# ---------------------------------------------------------------------------
# ASA 9.20 interface OSPF quirks found during live testing
# ---------------------------------------------------------------------------
def _iface_live(extra: str) -> dict:
    return parse_interfaces(
        "interface GigabitEthernet0/1\n"
        " nameif inside\n"
        " security-level 100\n"
        " ip address 192.0.2.1 255.255.255.0\n" + extra
    )


_IFACE_BASE = {
    "name": "GigabitEthernet0/1",
    "nameif": "inside",
    "security_level": 100,
    "ip_address": "192.0.2.1",
    "netmask": "255.255.255.0",
}


def test_interface_ospf_default_timers_hidden_by_asa_do_not_drift():
    plugin = InterfacePlugin()
    # ASA omits 'ospf hello-interval 10' (default) and 'ospf dead-interval' == 4 x hello.
    live = _iface_live(" ospf hello-interval 5\n")
    desired = [{**_IFACE_BASE, "ospf_hello_interval": 5, "ospf_dead_interval": 20}]
    assert not plugin.plan(desired, live, PlanContext()).has_changes

    live2 = _iface_live("")
    desired2 = [{**_IFACE_BASE, "ospf_hello_interval": 10, "ospf_dead_interval": 40}]
    assert not plugin.plan(desired2, live2, PlanContext()).has_changes

    # A non-default dead interval is still detected as drift.
    drift = plugin.plan([{**_IFACE_BASE, "ospf_dead_interval": 30}], live, PlanContext())
    assert " ospf dead-interval 30" in drift.commands()


def test_interface_ospf_negation_includes_required_values():
    plugin = InterfacePlugin()
    live = _iface_live(" ospf dead-interval 45\n ospf network point-to-point non-broadcast\n")
    desired = [{**_IFACE_BASE, "ospf_dead_interval": None, "ospf_network": None}]
    cmds = plugin.plan(desired, live, PlanContext()).commands()
    assert " no ospf dead-interval 45" in cmds
    assert " no ospf network point-to-point non-broadcast" in cmds


def test_interface_ospf_network_schema_requires_full_asa_keyword():
    schema = InterfacePlugin().schema()
    enum = schema["oneOf"][0]["items"]["properties"]["ospf_network"]["enum"]
    assert "point-to-point non-broadcast" in enum
    assert "point-to-point" not in enum


def test_router_ospf_rejects_passive_interface_unsupported_on_asa():
    plugin = RouterOspfPlugin()
    schema = plugin.schema()
    single, multiple = schema["oneOf"]
    for obj in (single, multiple["items"]):
        assert "passive_interfaces" not in obj["properties"]
        assert "passive_interface_default" not in obj["properties"]
        assert obj["additionalProperties"] is False

    validator = jsonschema.Draft202012Validator(schema)
    assert validator.is_valid({"process_id": 1})
    assert validator.is_valid([{"process_id": 1}])
    for key, value in (
        ("passive_interfaces", ["outside"]),
        ("passive_interfaces", []),
        ("passive_interface_default", True),
        ("passive_interface_default", False),
    ):
        process = {"process_id": 1, key: value}
        for desired in (process, [process]):
            assert not validator.is_valid(desired)
            issues = plugin.validate(desired, ValidationContext())
            assert any(
                i.severity == "error" and "passive-interface" in i.message and key in i.message
                for i in issues
            )


def test_router_ospf_passive_interface_engine_validation_error(tmp_path: Path):
    devices = tmp_path / "config" / "devices"
    devices.mkdir(parents=True)
    data = {
        "metadata": {"hostname": "fw-01", "ip": "192.0.2.10", "platform": "cisco_asa",
                     "username": "admin", "password": "documentation-test-value"},
        "router-ospf": {"process_id": 1, "passive_interfaces": ["outside"]},
    }
    (devices / "fw-01.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    report = Engine(tmp_path).validate(host="fw-01")
    assert not report.valid
    assert any(
        i.section == "router-ospf"
        and "Cisco ASA does not support 'passive-interface'" in i.message
        for i in report.issues
    )


def test_router_bgp_password_with_encryption_type_prefix_is_not_drift():
    plugin = RouterBgpPlugin()
    live = parse_router_bgp(
        "router bgp 65001\n"
        " address-family ipv4 unicast\n"
        "  neighbor 198.51.100.9 remote-as 65002\n"
        "  neighbor 198.51.100.9 password 0 *****\n"
        "  neighbor 198.51.100.9 activate\n"
        " exit-address-family\n"
    )
    nbr = live["ipv4_unicast"]["neighbors"]["198.51.100.9"]
    assert nbr["password"] == "*****"
    desired = {
        "asn": 65001,
        "ipv4_unicast": {
            "neighbors": [
                {"address": "198.51.100.9", "remote_as": 65002, "password": "SomeBgpSecret"}
            ]
        },
    }
    assert not plugin.plan(desired, live, PlanContext()).has_changes


def test_prefix_list_le_32_omitted_by_asa_is_not_drift():
    from carve.generic.engine import SpecDrivenPlugin
    from carve.platforms.cisco_asa import load_builtin_specs

    spec = next(s for s in load_builtin_specs() if s.section == "prefix-list")
    plugin = SpecDrivenPlugin(spec)
    session = MockSession(
        responses={
            "show running-config prefix-list": (
                "prefix-list PL_P3_BRANCH seq 20 deny 198.51.100.0/24 ge 25\n"
            )
        }
    )
    current = plugin.fetch(session)
    desired = [
        {
            "name": "PL_P3_BRANCH",
            "sequence": 20,
            "action": "deny",
            "prefix": "198.51.100.0/24",
            "ge": 25,
            "le": 32,
        }
    ]
    assert not plugin.plan(desired, current, PlanContext()).has_changes


def test_crypto_map_fetch_reads_pfs_group_from_running_config_all():
    plugin = CryptoMapPlugin()
    seen: list[str] = []

    class _S(MockSession):
        def send_command(self, command, *a, **kw):
            seen.append(command)
            if command == "show running-config all crypto map":
                return (
                    "crypto map P3_S2S_MAP 10 match address ACL_P3_S2S\n"
                    "crypto map P3_S2S_MAP 10 set pfs group14\n"
                    "crypto map P3_S2S_MAP 10 set connection-type bidirectional\n"
                    "crypto map P3_S2S_MAP 10 set peer 198.51.100.1\n"
                    "crypto map P3_S2S_MAP 10 set ikev2 ipsec-proposal PROP_P3_AES256\n"
                    "crypto map P3_S2S_MAP interface outside\n"
                )
            # Plain 'show running-config' hides the PFS group on ASA 9.20.
            return (
                "crypto map P3_S2S_MAP 10 match address ACL_P3_S2S\n"
                "crypto map P3_S2S_MAP 10 set pfs\n"
                "crypto map P3_S2S_MAP 10 set peer 198.51.100.1\n"
                "crypto map P3_S2S_MAP 10 set ikev2 ipsec-proposal PROP_P3_AES256\n"
                "crypto map P3_S2S_MAP interface outside\n"
            )

    current = plugin.fetch(_S())
    assert seen == ["show running-config all crypto map"]
    desired = {
        "maps": [
            {
                "name": "P3_S2S_MAP",
                "sequence": 10,
                "match_address": "ACL_P3_S2S",
                "set_peer": ["198.51.100.1"],
                "ikev2_ipsec_proposal": ["PROP_P3_AES256"],
                "pfs": "group14",
            }
        ],
        "interfaces": [{"map": "P3_S2S_MAP", "interface": "outside"}],
    }
    assert not plugin.plan(desired, current, PlanContext()).has_changes


def test_prefix_list_negation_omits_default_le_32():
    from carve.generic.engine import SpecDrivenPlugin
    from carve.platforms.cisco_asa import load_builtin_specs

    spec = next(s for s in load_builtin_specs() if s.section == "prefix-list")
    plugin = SpecDrivenPlugin(spec)
    session = MockSession(
        responses={
            "show running-config prefix-list": (
                "prefix-list PL_P3_BRANCH seq 10 permit 192.0.2.0/24\n"
                "prefix-list PL_P3_BRANCH seq 20 deny 198.51.100.0/24 ge 25\n"
            )
        }
    )
    cmds = plugin.plan([], plugin.fetch(session), PlanContext()).commands()
    assert "no prefix-list PL_P3_BRANCH seq 10 permit 192.0.2.0/24" in cmds
    assert "no prefix-list PL_P3_BRANCH seq 20 deny 198.51.100.0/24 ge 25" in cmds
    assert not any("le 32" in c for c in cmds)


def test_ikev1_transform_set_negation_includes_algorithms():
    plugin = CryptoIpsecPlugin()
    live = parse_crypto_ipsec("crypto ipsec ikev1 transform-set TSET_P3 esp-aes-256 esp-sha-hmac\n")
    sp = plugin.plan({"ikev1_transform_sets": []}, live, PlanContext())
    assert sp.commands() == ["no crypto ipsec ikev1 transform-set TSET_P3 esp-aes-256 esp-sha-hmac"]
    changed = plugin.plan(
        {
            "ikev1_transform_sets": [
                {"name": "TSET_P3", "encryption": "esp-aes", "authentication": "esp-sha-hmac"}
            ]
        },
        live,
        PlanContext(),
    )
    assert changed.commands()[0] == (
        "no crypto ipsec ikev1 transform-set TSET_P3 esp-aes-256 esp-sha-hmac"
    )
