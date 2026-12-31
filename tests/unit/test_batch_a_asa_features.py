"""Unit tests for Batch A Cisco ASA features:
- Static IPv6 routes (ipv6-route)
- EIGRP (router-eigrp + per-interface EIGRP)
- Policy-based routing (route-map + interface policy_route_map)
- VTI tunnels (crypto-ipsec profiles + interface Tunnel)
- QoS (priority-queue, class-map DSCP/precedence, policy-map Tier-2 police/priority/shape)
- Multicast routing (multicast-routing global + per-interface PIM/IGMP)
- BFD (bfd templates/maps + per-interface BFD + BGP fall-over bfd)
- Tier-0 raw ownership guards for all new sections
"""

from __future__ import annotations

from carve.core.models import REDACTED, ChangeAction, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.generic.parser import parse_running_config
from carve.platforms.cisco_asa.plugins.bfd import BfdPlugin, parse_bfd
from carve.platforms.cisco_asa.plugins.crypto_ipsec import CryptoIpsecPlugin, parse_crypto_ipsec
from carve.platforms.cisco_asa.plugins.interface import InterfacePlugin, parse_interfaces
from carve.platforms.cisco_asa.plugins.multicast_routing import (
    MulticastRoutingPlugin,
    parse_multicast_routing,
)
from carve.platforms.cisco_asa.plugins.policy_map import PolicyMapPlugin, parse_policy_map
from carve.platforms.cisco_asa.plugins.router_bgp import RouterBgpPlugin, parse_router_bgp
from carve.platforms.cisco_asa.plugins.router_eigrp import RouterEigrpPlugin, parse_router_eigrp


def test_ipv6_route_spec_plan_and_high_risk_delete():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "ipv6-route")
    live = parse_running_config(plugin.spec,
        "ipv6 route outside 2001:db8:1::/48 2001:db8::1 10\n"
        "ipv6 route Null0 2001:db8:ffff::/48\n"
    )
    desired = [
        {
            "interface": "outside",
            "prefix": "2001:db8:1::/48",
            "next_hop": "2001:db8::1",
            "distance": 10,
        },
        {
            "interface": "outside",
            "prefix": "2001:db8:2::/48",
            "next_hop": "2001:db8::2",
        },
    ]
    sp = plugin.plan(desired, live, PlanContext())
    cmds = sp.commands()
    assert "ipv6 route outside 2001:db8:2::/48 2001:db8::2" in cmds
    assert "no ipv6 route Null0 2001:db8:ffff::/48" in cmds
    del_ch = [c for c in sp.changes if c.action == ChangeAction.DELETE]
    assert del_ch and any(r.severity == RiskSeverity.HIGH for r in del_ch[0].risks)


def test_router_eigrp_parse_plan_passive_and_high_risk():
    plugin = RouterEigrpPlugin()
    desired = {
        "as_number": 100,
        "router_id": "192.0.2.1",
        "networks": [{"address": "192.0.2.0", "mask": "255.255.255.0"}],
        "passive_interface_default": True,
        "no_passive_interfaces": ["inside"],
        "redistribute": [{"protocol": "static", "route_map": "RM_STATIC"}],
    }
    assert plugin.validate(desired, ValidationContext()) == []
    sp_add = plugin.plan(desired, {}, PlanContext())
    cmds = sp_add.commands()
    assert "router eigrp 100" in cmds
    assert " eigrp router-id 192.0.2.1" in cmds
    assert " network 192.0.2.0 255.255.255.0" in cmds
    assert " passive-interface default" in cmds
    assert " no passive-interface inside" in cmds
    assert " redistribute static route-map RM_STATIC" in cmds

    live = parse_router_eigrp(
        "router eigrp 100\n"
        " no auto-summary\n"
        " eigrp router-id 192.0.2.1\n"
        " network 192.0.2.0 255.255.255.0\n"
        " passive-interface default\n"
        " no passive-interface inside\n"
        " redistribute static route-map RM_STATIC\n"
    )
    assert plugin.plan(desired, live, PlanContext()).changes == []

    sp_del = plugin.plan({"as_number": 100, "state": "absent"}, live, PlanContext())
    assert sp_del.commands() == ["no router eigrp 100"]
    assert any(r.severity == RiskSeverity.HIGH for r in sp_del.changes[0].risks)


def test_interface_eigrp_and_secret_masking():
    plugin = InterfacePlugin()
    desired = [
        {
            "name": "GigabitEthernet0/1",
            "nameif": "inside",
            "security_level": 100,
            "ip_address": "192.0.2.1",
            "netmask": "255.255.255.0",
            "eigrp_hello_interval": {"as_number": 100, "seconds": 5},
            "eigrp_hold_time": {"as_number": 100, "seconds": 15},
            "eigrp_split_horizon": {"as_number": 100, "enabled": False},
            "eigrp_summary_addresses": [
                {"as_number": 100, "address": "192.0.2.0", "mask": "255.255.255.0"}
            ],
            "eigrp_auth_mode": {"as_number": 100, "mode": "md5"},
            "eigrp_auth_key": {"as_number": 100, "key": "SuperSecretKey", "key_id": 1},
        }
    ]
    assert plugin.validate(desired, ValidationContext()) == []
    sp = plugin.plan(desired, {}, PlanContext())
    cmds = sp.commands()
    assert f" authentication key eigrp 100 {REDACTED} key-id 1" in cmds
    assert "SuperSecretKey" not in "\n".join(cmds)

    live = parse_interfaces(
        "interface GigabitEthernet0/1\n"
        " nameif inside\n"
        " security-level 100\n"
        " ip address 192.0.2.1 255.255.255.0\n"
        " hello-interval eigrp 100 5\n"
        " hold-time eigrp 100 15\n"
        " no split-horizon eigrp 100\n"
        " summary-address eigrp 100 192.0.2.0 255.255.255.0\n"
        " authentication mode eigrp 100 md5\n"
        " authentication key eigrp 100 ***** key-id 1\n"
    )
    assert plugin.plan(desired, live, PlanContext()).changes == []
    exported, secrets, _ = plugin.export_state(live)
    assert exported is not None
    assert secrets and secrets[0].env_var == "CARVE_SECRET_EIGRP_GIGABITETHERNET0_1_AUTH_KEY"


def test_pbr_interface_high_risk_removal():
    plugin = InterfacePlugin()
    live = parse_interfaces(
        "interface GigabitEthernet0/1\n"
        " nameif inside\n"
        " security-level 100\n"
        " ip address 192.0.2.1 255.255.255.0\n"
        " policy-route route-map RM_PBR\n"
    )
    desired_keep = [
        {
            "name": "GigabitEthernet0/1",
            "nameif": "inside",
            "security_level": 100,
            "ip_address": "192.0.2.1",
            "netmask": "255.255.255.0",
            "policy_route_map": "RM_PBR",
        }
    ]
    assert plugin.plan(desired_keep, live, PlanContext()).changes == []

    desired_remove = [
        {
            "name": "GigabitEthernet0/1",
            "nameif": "inside",
            "security_level": 100,
            "ip_address": "192.0.2.1",
            "netmask": "255.255.255.0",
        }
    ]
    sp = plugin.plan(desired_remove, live, PlanContext())
    assert " no policy-route route-map RM_PBR" in sp.commands()
    assert any(r.severity == RiskSeverity.HIGH for r in sp.changes[0].risks)


def test_vti_tunnel_and_ipsec_profile_with_high_risks():
    ipsec_plugin = CryptoIpsecPlugin()
    desired_ipsec = {
        "ikev2_proposals": [
            {
                "name": "PROP_VTI",
                "protocol_esp_encryption": ["aes-256"],
                "protocol_esp_integrity": ["sha-256"],
            }
        ],
        "profiles": [
            {
                "name": "PROF_VTI",
                "ikev2_ipsec_proposal": ["PROP_VTI"],
                "pfs": "group14",
                "lifetime_seconds": 28800,
            }
        ],
    }
    sp_ipsec = ipsec_plugin.plan(desired_ipsec, {}, PlanContext())
    assert "crypto ipsec profile PROF_VTI" in sp_ipsec.commands()
    assert " set ikev2 ipsec-proposal PROP_VTI" in sp_ipsec.commands()

    live_ipsec = parse_crypto_ipsec(
        "crypto ipsec ikev2 ipsec-proposal PROP_VTI\n"
        " protocol esp encryption aes-256\n"
        " protocol esp integrity sha-256\n"
        "crypto ipsec profile PROF_VTI\n"
        " set ikev2 ipsec-proposal PROP_VTI\n"
        " set pfs group14\n"
        " set security-association lifetime seconds 28800\n"
    )
    assert ipsec_plugin.plan(desired_ipsec, live_ipsec, PlanContext()).changes == []

    if_plugin = InterfacePlugin()
    desired_vti = [
        {
            "name": "Tunnel1",
            "nameif": "vti-branch1",
            "ip_address": "169.254.1.1",
            "netmask": "255.255.255.252",
            "tunnel_source_interface": "outside",
            "tunnel_destination": "198.51.100.10",
            "tunnel_mode": "ipsec ipv4",
            "tunnel_protection_ipsec_profile": "PROF_VTI",
        }
    ]
    sp_add = if_plugin.plan(desired_vti, {}, PlanContext())
    assert "interface Tunnel1" in sp_add.commands()
    assert " tunnel protection ipsec profile PROF_VTI" in sp_add.commands()

    live_vti = parse_interfaces(
        "interface Tunnel1\n"
        " nameif vti-branch1\n"
        " ip address 169.254.1.1 255.255.255.252\n"
        " tunnel source interface outside\n"
        " tunnel destination 198.51.100.10\n"
        " tunnel mode ipsec ipv4\n"
        " tunnel protection ipsec profile PROF_VTI\n"
    )
    assert if_plugin.plan(desired_vti, live_vti, PlanContext()).changes == []

    # Rebinding tunnel protection -> HIGH risk
    desired_rebind = [{**desired_vti[0], "tunnel_protection_ipsec_profile": "PROF_VTI_NEW"}]
    sp_rebind = if_plugin.plan(desired_rebind, live_vti, PlanContext())
    assert any(r.severity == RiskSeverity.HIGH for r in sp_rebind.changes[0].risks)

    # Removing VTI -> HIGH risk
    sp_del = if_plugin.plan([{"name": "Tunnel1", "state": "absent"}], live_vti, PlanContext())
    assert sp_del.commands() == ["no interface Tunnel1"]
    assert any(
        r.severity == RiskSeverity.HIGH and r.code == "VTI_REMOVAL"
        for r in sp_del.changes[0].risks
    )


def test_qos_priority_queue_and_policy_map_including_shape_fixture():
    reg = default_registry()
    pq = reg.get("cisco_asa", "priority-queue")
    live_pq = parse_running_config(
        pq.spec, "priority-queue outside\n queue-limit 1024\n tx-ring-limit 128\n"
    )
    sp_pq_del = pq.plan([], live_pq, PlanContext())
    assert sp_pq_del.commands() == ["no priority-queue outside"]
    assert any(r.severity == RiskSeverity.HIGH for r in sp_pq_del.changes[0].risks)

    pm = PolicyMapPlugin()
    desired_pm = [
        {
            "name": "QOS_OUTSIDE",
            "classes": [
                {"name": "VOICE", "priority": True},
                {
                    "name": "BULK",
                    "police": [
                        {
                            "direction": "output",
                            "rate": 10000000,
                            "burst": 1875000,
                            "conform_action": "transmit",
                            "exceed_action": "drop",
                        }
                    ],
                },
                {
                    "name": "class-default",
                    "shape_average": {"mean_rate": 50000000, "burst_size": 200000},
                },
            ],
        }
    ]
    assert pm.validate(desired_pm, ValidationContext()) == []
    sp_pm = pm.plan(desired_pm, {}, PlanContext())
    cmds = sp_pm.commands()
    assert "  priority" in cmds
    assert "  police output 10000000 1875000 conform-action transmit exceed-action drop" in cmds
    assert "  shape average 50000000 200000" in cmds

    live_pm = parse_policy_map(
        "policy-map QOS_OUTSIDE\n"
        " class VOICE\n"
        "  priority\n"
        " class BULK\n"
        "  police output 10000000 1875000 conform-action transmit exceed-action drop\n"
        " class class-default\n"
        "  shape average 50000000 200000\n"
    )
    assert pm.plan(desired_pm, live_pm, PlanContext()).changes == []


def test_multicast_global_and_interface_pim_igmp():
    mr = MulticastRoutingPlugin()
    desired_mr = {
        "enabled": True,
        "pim_rp_addresses": [{"address": "192.0.2.10", "access_list": "ACL_MCAST"}],
        "pim_old_register_checksum": True,
    }
    assert mr.validate(desired_mr, ValidationContext()) == []
    sp_mr = mr.plan(desired_mr, {}, PlanContext())
    assert "multicast-routing" in sp_mr.commands()
    assert "pim rp-address 192.0.2.10 ACL_MCAST" in sp_mr.commands()

    live_mr = parse_multicast_routing(
        "multicast-routing\n"
        "pim rp-address 192.0.2.10 ACL_MCAST\n"
        "pim old-register-checksum\n"
    )
    assert mr.plan(desired_mr, live_mr, PlanContext()).changes == []

    sp_off = mr.plan({"enabled": False}, live_mr, PlanContext())
    assert "no multicast-routing" in sp_off.commands()
    assert any(r.severity == RiskSeverity.HIGH for r in sp_off.changes[0].risks)

    if_plugin = InterfacePlugin()
    live_if = parse_interfaces(
        "interface GigabitEthernet0/1\n"
        " nameif inside\n"
        " security-level 100\n"
        " ip address 192.0.2.1 255.255.255.0\n"
        " pim dr-priority 10\n"
        " pim hello-interval 30\n"
        " igmp version 2\n"
        " igmp join-group 239.1.1.1\n"
    )
    desired_if = [
        {
            "name": "GigabitEthernet0/1",
            "nameif": "inside",
            "security_level": 100,
            "ip_address": "192.0.2.1",
            "netmask": "255.255.255.0",
            "pim_dr_priority": 10,
            "pim_hello_interval": 30,
            "igmp_version": 2,
            "igmp_join_groups": ["239.1.1.1"],
        }
    ]
    assert if_plugin.plan(desired_if, live_if, PlanContext()).changes == []


def test_bfd_global_interface_and_bgp_fall_over():
    bfd = BfdPlugin()
    desired_bfd = {
        "slow_timers": 2000,
        "templates": [
            {
                "name": "BFD_FAST",
                "hop": "single-hop",
                "interval_both": 250,
                "multiplier": 3,
                "echo": True,
            }
        ],
    }
    assert bfd.validate(desired_bfd, ValidationContext()) == []
    sp_bfd = bfd.plan(desired_bfd, {}, PlanContext())
    assert "bfd-template single-hop BFD_FAST" in sp_bfd.commands()
    assert " interval min-tx 250 min-rx 250 multiplier 3" in sp_bfd.commands()
    assert "bfd slow-timers 2000" in sp_bfd.commands()

    live_bfd = parse_bfd(
        "bfd-template single-hop BFD_FAST\n"
        " interval min-tx 250 min-rx 250 multiplier 3\n"
        " echo\n"
        "bfd slow-timers 2000\n"
    )
    assert bfd.plan(desired_bfd, live_bfd, PlanContext()).changes == []

    bgp = RouterBgpPlugin()
    desired_bgp = {
        "asn": 65001,
        "ipv4_unicast": {
            "neighbors": [
                {
                    "address": "198.51.100.1",
                    "remote_as": 65002,
                    "activate": True,
                    "fall_over_bfd": "single-hop",
                }
            ]
        },
    }
    sp_bgp = bgp.plan(desired_bgp, None, PlanContext())
    assert "  neighbor 198.51.100.1 fall-over bfd single-hop" in sp_bgp.commands()

    live_bgp = parse_router_bgp(
        "router bgp 65001\n"
        " address-family ipv4 unicast\n"
        "  neighbor 198.51.100.1 remote-as 65002\n"
        "  neighbor 198.51.100.1 activate\n"
        "  neighbor 198.51.100.1 fall-over bfd single-hop\n"
    )
    assert bgp.plan(desired_bgp, live_bgp, PlanContext()).changes == []


def test_raw_ownership_blocks_new_batch_a_sections():
    reg = default_registry()
    raw = reg.get("cisco_asa", "raw")
    for line, expected_owner in (
        ("router eigrp 100", "router-eigrp"),
        ("multicast-routing", "multicast-routing"),
        ("pim rp-address 192.0.2.1", "multicast-routing"),
        ("bfd-template single-hop TEST", "bfd"),
        ("bfd slow-timers 2000", "bfd"),
        ("policy-map QOS_OUTSIDE", "policy-map"),
        ("priority-queue outside", "priority-queue"),
        ("ipv6 route outside 2001:db8::/32 2001:db8::1", "ipv6-route"),
    ):
        issues = raw.validate({"lines": [line]}, ValidationContext())
        assert any(expected_owner in i.message for i in issues), (
            f"Expected raw overlap error naming '{expected_owner}' for {line!r}, got {issues}"
        )
