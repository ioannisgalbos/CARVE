"""Compatibility with configuration introduced in the ASA 9.20(4) and 9.22 releases."""

from typing import Any

import pytest

from carve.core.errors import CarveError, ConfigError
from carve.core.models import DeviceConfig, DeviceMetadata
from carve.core.plugin import PlanContext, ValidationContext
from carve.generic.engine import SpecDrivenPlugin
from carve.generic.parser import parse_running_config
from carve.generic.spec import version_in_range
from carve.platforms.cisco_asa import load_builtin_specs
from carve.platforms.cisco_asa.plugins.banner import parse_banner_config
from carve.platforms.cisco_asa.plugins.cluster import parse_cluster
from carve.platforms.cisco_asa.plugins.crypto_ike import parse_crypto_ikev1
from carve.platforms.cisco_asa.plugins.crypto_pki import (
    CryptoPkiPlugin,
    find_trustpoint_references,
)
from carve.platforms.cisco_asa.plugins.interface import InterfacePlugin
from carve.platforms.cisco_asa.plugins.logging import LoggingPlugin
from carve.platforms.cisco_asa.raw import build_asa_raw_profile
from carve.transport.mock import MockSession

SPECS = {s.section: s for s in load_builtin_specs()}


def commands(plan: Any) -> list[str]:
    return [cmd for change in plan.changes for cmd in change.commands]


def context(version: str | None) -> ValidationContext:
    return ValidationContext(
        device=DeviceConfig(metadata=DeviceMetadata(hostname="fw1", asa_version=version))
    )


@pytest.mark.parametrize("method", ["LOCAL", "LOCAL auto-enable", "TACACS_GRP"])
def test_ssh_x509_authorization_is_imported_and_managed_separately(method: str) -> None:
    plugin = SpecDrivenPlugin(SPECS["aaa"])
    live = f"aaa authorization exec LOCAL\naaa authorization exec ssh-x509 {method}\n"
    current = plugin.fetch(MockSession(running_config=live))
    imported, _, _ = plugin.export_state(current)
    assert imported == {
        "authorization": [{"target": "exec", "method": "LOCAL"}],
        "authorization_ssh_x509": method,
    }
    assert plugin.validate(imported, context("9.22(3)")) == []
    assert commands(plugin.plan(imported, current, PlanContext())) == []

    # Adding SSH certificate authorization only is importable too.
    only = plugin.fetch(
        MockSession(running_config=f"aaa authorization exec ssh-x509 {method}\n")
    )
    assert plugin.export_state(only)[0] == {"authorization_ssh_x509": method}
    empty = plugin.fetch(MockSession(running_config=""))
    assert commands(
        plugin.plan({"authorization_ssh_x509": method}, empty, PlanContext())
    ) == [f"aaa authorization exec ssh-x509 {method}"]

    # Both authorization settings remain authoritative within the AAA section.
    assert commands(
        plugin.plan({"authorization": [{"target": "exec", "method": "LOCAL"}]}, current,
                    PlanContext())
    ) == [f"no aaa authorization exec ssh-x509 {method}"]
    assert commands(
        plugin.plan({"authorization_ssh_x509": method}, current, PlanContext())
    ) == ["no aaa authorization exec LOCAL"]


def test_other_aaa_authorization_commands_keep_existing_parsing() -> None:
    parsed = parse_running_config(
        SPECS["aaa"],
        "aaa authorization command ssh-x509 LOCAL\n"
        "aaa authorization exec ssh-x509-group LOCAL\n",
    )["commands"]
    assert parsed["aaa_authorization"] == [
        {"target": "command", "method": "ssh-x509 LOCAL"},
        {"target": "exec", "method": "ssh-x509-group LOCAL"},
    ]
    assert parsed["aaa_authorization_ssh_x509"] == []


@pytest.mark.parametrize(
    "desired",
    [
        {"trustpoints": [{"name": "SSH_CA", "state": "absent"}]},
        {"trustpoints": [], "prune_unmanaged": True},
    ],
)
def test_ssh_trustpoint_cannot_be_deleted_while_referenced(desired: dict[str, Any]) -> None:
    trustpoint = (
        "crypto ca trustpoint SSH_CA\n"
        " enrollment terminal\n"
        " validation-usage ssh-client ipsec-client ssl-client ssl-server\n"
    )
    plugin = CryptoPkiPlugin()
    confirmed = PlanContext(confirm_removals={"crypto-pki": {"SSH_CA"}})
    live = plugin.fetch(
        MockSession(running_config=trustpoint + "ssh trustpoint sign SSH_CA\n")
    )
    with pytest.raises(CarveError, match="ssh trustpoint sign SSH_CA"):
        plugin.plan(desired, live, confirmed)

    unbound = plugin.fetch(MockSession(running_config=trustpoint))
    with pytest.raises(ConfigError):
        plugin.plan(desired, unbound, PlanContext())
    assert commands(plugin.plan(desired, unbound, confirmed)) == [
        "no crypto ca trustpoint SSH_CA noconfirm"
    ]


def test_ssh_trustpoint_reference_matching_is_exact() -> None:
    assert find_trustpoint_references("ssh trustpoint sign OTHER_CA\n", {"SSH_CA"}) == {}
    assert find_trustpoint_references(
        "no ssh trustpoint sign SSH_CA\n", {"SSH_CA"}
    ) == {}


@pytest.mark.parametrize(
    ("version", "vlan", "warn"),
    [
        ("9.20(4)54", 1, False),
        ("9.22(1.1)", 1, True),
        ("9.22(3)", 1, True),
        ("9.22", 100, False),
        (None, 1, False),
        ("unknown", 1, False),
    ],
)
def test_vlan_1_subinterface_warning(version: str | None, vlan: int, warn: bool) -> None:
    desired = [{"name": "GigabitEthernet0/1.1", "vlan": vlan}]
    issues = InterfacePlugin().validate(desired, context(version))
    assert not [i for i in issues if i.severity == "error"]
    assert any("VLAN 1" in i.message and i.severity == "warning" for i in issues) is warn


@pytest.mark.parametrize("version", ["9.20(4)54", "9.22(1.1)", "9.22(2)", "9.22(3)"])
def test_tier1_sections_accept_supported_release_series(version: str) -> None:
    for spec in SPECS.values():
        assert version_in_range(version, spec.min_asa_version, spec.max_asa_version)[0]
        assert SpecDrivenPlugin(spec).validate(None, context(version)) == []


def test_new_optional_settings_do_not_cause_tier1_drift() -> None:
    live = """: Saved
ASA Version 9.22(3)
ssh version 2
ssh authentication method x509-certificate
ssh trustpoint sign SSH_CA
ssh username-from-certificate cn upn
ssh cipher encryption high
logging enable
no snmp-server enable oid mempool
license smart
 transport type smart
"""
    expected: dict[str, Any] = {
        "ssh": {"version": 2},
        "logging": {"enable": True},
    }
    for section, desired in expected.items():
        plugin = LoggingPlugin() if section == "logging" else SpecDrivenPlugin(SPECS[section])
        current = plugin.fetch(MockSession(running_config=live))
        assert plugin.export_state(current)[0] == desired
        assert commands(plugin.plan(desired, current, PlanContext())) == []


def test_unrelated_new_settings_preserve_specialized_sections() -> None:
    base_cluster = "cluster group EXAMPLE\n local-unit unit1\n enable\n"
    assert parse_cluster("cluster interface-mode individual\n" + base_cluster) == parse_cluster(
        base_cluster
    )
    base_ike = "crypto ikev1 enable outside\ncrypto ikev1 policy 10\n encryption aes-256\n"
    assert parse_crypto_ikev1(base_ike + "crypto ikev1 ipsec-over-tcp\n") == (
        parse_crypto_ikev1(base_ike)
    )
    assert parse_banner_config(
        "banner motd Welcome\nFailover state: Active\n"
    ) == {"motd": "Welcome"}
    profile = build_asa_raw_profile(SPECS.values())
    assert profile.owner_of("aaa authorization exec ssh-x509 LOCAL") == "aaa"
    assert profile.owner_of("ssh trustpoint sign SSH_CA") is None
    assert profile.owner_of("cluster interface-mode individual") is None
