"""WebVPN AnyConnect profile validation, checksum uploads and references."""

from __future__ import annotations

import hashlib
from pathlib import Path

from carve.core.plugin import PlanContext, ValidationContext
from carve.core.references import validate_cross_references
from carve.platforms.cisco_asa.plugins.group_policy import GroupPolicyPlugin
from carve.platforms.cisco_asa.plugins.webvpn import (
    WebvpnPlugin,
    _parse_sha512,
    validate_profile_xml,
)

PROFILE = """<?xml version="1.0" encoding="UTF-8"?>
<AnyConnectProfile xmlns="http://schemas.xmlsoap.org/encoding/">
  <ServerList>
    <HostEntry>
      <HostName>Example VPN</HostName>
      <HostAddress>vpn.example.com</HostAddress>
      <UserGroup>Employees</UserGroup>
    </HostEntry>
  </ServerList>
</AnyConnectProfile>
"""


def _write(tmp_path: Path, text: str, name: str = "profile.xml") -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_profile_xml_accepts_valid_profile() -> None:
    errors, warnings, groups = validate_profile_xml(PROFILE)
    assert errors == []
    assert warnings == []
    assert groups == ["Employees"]


def test_profile_xml_rejects_malformed_and_wrong_root() -> None:
    errors, _, _ = validate_profile_xml("<AnyConnectProfile>")
    assert errors and "well-formed" in errors[0]
    errors, _, _ = validate_profile_xml("<Profile xmlns='http://schemas.xmlsoap.org/encoding/'/>")
    assert any("AnyConnectProfile" in e for e in errors)
    errors, _, _ = validate_profile_xml("<AnyConnectProfile/>")
    assert any("namespace" in e for e in errors)


def test_profile_xml_whitespace_missing_and_duplicates() -> None:
    text = """<AnyConnectProfile xmlns="http://schemas.xmlsoap.org/encoding/">
      <HostEntry><HostName> A </HostName><HostAddress>vpn.example.com </HostAddress>
        <UserGroup> Employees</UserGroup></HostEntry>
      <HostEntry><HostName>A</HostName></HostEntry>
    </AnyConnectProfile>"""
    errors, warnings, _ = validate_profile_xml(text)
    assert any("HostName" in e and "whitespace" in e for e in errors)
    assert any("HostAddress" in e and "whitespace" in e for e in errors)
    assert any("UserGroup" in e and "whitespace" in e for e in errors)
    assert any("HostAddress" in e and "missing" in e for e in errors)
    assert any("duplicate HostName" in w for w in warnings)


def test_validate_warns_unknown_usergroup(tmp_path: Path) -> None:
    local = _write(tmp_path, PROFILE)
    plugin = WebvpnPlugin()
    desired = {
        "anyconnect_profiles": [
            {"name": "ExampleProfile", "path": "disk0:/profile.xml", "local_path": local}
        ]
    }
    ctx = ValidationContext(
        sections={
            "webvpn": desired,
            "tunnel-group": [{"name": "TG", "group_aliases": ["Contractors"]}],
        }
    )
    issues = plugin.validate(desired, ctx)
    assert any(i.severity == "warning" and "Employees" in i.message for i in issues)


def test_verify_sha512_output_format() -> None:
    out = (
        "verify /sha-512 disk0:/profile.xml\n!Done!\n"
        "verify /SHA-512 (disk0:/profile.xml) = " + "ab" * 64 + "\n"
    )
    assert _parse_sha512(out) == "ab" * 64
    assert _parse_sha512("%Error computing SHA-512 hash disk0:/x (No such file)") is None


def _current(listing: str, hashes: dict[str, str] | None = None) -> dict:
    return {
        "enable_interfaces": [],
        "anyconnect_enable": False,
        "tunnel_group_list_enable": False,
        "anyconnect_images": [],
        "anyconnect_profiles": [],
        "certificate_group_maps": [],
        "disk_listing": listing,
        "file_hashes": hashes or {},
        "dir_listings": {"disk0:": listing},
        "directories": [],
    }


def test_missing_file_is_uploaded(tmp_path: Path) -> None:
    local = _write(tmp_path, PROFILE)
    desired = {
        "anyconnect_profiles": [
            {"name": "ExampleProfile", "path": "disk0:/profile.xml", "local_path": local}
        ]
    }
    plan = WebvpnPlugin().plan(desired, _current(""), PlanContext())
    cmds = plan.commands()
    assert any(c.startswith("! scp ") for c in cmds)


def test_checksum_mismatch_is_update_and_converges(tmp_path: Path) -> None:
    local = _write(tmp_path, PROFILE)
    digest = hashlib.sha512(PROFILE.encode()).hexdigest()
    desired = {
        "anyconnect_profiles": [
            {"name": "ExampleProfile", "path": "disk0:/profile.xml", "local_path": local}
        ]
    }
    listing = "1 -rwx 10 01:00:00 Jan 02 2027 profile.xml"
    plan = WebvpnPlugin().plan(
        desired, _current(listing, {"profile.xml": "00" * 64}), PlanContext()
    )
    uploads = [c for c in plan.changes if c.target == "disk0:/profile.xml"]
    assert uploads and uploads[0].action.value == "update"
    assert uploads[0].risks[0].severity.value == "medium"

    plan2 = WebvpnPlugin().plan(
        desired, _current(listing, {"profile.xml": digest}), PlanContext()
    )
    assert not any(c.startswith("! scp ") for c in plan2.commands())


def test_image_checksum_mismatch_is_high_risk(tmp_path: Path) -> None:
    local = tmp_path / "client.pkg"
    local.write_bytes(b"dummy-image")
    desired = {
        "anyconnect_images": [
            {"path": "disk0:/client.pkg", "order": 1, "local_path": str(local)}
        ]
    }
    listing = "1 -rwx 10 01:00:00 Jan 02 2027 client.pkg"
    plan = WebvpnPlugin().plan(
        desired, _current(listing, {"client.pkg": "11" * 64}), PlanContext()
    )
    uploads = [c for c in plan.changes if c.target == "disk0:/client.pkg"]
    assert uploads and uploads[0].action.value == "update"
    assert uploads[0].risks[0].severity.value == "high"


def test_no_local_file_manages_registration_only() -> None:
    desired = {
        "anyconnect_profiles": [{"name": "ExampleProfile", "path": "disk0:/profile.xml"}]
    }
    listing = "1 -rwx 10 01:00:00 Jan 02 2027 profile.xml"
    plan = WebvpnPlugin().plan(
        desired, _current(listing, {"profile.xml": "00" * 64}), PlanContext()
    )
    assert not any(c.startswith("! scp ") for c in plan.commands())
    assert any("anyconnect profiles ExampleProfile" in c for c in plan.commands())


def test_group_policy_profile_reference_must_be_declared() -> None:
    plugins = [GroupPolicyPlugin(), WebvpnPlugin()]
    sections = {
        "group-policy": [
            {"name": "GP_VPN", "webvpn": ["anyconnect profiles value MissingProfile type user"]}
        ],
        "webvpn": {
            "anyconnect_profiles": [
                {"name": "ExampleProfile", "path": "disk0:/profile.xml"}
            ]
        },
    }
    issues = validate_cross_references(plugins, sections)
    assert any("MissingProfile" in i.message for i in issues)

    sections["group-policy"][0]["webvpn"] = [
        "anyconnect profiles value ExampleProfile type user"
    ]
    assert validate_cross_references(plugins, sections) == []


def test_delete_file_requires_confirmation(tmp_path: Path) -> None:
    desired = {
        "anyconnect_profiles": [
            {
                "name": "ExampleProfile",
                "path": "disk0:/profile.xml",
                "state": "absent",
                "delete_file": True,
            }
        ]
    }
    current = _current("1 -rwx 10 01:00:00 Jan 02 2027 profile.xml")
    current["anyconnect_profiles"] = [
        {"name": "ExampleProfile", "path": "disk0:/profile.xml"}
    ]
    try:
        WebvpnPlugin().plan(desired, current, PlanContext())
    except Exception as exc:  # noqa: BLE001
        assert "profile.xml" in str(exc)
    else:
        raise AssertionError("expected confirmation error")

    plan = WebvpnPlugin().plan(
        desired,
        current,
        PlanContext(confirm_removals={"webvpn": {"profile.xml"}}),
    )
    cmds = plan.commands()
    assert " no anyconnect profiles ExampleProfile disk0:/profile.xml" in cmds
    assert "! delete /noconfirm disk0:/profile.xml" in cmds
    delete = [c for c in plan.changes if c.phase == "reverse"]
    assert delete


def test_profile_binding_is_applied_after_profile_registration() -> None:
    plan = GroupPolicyPlugin().plan(
        [
            {
                "name": "GP_VPN_USERS",
                "type": "internal",
                "webvpn": ["anyconnect profiles value ExampleProfile type user"],
            }
        ],
        {},
        PlanContext(),
    )
    binding = [c for c in plan.changes if "anyconnect profiles value" in " ".join(c.commands)]
    assert binding and all(c.phase == "reverse" for c in binding)
    others = [c for c in plan.changes if c not in binding]
    assert all("anyconnect profiles value" not in " ".join(c.commands) for c in others)


def test_delete_file_is_noop_when_file_already_gone() -> None:
    desired = {
        "anyconnect_profiles": [
            {
                "name": "ExampleProfile",
                "path": "disk0:/profile.xml",
                "state": "absent",
                "delete_file": True,
            }
        ]
    }
    plan = WebvpnPlugin().plan(desired, _current(""), PlanContext())
    assert not any(c.startswith("! delete") for c in plan.commands())
