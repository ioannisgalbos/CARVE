"""Unit tests for the Tier-1 generic spec-driven engine."""

from __future__ import annotations

from pathlib import Path

import jsonschema
import pytest
import yaml

from carve.core.engine import Engine
from carve.core.models import ChangeAction, DeviceConfig, DeviceMetadata, RiskSeverity
from carve.core.plugin import PlanContext, PluginRegistry, ValidationContext, default_registry
from carve.generic import (
    SpecDrivenPlugin,
    SpecError,
    Tier1Spec,
    generate_json_schema,
    load_spec,
    parse_asa_version,
    render_syntax,
)
from carve.platforms.cisco_asa import load_builtin_specs
from carve.transport.mock import MockSession
from tests.unit.conftest import write


def test_all_builtin_specs_load_and_export_valid_json_schemas():
    specs = load_builtin_specs()
    assert len(specs) == 23
    names = {s.section for s in specs}
    assert "object-network" in names
    assert "object-group-network" in names
    assert "ip-local-pool" in names
    assert "route" in names
    for spec in specs:
        schema = generate_json_schema(spec)
        jsonschema.Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize(
    "bad_data",
    [
        {"spec_version": 1, "section": "x", "mode": "flat_lines"},  # missing commands
        {"spec_version": 1, "section": "x", "mode": "hierarchical_block"},  # missing block
        {
            "spec_version": 1,
            "section": "x",
            "mode": "flat_lines",
            "commands": [
                {"id": "c", "syntax": "foo {a}", "match": "^[unclosed", "fields": {}}
            ],
        },  # invalid regex
        {
            "spec_version": 1,
            "section": "x",
            "mode": "flat_lines",
            "commands": [
                {
                    "id": "c",
                    "syntax": "foo {a}",
                    "match": "^foo (?P<a>\\S+)$",
                    "fields": {"a": {"type": "enum"}},  # enum missing values
                }
            ],
        },
        {"spec_version": 1, "section": "x", "mode": "flat_lines", "unknown_key": 123},
    ],
)
def test_invalid_spec_raises_spec_error(tmp_path: Path, bad_data: dict):
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump(bad_data), encoding="utf-8")
    with pytest.raises(SpecError):
        load_spec(path)


def test_render_syntax_optional_and_secret_masking():
    tpl = "ntp server {address} [key {key_id}] [source {source_if}] [prefer]"
    assert render_syntax(tpl, {"address": "192.0.2.123"}) == "ntp server 192.0.2.123"
    assert (
        render_syntax(
            tpl,
            {"address": "192.0.2.123", "key_id": 1, "source_if": "management", "prefer": True},
        )
        == "ntp server 192.0.2.123 key 1 source management prefer"
    )
    assert (
        render_syntax(tpl, {"address": "192.0.2.123", "prefer": False})
        == "ntp server 192.0.2.123"
    )


def test_parse_asa_version_comparison():
    assert parse_asa_version("9.16") < parse_asa_version("9.20(4)54")
    assert parse_asa_version("9.20(4)54") > parse_asa_version("9.20(4)10")


def test_unmanaged_section_produces_empty_plan():
    reg = default_registry()
    plugin = reg.get("cisco_asa", "ssh")
    session = MockSession(running_config="ssh 192.0.2.0 255.255.255.0 management\n")
    current = plugin.fetch(session)
    sp = plugin.plan(None, current, PlanContext())
    assert sp.changes == []


def test_secret_masking_in_plan_and_unmasked_apply_and_zero_drift_verify():
    reg = default_registry()
    ntp = reg.get("cisco_asa", "ntp")
    desired = {
        "authenticate": True,
        "trusted_keys": [1],
        "authentication_keys": [
            {"key_id": 1, "algorithm": "sha256", "key_value": "SuperSecretKey99"}
        ],
        "servers": [{"address": "192.0.2.123", "key_id": 1, "source_if": "management"}],
    }
    session = MockSession(running_config="")
    sp = ntp.plan(desired, ntp.fetch(session), PlanContext())

    # Plan must NEVER leak the secret
    all_plan_text = " ".join(
        cmd for c in sp.changes for cmd in (*c.commands, *c.before, *c.after)
    )
    assert "SuperSecretKey99" not in all_plan_text
    assert "ntp authentication-key 1 sha256 ********" in all_plan_text

    # Apply sends the real secret to the device, but reports masked commands_sent
    res = ntp.apply(sp, session)
    assert res.success
    assert "ntp authentication-key 1 sha256 SuperSecretKey99" in session.config_commands
    assert "SuperSecretKey99" not in " ".join(res.commands_sent)

    # ASA show running-config returns ***** for keys -> verify reports zero drift!
    session.running_config = (
        "ntp authenticate\n"
        "ntp trusted-key 1\n"
        "ntp authentication-key 1 sha256 *****\n"
        "ntp server 192.0.2.123 key 1 source management\n"
    )
    vr = ntp.verify(desired, session)
    assert vr.in_sync, vr.drift


def test_version_constraint_and_semantic_and_cross_reference_validation():
    reg = default_registry()
    obj_net = reg.get("cisco_asa", "object-network")
    grp_net = reg.get("cisco_asa", "object-group-network")

    old_dev = DeviceConfig(
        metadata=DeviceMetadata(hostname="old-asa", asa_version="9.12(4)"),
        sections={},
    )
    issues = obj_net.validate(
        [{"name": "WEB-01", "host": "192.0.2.80"}],
        ValidationContext(device=old_dev, sections={}),
    )
    assert any("requires ASA >= 9.16" in i.message for i in issues)

    new_dev = DeviceConfig(
        metadata=DeviceMetadata(hostname="asav-staging", asa_version="9.20(4)54"),
        sections={
            "object-network": [{"name": "WEB-01", "host": "192.0.2.80"}],
            "object-group-network": [{"name": "GRP-1", "objects": ["MISSING-OBJ"]}],
        },
    )
    # Missing address_form rule
    bad_obj_issues = obj_net.validate(
        [{"name": "EMPTY-OBJ", "description": "no address"}],
        ValidationContext(device=new_dev, sections=new_dev.sections),
    )
    assert any("exactly one of" in i.message for i in bad_obj_issues)

    # Invalid IPv4
    bad_ip_issues = obj_net.validate(
        [{"name": "BAD-IP", "host": "999.0.0.1"}],
        ValidationContext(device=new_dev, sections=new_dev.sections),
    )
    assert any("not valid for type" in i.message for i in bad_ip_issues)

    # Cross-reference failure
    ref_issues = grp_net.validate(
        new_dev.sections["object-group-network"],
        ValidationContext(device=new_dev, sections=new_dev.sections),
    )
    assert any("MISSING-OBJ" in i.message for i in ref_issues)


def test_custom_spec_dir_loaded_by_engine(tmp_path: Path):
    root = tmp_path / "custom-repo"
    custom_dir = root / "custom_specs"
    custom_dir.mkdir(parents=True)
    write(
        custom_dir / "banner.yaml",
        {
            "spec_version": 1,
            "section": "custom-banner",
            "platform": "cisco_asa",
            "mode": "flat_lines",
            "show_command": "show running-config banner",
            "commands": [
                {
                    "id": "motd",
                    "syntax": "banner motd {text}",
                    "match": r"^banner motd (?P<text>.+)$",
                    "fields": {"text": {"type": "string", "required": True}},
                }
            ],
        },
    )
    write(
        root / "carve.yaml",
        {"platform": "cisco_asa", "spec_dirs": ["custom_specs"]},
    )
    write(
        root / "inventory.yaml",
        {"devices": {"lab-1": {"file": "config/devices/lab-1.yaml"}}},
    )
    write(
        root / "config/devices/lab-1.yaml",
        {
            "device": {"hostname": "lab-1", "ip": "192.0.2.10"},
            "custom-banner": {"motd": "Authorized access only"},
        },
    )
    engine = Engine(root)
    assert engine.registry.has("cisco_asa", "custom-banner")
    assert not default_registry().has("cisco_asa", "custom-banner")
    report = engine.validate()
    assert report.valid


def test_risk_flags_raised_on_ssh_and_route_deletes():
    reg = default_registry()
    ssh = reg.get("cisco_asa", "ssh")
    route = reg.get("cisco_asa", "route")

    ssh_cur = ssh.fetch(MockSession(running_config="ssh 192.0.2.0 255.255.255.0 management\n"))
    ssh_plan = ssh.plan({"allowed_hosts": []}, ssh_cur, PlanContext())
    assert len(ssh_plan.changes) == 1
    assert ssh_plan.changes[0].action == ChangeAction.DELETE
    assert ssh_plan.changes[0].risks[0].code == "MGMT_ACCESS"
    assert ssh_plan.changes[0].risks[0].severity == RiskSeverity.HIGH

    route_cur = route.fetch(
        MockSession(running_config="route outside 0.0.0.0 0.0.0.0 192.0.2.1 1\n")
    )
    route_plan = route.plan([], route_cur, PlanContext())
    assert len(route_plan.changes) == 1
    assert route_plan.changes[0].risks[0].code == "ROUTING"
    assert route_plan.changes[0].risks[0].severity == RiskSeverity.HIGH


def test_spec_driven_plugin_rejects_duplicate_block_identity():
    spec = Tier1Spec.model_validate(
        {
            "spec_version": 1,
            "section": "dup-test",
            "mode": "hierarchical_block",
            "block": {
                "parent": {
                    "id": "p",
                    "syntax": "object network {name}",
                    "match": r"^object network (?P<name>S+)$",
                    "identity": ["name"],
                },
                "fields": {"name": {"type": "string", "required": True}},
                "children": [
                    {
                        "id": "host",
                        "syntax": "host {address}",
                        "match": r"^ host (?P<address>S+)$",
                        "fields": {"address": {"type": "ipv4", "required": True}},
                    }
                ],
            },
        }
    )
    plugin = SpecDrivenPlugin(spec)
    issues = plugin.validate(
        [{"name": "DUP", "host": "192.0.2.1"}, {"name": "DUP", "host": "192.0.2.2"}],
        ValidationContext(),
    )
    assert any("Duplicate block identity" in i.message for i in issues)
    assert PluginRegistry().register(plugin).tier == 1
