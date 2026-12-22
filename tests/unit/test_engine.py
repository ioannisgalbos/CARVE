import json
from pathlib import Path

import pytest
import yaml

from carve.core.engine import Engine, load_plan_file
from carve.core.errors import PlanIntegrityError, RegistryError
from carve.core.models import Plan
from carve.core.plugin import PluginRegistry
from carve.transport.mock import MockSession


def add_sections(repo: Path, sections: dict) -> None:
    path = repo / "config/devices/lab-asav1.yaml"
    data = yaml.safe_load(path.read_text())
    data.update(sections)
    path.write_text(yaml.safe_dump(data))


def engine_for(repo, dummy_registry, sessions):
    registry, state, log = dummy_registry

    def factory(device):
        s = MockSession(host=device.hostname)
        sessions.append(s)
        return s

    return Engine(repo, registry=registry, session_factory=factory), state, log


def test_registry(dummy_registry):
    registry, _, _ = dummy_registry
    assert registry.names("cisco_asa") == ["access-list", "object", "object-group", "ssh"]
    assert registry.get("cisco_asa", "ssh").depends_on == ("object",)
    assert registry.platforms() == ["cisco_asa"]
    with pytest.raises(RegistryError):
        registry.register(registry.get("cisco_asa", "ssh"))
    with pytest.raises(RegistryError):
        registry.get("cisco_asa", "nope")
    assert PluginRegistry().list() == []


def test_validate(config_repo: Path, dummy_registry):
    engine, _, _ = engine_for(config_repo, dummy_registry, [])
    add_sections(config_repo, {"object": ["object network A"]})
    report = engine.validate()
    assert report.valid
    assert report.hosts == ["lab-asav1", "prod-fw1"]
    add_sections(config_repo, {"object": "not-a-list"})
    report = engine.validate(host="lab-asav1")
    assert not report.valid
    assert any(i.section == "object" and i.severity == "error" for i in report.issues)


def test_plan_two_phase_and_single_session(config_repo: Path, dummy_registry):
    sessions: list[MockSession] = []
    engine, state, log = engine_for(config_repo, dummy_registry, sessions)
    add_sections(
        config_repo,
        {"object": ["object network NEW"], "access-list": ["access-list OUT permit ip any any"]},
    )
    state["object"] = ["object network OLD"]
    state["ssh"] = ["ssh 192.0.2.0 255.255.255.0 management"]
    [plan] = engine.plan(host="lab-asav1")
    seq = [(s.phase, s.section) for s in plan.sections]
    assert seq == [
        ("forward", "object"),
        ("forward", "access-list"),
        ("reverse", "ssh"),
        ("reverse", "object"),
    ]
    assert [s.order for s in plan.sections] == [1, 2, 3, 4]
    assert plan.summary.add == 2 and plan.summary.delete == 2
    assert plan.sections[1].tier == 2
    assert plan.verify_hash()
    assert sessions[0].connect_count == 1
    assert not sessions[0].connected
    # deterministic apart from meta
    [again] = engine.plan(host="lab-asav1")
    assert again.plan_hash == plan.plan_hash


def test_apply_two_phase_verify_snapshot_save(config_repo: Path, dummy_registry):
    sessions: list[MockSession] = []
    engine, state, log = engine_for(config_repo, dummy_registry, sessions)
    add_sections(
        config_repo,
        {"object": ["object network NEW"], "access-list": ["access-list OUT permit ip any any"]},
    )
    state["object"] = ["object network OLD"]
    state["ssh"] = ["ssh 192.0.2.0 255.255.255.0 management"]
    [result] = engine.apply(host="lab-asav1")
    assert result.success, result.errors
    assert log == [
        ("forward", "object"),
        ("forward", "access-list"),
        ("reverse", "ssh"),
        ("reverse", "object"),
    ]
    assert state["object"] == ["object network NEW"]
    assert state["ssh"] == []
    assert result.snapshot and "carve-backup-" in result.snapshot
    assert result.verified is True and result.saved is True
    assert sessions[0].saved
    [v] = engine.verify(host="lab-asav1")
    assert v.in_sync


def test_dry_run_changes_nothing(config_repo: Path, dummy_registry):
    sessions: list[MockSession] = []
    engine, state, log = engine_for(config_repo, dummy_registry, sessions)
    add_sections(config_repo, {"object": ["object network NEW"]})
    [result] = engine.apply(host="lab-asav1", dry_run=True)
    assert result.success and result.dry_run
    assert log == [] and result.snapshot is None
    assert state == {}


def test_apply_failure_reports_restore(config_repo: Path, dummy_registry):
    sessions: list[MockSession] = []
    engine, state, log = engine_for(config_repo, dummy_registry, sessions)
    add_sections(config_repo, {"object": ["object network NEW"]})
    registry = dummy_registry[0]
    plugin = registry.get("cisco_asa", "object")
    original = plugin.apply

    def boom(plan, session):
        res = original(plan, session)
        res.success = False
        res.error = "ERROR: rejected"
        return res

    plugin.apply = boom
    [result] = engine.apply(host="lab-asav1")
    assert not result.success
    assert result.restore_hint and "startup-config" in result.restore_hint


def test_approved_plan_file(config_repo: Path, dummy_registry, tmp_path: Path):
    sessions: list[MockSession] = []
    engine, state, log = engine_for(config_repo, dummy_registry, sessions)
    add_sections(config_repo, {"object": ["object network NEW"]})
    [plan] = engine.plan(host="lab-asav1")
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(plan.to_json())
    loaded = load_plan_file(plan_path)
    assert loaded.plan_hash == plan.plan_hash

    # tampered plan rejected
    data = json.loads(plan_path.read_text())
    data["sections"][0]["changes"][0]["commands"] = ["object network EVIL"]
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(data))
    with pytest.raises(PlanIntegrityError, match="integrity"):
        engine.apply(plan_file=tampered)

    # stale plan rejected when device state changes
    state["object"] = ["object network NEW"]
    with pytest.raises(PlanIntegrityError, match="stale"):
        engine.apply(plan_file=plan_path)
    state["object"] = []

    [result] = engine.apply(plan_file=plan_path)
    assert result.success and result.plan_hash == plan.plan_hash
    assert state["object"] == ["object network NEW"]


def test_plan_hash_ignores_meta(config_repo: Path, dummy_registry):
    engine, _, _ = engine_for(config_repo, dummy_registry, [])
    [plan] = engine.plan(host="lab-asav1")
    h = plan.plan_hash
    plan.meta["generated_at"] = "later"
    assert plan.compute_hash() == h
    assert Plan.from_json(plan.to_json()).verify_hash()


def test_plan_without_plugins_is_empty(config_repo: Path):
    engine = Engine(config_repo, registry=PluginRegistry(), session_factory=lambda d: MockSession())
    [plan] = engine.plan(host="lab-asav1")
    assert plan.is_empty and plan.sections == []
    [res] = engine.apply(host="lab-asav1")
    assert res.success
