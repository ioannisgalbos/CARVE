from pathlib import Path

import pytest

from carve.core.config import ConfigRepository, MergeRules, deep_merge
from carve.core.errors import ConfigError


def test_deep_merge_dicts_and_list_replace():
    base = {"a": {"x": 1, "y": 2}, "items": [1, 2]}
    overlay = {"a": {"y": 3, "z": 4}, "items": [9]}
    assert deep_merge(base, overlay) == {"a": {"x": 1, "y": 3, "z": 4}, "items": [9]}
    assert base == {"a": {"x": 1, "y": 2}, "items": [1, 2]}  # no mutation


def test_merge_by_key_and_absent():
    rules = MergeRules()
    base = {"objects": [{"name": "A", "host": "1"}, {"name": "B", "host": "2"}]}
    overlay = {
        "objects": [{"name": "A", "desc": "d"}, {"name": "B", "_state": "absent"}, {"name": "C"}]
    }
    merged = deep_merge(base, overlay, rules)
    assert merged["objects"] == [{"name": "A", "host": "1", "desc": "d"}, {"name": "C"}]


def test_merge_rules_from_settings():
    rules = MergeRules.from_settings(
        {
            "merge": {
                "policies": {
                    "routes": {"policy": "merge_by_key", "key": "id"},
                    "objects": "replace",
                }
            }
        },
    )
    assert rules.by_key["routes"] == "id"
    assert "objects" not in rules.by_key


def test_layered_merge_order(config_repo: Path):
    repo = ConfigRepository(config_repo)
    dev = repo.load_device("lab-asav1")
    # env overrides defaults
    assert dev.sections["ntp"] == {"servers": ["192.0.2.123"], "source": "management"}
    # group overrides list (replace) on logging hosts
    assert dev.sections["logging"] == {"level": "informational", "hosts": ["h2"]}
    # named list merge_by_key across group (absent B, add C) and device (A description)
    assert dev.sections["objects"] == [
        {"name": "A", "host": "192.0.2.10", "description": "lab"},
        {"name": "C", "host": "192.0.2.12"},
    ]
    meta = dev.metadata
    assert meta.hostname == "lab-asav1"
    assert meta.ip == "127.0.0.1"
    assert meta.port == 2222
    assert meta.environment == "lab"
    assert meta.groups == ["vpn-edge"]
    assert meta.platform == "cisco_asa"
    assert meta.username == "carve"
    assert "config/devices/lab-asav1.yaml" in dev.sources


def test_prod_device_layers(config_repo: Path):
    dev = ConfigRepository(config_repo).load_device("prod-fw1")
    assert dev.sections["ntp"]["servers"] == ["192.0.2.1"]
    assert dev.sections["logging"]["level"] == "warnings"
    assert len(dev.sections["objects"]) == 2


def test_inventory_filtering(config_repo: Path):
    repo = ConfigRepository(config_repo)
    assert repo.select_hosts() == ["lab-asav1", "prod-fw1"]
    assert repo.select_hosts(env="lab") == ["lab-asav1"]
    assert repo.select_hosts(env="prod") == ["prod-fw1"]
    assert repo.select_hosts(host="prod-fw1") == ["prod-fw1"]
    assert [d.hostname for d in repo.load_inventory(env="lab")] == ["lab-asav1"]
    with pytest.raises(ConfigError):
        repo.select_hosts(host="nope")
    with pytest.raises(ConfigError):
        repo.select_hosts(env="prod", host="lab-asav1")


def test_secret_resolution_does_not_mutate(config_repo: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SECRET_LAB_ASAV1_PASSWORD", "s3cret")
    repo = ConfigRepository(config_repo)
    raw = repo.load_device("lab-asav1")
    assert raw.metadata.password == "{{ secret:lab_asav1_password }}"
    resolved = repo.load_device("lab-asav1", resolve_secrets=True)
    assert resolved.metadata.password == "s3cret"
    assert (
        "secret:lab_asav1_password" in (config_repo / "config/devices/lab-asav1.yaml").read_text()
    )


def test_invalid_metadata(config_repo: Path):
    (config_repo / "config/devices/prod-fw1.yaml").write_text(
        "device:\n  hostname: prod-fw1\n  port: 70000\n"
    )
    with pytest.raises(ConfigError):
        ConfigRepository(config_repo).load_device("prod-fw1")


def test_missing_config_dir(tmp_path: Path):
    with pytest.raises(ConfigError):
        ConfigRepository(tmp_path / "missing")
