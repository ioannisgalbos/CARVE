import pytest

from carve.core.dag import DependencyDAG
from carve.core.errors import DependencyError
from carve.platforms.cisco_asa import SECTION_DEPENDENCIES


def asa_dag():
    return DependencyDAG(SECTION_DEPENDENCIES)


def test_forward_and_reverse_order():
    dag = asa_dag()
    fwd = dag.forward_order()
    pos = {n: i for i, n in enumerate(fwd)}
    for name, deps in SECTION_DEPENDENCIES.items():
        for dep in deps:
            assert pos[dep] < pos[name]
    assert dag.reverse_order() == list(reversed(fwd))
    assert fwd == dag.forward_order()  # deterministic


def test_subset_includes_transitive_dependencies():
    dag = asa_dag()
    order = dag.forward_order(["dap"])
    assert set(order) == {
        "interface",
        "object",
        "object-group",
        "ldap",
        "access-list",
        "aaa-server",
        "group-policy",
        "tunnel-group",
        "dap",
    }
    pos = {n: i for i, n in enumerate(order)}
    assert pos["object"] < pos["object-group"] < pos["access-list"] < pos["group-policy"]
    assert pos["group-policy"] < pos["tunnel-group"] < pos["dap"]
    assert pos["ldap"] < pos["aaa-server"] < pos["tunnel-group"]
    assert dag.reverse_order(["dap"])[0] == "dap"
    assert dag.forward_order(["ntp"]) == ["interface", "ntp"]


def test_cycle_detection():
    dag = DependencyDAG({"a": ["b"], "b": ["c"], "c": ["a"]})
    with pytest.raises(DependencyError, match="cycle"):
        dag.forward_order()


def test_missing_dependency():
    dag = DependencyDAG({"a": ["ghost"]})
    with pytest.raises(DependencyError, match="ghost"):
        dag.reverse_order()


def test_self_dependency_and_unknown_section():
    with pytest.raises(DependencyError):
        DependencyDAG({"a": ["a"]})
    with pytest.raises(DependencyError, match="Unknown"):
        DependencyDAG({"a": []}).forward_order(["zzz"])


def test_from_plugins(dummy_registry):
    registry, _, _ = dummy_registry
    dag = DependencyDAG.from_plugins(registry.list("cisco_asa"))
    assert dag.forward_order() == ["object", "object-group", "access-list", "ssh"]
    assert dag.reverse_order(["access-list"]) == ["access-list", "object-group", "object"]
