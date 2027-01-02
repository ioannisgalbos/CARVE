"""Regression tests for ordered ACL remark placement and duplicate remarks."""

from __future__ import annotations

from carve.core.plugin import PlanContext
from carve.platforms.cisco_asa.plugins.access_list import AccessListPlugin, parse_access_lists

REMARK = "remark Dummy test ACL managed by CARVE"
PERMIT = "extended permit icmp any any"
DENY = "extended deny ip any any log"
WANT = [REMARK, PERMIT, DENY]


def _apply_asa(live: list[str], commands: list[str], name: str = "DUMMY_TEST_ACL") -> list[str]:
    """Simulate ASA access-list semantics observed on ASA 9.20(4).

    - A remark appended without 'line' is added at the end even if identical.
    - 'no access-list <name> <entry>' removes the first matching occurrence.
    - 'line N' inserts before line N; 'no ... line N' removes that line.
    """
    state = list(live)
    prefix = f"access-list {name} "
    noprefix = f"no access-list {name} "
    for cmd in commands:
        if cmd.startswith(noprefix):
            body = cmd[len(noprefix) :]
            if body.startswith("line "):
                _, num, entry = body.split(" ", 2)
                idx = int(num) - 1
                assert state[idx] == entry, (cmd, state)
                del state[idx]
            else:
                state.remove(body)
            continue
        assert cmd.startswith(prefix), cmd
        body = cmd[len(prefix) :]
        if body.startswith("line "):
            _, num, entry = body.split(" ", 2)
            state.insert(int(num) - 1, entry)
        else:
            state.append(body)
    return state


def _plan(want: list[str], live: list[str], name: str = "DUMMY_TEST_ACL"):
    plugin = AccessListPlugin()
    desired = [{"name": name, "mode": "ordered", "entries": list(want)}]
    return plugin.plan(desired, {name: list(live)}, PlanContext())


def test_parse_keeps_remark_position() -> None:
    output = "\n".join(
        [
            f"access-list DUMMY_TEST_ACL {PERMIT}",
            f"access-list DUMMY_TEST_ACL {DENY}",
            f"access-list DUMMY_TEST_ACL {REMARK}",
        ]
    )
    assert parse_access_lists(output)["DUMMY_TEST_ACL"] == [PERMIT, DENY, REMARK]


def test_live_remark_after_aces_converges_in_one_apply() -> None:
    live = [PERMIT, DENY, REMARK]
    plan = _plan(WANT, live)
    cmds = [c for ch in plan.changes for c in ch.commands]
    assert cmds == [
        "no access-list DUMMY_TEST_ACL line 3 remark Dummy test ACL managed by CARVE",
        "access-list DUMMY_TEST_ACL line 1 remark Dummy test ACL managed by CARVE",
    ]
    assert plan.changes[0].action.value == "reorder"
    after = _apply_asa(live, cmds)
    assert after == WANT
    assert _plan(WANT, after).changes == []


def test_duplicate_trailing_remark_removes_the_trailing_copy() -> None:
    live = [REMARK, PERMIT, DENY, REMARK]
    plan = _plan(WANT, live)
    cmds = [c for ch in plan.changes for c in ch.commands]
    assert cmds == ["no access-list DUMMY_TEST_ACL line 4 remark Dummy test ACL managed by CARVE"]
    after = _apply_asa(live, cmds)
    assert after == WANT
    assert _plan(WANT, after).changes == []


def test_lab_outside_in_remark_after_aces() -> None:
    remark = "remark Allow HTTPS to LAB-WEB-01"
    permit = "extended permit tcp any object LAB-WEB-01 eq https"
    want = [remark, permit, DENY]
    live = [permit, DENY, remark]
    cmds = [c for ch in _plan(want, live, "LAB_OUTSIDE_IN").changes for c in ch.commands]
    after = _apply_asa(live, cmds, "LAB_OUTSIDE_IN")
    assert after == want


def test_equivalent_order_is_not_reordered() -> None:
    assert _plan(WANT, list(WANT)).changes == []


def test_insert_remark_in_middle() -> None:
    mid = "remark middle"
    live = [REMARK, PERMIT, DENY]
    want = [REMARK, PERMIT, mid, DENY]
    cmds = [c for ch in _plan(want, live).changes for c in ch.commands]
    assert cmds == ["access-list DUMMY_TEST_ACL line 3 remark middle"]
    assert _apply_asa(live, cmds) == want


def test_move_remark_into_middle() -> None:
    mid = "remark middle"
    live = [REMARK, PERMIT, DENY, mid]
    want = [REMARK, PERMIT, mid, DENY]
    cmds = [c for ch in _plan(want, live).changes for c in ch.commands]
    after = _apply_asa(live, cmds)
    assert after == want
    assert _plan(want, after).changes == []


def test_delete_remark_in_middle() -> None:
    mid = "remark middle"
    live = [REMARK, PERMIT, mid, DENY]
    want = [REMARK, PERMIT, DENY]
    cmds = [c for ch in _plan(want, live).changes for c in ch.commands]
    assert cmds == ["no access-list DUMMY_TEST_ACL line 3 remark middle"]
    assert _apply_asa(live, cmds) == want


def test_desired_duplicate_remarks_are_preserved() -> None:
    want = [REMARK, PERMIT, REMARK, DENY]
    live = [REMARK, PERMIT, DENY]
    cmds = [c for ch in _plan(want, live).changes for c in ch.commands]
    after = _apply_asa(live, cmds)
    assert after == want
    assert _plan(want, after).changes == []
