from datetime import datetime
from unittest.mock import MagicMock

import pytest

from carve.core.errors import DeviceCommandError, SaveVerificationError
from carve.transport.mock import MockSession
from carve.transport.session import (
    NetmikoSession,
    SessionProtocol,
    check_asa_response,
    find_asa_errors,
    parse_checksum,
    snapshot_name,
    verify_write_memory,
)


@pytest.mark.parametrize(
    "output",
    [
        "% Error: something failed",
        "ntp server 1.1.1.1\n% Invalid input detected at '^' marker.",
        "ERROR: unable to remove, object is in use",
        "WARNING: <acl> found duplicate element",
    ],
)
def test_check_asa_response_errors(output):
    assert find_asa_errors(output)
    with pytest.raises(DeviceCommandError):
        check_asa_response(output, "cmd")


def test_check_asa_response_ok():
    assert check_asa_response("INFO: something\n100% ok", "x") == "INFO: something\n100% ok"


def test_snapshot_naming():
    assert (
        snapshot_name(datetime(2026, 12, 22, 14, 5, 9)) == "disk0:/carve-backup-20261222_140509.cfg"
    )


def test_mock_snapshot_and_prune():
    s = MockSession(files=["asdm.bin", "startup.cfg"])
    s.seed_snapshots(12)
    snap = s.create_snapshot(datetime(2026, 6, 1, 0, 0, 0))
    assert snap == "disk0:/carve-backup-20260601_000000.cfg"
    assert len(s.list_snapshots()) == 13
    deleted = s.prune_snapshots(keep=10)
    assert len(deleted) == 3
    assert deleted[0] == "disk0:/carve-backup-20260101_000000.cfg"
    remaining = s.list_snapshots()
    assert len(remaining) == 10 and remaining[-1] == "carve-backup-20260601_000000.cfg"
    assert "asdm.bin" in s.files and "startup.cfg" in s.files  # never touch other files
    assert isinstance(s, SessionProtocol)


def test_write_memory_verification():
    assert verify_write_memory("Building configuration...\nCryptochecksum: aa bb\n\n[OK]")
    assert not verify_write_memory("Building configuration...")
    assert verify_write_memory("", ("abcd", "abcd"))
    assert not verify_write_memory("", ("abcd", "1234"))
    assert parse_checksum("Cryptochecksum: aa bb cc") == "aabbcc"
    s = MockSession()
    s.write_memory()
    assert s.saved
    bad = MockSession(write_memory_output="Building configuration...")
    with pytest.raises(SaveVerificationError):
        bad.write_memory()


def test_netmiko_single_session_and_pager(monkeypatch):
    conn = MagicMock()
    conn.check_enable_mode.return_value = False
    conn.send_command.return_value = ""
    conn.send_config_set.return_value = "ok"
    handler = MagicMock(return_value=conn)
    import netmiko

    monkeypatch.setattr(netmiko, "ConnectHandler", handler)
    s = NetmikoSession("127.0.0.1", username="u", password="p", port=2222)
    s.connect()
    s.connect()
    assert handler.call_count == 1 and s.connect_count == 1
    conn.enable.assert_called_once()
    conn.send_command.assert_any_call("terminal pager 0")
    s.send_config(["ntp server 192.0.2.1"])
    conn.send_config_set.assert_called_once()
    s.disconnect()
    conn.disconnect.assert_called_once()


def test_netmiko_detects_errors(monkeypatch):
    conn = MagicMock()
    conn.check_enable_mode.return_value = True
    conn.send_config_set.return_value = "ERROR: object is in use"
    import netmiko

    monkeypatch.setattr(netmiko, "ConnectHandler", MagicMock(return_value=conn))
    with NetmikoSession("127.0.0.1") as s:
        with pytest.raises(DeviceCommandError):
            s.send_config(["no object network X"])


def test_netmiko_write_memory_checksum_fallback():
    s = NetmikoSession("127.0.0.1")
    conn = MagicMock()
    conn.send_command_timing.return_value = "Building configuration..."
    conn.send_command.side_effect = ["Cryptochecksum: 12 34", "Cryptochecksum: 1234"]
    s._conn = conn
    assert s.write_memory() == "Building configuration..."
    conn.send_command.side_effect = ["Cryptochecksum: 12 34", "Cryptochecksum: 9999"]
    with pytest.raises(SaveVerificationError):
        s.write_memory()


def test_netmiko_snapshot_and_prune():
    s = NetmikoSession("127.0.0.1")
    conn = MagicMock()
    conn.send_command_timing.side_effect = lambda cmd, **_kw: (
        "Source filename [running-config]? " if cmd.startswith("copy") else ""
    )
    listing = "\n".join(
        [f"{i}  -rwx  10  carve-backup-2026010{i}_000000.cfg" for i in range(1, 4)]
        + ["9 -rwx 1 asdm.bin"]
    )
    conn.send_command.return_value = listing
    s._conn = conn
    assert s.create_snapshot(datetime(2026, 1, 5)) == "disk0:/carve-backup-20260105_000000.cfg"
    assert s.list_snapshots() == [f"carve-backup-2026010{i}_000000.cfg" for i in range(1, 4)]
    assert s.prune_snapshots(keep=2) == ["disk0:/carve-backup-20260101_000000.cfg"]
