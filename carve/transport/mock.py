"""In-memory ``SessionProtocol`` implementation for offline tests."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from carve.core.errors import SaveVerificationError, TransportError
from carve.transport.session import (
    check_asa_response,
    parse_snapshot_listing,
    snapshot_name,
    verify_write_memory,
)


class MockSession:
    """Deterministic fake device.

    * ``responses`` maps a command (or prefix) to canned output.
    * ``config_handler`` can mutate state when config commands are sent.
    * ``files`` is the fake ``disk0:`` listing.
    """

    def __init__(
        self,
        host: str = "mock-asa",
        running_config: str = "",
        responses: dict[str, str] | None = None,
        files: list[str] | None = None,
        filesystem: str = "disk0:",
        write_memory_output: str = "Building configuration...\nCryptochecksum: 1234abcd\n\n[OK]",
        config_handler: Callable[[MockSession, list[str]], None] | None = None,
        timing_handler: Callable[[MockSession, str], str] | None = None,
        context: str | None = None,
    ) -> None:
        self.host = host
        self.running_config = running_config
        self.responses = dict(responses or {})
        self.files = list(files or [])
        self.filesystem = filesystem
        self.write_memory_output = write_memory_output
        self.config_handler = config_handler
        self.timing_handler = timing_handler
        self.connected = False
        self.connect_count = 0
        self.in_config_mode = False
        self.commands: list[str] = []
        self.config_commands: list[str] = []
        self.timing_commands: list[str] = []
        self.transfers: list[dict[str, Any]] = []
        self.saved = False
        self.startup_config: str | None = None
        self.context = context
        self.current_context: str | None = None
        self.scheduled_reload: dict[str, Any] | None = None
        self.reload_history: list[dict[str, Any]] = []

    def connect(self) -> None:
        if not self.connected:
            self.connected = True
            self.connect_count += 1
            if self.context:
                self.changeto_context(self.context)

    def changeto_context(self, context: str) -> str:
        target = context.strip()
        if not target or any(ch.isspace() for ch in target):
            raise TransportError(f"Invalid ASA context name: {context!r}")
        cmd = "changeto system" if target.lower() == "system" else f"changeto context {target}"
        output = self.send_command(cmd, check=True)
        self.current_context = target
        return output

    def disconnect(self) -> None:
        self.connected = False

    def __enter__(self) -> MockSession:
        self.connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.disconnect()

    def _lookup(self, command: str) -> str | None:
        if command in self.responses:
            return self.responses[command]
        for prefix, output in self.responses.items():
            if prefix.endswith("*") and command.startswith(prefix[:-1]):
                return output
        return None

    def send_command(self, command: str, check: bool = True) -> str:
        self.commands.append(command)
        output = self._lookup(command)
        if output is None:
            if command.startswith("show running-config"):
                output = self.running_config
            elif command.startswith("dir "):
                output = "\n".join(
                    f"  {i + 1}  -rwx  100  file {name}" for i, name in enumerate(self.files)
                )
            elif command.startswith("delete "):
                name = command.split("/")[-1]
                if name in self.files:
                    self.files.remove(name)
                output = ""
            elif command.startswith("copy running-config "):
                name = command.split("/")[-1]
                if name not in self.files:
                    self.files.append(name)
                output = (
                    f"Source filename [running-config]? \n"
                    f"Destination filename [{name}]? \nCryptochecksum: 1234abcd\n\n!!!!\nCopied"
                )
            else:
                output = ""
        return check_asa_response(output, command) if check else output

    def send_config(self, commands: list[str], check: bool = True) -> str:
        outputs = []
        for cmd in commands:
            self.config_commands.append(cmd)
            outputs.append(self._lookup(cmd) or "")
        if self.config_handler is not None:
            self.config_handler(self, list(commands))
        output = "\n".join(outputs)
        return check_asa_response(output, "; ".join(commands)) if check else output

    def send_command_timing(
        self, command: str, read_timeout: float = 30.0, check: bool = False
    ) -> str:
        self.timing_commands.append(command)
        if self.timing_handler is not None:
            output = self.timing_handler(self, command)
        else:
            output = self._lookup(command) or ""
        return check_asa_response(output, command) if check else output

    def config_mode(self) -> str:
        self.in_config_mode = True
        return ""

    def exit_config_mode(self) -> str:
        self.in_config_mode = False
        return ""

    def file_transfer(
        self, source_file: str, dest_file: str, direction: str = "put", overwrite: bool = True
    ) -> dict[str, Any]:
        self.transfers.append({"source": source_file, "dest": dest_file, "direction": direction})
        if direction == "put" and dest_file not in self.files:
            self.files.append(dest_file)
        return {"file_exists": True, "file_transferred": True, "file_verified": True}

    def write_memory(self) -> str:
        self.commands.append("write memory")
        if not verify_write_memory(self.write_memory_output):
            raise SaveVerificationError(
                f"write memory on {self.host} could not be confirmed: {self.write_memory_output!r}"
            )
        self.saved = True
        self.startup_config = self.running_config
        return self.write_memory_output

    def create_snapshot(self, when: datetime | None = None) -> str:
        target = snapshot_name(when, self.filesystem)
        self.send_command(f"copy running-config {target}")
        return target

    def list_snapshots(self) -> list[str]:
        return parse_snapshot_listing("\n".join(self.files))

    def prune_snapshots(self, keep: int = 10) -> list[str]:
        if keep < 0:
            raise ValueError("keep must be >= 0")
        snapshots = self.list_snapshots()
        to_delete = snapshots[:-keep] if keep else snapshots
        deleted = []
        for name in to_delete:
            self.send_command(f"delete /noconfirm {self.filesystem}/{name}")
            deleted.append(f"{self.filesystem}/{name}")
        return deleted

    def schedule_reload(self, minutes: int, reason: str = "") -> str:
        if minutes < 1:
            raise ValueError("reload minutes must be >= 1")
        entry = {"action": "schedule", "minutes": minutes, "reason": reason}
        self.scheduled_reload = {"minutes": minutes, "reason": reason}
        self.reload_history.append(entry)
        suffix = f" reason {reason}" if reason else ""
        self.commands.append(f"reload in {minutes} noconfirm{suffix}")
        return f"Reload scheduled in {minutes} minutes\nReload reason: {reason}"

    def cancel_reload(self) -> str:
        self.scheduled_reload = None
        self.reload_history.append({"action": "cancel"})
        self.commands.append("reload cancel")
        return "*** --- SHUTDOWN ABORTED ---"

    def show_reload(self) -> str:
        self.commands.append("show reload")
        if self.scheduled_reload is None:
            return "No reload is scheduled."
        return f"Reload scheduled in {self.scheduled_reload['minutes']} minutes"

    def seed_snapshots(self, count: int, start: datetime | None = None) -> list[str]:
        start = start or datetime(2026, 1, 1, 0, 0, 0)
        names = []
        for i in range(count):
            name = snapshot_name(start + timedelta(minutes=i), "").lstrip("/")
            self.files.append(name)
            names.append(name)
        return names


def require_connected(session: MockSession) -> None:
    if not session.connected:
        raise TransportError("session not connected")
