"""Device session protocol and the persistent Netmiko SSH session.

One session is opened per device per run and reused for ``fetch``, snapshot,
``apply`` and ``verify`` across all sections.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from carve.core.errors import DeviceCommandError, SaveVerificationError, TransportError

SNAPSHOT_PREFIX = "carve-backup-"
SNAPSHOT_RE = re.compile(r"carve-backup-(\d{8}_\d{6})\.cfg")

_ERROR_PATTERNS = [
    re.compile(r"^\s*%\s*Error\b.*$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*%\s*Invalid\b.*$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*ERROR:.*$", re.MULTILINE),
    re.compile(r"^\s*WARNING:.*$", re.MULTILINE),
]


def find_asa_errors(output: str) -> list[str]:
    """Return ASA error/warning lines found in command output."""
    errors: list[str] = []
    for pattern in _ERROR_PATTERNS:
        errors.extend(m.group(0).strip() for m in pattern.finditer(output or ""))
    return errors


def check_asa_response(output: str, command: str = "") -> str:
    """Raise ``DeviceCommandError`` if the ASA output reports an error."""
    errors = find_asa_errors(output)
    if errors:
        raise DeviceCommandError(command, output, errors)
    return output


def snapshot_name(when: datetime | None = None, filesystem: str = "disk0:") -> str:
    when = when or datetime.now()
    return f"{filesystem}/{SNAPSHOT_PREFIX}{when.strftime('%Y%m%d_%H%M%S')}.cfg"


def parse_snapshot_listing(output: str) -> list[str]:
    """Extract CARVE snapshot file names from ``dir`` output, oldest first."""
    names = {m.group(0) for m in SNAPSHOT_RE.finditer(output or "")}
    return sorted(names)


def verify_write_memory(output: str, checksums: tuple[str, str] | None = None) -> bool:
    """Confirm a ``write memory``.

    Success when the ASA reports ``[OK]``, ``Building configuration...`` followed by
    ``OK``, or when running and startup checksums match (late prompt).
    """
    text = output or ""
    if "[OK]" in text or re.search(r"Building configuration\.{0,3}\s*\n?.*\bOK\b", text):
        return True
    if checksums is not None:
        running, startup = checksums
        if running and startup and running == startup:
            return True
    return False


def parse_checksum(output: str) -> str | None:
    match = re.search(r"Cryptochecksum:\s*([0-9a-fA-F ]+)", output or "")
    if not match:
        return None
    return "".join(match.group(1).split()).lower()


@runtime_checkable
class SessionProtocol(Protocol):
    """Minimal device session interface used by the engine and plugins."""

    host: str

    def connect(self) -> None: ...

    def disconnect(self) -> None: ...

    def send_command(self, command: str, check: bool = True) -> str: ...

    def send_config(self, commands: list[str], check: bool = True) -> str: ...

    def send_command_timing(
        self, command: str, read_timeout: float = 30.0, check: bool = False
    ) -> str: ...

    def changeto_context(self, context: str) -> str: ...

    def config_mode(self) -> str: ...

    def exit_config_mode(self) -> str: ...

    def file_transfer(
        self, source_file: str, dest_file: str, direction: str = "put", overwrite: bool = True
    ) -> dict[str, Any]: ...

    def write_memory(self) -> str: ...

    def create_snapshot(self, when: datetime | None = None) -> str: ...

    def list_snapshots(self) -> list[str]: ...

    def prune_snapshots(self, keep: int = 10) -> list[str]: ...

    def __enter__(self) -> SessionProtocol: ...

    def __exit__(self, *exc: object) -> None: ...


class NetmikoSession:
    """Single persistent Netmiko SSH session to one device."""

    def __init__(
        self,
        host: str,
        username: str | None = None,
        password: str | None = None,
        enable_password: str | None = None,
        port: int = 22,
        device_type: str = "cisco_asa",
        filesystem: str = "disk0:",
        timeout: float = 30.0,
        context: str | None = None,
        **extra: Any,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.enable_password = enable_password
        self.port = port
        self.device_type = device_type
        self.filesystem = filesystem
        self.timeout = timeout
        self.context = context
        self.current_context: str | None = None
        self.extra = extra
        self._conn: Any = None
        self.connect_count = 0

    @property
    def connected(self) -> bool:
        return self._conn is not None

    def connect(self) -> None:
        if self._conn is not None:
            return
        try:
            from netmiko import ConnectHandler
        except ImportError as exc:  # pragma: no cover
            raise TransportError("netmiko is required for SSH sessions") from exc
        try:
            self._conn = ConnectHandler(
                device_type=self.device_type,
                host=self.host,
                port=self.port,
                username=self.username or "",
                password=self.password or "",
                secret=self.enable_password or self.password or "",
                conn_timeout=self.timeout,
                **self.extra,
            )
            self.connect_count += 1
            if self.enable_password or not self._conn.check_enable_mode():
                self._conn.enable()
            # Disable the pager once per session.
            self._conn.send_command("terminal pager 0")
            if self.context:
                self.changeto_context(self.context)
        except Exception as exc:
            self._conn = None
            raise TransportError(
                f"SSH connection to {self.host}:{self.port} failed: {exc}"
            ) from exc

    def disconnect(self) -> None:
        if self._conn is not None:
            try:
                self._conn.disconnect()
            finally:
                self._conn = None

    def __enter__(self) -> NetmikoSession:
        self.connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.disconnect()

    def _require(self) -> Any:
        if self._conn is None:
            self.connect()
        return self._conn

    def send_command(self, command: str, check: bool = True) -> str:
        output = self._require().send_command(command)
        return check_asa_response(output, command) if check else output

    def send_config(self, commands: list[str], check: bool = True) -> str:
        if not commands:
            return ""
        output = self._require().send_config_set(list(commands), exit_config_mode=True)
        return check_asa_response(output, "; ".join(commands)) if check else output

    def send_command_timing(
        self, command: str, read_timeout: float = 30.0, check: bool = False
    ) -> str:
        output = self._require().send_command_timing(command, read_timeout=read_timeout)
        return check_asa_response(output, command) if check else output

    def changeto_context(self, context: str) -> str:
        """Switch a multi-context ASA session to 'system' or a named security context."""
        target = context.strip()
        if not target or any(ch.isspace() for ch in target):
            raise TransportError(f"Invalid ASA context name: {context!r}")
        cmd = "changeto system" if target.lower() == "system" else f"changeto context {target}"
        conn = self._require()
        output = conn.send_command(cmd, expect_string=r"[>#]\s*$")
        check_asa_response(output, cmd)
        conn.find_prompt()
        self.current_context = target
        return output

    def config_mode(self) -> str:
        return str(self._require().config_mode())

    def exit_config_mode(self) -> str:
        return str(self._require().exit_config_mode())

    def file_transfer(
        self, source_file: str, dest_file: str, direction: str = "put", overwrite: bool = True
    ) -> dict[str, Any]:
        try:
            from netmiko import file_transfer
        except ImportError as exc:  # pragma: no cover
            raise TransportError("netmiko is required for SCP transfers") from exc
        try:
            return file_transfer(
                self._require(),
                source_file=source_file,
                dest_file=dest_file,
                file_system=self.filesystem,
                direction=direction,
                overwrite_file=overwrite,
            )
        except Exception as exc:
            raise TransportError(
                f"SCP {direction} {source_file} -> {dest_file} failed: {exc}"
            ) from exc

    def write_memory(self) -> str:
        conn = self._require()
        output = conn.send_command_timing("write memory", read_timeout=120)
        if "confirm" in output.lower() or "[yes" in output.lower():
            output += conn.send_command_timing("\n")
        if verify_write_memory(output):
            return output
        running = parse_checksum(conn.send_command("show running-config | include Cryptochecksum"))
        startup = parse_checksum(conn.send_command("show startup-config | include Cryptochecksum"))
        if verify_write_memory(output, (running or "", startup or "")):
            return output
        raise SaveVerificationError(
            f"write memory on {self.host} could not be confirmed: {output!r}"
        )

    def create_snapshot(self, when: datetime | None = None) -> str:
        target = snapshot_name(when, self.filesystem)
        conn = self._require()
        cmd = f"copy /noconfirm running-config {target}"
        output = conn.send_command_timing(cmd, read_timeout=60)
        for _ in range(3):
            low = output.lower()
            if (
                "source filename" in low
                or "destination filename" in low
                or "overwrite" in low
                or "[confirm]" in low
            ):
                output += conn.send_command_timing("\n", read_timeout=60)
            else:
                break
        check_asa_response(output, cmd)
        return target

    def list_snapshots(self) -> list[str]:
        output = self._require().send_command(f"dir {self.filesystem}")
        return parse_snapshot_listing(output)

    def prune_snapshots(self, keep: int = 10) -> list[str]:
        snapshots = self.list_snapshots()
        if keep < 0:
            raise ValueError("keep must be >= 0")
        to_delete = snapshots[:-keep] if keep else snapshots
        conn = self._require()
        deleted: list[str] = []
        for name in to_delete:
            output = conn.send_command_timing(f"delete /noconfirm {self.filesystem}/{name}")
            check_asa_response(output, f"delete {name}")
            deleted.append(f"{self.filesystem}/{name}")
        return deleted

    def schedule_reload(self, minutes: int, reason: str = "") -> str:
        """Schedule an ASA reload in minutes without saving running-config.

        If the ASA prompts 'System config has been modified. Save? [Y]es/[N]o:',
        CARVE explicitly answers 'n' so unconfirmed changes are never written to
        startup-config.
        """
        if minutes < 1:
            raise ValueError("reload minutes must be >= 1")
        clean_reason = " ".join(reason.split())[:120]
        cmd = f"reload in {minutes} noconfirm"
        if clean_reason:
            cmd += f" reason {clean_reason}"
        conn = self._require()
        output = conn.send_command_timing(cmd, read_timeout=30)
        for _ in range(4):
            low = output.lower()
            if "save?" in low or "[y]es/[n]o" in low:
                output += conn.send_command_timing("n\n", read_timeout=30)
            elif "proceed with reload" in low or "[confirm]" in low:
                output += conn.send_command_timing("\n", read_timeout=30)
            else:
                break
        check_asa_response(output, cmd)
        return output

    def cancel_reload(self) -> str:
        """Cancel any scheduled ASA reload."""
        conn = self._require()
        output = conn.send_command_timing("reload cancel", read_timeout=30)
        check_asa_response(output, "reload cancel")
        return output

    def show_reload(self) -> str:
        """Return 'show reload' output."""
        return self.send_command("show reload", check=False)
