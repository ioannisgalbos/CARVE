"""Exception hierarchy shared by the CARVE core."""

from __future__ import annotations


class CarveError(Exception):
    """Base class for all CARVE errors."""


class ConfigError(CarveError):
    """Invalid config repository, YAML, or device metadata."""


class SecretError(CarveError):
    """A secret reference could not be resolved."""


class DependencyError(CarveError):
    """The section dependency graph is invalid (cycle or missing dependency)."""


class RegistryError(CarveError):
    """Plugin registration or lookup failure."""


class PlanIntegrityError(CarveError):
    """A saved plan file is malformed or its hash does not match."""


class TransportError(CarveError):
    """SSH/SCP connection or command failure."""


class DeviceCommandError(TransportError):
    """The device rejected a command (``% Error``, ``% Invalid``, ...)."""

    def __init__(self, command: str, output: str, errors: list[str]) -> None:
        self.command = command
        self.output = output
        self.errors = errors
        super().__init__(f"Device rejected {command!r}: {'; '.join(errors)}")


class SaveVerificationError(TransportError):
    """``write memory`` could not be confirmed."""
