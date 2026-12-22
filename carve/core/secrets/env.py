"""Environment-variable secret backend: ``CARVE_SECRET_<NAME>``."""

from __future__ import annotations

import os
import re

from carve.core.errors import SecretError


def env_var_name(key: str, prefix: str = "CARVE_SECRET_") -> str:
    return prefix + re.sub(r"[^A-Za-z0-9]", "_", key).upper()


class EnvSecretBackend:
    name = "env"

    def __init__(
        self, prefix: str = "CARVE_SECRET_", environ: dict[str, str] | None = None
    ) -> None:
        self.prefix = prefix
        self._environ = environ

    def resolve(self, ref: str, context: dict) -> str:
        environ = os.environ if self._environ is None else self._environ
        var = env_var_name(ref, self.prefix)
        if var in environ:
            return environ[var]
        if ref in environ:  # allow the literal variable name as well
            return environ[ref]
        raise SecretError(f"Secret {ref!r} not found: environment variable {var} is not set")
