"""GPG secret backend reading an encrypted YAML file.

Lookup order for a key: ``hosts.<ip|hostname>.<key>`` -> ``<env>.<key>`` ->
``default.<key>`` -> top-level ``<key>``. The ``gpg`` binary is only required
when a GPG secret is actually requested.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from carve.core.errors import SecretError


class GpgSecretBackend:
    name = "gpg"

    def __init__(self, path: str | Path, gpg_binary: str = "gpg") -> None:
        self.path = Path(path)
        self.gpg_binary = gpg_binary
        self._data: dict[str, Any] | None = None

    def _decrypt(self) -> dict[str, Any]:
        if self._data is not None:
            return self._data
        if not self.path.is_file():
            raise SecretError(f"GPG secrets file not found: {self.path}")
        if shutil.which(self.gpg_binary) is None:
            raise SecretError(
                f"'{self.gpg_binary}' binary not found; install GnuPG to use the gpg secret backend"
            )
        proc = subprocess.run(
            [self.gpg_binary, "--quiet", "--batch", "--decrypt", str(self.path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise SecretError(f"Failed to decrypt {self.path}: {proc.stderr.strip()}")
        data = yaml.safe_load(proc.stdout) or {}
        if not isinstance(data, dict):
            raise SecretError(f"{self.path}: decrypted content must be a mapping")
        self._data = data
        return data

    @staticmethod
    def _get(scope: Any, key: str) -> Any:
        if not isinstance(scope, Mapping):
            return None
        if key in scope:
            return scope[key]
        node: Any = scope
        for part in key.split("."):
            if not isinstance(node, Mapping) or part not in node:
                return None
            node = node[part]
        return node

    def resolve(self, ref: str, context: dict) -> str:
        data = self._decrypt()
        candidates: list[Any] = []
        hosts = data.get("hosts")
        if isinstance(hosts, Mapping):
            for ident in (context.get("ip"), context.get("host")):
                if ident and ident in hosts:
                    candidates.append(hosts[ident])
        env = context.get("env")
        if env and env in data:
            candidates.append(data[env])
        if "default" in data:
            candidates.append(data["default"])
        candidates.append(data)
        for scope in candidates:
            value = self._get(scope, ref)
            if value is not None and not isinstance(value, (dict, list)):
                return str(value)
        raise SecretError(f"Secret {ref!r} not found in {self.path}")
