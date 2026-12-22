"""SOPS secret backend adapter (shells out to the ``sops`` binary)."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from carve.core.errors import SecretError


class SopsSecretBackend:
    name = "sops"

    def __init__(self, path: str | Path, sops_binary: str = "sops") -> None:
        self.path = Path(path)
        self.sops_binary = sops_binary
        self._data: dict[str, Any] | None = None

    def _decrypt(self) -> dict[str, Any]:
        if self._data is not None:
            return self._data
        if not self.path.is_file():
            raise SecretError(f"SOPS secrets file not found: {self.path}")
        if shutil.which(self.sops_binary) is None:
            raise SecretError(
                f"'{self.sops_binary}' binary not found; install SOPS to use the sops "
                "secret backend"
            )
        proc = subprocess.run(
            [self.sops_binary, "--decrypt", "--output-type", "json", str(self.path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise SecretError(f"Failed to decrypt {self.path} with sops: {proc.stderr.strip()}")
        data = json.loads(proc.stdout or "{}")
        if not isinstance(data, dict):
            raise SecretError(f"{self.path}: decrypted content must be a mapping")
        self._data = data
        return data

    def resolve(self, ref: str, context: dict) -> str:
        data = self._decrypt()
        node: Any = data
        for part in ref.split("."):
            if not isinstance(node, Mapping) or part not in node:
                node = None
                break
            node = node[part]
        if node is None:
            for scope in (context.get("env"), "default"):
                if scope and isinstance(data.get(scope), Mapping) and ref in data[scope]:
                    node = data[scope][ref]
                    break
        if node is None or isinstance(node, (dict, list)):
            raise SecretError(f"Secret {ref!r} not found in {self.path}")
        return str(node)
