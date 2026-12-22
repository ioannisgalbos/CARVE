"""Pluggable secret backends."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from carve.core.errors import SecretError
from carve.core.secrets.base import (
    SecretBackend,
    SecretResolver,
    contains_secret_ref,
    redact,
    redact_structure,
)
from carve.core.secrets.env import EnvSecretBackend
from carve.core.secrets.gpg import GpgSecretBackend
from carve.core.secrets.sops import SopsSecretBackend
from carve.core.secrets.vault import VaultSecretBackend

__all__ = [
    "EnvSecretBackend",
    "GpgSecretBackend",
    "SecretBackend",
    "SecretError",
    "SecretResolver",
    "SopsSecretBackend",
    "VaultSecretBackend",
    "contains_secret_ref",
    "redact",
    "redact_structure",
    "resolver_from_settings",
]


def resolver_from_settings(
    settings: Mapping[str, Any] | None, root: str | Path = "."
) -> SecretResolver:
    """Build a resolver from ``carve.yaml`` ``secrets:`` settings."""
    settings = settings or {}
    secrets = settings.get("secrets") or {}
    if isinstance(secrets, str):
        secrets = {"backend": secrets}
    root = Path(root)
    default = secrets.get("backend", "env")
    resolver = SecretResolver(default_backend=default)
    resolver.register(EnvSecretBackend())
    gpg_path = (secrets.get("gpg") or {}).get("file", "secrets/secrets.gpg.yaml")
    resolver.register(GpgSecretBackend(root / gpg_path))
    sops_path = (secrets.get("sops") or {}).get("file", "secrets/secrets.sops.yaml")
    resolver.register(SopsSecretBackend(root / sops_path))
    vault_cfg = secrets.get("vault") or {}
    resolver.register(
        VaultSecretBackend(
            addr=vault_cfg.get("addr"), token=None, mount=vault_cfg.get("mount", "secret")
        )
    )
    return resolver
