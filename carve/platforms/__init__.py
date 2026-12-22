"""Platform entrypoints.

Each platform module exposes ``register(registry)``. Adding a platform means
adding a module here; the core engine, DAG and transport stay unchanged.
"""

from __future__ import annotations

import importlib
from typing import Any

PLATFORMS: tuple[str, ...] = ("cisco_asa", "cisco_ios")


def load_platforms(registry: Any) -> None:
    for name in PLATFORMS:
        module = importlib.import_module(f"carve.platforms.{name}")
        register = getattr(module, "register", None)
        if callable(register):
            register(registry)


def get_platform(name: str) -> Any:
    if name not in PLATFORMS:
        raise ValueError(f"Unknown platform {name!r} (available: {', '.join(PLATFORMS)})")
    return importlib.import_module(f"carve.platforms.{name}")
