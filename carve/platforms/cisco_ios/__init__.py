"""Cisco IOS / IOS-XE platform placeholder (planned after v1.0.0).

Demonstrates zero-core-change extensibility: IOS reuses the core engine, DAG,
config merger and transport; only specs and plugins are platform-specific.
"""

from __future__ import annotations

from typing import Any

PLATFORM = "cisco_ios"
NETMIKO_DEVICE_TYPE = "cisco_ios"
FILESYSTEM = "flash:"


def register(registry: Any) -> None:
    """Register IOS section plugins/specs (none yet)."""
    return None
