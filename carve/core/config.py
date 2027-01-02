"""Layered config merger and inventory loader.

Merge order (lowest precedence first)::

    config/defaults/ -> config/envs/<env>/ -> config/groups/<group>/ -> config/devices/<host>

Mappings merge recursively. Lists are replaced as a whole by default; sections
(or keys) configured with a ``merge_by_key`` policy merge named list items by
their identity key, and a higher layer can remove an inherited item with
``_state: absent``.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import ValidationError

from carve.core.errors import ConfigError
from carve.core.models import DeviceConfig, DeviceMetadata

MergePolicy = Literal["replace", "merge_by_key"]

METADATA_KEYS = ("device", "metadata")
DEFAULT_MERGE_BY_KEY: dict[str, str] = {
    "objects": "name",
    "object": "name",
    "object-group": "name",
    "object_groups": "name",
    "interfaces": "name",
    "group-policies": "name",
    "group_policies": "name",
    "tunnel-groups": "name",
    "tunnel_groups": "name",
    "dap": "name",
    "object-network": "name",
    "object-service": "name",
    "object-group-network": "name",
    "object-group-service": "name",
    "object-group-protocol": "name",
    "object-group-icmp-type": "name",
    "ip-local-pool": "name",
    "class-map": "name",
    "policy-map": "name",
    "aaa-server": "tag",
    "ldap": "name",
    "cert-map": "name",
    "interface": "name",
    "access-list": "name",
    "acls": "name",
    "policies": "name",
    "groups": "name",
    "group-policy": "name",
    "tunnel-group": "name",
    "trustpoints": "name",
    "records": "name",
    "object_nat": "object",
    "contexts": "name",
    "classes": "name",
    "vni_interfaces": "id",
}


@dataclass
class MergeRules:
    """Per-key merge policies. Keys are matched by name at any nesting level."""

    by_key: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_MERGE_BY_KEY))
    default_list_policy: MergePolicy = "replace"

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any] | None) -> MergeRules:
        rules = cls()
        merge = (settings or {}).get("merge") or {}
        if not isinstance(merge, Mapping):
            raise ConfigError("carve.yaml: 'merge' must be a mapping")
        if merge.get("default_list_policy") in ("replace", "merge_by_key"):
            rules.default_list_policy = merge["default_list_policy"]
        for key, spec in (merge.get("policies") or {}).items():
            if isinstance(spec, str):
                policy, ident = spec, "name"
            elif isinstance(spec, Mapping):
                policy, ident = spec.get("policy", "replace"), spec.get("key", "name")
            else:
                raise ConfigError(f"carve.yaml: invalid merge policy for {key!r}")
            if policy == "merge_by_key":
                rules.by_key[key] = ident
            else:
                rules.by_key.pop(key, None)
        return rules


def _merge_named_lists(
    base: list[Any], overlay: list[Any], ident: str, rules: MergeRules, key: str | None
) -> list[Any]:
    def item_id(item: Any) -> Any:
        return item.get(ident) if isinstance(item, Mapping) else None

    if not all(isinstance(i, Mapping) and ident in i for i in [*base, *overlay]):
        return copy.deepcopy(overlay)
    result: list[Any] = [copy.deepcopy(i) for i in base]
    index = {item_id(i): pos for pos, i in enumerate(result)}
    removed: set[Any] = set()
    for item in overlay:
        iid = item_id(item)
        if item.get("_state") == "absent":
            if iid in index:
                removed.add(iid)
            continue
        clean = {k: v for k, v in item.items() if k != "_state"}
        if iid in index and iid not in removed:
            result[index[iid]] = deep_merge(result[index[iid]], clean, rules)
        else:
            if iid in removed:
                removed.discard(iid)
                result[index[iid]] = copy.deepcopy(clean)
            else:
                index[iid] = len(result)
                result.append(copy.deepcopy(clean))
    return [item for item in result if item_id(item) not in removed]


def deep_merge(
    base: Any,
    overlay: Any,
    rules: MergeRules | None = None,
    key: str | None = None,
) -> Any:
    """Merge ``overlay`` on top of ``base`` without mutating either."""
    rules = rules or MergeRules()
    if isinstance(base, Mapping) and isinstance(overlay, Mapping):
        result = copy.deepcopy(dict(base))
        for k, v in overlay.items():
            if k in result:
                result[k] = deep_merge(result[k], v, rules, k)
            else:
                result[k] = copy.deepcopy(v)
        return result
    if isinstance(base, list) and isinstance(overlay, list):
        ident = rules.by_key.get(key) if key is not None else None
        if ident is None and rules.default_list_policy == "merge_by_key":
            ident = "name"
        if ident is not None:
            return _merge_named_lists(base, overlay, ident, rules, key)
        return copy.deepcopy(overlay)
    return copy.deepcopy(overlay)


def load_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read file: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def _layer_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.suffix in (".yaml", ".yml") and p.is_file())


def _device_files(devices_dir: Path, hostname: str) -> list[Path]:
    found: list[Path] = []
    for suffix in (".yaml", ".yml"):
        candidate = devices_dir / f"{hostname}{suffix}"
        if candidate.is_file():
            found.append(candidate)
    sub = devices_dir / hostname
    if sub.is_dir():
        found.extend(_layer_files(sub))
    return found


def _split_metadata(doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return (metadata, sections, settings) from one YAML document."""
    doc = dict(doc)
    meta: dict[str, Any] = {}
    for mk in METADATA_KEYS:
        block = doc.pop(mk, None)
        if isinstance(block, Mapping):
            meta = deep_merge(meta, dict(block))
    settings: dict[str, Any] = {}
    for sk in ("management_interface", "confirm_removals", "deployment"):
        if sk in doc:
            settings[sk] = doc.pop(sk)
    return meta, doc, settings


@dataclass
class InventoryEntry:
    hostname: str
    data: dict[str, Any] = field(default_factory=dict)
    file: str | None = None


class ConfigRepository:
    """A user's GitOps config repository on disk."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser().resolve()
        if not self.root.is_dir():
            raise ConfigError(f"Config directory not found: {self.root}")
        self.settings: dict[str, Any] = (
            load_yaml(self.root / "carve.yaml") if (self.root / "carve.yaml").is_file() else {}
        )
        self.rules = MergeRules.from_settings(self.settings)
        # Accept both the documented layout (<root>/config/...) and <root>/... directly.
        self.config_dir = self.root / "config" if (self.root / "config").is_dir() else self.root

    # ---------------------------------------------------------------- inventory
    def inventory(self) -> dict[str, InventoryEntry]:
        entries: dict[str, InventoryEntry] = {}
        inv_path = self.root / "inventory.yaml"
        if inv_path.is_file():
            inv = load_yaml(inv_path)
            devices = inv.get("devices", inv)
            if isinstance(devices, list):
                devices = {d.get("hostname"): d for d in devices if isinstance(d, Mapping)}
            if not isinstance(devices, Mapping):
                raise ConfigError(f"{inv_path}: 'devices' must be a mapping or list")
            for hostname, data in devices.items():
                if hostname is None:
                    raise ConfigError(f"{inv_path}: device entry without hostname")
                data = dict(data or {})
                entries[str(hostname)] = InventoryEntry(str(hostname), data, data.get("file"))
        devices_dir = self.config_dir / "devices"
        if devices_dir.is_dir():
            for path in sorted(devices_dir.iterdir()):
                if path.is_file() and path.suffix in (".yaml", ".yml"):
                    entries.setdefault(path.stem, InventoryEntry(path.stem))
                elif path.is_dir():
                    entries.setdefault(path.name, InventoryEntry(path.name))
        return entries

    def select_hosts(
        self, env: str | None = None, host: str | Iterable[str] | None = None
    ) -> list[str]:
        entries = self.inventory()
        hosts = (
            list(host)
            if host is not None and not isinstance(host, str)
            else ([host] if isinstance(host, str) else None)
        )
        if hosts:
            missing = [h for h in hosts if h not in entries]
            if missing:
                raise ConfigError("Unknown host(s): " + ", ".join(missing))
            candidates = hosts
        else:
            candidates = sorted(entries)
        if env is None:
            return candidates
        selected = []
        for h in candidates:
            meta = self.load_device(h, resolve_secrets=False).metadata
            if meta.environment == env:
                selected.append(h)
        if hosts and not selected:
            raise ConfigError(f"Host(s) {', '.join(hosts)} not in environment {env!r}")
        return selected

    # ------------------------------------------------------------------- merge
    def load_device(self, hostname: str, resolve_secrets: bool = False) -> DeviceConfig:
        entries = self.inventory()
        if hostname not in entries:
            raise ConfigError(f"Unknown host: {hostname}")
        entry = entries[hostname]
        meta: dict[str, Any] = {"hostname": hostname}
        sections: dict[str, Any] = {}
        settings: dict[str, Any] = {}
        sources: list[str] = []

        def absorb(path: Path) -> dict[str, Any]:
            doc = load_yaml(path)
            m, secs, st = _split_metadata(doc)
            sources.append(str(path.relative_to(self.root)))
            return {"meta": m, "sections": secs, "settings": st}

        layers: list[dict[str, Any]] = []
        for path in _layer_files(self.config_dir / "defaults"):
            layers.append(absorb(path))

        # Environment and groups: inventory entry, then device file metadata.
        inv_meta = {k: v for k, v in entry.data.items() if k != "file"}
        device_paths: list[Path] = []
        if entry.file:
            f = (self.root / entry.file).resolve()
            if not f.is_file():
                raise ConfigError(f"{hostname}: device file not found: {entry.file}")
            device_paths.append(f)
        for p in _device_files(self.config_dir / "devices", hostname):
            if p.resolve() not in [d.resolve() for d in device_paths]:
                device_paths.append(p)
        device_layers = [absorb(p) for p in device_paths]

        probe = deep_merge(inv_meta, {})
        for layer in device_layers:
            probe = deep_merge(probe, layer["meta"])
        env = probe.get("environment", probe.get("env"))
        groups = probe.get("groups") or []
        if isinstance(groups, str):
            groups = [groups]

        if env:
            for path in _layer_files(self.config_dir / "envs" / str(env)):
                layers.append(absorb(path))
        for group in groups:
            for path in _layer_files(self.config_dir / "groups" / str(group)):
                layers.append(absorb(path))
        layers.extend(device_layers)

        if inv_meta:
            meta = deep_merge(inv_meta, meta)
            sources.insert(0, "inventory.yaml")
        for layer in layers:
            meta = deep_merge(meta, layer["meta"])
            sections = deep_merge(sections, layer["sections"], self.rules)
            settings = deep_merge(settings, layer["settings"], self.rules)

        if resolve_secrets:
            from carve.core.secrets import resolver_from_settings

            resolver = resolver_from_settings(self.settings, self.root)
            context = {"host": meta.get("hostname"), "ip": meta.get("ip"), "env": env}
            sections = resolver.resolve(sections, context)
            meta = resolver.resolve(meta, context)

        try:
            metadata = DeviceMetadata.model_validate(meta)
        except ValidationError as exc:
            raise ConfigError(f"{hostname}: invalid device metadata: {exc}") from exc
        return DeviceConfig(
            metadata=metadata, sections=sections, settings=settings, sources=sources
        )

    def load_inventory(
        self,
        env: str | None = None,
        host: str | Iterable[str] | None = None,
        resolve_secrets: bool = False,
    ) -> list[DeviceConfig]:
        return [
            self.load_device(h, resolve_secrets=resolve_secrets)
            for h in self.select_hosts(env=env, host=host)
        ]
