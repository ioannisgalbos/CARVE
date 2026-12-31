"""Tier-1 declarative spec meta-schema, loader, and JSON Schema generator."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from carve.core.errors import CarveError
from carve.core.models import RiskSeverity

FieldType = Literal[
    "string",
    "integer",
    "boolean",
    "ipv4",
    "ipv6",
    "netmask",
    "prefix_length",
    "hostname",
    "enum",
    "secret_ref",
]

_VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\((\d+)\)(?:(\d+))?)?(?:\.(\d+))?")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class SpecError(CarveError):
    """Invalid or unloadable Tier-1 YAML spec."""


def parse_asa_version(version: str) -> tuple[int, ...]:
    """Parse an ASA version string such as 9.16, 9.20(4)54, or 9.18.2."""
    m = _VERSION_RE.match(version.strip())
    if not m:
        raise ValueError(f"Unparseable ASA version: {version!r}")
    parts = [int(g) for g in m.groups() if g is not None]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


def version_in_range(
    asa_version: str | None,
    min_version: str | None = None,
    max_version: str | None = None,
) -> tuple[bool, str | None]:
    """Check whether asa_version satisfies optional min/max bounds."""
    if not asa_version or (not min_version and not max_version):
        return True, None
    try:
        current = parse_asa_version(asa_version)
    except ValueError:
        return True, None
    if min_version and current < parse_asa_version(min_version):
        return False, f"requires ASA >= {min_version} (device is {asa_version})"
    if max_version and current > parse_asa_version(max_version):
        return False, f"requires ASA <= {max_version} (device is {asa_version})"
    return True, None


def validate_field_value(value: Any, field: FieldSpec) -> str | None:
    """Validate a single field value against semantic type constraints.

    Returns an error message string, or None if valid.
    """
    if value is None:
        return None
    types = [field.type] if isinstance(field.type, str) else list(field.type)

    # Allow unresolved secret references during offline validation
    if isinstance(value, str) and value.strip().startswith("{{") and "secret:" in value:
        return None

    for ftype in types:
        if ftype == "string" and isinstance(value, str):
            if field.max_length is not None and len(value) > field.max_length:
                return f"length {len(value)} exceeds max_length {field.max_length}"
            if field.pattern and not re.search(field.pattern, value):
                return f"value {value!r} does not match pattern {field.pattern!r}"
            return None
        if ftype == "secret_ref" and isinstance(value, str) and len(value) > 0:
            return None
        if ftype == "integer" and isinstance(value, int) and not isinstance(value, bool):
            if field.min is not None and value < field.min:
                return f"value {value} is less than minimum {field.min}"
            if field.max is not None and value > field.max:
                return f"value {value} exceeds maximum {field.max}"
            return None
        if ftype == "boolean" and isinstance(value, bool):
            return None
        if ftype == "enum" and isinstance(value, str):
            if field.values and value in field.values:
                return None
        if ftype == "ipv4" and isinstance(value, str):
            try:
                ipaddress.IPv4Address(value)
                return None
            except ValueError:
                pass
        if ftype == "ipv6" and isinstance(value, str):
            try:
                ipaddress.IPv6Address(value)
                return None
            except ValueError:
                pass
        if ftype == "netmask" and isinstance(value, str):
            try:
                ipaddress.IPv4Network(f"0.0.0.0/{value}", strict=False)
                if "." in value:
                    return None
            except ValueError:
                pass
        if ftype == "prefix_length":
            if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 128:
                return None
            if isinstance(value, str) and value.isdigit() and 0 <= int(value) <= 128:
                return None
        if ftype == "hostname" and isinstance(value, str) and _HOSTNAME_RE.match(value):
            return None

    return f"value {value!r} is not valid for type(s) {types}"


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FieldSpec(_StrictModel):
    type: FieldType | list[FieldType] = "string"
    required: bool = False
    default: Any = None
    min: int | None = None
    max: int | None = None
    max_length: int | None = None
    pattern: str | None = None
    values: list[str] | None = None
    secret: bool = False
    references: str | None = None
    min_asa_version: str | None = None
    max_asa_version: str | None = None
    description: str | None = None

    @model_validator(mode="after")
    def _validate_field(self) -> FieldSpec:
        types = [self.type] if isinstance(self.type, str) else self.type
        if "enum" in types and not self.values:
            raise ValueError("Field with type 'enum' must define non-empty 'values'")
        if self.pattern is not None:
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex pattern {self.pattern!r}: {exc}") from exc
        return self


class RiskRuleSpec(_StrictModel):
    action: Literal["add", "update", "delete", "any"] = "delete"
    code: str
    severity: RiskSeverity
    message: str


class CommandSpec(_StrictModel):
    id: str
    yaml_key: str | None = None
    syntax: str
    match: str
    identity: list[str] = Field(default_factory=list)
    repeatable: bool = False
    negate: str | None = None
    group: str | None = None
    fields: dict[str, FieldSpec] = Field(default_factory=dict)
    normalize: dict[str, Any] = Field(default_factory=dict)
    # Values the device itself writes for a line it creates automatically.
    # An undeclared live line with these values is not drift; resetting a
    # non-default undeclared line restores these values.
    device_default: dict[str, Any] = Field(default_factory=dict)
    min_asa_version: str | None = None
    max_asa_version: str | None = None
    description: str | None = None

    @property
    def key(self) -> str:
        return self.yaml_key or self.id

    @property
    def is_boolean_toggle(self) -> bool:
        if self.repeatable:
            return False
        if not self.fields:
            return True
        if len(self.fields) == 1:
            only = next(iter(self.fields.values()))
            return only.type == "boolean"
        return False

    @property
    def single_field_name(self) -> str | None:
        if len(self.fields) == 1:
            return next(iter(self.fields))
        return None

    @model_validator(mode="after")
    def _validate_regex(self) -> CommandSpec:
        try:
            re.compile(self.match)
        except re.error as exc:
            raise ValueError(
                f"Command {self.id!r}: invalid match regex {self.match!r}: {exc}"
            ) from exc
        return self


class BlockRulesSpec(_StrictModel):
    exactly_one_of_group: str | None = None
    at_least_one_child: bool = False


class BlockSpec(_StrictModel):
    parent: CommandSpec
    yaml_key: str | None = None
    fields: dict[str, FieldSpec] = Field(default_factory=dict)
    children: list[CommandSpec] = Field(default_factory=list)
    indent: str = " "
    rules: BlockRulesSpec | None = None

    def all_parent_fields(self) -> dict[str, FieldSpec]:
        merged = dict(self.parent.fields)
        merged.update(self.fields)
        return merged


class Tier1Spec(_StrictModel):
    spec_version: Literal[1] = 1
    section: str
    platform: str = "cisco_asa"
    mode: Literal["flat_lines", "hierarchical_block"]
    description: str = ""
    show_command: str = "show running-config"
    config_key: str | None = None
    root_type: Literal["mapping", "list"] | None = None
    min_asa_version: str | None = None
    max_asa_version: str | None = None
    depends_on: list[str] = Field(default_factory=list)
    destroy_depends_on: list[str] = Field(default_factory=list)
    ordered: bool = False
    risks: list[RiskRuleSpec] = Field(default_factory=list)
    commands: list[CommandSpec] = Field(default_factory=list)
    block: BlockSpec | None = None

    @property
    def effective_root_type(self) -> Literal["mapping", "list"]:
        if self.root_type is not None:
            return self.root_type
        if self.mode == "hierarchical_block" and not self.commands:
            return "list"
        return "mapping"

    @model_validator(mode="after")
    def _validate_mode(self) -> Tier1Spec:
        if self.mode == "flat_lines":
            if not self.commands:
                raise ValueError(f"Spec {self.section!r}: flat_lines mode requires 'commands'")
            if self.root_type == "list" and (
                len(self.commands) != 1 or not self.commands[0].repeatable
            ):
                raise ValueError(
                    f"Spec {self.section!r}: root_type='list' requires exactly one "
                    "repeatable command"
                )
        elif self.mode == "hierarchical_block":
            if self.block is None:
                raise ValueError(
                    f"Spec {self.section!r}: hierarchical_block mode requires 'block'"
                )
            if self.commands and self.root_type == "list":
                raise ValueError(
                    f"Spec {self.section!r}: hybrid spec with 'commands' and 'block' "
                    "must use root_type='mapping'"
                )
        return self


def _field_to_json_schema(field: FieldSpec) -> dict[str, Any]:
    types = [field.type] if isinstance(field.type, str) else list(field.type)
    variants: list[dict[str, Any]] = []
    for ftype in types:
        if ftype == "integer":
            s: dict[str, Any] = {"type": "integer"}
            if field.min is not None:
                s["minimum"] = field.min
            if field.max is not None:
                s["maximum"] = field.max
            variants.append(s)
        elif ftype == "boolean":
            variants.append({"type": "boolean"})
        elif ftype == "enum":
            variants.append({"type": "string", "enum": list(field.values or [])})
        elif ftype == "prefix_length":
            variants.append({"type": "integer", "minimum": 0, "maximum": 128})
        else:
            s = {"type": "string"}
            if field.max_length is not None:
                s["maxLength"] = field.max_length
            if field.pattern:
                s["pattern"] = field.pattern
            variants.append(s)

    if len(variants) == 1:
        schema = variants[0]
    else:
        unique: list[dict[str, Any]] = []
        for v in variants:
            if v not in unique:
                unique.append(v)
        schema = unique[0] if len(unique) == 1 else {"anyOf": unique}

    if field.description:
        schema["description"] = field.description
    if field.default is not None:
        schema["default"] = field.default
    return schema


def _command_item_schema(cmd: CommandSpec) -> dict[str, Any]:
    if cmd.is_boolean_toggle:
        return {"type": "boolean"}
    props: dict[str, Any] = {}
    required: list[str] = []
    for fname, fspec in cmd.fields.items():
        props[fname] = _field_to_json_schema(fspec)
        if fspec.required:
            required.append(fname)
    obj_schema: dict[str, Any] = {
        "type": "object",
        "properties": props,
        "additionalProperties": False,
    }
    if required:
        obj_schema["required"] = required
    if cmd.single_field_name is not None:
        scalar_schema = _field_to_json_schema(cmd.fields[cmd.single_field_name])
        return {"anyOf": [scalar_schema, obj_schema]}
    return obj_schema


def _command_property_schema(cmd: CommandSpec) -> dict[str, Any]:
    item_schema = _command_item_schema(cmd)
    if cmd.repeatable:
        return {"type": "array", "items": item_schema}
    return item_schema


def _block_item_schema(block: BlockSpec) -> dict[str, Any]:
    props: dict[str, Any] = {}
    required: list[str] = []
    for fname, fspec in block.all_parent_fields().items():
        props[fname] = _field_to_json_schema(fspec)
        if fspec.required:
            required.append(fname)
    for child in block.children:
        props[child.key] = _command_property_schema(child)
    schema: dict[str, Any] = {
        "type": "object",
        "properties": props,
        "additionalProperties": False,
    }
    if required:
        schema["required"] = sorted(set(required))
    return schema


def generate_json_schema(spec: Tier1Spec) -> dict[str, Any]:
    """Generate a Draft 2020-12 JSON Schema for a Tier-1 spec desired YAML."""
    base: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": f"CARVE {spec.platform} {spec.section} section",
    }
    if spec.description:
        base["description"] = spec.description

    if spec.effective_root_type == "list":
        if spec.mode == "hierarchical_block" and spec.block is not None:
            base["type"] = "array"
            base["items"] = _block_item_schema(spec.block)
        else:
            base["type"] = "array"
            base["items"] = _command_item_schema(spec.commands[0])
        return base

    props: dict[str, Any] = {}
    for cmd in spec.commands:
        props[cmd.key] = _command_property_schema(cmd)
    if spec.block is not None:
        block_key = spec.block.yaml_key or "items"
        props[block_key] = {"type": "array", "items": _block_item_schema(spec.block)}
    base["type"] = "object"
    base["properties"] = props
    base["additionalProperties"] = False
    return base


def load_spec(path: str | Path) -> Tier1Spec:
    """Load and validate a single Tier-1 YAML spec file."""
    p = Path(path)
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise SpecError(f"Cannot read spec {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise SpecError(f"Spec {p} must be a YAML mapping")
    try:
        return Tier1Spec.model_validate(raw)
    except ValidationError as exc:
        raise SpecError(f"Invalid Tier-1 spec {p}: {exc}") from exc


def load_specs_from_dir(directory: str | Path) -> list[Tier1Spec]:
    """Discover and load all *.yaml / *.yml specs in a directory."""
    d = Path(directory)
    if not d.exists() or not d.is_dir():
        return []
    specs: list[Tier1Spec] = []
    for path in sorted(list(d.glob("*.yaml")) + list(d.glob("*.yml"))):
        specs.append(load_spec(path))
    return specs
