"""CARVE Tier-1 generic spec-driven engine."""

from carve.generic.engine import GenericSectionPlugin, SpecDrivenPlugin
from carve.generic.parser import parse_blocks, parse_flat_commands, parse_running_config
from carve.generic.renderer import (
    normalize_record,
    record_identity,
    records_equal,
    render_command,
    render_negate,
    render_syntax,
)
from carve.generic.spec import (
    BlockRulesSpec,
    BlockSpec,
    CommandSpec,
    FieldSpec,
    RiskRuleSpec,
    SpecError,
    Tier1Spec,
    generate_json_schema,
    load_spec,
    load_specs_from_dir,
    parse_asa_version,
    validate_field_value,
    version_in_range,
)

__all__ = [
    "BlockRulesSpec",
    "BlockSpec",
    "CommandSpec",
    "FieldSpec",
    "GenericSectionPlugin",
    "RiskRuleSpec",
    "SpecDrivenPlugin",
    "SpecError",
    "Tier1Spec",
    "generate_json_schema",
    "load_spec",
    "load_specs_from_dir",
    "normalize_record",
    "parse_asa_version",
    "parse_blocks",
    "parse_flat_commands",
    "parse_running_config",
    "record_identity",
    "records_equal",
    "render_command",
    "render_negate",
    "render_syntax",
    "validate_field_value",
    "version_in_range",
]
