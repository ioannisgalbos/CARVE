# Configuration Schema

## Repository Configuration (`carve.yaml`)

Placed at the root of your GitOps configuration repository:

```yaml
platform: cisco_asa
spec_dirs: []                 # Optional paths to custom Tier-1 YAML spec directories
secrets:
  backend: env                # env | sops | vault | gpg
snapshot:
  enabled: true
  keep: 10
```

## Device `metadata` Block

Every device file under `config/devices/<hostname>.yaml` declares a `metadata` block:

| Field | Type | Required | Description |
|---|---|---|---|
| `hostname` | `string` | Yes | Logical CARVE device name (used by `--host`) |
| `host` | `string` | Yes | IPv4/IPv6 address or DNS name for SSH |
| `port` | `integer` | No (default `22`) | SSH port |
| `platform` | `string` | Yes | Target platform namespace (e.g., `cisco_asa`) |
| `asa_version` | `string` | Recommended | Cisco ASA version (e.g., `"9.20"`) for version-gated fields |
| `environment` | `string` | No | Environment layer name under `config/envs/<env>/` |
| `groups` | `list[string]` | No | Ordered list of group layers under `config/groups/<group>/` |
| `username` | `string` | Yes | SSH username (supports `{{ secret:<KEY> }}`) |
| `password` | `string` | Yes | SSH password (supports `{{ secret:<KEY> }}`) |
| `enable_secret` | `string` | Recommended | ASA enable password (supports `{{ secret:<KEY> }}`) |

## Exporting Section JSON Schemas

Every Tier-1 and Tier-2 section publishes a strict **Draft 2020-12 JSON Schema** (`additionalProperties: false`):

```bash
# Export a single section schema
carve schema object-network --json

# Export all 34 section schemas to a file
carve schema --out all-schemas.json
```

## Core Plan, Change & RiskFlag Models

## 3.2 Plan, Change and RiskFlag models

```python
# carve/core/models.py
from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Action(str, Enum):
    ADD = "add"
    UPDATE = "update"
    DELETE = "delete"
    REORDER = "reorder"


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    HIGH = "high"


class RiskFlag(BaseModel):
    code: str                     # e.g. "MGMT_ACCESS", "REMOVAL", "ACL_REORDER", "REQUIRES_RELOAD"
    severity: Severity
    message: str
    section: str
    commands: list[str] = Field(default_factory=list)


class Change(BaseModel):
    action: Action
    section: str
    target: str                   # identity of the affected item, e.g. "object network WEB-01"
    commands: list[str]           # exact CLI to send, secrets masked
    before: list[str] = Field(default_factory=list)   # current CLI on the device
    after: list[str] = Field(default_factory=list)    # desired CLI
    phase: Literal["forward", "reverse"] = "forward"
    risks: list[RiskFlag] = Field(default_factory=list)


class SectionPlan(BaseModel):
    section: str
    tier: Literal[1, 2]
    order: int                    # position in the execution sequence
    phase: Literal["forward", "reverse"]
    changes: list[Change] = Field(default_factory=list)

    def commands(self) -> list[str]:
        return [cmd for change in self.changes for cmd in change.commands]


class PlanSummary(BaseModel):
    add: int = 0
    update: int = 0
    delete: int = 0
    reorder: int = 0
    risks: int = 0


class Plan(BaseModel):
    carve_version: str
    platform: str
    host: str
    asa_version: str | None = None
    sections: list[SectionPlan] = Field(default_factory=list)   # in execution order
    summary: PlanSummary = Field(default_factory=PlanSummary)
    risks: list[RiskFlag] = Field(default_factory=list)
    requires_approval: bool = False
```
