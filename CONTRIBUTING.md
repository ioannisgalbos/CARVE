# Contributing to CARVE

Thank you for your interest in contributing to CARVE!

## Development Setup

```bash
git clone https://github.com/ioannisgalbos/CARVE.git
cd CARVE
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Tests & Lint

```bash
pytest
ruff check .
```

## Adding New Sections

- **Tier-1 sections** (flat lines or hierarchical blocks): Add a declarative YAML spec under `carve/platforms/<platform>/specs/` following [`docs/specs.md`](docs/specs.md) and include parser, planner, and brownfield import round-trip tests.
- **Tier-2 sections** (ordered, stateful, or file-backed): Implement `SectionPlugin` under `carve/platforms/<platform>/plugins/` following [`docs/plugins.md`](docs/plugins.md), including JSON Schema, `export_state()`, and unit tests.

## Sanitization & Security Policy

- Never commit internal hostnames, private production IPs, organization names, usernames, or real credentials.
- Use only RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 1918 documentation addresses in tests and documentation.
- License: Apache-2.0.
