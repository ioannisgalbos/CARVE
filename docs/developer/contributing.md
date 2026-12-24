# Testing & Contributing Guide

Contributions — new Tier-1 specs, Tier-2 plugins, Cisco IOS / IOS-XE platform work, bug fixes, and documentation improvements — are welcome via Pull Requests against `main`.

## Local Development Setup

```bash
git clone https://github.com/ioannisgalbos/CARVE.git
cd CARVE
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev,mcp]"
```

## Running Quality Checks

All Pull Requests to `main` must pass CI across Python **3.11**, **3.12**, and **3.13**:

```bash
# Lint with ruff
ruff check .

# Run full unit test suite
pytest -v

# Optional static type checking
mypy carve

# Build wheel and verify specs & MCP modules are packaged
pip install build
python -m build --wheel
```

## Editing Documentation

This documentation site is built with [Zensical](https://zensical.org/) from `zensical.toml` and `docs/`.

```bash
# Install Zensical in a separate venv or your dev venv
pip install zensical

# Live-reload local preview
zensical serve

# Production build check (must exit 0 with zero errors)
zensical build --clean
```

## Pull Request Hygiene

- **Never commit real credentials, tokens, IP addresses from private networks, or Cisco proprietary images.** Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `{{ secret:<KEY> }}` placeholders.
- Keep unit tests deterministic using `carve/transport/mock.py` (no live firewall required in CI).
- Update relevant pages under `docs/` whenever adding a CLI flag, MCP tool, environment variable, or section spec.
