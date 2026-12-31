# Installation & Prerequisites

## Prerequisites

- **Python 3.11+** (tested on Python 3.11, 3.12, and 3.13)
- **Git** (for version-controlled configuration repositories)
- **SSH reachability** to managed Cisco ASA 9.16–9.22 ([supported versions](../platforms/cisco-asa-versions.md)) firewalls (only required for `plan`, `apply`, `verify`, `import`, and `snapshot`; `validate`, `schema`, and `sections` run completely offline)

## Install CARVE

Install the core package from source or a built wheel:

```bash
# Clone the public repository
git clone https://github.com/ioannisgalbos/CARVE.git
cd CARVE

# Create a virtual environment and install CARVE
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
```

### Optional Extras

| Extra | Command | What It Installs |
|---|---|---|
| **MCP server** | `pip install -e ".[mcp]"` | Model Context Protocol SDK (`mcp>=1.0.0`) for `carve mcp` |
| **Development** | `pip install -e ".[dev]"` | `pytest`, `pytest-cov`, `ruff`, `mypy` |

!!! warning "`mcp` package compatibility note"
    Install CARVE with the optional `mcp` extra. Note that `carve.mcp.server` uses `mcp.server.fastmcp.FastMCP`; because `mcp` `2.x` renamed `FastMCP` to `MCPServer`, pin `mcp>=1.0.0,<2` until CARVE updates its MCP SDK target:

```bash
python3 -m venv /opt/carve/venv
/opt/carve/venv/bin/pip install --upgrade pip
/opt/carve/venv/bin/pip install "carve[mcp]" "mcp>=1.0.0,<2"
```

## Verify Your Installation

```bash
carve --version
carve sections
```

You should see CARVE `1.0.0` and all **65 registered Cisco ASA sections** (1 Tier-0 + 37 Tier-1 + 27 Tier-2) along with their DAG dependencies.

## Next Steps

- Run your first end-to-end cycle in the [Quickstart](quickstart.md).
- Set up a local test firewall in [Single ASAv Quickstart](../lab/single-asav.md).
