# Glossary

**Brownfield Import (`carve import`)**
: Reading an existing firewall's live running-config and exporting it into schema-valid CARVE YAML files with `{{ secret:... }}` placeholders.

**Drift**
: Any difference between the desired YAML configuration in Git and the live running-config on a managed device. Detected read-only by `carve verify`.

**Forced-Command RPC (`carve-deploy-rpc`)**
: An SSH `authorized_keys` restriction that binds an SSH key exclusively to `/usr/local/bin/carve-deploy-rpc`, allowing `mcp-host` to request commit-pinned deployments without interactive shell access or firewall credentials.

**Layering**
: CARVE's deterministic 4-tier YAML merge order: `defaults/` &rarr; `envs/<env>/` &rarr; `groups/<group>/` &rarr; `devices/<hostname>.yaml`.

**MCP (Model Context Protocol)**
: Open standard allowing AI assistants to invoke structured tools exposed by `carve mcp` over `stdio` or HTTP/SSE.

**`plan_hash`**
: A deterministic `sha256:<hex>` digest computed over a plan's diff payload (ignoring runtime timestamps). Used by `carve apply --plan-file` to prove that the live device has not drifted between review and execution.

**Reconciliation**
: Computing the minimal set of CLI additions, updates, and removals needed to bring a device's live state into exact agreement with desired YAML state.

**Section**
: A discrete domain of device configuration (e.g., `ntp`, `object-network`, `access-list`, `nat`) managed by either a Tier-1 spec or a Tier-2 plugin. Unmanaged sections are never modified.

**Tier-1 Spec**
: A declarative YAML file under `carve/platforms/<platform>/specs/` interpreted by CARVE's generic engine (`carve/generic/`) to provide schema, validation, parsing, rendering, diffing, and import automatically.

**Tier-2 Plugin**
: A specialized Python plugin subclassing `BaseSectionPlugin` for stateful, ordered, or file-backed sections (such as `access-list`, `nat`, `interface`, `dap`, `webvpn`, `failover`).

**Two-Phase Dependency DAG**
: CARVE's execution graph that runs additions/updates in forward topological order (dependencies first) and removals in reverse topological order (dependants first) to respect Cisco ASA reference locks.
