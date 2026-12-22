# MCP Simplified ABAC — custom Omni Gateway policy

A MuleSoft Omni Gateway custom policy (Rust → WASM, built with the PDK) that does **per-identity MCP
tool access control configured through a simple form instead of hand-written Cedar** — but enforced by
the **real Cedar engine embedded in the policy** (the `cedar-policy` crate). Same engine and grammar as
the native **MCP Attribute-Based Access Control** policy; only the configuration experience differs.

> **Status: built, tested, live-verified.** 76 tests (48 unit including real Cedar engine decisions +
> 28 pdk-unit integration tests). Compiles to WASM, published to Exchange, validated on a connected
> Flex gateway.

## Choose this policy OR the native Cedar one — not both

This policy and the native **MCP Attribute-Based Access Control** policy serve the same goal: per-identity tool
control evaluated by the Cedar engine. Choose the native policy if your team is comfortable writing
Cedar rules; use this policy when you want form-based configuration with no Cedar syntax. Both behave
identically at runtime — the form is translated to Cedar in-process at config load. Apply one per API
instance.

**What this policy does NOT cover vs the native one:** only `tools/call` and `tools/list` are gated (no `resources/*` or `prompts/*`); decisions use **JWT claims only** (no IP, header or tier attributes); and it needs an **upstream auth policy** (e.g. JWT Validation) to populate the claims.

The native policy additionally supports logical AND across different attributes in a single rule
(e.g. "human AND in group architects"). This policy does OR across blocks — any matching block grants;
a deny in any block wins.

## Fail-closed on requests it cannot evaluate

In `enforce` mode (same `rejectStatusCode`, JSON reason in the body) the policy denies: a `tools/call` with a missing or non-string `params.name` (`invalid_tool_call`), any JSON-RPC batch, whether allowed-only, mixed or empty (`batch_not_permitted`), and any non-empty body that is not a JSON-RPC object or array (`unparseable_body`). In `observe` mode these are logged and passed through. An empty body passes (GET opens the SSE stream, DELETE ends a session). `rejectStatusCode` must be 400-599; other values make the policy fail to load.

## What it does

The admin configures a list of **claim blocks** — each naming a claim attribute and carrying access
rules. On config load the blocks are translated to Cedar policy text (`src/cedar.rs`) and parsed into
a `cedar_policy::PolicySet` (fail-closed: invalid config → policy refuses to load). At runtime the
real Cedar `Authorizer` decides each `tools/call` (deny → `403 {"error":"mcp_access_denied"}`) and
filters `tools/list` to the caller's permitted tools (discovery-hiding).

**One block = classic role-based ABAC. Multiple blocks = multi-dimension ABAC on one proxy** (roles,
groups, client_id, account type, specific user — all on a single instance).

## Config form

| Block field | Values | Notes |
|---|---|---|
| `claim` | dotted path | the claim attribute this block reads; defaults to `claims.roles` |
| `rules` | rule[] | the access rules for this block |

| Rule field | Values | Notes |
|---|---|---|
| `name` | string | value matched against the block's claim (a role, group, client_id, …) |
| `effect` | `allow` \| `deny` | |
| `scope` | `all` \| `specific` | `specific` requires `tools` |
| `tools` | string[] | named tools, when `scope=specific` |
| `exceptTools` | string[] | carve-out, only when `scope=all` |

Top-level: `enforcement` (`enforce` \| `observe` — observe logs but allows, safe rollout) and
`rejectStatusCode` (default 403).

```yaml
# single dimension (classic role-based ABAC)
claims:
  - claim: claims.roles          # default — omit `claim` for this
    rules:
      - { name: admin,  effect: allow, scope: all, exceptTools: "delete_item" }
      - { name: reader, effect: allow, scope: specific, tools: "get_item,list_items" }

# multi-dimension: one proxy, all dimensions
claims:
  - claim: claims.groups
    rules:
      - { name: sd-architects, effect: allow, scope: all }
  - claim: claims.client_id
    rules:
      - { name: payments-ui, effect: allow, scope: specific, tools: "get_item,create_item" }
  - claim: claims.account_type
    rules:
      - { name: human, effect: allow, scope: specific, tools: "get_item,list_items" }
  - claim: claims.preferred_username
    rules:
      - { name: carol.quarantined, effect: deny, scope: all }
```

## Semantics

- **Union across blocks** — allows from all matching blocks are combined.
- **Deny-wins** — a `deny` in any block overrides all allows.
- **Deny-by-default** — a caller matching no rule is denied.
- **Discovery-hiding** — `tools/list` is filtered to the caller's permitted tools.
- **Fail-closed** — invalid config (bad effect/scope, missing tools for scope=specific) → policy
  refuses to load.

### Effect + scope combinations

| effect | scope | Outcome |
|---|---|---|
| `allow` | `all` | Full access to all tools |
| `allow` | `specific` | Only the named tools |
| `deny` | `all` | No access to any tool |
| `deny` | `specific` | Named tools blocked; ALL OTHER TOOLS ALLOWED for that claim value ⚠️ |

> ⚠️ **`deny` + `specific`:** blocks the listed tools but grants implicit access to every other tool
> for that claim value. This is rarely the intended behaviour. To block ALL tools use `deny` + `all`
> (scope=all, no exceptTools).

## Build / test / publish

```bash
# one-time toolchain setup
rustup toolchain install 1.97.0 && rustup target add --toolchain 1.97.0 wasm32-wasip1
make setup                        # installs cargo-anypoint + llvm-cov

# test and build
cargo +1.97.0 test                # 48 unit + 28 integration tests (no gateway needed)
make build-local GROUP_ID=<your Anypoint org id>   # compile to WASM + generate definition/implementation GCL

# publish to Exchange (requires authenticated anypoint-cli-v4)
make release                      # publish a release version
```

> **`group_id` placeholder.** `Cargo.toml` ships `[package.metadata.anypoint] group_id = "<YOUR_ANYPOINT_ORG_ID>"`
> and never contains a real org id. The Anypoint CLI rejects the placeholder ("Invalid group-id"), so in a clean
> clone a plain `make build` fails by design. `make build-local GROUP_ID=<org-id>` substitutes your org id for the
> build and restores `Cargo.toml` afterwards (never commit your org id). The Policy-for-Agents (P4A) catalog
> build supplies the publishing organization itself, so no change is needed for submission.

**Minimum runtime.** The generated implementation metadata (`target/implementation/metadata.yaml`, PDK 1.11.0,
cargo-anypoint 1.11.0) declares:

```yaml
#%Policy Implementation 1.0
name: MCP Simplified ABAC flex
technology: flexGateway
minRuntimeVersion: 1.6.1
```

`1.6.1` is the value emitted by the official toolchain for PDK 1.11 projects. The policy has been exercised on
Flex Gateway 1.13.0 (`FLEX_IMAGE` in the Makefile); it has not been run on older runtimes between 1.6.1 and 1.13.0.
`PDK_COMPATIBILITY_VERSION` in the Makefile is 1.11.0, aligned with the PDK dependency (any value >= 1.4.0 selects
the same implementation-asset-id scheme, so the generated asset name is unchanged: `mcp-simplified-abac-flex-v1-3`
for 1.3.x).

Apply the policy to your MCP API instance in API Manager: add the **definition** asset
(`mcp-simplified-abac`) — not the `-flex` implementation asset. JWT Validation must be applied
before this policy (order 1) so that `principal.properties.claims.*` is populated.

## Toolchain notes

- **Rust 1.97.0** pinned in `rust-toolchain.toml` (newer Rust has a `wasm32-wasip1` linker
  regression).
- The embedded Cedar engine adds ~3.2 MB; total WASM is ~4.4 MB (under the 5 MB Exchange limit).
  Binary size does not affect per-request latency.
- `make release` requires `--organization`, `--environment "Sandbox"` (name, not UUID), and
  connected-app `--client_id`/`--client_secret`.

## Files

| Path | What |
|---|---|
| `definition/gcl.yaml` | Policy config schema (the form). |
| `src/lib.rs` | Policy implementation + unit tests. |
| `src/cedar.rs` | Form → Cedar policy-text generator + Cedar engine tests. |
| `src/generated/config.rs` | Auto-generated from `gcl.yaml` at build time — do not edit. |
| `tests/abac.rs` | pdk-unit integration tests (real wired policy, in-process). |
| `rust-toolchain.toml` | Pins Rust 1.97.0. |

## Official docs

- MCP Attribute-Based Access Control (native) — https://docs.mulesoft.com/gateway/latest/policies-included-mcp-attribute-access-control
- Custom policies on Omni Gateway — https://docs.mulesoft.com/gateway/latest/policies-custom-overview
- PDK — https://docs.mulesoft.com/pdk/latest/policies-pdk-overview
