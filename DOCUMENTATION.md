# MCP Simplified ABAC — Policy Documentation

Form-based per-identity access control for MCP tools — enforced by the embedded Cedar engine, no Cedar syntax required.

---

## Table of contents

1. [Overview](#overview)
2. [How it works](#how-it-works)
3. [Prerequisites](#prerequisites)
4. [Configuration reference](#configuration-reference)
5. [Decision semantics](#decision-semantics)
6. [Examples](#examples)
   - [Single claim block — classic role-based ABAC](#single-claim-block--classic-role-based-abac)
   - [Multiple claim blocks — multi-dimension ABAC](#multiple-claim-blocks--multi-dimension-abac)
   - [Deny-wins kill-switch](#deny-wins-kill-switch)
   - [Safe rollout with observe mode](#safe-rollout-with-observe-mode)
7. [FAQ](#faq)
8. [Scope and limitations](#scope-and-limitations)
9. [Comparison with native MCP Attribute-Based Access Control](#comparison-with-native-mcp-attribute-based-access-control)
10. [Build and publish](#build-and-publish)
11. [Troubleshooting](#troubleshooting)

---

## Overview

**MCP Simplified ABAC** provides attribute-based access control (ABAC) for MCP tool calls, configured through a form rather than hand-written Cedar rules. The form is translated to Cedar policy text at load time and evaluated by the embedded `cedar-policy` engine — the same engine and decision semantics used by the native MCP Attribute-Based Access Control policy.

The policy gates two MCP operations:

- **`tools/call`** — allow or deny the call based on the caller's identity claims.
- **`tools/list`** — filter the response to only the tools the caller may call, so discovery and enforcement are always consistent.

**What this does NOT cover vs the native policy:** `tools/call` and `tools/list` only (no `resources/*` or `prompts/*`); JWT claims only (no IP, header or tier attributes); and it needs an upstream auth policy (e.g. JWT Validation) to populate the claims.

---

## How it works

```
Inbound token (JWT)
        │
        ▼
  JWT Validation           ← populates principal.properties.claims.*
        │
        ▼
  MCP Simplified ABAC      ← reads claims, evaluates Cedar, enforces
        │                     also filters tools/list response
        ▼
  MCP server
```

At policy load time, the `claims` configuration blocks are compiled into a Cedar `PolicySet`. At runtime, for each `tools/call` request the policy:

1. Reads the caller's identity claims from `principal.properties.claims.*` (populated by JWT Validation).
2. Evaluates the Cedar engine against the configured rules.
3. Returns `allow` or `deny`. Denied calls receive an HTTP `403` with body `{"error":"mcp_access_denied","reason":"not_permitted"}`.

For `tools/list`, the same Cedar engine is queried per tool and the response is filtered before it reaches the caller.

---

## Prerequisites

| Requirement | Details |
|---|---|
| **JWT Validation policy** | Must be applied before this policy (order 1 in the policy chain). It validates the inbound JWT and populates `principal.properties.claims.*`. Without it, no claims are available and all calls are denied. |
| **MCP proxy instance** | The API instance must be of type MCP (not REST or HTTP). |
| **Omni Gateway** | Flex gateway v1.11.0 or later. |

---

## Configuration reference

### Top-level fields

| Field | Type | Default | Description |
|---|---|---|---|
| `claims` | array | — | **Required.** One or more claim blocks. See [Claim block fields](#claim-block-fields). |
| `enforcement` | `enforce` \| `observe` | `enforce` | `enforce` = reject denied calls (fail-closed). `observe` = log the decision but allow (for soak testing before enforcing). |
| `rejectStatusCode` | integer | `403` | HTTP status code returned on a denied, enforced call. Must be between 400 and 599; any other value (including negative) makes the policy fail to load. |

### Claim block fields

Each entry in the `claims` array is a claim block:

| Field | Type | Required | Description |
|---|---|---|---|
| `claim` | string | No | Dotted path to the claim attribute. Defaults to `claims.roles`. See [Claim path conventions](#claim-path-conventions). |
| `rules` | array | Yes | One or more rules for this block. At least one rule is required. See [Rule fields](#rule-fields). |

### Rule fields

Each entry in `rules`:

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | Yes | Value matched exactly against the block's claim (e.g. a role name, a group name, a `client_id`). |
| `effect` | `allow` \| `deny` | Yes | `allow` grants access; `deny` blocks it. A `deny` in any block wins over all allows. |
| `scope` | `all` \| `specific` | Yes | `all` = every tool (optionally with `exceptTools` carve-out). `specific` = only the tools listed in `tools`. |
| `tools` | string | When `scope=specific` | Comma-separated tool names, e.g. `"get_item,list_items"`. Required when `scope=specific`; ignored when `scope=all`. **NOTE: `deny+specific` also emits a permit for all OTHER tools for that claim value.** This means "block these specific tools, allow the rest." To block ALL tools use `deny+all` (`scope=all`, no `exceptTools`). |
| `exceptTools` | string | No | Comma-separated carve-out. Only meaningful when `scope=all`. For `allow+all`: the set to **block**. For `deny+all`: the set to still **permit**. |

### Claim path conventions

The `claim` field uses the same dotted-path convention as the native MCP Attribute-Based Access Control policy. The JWT Validation policy stores decoded JWT claims under a `claims` object, so a JWT claim named `roles` becomes `claims.roles` in the path:

| Dimension | Claim path | Typical JWT claim |
|---|---|---|
| Application roles | `claims.roles` (default) | `roles` |
| AD / IdP groups | `claims.groups` | `groups` |
| Account type | `claims.account_type` | `account_type` |
| Specific app / service / agent | `claims.client_id` | `client_id` |
| Specific user | `claims.preferred_username` | `preferred_username` |

The last segment of the path becomes the Cedar attribute key (e.g. `claims.client_id` → `client_id`).

---

## Decision semantics

| Principle | Behaviour |
|---|---|
| **Union of allows** | Allows from all matching rules across all blocks are combined. |
| **Deny-wins** | A matching `deny` in any block overrides all allows, regardless of block order. |
| **Deny-by-default** | A caller matching no rule is denied. There is no implicit allow. |
| **Fail-closed** | Invalid configuration (bad effect/scope, `scope=specific` with no tools, missing rules) prevents the policy from loading. It never fails open. |
| **Discovery-hiding** | `tools/list` responses are filtered by the same rules: a caller only sees the tools it may call. |

### Effect + scope combinations

| effect | scope | exceptTools | Outcome |
|---|---|---|---|
| `allow` | `all` | — | Full access to all tools |
| `allow` | `all` | `"delete_item"` | All tools **except** `delete_item` |
| `allow` | `specific` | — | Only the named tools |
| `deny` | `all` | — | No access to any tool |
| `deny` | `all` | `"get_item"` | All tools blocked **except** `get_item` |
| `deny` | `specific` | — | Named tools blocked; **ALL OTHER TOOLS ALLOWED** for that claim value ⚠️ |

> ⚠️ **`deny` + `specific`:** blocks only the listed tools but emits an implicit allow for every
> other tool for that claim value. This is rarely the intended behaviour. To block ALL tools use
> `deny` + `all` (`scope=all`, no `exceptTools`).

---

## Common pitfalls

### `deny` + `specific` grants access to all unlisted tools

**Symptom:** You add a rule like `{ name: "untrusted-agent", effect: deny, scope: specific, tools: "delete_item" }` expecting the `untrusted-agent` to be blocked from everything except the named tools — but the agent can call every other tool freely.

**Why:** `deny` + `specific` translates to a Cedar `forbid` on the named tools only. The remaining tools fall through to any matching `permit` rule. Because the same rule also emits an implicit `permit` for all other tools for that claim value, those tools are allowed.

**Fix:** Use `deny` + `all` to block every tool for that claim value:

```json
{ "name": "untrusted-agent", "effect": "deny", "scope": "all" }
```

If you want to block all tools _except_ a small carve-out, use `deny` + `all` with `exceptTools`:

```json
{ "name": "limited-agent", "effect": "deny", "scope": "all", "exceptTools": "get_item" }
```

This blocks all tools and re-permits only `get_item`.

---

## Examples

### Single claim block — classic role-based ABAC

Three roles with different tool access levels:

```json
{
  "enforcement": "enforce",
  "rejectStatusCode": 403,
  "claims": [
    {
      "claim": "claims.roles",
      "rules": [
        { "name": "admin",  "effect": "allow", "scope": "all", "exceptTools": "delete_item" },
        { "name": "editor", "effect": "allow", "scope": "specific", "tools": "get_item,list_items,create_item" },
        { "name": "reader", "effect": "allow", "scope": "specific", "tools": "get_item,list_items" }
      ]
    }
  ]
}
```

### Multiple claim blocks — multi-dimension ABAC

One proxy instance controlling access across five identity dimensions simultaneously:

```json
{
  "enforcement": "enforce",
  "rejectStatusCode": 403,
  "claims": [
    {
      "claim": "claims.roles",
      "rules": [
        { "name": "admin",  "effect": "allow", "scope": "all", "exceptTools": "delete_item" },
        { "name": "reader", "effect": "allow", "scope": "specific", "tools": "get_item,list_items" }
      ]
    },
    {
      "claim": "claims.groups",
      "rules": [
        { "name": "platform-engineers", "effect": "allow", "scope": "all" },
        { "name": "analysts",           "effect": "allow", "scope": "specific", "tools": "get_item,list_items" }
      ]
    },
    {
      "claim": "claims.account_type",
      "rules": [
        { "name": "human",       "effect": "allow", "scope": "specific", "tools": "get_item,list_items" },
        { "name": "service",     "effect": "allow", "scope": "specific", "tools": "list_items" },
        { "name": "application", "effect": "allow", "scope": "specific", "tools": "get_item" },
        { "name": "agent",       "effect": "allow", "scope": "specific", "tools": "get_item" }
      ]
    },
    {
      "claim": "claims.client_id",
      "rules": [
        { "name": "reporting-service", "effect": "allow", "scope": "specific", "tools": "get_item,list_items" },
        { "name": "ingest-agent",      "effect": "allow", "scope": "specific", "tools": "get_item" }
      ]
    },
    {
      "claim": "claims.preferred_username",
      "rules": [
        { "name": "alice.smith", "effect": "allow", "scope": "specific", "tools": "get_item,list_items,create_item" }
      ]
    }
  ]
}
```

A token carrying several claims receives the **union** of all matching allows. For example, a token with `roles=["reader"]` and `groups=["platform-engineers"]` receives access to all tools (from the group rule), not just get/list (from the role rule).

### Deny-wins kill-switch

Block a specific principal regardless of their other claims. Useful for immediate revocation or quarantine:

```json
{
  "claims": [
    {
      "claim": "claims.groups",
      "rules": [
        { "name": "platform-engineers", "effect": "allow", "scope": "all" }
      ]
    },
    {
      "claim": "claims.preferred_username",
      "rules": [
        { "name": "compromised.account", "effect": "deny", "scope": "all" }
      ]
    }
  ]
}
```

`compromised.account` is blocked from all tools even if they are a member of `platform-engineers`. The `deny` wins.

### Safe rollout with observe mode

Validate rules against real traffic before enforcing:

```json
{
  "enforcement": "observe",
  "claims": [
    {
      "claim": "claims.roles",
      "rules": [
        { "name": "reader", "effect": "allow", "scope": "specific", "tools": "get_item,list_items" }
      ]
    }
  ]
}
```

In `observe` mode, the policy logs every decision to the gateway log but allows all calls through. Switch to `enforce` once the decision log confirms the rules behave as expected.

---

## FAQ

### Why does a deny rule also grant access to other tools?

`deny+specific` (`effect=deny`, `scope=specific`) emits a Cedar `forbid` for the listed tools **and** a Cedar `permit` for all other tools for that claim value. This is intentional — it means "block these specific tools, allow the rest."

If you want to block ALL tools for a given claim value, use `deny+all` (`effect=deny`, `scope=all`, no `exceptTools`). To block all tools except a small set, use `deny+all` with `exceptTools` listing the tools that should still be permitted.

### What is the difference between this policy and the native MCP Attribute-Based Access Control policy?

Both use the same embedded Cedar engine and enforce the same Cedar semantics. The difference is in how rules are expressed:

| | MCP Simplified ABAC | Native MCP Attribute-Based Access Control |
|---|---|---|
| **Rule authoring** | Form-based claim blocks (no Cedar knowledge required) | Hand-written Cedar policy text |
| **Logic across claims** | OR across blocks — allows from multiple blocks are unioned | Full Cedar AND/OR logic within a single policy |
| **Connected mode required** | No — works in local/unmanaged mode | Yes — requires connected/managed mode |

**When to choose this policy:** You need per-identity tool gating quickly, your rules are expressible as "claim value X gets tool scope Y," and you don't need AND-logic across different claim dimensions in a single rule.

**When to use the native policy:** You need AND-logic (e.g. "caller must have `role=admin` AND `account_type=service`") or other advanced Cedar constructs.

See the [MCP Attribute-Based Access Control policy documentation](https://docs.mulesoft.com/gateway/latest/policies-included-mcp-attribute-access-control) for details on the native policy.

### What authentication policy must be applied before this one?

**JWT Validation** (Omni version, applied at order 1 in the policy chain) must run before this policy. It validates the inbound JWT and writes the decoded claims into `principal.properties.claims.*`. Without it, no claim data is available and every call is denied.

See the [JWT Validation policy documentation](https://docs.mulesoft.com/gateway/policies-included-jwt-validation) for configuration details.

---

## Scope and limitations

| In scope | Out of scope |
|---|---|
| MCP `tools/call` — gate by identity claims | REST API method/path-based access control |
| MCP `tools/list` — filter discovery | LLM completion requests |
| Any JWT claim as an ABAC dimension | AND-logic across different claims in one rule (use the native MCP Attribute-Based Access Control policy for that) |
| Arrays and scalar string claims | |

Non-MCP requests (initialize, ping, notifications, etc.) pass through without evaluation.

### Requests the policy cannot evaluate (fail-closed)

In `enforce` mode these are denied with the same `rejectStatusCode` and a JSON body `{"error":"mcp_access_denied","reason":"<code>"}`. In `observe` mode they are logged as violations and passed through.

| Request | `reason` | Why |
|---|---|---|
| `tools/call` with a missing or non-string `params.name` (e.g. `{"params":{}}`, `{"params":{"name":123}}`) | `invalid_tool_call` | No tool name, so no Cedar decision is possible. |
| JSON-RPC batch (a JSON array), including allowed-only, mixed and empty batches | `batch_not_permitted` | Per-call decisions inside a batch are not evaluated; send calls individually. |
| Non-empty body that is not a JSON-RPC object or array (garbage, truncated JSON, a compressed body) | `unparseable_body` | Anything the policy cannot read is anything it cannot authorize. |

An **empty body passes** in both modes: a `GET` opens the Streamable HTTP SSE stream and a `DELETE` ends a session; neither carries a tool call.

**AND-logic:** This policy evaluates claim blocks independently and unions the results (OR across blocks). For true AND-logic within a single rule — e.g. "caller must be in group X AND have account type Y" — use the native **MCP Attribute-Based Access Control** policy with hand-written Cedar.

---

## Comparison with native MCP Attribute-Based Access Control

| | MCP Simplified ABAC | Native MCP Attribute-Based Access Control |
|---|---|---|
| **Configuration** | Form (claim blocks + rules) | Hand-written Cedar |
| **AND-logic across claims** | No — OR across blocks | Yes |
| **Runtime engine** | Embedded Cedar (same as native) | Platform Cedar |
| **tools/list filtering** | Built-in | Built-in |
| **Local mode** | Yes | No — connected/managed only |
| **MCP Schema Validation required** | No | Yes (must be applied before) |
| **Denial response** | HTTP 403 `{"error":"mcp_access_denied"}` | JSON-RPC `-32008` in HTTP 200 |

---

## Build and publish

### Requirements

- Rust toolchain 1.97.0 (`rust-toolchain.toml` pins this automatically)
- `wasm32-wasip1` target: `rustup target add --toolchain 1.97.0 wasm32-wasip1`
- `cargo-anypoint` and `anypoint-cli-v4`: `make setup`

### Commands

```bash
# Build (compiles to WASM, generates definition + implementation GCL).
# Cargo.toml ships a placeholder group_id; build-local substitutes your org id and restores the file.
make build-local GROUP_ID=<your Anypoint org id>

# Run tests (unit + pdk-unit integration, no gateway required)
cargo +1.97.0 test

# Publish a release version to Exchange
make release
```

`make release` publishes two Exchange assets:

- **`mcp-simplified-abac`** — the definition (config form schema)
- **`mcp-simplified-abac-flex`** — the implementation (WASM binary)

Apply the **definition** asset in API Manager, not the `-flex` implementation asset.

### Applying in API Manager

1. Add a **JWT Validation** policy (order 1), pointing `jwksUrl` at your IdP's JWKS endpoint.
2. Add **MCP Simplified ABAC** (order 2) with your `claims` configuration.
3. JWT Validation must run first so that `principal.properties.claims.*` is populated before this policy evaluates.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| All calls denied (403), even valid identities | The `claim` path in a block does not match the actual claim location in the token. | Decode the token and verify the path. With JWT Validation, the prefix is `claims.` (e.g. `claims.roles`, not `roles`). |
| A dimension is missing (e.g. `groups` is null) | The principal lacks that claim, or the IdP mapper is not configured. | Check IdP mappers. For user attributes, ensure unmananged attributes are enabled. |
| Policy refuses to load ("Launch Error") | Invalid configuration: missing rules, `scope=specific` with no `tools`, unrecognized `effect`/`scope` value. | Check the gateway log for the specific compile error. |
| Allowed call returns 404 | Upstream path issue. | Verify the MCP proxy path includes a trailing slash (e.g. `/mcp/`). |
| Denial returns JSON-RPC `-32008` in HTTP 200 | The native MCP Attribute-Based Access Control policy is answering, not this one. | Confirm this policy is enabled and the native policy is not also applied. |
| Valid-looking `tools/call` denied with `reason":"invalid_tool_call"` | `params.name` is missing or not a string. | Fix the client; the policy cannot authorize a call that names no tool. |
| Batched request denied with `reason":"batch_not_permitted"` | JSON-RPC batches (arrays) are not evaluated per call. | Send each call as its own request. |
| Request denied with `reason":"unparseable_body"` | Non-empty body that is not a JSON-RPC object/array (garbage, truncated, compressed). | Send uncompressed JSON-RPC. In `observe` mode this is only logged. |
| Policy refuses to load with "Invalid rejectStatusCode" | `rejectStatusCode` outside 400-599. | Use a value in 400-599 (default 403). |
| Config change does not take effect immediately | The gateway polls for config updates. | Wait ~15–30 seconds after saving and retry. |
