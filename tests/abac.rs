// Integration tests for the MCP Simplified ABAC policy, using the pdk-unit harness.
//
// Unlike a Docker/Flex integration test, pdk-unit runs the REAL wired policy end-to-end in-process:
// it parses the policy config, injects authentication data (the `roles` claim that an upstream JWT
// Validation policy would populate), feeds a real MCP JSON-RPC body, invokes the on_request handler,
// and returns the actual Flow outcome (Continue => the original request's status, Break => the deny
// status). This exercises the full path — config -> roles claim -> body parse -> decide -> enforce —
// which plain unit tests of the pure functions don't cover.
//
// Run with: cargo +1.97.0 test --test abac

use pdk::authentication::AuthenticationData;
use pdk_unit::{UnitHttpMessage, UnitHttpRequest, UnitHttpResponse, UnitTestBuilder};

/// Build authentication data carrying the given roles (as the JWT Validation policy would).
fn auth_with_roles(roles: &[&str]) -> AuthenticationData {
    let props = serde_json::json!({ "roles": roles });
    AuthenticationData::new(
        Some("tester".to_string()),
        Some("test-client".to_string()),
        None,
        props,
    )
}

/// Build authentication data with roles under a NESTED `claims` object, exactly as the real
/// JWT Validation policy stores the decoded claim set (what Cedar reads as
/// `principal.properties.claims.roles`). Exercises the dotted-path rolesClaim ("claims.roles").
fn auth_with_nested_roles(roles: &[&str]) -> AuthenticationData {
    let props = serde_json::json!({ "claims": { "roles": roles } });
    AuthenticationData::new(
        Some("tester".to_string()),
        Some("test-client".to_string()),
        None,
        props,
    )
}

/// Build authentication data with an AD/IdP GROUP membership under a nested `claims` object, as a
/// corporate IdP (Entra/Okta) stamps group membership (Cedar reads `principal.properties.claims.groups`).
/// Proves UC#7 is identity-agnostic: the same per-tool policy keys on ANY claim, not just `roles`.
fn auth_with_groups(groups: &[&str]) -> AuthenticationData {
    let props = serde_json::json!({ "claims": { "groups": groups } });
    AuthenticationData::new(
        Some("tester".to_string()),
        Some("test-client".to_string()),
        None,
        props,
    )
}

/// Like `run`, but the caller's identity is an AD/IdP GROUP and the config keys ABAC on
/// `claims.groups` — i.e. "restrict a Tool to a specific group" (UC#7), same engine as roles.
fn run_group(config: serde_json::Value, groups: &[&str], tool: &str) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(config.to_string())
        .with_http_upstream_from_authority("backend", |_req: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json")
        .with_body(tools_call(tool))
        .with_authentication_data(auth_with_groups(groups));
    test.request(req)
}

/// A real MCP JSON-RPC tools/call body for the given tool.
fn tools_call(tool: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{{}}}}}}"#
    )
}

/// An allowed call is passed through (Flow::Continue) and returns the harness default 200.
/// A denied call is rejected by the policy (Flow::Break) with the configured 403.
const ALLOWED: u32 = 200;
const DENIED: u32 = 403;

/// Run one request through the policy with the given config + roles + tool. Returns the response.
fn run(config: serde_json::Value, roles: &[&str], tool: &str) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(config.to_string())
        // Upstream an allowed request would reach (the policy doesn't rewrite status, so a
        // passed-through call surfaces the harness default 200 — see ALLOWED).
        .with_http_upstream_from_authority("backend", |_req: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json")
        .with_body(tools_call(tool))
        .with_authentication_data(auth_with_roles(roles));
    test.request(req)
}

/// Like `run`, but the roles arrive under a nested `claims` object and the config uses the dotted
/// default rolesClaim "claims.roles" — mirroring the live gateway's JWT Validation + Cedar setup.
fn run_nested(config: serde_json::Value, roles: &[&str], tool: &str) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(config.to_string())
        .with_http_upstream_from_authority("backend", |_req: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json")
        .with_body(tools_call(tool))
        .with_authentication_data(auth_with_nested_roles(roles));
    test.request(req)
}

// NOTE: the `#[entrypoint]` macro re-emits the original `configure` fn verbatim, so it stays a
// plain callable fn. It's declared `pub`, and an async fn(Launcher, Configuration) implements
// `Entrypoint<ConfigureContext, _>`, so pdk-unit's `with_entrypoint` accepts it directly.

fn cfg(roles: serde_json::Value) -> serde_json::Value {
    // Top-level "roles" claim (auth_with_roles stores roles at properties.roles).
    serde_json::json!({ "enforcement": "enforce", "rejectStatusCode": 403,
        "claims": [ { "claim": "roles", "rules": roles } ] })
}

#[test]
fn allow_all_reaches_upstream() {
    let c = cfg(serde_json::json!([{"name":"admin","effect":"allow","scope":"all"}]));
    assert_eq!(run(c, &["admin"], "delete_item").status_code(), ALLOWED);
}

#[test]
fn allow_all_except_blocks_carveout() {
    let c = cfg(
        serde_json::json!([{"name":"editor","effect":"allow","scope":"all","exceptTools":"delete_item"}]),
    );
    assert_eq!(
        run(c.clone(), &["editor"], "create_item").status_code(),
        ALLOWED,
        "non-excepted allowed"
    );
    assert_eq!(run(c, &["editor"], "delete_item").status_code(), DENIED, "excepted tool blocked");
}

#[test]
fn allow_specific_only_listed() {
    let c = cfg(
        serde_json::json!([{"name":"reader","effect":"allow","scope":"specific","tools":"get_item,list_items"}]),
    );
    assert_eq!(run(c.clone(), &["reader"], "get_item").status_code(), ALLOWED);
    assert_eq!(run(c, &["reader"], "create_item").status_code(), DENIED);
}

#[test]
fn deny_specific_blocks_listed_allows_rest() {
    let c = cfg(
        serde_json::json!([{"name":"editor","effect":"deny","scope":"specific","tools":"delete_item"}]),
    );
    assert_eq!(run(c.clone(), &["editor"], "delete_item").status_code(), DENIED);
    assert_eq!(run(c, &["editor"], "get_item").status_code(), ALLOWED);
}

#[test]
fn no_matching_role_denied_by_default() {
    let c = cfg(serde_json::json!([{"name":"admin","effect":"allow","scope":"all"}]));
    assert_eq!(run(c, &["random-role"], "get_item").status_code(), DENIED);
}

#[test]
fn observe_mode_allows_denied() {
    let mut c = cfg(
        serde_json::json!([{"name":"reader","effect":"allow","scope":"specific","tools":"get_item"}]),
    );
    c["enforcement"] = serde_json::json!("observe");
    // create_item would be denied in enforce, but observe lets it through.
    assert_eq!(run(c, &["reader"], "create_item").status_code(), ALLOWED);
}

#[test]
fn non_tools_call_passes_through() {
    // tools/list is not gated by this policy.
    let c = cfg(
        serde_json::json!([{"name":"reader","effect":"allow","scope":"specific","tools":"get_item"}]),
    );
    let mut test = UnitTestBuilder::default()
        .with_config(c.to_string())
        .with_http_upstream_from_authority("backend", |_req: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json")
        .with_body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .with_authentication_data(auth_with_roles(&["reader"]));
    assert_eq!(test.request(req).status_code(), ALLOWED, "tools/list must pass through");
}

/// Config that relies on the DEFAULT claim path ("claims.roles") — i.e. omits `claim` on the block.
fn cfg_nested(roles: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "enforcement": "enforce", "rejectStatusCode": 403,
        "claims": [ { "rules": roles } ] })
}

#[test]
fn nested_claims_path_allows_matching_role() {
    // Mirrors the live gateway: roles at properties.claims.roles, default rolesClaim.
    let c = cfg_nested(
        serde_json::json!([{"name":"reader","effect":"allow","scope":"specific","tools":"get_item,list_items"}]),
    );
    assert_eq!(run_nested(c.clone(), &["reader"], "get_item").status_code(), ALLOWED);
    assert_eq!(run_nested(c, &["reader"], "create_item").status_code(), DENIED);
}

#[test]
fn nested_claims_path_denies_when_role_absent() {
    let c = cfg_nested(serde_json::json!([{"name":"admin","effect":"allow","scope":"all"}]));
    assert_eq!(run_nested(c, &["nobody"], "get_item").status_code(), DENIED);
}

// --- UC#7: identity-agnostic — restrict a Tool to an AD/IdP GROUP (not just roles) ---------------
// The caller's identity is a GROUP membership claim (claims.groups), as a corporate IdP stamps it.
// Config keys ABAC on "claims.groups" instead of "claims.roles" — SAME engine, SAME per-tool model.

/// Config that keys the policy on the dotted `claims.groups` claim (AD/IdP group identity).
fn cfg_groups(groups: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "enforcement": "enforce", "rejectStatusCode": 403,
        "claims": [ { "claim": "claims.groups", "rules": groups } ] })
}

#[test]
fn group_identity_allows_permitted_tool() {
    // "Architects" group may change SD Elements rules; "Everyone" may only read.
    let c = cfg_groups(serde_json::json!([
        {"name":"sd-architects","effect":"allow","scope":"all"},
        {"name":"sd-everyone","effect":"allow","scope":"specific","tools":"get_item,list_items"}
    ]));
    // architect group -> full access (read + write)
    assert_eq!(run_group(c.clone(), &["sd-architects"], "create_item").status_code(), ALLOWED);
    assert_eq!(run_group(c.clone(), &["sd-architects"], "get_item").status_code(), ALLOWED);
    // everyone group -> read-only (write denied)
    assert_eq!(run_group(c.clone(), &["sd-everyone"], "get_item").status_code(), ALLOWED);
    assert_eq!(run_group(c, &["sd-everyone"], "create_item").status_code(), DENIED);
}

#[test]
fn group_identity_denies_when_not_in_group() {
    let c =
        cfg_groups(serde_json::json!([{"name":"sd-architects","effect":"allow","scope":"all"}]));
    // a caller in no matching group is denied by default (deny-by-default)
    assert_eq!(run_group(c, &["some-other-group"], "get_item").status_code(), DENIED);
}

#[test]
fn group_identity_multi_group_union() {
    // A user in BOTH groups gets the union of grants (mirrors multi-role union).
    let c = cfg_groups(serde_json::json!([
        {"name":"sd-everyone","effect":"allow","scope":"specific","tools":"get_item"},
        {"name":"sd-architects","effect":"allow","scope":"specific","tools":"create_item"}
    ]));
    assert_eq!(
        run_group(c.clone(), &["sd-everyone", "sd-architects"], "get_item").status_code(),
        ALLOWED
    );
    assert_eq!(
        run_group(c, &["sd-everyone", "sd-architects"], "create_item").status_code(),
        ALLOWED
    );
}

// --- UC#7: identity-agnostic — APPLICATION / AGENT identity via a SCALAR (string) claim ----------
// An application or agent presents a single-string identity claim (e.g. azp / client_id / appid),
// not an array. The policy must key on it the same way it keys on roles/groups.

/// Auth data with a scalar string identity claim at a nested path (e.g. claims.<claimName> = "<id>").
fn auth_with_scalar_claim(claim_name: &str, value: &str) -> AuthenticationData {
    let props = serde_json::json!({ "claims": { claim_name: value } });
    AuthenticationData::new(Some("app".to_string()), Some(value.to_string()), None, props)
}

fn run_scalar(
    config: serde_json::Value,
    claim_name: &str,
    value: &str,
    tool: &str,
) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(config.to_string())
        .with_http_upstream_from_authority("backend", |_r: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json")
        .with_body(tools_call(tool))
        .with_authentication_data(auth_with_scalar_claim(claim_name, value));
    test.request(req)
}

#[test]
fn application_identity_string_claim_azp() {
    // Application identity: `azp` (client_id) is a SINGLE STRING claim, not an array.
    let c = serde_json::json!({ "enforcement": "enforce", "rejectStatusCode": 403,
        "claims": [ { "claim": "claims.azp", "rules": [{"name":"svc-dedicated","effect":"allow","scope":"specific","tools":"get_item,list_items"}] } ] });
    assert_eq!(
        run_scalar(c.clone(), "azp", "svc-dedicated", "get_item").status_code(),
        ALLOWED,
        "permitted app"
    );
    assert_eq!(
        run_scalar(c.clone(), "azp", "svc-dedicated", "create_item").status_code(),
        DENIED,
        "write denied"
    );
    assert_eq!(
        run_scalar(c, "azp", "unknown-app", "get_item").status_code(),
        DENIED,
        "unknown app denied"
    );
}

#[test]
fn agent_identity_string_claim() {
    // Agent identity presented as a single-string claim (e.g. an agent id).
    let c = serde_json::json!({ "enforcement": "enforce", "rejectStatusCode": 403,
        "claims": [ { "claim": "claims.agent_id", "rules": [{"name":"research-agent","effect":"allow","scope":"specific","tools":"get_item"}] } ] });
    assert_eq!(
        run_scalar(c.clone(), "agent_id", "research-agent", "get_item").status_code(),
        ALLOWED
    );
    assert_eq!(run_scalar(c, "agent_id", "research-agent", "delete_item").status_code(), DENIED);
}

// --- UC#7: MULTI-CLAIM — one proxy restricting across SEVERAL claim attributes at once -----------
// The new `claims` blocks let a SINGLE instance authorize by group AND client_id AND account_type
// AND a specific user, all on one proxy. A token carries whatever facets apply; the engine unions
// the allows across blocks and a matching deny in any block wins. This is the end-to-end WASM proof
// of the "add an array of configurations per claim attribute" design.

/// Auth data carrying an arbitrary set of nested `claims` attributes (each an array of strings),
/// exactly as JWT Validation would expose `principal.properties.claims.<attr>`.
fn auth_with_claims(claims: serde_json::Value) -> AuthenticationData {
    let props = serde_json::json!({ "claims": claims });
    AuthenticationData::new(
        Some("tester".to_string()),
        Some("test-client".to_string()),
        None,
        props,
    )
}

fn run_multi(config: serde_json::Value, claims: serde_json::Value, tool: &str) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(config.to_string())
        .with_http_upstream_from_authority("backend", |_r: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json")
        .with_body(tools_call(tool))
        .with_authentication_data(auth_with_claims(claims));
    test.request(req)
}

/// The UC#7 multi-claim config: one instance, several claim blocks (group / client_id / account_type
/// / specific user), plus a deny-wins kill-switch on a quarantined user.
fn cfg_uc7_multi() -> serde_json::Value {
    serde_json::json!({
        "enforcement": "enforce", "rejectStatusCode": 403,
        "claims": [
            { "claim": "claims.groups", "rules": [
                {"name":"sd-architects","effect":"allow","scope":"all"},
                {"name":"sd-everyone","effect":"allow","scope":"specific","tools":"get_item,list_items"}
            ]},
            { "claim": "claims.client_id", "rules": [
                {"name":"payments-ui","effect":"allow","scope":"specific","tools":"get_item,create_item"},
                {"name":"reconciliation-sa","effect":"allow","scope":"specific","tools":"get_item,list_items"},
                {"name":"research-agent","effect":"allow","scope":"specific","tools":"get_item"}
            ]},
            { "claim": "claims.account_type", "rules": [
                {"name":"human","effect":"allow","scope":"specific","tools":"get_item,list_items"}
            ]},
            { "claim": "claims.preferred_username", "rules": [
                {"name":"alice.santos","effect":"allow","scope":"specific","tools":"get_item,list_items,create_item"},
                {"name":"carol.quarantined","effect":"deny","scope":"all"}
            ]}
        ]
    })
}

#[test]
fn multi_claim_group_dimension_enforces() {
    let c = cfg_uc7_multi();
    // architects group -> all tools
    assert_eq!(
        run_multi(c.clone(), serde_json::json!({"groups":["sd-architects"]}), "delete_item")
            .status_code(),
        ALLOWED
    );
    // everyone group -> read-only
    assert_eq!(
        run_multi(c.clone(), serde_json::json!({"groups":["sd-everyone"]}), "get_item")
            .status_code(),
        ALLOWED
    );
    assert_eq!(
        run_multi(c, serde_json::json!({"groups":["sd-everyone"]}), "create_item").status_code(),
        DENIED
    );
}

#[test]
fn multi_claim_client_id_dimension_enforces() {
    let c = cfg_uc7_multi();
    // application token (client_id only, NO groups) — the single-claim limit is GONE: it's authorized
    // by its own block on the same proxy.
    assert_eq!(
        run_multi(c.clone(), serde_json::json!({"client_id":["payments-ui"]}), "create_item")
            .status_code(),
        ALLOWED
    );
    assert_eq!(
        run_multi(c.clone(), serde_json::json!({"client_id":["payments-ui"]}), "list_items")
            .status_code(),
        DENIED
    );
    // agent token -> get only
    assert_eq!(
        run_multi(c.clone(), serde_json::json!({"client_id":["research-agent"]}), "get_item")
            .status_code(),
        ALLOWED
    );
    assert_eq!(
        run_multi(c, serde_json::json!({"client_id":["research-agent"]}), "create_item")
            .status_code(),
        DENIED
    );
}

#[test]
fn multi_claim_union_across_attributes_in_one_token() {
    // alice presents account_type=human AND preferred_username=alice.santos at once -> union:
    // human gives get/list, her user rule adds create.
    let c = cfg_uc7_multi();
    let alice = serde_json::json!({"account_type":["human"],"preferred_username":["alice.santos"]});
    assert_eq!(
        run_multi(c.clone(), alice.clone(), "list_items").status_code(),
        ALLOWED,
        "from account_type"
    );
    assert_eq!(
        run_multi(c.clone(), alice.clone(), "create_item").status_code(),
        ALLOWED,
        "from user rule"
    );
    assert_eq!(run_multi(c, alice, "delete_item").status_code(), DENIED, "neither grants delete");
}

#[test]
fn multi_claim_deny_wins_across_attributes() {
    // carol is in the all-access architects group, but the deny on her preferred_username wins.
    let c = cfg_uc7_multi();
    let carol = serde_json::json!({"groups":["sd-architects"],"account_type":["human"],"preferred_username":["carol.quarantined"]});
    assert_eq!(
        run_multi(c.clone(), carol, "get_item").status_code(),
        DENIED,
        "deny-wins kill-switch"
    );
    // a non-quarantined architect still gets through
    let bruno = serde_json::json!({"groups":["sd-architects"],"preferred_username":["bruno.lima"]});
    assert_eq!(run_multi(c, bruno, "delete_item").status_code(), ALLOWED);
}

#[test]
fn multi_claim_absent_attribute_is_clean_deny() {
    // a token with NONE of the configured claims -> denied by default (no eval error from the `has` guards).
    let c = cfg_uc7_multi();
    assert_eq!(
        run_multi(c, serde_json::json!({"some_other_claim":["x"]}), "get_item").status_code(),
        DENIED
    );
}

// ---------------------------------------------------------------------------------------------
// Requests the policy cannot evaluate (issues #20, #22): malformed tools/call, JSON-RPC batches,
// unparseable bodies. Enforce => denied with the configured status; observe => logged and passed.
// ---------------------------------------------------------------------------------------------

fn cfg_mode(mode: &str, reject_status: u32) -> serde_json::Value {
    serde_json::json!({
        "enforcement": mode, "rejectStatusCode": reject_status,
        "claims": [ { "claim": "roles", "rules": [
            { "name": "reader", "effect": "allow", "scope": "specific", "tools": "get_item" }
        ] } ]
    })
}

/// POST `body` as the `reader` caller through the wired policy. `None` = bodyless GET.
fn send_raw(mode: &str, body: Option<&[u8]>) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(cfg_mode(mode, 403).to_string())
        .with_http_upstream_from_authority("backend", |_r: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let mut req = UnitHttpRequest::custom(if body.is_some() { "POST" } else { "GET" })
        .with_path("/mcp/")
        .with_authentication_data(auth_with_roles(&["reader"]));
    if let Some(b) = body {
        req = req.with_header("content-type", "application/json").with_body(b.to_vec());
    }
    test.request(req)
}

fn deny_reason(resp: &UnitHttpResponse) -> String {
    let v: serde_json::Value = serde_json::from_slice(resp.body()).expect("deny body is JSON");
    assert_eq!(v["error"], "mcp_access_denied");
    v["reason"].as_str().unwrap_or_default().to_string()
}

const CALL_ALLOWED: &str =
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_item"}}"#;
const CALL_DENIED: &str =
    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_item"}}"#;

#[test]
fn malformed_tools_call_is_denied_in_enforce_and_passed_in_observe() {
    for body in [
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":null}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":123}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":null}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":["get_item"]}}"#,
    ] {
        let denied = send_raw("enforce", Some(body.as_bytes()));
        assert_eq!(denied.status_code(), DENIED, "enforce must deny: {body}");
        assert_eq!(deny_reason(&denied), "invalid_tool_call");
        assert_eq!(send_raw("observe", Some(body.as_bytes())).status_code(), ALLOWED, "{body}");
    }
}

#[test]
fn well_formed_calls_are_unaffected_by_the_malformed_guard() {
    assert_eq!(send_raw("enforce", Some(CALL_ALLOWED.as_bytes())).status_code(), ALLOWED);
    assert_eq!(send_raw("enforce", Some(CALL_DENIED.as_bytes())).status_code(), DENIED);
}

#[test]
fn json_rpc_batches_are_denied_in_enforce_and_passed_in_observe() {
    let allowed_only = format!("[{CALL_ALLOWED}]");
    let denied_only = format!("[{CALL_DENIED}]");
    let mixed = format!("[{CALL_ALLOWED},{CALL_DENIED}]");
    for (label, body) in [
        ("allowed-only", allowed_only.as_str()),
        ("denied-only", denied_only.as_str()),
        ("mixed", mixed.as_str()),
        ("empty", "[]"),
    ] {
        let denied = send_raw("enforce", Some(body.as_bytes()));
        assert_eq!(denied.status_code(), DENIED, "enforce must deny the {label} batch");
        assert_eq!(deny_reason(&denied), "batch_not_permitted", "{label}");
        assert_eq!(
            send_raw("observe", Some(body.as_bytes())).status_code(),
            ALLOWED,
            "observe passes the {label} batch"
        );
    }
}

#[test]
fn unparseable_bodies_are_denied_in_enforce_and_passed_in_observe() {
    for body in [
        &b"garbage"[..],
        b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\"",
        b"123",
        b"\"tools/call\"",
        b"   ",
        b"\x1f\x8b\x08\x00",
    ] {
        let denied = send_raw("enforce", Some(body));
        assert_eq!(denied.status_code(), DENIED, "enforce must deny {body:?}");
        assert_eq!(deny_reason(&denied), "unparseable_body");
        assert_eq!(send_raw("observe", Some(body)).status_code(), ALLOWED, "{body:?}");
    }
}

#[test]
fn bodyless_and_non_tool_requests_still_pass_in_enforce() {
    // GET (open SSE stream) / DELETE (end session) carry no JSON-RPC body.
    assert_eq!(send_raw("enforce", None).status_code(), ALLOWED, "bodyless GET");
    for body in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
    ] {
        assert_eq!(send_raw("enforce", Some(body.as_bytes())).status_code(), ALLOWED, "{body}");
    }
}

#[test]
fn rejection_uses_the_configured_status_code() {
    let mut test = UnitTestBuilder::default()
        .with_config(cfg_mode("enforce", 429).to_string())
        .with_http_upstream_from_authority("backend", |_r: UnitHttpRequest| {
            UnitHttpResponse::new(ALLOWED)
        })
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_body(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}"#)
        .with_authentication_data(auth_with_roles(&["reader"]));
    assert_eq!(test.request(req).status_code(), 429);
}

// ---------------------------------------------------------------------------------------------
// tools/list response leg, end to end: filtered JSON, and fail-closed for SSE / compressed bodies.
// ---------------------------------------------------------------------------------------------

const UPSTREAM_TOOLS: &str =
    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_item"},{"name":"delete_item"}]}}"#;

fn tools_list(upstream: UnitHttpResponse) -> UnitHttpResponse {
    let mut test = UnitTestBuilder::default()
        .with_config(cfg_mode("enforce", 403).to_string())
        .with_backend(move |_r: UnitHttpRequest| upstream.clone())
        .with_entrypoint(mcp_simplified_abac::configure);
    let req = UnitHttpRequest::custom("POST")
        .with_path("/mcp/")
        .with_header("content-type", "application/json")
        .with_body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .with_authentication_data(auth_with_roles(&["reader"]));
    test.request(req)
}

fn tool_names(resp: &UnitHttpResponse) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_slice(resp.body()).expect("JSON body");
    v["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn tools_list_json_is_filtered_to_the_callers_tools() {
    let up = UnitHttpResponse::new(ALLOWED)
        .with_header("content-type", "application/json")
        .with_body(UPSTREAM_TOOLS);
    assert_eq!(tool_names(&tools_list(up)), vec!["get_item"]);
}

#[test]
fn tools_list_sse_response_fails_closed_with_an_empty_list() {
    let sse = format!("event: message\ndata: {UPSTREAM_TOOLS}\n\n");
    let up = UnitHttpResponse::new(ALLOWED)
        .with_header("content-type", "text/event-stream")
        .with_body(sse);
    let resp = tools_list(up);
    assert!(tool_names(&resp).is_empty(), "SSE tools/list must not leak the unfiltered list");
    assert!(!String::from_utf8_lossy(resp.body()).contains("delete_item"));
}

#[test]
fn tools_list_compressed_response_fails_closed_with_an_empty_list() {
    let up = UnitHttpResponse::new(ALLOWED)
        .with_header("content-type", "application/json")
        .with_header("content-encoding", "gzip")
        .with_body(UPSTREAM_TOOLS);
    let resp = tools_list(up);
    assert!(tool_names(&resp).is_empty(), "compressed tools/list must fail closed");
}
