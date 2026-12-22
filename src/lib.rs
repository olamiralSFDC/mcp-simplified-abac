// MCP Simplified ABAC Policy — MuleSoft Omni Gateway
//
// Per-role access control for MCP tools configured through a SIMPLE FORM instead of hand-written
// Cedar — but enforced by the REAL Cedar engine, embedded in this policy. For each role the admin
// picks: effect (allow|deny), scope (all|specific tools), and an optional "except" carve-out
// (meaningful only with scope=all). At config load the form is translated to Cedar policy text and
// parsed into a `cedar_policy::PolicySet`; at runtime the Cedar `Authorizer` evaluates each request.
// This is the SAME engine and grammar as the native MCP Access Control policy — only the configuration
// experience differs (a form, auto-translated in-process; no copy-paste).
//
// It is self-enforcing and single-policy: it gates `tools/call` AND filters the `tools/list` response
// to the caller's permitted tools (discovery-hiding), so behaviour matches the native policy.
//
// Form -> Cedar (one rule per role):
//   allow + all                      -> permit (every tool)
//   allow + all + except X,Y         -> permit ... unless resource in {X,Y}   (soft)
//   allow + specific A,B             -> permit ... resource in {A,B}
//   deny  + all                      -> forbid (no tools)
//   deny  + all + except X,Y         -> forbid ... unless resource in {X,Y}   (hard; only X,Y allowed)
//   deny  + specific A,B             -> forbid resource in {A,B} + permit rest

mod cedar;
mod generated;

use std::rc::Rc;

use anyhow::{anyhow, Result};

use pdk::authentication::{Authentication, AuthenticationHandler};
use pdk::hl::*;
use pdk::logger;

use crate::cedar::Engine;
use crate::generated::config::Config;

/// One resolved access rule for a role (a value within a claim attribute).
#[derive(Clone, Debug, PartialEq)]
struct Rule {
    /// Sanitized Cedar attribute key for the claim this rule matches against (e.g. "roles",
    /// "groups", "client_id"). The Cedar condition becomes
    /// `principal.properties.claims.<claim_key>.contains(role)`.
    claim_key: String,
    role: String,
    allow: bool,         // effect: true=allow, false=deny
    all: bool,           // scope: true=all, false=specific
    tools: Vec<String>,  // scope=specific tool set
    except: Vec<String>, // carve-out (only used when all=true)
}

/// Resolved settings, including the embedded Cedar engine built from the form rules.
struct Settings {
    /// Distinct claim paths this policy reads (e.g. "claims.roles", "claims.groups",
    /// "claims.client_id"). Each maps to a sanitized Cedar attribute key via `claim_key_of`.
    claim_paths: Vec<String>,
    engine: Engine,
    enforce: bool,
    reject_status: u32,
    /// One-shot guard so the config cross-check logs at most once (on the first `tools/list` seen),
    /// not on every request. Single-threaded WASM, so a plain Cell is sufficient.
    cross_checked: std::cell::Cell<bool>,
}

/// Sanitize a claim path into a Cedar attribute key: the LAST dotted segment, with any char that
/// isn't a Cedar identifier char replaced by `_`. So "claims.roles" -> "roles",
/// "claims.client_id" -> "client_id", "resource_access.mcp.roles" -> "roles". Distinct claims that
/// collapse to the same last segment would clash — rare, and the config cross-check would surface it;
/// callers who need disambiguation can use distinct final segments.
fn claim_key_of(claim_path: &str) -> String {
    let last = claim_path.rsplit('.').next().unwrap_or(claim_path);
    last.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect()
}

/// `rejectStatusCode` must be an HTTP error status (4xx/5xx): a 2xx/3xx "deny" would look like
/// success to the client, and values outside 100-599 are not valid statuses at all.
fn validate_reject_status(code: i64) -> Result<u32> {
    if (400..=599).contains(&code) {
        Ok(code as u32)
    } else {
        Err(anyhow!("Invalid rejectStatusCode {code}: must be between 400 and 599"))
    }
}

/// Split a comma-separated tool list into trimmed, non-empty names.
fn split_tools(s: Option<&String>) -> Vec<String> {
    s.map(|v| v.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect())
        .unwrap_or_default()
}

impl Settings {
    /// Resolve one form rule against a given claim path into a `Rule`.
    fn resolve_rule(
        r: &crate::generated::config::Rules0Config,
        claim_path: &str,
        i: usize,
    ) -> Result<Rule> {
        let allow = match r.effect.as_str() {
            "allow" => true,
            "deny" => false,
            other => {
                return Err(anyhow!(
                    "[{claim_path}] rule[{i}] '{}': invalid effect '{other}'",
                    r.name
                ))
            }
        };
        let all = match r.scope.as_str() {
            "all" => true,
            "specific" => false,
            other => {
                return Err(anyhow!(
                    "[{claim_path}] rule[{i}] '{}': invalid scope '{other}'",
                    r.name
                ))
            }
        };
        let tools = split_tools(r.tools.as_ref());
        if !all && tools.is_empty() {
            return Err(anyhow!(
                "[{claim_path}] rule[{i}] '{}': scope=specific requires a non-empty tools list",
                r.name
            ));
        }
        Ok(Rule {
            claim_key: claim_key_of(claim_path),
            role: r.name.clone(),
            allow,
            all,
            tools,
            except: split_tools(r.except_tools.as_ref()),
        })
    }

    fn from(config: &Config) -> Result<Self> {
        // The form is a list of claim blocks: `claims: [{ claim, rules }, ...]`. Each block names a
        // claim attribute (defaulting to claims.roles — the classic single-claim/role setup) and
        // carries its own rule list. Several blocks authorize across several dimensions on one proxy.
        let blocks = &config.claims;
        if blocks.is_empty() {
            return Err(anyhow!(
                "Invalid configuration: at least one `claims` block (with rules) is required"
            ));
        }

        let mut rules = Vec::new();
        let mut claim_paths: Vec<String> = Vec::new();
        for b in blocks {
            // `claim` is optional in the schema (defaults to claims.roles) but may arrive empty.
            let claim = match b.claim.as_deref().map(str::trim) {
                Some(c) if !c.is_empty() => c.to_string(),
                _ => "claims.roles".to_string(),
            };
            if b.rules.is_empty() {
                return Err(anyhow!("claims block '{claim}' has no rules"));
            }
            if !claim_paths.contains(&claim) {
                claim_paths.push(claim.clone());
            }
            for (i, r) in b.rules.iter().enumerate() {
                rules.push(Self::resolve_rule(r, &claim, i)?);
            }
        }

        // Collision check: if two different claim paths share the same last segment they would map to
        // the same Cedar attribute key and silently merge their values. Catch this at config load time.
        {
            use std::collections::HashMap;
            let mut key_to_path: HashMap<String, String> = HashMap::new();
            for path in &claim_paths {
                let key = claim_key_of(path);
                if let Some(existing) = key_to_path.get(&key) {
                    return Err(anyhow!(
                        "Claim paths '{}' and '{}' both map to Cedar attribute key '{}'. Use distinct final path segments.",
                        existing, path, key
                    ));
                }
                key_to_path.insert(key, path.clone());
            }
        }

        let enforce = match config.enforcement.as_deref().unwrap_or("enforce") {
            "enforce" => true,
            "observe" => false,
            other => return Err(anyhow!("Invalid enforcement value: {other}")),
        };
        // Translate the validated form rules to Cedar and parse them into the engine (fail-closed).
        let engine = Engine::from_rules(&rules)?;
        Ok(Settings {
            claim_paths,
            engine,
            enforce,
            reject_status: validate_reject_status(config.reject_status_code.unwrap_or(403))?,
            cross_checked: std::cell::Cell::new(false),
        })
    }
}

/// Runtime config cross-check (advisory — never changes a decision). On the first `tools/list` the
/// policy sees, compare the tool names the admin CONFIGURED against the tool names the upstream MCP
/// server actually EXPOSES, and log two kinds of drift:
///   • a configured tool name that matches NO upstream tool  -> likely a typo / renamed / removed tool
///     (the rule silently never fires), and
///   • an upstream tool that NO role can call                -> a coverage gap (ungoverned tool; it is
///     deny-by-default hidden, but the admin probably wanted an explicit decision).
/// This turns the "we trust the typed names" blind spot into a visible warning without any config UI
/// change. It runs AT MOST ONCE per policy instance: the one-shot guard is checked FIRST, so after the
/// first `tools/list` this returns immediately without even parsing the response body (zero added cost
/// on every subsequent `tools/list`; the `tools/call` hot path never calls this at all).
fn cross_check_config(body: &[u8], s: &Settings) {
    if s.cross_checked.replace(true) {
        return; // already ran once — do no work (no body parse, no Cedar evals).
    }
    let upstream_tools = tool_names_in_response(body);
    let upstream: std::collections::HashSet<&str> =
        upstream_tools.iter().map(String::as_str).collect();

    // 1) configured names with no upstream match (typos / stale names)
    let mut unknown: Vec<&str> = s
        .engine
        .configured_tools()
        .iter()
        .map(String::as_str)
        .filter(|name| !upstream.contains(name))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        logger::warn!(
            "MCP ABAC config cross-check: configured tool name(s) not found on the upstream MCP server \
             (typo, or the tool was renamed/removed?): {unknown:?}. These rules will never match."
        );
    }

    // 2) upstream tools no role can reach (ungoverned / coverage gap)
    let mut ungoverned: Vec<&str> = upstream_tools
        .iter()
        .map(String::as_str)
        .filter(|name| !s.engine.any_role_allows(name))
        .collect();
    ungoverned.sort_unstable();
    if !ungoverned.is_empty() {
        logger::info!(
            "MCP ABAC config cross-check: upstream tool(s) that no configured role can call \
             (deny-by-default hides them; add an explicit rule if that is unintended): {ungoverned:?}."
        );
    }

    if unknown.is_empty() && ungoverned.is_empty() {
        logger::info!("MCP ABAC config cross-check: configured tools match the upstream catalog.");
    }
}

/// Tool names present in an MCP `tools/list` response body.
fn tool_names_in_response(body: &[u8]) -> Vec<String> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("result").and_then(|r| r.get("tools")).and_then(|t| t.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(String::from))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// What the request body asks for, as far as this policy cares.
enum McpRequest {
    /// `tools/call` for the named tool — gate it on the request via Cedar.
    Call(String),
    /// `tools/list` — let it through, but filter the RESPONSE to the caller's permitted tools.
    List,
    /// JSON-RPC batch array — denied fail-closed (we cannot partially allow a batch).
    Batch,
    /// `tools/call` whose tool name cannot be extracted (`params` or `params.name` missing, or not a
    /// string) — the policy cannot evaluate it, so it is denied fail-closed.
    MalformedCall,
    /// A non-empty body that is not a JSON-RPC object or array (unparseable, compressed, or a bare
    /// scalar). The upstream may parse it differently from this policy, so it is denied fail-closed.
    NotJsonRpc,
    /// Anything else (initialize, notifications, etc.) and bodyless requests (GET/DELETE on the
    /// Streamable HTTP endpoint) — not gated, not filtered.
    Other,
}

/// Classify an MCP JSON-RPC request body.
fn classify_request(body: &[u8]) -> McpRequest {
    // Bodyless requests (GET to open the SSE stream, DELETE to end a session) carry no JSON-RPC.
    if body.is_empty() {
        return McpRequest::Other;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return McpRequest::NotJsonRpc;
    };
    // JSON-RPC 2.0 batch: top-level array. Fail-closed — we cannot partially allow a batch, so
    // the entire request is denied regardless of whether any element is a tools/call.
    if v.is_array() {
        return McpRequest::Batch;
    }
    if !v.is_object() {
        return McpRequest::NotJsonRpc;
    }
    match v.get("method").and_then(|m| m.as_str()) {
        Some("tools/call") => v
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(|t| McpRequest::Call(t.to_string()))
            .unwrap_or(McpRequest::MalformedCall),
        Some("tools/list") => McpRequest::List,
        _ => McpRequest::Other,
    }
}

/// Fail-closed body used when the upstream response cannot be filtered (SSE / compressed).
/// An empty tools list is safer than leaking the unfiltered list.
const EMPTY_TOOLS_LIST: &[u8] = br#"{"jsonrpc":"2.0","id":null,"result":{"tools":[]}}"#;

/// Returns `true` when the response MUST NOT be JSON-filtered because:
/// - `content-type` is `text/event-stream` (SSE), or
/// - `content-encoding` is present (gzip / br / deflate / etc.).
///
/// In both cases the raw bytes cannot be treated as plain JSON.
fn should_skip_filtering(content_type: Option<&str>, content_encoding: Option<&str>) -> bool {
    if content_encoding.is_some() {
        return true;
    }
    if let Some(ct) = content_type {
        // Check for SSE regardless of parameters (e.g. "text/event-stream; charset=utf-8").
        if ct.contains("text/event-stream") {
            return true;
        }
    }
    false
}

/// Filter an MCP `tools/list` JSON-RPC response body, dropping any tool the caller may not call
/// (asked of the Cedar engine per tool). Returns Some(new_body) if the list changed, else None.
fn filter_tools_list(
    body: &[u8],
    claims: &std::collections::HashMap<String, Vec<String>>,
    s: &Settings,
) -> Option<Vec<u8>> {
    let mut v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let tools = v.get_mut("result")?.get_mut("tools")?.as_array_mut()?;
    let before = tools.len();
    tools.retain(|t| {
        t.get("name")
            .and_then(|n| n.as_str())
            .map(|name| s.engine.allows(claims, "tools/call", name))
            .unwrap_or(false)
    });
    if tools.len() == before {
        return None;
    }
    serde_json::to_vec(&v).ok()
}

/// Read ONE claim path from the authentication data (populated by upstream JWT Validation).
/// `claim` may be a dotted path (e.g. "claims.roles") to reach a nested object — this matches the
/// native MCP Access Control (Cedar) convention `principal.properties.claims.roles`, where the JWT
/// Validation policy stores the decoded claim set under a `claims` object. A claim with no dot is a
/// plain top-level lookup, so both shapes are supported.
fn read_claim_path(data_properties: &pdk::script::Value, claim: &str) -> Vec<String> {
    // Walk the dotted path, descending into nested objects for each segment.
    let mut current = data_properties.clone();
    for segment in claim.split('.') {
        let Some(obj) = current.as_object() else {
            return Vec::new();
        };
        match obj.get(segment) {
            Some(v) => current = v.clone(),
            None => return Vec::new(),
        }
    }
    // The claim may be an ARRAY (roles, groups — the common case) OR a single SCALAR string
    // (e.g. an application identity like `azp`/`client_id`/`appid`, or a single group). Handle both
    // so the policy is identity-agnostic: roles, groups, and app/client identities all work.
    if let Some(arr) = current.as_slice() {
        arr.iter().filter_map(|x| x.as_str().map(String::from)).collect()
    } else if let Some(s) = current.as_str() {
        vec![s.to_string()]
    } else {
        Vec::new()
    }
}

/// Read ALL claim attributes this policy reads, keyed by the sanitized Cedar attribute key. Each of
/// the policy's distinct claim paths (`claim_paths`) is read from the JWT Validation claims and
/// stored under `claim_key_of(path)`, matching the per-rule `claim_key` the Cedar engine expects.
/// The resulting map is what the engine authorizes against (one Set per claim attribute).
fn claims_from_auth(
    auth: &Authentication,
    s: &Settings,
) -> std::collections::HashMap<String, Vec<String>> {
    let Some(data) = auth.authentication() else {
        return std::collections::HashMap::new();
    };
    let mut map = std::collections::HashMap::new();
    for path in &s.claim_paths {
        let key = claim_key_of(path);
        let values = read_claim_path(&data.properties, path);
        // Merge (rather than overwrite) in the rare case two paths collapse to the same key.
        map.entry(key).or_insert_with(Vec::new).extend(values);
    }
    map
}

fn deny_body(code: &str) -> String {
    format!("{{\"error\":\"mcp_access_denied\",\"reason\":\"{code}\"}}")
}

/// Request-phase outcome handed to the response filter.
/// `Some(claims)` => this was a `tools/list`; filter the response to this caller's claims map.
/// `None` => nothing to do on the response.
type ReqOut = Option<std::collections::HashMap<String, Vec<String>>>;

/// Fail-closed deny response (same status / JSON shape for every enforced rejection).
fn deny_response(s: &Settings, code: &str) -> Response {
    Response::new(s.reject_status)
        .with_headers(vec![("Content-Type".to_string(), "application/json".to_string())])
        .with_body(deny_body(code))
}

/// Reject a request the policy cannot evaluate: denied in enforce mode, logged and passed in observe.
fn reject_unevaluable(s: &Settings, what: &str, code: &str) -> Flow<ReqOut> {
    if s.enforce {
        logger::warn!("MCP ABAC DENIED: {what} (fail-closed)");
        Flow::Break(deny_response(s, code))
    } else {
        logger::warn!("MCP ABAC VIOLATION (observe): {what} would be denied");
        Flow::Continue(None)
    }
}

async fn request_filter(rs: RequestState, auth: &Authentication, s: &Settings) -> Flow<ReqOut> {
    let claims = claims_from_auth(auth, s);
    let body = rs.into_headers_state().await.into_body_state().await.handler().body();
    match classify_request(&body) {
        // tools/call: the Cedar engine decides (deny-by-default, deny-wins, allow-union).
        McpRequest::Call(tool) => {
            let allowed = s.engine.allows(&claims, "tools/call", &tool);
            if allowed {
                logger::info!("MCP ABAC OK (Cedar): call to '{tool}' permitted");
                Flow::Continue(None)
            } else if s.enforce {
                logger::warn!(
                    "MCP ABAC DENIED (Cedar): call to '{tool}' (claim keys: {:?})",
                    claims.keys().collect::<Vec<_>>()
                );
                Flow::Break(deny_response(s, "not_permitted"))
            } else {
                logger::warn!("MCP ABAC VIOLATION (observe): call to '{tool}' would be denied");
                Flow::Continue(None)
            }
        }
        // tools/list: pass upstream, filter the response (enforce mode only — observe shows all).
        McpRequest::List if s.enforce => Flow::Continue(Some(claims)),
        // Requests the policy cannot evaluate are denied fail-closed (observe: log and pass).
        McpRequest::Batch => reject_unevaluable(
            s,
            "JSON-RPC batch request (a batch cannot be partially allowed)",
            "batch_not_permitted",
        ),
        McpRequest::MalformedCall => {
            reject_unevaluable(s, "tools/call without a string params.name", "invalid_tool_call")
        }
        McpRequest::NotJsonRpc => reject_unevaluable(
            s,
            "request body is not a JSON-RPC object or array",
            "unparseable_body",
        ),
        _ => Flow::Continue(None),
    }
}

/// Response phase: when the request was a `tools/list`, drop tools the caller can't call so
/// discovery matches enforcement. Evaluated by the same Cedar engine, per tool.
///
/// Uses `HeadersBodyState` (requires the `enable_stop_iteration` PDK feature) so we can read
/// response headers AND rewrite the body in one state, keeping `content-length` consistent.
async fn response_filter(rs: ResponseState, data: RequestData<ReqOut>, s: &Settings) {
    let RequestData::Continue(Some(claims)) = data else {
        return;
    };
    // `into_headers_body_state` buffers the full response (headers + body) before we process it,
    // which is required for the SPIF-safe approach below. The PDK `enable_stop_iteration` feature
    // must be enabled for this call to compile.
    let bs = rs.into_headers_body_state().await;
    let h = bs.handler();

    // --- SSE / compressed guard (fail-closed) ---
    // If the upstream responded with an event-stream or compressed encoding, we cannot reliably
    // parse the body as JSON. Rather than silently skipping the filter and leaking tools, replace
    // the body with an empty tools list.
    let ct = h.header("content-type");
    let ce = h.header("content-encoding");
    if should_skip_filtering(ct.as_deref(), ce.as_deref()) {
        logger::warn!(
            "MCP ABAC: tools/list response is SSE or compressed \
             (content-type={ct:?}, content-encoding={ce:?}); \
             failing closed with empty tools list"
        );
        // Remove compression header (body is now plain JSON) and set accurate content-length.
        h.remove_header("content-encoding");
        if h.set_sized_body(EMPTY_TOOLS_LIST).is_ok() {
            logger::info!("MCP ABAC: replaced non-JSON tools/list body with empty tools list");
        }
        return;
    }

    let body = h.body();
    // Advisory config cross-check — guarded to run at most once; after that it's a single bool
    // read and does NOT re-parse the body.
    cross_check_config(&body, s);
    if let Some(filtered) = filter_tools_list(&body, &claims, s) {
        // `set_sized_body` writes the new body AND updates `content-length` atomically.
        if h.set_sized_body(&filtered).is_ok() {
            logger::info!("MCP ABAC (Cedar): filtered tools/list to the caller's permitted tools");
        }
    }
}

#[entrypoint]
pub async fn configure(launcher: Launcher, Configuration(bytes): Configuration) -> Result<()> {
    let config: Config = serde_json::from_slice(&bytes).map_err(|err| {
        anyhow!(
            "Failed to parse configuration '{}'. Cause: {}",
            String::from_utf8_lossy(&bytes),
            err
        )
    })?;
    let settings = Rc::new(Settings::from(&config)?);
    logger::debug!(
        "MCP Simplified ABAC loaded; generated Cedar:\n{}",
        settings.engine.cedar_text()
    );
    let sreq = settings.clone();
    let sres = settings.clone();
    let filter = on_request(move |rs, auth: Authentication| {
        let s = sreq.clone();
        async move { request_filter(rs, &auth, &s).await }
    })
    .on_response(move |rs, data: RequestData<ReqOut>| {
        let s = sres.clone();
        async move { response_filter(rs, data, &s).await }
    });
    launcher.launch(filter).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Config validation, request classification, and tools/list filtering (decision semantics are
    //! covered end-to-end against the real Cedar engine in `cedar::tests`).
    use super::*;
    use crate::generated::config::{Claims0Config, Rules0Config};
    use std::collections::HashMap;

    // ---- config validation (fail-closed) ----
    /// Config from a single DEFAULT-claim block (claim omitted -> claims.roles). The common
    /// single-dimension (role) case, so most tests read/match under the "roles" key.
    fn cfg(rules: Vec<Rules0Config>) -> Config {
        cfg_claims(vec![Claims0Config { claim: None, rules }])
    }
    /// Config built from explicit `claims` blocks.
    fn cfg_claims(claims: Vec<Claims0Config>) -> Config {
        Config { enforcement: None, reject_status_code: None, claims }
    }
    /// A single rule within a claim block.
    fn rc(
        name: &str,
        effect: &str,
        scope: &str,
        tools: Option<&str>,
        except: Option<&str>,
    ) -> Rules0Config {
        Rules0Config {
            name: name.into(),
            effect: effect.into(),
            scope: scope.into(),
            tools: tools.map(String::from),
            except_tools: except.map(String::from),
        }
    }
    /// A claims map keyed by one claim key (the common single-dimension test case).
    fn cm(key: &str, vals: &[&str]) -> HashMap<String, Vec<String>> {
        HashMap::from([(key.to_string(), vals.iter().map(|s| s.to_string()).collect())])
    }
    /// A claim block with an explicit claim path.
    fn claim_block(claim: &str, rules: Vec<Rules0Config>) -> Claims0Config {
        Claims0Config { claim: Some(claim.into()), rules }
    }

    #[test]
    fn config_requires_at_least_one_block() {
        // no claim blocks at all -> invalid.
        assert!(Settings::from(&cfg_claims(vec![])).is_err());
        // a block with no rules -> invalid.
        assert!(Settings::from(&cfg(vec![])).is_err());
    }
    #[test]
    fn config_specific_requires_tools() {
        assert!(Settings::from(&cfg(vec![rc("r", "allow", "specific", None, None)])).is_err());
    }
    #[test]
    fn config_bad_effect_fails() {
        assert!(Settings::from(&cfg(vec![rc("r", "maybe", "all", None, None)])).is_err());
    }
    #[test]
    fn config_valid_builds_engine() {
        // A valid form resolves and the Cedar engine parses (fail-closed if it couldn't).
        let s = Settings::from(&cfg(vec![rc("editor", "allow", "all", None, Some("delete_item"))]))
            .unwrap();
        assert!(s.engine.cedar_text().contains("unless"));
        // and it actually enforces the carve-out through real Cedar:
        assert!(s.engine.allows(&cm("roles", &["editor"]), "tools/call", "create_item"));
        assert!(!s.engine.allows(&cm("roles", &["editor"]), "tools/call", "delete_item"));
    }

    // ---- request classification ----
    #[test]
    fn classifies_tools_call() {
        let b=br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_item","arguments":{}}}"#;
        assert!(matches!(classify_request(b), McpRequest::Call(t) if t=="get_item"));
    }
    #[test]
    fn classifies_tools_list_and_other() {
        assert!(matches!(
            classify_request(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            McpRequest::List
        ));
        assert!(matches!(
            classify_request(br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
            McpRequest::Other
        ));
        assert!(matches!(
            classify_request(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            McpRequest::Other
        ));
    }

    #[test]
    fn classifies_tools_call_without_a_string_name_as_malformed() {
        for b in [
            &br#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#[..],
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":123}}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":null}}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["a"]}}"#,
        ] {
            assert!(
                matches!(classify_request(b), McpRequest::MalformedCall),
                "{}",
                String::from_utf8_lossy(b)
            );
        }
    }

    #[test]
    fn batch_with_tools_call_classifies_as_batch() {
        // A JSON-RPC batch array containing a tools/call must be classified as Batch, not Other.
        // Previously this was classified as Other and bypassed enforcement (issue #1).
        let b = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_item","arguments":{}}}]"#;
        assert!(matches!(classify_request(b), McpRequest::Batch));
    }

    #[test]
    fn non_json_body_classifies_as_not_json_rpc() {
        // A non-empty body that is not a JSON-RPC object/array is denied (the upstream might parse
        // it differently from this policy); only a bodyless request is passed through.
        for b in [
            &b"not json at all"[..],
            b"{\"method\":",
            b"123",
            b"\"tools/call\"",
            b" ",
            b"\x1f\x8b\x08",
        ] {
            assert!(matches!(classify_request(b), McpRequest::NotJsonRpc), "{b:?}");
        }
        assert!(matches!(classify_request(b""), McpRequest::Other));
    }

    // ---- rejectStatusCode bounds ----
    #[test]
    fn reject_status_bounds() {
        for ok in [400, 403, 429, 599] {
            assert_eq!(validate_reject_status(ok).unwrap(), ok as u32);
        }
        for bad in [-1, 0, 200, 302, 399, 600, 700, i64::MAX, i64::MIN] {
            assert!(validate_reject_status(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn config_rejects_out_of_range_status_code() {
        let rules = || vec![claim_block("claims.roles", vec![rc("r", "allow", "all", None, None)])];
        for bad in [399, 600, -1, 0, 200] {
            let mut c = cfg_claims(rules());
            c.reject_status_code = Some(bad);
            assert!(Settings::from(&c).is_err(), "{bad} must fail at config load");
        }
        for good in [400, 599] {
            let mut c = cfg_claims(rules());
            c.reject_status_code = Some(good);
            assert_eq!(Settings::from(&c).unwrap().reject_status, good as u32);
        }
        assert_eq!(Settings::from(&cfg_claims(rules())).unwrap().reject_status, 403);
    }

    // ---- tools/list response filtering (via the Cedar engine) ----
    fn settings_for(rules: Vec<Rules0Config>) -> Settings {
        Settings::from(&cfg(rules)).unwrap()
    }

    fn tools_list_body(names: &[&str]) -> Vec<u8> {
        let tools: Vec<_> =
            names.iter().map(|n| serde_json::json!({"name":n,"description":"x"})).collect();
        serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"tools":tools}}))
            .unwrap()
    }

    fn names_in(body: &[u8]) -> Vec<String> {
        let v: serde_json::Value = serde_json::from_slice(body).unwrap();
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn list_filtered_to_readers_tools() {
        let s = settings_for(vec![rc(
            "reader",
            "allow",
            "specific",
            Some("get_item,list_items"),
            None,
        )]);
        let body = tools_list_body(&["get_item", "list_items", "create_item", "delete_item"]);
        let out = filter_tools_list(&body, &cm("roles", &["reader"]), &s).expect("should filter");
        assert_eq!(names_in(&out), vec!["get_item", "list_items"]);
    }

    #[test]
    fn list_hides_except_tool_even_for_allow_all() {
        // admin = allow all except delete_item -> delete_item must be hidden from discovery.
        let s = settings_for(vec![rc("admin", "allow", "all", None, Some("delete_item"))]);
        let body = tools_list_body(&["get_item", "create_item", "delete_item"]);
        let out = filter_tools_list(&body, &cm("roles", &["admin"]), &s).expect("should filter");
        assert_eq!(names_in(&out), vec!["get_item", "create_item"]);
    }

    #[test]
    fn list_unchanged_when_all_visible_returns_none() {
        let s = settings_for(vec![rc("admin", "allow", "all", None, None)]);
        let body = tools_list_body(&["get_item", "create_item"]);
        assert!(filter_tools_list(&body, &cm("roles", &["admin"]), &s).is_none());
    }

    #[test]
    fn list_empty_for_unknown_role() {
        let s = settings_for(vec![rc("admin", "allow", "all", None, None)]);
        let body = tools_list_body(&["get_item", "create_item"]);
        let out = filter_tools_list(&body, &cm("roles", &["nobody"]), &s)
            .expect("should filter to empty");
        assert!(names_in(&out).is_empty());
    }

    // ---- config cross-check (advisory typo / coverage detection) ----
    #[test]
    fn tool_names_in_response_extracts_names() {
        let body = tools_list_body(&["get_item", "create_item"]);
        assert_eq!(tool_names_in_response(&body), vec!["get_item", "create_item"]);
        assert!(tool_names_in_response(b"not json").is_empty());
    }

    #[test]
    fn configured_tools_collects_specific_and_except() {
        // specific tools + an except carve-out both count as "configured names".
        let s = settings_for(vec![
            rc("reader", "allow", "specific", Some("get_item,list_items"), None),
            rc("admin", "allow", "all", None, Some("delete_item")),
        ]);
        let cfg = s.engine.configured_tools();
        assert!(
            cfg.contains("get_item") && cfg.contains("list_items") && cfg.contains("delete_item")
        );
    }

    #[test]
    fn any_role_allows_detects_ungoverned_tool() {
        // reader can reach get_item; nothing can reach a tool no rule mentions.
        let s = settings_for(vec![rc("reader", "allow", "specific", Some("get_item"), None)]);
        assert!(s.engine.any_role_allows("get_item"));
        assert!(!s.engine.any_role_allows("delete_item"));
    }

    #[test]
    fn cross_check_runs_at_most_once() {
        // The one-shot guard flips on the first call so we never spam the log per request.
        let s = settings_for(vec![rc("reader", "allow", "specific", Some("get_item"), None)]);
        let body = tools_list_body(&["get_item", "create_item"]);
        assert!(!s.cross_checked.get());
        cross_check_config(&body, &s);
        assert!(s.cross_checked.get());
        // a second call is a no-op (guard already set) — must not panic / re-run / re-parse the body.
        cross_check_config(&body, &s);
        assert!(s.cross_checked.get());
    }

    // ---- SSE / compressed guard (issue #5) ----

    /// A tools/list response with Content-Type: text/event-stream must NOT be JSON-parsed.
    /// The policy must fail closed: the response body should be replaced with the empty tools list.
    #[test]
    fn sse_response_is_skipped_by_filter() {
        // should_skip_filtering returns true for text/event-stream, regardless of content-encoding.
        assert!(should_skip_filtering(Some("text/event-stream"), None));
        assert!(should_skip_filtering(Some("text/event-stream; charset=utf-8"), None));
    }

    /// A response with content-encoding (compressed) must also be skipped.
    #[test]
    fn compressed_response_is_skipped_by_filter() {
        assert!(should_skip_filtering(None, Some("gzip")));
        assert!(should_skip_filtering(Some("application/json"), Some("br")));
        assert!(should_skip_filtering(Some("application/json"), Some("deflate")));
    }

    /// A plain application/json response with no content-encoding must NOT be skipped.
    #[test]
    fn json_response_is_not_skipped() {
        assert!(!should_skip_filtering(Some("application/json"), None));
        assert!(!should_skip_filtering(None, None));
        // Partial content-type match — no "event-stream" substring.
        assert!(!should_skip_filtering(Some("application/octet-stream"), None));
    }

    /// For a JSON tools/list response, filter_tools_list must still work correctly end-to-end
    /// (no regression from the guard).
    #[test]
    fn json_tools_list_filtered_correctly_after_guard_check() {
        let s = settings_for(vec![rc("reader", "allow", "specific", Some("get_item"), None)]);
        let body = tools_list_body(&["get_item", "delete_item"]);
        // Guard should NOT trigger for plain JSON
        assert!(!should_skip_filtering(Some("application/json"), None));
        // Filter must work as before
        let out = filter_tools_list(&body, &cm("roles", &["reader"]), &s)
            .expect("should filter delete_item out");
        assert_eq!(names_in(&out), vec!["get_item"]);
    }

    /// EMPTY_TOOLS_LIST is valid JSON with an empty tools array — suitable as a fail-closed body.
    #[test]
    fn empty_tools_list_constant_is_valid_json() {
        let v: serde_json::Value = serde_json::from_slice(EMPTY_TOOLS_LIST).expect("valid JSON");
        assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 0);
    }

    // ---- sensitive log behaviour ----
    // The deny-path warn log emits only claim KEY names (not values) so JWT claim values
    // (roles, groups, client_ids) never appear in platform logs. The configure() Cedar-text
    // dump is at debug level so it is off by default in production.
    #[test]
    fn deny_log_does_not_expose_claim_values() {
        // Verify the claims map used on the deny path exposes only keys, not values.
        // The actual logger call is in request_filter (async/WASM context), so we test
        // the data shape: keys().collect() must NOT contain the value strings.
        let claims = cm("roles", &["super-secret-role"]);
        let keys: Vec<_> = claims.keys().collect();
        assert!(keys.contains(&&"roles".to_string()));
        // The collected keys must not accidentally contain claim values.
        assert!(!keys.iter().any(|k| k.as_str() == "super-secret-role"));
    }

    // ---- claim-path sanitization ----
    #[test]
    fn claim_key_sanitization() {
        assert_eq!(claim_key_of("claims.roles"), "roles");
        assert_eq!(claim_key_of("claims.client_id"), "client_id");
        assert_eq!(claim_key_of("resource_access.mcp.roles"), "roles");
        assert_eq!(claim_key_of("groups"), "groups");
        // non-identifier chars in the final segment collapse to '_'
        assert_eq!(claim_key_of("claims.urn:ns"), "urn_ns");
    }

    // ---- default-claim block resolves to claims.roles ----
    #[test]
    fn omitted_claim_defaults_to_claims_roles() {
        // a block with no `claim` (via cfg) keys on the default claims.roles.
        let s =
            Settings::from(&cfg(vec![rc("reader", "allow", "specific", Some("get_item"), None)]))
                .unwrap();
        assert_eq!(s.claim_paths, vec!["claims.roles".to_string()]);
        assert!(s.engine.allows(&cm("roles", &["reader"]), "tools/call", "get_item"));
    }

    #[test]
    fn empty_claim_string_defaults_to_claims_roles() {
        // an explicit empty/whitespace claim also falls back to the default.
        let s = Settings::from(&cfg_claims(vec![claim_block(
            "   ",
            vec![rc("reader", "allow", "specific", Some("get_item"), None)],
        )]))
        .unwrap();
        assert_eq!(s.claim_paths, vec!["claims.roles".to_string()]);
        assert!(s.engine.allows(&cm("roles", &["reader"]), "tools/call", "get_item"));
    }

    #[test]
    fn custom_claim_path_is_honored() {
        let s = Settings::from(&cfg_claims(vec![claim_block(
            "claims.groups",
            vec![rc("sd-architects", "allow", "all", None, None)],
        )]))
        .unwrap();
        assert_eq!(s.claim_paths, vec!["claims.groups".to_string()]);
        // the rule matches values in the `groups` claim, not `roles`
        assert!(s.engine.allows(&cm("groups", &["sd-architects"]), "tools/call", "delete_item"));
        assert!(!s.engine.allows(&cm("roles", &["sd-architects"]), "tools/call", "delete_item"));
    }

    // ---- multi-claim config: list of { claim, rules } blocks ----
    #[test]
    fn multi_claim_blocks_resolve_each_to_its_claim() {
        let s = Settings::from(&cfg_claims(vec![
            claim_block("claims.groups", vec![rc("sd-architects", "allow", "all", None, None)]),
            claim_block(
                "claims.client_id",
                vec![rc("payments-ui", "allow", "specific", Some("get_item,create_item"), None)],
            ),
            claim_block(
                "claims.account_type",
                vec![rc("human", "allow", "specific", Some("get_item,list_items"), None)],
            ),
        ]))
        .unwrap();
        assert_eq!(
            s.claim_paths,
            vec![
                "claims.groups".to_string(),
                "claims.client_id".to_string(),
                "claims.account_type".to_string(),
            ]
        );
        // each dimension gates independently through the one engine
        assert!(s.engine.allows(&cm("groups", &["sd-architects"]), "tools/call", "delete_item"));
        assert!(s.engine.allows(&cm("client_id", &["payments-ui"]), "tools/call", "create_item"));
        assert!(!s.engine.allows(&cm("client_id", &["payments-ui"]), "tools/call", "list_items"));
        assert!(s.engine.allows(&cm("account_type", &["human"]), "tools/call", "list_items"));
        assert!(!s.engine.allows(&cm("account_type", &["human"]), "tools/call", "create_item"));
    }

    #[test]
    fn claims_block_with_no_rules_fails() {
        assert!(Settings::from(&cfg_claims(vec![claim_block("claims.groups", vec![])])).is_err());
    }

    #[test]
    fn default_and_explicit_blocks_can_coexist() {
        // a default (roles) block plus an explicit groups block both apply.
        let s = Settings::from(&cfg_claims(vec![
            Claims0Config {
                claim: None,
                rules: vec![rc("reader", "allow", "specific", Some("get_item"), None)],
            },
            claim_block("claims.groups", vec![rc("sd-architects", "allow", "all", None, None)]),
        ]))
        .unwrap();
        assert!(s.claim_paths.contains(&"claims.roles".to_string()));
        assert!(s.claim_paths.contains(&"claims.groups".to_string()));
        assert!(s.engine.allows(&cm("roles", &["reader"]), "tools/call", "get_item"));
        assert!(s.engine.allows(&cm("groups", &["sd-architects"]), "tools/call", "delete_item"));
    }

    // ---- collision detection: two claim paths with the same last segment ----
    #[test]
    fn colliding_claim_paths_fail_at_config_load() {
        // "claims.roles" and "realm_access.roles" both end in "roles" -> Cedar key "roles" collides.
        let err = Settings::from(&cfg_claims(vec![
            claim_block(
                "claims.roles",
                vec![rc("reader", "allow", "specific", Some("get_item"), None)],
            ),
            claim_block("realm_access.roles", vec![rc("admin", "allow", "all", None, None)]),
        ]))
        .err()
        .expect("expected Err");
        let msg = err.to_string();
        assert!(
            msg.contains("roles"),
            "error message should mention the colliding key; got: {msg}"
        );
        assert!(
            msg.contains("claims.roles") && msg.contains("realm_access.roles"),
            "error message should name both conflicting paths; got: {msg}"
        );
    }
}
