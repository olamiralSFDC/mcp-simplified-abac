// Embedded Cedar engine.
//
// The Simplified ABAC form is translated into Cedar policy text at config load (`generate`), parsed
// into a real `cedar_policy::PolicySet`, and evaluated by the real Cedar `Authorizer` at runtime
// (`Engine::allows`). This is the SAME engine and the SAME policy grammar that MuleSoft's stock
// `mcp-access-control` policy uses — the only difference is that the admin configures a simple form
// instead of hand-writing the Cedar.
//
// Entity model (mirrors the stock policy's expectations):
//   principal  User::"caller"  with attrs { properties: { claims: { <claim_key>: Set<String>, .. } } }
//              — one Set per claim attribute (roles, groups, client_id, …); multi-claim support.
//   action     Action::"tools/call" | Action::"tools/list" | Action::"initialize"
//   resource   Tool::"<tool-name>"
//
// Form -> Cedar (one or two statements per role):
//   allow + all                -> permit when contains(R)
//   allow + all + except X,Y   -> permit when contains(R) unless (resource in {X,Y})   (SOFT)
//   allow + specific A,B       -> permit when contains(R) && (resource in {A,B})
//   deny  + all                -> forbid when contains(R)                               (HARD)
//   deny  + all + except X,Y   -> forbid when contains(R) unless (resource in {X,Y})    (HARD)
//   deny  + specific A,B       -> forbid when contains(R) && (resource in {A,B})  +  permit when contains(R)
// Plus a base rule: permit when action in { initialize, tools/list }.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use anyhow::{anyhow, Result};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityUid, Policy, PolicySet, Request,
    RestrictedExpression,
};

use crate::Rule;

/// Escape a string for embedding inside a Cedar double-quoted literal.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The Cedar path for a rule's claim attribute: `principal.properties.claims.<claim_key>`.
/// Each rule matches a value within its own claim attribute, so one policy can span several
/// attributes (roles, groups, client_id, …). The map of claim_key -> Set<String> is carried on
/// the principal entity (see `principal`).
fn roles_path(claim_key: &str) -> String {
    format!("principal.properties.claims.{claim_key}")
}

/// `(resource == Tool::"a" || resource == Tool::"b")` for a non-empty tool list.
fn resource_match(tools: &[String]) -> String {
    let parts: Vec<String> = tools
        .iter()
        .map(|t| format!("resource == Tool::\"{}\"", esc(t)))
        .collect();
    format!("({})", parts.join(" || "))
}

/// Cedar rule(s) for a single role rule (0..2 statements).
fn rules_for(rule: &Rule) -> Vec<String> {
    let role = esc(&rule.role);
    // `has` guards against the attribute being absent on the principal (a caller whose token
    // lacks this claim) — without it Cedar raises an evaluation error (which fails closed, but the
    // `has` keeps it a clean `false`). Then match the value within that claim's Set.
    let path = roles_path(&rule.claim_key);
    let contains = format!(
        "principal.properties.claims has {} && {path}.contains(\"{role}\")",
        rule.claim_key
    );
    let call = "action == Action::\"tools/call\"";
    let mut out = Vec::new();
    match (rule.allow, rule.all) {
        (true, true) => {
            if rule.except.is_empty() {
                out.push(format!(
                    "permit(principal, {call}, resource) when {{ {contains} }};"
                ));
            } else {
                out.push(format!(
                    "permit(principal, {call}, resource) when {{ {contains} }} unless {{ {} }};",
                    resource_match(&rule.except)
                ));
            }
        }
        (true, false) => out.push(format!(
            "permit(principal, {call}, resource) when {{ {contains} && {} }};",
            resource_match(&rule.tools)
        )),
        (false, true) => {
            if rule.except.is_empty() {
                out.push(format!(
                    "forbid(principal, {call}, resource) when {{ {contains} }};"
                ));
            } else {
                // "deny all EXCEPT X,Y" = only X,Y allowed for this role: HARD-forbid everything but
                // the carve-out, AND permit the carve-out (Cedar is deny-by-default, so the forbid
                // alone would leave X,Y un-permitted = denied).
                out.push(format!(
                    "forbid(principal, {call}, resource) when {{ {contains} }} unless {{ {} }};",
                    resource_match(&rule.except)
                ));
                out.push(format!(
                    "permit(principal, {call}, resource) when {{ {contains} && {} }};",
                    resource_match(&rule.except)
                ));
            }
        }
        (false, false) => {
            out.push(format!(
                "forbid(principal, {call}, resource) when {{ {contains} && {} }};",
                resource_match(&rule.tools)
            ));
            out.push(format!(
                "permit(principal, {call}, resource) when {{ {contains} }};"
            ));
        }
    }
    out
}

/// Base rule: discovery/handshake allowed for everyone (the stock policy does the same).
fn base_rule() -> String {
    "permit(principal, action, resource) when { action == Action::\"initialize\" || action == Action::\"tools/list\" };".to_string()
}

/// Full ordered Cedar text for a set of resolved form rules. Cedar is order-independent (forbid wins),
/// so ordering is only for readability/debuggability.
pub(crate) fn generate(rules: &[Rule]) -> Vec<String> {
    let mut out = vec![base_rule()];
    for r in rules {
        out.extend(rules_for(r));
    }
    out
}

/// The embedded Cedar engine: a parsed PolicySet + authorizer, built once at config load.
pub(crate) struct Engine {
    policies: PolicySet,
    authorizer: Authorizer,
    cedar_text: String,
    /// Tool names the admin named explicitly in the form (union of every rule's `tools` + `except`).
    /// Used by the runtime config cross-check to flag names that no upstream tool matches (typos).
    configured_tools: HashSet<String>,
    /// Distinct (claim_key, role) pairs referenced by the form rules — so the cross-check can ask
    /// "can ANY configured identity call X?" across every claim attribute.
    identities: Vec<(String, String)>,
    /// Distinct claim keys referenced by any rule (so the principal carries every needed attribute,
    /// even empty, keeping `has` checks well-defined).
    claim_keys: Vec<String>,
}

impl Engine {
    /// Translate the form rules to Cedar and parse them into a PolicySet. Fails closed on any Cedar
    /// parse error (so a bad translation can never silently under-enforce).
    pub(crate) fn from_rules(rules: &[Rule]) -> Result<Self> {
        let statements = generate(rules);
        let cedar_text = statements.join("\n");
        let mut policies = PolicySet::new();
        for (i, stmt) in statements.iter().enumerate() {
            let p = Policy::from_str(stmt)
                .map_err(|e| anyhow!("generated Cedar rule {i} failed to parse: {e} :: {stmt}"))?;
            policies
                .add(p.new_id(format!("p{i}").parse().unwrap()))
                .map_err(|e| anyhow!("could not add Cedar rule {i}: {e}"))?;
        }
        // Collect the tool names the admin named explicitly, and the distinct roles, for the runtime
        // config cross-check. `scope=all` rules name no tools (except carve-outs), so this is the set
        // of names that SHOULD correspond to real upstream tools.
        let mut configured_tools = HashSet::new();
        let mut identities: Vec<(String, String)> = Vec::new();
        let mut claim_keys: Vec<String> = Vec::new();
        for r in rules {
            for t in r.tools.iter().chain(r.except.iter()) {
                configured_tools.insert(t.clone());
            }
            let pair = (r.claim_key.clone(), r.role.clone());
            if !identities.contains(&pair) {
                identities.push(pair);
            }
            if !claim_keys.contains(&r.claim_key) {
                claim_keys.push(r.claim_key.clone());
            }
        }
        Ok(Engine {
            policies,
            authorizer: Authorizer::new(),
            cedar_text,
            configured_tools,
            identities,
            claim_keys,
        })
    }

    /// The generated Cedar (for logging/debug/doc).
    pub(crate) fn cedar_text(&self) -> &str {
        &self.cedar_text
    }

    /// Tool names the admin named explicitly in the form (for the config cross-check).
    pub(crate) fn configured_tools(&self) -> &HashSet<String> {
        &self.configured_tools
    }

    /// True if ANY configured identity (claim_key + value) is permitted to call `tool` (used to
    /// detect ungoverned upstream tools — tools no rule can reach across any claim attribute).
    pub(crate) fn any_role_allows(&self, tool: &str) -> bool {
        self.identities.iter().any(|(claim_key, role)| {
            let map = HashMap::from([(claim_key.clone(), vec![role.clone()])]);
            self.allows(&map, "tools/call", tool)
        })
    }

    /// Build the caller principal entity carrying { properties: { claims: { <key>: Set<String>, .. } } }.
    /// Every claim key referenced by the policy is materialised (as an empty Set if the caller lacks
    /// it) so the generated `has` guards evaluate cleanly.
    fn principal(&self, claims: &HashMap<String, Vec<String>>) -> Result<(EntityUid, Entities)> {
        let uid =
            EntityUid::from_str("User::\"caller\"").map_err(|e| anyhow!("principal uid: {e}"))?;
        // Union of the policy's claim keys and whatever the caller actually presents.
        let mut keys: Vec<String> = self.claim_keys.clone();
        for k in claims.keys() {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
        let claim_fields = keys.into_iter().map(|key| {
            let vals = claims.get(&key).cloned().unwrap_or_default();
            let set = RestrictedExpression::new_set(
                vals.into_iter().map(RestrictedExpression::new_string),
            );
            (key, set)
        });
        let claims_rec = RestrictedExpression::new_record(claim_fields)
            .map_err(|e| anyhow!("claims record: {e}"))?;
        let properties = RestrictedExpression::new_record([("claims".to_string(), claims_rec)])
            .map_err(|e| anyhow!("properties record: {e}"))?;
        let attrs = HashMap::from([("properties".to_string(), properties)]);
        let principal = Entity::new(uid.clone(), attrs, HashSet::new())
            .map_err(|e| anyhow!("principal entity: {e}"))?;
        let entities = Entities::empty()
            .add_entities([principal], None)
            .map_err(|e| anyhow!("entities: {e}"))?;
        Ok((uid, entities))
    }

    /// Authorize `action` on `Tool::"tool"` for a caller whose claims are given as a map of
    /// claim_key -> values. Returns true iff Allow. Any internal error fails CLOSED.
    pub(crate) fn allows(
        &self,
        claims: &HashMap<String, Vec<String>>,
        action: &str,
        tool: &str,
    ) -> bool {
        let (principal_uid, entities) = match self.principal(claims) {
            Ok(x) => x,
            Err(_) => return false,
        };
        let action_uid = match EntityUid::from_str(&format!("Action::\"{}\"", esc(action))) {
            Ok(a) => a,
            Err(_) => return false,
        };
        let resource_uid = match EntityUid::from_str(&format!("Tool::\"{}\"", esc(tool))) {
            Ok(r) => r,
            Err(_) => return false,
        };
        let req = match Request::new(
            principal_uid,
            action_uid,
            resource_uid,
            Context::empty(),
            None,
        ) {
            Ok(r) => r,
            Err(_) => return false,
        };
        let resp = self
            .authorizer
            .is_authorized(&req, &self.policies, &entities);
        resp.decision() == Decision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(role: &str, effect: &str, scope: &str, tools: &str, except: &str) -> Rule {
        rule_c("roles", role, effect, scope, tools, except)
    }

    /// Rule with an explicit claim key (for multi-claim tests).
    fn rule_c(
        claim_key: &str,
        role: &str,
        effect: &str,
        scope: &str,
        tools: &str,
        except: &str,
    ) -> Rule {
        Rule {
            claim_key: claim_key.into(),
            role: role.into(),
            allow: effect == "allow",
            all: scope == "all",
            tools: tools
                .split(',')
                .filter(|t| !t.is_empty())
                .map(String::from)
                .collect(),
            except: except
                .split(',')
                .filter(|t| !t.is_empty())
                .map(String::from)
                .collect(),
        }
    }

    fn engine(rules: Vec<Rule>) -> Engine {
        Engine::from_rules(&rules).expect("cedar should parse")
    }

    /// Build a claims map carrying `roles` under the default "roles" key (legacy-style tests).
    fn r(roles: &[&str]) -> HashMap<String, Vec<String>> {
        HashMap::from([(
            "roles".to_string(),
            roles.iter().map(|s| s.to_string()).collect(),
        )])
    }

    /// Build a claims map from (claim_key, values) pairs (multi-claim tests).
    fn claims(pairs: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(k, vs)| (k.to_string(), vs.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    // ---- generation grammar ----
    #[test]
    fn allow_specific_grammar() {
        let c = rules_for(&rule(
            "reader",
            "allow",
            "specific",
            "get_item,list_items",
            "",
        ));
        assert_eq!(c[0],
            "permit(principal, action == Action::\"tools/call\", resource) when { principal.properties.claims has roles && principal.properties.claims.roles.contains(\"reader\") && (resource == Tool::\"get_item\" || resource == Tool::\"list_items\") };");
    }

    #[test]
    fn grammar_uses_the_rules_claim_key() {
        // a rule on the `groups` claim must target principal.properties.claims.groups
        let c = rules_for(&rule_c("groups", "sd-architects", "allow", "all", "", ""));
        assert!(c[0].contains("principal.properties.claims has groups"));
        assert!(c[0].contains("principal.properties.claims.groups.contains(\"sd-architects\")"));
        assert!(!c[0].contains("claims.roles"));
    }

    #[test]
    fn allow_all_except_is_soft_unless_not_forbid() {
        let c = rules_for(&rule("admin", "allow", "all", "", "delete_item"));
        assert_eq!(c.len(), 1);
        assert!(c[0].starts_with("permit(") && !c[0].contains("forbid"));
        assert!(c[0].contains("unless { (resource == Tool::\"delete_item\") }"));
    }

    #[test]
    fn deny_specific_emits_forbid_plus_permit_rest() {
        let c = rules_for(&rule("editor", "deny", "specific", "delete_item", ""));
        assert_eq!(c.len(), 2);
        assert!(c[0].starts_with("forbid(") && c[1].starts_with("permit("));
    }

    // ---- real Cedar engine decisions ----
    #[test]
    fn reader_allow_specific() {
        let e = engine(vec![rule(
            "reader",
            "allow",
            "specific",
            "get_item,list_items",
            "",
        )]);
        assert!(e.allows(&r(&["reader"]), "tools/call", "get_item"));
        assert!(e.allows(&r(&["reader"]), "tools/call", "list_items"));
        assert!(!e.allows(&r(&["reader"]), "tools/call", "create_item"));
    }

    #[test]
    fn deny_by_default_no_matching_role() {
        let e = engine(vec![rule("admin", "allow", "all", "", "")]);
        assert!(!e.allows(&r(&["nobody"]), "tools/call", "get_item"));
    }

    #[test]
    fn allow_all_except_delete() {
        let e = engine(vec![rule("admin", "allow", "all", "", "delete_item")]);
        assert!(e.allows(&r(&["admin"]), "tools/call", "create_item"));
        assert!(!e.allows(&r(&["admin"]), "tools/call", "delete_item"));
    }

    #[test]
    fn multi_role_union() {
        let e = engine(vec![
            rule("reader", "allow", "specific", "get_item", ""),
            rule("editor", "allow", "specific", "create_item", ""),
        ]);
        assert!(e.allows(&r(&["reader", "editor"]), "tools/call", "create_item"));
        assert!(e.allows(&r(&["reader", "editor"]), "tools/call", "get_item"));
        assert!(!e.allows(&r(&["reader", "editor"]), "tools/call", "delete_item"));
    }

    #[test]
    fn deny_wins_over_allow() {
        let e = engine(vec![
            rule("poweruser", "allow", "all", "", ""),
            rule("restricted", "deny", "specific", "delete_item", ""),
        ]);
        assert!(!e.allows(
            &r(&["poweruser", "restricted"]),
            "tools/call",
            "delete_item"
        ));
        assert!(e.allows(&r(&["poweruser", "restricted"]), "tools/call", "get_item"));
    }

    #[test]
    fn deny_all_except_permits_only_carveout() {
        let e = engine(vec![rule("svc", "deny", "all", "", "get_item")]);
        assert!(e.allows(&r(&["svc"]), "tools/call", "get_item"));
        assert!(!e.allows(&r(&["svc"]), "tools/call", "create_item"));
    }

    #[test]
    fn discovery_actions_allowed_for_all() {
        let e = engine(vec![rule("reader", "allow", "specific", "get_item", "")]);
        // tools/list + initialize are permitted regardless of role (base rule)
        assert!(e.allows(&r(&["nobody"]), "tools/list", "get_item"));
        assert!(e.allows(&r(&["nobody"]), "initialize", "get_item"));
    }

    // ---- MULTI-CLAIM: rules across different claim attributes in ONE engine ----
    #[test]
    fn multi_claim_each_attribute_gates_independently() {
        let e = engine(vec![
            rule_c("groups", "sd-architects", "allow", "all", "", ""),
            rule_c(
                "client_id",
                "payments-ui",
                "allow",
                "specific",
                "get_item,create_item",
                "",
            ),
            rule_c(
                "account_type",
                "human",
                "allow",
                "specific",
                "get_item,list_items",
                "",
            ),
        ]);
        // a caller presenting groups=sd-architects → all tools
        assert!(e.allows(
            &claims(&[("groups", &["sd-architects"])]),
            "tools/call",
            "delete_item"
        ));
        // a caller presenting client_id=payments-ui → only get/create
        assert!(e.allows(
            &claims(&[("client_id", &["payments-ui"])]),
            "tools/call",
            "create_item"
        ));
        assert!(!e.allows(
            &claims(&[("client_id", &["payments-ui"])]),
            "tools/call",
            "list_items"
        ));
        // a caller presenting account_type=human → get/list only
        assert!(e.allows(
            &claims(&[("account_type", &["human"])]),
            "tools/call",
            "list_items"
        ));
        assert!(!e.allows(
            &claims(&[("account_type", &["human"])]),
            "tools/call",
            "create_item"
        ));
    }

    #[test]
    fn multi_claim_union_across_attributes_in_one_token() {
        // one token carrying account_type=human AND groups=sd-everyone → union of the two allows.
        let e = engine(vec![
            rule_c("account_type", "human", "allow", "specific", "get_item", ""),
            rule_c(
                "groups",
                "sd-everyone",
                "allow",
                "specific",
                "list_items",
                "",
            ),
        ]);
        let tok = claims(&[("account_type", &["human"]), ("groups", &["sd-everyone"])]);
        assert!(e.allows(&tok, "tools/call", "get_item")); // from account_type
        assert!(e.allows(&tok, "tools/call", "list_items")); // from groups
        assert!(!e.allows(&tok, "tools/call", "delete_item"));
    }

    #[test]
    fn multi_claim_deny_wins_across_attributes() {
        // group grants all, but an explicit deny on the user claim overrides it (deny-wins globally).
        let e = engine(vec![
            rule_c("groups", "sd-architects", "allow", "all", "", ""),
            rule_c("user", "carol.quarantined", "deny", "all", "", ""),
        ]);
        let carol = claims(&[
            ("groups", &["sd-architects"]),
            ("user", &["carol.quarantined"]),
        ]);
        assert!(!e.allows(&carol, "tools/call", "get_item"));
        // a different architect (no deny) still gets access
        let bruno = claims(&[("groups", &["sd-architects"]), ("user", &["bruno.lima"])]);
        assert!(bruno.len() == 2 && e.allows(&bruno, "tools/call", "delete_item"));
    }

    #[test]
    fn missing_claim_attribute_is_clean_deny_not_error() {
        // policy references client_id, but the caller's token only has groups → no match, denied
        // (the `has` guard keeps it a clean false rather than a Cedar eval error).
        let e = engine(vec![rule_c(
            "client_id",
            "payments-ui",
            "allow",
            "all",
            "",
            "",
        )]);
        assert!(!e.allows(
            &claims(&[("groups", &["sd-everyone"])]),
            "tools/call",
            "get_item"
        ));
    }
}
