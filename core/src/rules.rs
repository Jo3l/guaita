// SPDX-License-Identifier: GPL-3.0-only
//! Motor de acciones: reglas que vigilan las peticiones que pasan por el core y actúan sobre
//! ellas (bloquear, responder, redirigir, banear o solo registrar).
//!
//! Dos familias en el mismo modelo, porque en la práctica son la misma cosa:
//!
//! - **Por atributos**: se evalúan al recibir la petición (método, ruta, query, agente).
//! - **Por comportamiento**: se evalúan al recibir la respuesta (status) y cuentan por IP en una
//!   ventana deslizante, como `findtime`/`maxretry`/`bantime` de fail2ban.
//!
//! Las reglas `builtin` vienen sembradas de serie (exploits comunes, escáneres, fuerza bruta en
//! login). Se pueden desactivar o editar, pero no borrar: son la documentación viva de lo que se
//! puede hacer con el motor.
//!
//! El estado vivo (contadores, bans, últimas muestras) está en memoria; las reglas y los bans se
//! persisten en JSON junto a `hosts.json` para sobrevivir a un reinicio.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::flows::FlowSummary;

/// Tope de reglas: más que esto no se revisa en el camino caliente.
pub const MAX_RULES: usize = 200;
/// Tope de claves (regla, IP) en seguimiento. 100k ≈ 12 MB, el presupuesto del informe.
pub const MAX_TRACKED: usize = 100_000;
/// Muestras de actividad que guarda el panel.
const MAX_HITS: usize = 500;
/// Cuerpo máximo que se bufferiza para una reescritura dom por defecto.
pub const DOM_DEFAULT_BYTES: u64 = 1024 * 1024;
/// Techo duro: por encima de esto no se reescribe, se deja pasar (la memoria manda).
pub const DOM_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Evidencias que se adjuntan a un ban.
const EVIDENCE: usize = 5;
/// Una ventana mínima y máxima razonables; por debajo no hay señal, por encima es memoria tirada.
const MIN_WINDOW_S: u64 = 5;
const MAX_WINDOW_S: u64 = 7 * 24 * 3600;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn day_index() -> u64 {
    now_ms() / 86_400_000
}

// ---------------------------------------------------------------------------------------------
// Modelo
// ---------------------------------------------------------------------------------------------

/// Qué hace la regla cuando dispara.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// `403` sin cuerpo: puerta cerrada.
    Block,
    /// Status y cuerpo propios.
    Status,
    /// Redirección con `Location`.
    Redirect,
    /// Blocklist con TTL (y escalado por reincidencia).
    Ban,
    /// Solo cuenta y deja evidencia en el panel.
    Log,
    /// Reescribe el cuerpo de la respuesta (HTML/texto): añade un script, cambia un texto…
    Dom,
}

impl ActionKind {
    pub fn label(self) -> &'static str {
        match self {
            ActionKind::Block => "Bloquear",
            ActionKind::Status => "Responder",
            ActionKind::Redirect => "Redirigir",
            ActionKind::Ban => "Banear",
            ActionKind::Log => "Registrar",
            ActionKind::Dom => "Reescribir",
        }
    }

    fn can_run_on_response(self) -> bool {
        matches!(self, ActionKind::Ban | ActionKind::Log)
    }
}

/// Condiciones. Una lista de `status` no vacía convierte la regla en «de respuesta».
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Conditions {
    /// Regex sobre la ruta (sin query). Vacío = cualquiera.
    #[serde(default)]
    pub path: String,
    /// Regex sobre la query string.
    #[serde(default)]
    pub query: String,
    /// Método exacto (`POST`); vacío = cualquiera.
    #[serde(default)]
    pub method: String,
    /// Regex sobre `User-Agent`.
    #[serde(default)]
    pub agent: String,
    /// Status de respuesta que cuentan. No vacío = regla de respuesta.
    #[serde(default)]
    pub status: Vec<u16>,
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
    }
}

/// Efecto concreto.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub kind: ActionKind,
    /// Para `status` y `redirect`.
    #[serde(default)]
    pub status: u16,
    /// Cuerpo de la respuesta para `status`.
    #[serde(default)]
    pub body: String,
    /// Destino de la redirección.
    #[serde(default)]
    pub to: String,
    /// Regex sobre el cuerpo de la respuesta (solo `dom`).
    #[serde(default)]
    pub find: String,
    /// Sustitución para `find`; admite `$1`, `$2`… de los grupos.
    #[serde(default)]
    pub replace: String,
    /// Tope de cuerpo que se reescribe. 0 = 1 MiB.
    #[serde(default)]
    pub max_bytes: u64,
    /// Duración base del ban.
    #[serde(default = "default_ttl")]
    pub ttl_s: u64,
    /// Escalado por reincidencia: 1er ban, 2º, 3º… Si se acaba la lista, se usa `ttl_s`.
    #[serde(default = "default_escalate")]
    pub escalate: Vec<u64>,
    /// Tope de bans automáticos por día para una misma IP (0 = sin tope).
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

/// Una regla tal como viaja por la API y se persiste.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Cuenta y muestra lo que habría hecho, sin bloquear nada.
    #[serde(default)]
    pub dry_run: bool,
    /// Semilla de serie. No se borra.
    #[serde(default)]
    pub builtin: bool,
    /// Revisión del texto de serie. Si el fichero trae una más vieja, al arrancar se refrescan
    /// nombre y descripción: son texto de producto, no datos del usuario.
    #[serde(default)]
    pub builtin_rev: u32,
    /// Host al que se limita la regla. Vacío = todos.
    #[serde(default)]
    pub host_id: String,
    #[serde(default)]
    pub when: Conditions,
    /// Umbral de impactos dentro de `window_s` para disparar. 0 = a la primera.
    #[serde(default)]
    pub threshold: u32,
    /// Ventana deslizante en segundos.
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

/// Campos opcionales para `PATCH /api/rules/{id}`: lo que no llega no se toca.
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

impl Rule {
    /// Regla de biblioteca: se activa por host con un `Binding`.
    fn is_global(&self) -> bool {
        self.host_id.trim().is_empty()
    }

    fn is_dom(&self) -> bool {
        self.action.kind == ActionKind::Dom
    }

    /// Regla de respuesta en el sentido fail2ban (status + ban/log). Una regla dom puede
    /// llevar status, pero solo como filtro de qué respuestas reescribe.
    fn is_response_rule(&self) -> bool {
        !self.when.status.is_empty() && !self.is_dom()
    }

    /// Regla fijada a un host concreto desde la API (compatibilidad); las de biblioteca
    /// necesitan un vínculo explícito.
    fn pinned_to(&self, host_id: &str) -> bool {
        !self.is_global() && self.host_id == host_id
    }
}

/// Activación de una regla de la biblioteca en un host, con parámetros solo para ese host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    #[serde(default)]
    pub rule_id: String,
    /// Apagada aquí aunque la regla esté activa en la biblioteca.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Sobrescribe la simulación solo en este host.
    #[serde(default)]
    pub dry_run: Option<bool>,
    /// Sobrescribe los parámetros de la acción (cuerpo, destino, find/replace…) sin cambiar
    /// el tipo: la biblioteca manda sobre qué hace la regla.
    #[serde(default)]
    pub action: Option<Action>,
}

/// Una reescritura dom ya compilada, lista para aplicarse al cuerpo de una respuesta.
#[derive(Clone)]
pub struct Rewrite {
    pub rule_id: String,
    pub rule_name: String,
    pub find: regex::bytes::Regex,
    pub replace: String,
    pub max_bytes: usize,
    /// Filtro de status; vacío = cualquier respuesta.
    pub statuses: Vec<u16>,
    pub dry_run: bool,
}

impl Rewrite {
    /// Aplica la sustitución. El reemplazo admite `$1`, `$2`… y se expande en bytes para no
    /// romper cuerpos que no son UTF-8.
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

/// Lo que el plano de datos necesita para reescribir una respuesta concreta.
pub struct RewritePlan {
    pub rewrites: Vec<Rewrite>,
    pub host_id: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
}

impl RewritePlan {
    /// Tope de buffer: el mayor de las reglas que tocan esta respuesta.
    pub fn cap(&self) -> usize {
        self.rewrites
            .iter()
            .map(|rewrite| rewrite.max_bytes)
            .max()
            .unwrap_or(DOM_DEFAULT_BYTES as usize)
            .clamp(1024, DOM_MAX_BYTES as usize)
    }
}

/// Datos de una reescritura para dejar el impacto en la actividad.
pub struct RewriteEvent<'a> {
    pub rule_id: &'a str,
    pub host_id: &'a str,
    pub ip: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub simulated: bool,
}

/// Vínculo de una regla con un host concreto, si existe.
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

/// ¿La regla está activa en este host? La biblioteca sola no actúa: hace falta un vínculo.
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

/// Copia de la regla con los parámetros que el host sobrescribe.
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

/// Decisión del motor para una petición.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Sigue el camino normal.
    Pass,
    /// El core responde sin tocar el upstream.
    Respond {
        status: u16,
        body: String,
        rule_id: String,
        rule_name: String,
    },
    /// Redirección.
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

/// Lo que el motor necesita saber de una petición.
#[derive(Debug, Clone, Copy)]
pub struct RequestInfo<'a> {
    pub host_id: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub client_ip: &'a str,
    pub user_agent: &'a str,
}

/// Un ban activo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ban {
    pub ip: String,
    /// Host por el que entró el bloqueo. Vacío = ban manual (no es de un host).
    #[serde(default)]
    pub host_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub reason: String,
    /// Un ban manual cancela y sustituye al automático.
    #[serde(default)]
    pub manual: bool,
    pub created_at_ms: u64,
    pub until_ms: u64,
    /// Cuántas veces se ha baneado a esta IP (para el escalado).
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

/// Muestra reciente para la pestaña de actividad.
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
    /// `true` si la regla está en `dry_run`: se registró pero no se aplicó.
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

// ---------------------------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Inner {
    rules: Vec<Compiled>,
    /// Clave `(rule_id, ip)`, instantes de los impactos dentro de la ventana.
    counters: HashMap<(String, String), VecDeque<Instant>>,
    bans: HashMap<String, Ban>,
    strikes: HashMap<String, Strike>,
    activity: HashMap<String, RuleActivity>,
    recent: VecDeque<Hit>,
    /// host_id -> reglas de la biblioteca activas (y sus parámetros) en ese host.
    bindings: HashMap<String, Vec<Binding>>,
    /// Regex de las reglas dom ya compiladas; se invalida al editar reglas o vínculos.
    dom_cache: HashMap<(String, String), DomCompiled>,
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
    inner: Mutex<Inner>,
}

impl RuleStore {
    /// Carga reglas y bans. Si no hay fichero de reglas, siembra las de serie.
    pub fn load(rules_path: &Path, bans_path: &Path) -> RuleStore {
        let (loaded, bindings) = read_rules_file(rules_path);
        let seeded = loaded.is_empty();
        let mut rules = if seeded { builtin_rules() } else { loaded };
        // Una versión nueva puede traer reglas de ejemplo que el fichero aún no tiene.
        for builtin in builtin_rules() {
            if !rules.iter().any(|rule| rule.id == builtin.id) {
                rules.push(builtin);
            }
        }
        // Nombre y descripción de las reglas de serie son texto de producto: si el fichero
        // trae una revisión vieja, se refresca el texto sin tocar condiciones, acción ni estado.
        let mut refreshed = false;
        for builtin in builtin_rules() {
            if let Some(stored) = rules.iter_mut().find(|rule| rule.id == builtin.id)
                && stored.builtin
                && stored.builtin_rev < builtin.builtin_rev
            {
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
        let store = RuleStore {
            rules_path: rules_path.to_path_buf(),
            bans_path: bans_path.to_path_buf(),
            inner: Mutex::new(inner),
        };
        if seeded || refreshed || !rules_path.exists() {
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

    /// Un host sin vínculos es un host nuevo o migrado: adopta las reglas de serie para no
    /// perder la protección de fábrica. Un host con la lista vacía ya se configuró a mano.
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

    /// Siembra los vínculos de todos los hosts al arrancar (migración de instalaciones).
    pub fn sync_hosts(&self, hosts: &[crate::hosts::Host]) {
        for host in hosts {
            self.ensure_host(&host.id);
        }
    }

    /// Vínculos activos de un host, ya filtrados a reglas que existen.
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

    /// Activa o reconfigura una regla en un host. El tipo de acción no se puede cambiar:
    /// eso se hace en la biblioteca.
    pub fn upsert_binding(&self, host_id: &str, binding: Binding) -> Result<Binding, String> {
        if host_id.trim().is_empty() {
            return Err("host inválido".to_string());
        }
        let mut inner = self.inner.lock().unwrap();
        let rule = inner
            .rules
            .iter()
            .find(|compiled| compiled.rule.id == binding.rule_id)
            .map(|compiled| compiled.rule.clone())
            .ok_or_else(|| "regla no encontrada".to_string())?;
        if let Some(action) = &binding.action
            && action.kind != rule.action.kind
        {
            return Err("la configuración por host no puede cambiar el tipo de acción".to_string());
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

    /// Olvida los vínculos de un host borrado.
    pub fn forget_host(&self, host_id: &str) {
        let mut inner = self.inner.lock().unwrap();
        if inner.bindings.remove(host_id).is_some() {
            inner.dom_cache.clear();
            self.persist_rules_locked(&inner);
        }
    }

    /// Quita la regla de un host. Devuelve `false` si no estaba.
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

    /// Reglas dom que tocan esta petición, compiladas contra el catálogo y los vínculos.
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
            if !matches_request(&inner.rules[index], req) {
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
                    // Una regla que llegó corrupta no tumba el camino caliente.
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

    /// Deja constancia de una reescritura aplicada (o simulada) en la actividad.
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
        };
        record_hit(&mut inner, &rule, &req, Some(event.status), event.simulated);
    }

    /// Crea una regla. El id se deriva del nombre si no viene.
    pub fn create(&self, mut rule: Rule) -> Result<Rule, String> {
        let mut inner = self.inner.lock().unwrap();
        if inner.rules.len() >= MAX_RULES {
            return Err(format!("máximo de {MAX_RULES} reglas"));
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

    /// Actualiza solo lo que llega.
    pub fn update(&self, id: &str, patch: RulePatch) -> Result<Rule, String> {
        let mut inner = self.inner.lock().unwrap();
        let index = inner
            .rules
            .iter()
            .position(|compiled| compiled.rule.id == id)
            .ok_or_else(|| "regla no encontrada".to_string())?;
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
        // Al cambiar una regla, sus contadores viejos solo confunden.
        inner.counters.retain(|(rule_id, _), _| rule_id != id);
        inner.dom_cache.clear();
        self.persist_rules_locked(&inner);
        Ok(rule)
    }

    /// Borra una regla propia. Las de serie se desactivan, no se borran.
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
            return Err("las reglas de ejemplo se desactivan, no se borran".to_string());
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

    /// Ban activo para una IP, si lo hay.
    pub fn is_banned(&self, ip: &str) -> Option<Ban> {
        if ip.trim().is_empty() {
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        match inner.bans.get(ip) {
            Some(ban) if ban.until_ms > now_ms() => Some(ban.clone()),
            Some(_) => {
                inner.bans.remove(ip);
                None
            }
            None => None,
        }
    }

    /// Evalúa las reglas de petición. Registra impacto y, si toca, devuelve la acción.
    pub fn check_request(&self, req: &RequestInfo<'_>) -> Decision {
        if is_allowlisted(req.client_ip) {
            return Decision::Pass;
        }
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut decision = Decision::Pass;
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
            if !matches_request(&inner.rules[index], req) {
                continue;
            }
            let binding =
                binding_for(&inner.bindings, &inner.rules[index].rule.id, req.host_id).cloned();
            let rule = effective(&inner.rules[index].rule, binding.as_ref());
            if !crosses_threshold(&mut inner, &rule, req.client_ip, now) {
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
                    if place_ban(&mut inner, &rule, req).is_some() {
                        decision = Decision::Respond {
                            status: 403,
                            body: String::new(),
                            rule_id: rule.id.clone(),
                            rule_name: rule.name.clone(),
                        };
                    }
                }
                ActionKind::Log => {}
                // Las dom no responden aquí: se aplican al cuerpo de la respuesta.
                ActionKind::Dom => {}
            }
            // Una respuesta del core corta la cadena: la siguiente regla no tiene nada que ver.
            if !matches!(decision, Decision::Pass) {
                break;
            }
        }
        decision
    }

    /// Evalúa las reglas de respuesta (contadores tipo fail2ban) y devuelve el ban nuevo si lo hay.
    pub fn observe_response(&self, req: &RequestInfo<'_>, status: u16) -> Option<Ban> {
        if is_allowlisted(req.client_ip) {
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut placed: Option<Ban> = None;
        let indexes: Vec<usize> = inner
            .rules
            .iter()
            .enumerate()
            .filter(|(_, compiled)| {
                let rule = &compiled.rule;
                applies(&inner.bindings, rule, req.host_id)
                    && rule.is_response_rule()
                    && rule.when.status.contains(&status)
            })
            .map(|(index, _)| index)
            .collect();

        for index in indexes {
            if !matches_request(&inner.rules[index], req) {
                continue;
            }
            let binding =
                binding_for(&inner.bindings, &inner.rules[index].rule.id, req.host_id).cloned();
            let rule = effective(&inner.rules[index].rule, binding.as_ref());
            if !crosses_threshold(&mut inner, &rule, req.client_ip, now) {
                continue;
            }
            record_hit(&mut inner, &rule, req, Some(status), rule.dry_run);
            if rule.dry_run {
                continue;
            }
            if rule.action.kind == ActionKind::Ban {
                placed = place_ban(&mut inner, &rule, req);
            }
        }
        placed
    }

    pub fn bans(&self) -> Vec<Ban> {
        let mut inner = self.inner.lock().unwrap();
        let now = now_ms();
        inner.bans.retain(|_, ban| ban.until_ms > now);
        let mut list: Vec<Ban> = inner.bans.values().cloned().collect();
        list.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        list
    }

    /// Levanta un ban. Devuelve `false` si no existía.
    pub fn unban(&self, ip: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let removed = inner.bans.remove(ip).is_some();
        if removed {
            self.persist_bans_locked(&inner);
        }
        removed
    }

    /// Ban manual: cancela el automático para esa IP hasta que expire.
    pub fn ban_manual(&self, ip: &str, ttl_s: u64, reason: &str) -> Result<Ban, String> {
        let ip = ip.trim();
        if ip.parse::<IpAddr>().is_err() {
            return Err("IP inválida".to_string());
        }
        let mut inner = self.inner.lock().unwrap();
        let strikes = inner.strikes.entry(ip.to_string()).or_default();
        strikes.count = strikes.count.saturating_add(1);
        let ban = Ban {
            ip: ip.to_string(),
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
        inner.bans.insert(ip.to_string(), ban.clone());
        self.persist_bans_locked(&inner);
        Ok(ban)
    }

    /// Resumen completo para el panel: reglas, actividad, bans y totales.
    pub fn overview(&self) -> Value {
        let mut inner = self.inner.lock().unwrap();
        let now = now_ms();
        inner
            .recent
            .retain(|hit| now.saturating_sub(hit.ts_ms) < 86_400_000);
        inner.bans.retain(|_, ban| ban.until_ms > now);

        let rules: Vec<Rule> = inner
            .rules
            .iter()
            .map(|compiled| compiled.rule.clone())
            .collect();
        let enabled = rules.iter().filter(|rule| rule.enabled).count();
        let mut bans: Vec<Ban> = inner.bans.values().cloned().collect();
        bans.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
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

    /// Prueba una regla contra flujos ya vistos, sin tocar contadores ni bans.
    pub fn simulate(&self, id: &str, flows: &[FlowSummary]) -> Result<Value, String> {
        let (compiled, bindings) = {
            let inner = self.inner.lock().unwrap();
            let found = inner
                .rules
                .iter()
                .find(|compiled| compiled.rule.id == id)
                .ok_or_else(|| "regla no encontrada".to_string())?;
            (
                Compiled::try_new(found.rule.clone())?,
                inner.bindings.clone(),
            )
        };
        let rule = &compiled.rule;
        let window_ms = rule.window_s * 1000;

        let mut per_ip: HashMap<String, Vec<u64>> = HashMap::new();
        let mut matches = 0usize;
        for flow in flows {
            if !applies(&bindings, rule, &flow.host_id) {
                continue;
            }
            // El resumen guarda `path` con query: se separa aquí para aplicar las dos condiciones.
            let (path, query) = flow
                .path
                .split_once('?')
                .unwrap_or((flow.path.as_str(), ""));
            let req = RequestInfo {
                host_id: &flow.host_id,
                method: &flow.method,
                path,
                query,
                client_ip: &flow.client_ip,
                user_agent: "",
            };
            if !matches_request(&compiled, &req) {
                continue;
            }
            // Status no vacío = filtro (reglas de respuesta y reglas dom con status).
            if !rule.when.status.is_empty() {
                let counts = flow
                    .status
                    .map(|status| rule.when.status.contains(&status))
                    .unwrap_or(false);
                if !counts {
                    continue;
                }
            }
            matches += 1;
            per_ip
                .entry(flow.client_ip.clone())
                .or_default()
                .push(flow.started_at_ms);
        }

        let mut offenders: Vec<Value> = Vec::new();
        for (ip, mut times) in per_ip {
            times.sort_unstable();
            let would =
                rule.threshold == 0 || max_in_window(&times, window_ms) >= rule.threshold as usize;
            if !would {
                continue;
            }
            offenders.push(json!({
                "ip": ip,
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
            "flows": flows.len(),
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
            path: compile(&rule.when.path, "ruta")?,
            query: compile(&rule.when.query, "query")?,
            agent: compile(&rule.when.agent, "user-agent")?,
            rule,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Evaluación
// ---------------------------------------------------------------------------------------------

fn matches_request(compiled: &Compiled, req: &RequestInfo<'_>) -> bool {
    let conditions = &compiled.rule.when;
    if !conditions.method.trim().is_empty() && !conditions.method.eq_ignore_ascii_case(req.method) {
        return false;
    }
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
    true
}

/// Suma un impacto y dice si la regla alcanza su umbral. Sin umbral, siempre dispara.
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
        // Solo se guardan los últimos `threshold` impactos: la memoria no crece con el tráfico y
        // el umbral sigue midiendo la misma ventana.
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
    // Código estable: la etiqueta la pone el panel en su idioma.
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

fn place_ban(inner: &mut Inner, rule: &Rule, req: &RequestInfo<'_>) -> Option<Ban> {
    let ip = req.client_ip.to_string();
    // Si ya está baneada, no se suma otro strike: el ban vigente manda hasta que expire.
    if let Some(existing) = inner.bans.get(&ip)
        && existing.until_ms > now_ms()
    {
        return None;
    }
    let strike = inner.strikes.entry(ip.clone()).or_default();
    strike.count = strike.count.saturating_add(1);
    let day = day_index();
    if strike.day != day {
        strike.day = day;
        strike.today = 0;
    }
    strike.today = strike.today.saturating_add(1);
    let count = strike.count;
    let today = strike.today;
    let ttl = rule
        .action
        .escalate
        .get(count.saturating_sub(1) as usize)
        .copied()
        .unwrap_or(rule.action.ttl_s)
        .max(60);

    // Tope diario: un ban cada X no puede convertirse en una escalada infinita.
    if rule.action.max_per_day > 0 && today > rule.action.max_per_day {
        return None;
    }

    let evidence: Vec<Evidence> = inner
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
        .collect();

    let ban = Ban {
        ip: ip.clone(),
        host_id: req.host_id.to_string(),
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        reason: format!("{} ({} hits)", rule.name, count),
        manual: false,
        created_at_ms: now_ms(),
        until_ms: now_ms() + ttl * 1000,
        strikes: count,
        evidence,
    };
    // El contador se vacía: la IP ya está bloqueada, no hace falta seguir acumulando.
    inner
        .counters
        .retain(|(_, key_ip), _| key_ip.as_str() != ip.as_str());
    inner.bans.insert(ip, ban.clone());
    Some(ban)
}

/// Rangos privados y loopback: la allowlist siempre gana (AGENTS.md).
pub fn is_allowlisted(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<IpAddr>() else {
        // Sin IP fiable (petición sin X-Forwarded-For) no se banea a ciegas.
        return true;
    };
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

/// Máximo de marcas dentro de una ventana deslizante, en cualquier punto de la serie.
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
// Validación y utilidades
// ---------------------------------------------------------------------------------------------

pub fn validate(rule: &Rule) -> Result<(), String> {
    if rule.name.trim().is_empty() {
        return Err("la regla necesita un nombre".to_string());
    }
    if rule.name.chars().count() > 80 {
        return Err("el nombre no puede pasar de 80 caracteres".to_string());
    }
    if rule.host_id.contains('/') || rule.host_id.contains('\\') {
        return Err("host_id inválido".to_string());
    }
    if rule.when.is_empty() {
        return Err("la regla no tiene ninguna condición".to_string());
    }
    if rule.threshold > 0 && rule.window_s < MIN_WINDOW_S {
        return Err(format!(
            "una regla con umbral necesita una ventana de al menos {MIN_WINDOW_S} s"
        ));
    }
    if rule.window_s > MAX_WINDOW_S {
        return Err(format!(
            "la ventana no puede pasar de {} días",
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
        return Err("status fuera de rango".to_string());
    }
    if rule.is_response_rule() && !rule.action.kind.can_run_on_response() {
        return Err(
            "una regla de respuesta solo puede banear o registrar: la respuesta ya se envió"
                .to_string(),
        );
    }
    match rule.action.kind {
        ActionKind::Status => {
            if !(100..=599).contains(&rule.action.status) {
                return Err("la respuesta necesita un status entre 100 y 599".to_string());
            }
        }
        ActionKind::Redirect => {
            if !(300..=399).contains(&rule.action.status) {
                return Err("una redirección necesita un status 3xx".to_string());
            }
            let to = rule.action.to.trim();
            if to.is_empty() {
                return Err("la redirección necesita un destino".to_string());
            }
            if !(to.starts_with("http://") || to.starts_with("https://") || to.starts_with('/')) {
                return Err("el destino debe ser http(s):// o una ruta absoluta".to_string());
            }
        }
        ActionKind::Ban => {
            if rule.action.ttl_s < 60 {
                return Err("un ban de menos de 60 s no sirve de nada".to_string());
            }
            for step in &rule.action.escalate {
                if *step < 60 {
                    return Err("cada escalón del ban debe durar al menos 60 s".to_string());
                }
            }
        }
        ActionKind::Dom => {
            if rule.when.path.trim().is_empty() && rule.when.query.trim().is_empty() {
                return Err(
                    "una regla dom necesita una ruta o una query que decida cuándo reescribir"
                        .to_string(),
                );
            }
            if rule.threshold > 0 || rule.window_s > 0 {
                return Err(
                    "una regla dom se aplica a cada respuesta: no lleva umbral ni ventana"
                        .to_string(),
                );
            }
            let find = rule.action.find.trim();
            if find.is_empty() {
                return Err("la regla dom necesita un patrón que buscar en el cuerpo".to_string());
            }
            regex::bytes::Regex::new(find).map_err(|err| format!("patrón dom inválido: {err}"))?;
            if rule.action.replace.len() > 8192 {
                return Err("el texto de reemplazo no puede pasar de 8 KiB".to_string());
            }
            if rule.action.max_bytes > DOM_MAX_BYTES {
                return Err(format!(
                    "el tope de reescritura no puede pasar de {} MiB",
                    DOM_MAX_BYTES / (1024 * 1024)
                ));
            }
        }
        ActionKind::Block | ActionKind::Log => {}
    }
    // Compilar una vez aquí convierte un patrón roto en un error de formulario, no en una regla
    // que nunca coincide.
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
        return Err("no se pudo derivar un id del nombre".to_string());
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
            return Err("demasiadas reglas con el mismo nombre".to_string());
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

fn compile_all(rules: &[Rule]) -> Vec<Compiled> {
    rules
        .iter()
        .filter_map(|rule| Compiled::try_new(rule.clone()).ok())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Reglas de serie
// ---------------------------------------------------------------------------------------------

/// Versión del texto de las reglas de serie. Subirla al retocar nombres o descripciones hace
/// que las instalaciones existentes adopten el texto nuevo al arrancar.
const BUILTIN_REV: u32 = 1;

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

/// Las reglas que vienen con el producto. Son la respuesta a «¿qué puedo hacer con esto?»:
/// los exploits comunes de Nginx Proxy Manager, el caso fail2ban del login y un ejemplo en
/// simulación de escáneres conocidos.
pub fn builtin_rules() -> Vec<Rule> {
    let mut list = vec![
        rule(
            "exploits-paths",
            "Exploits · files and sensitive paths",
            "Closes what no site should ever serve: .git, .env, .htaccess, backups and database admin panels. It is the Nginx Proxy Manager “block common exploits” equivalent, but visible and editable.",
            Conditions {
                path: r"(?i)(^|/)\.(git|svn|hg|env|ds_store|htaccess|htpasswd|npmrc|aws)(/|$)|/(wp-config\.php|configuration\.php|settings\.py|backup\.(sql|zip|tar\.gz)|dump\.sql|database\.sql)$|^(/phpmyadmin|/pma|/myadmin|/adminer|/dbadmin)(/|$)".to_string(),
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
            "Classic SQL injection patterns in the query string: union select, concat(. Copied from the Nginx Proxy Manager block-exploits list.",
            Conditions {
                query: r"(?i)(union.*select.*\(|union.*all.*select.*|concat.*\()".to_string(),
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
            "XSS in the query, PHP GLOBALS/_REQUEST, proc/self/environ, mosConfig_ and base64_decode(. Answers with 403.",
            Conditions {
                query: r"(?i)(<|%3c).*script.*(>|%3e)|GLOBALS(=|\[|%3d)|_REQUEST(=|\[|%3d)|proc/self/environ|mosConfig_|base64_(en|de)code\(".to_string(),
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
            "Exploits · traversal and SSRF in parameters",
            "Path ../ tricks and parameters pointing at http:// or at system paths, which is how a badly written include gets exploited.",
            Conditions {
                path: r"(?i)(^|/)(\.\./|%2e%2e/|\.\.%2f)".to_string(),
                query: r"(?i)[a-z0-9_]+=(http://|http%3a%2f%2f|(\.\.//?)+|/([a-z0-9_.]//?)+)".to_string(),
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
            "Three authentication failures (401/403/429) from the same IP within half an hour → 1 h ban, escalating to 6 h, 24 h and 7 days on repeat. The classic fail2ban case: maxretry 3, findtime 30m, bantime.increment.",
            Conditions {
                path: r"(?i)^/(login|signin|sign-in|admin|administrator|wp-login\.php|wp-admin|user/login|api/auth/login|api/login)(/|\?|$)".to_string(),
                status: vec![401, 403, 429],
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
            "scanner-agents",
            "Known scanners (simulation)",
            "User-Agent of nikto, nuclei, sqlmap, gobuster, nmap and friends → 24 h ban. It ships in simulation on purpose: first it counts and shows what it would have blocked; once that looks right, simulation is turned off.",
            Conditions {
                agent: r"(?i)(nikto|nuclei|sqlmap|masscan|zgrab|gobuster|feroxbuster|dirbuster|dirb|nmap|acunetix|nessus|openvas|wpscan|hydra|whatweb)".to_string(),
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
    ];
    // El ejemplo de escáneres se entrega en simulación: es la lección de «mira antes de activar».
    if let Some(scanner) = list.iter_mut().find(|rule| rule.id == "scanner-agents") {
        scanner.dry_run = true;
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (RuleStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temporal");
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
        }
    }

    #[test]
    fn siembra_las_reglas_de_serie() {
        let (store, _dir) = temp_store();
        let rules = store.list();
        let ids: Vec<&str> = rules.iter().map(|rule| rule.id.as_str()).collect();
        assert!(ids.contains(&"exploits-paths"));
        assert!(ids.contains(&"login-bruteforce"));
        assert!(rules.iter().all(|rule| rule.builtin));
    }

    #[test]
    fn bloquea_git_y_env_sin_tocar_el_upstream() {
        let (store, _dir) = temp_store();
        let decision = store.check_request(&info("/.git/config", "", "203.0.113.7"));
        assert_eq!(decision.status(), Some(404));
        assert_eq!(decision.rule_id(), Some("exploits-paths"));

        let clean = store.check_request(&info("/index.html", "", "203.0.113.7"));
        assert_eq!(clean, Decision::Pass);
    }

    #[test]
    fn bloquea_inyeccion_sql_en_la_query() {
        let (store, _dir) = temp_store();
        let decision = store.check_request(&info(
            "/productos",
            "id=1'%20union%20select%20(password)%20from%20users",
            "203.0.113.7",
        ));
        assert_eq!(decision.status(), Some(403));
    }

    #[test]
    fn tres_fallos_de_login_en_media_hora_producen_ban() {
        let (store, _dir) = temp_store();
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.9",
            user_agent: "Mozilla/5.0",
        };
        assert!(store.observe_response(&req, 401).is_none());
        assert!(store.observe_response(&req, 401).is_none());
        let ban = store
            .observe_response(&req, 401)
            .expect("ban al tercer fallo");
        assert_eq!(ban.rule_id, "login-bruteforce");
        assert_eq!(ban.strikes, 1);
        // 1 h de ban y el cuarto intento ni llega al motor.
        assert!(ban.until_ms - ban.created_at_ms >= 3_600_000);
        assert!(store.is_banned("203.0.113.9").is_some());
    }

    #[test]
    fn el_ban_escala_con_la_reincidencia() {
        let (store, _dir) = temp_store();
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.10",
            user_agent: "Mozilla/5.0",
        };
        for expected_ttl in [3_600_000u64, 21_600_000, 86_400_000, 604_800_000] {
            for _ in 0..3 {
                store.observe_response(&req, 401);
            }
            if let Some(ban) = store.is_banned("203.0.113.10") {
                // El ban de la ronda anterior se sustituye por el nuevo
                assert!(ban.until_ms - ban.created_at_ms >= expected_ttl);
            }
            store.unban("203.0.113.10");
        }
    }

    #[test]
    fn allowlist_privada_nunca_se_banea() {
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
    fn dry_run_registra_sin_bloquear() {
        let (store, _dir) = temp_store();
        // El escáner viene en simulación.
        let scanner = RequestInfo {
            host_id: "web",
            method: "GET",
            path: "/",
            query: "",
            client_ip: "203.0.113.11",
            user_agent: "nikto/2.5",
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
    fn reglas_de_serie_no_se_borran() {
        let (store, _dir) = temp_store();
        let err = store.delete("login-bruteforce").expect_err("no se borra");
        assert!(err.contains("desactivan"));
    }

    #[test]
    fn valida_regex_y_status() {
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
    fn simulacion_cuenta_por_ip() {
        let (store, _dir) = temp_store();
        let flows: Vec<FlowSummary> = [
            "203.0.113.20",
            "203.0.113.20",
            "203.0.113.20",
            "203.0.113.21",
        ]
        .iter()
        .enumerate()
        .map(|(index, ip)| FlowSummary {
            id: index as u64,
            host_id: "web".to_string(),
            client_ip: ip.to_string(),
            method: "POST".to_string(),
            path: "/login".to_string(),
            upstream: String::new(),
            status: Some(401),
            started_at_ms: 1_000 + index as u64,
            duration_ms: Some(1),
            request_bytes: 0,
            response_bytes: 0,
            request_captured: 0,
            body_captured: 0,
            truncated: false,
            error: None,
        })
        .collect();
        let result = store.simulate("login-bruteforce", &flows).expect("simula");
        let offenders = result["offenders"].as_array().expect("offenders");
        assert_eq!(offenders.len(), 1);
        assert_eq!(offenders[0]["ip"], "203.0.113.20");
        assert_eq!(offenders[0]["hits"], 3);
    }

    #[test]
    fn el_tope_diario_frena_la_escalada() {
        let (store, _dir) = temp_store();
        let req = RequestInfo {
            host_id: "web",
            method: "POST",
            path: "/login",
            query: "",
            client_ip: "203.0.113.30",
            user_agent: "Mozilla/5.0",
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
    fn la_biblioteca_no_actua_sin_vinculo() {
        let (store, _dir) = temp_store();
        let otro = RequestInfo {
            host_id: "otro",
            method: "GET",
            path: "/.git/config",
            query: "",
            client_ip: "203.0.113.40",
            user_agent: "curl/8",
        };
        // Un host sin vínculos no hereda la biblioteca.
        assert_eq!(store.check_request(&otro), Decision::Pass);
        // Al sembrarlo adopta las reglas de serie; al quitar una, deja de verla.
        store.ensure_host("otro");
        assert_eq!(store.check_request(&otro).status(), Some(404));
        assert!(store.remove_binding("otro", "exploits-paths"));
        assert_eq!(store.check_request(&otro), Decision::Pass);
    }

    #[test]
    fn el_host_puede_sobrescribir_los_parametros() {
        let (store, _dir) = temp_store();
        let rule = store.get("exploits-paths").expect("regla");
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
            .expect("vínculo");
        let decision = store.check_request(&info("/.git/config", "", "203.0.113.41"));
        assert_eq!(decision.status(), Some(410));
        // Otro host conserva el 404 de la biblioteca.
        store.ensure_host("otro");
        let otro = RequestInfo {
            host_id: "otro",
            method: "GET",
            path: "/.git/config",
            query: "",
            client_ip: "203.0.113.42",
            user_agent: "curl/8",
        };
        assert_eq!(store.check_request(&otro).status(), Some(404));
    }

    #[test]
    fn la_regla_dom_reescribe_solo_su_host() {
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
            .expect("regla dom");
        // Sin vínculo no toca nada.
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
            .expect("vínculo");
        let rewrites = store.rewrites(&info("/", "", "203.0.113.50"));
        assert_eq!(rewrites.len(), 1);
        let body = rewrites[0].apply(b"<html><body>hola</body></html>");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("banner.js"));
        // Una ruta que no casa no reescribe.
        assert!(
            store
                .rewrites(&info("/otra", "", "203.0.113.50"))
                .is_empty()
        );
    }

    #[test]
    fn una_regla_dom_necesita_condicion_y_regex() {
        let mut rule = builtin_rules().remove(0);
        rule.id.clear();
        rule.action.kind = ActionKind::Dom;
        rule.action.find = "(".to_string();
        assert!(validate(&rule).is_err());
        rule.action.find = "</body>".to_string();
        // El builtin solo tiene path: vale; sin path ni query, no.
        rule.when.path.clear();
        assert!(validate(&rule).is_err());
    }
}
