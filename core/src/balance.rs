// SPDX-License-Identifier: GPL-3.0-only
//! Traffic distribution among a host's targets when the upstream client is the core
//! (inspection on). With inspection off, nginx distributes with its `upstream` block.
//!
//! State lives in memory and is per host: smooth distribution counters, in-flight requests and
//! targets set aside after a recent failure. There are no active health checks: the core marks a
//! target down when the connection fails and returns it to the rotation after [`DOWN_FOR`].

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::hosts::{Balance, Host, UpstreamTarget};

/// Time a target stays set aside after a connection failure.
const DOWN_FOR: Duration = Duration::from_secs(10);

#[derive(Default, Clone)]
struct HostState {
    /// Accumulated weights of the smooth distribution (nginx's algorithm).
    current: Vec<i64>,
    /// In-flight requests per target.
    inflight: Vec<usize>,
    /// Until when each target is set aside.
    down_until: Vec<Option<Instant>>,
}

impl HostState {
    fn fit(&mut self, len: usize) {
        if self.current.len() != len {
            self.current = vec![0; len];
        }
        self.inflight.resize(len, 0);
        self.down_until.resize(len, None);
    }

    fn healthy(&self, index: usize, now: Instant) -> bool {
        self.down_until
            .get(index)
            .and_then(|until| *until)
            .map(|until| until <= now)
            .unwrap_or(true)
    }
}

#[derive(Default)]
pub struct Balancer {
    hosts: Mutex<HashMap<String, HostState>>,
}

/// In-flight request: when released, it decrements the counter used by `least_conn`.
pub struct Inflight {
    balancer: Arc<Balancer>,
    host_id: String,
    index: usize,
}

impl Drop for Inflight {
    fn drop(&mut self) {
        let mut hosts = self.balancer.hosts.lock().unwrap();
        if let Some(state) = hosts.get_mut(&self.host_id)
            && let Some(inflight) = state.inflight.get_mut(self.index)
        {
            *inflight = inflight.saturating_sub(1);
        }
    }
}

impl Balancer {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Picks a target and counts it as in-flight. The returned index is always valid.
    pub fn pick(
        self: &Arc<Self>,
        host: &Host,
        targets: &[UpstreamTarget],
        client_ip: &str,
    ) -> (usize, Inflight) {
        let len = targets.len().max(1);
        let now = Instant::now();
        let mut hosts = self.hosts.lock().unwrap();
        let state = hosts.entry(host.id.clone()).or_default();
        state.fit(len);

        let mut candidates: Vec<usize> = (0..len)
            .filter(|&i| !targets[i].backup && state.healthy(i, now))
            .collect();
        if candidates.is_empty() {
            candidates = (0..len)
                .filter(|&i| targets[i].backup && state.healthy(i, now))
                .collect();
        }
        if candidates.is_empty() {
            candidates = (0..len).collect();
        }

        let index = match host.balance {
            Balance::RoundRobin => {
                let mut best = candidates[0];
                let mut total = 0;
                for &i in &candidates {
                    let weight = targets[i].weight.max(1) as i64;
                    state.current[i] += weight;
                    total += weight;
                    if state.current[i] > state.current[best] {
                        best = i;
                    }
                }
                state.current[best] -= total;
                best
            }
            Balance::LeastConn => *candidates
                .iter()
                .min_by_key(|&&i| state.inflight[i])
                .unwrap_or(&candidates[0]),
            Balance::IpHash => {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                client_ip.hash(&mut hasher);
                candidates[(hasher.finish() as usize) % candidates.len()]
            }
        };

        state.inflight[index] += 1;
        let guard = Inflight {
            balancer: self.clone(),
            host_id: host.id.clone(),
            index,
        };
        (index, guard)
    }

    /// Sets a target aside after a connection failure.
    pub fn mark_down(&self, host_id: &str, index: usize) {
        let mut hosts = self.hosts.lock().unwrap();
        {
            let state = hosts.entry(host_id.to_string()).or_default();
            // Grow without resetting the counters: `fit` is only used when picking a target.
            state.current.resize(state.current.len().max(index + 1), 0);
            state
                .inflight
                .resize(state.inflight.len().max(index + 1), 0);
            state
                .down_until
                .resize(state.down_until.len().max(index + 1), None);
            if let Some(slot) = state.down_until.get_mut(index) {
                *slot = Some(Instant::now() + DOWN_FOR);
            }
            if let Some(current) = state.current.get_mut(index) {
                *current = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::{Balance, Host, UpstreamTarget};

    fn host(balance: Balance, urls: &[(&str, u32, bool)]) -> Host {
        let targets: Vec<UpstreamTarget> = urls
            .iter()
            .map(|(url, weight, backup)| UpstreamTarget {
                url: (*url).into(),
                weight: *weight,
                backup: *backup,
            })
            .collect();
        Host {
            id: "b".into(),
            hostname: "b.local".into(),
            aliases: vec![],
            upstream: targets[0].url.clone(),
            upstreams: targets,
            balance,
            inspect: true,
            grpc: false,
            tls: false,
            acme: false,
            enabled: true,
            snippet: String::new(),
            response: crate::hosts::ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: 302,
            html: String::new(),
            is_default: false,
            ..Host::default()
        }
    }

    #[test]
    fn round_robin_reparte_en_circulo() {
        let balancer = Balancer::new();
        let h = host(
            Balance::RoundRobin,
            &[
                ("http://a:80", 1, false),
                ("http://b:80", 1, false),
                ("http://c:80", 1, false),
            ],
        );
        let targets = h.targets();
        let picks: Vec<usize> = (0..6)
            .map(|_| balancer.pick(&h, &targets, "10.0.0.1").0)
            .collect();
        assert_eq!(picks, vec![0, 1, 2, 0, 1, 2]);
    }

    #[test]
    fn los_pesos_se_respetan() {
        let balancer = Balancer::new();
        let h = host(
            Balance::RoundRobin,
            &[("http://a:80", 3, false), ("http://b:80", 1, false)],
        );
        let targets = h.targets();
        let picks: Vec<usize> = (0..8)
            .map(|_| balancer.pick(&h, &targets, "10.0.0.1").0)
            .collect();
        let a = picks.iter().filter(|&&i| i == 0).count();
        assert_eq!(a, 6, "{picks:?}");
    }

    #[test]
    fn least_conn_elige_el_que_esta_libre() {
        let balancer = Balancer::new();
        let h = host(
            Balance::LeastConn,
            &[("http://a:80", 1, false), ("http://b:80", 1, false)],
        );
        let targets = h.targets();
        let (first, first_guard) = balancer.pick(&h, &targets, "10.0.0.1");
        let (second, _second_guard) = balancer.pick(&h, &targets, "10.0.0.1");
        assert_ne!(first, second);
        drop(first_guard);
        let (third, _third_guard) = balancer.pick(&h, &targets, "10.0.0.1");
        assert_eq!(third, first);
    }

    #[test]
    fn ip_hash_es_estable_por_ip() {
        let balancer = Balancer::new();
        let h = host(
            Balance::IpHash,
            &[("http://a:80", 1, false), ("http://b:80", 1, false)],
        );
        let targets = h.targets();
        let first = balancer.pick(&h, &targets, "192.168.1.5").0;
        for _ in 0..10 {
            assert_eq!(balancer.pick(&h, &targets, "192.168.1.5").0, first);
        }
    }

    #[test]
    fn un_destino_apartado_no_recibe_y_el_respaldo_entra_al_final() {
        let balancer = Balancer::new();
        let h = host(
            Balance::RoundRobin,
            &[
                ("http://a:80", 1, false),
                ("http://b:80", 1, false),
                ("http://reserva:80", 1, true),
            ],
        );
        let targets = h.targets();
        balancer.mark_down(&h.id, 0);
        balancer.mark_down(&h.id, 1);
        for _ in 0..4 {
            assert_eq!(balancer.pick(&h, &targets, "10.0.0.1").0, 2);
        }
    }

    #[test]
    fn el_respaldo_no_entra_si_los_principales_estan_sanos() {
        let balancer = Balancer::new();
        let h = host(
            Balance::RoundRobin,
            &[("http://a:80", 1, false), ("http://reserva:80", 1, true)],
        );
        let targets = h.targets();
        for _ in 0..6 {
            assert_eq!(balancer.pick(&h, &targets, "10.0.0.1").0, 0);
        }
    }
}
