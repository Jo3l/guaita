// SPDX-License-Identifier: GPL-3.0-only
//! guaita core: control plane (API), nginx generator and data plane (proxy).
//!
//! The binary (`main.rs`) only reads the environment and calls [`server::run`]. The modules are
//! exposed as a library so the data plane can be tested without starting the whole process.

pub mod access;
pub mod acme;
pub mod asn;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod balance;
pub mod certs;
pub mod challenge;
pub mod cloudflare;
pub mod countries;
pub mod decode;
pub mod dns;
pub mod error_logs;
pub mod feed;
pub mod firewall;
pub mod flows;
pub mod geoip;
pub mod history;
pub mod hosts;
pub mod lists;
pub mod logging;
pub mod mail;
pub mod muted;
pub mod net;
pub mod nginx;
pub mod notify;
pub mod passkey;
pub mod probes;
pub mod profile;
pub mod proxy;
pub mod publicip;
pub mod rules;
pub mod server;
pub mod snippet;
pub mod stats;
pub mod streams;
pub mod tunnel;
pub mod update;
