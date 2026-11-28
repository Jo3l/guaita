// SPDX-License-Identifier: GPL-3.0-only
//! guaita core: plano de control (API), generador de nginx y plano de datos (proxy).
//!
//! El binario (`main.rs`) solo lee el entorno y llama a [`server::run`]. Los módulos se exponen
//! como biblioteca para poder probar el plano de datos sin arrancar el proceso entero.

pub mod access;
pub mod acme;
pub mod auth;
pub mod balance;
pub mod certs;
pub mod decode;
pub mod flows;
pub mod history;
pub mod hosts;
pub mod mail;
pub mod net;
pub mod nginx;
pub mod proxy;
pub mod rules;
pub mod server;
pub mod snippet;
pub mod streams;
