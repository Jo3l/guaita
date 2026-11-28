// SPDX-License-Identifier: GPL-3.0-only
//! Arranque del core: lee el entorno y delega en [`guaita::server::run`].

use std::path::PathBuf;

use guaita::server::{Config, run};

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "guaita=debug,info".into()),
        )
        .with_target(false)
        .compact()
        .init();

    let config = Config {
        api_addr: env_or("GUAITA_API_ADDR", "127.0.0.1:3080"),
        sock_path: PathBuf::from(env_or("GUAITA_SOCK", "/data/guaita.sock")),
        admin_port: env_or("GUAITA_ADMIN_PORT", "8090").parse().unwrap_or(8090),
        hosts_port: env_or("GUAITA_HOSTS_PORT", "8091").parse().unwrap_or(8091),
        panel_port: env_or("GUAITA_PANEL_PORT", "3000").parse().unwrap_or(3000),
        // En producción el panel es estático (Nuxt genera): se sirve del disco, sin Node.
        panel_dir: std::env::var("GUAITA_PANEL_DIR")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from),
        hosts_path: PathBuf::from(env_or("GUAITA_HOSTS", "/data/hosts.json")),
        conf_path: PathBuf::from(env_or("GUAITA_NGINX_CONF", "/data/nginx/nginx.conf")),
        auth_path: PathBuf::from(env_or("GUAITA_AUTH", "/data/auth.json")),
        network_path: PathBuf::from(env_or("GUAITA_NETWORK", "/data/network.json")),
        rules_path: PathBuf::from(env_or("GUAITA_RULES", "/data/rules.json")),
        bans_path: PathBuf::from(env_or("GUAITA_BANS", "/data/bans.json")),
        history_dir: PathBuf::from(env_or("GUAITA_HISTORY", "/data/history")),
        certs_dir: PathBuf::from(env_or("GUAITA_CERTS", "/data/certs")),
        acme_dir: PathBuf::from(env_or("GUAITA_ACME_DIR", "/data/acme")),
        acme_directory: env_or("GUAITA_ACME_DIRECTORY", guaita::acme::LETSENCRYPT),
        acme_ca: std::env::var("GUAITA_ACME_CA")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from),
        https_port: env_or("GUAITA_HTTPS_PORT", "8443").parse().unwrap_or(8443),
        public_url: std::env::var("GUAITA_PUBLIC_URL").ok(),
        capture: env_or("GUAITA_CAPTURE_BYTES", "4096")
            .parse()
            .unwrap_or(4096),
        max_flows: env_or("GUAITA_MAX_FLOWS", "1000").parse().unwrap_or(1000),
        max_bytes: env_or("GUAITA_MAX_MEMORY", "33554432")
            .parse()
            .unwrap_or(33_554_432),
        max_decode: env_or("GUAITA_DECODE_MAX", "1048576")
            .parse()
            .unwrap_or(1_048_576),
    };

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config))
}
