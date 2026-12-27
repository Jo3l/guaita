// SPDX-License-Identifier: GPL-3.0-only
//! Core startup: reads the environment and delegates to [`guaita::server::run`].

use std::path::PathBuf;

use guaita::server::{Config, run};

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Debug-only login bypass for the development environment.
///
/// `GUAITA_DEV_NO_AUTH=1` makes every API request act as an administrator, so the panel
/// opens without a session and the browser agent can exercise it. The block is compiled out
/// of release builds: the production image can never enable it, even by accident.
fn dev_user() -> Option<String> {
    #[cfg(debug_assertions)]
    {
        let enabled = std::env::var("GUAITA_DEV_NO_AUTH")
            .map(|value| matches!(value.trim(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if enabled {
            return Some(env_or("GUAITA_DEV_USER", "dev@guaita.local"));
        }
    }
    None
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

    // All state hangs off a single root: moving `GUAITA_DATA_DIR` moves hosts, certs, logs and
    // temporary files at once. Each individual path still has its own variable if needed.
    let data = PathBuf::from(env_or("GUAITA_DATA_DIR", "/data"));
    let under = |name: &str| data.join(name);

    let config = Config {
        api_addr: env_or("GUAITA_API_ADDR", "127.0.0.1:3080"),
        sock_path: std::env::var("GUAITA_SOCK")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("guaita.sock")),
        data_dir: data.clone(),
        dbip_base: std::env::var("GUAITA_DBIP_DOWNLOAD")
            .ok()
            .filter(|value| !value.trim().is_empty()),
        admin_port: env_or("GUAITA_ADMIN_PORT", "8090").parse().unwrap_or(8090),
        hosts_port: env_or("GUAITA_HOSTS_PORT", "8091").parse().unwrap_or(8091),
        panel_port: env_or("GUAITA_PANEL_PORT", "3000").parse().unwrap_or(3000),
        // In production the panel is static (Nuxt generates it): it is served from disk, without Node.
        panel_dir: std::env::var("GUAITA_PANEL_DIR")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from),
        hosts_path: std::env::var("GUAITA_HOSTS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("hosts.json")),
        conf_path: std::env::var("GUAITA_NGINX_CONF")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("nginx/nginx.conf")),
        auth_path: std::env::var("GUAITA_AUTH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("auth.json")),
        network_path: std::env::var("GUAITA_NETWORK")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("network.json")),
        tunnel_path: std::env::var("GUAITA_TUNNEL")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("tunnel.json")),
        logging_path: std::env::var("GUAITA_LOGGING")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("logging.json")),
        rules_path: std::env::var("GUAITA_RULES")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("rules.json")),
        bans_path: std::env::var("GUAITA_BANS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("bans.json")),
        history_dir: std::env::var("GUAITA_HISTORY")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("history")),
        certs_dir: std::env::var("GUAITA_CERTS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("certs")),
        acme_dir: std::env::var("GUAITA_ACME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| under("acme")),
        acme_directory: env_or("GUAITA_ACME_DIRECTORY", guaita::acme::LETSENCRYPT),
        acme_ca: std::env::var("GUAITA_ACME_CA")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from),
        https_port: env_or("GUAITA_HTTPS_PORT", "8443").parse().unwrap_or(8443),
        public_url: std::env::var("GUAITA_PUBLIC_URL").ok(),
        public_ip: std::env::var("GUAITA_PUBLIC_IP").ok(),
        cloudflared: env_or("GUAITA_CLOUDFLARED", "cloudflared"),
        capture: env_or("GUAITA_CAPTURE_BYTES", "4096")
            .parse()
            .unwrap_or(4096),
        capture_image: env_or("GUAITA_CAPTURE_IMAGE_BYTES", "262144")
            .parse()
            .unwrap_or(262_144),
        max_flows: env_or("GUAITA_MAX_FLOWS", "1000").parse().unwrap_or(1000),
        max_bytes: env_or("GUAITA_MAX_MEMORY", "33554432")
            .parse()
            .unwrap_or(33_554_432),
        max_decode: env_or("GUAITA_DECODE_MAX", "1048576")
            .parse()
            .unwrap_or(1_048_576),
        dev_user: dev_user(),
    };

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config))
}
