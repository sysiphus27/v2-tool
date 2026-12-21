//! Prepare `v2ray run -c <abs ~/.v2/client.v5.json>` for Start and hand it to `sudo.rs`.
//!
//! On `prepare_start`:
//! - Handles `RouteMode::Off` / `Local` / `Url` (downloading HTTPS route into `~/.v2/route.conf`).
//! - Compiles Shadowrocket `.conf` via `route_compiler` (respecting `geoip_path` if present on disk).
//! - Atomically writes freshly compiled `~/.v2/client.v5.json` (0600) and `~/.v2/tui.json` (0600).
//! - Builds absolute-path argv: `<abs v2ray_bin> run -c <abs ~/.v2/client.v5.json>`.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config_gen::{self, FormState, RouteMode};
use crate::fetch_route::{self, FetchResult};
use crate::fetch_v2;
use crate::route_compiler;

/// Prepared Start: inner `v2ray run` argv plus compiled V5 JSON and route warnings.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PreparedStart {
    pub argv: Vec<String>,
    pub ruleset_warning: bool,
    pub geoip_skipped: usize,
    pub route_path: Option<PathBuf>,
    pub v5_json: String,
    pub darwin_dns_magnet: bool,
}

pub fn client_config_path(home: &Path) -> PathBuf {
    home.join(".v2").join("client.v5.json")
}

pub fn v2ray_bin_path(home: &Path, form: &FormState) -> PathBuf {
    let custom = form.v2ray_path.trim();
    if custom.is_empty() {
        fetch_v2::default_v2ray_bin(home)
    } else {
        PathBuf::from(custom)
    }
}

/// Make a path absolute without requiring it to exist (cwd join).
pub fn abs_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        return p.to_path_buf();
    }
    match std::path::absolute(p) {
        Ok(abs) => abs,
        Err(_) => std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf()),
    }
}

/// `<abs v2ray_bin> run -c <abs client.v5.json>`.
pub fn start_argv(v2ray_bin: &Path, client_config: &Path) -> Vec<String> {
    vec![
        abs_path(v2ray_bin).to_string_lossy().into_owned(),
        "run".into(),
        "-c".into(),
        abs_path(client_config).to_string_lossy().into_owned(),
    ]
}

#[allow(dead_code)]
pub fn format_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if a.is_empty() || a.chars().any(char::is_whitespace) {
                format!("\"{a}\"")
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Download (url) / load (local) / skip (off), compile `.conf`, write `~/.v2/client.v5.json`,
/// and build `v2ray run -c ...` argv. Does not exec `v2ray`.
pub fn prepare_start(home: &Path, form: &FormState) -> Result<PreparedStart> {
    let v2ray = abs_path(&v2ray_bin_path(home, form));

    let (route_path, ruleset_warning, compiled) = match form.route_mode {
        RouteMode::Off => (None, false, None),
        RouteMode::Local => {
            let raw = form.route_local_path.trim();
            if raw.is_empty() {
                bail!("local route path is empty");
            }
            let path = abs_path(Path::new(raw));
            if !path.is_file() {
                bail!("local route file not found: {}", path.display());
            }
            let body = std::fs::read_to_string(&path)
                .with_context(|| format!("read local route {}", path.display()))?;
            let warn = fetch_route::ruleset_heavy(&body);
            let geoip_resolved = fetch_route::resolve_geoip_path(home, &form.geoip_path);
            let cr = route_compiler::compile_shadowrocket(&body, geoip_resolved.as_deref());
            (Some(path), warn, Some(cr))
        }
        RouteMode::Url => {
            let (path, body, ruleset_warning) = if fetch_route::has_cached_route(home) {
                let path = abs_path(&fetch_route::default_route_conf(home));
                let body = std::fs::read_to_string(&path)
                    .with_context(|| format!("read cached route {}", path.display()))?;
                let warn = fetch_route::ruleset_heavy(&body);
                (path, body, warn)
            } else {
                let url = form.route_url.trim();
                if url.is_empty() {
                    bail!("route URL is empty");
                }
                let FetchResult {
                    path,
                    ruleset_warning,
                } = fetch_route::fetch_to_home(home, url)?;
                let path = abs_path(&path);
                let body = std::fs::read_to_string(&path)
                    .with_context(|| format!("read downloaded route {}", path.display()))?;
                if form.geoip_path.trim().is_empty()
                    && !fetch_route::default_geoip_dat(home).is_file()
                    && route_compiler::has_geoip_rules(&body)
                {
                    let _ = fetch_route::ensure_default_geoip_dat(home);
                }
                (path, body, ruleset_warning)
            };
            let geoip_resolved = fetch_route::resolve_geoip_path(home, &form.geoip_path);
            let cr = route_compiler::compile_shadowrocket(&body, geoip_resolved.as_deref());
            (Some(path), ruleset_warning, Some(cr))
        }
    };

    let geoip_skipped = compiled.as_ref().map(|c| c.geoip_skipped).unwrap_or(0);
    let (cfg_path, v5_json) = config_gen::save_to_sync(form, home, compiled.as_ref())?;
    let cfg_abs = abs_path(&cfg_path);

    Ok(PreparedStart {
        argv: start_argv(&v2ray, &cfg_abs),
        ruleset_warning,
        geoip_skipped,
        route_path,
        v5_json,
        darwin_dns_magnet: form.darwin_dns_magnet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch_route::{self, LAZY_FIXTURE, SR_CNIP_FIXTURE};
    use serde_json::Value;

    fn temp_home(tag: &str) -> PathBuf {
        fetch_route::temp_home(&format!("spawn-{tag}"))
    }

    #[test]
    fn start_argv_builds_run_c_with_absolute_paths() {
        let home = PathBuf::from("/tmp/v2-tui-argv");
        let bin = fetch_v2::default_v2ray_bin(&home);
        let cfg = client_config_path(&home);
        let argv = start_argv(&bin, &cfg);
        assert_eq!(argv[1], "run");
        assert_eq!(argv[2], "-c");
        assert!(Path::new(&argv[0]).is_absolute());
        assert!(Path::new(&argv[3]).is_absolute());
        assert!(argv[3].ends_with("client.v5.json"));
    }

    #[test]
    fn prepare_start_off_writes_v5_json_without_router() {
        let home = temp_home("off");
        let form = FormState::default();
        let prepared = prepare_start(&home, &form).unwrap();
        assert_eq!(prepared.argv[1], "run");
        assert_eq!(prepared.argv[2], "-c");
        assert!(!prepared.ruleset_warning);
        assert_eq!(prepared.geoip_skipped, 0);
        assert!(prepared.route_path.is_none());
        assert!(!fetch_route::default_route_conf(&home).exists());
        assert!(client_config_path(&home).is_file());
        let v: Value = serde_json::from_str(&prepared.v5_json).unwrap();
        assert!(v.get("router").is_none());
        assert!(v["services"]["tun"].is_object());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn prepare_start_local_compiles_rules_into_v5_json() {
        let home = temp_home("local");
        let local = home.join("sr_cnip.conf");
        std::fs::write(&local, SR_CNIP_FIXTURE).unwrap();

        let mut form = FormState::default();
        form.route_mode = RouteMode::Local;
        form.route_local_path = local.to_string_lossy().into_owned();

        let prepared = prepare_start(&home, &form).unwrap();
        assert!(!prepared.ruleset_warning);
        assert_eq!(prepared.geoip_skipped, 1);
        assert_eq!(prepared.route_path.as_deref(), Some(local.as_path()));
        let v: Value = serde_json::from_str(&prepared.v5_json).unwrap();
        assert_eq!(v["router"]["domainStrategy"], "IpIfNonMatch");
        assert!(!v["router"]["rule"].as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn prepare_start_local_lazy_sets_warning_without_blocking() {
        let home = temp_home("local-lazy");
        let local = home.join("lazy.conf");
        std::fs::write(&local, LAZY_FIXTURE).unwrap();

        let mut form = FormState::default();
        form.route_mode = RouteMode::Local;
        form.route_local_path = local.to_string_lossy().into_owned();

        let prepared = prepare_start(&home, &form).unwrap();
        assert!(prepared.ruleset_warning);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn prepare_start_local_missing_errors() {
        let home = temp_home("missing");
        let mut form = FormState::default();
        form.route_mode = RouteMode::Local;
        form.route_local_path = home.join("no-such.conf").to_string_lossy().into_owned();
        let err = prepare_start(&home, &form).unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn prepare_start_url_uses_cached_route_without_downloading() {
        let home = temp_home("url-cached");
        fetch_route::install_bytes(&home, SR_CNIP_FIXTURE.as_bytes()).unwrap();

        let mut form = FormState::default();
        form.route_mode = RouteMode::Url;
        // Unreachable URL: proves prepare_start does not trigger any network request when cached.
        form.route_url = "https://127.0.0.1:1/sr_cnip.conf".into();

        let prepared = prepare_start(&home, &form).unwrap();
        assert!(!prepared.ruleset_warning);
        assert_eq!(prepared.geoip_skipped, 1);
        assert_eq!(
            prepared.route_path.as_deref(),
            Some(fetch_route::default_route_conf(&home).as_path())
        );
        let v: Value = serde_json::from_str(&prepared.v5_json).unwrap();
        assert_eq!(v["router"]["domainStrategy"], "IpIfNonMatch");
        assert!(!v["router"]["rule"].as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn prepare_start_url_without_cache_attempts_fetch_and_validates_url() {
        let home = temp_home("url-nocache");
        let mut form = FormState::default();
        form.route_mode = RouteMode::Url;
        form.route_url = String::new();
        let err = prepare_start(&home, &form).unwrap_err();
        assert!(err.to_string().contains("empty"), "{err}");

        form.route_url = "http://example.com/sr_cnip.conf".into();
        let err2 = prepare_start(&home, &form).unwrap_err();
        assert!(
            err2.to_string().to_ascii_lowercase().contains("https"),
            "{err2}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
