//! Form state ↔ `v2-core` V5 JSON (`~/.v2/client.v5.json`) + UI state (`~/.v2/tui.json`).
//!
//! - Emits 100% valid `v2-core` V5 JSON matching `v2ray-conf/src/v5/mod.rs`.
//! - NEVER emits `allow_insecure: true` (forbidden in V5); uses `pinned_peer_certificate_chain_sha256`
//!   + `allow_insecure_if_pinned_peer_certificate: true` when `tls_cert_hash` is configured.
//! - NEVER writes `auth` or sudo password into `tui.json`.
//! - Startup `load_from_home` restores `FormState` from `~/.v2/client.v5.json` + `~/.v2/tui.json`;
//!   missing files stay default without creating `~/.v2`; corrupt files error without rewriting.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::route_compiler::{
    self, compute_tun_ipv4_routes, parse_ipv4_cidr, parse_ipv4_interface_cidr,
    parse_ipv6_interface_cidr, CompiledRoute,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protocol {
    #[default]
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
        }
    }

    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "vless" => Some(Self::Vless),
            "vmess" => Some(Self::Vmess),
            "trojan" => Some(Self::Trojan),
            "shadowsocks" | "ss" => Some(Self::Shadowsocks),
            _ => None,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Vless => Self::Vmess,
            Self::Vmess => Self::Trojan,
            Self::Trojan => Self::Shadowsocks,
            Self::Shadowsocks => Self::Vless,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Vless => Self::Shadowsocks,
            Self::Vmess => Self::Vless,
            Self::Trojan => Self::Vmess,
            Self::Shadowsocks => Self::Trojan,
        }
    }

    pub fn uses_uuid(self) -> bool {
        matches!(self, Self::Vless | Self::Vmess)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    #[default]
    Tcp,
    Ws,
    Grpc,
    HttpUpgrade,
    H2,
    Quic,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Grpc => "grpc",
            Self::HttpUpgrade => "httpupgrade",
            Self::H2 => "h2",
            Self::Quic => "quic",
        }
    }

    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "ws" | "websocket" => Some(Self::Ws),
            "grpc" | "gun" => Some(Self::Grpc),
            "httpupgrade" => Some(Self::HttpUpgrade),
            "h2" | "http" => Some(Self::H2),
            "quic" => Some(Self::Quic),
            _ => None,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Tcp => Self::Ws,
            Self::Ws => Self::Grpc,
            Self::Grpc => Self::HttpUpgrade,
            Self::HttpUpgrade => Self::H2,
            Self::H2 => Self::Quic,
            Self::Quic => Self::Tcp,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Tcp => Self::Quic,
            Self::Ws => Self::Tcp,
            Self::Grpc => Self::Ws,
            Self::HttpUpgrade => Self::Grpc,
            Self::H2 => Self::HttpUpgrade,
            Self::Quic => Self::H2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteMode {
    #[default]
    Off,
    Local,
    Url,
}

impl RouteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Local => "local",
            Self::Url => "url",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Self::Local,
            "url" => Self::Url,
            _ => Self::Off,
        }
    }
}

/// Config tab fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormState {
    // [连接]
    pub protocol: Protocol,
    pub server: String,
    pub auth: String,
    pub tls_sni: String,
    /// Optional Merkle SHA-256 cert chain pin in 64-char hex or base64 (for self-signed V5 servers).
    pub tls_cert_hash: String,
    pub use_tls: bool,
    pub transport: Transport,

    // [TUN]
    pub tun_name: String,
    pub tun_ipv4: String,
    pub tun_ipv6: String,
    pub ipv4_exclude: String,
    /// When false, omit `services.tun.routes` entirely (device only).
    pub write_route: bool,
    pub mtu: String,
    pub sniffing: bool,

    // [路由]
    pub route_mode: RouteMode,
    pub route_local_path: String,
    pub route_url: String,

    // [高级]
    pub advanced_expanded: bool,
    pub transport_path: String,
    pub utls_fingerprint: String,
    pub ss_method: String,
    pub socks5_listen: String,
    pub http_listen: String,
    pub geoip_path: String,
    pub darwin_dns_magnet: bool,
    pub v2ray_path: String,
}

impl Default for FormState {
    fn default() -> Self {
        let default_tun_name = if cfg!(target_os = "macos") {
            "utun123"
        } else {
            "v2tun0"
        };
        Self {
            protocol: Protocol::Vless,
            server: "YOUR_IP_OR_DOMAIN:443".into(),
            auth: "00000000-0000-4000-8000-000000000000".into(),
            tls_sni: "YOUR_IP_OR_DOMAIN".into(),
            tls_cert_hash: String::new(),
            use_tls: true,
            transport: Transport::Tcp,
            tun_name: default_tun_name.into(),
            tun_ipv4: "100.100.100.101/30".into(),
            tun_ipv6: String::new(),
            ipv4_exclude: "YOUR_SERVER_PUBLIC_IP/32".into(),
            write_route: true,
            mtu: "1500".into(),
            sniffing: true,
            route_mode: RouteMode::Off,
            route_local_path: String::new(),
            route_url: String::new(),
            advanced_expanded: false,
            transport_path: String::new(),
            utls_fingerprint: String::new(),
            ss_method: "AES_256_GCM".into(),
            socks5_listen: "127.0.0.1:1080".into(),
            http_listen: String::new(),
            geoip_path: String::new(),
            darwin_dns_magnet: false,
            v2ray_path: String::new(),
        }
    }
}

/// True when targeting macOS `utun` (either running on macOS or `tun_name` starts with `utun`).
pub fn is_darwin_tun(tun_name: &str) -> bool {
    tun_name.trim().to_ascii_lowercase().starts_with("utun") || cfg!(target_os = "macos")
}

/// Parse `host:port`, `[ipv6]:port`, or bare `host` (using `default_port`).
pub fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("host:port is empty");
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("unclosed '[' in address `{s}`"))?;
        let host = host.trim();
        if host.is_empty() {
            bail!("empty IPv6 host in `{s}`");
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            parse_port(p_str)?
        } else {
            bail!("invalid address `{s}`");
        };
        return Ok((host.to_string(), port));
    }

    // Bare IPv6 without brackets (more than one ':')
    if s.matches(':').count() > 1 {
        if s.parse::<IpAddr>().is_ok() {
            return Ok((s.to_string(), default_port));
        }
        bail!("invalid IPv6 address `{s}` (use [ipv6]:port)");
    }

    if let Some((host, port_str)) = s.rsplit_once(':') {
        let host = host.trim();
        if host.is_empty() {
            bail!("empty host in `{s}`");
        }
        let port = parse_port(port_str)?;
        Ok((host.to_string(), port))
    } else {
        Ok((s.to_string(), default_port))
    }
}

fn parse_port(s: &str) -> Result<u16> {
    let p: u16 = s
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port `{s}`"))?;
    if p == 0 {
        bail!("port must be 1..=65535");
    }
    Ok(p)
}

/// Normalize a SHA-256 certificate chain pin (64-char hex or 32-byte base64) into standard base64.
pub fn normalize_cert_hash_b64(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty tls_cert_hash");
    }
    let stripped = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s)
        .trim();
    let hex_candidate: String = stripped.chars().filter(|&c| c != ':').collect();
    if hex_candidate.len() == 64 && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(&hex_candidate).context("decode SHA-256 hex cert hash")?;
        return Ok(B64_STD.encode(bytes));
    }
    for engine in [
        &B64_STD,
        &STANDARD_NO_PAD,
        &URL_SAFE,
        &URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(stripped) {
            if bytes.len() == 32 {
                return Ok(B64_STD.encode(bytes));
            }
        }
    }
    bail!("invalid tls_cert_hash: expected 64-char SHA-256 hex or 32-byte base64")
}

/// Normalize Shadowsocks cipher names to V5 proto enum names (`AES_256_GCM`, `AES_128_GCM`, `CHACHA20_POLY1305`, `NONE`).
pub fn normalize_ss_method(raw: &str) -> String {
    let norm = raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "" | "AES_256_GCM" => "AES_256_GCM".into(),
        "AES_128_GCM" => "AES_128_GCM".into(),
        "CHACHA20_POLY1305" | "CHACHA20_IETF_POLY1305" => "CHACHA20_POLY1305".into(),
        "NONE" | "PLAIN" => "NONE".into(),
        other => other.to_string(),
    }
}

/// Parse user `ipv4_exclude` string (comma/whitespace separated CIDRs or bare IPs).
/// Placeholder tokens containing `"YOUR_"` are ignored so default skeleton Save succeeds;
/// malformed non-placeholder entries return an error.
pub fn parse_ipv4_excludes(raw: &str) -> Result<Vec<(Ipv4Addr, u8)>> {
    let mut out = Vec::new();
    for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = token.trim();
        if t.is_empty() || t.to_ascii_uppercase().contains("YOUR_") {
            continue;
        }
        let cidr = parse_ipv4_cidr(t).with_context(|| format!("invalid ipv4Exclude `{t}`"))?;
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    Ok(out)
}

/// Render 100% valid `v2-core` V5 JSON (`~/.v2/client.v5.json`).
pub fn to_v5_json(form: &FormState, compiled_route: Option<&CompiledRoute>) -> Result<String> {
    let is_darwin = is_darwin_tun(&form.tun_name);
    to_v5_json_with_platform(form, compiled_route, is_darwin)
}

/// Same as [`to_v5_json`] with explicit Darwin/Linux flag (useful for deterministic cross-OS tests).
pub fn to_v5_json_with_platform(
    form: &FormState,
    compiled_route: Option<&CompiledRoute>,
    is_darwin: bool,
) -> Result<String> {
    let mut root = Map::new();

    // 1. log
    root.insert(
        "log".into(),
        json!({
            "error": {
                "type": "Console",
                "level": "Info"
            }
        }),
    );

    // 2. inbounds (optional socks5 + optional http)
    let mut inbounds: Vec<Value> = Vec::new();
    let socks_raw = form.socks5_listen.trim();
    if !socks_raw.is_empty() {
        let (host, port) =
            parse_host_port(socks_raw, 1080).context("invalid socks5.listen")?;
        let mut socks_obj = Map::new();
        socks_obj.insert("tag".into(), json!("socks-in"));
        socks_obj.insert("listen".into(), json!(host));
        socks_obj.insert("port".into(), json!(port));
        socks_obj.insert("protocol".into(), json!("socks"));
        socks_obj.insert(
            "settings".into(),
            json!({
                "address": host,
                "udp_enabled": true
            }),
        );
        if form.sniffing {
            socks_obj.insert(
                "sniffing".into(),
                json!({
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                }),
            );
        }
        inbounds.push(Value::Object(socks_obj));
    }

    let http_raw = form.http_listen.trim();
    if !http_raw.is_empty() {
        let (host, port) = parse_host_port(http_raw, 8080).context("invalid http.listen")?;
        inbounds.push(json!({
            "tag": "http-in",
            "listen": host,
            "port": port,
            "protocol": "http",
            "settings": {}
        }));
    }

    if !inbounds.is_empty() {
        root.insert("inbounds".into(), Value::Array(inbounds));
    }

    // 3. outbounds (ordered so FINAL tag is FIRST)
    let proxy_outbound = build_proxy_outbound(form, is_darwin)?;
    let direct_outbound = build_direct_outbound(is_darwin);
    let block_outbound = json!({
        "tag": "block",
        "protocol": "blackhole",
        "settings": {}
    });

    let final_tag = compiled_route.map(|r| r.final_tag).unwrap_or("proxy");
    let outbounds = match final_tag {
        "direct" => vec![direct_outbound, proxy_outbound, block_outbound],
        "block" => vec![block_outbound, proxy_outbound, direct_outbound],
        _ => vec![proxy_outbound, direct_outbound, block_outbound],
    };
    root.insert("outbounds".into(), Value::Array(outbounds));

    // 4. router (emitted when compiled_route has rules)
    if let Some(cr) = compiled_route {
        if !cr.rules.is_empty() {
            root.insert(
                "router".into(),
                json!({
                    "domainStrategy": "IpIfNonMatch",
                    "rule": cr.rules
                }),
            );
        }
    }

    // 5. services.tun
    let tun_name = form.tun_name.trim();
    if !tun_name.is_empty() {
        let mtu = parse_mtu(&form.mtu)?;
        let mut ips: Vec<Value> = Vec::new();
        let ipv4_raw = form.tun_ipv4.trim();
        if ipv4_raw.is_empty() {
            bail!("TUN address.ipv4 is empty");
        }
        let (ip4, p4) = parse_ipv4_interface_cidr(ipv4_raw)?;
        ips.push(json!({ "ip_addr": ip4.to_string(), "prefix": p4 }));

        let ipv6_raw = form.tun_ipv6.trim();
        if !ipv6_raw.is_empty() {
            let (ip6, p6) = parse_ipv6_interface_cidr(ipv6_raw)?;
            ips.push(json!({ "ip_addr": ip6.to_string(), "prefix": p6 }));
        }

        let mut tun_obj = Map::new();
        tun_obj.insert("name".into(), json!(tun_name));
        tun_obj.insert("mtu".into(), json!(mtu));
        tun_obj.insert("tag".into(), json!("tun-in"));
        tun_obj.insert("ips".into(), Value::Array(ips));

        if form.write_route {
            let mut excludes = parse_ipv4_excludes(&form.ipv4_exclude)?;
            if let Some(cr) = compiled_route {
                for &cidr in cr.tun_exclude_v4_cidrs() {
                    if !excludes.contains(&cidr) {
                        excludes.push(cidr);
                    }
                }
            }
            let routes = compute_tun_ipv4_routes(&excludes, is_darwin);
            let route_vals: Vec<Value> = routes
                .into_iter()
                .map(|(ip, prefix)| json!({ "ip_addr": ip.to_string(), "prefix": prefix }))
                .collect();
            tun_obj.insert("routes".into(), Value::Array(route_vals));
        }

        if form.sniffing {
            tun_obj.insert(
                "sniffing_settings".into(),
                json!({
                    "enabled": true,
                    "destination_override": ["http", "tls", "quic"]
                }),
            );
        }

        root.insert(
            "services".into(),
            json!({
                "tun": Value::Object(tun_obj)
            }),
        );
    }

    let pretty =
        serde_json::to_string_pretty(&Value::Object(root)).context("serialize V5 JSON")?;
    Ok(format!("{pretty}\n"))
}

fn parse_mtu(raw: &str) -> Result<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(1500);
    }
    let mtu: u32 = s
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid TUN mtu `{s}`"))?;
    if !(576..=65535).contains(&mtu) {
        bail!("TUN mtu must be in 576..=65535, got {mtu}");
    }
    Ok(mtu)
}

fn build_proxy_outbound(form: &FormState, is_darwin: bool) -> Result<Value> {
    let (host, port) = parse_host_port(&form.server, 443).context("invalid server address")?;
    let auth = form.auth.trim();
    if auth.is_empty() {
        bail!("auth (UUID / password) is empty");
    }

    let settings = match form.protocol {
        Protocol::Vless | Protocol::Vmess => json!({
            "address": host,
            "port": port,
            "uuid": auth
        }),
        Protocol::Trojan => json!({
            "address": host,
            "port": port,
            "password": auth
        }),
        Protocol::Shadowsocks => json!({
            "address": host,
            "port": port,
            "method": {
                "value": normalize_ss_method(&form.ss_method)
            },
            "password": auth
        }),
    };

    let mut stream = Map::new();
    stream.insert("transport".into(), json!(form.transport.as_str()));

    let path = form.transport_path.trim();
    if !path.is_empty() {
        match form.transport {
            Transport::Ws | Transport::HttpUpgrade | Transport::H2 => {
                stream.insert("transportSettings".into(), json!({ "path": path }));
            }
            Transport::Grpc => {
                stream.insert(
                    "transportSettings".into(),
                    json!({ "service_name": path }),
                );
            }
            Transport::Tcp | Transport::Quic => {}
        }
    }

    if !form.use_tls {
        stream.insert("security".into(), json!("none"));
    } else {
        let mut tls_obj = Map::new();
        let sni = form.tls_sni.trim();
        if !sni.is_empty() {
            tls_obj.insert("server_name".into(), json!(sni));
        }
        let cert_hash = form.tls_cert_hash.trim();
        if !cert_hash.is_empty() {
            let b64 = normalize_cert_hash_b64(cert_hash)?;
            tls_obj.insert("pinned_peer_certificate_chain_sha256".into(), json!([b64]));
            tls_obj.insert("allow_insecure_if_pinned_peer_certificate".into(), json!(true));
        }

        let fp = form.utls_fingerprint.trim();
        if !fp.is_empty() {
            stream.insert("security".into(), json!("utls"));
            stream.insert(
                "securitySettings".into(),
                json!({
                    "tls_config": Value::Object(tls_obj),
                    "imitate": fp
                }),
            );
        } else {
            stream.insert("security".into(), json!("tls"));
            stream.insert("securitySettings".into(), Value::Object(tls_obj));
        }
    }

    if is_darwin {
        stream.insert("socketSettings".into(), json!({ "bindToDevice": "auto" }));
    }

    Ok(json!({
        "tag": "proxy",
        "protocol": form.protocol.as_str(),
        "settings": settings,
        "streamSettings": Value::Object(stream)
    }))
}

fn build_direct_outbound(is_darwin: bool) -> Value {
    if is_darwin {
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": {},
            "streamSettings": {
                "socketSettings": {
                    "bindToDevice": "auto"
                }
            }
        })
    } else {
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": {}
        })
    }
}

// ============================================================================
// Loading & Persistence (`~/.v2/client.v5.json` + `~/.v2/tui.json`)
// ============================================================================

/// On-disk UI settings cache (`~/.v2/tui.json`, mode 0600).
/// NEVER stores `auth` or sudo password.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TuiJson {
    #[serde(default)]
    route_mode: Option<String>,
    #[serde(default)]
    route_url: Option<String>,
    #[serde(default)]
    route_local: Option<String>,
    #[serde(default)]
    ipv4_exclude: Option<String>,
    #[serde(default)]
    write_route: Option<bool>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    tls_cert_hash: Option<String>,
    #[serde(default)]
    utls_fingerprint: Option<String>,
    #[serde(default)]
    ss_method: Option<String>,
    #[serde(default)]
    transport_path: Option<String>,
    #[serde(default)]
    geoip_path: Option<String>,
    #[serde(default)]
    darwin_dns_magnet: Option<bool>,
    #[serde(default)]
    use_tls: Option<bool>,
    #[serde(default)]
    sniffing: Option<bool>,
    #[serde(default)]
    mtu: Option<String>,
    #[serde(default)]
    socks5_listen: Option<String>,
    #[serde(default)]
    http_listen: Option<String>,
    #[serde(default)]
    v2ray_path: Option<String>,
}

/// Restore `FormState` from a `client.v5.json` string.
pub fn from_v5_json(json_str: &str) -> Result<FormState> {
    let root: Value = serde_json::from_str(json_str).context("invalid V5 JSON")?;
    if !root.is_object() {
        bail!("client.v5.json root is not a JSON object");
    }
    let mut form = FormState::default();
    overlay_v5_json(&mut form, &root);
    Ok(form)
}

fn overlay_v5_json(form: &mut FormState, root: &Value) {
    // inbounds -> socks5_listen / http_listen
    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        form.socks5_listen.clear();
        form.http_listen.clear();
        for inb in inbounds {
            let proto = inb
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let listen = inb
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1");
            let port = inb.get("port").and_then(Value::as_u64);
            let formatted = match port {
                Some(p) => format_host_port(listen, p as u16),
                None => continue,
            };
            if proto == "socks" && form.socks5_listen.is_empty() {
                form.socks5_listen = formatted;
            } else if proto == "http" && form.http_listen.is_empty() {
                form.http_listen = formatted;
            }
        }
    }

    // outbounds -> find proxy outbound
    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        let proxy = outbounds
            .iter()
            .find(|o| o.get("tag").and_then(Value::as_str) == Some("proxy"))
            .or_else(|| {
                outbounds.iter().find(|o| {
                    o.get("protocol")
                        .and_then(Value::as_str)
                        .and_then(Protocol::from_str_lossy)
                        .is_some()
                })
            });

        if let Some(p) = proxy {
            if let Some(proto) = p
                .get("protocol")
                .and_then(Value::as_str)
                .and_then(Protocol::from_str_lossy)
            {
                form.protocol = proto;
            }
            if let Some(settings) = p.get("settings").and_then(Value::as_object) {
                let host = extract_ip_or_domain(settings.get("address"));
                let port = settings
                    .get("port")
                    .and_then(Value::as_u64)
                    .map(|v| v as u16);
                if let Some(h) = host {
                    form.server = match port {
                        Some(pt) => format_host_port(&h, pt),
                        None => h,
                    };
                }
                if let Some(u) = settings.get("uuid").and_then(Value::as_str) {
                    form.auth = u.to_string();
                } else if let Some(pw) = settings.get("password").and_then(Value::as_str) {
                    form.auth = pw.to_string();
                }
                if let Some(m) = settings
                    .get("method")
                    .and_then(|m| m.get("value").or(Some(m)))
                    .and_then(Value::as_str)
                {
                    form.ss_method = normalize_ss_method(m);
                }
            }
            if let Some(stream) = p.get("streamSettings").and_then(Value::as_object) {
                if let Some(tr) = stream
                    .get("transport")
                    .and_then(Value::as_str)
                    .and_then(Transport::from_str_lossy)
                {
                    form.transport = tr;
                }
                if let Some(ts) = stream.get("transportSettings").and_then(Value::as_object) {
                    if let Some(path) = ts
                        .get("path")
                        .or_else(|| ts.get("service_name"))
                        .or_else(|| ts.get("serviceName"))
                        .and_then(Value::as_str)
                    {
                        form.transport_path = path.to_string();
                    }
                }
                let sec = stream
                    .get("security")
                    .and_then(Value::as_str)
                    .unwrap_or("none")
                    .to_ascii_lowercase();
                match sec.as_str() {
                    "none" | "" => {
                        form.use_tls = false;
                        form.utls_fingerprint.clear();
                    }
                    "tls" => {
                        form.use_tls = true;
                        form.utls_fingerprint.clear();
                        if let Some(ss) = stream.get("securitySettings") {
                            extract_tls_fields(form, ss);
                        }
                    }
                    "utls" => {
                        form.use_tls = true;
                        if let Some(ss) = stream.get("securitySettings").and_then(Value::as_object)
                        {
                            if let Some(im) = ss.get("imitate").and_then(Value::as_str) {
                                form.utls_fingerprint = im.to_string();
                            }
                            if let Some(tc) =
                                ss.get("tls_config").or_else(|| ss.get("tlsConfig"))
                            {
                                extract_tls_fields(form, tc);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // services.tun
    if let Some(tun) = root
        .get("services")
        .and_then(|s| s.get("tun"))
        .and_then(Value::as_object)
    {
        if let Some(name) = tun.get("name").and_then(Value::as_str) {
            form.tun_name = name.to_string();
        }
        if let Some(mtu) = tun.get("mtu").and_then(Value::as_u64) {
            form.mtu = mtu.to_string();
        }
        if let Some(ips) = tun.get("ips").and_then(Value::as_array) {
            form.tun_ipv6.clear();
            for item in ips {
                if let (Some(addr), Some(prefix)) = (
                    item.get("ip_addr")
                        .or_else(|| item.get("ipAddr"))
                        .and_then(Value::as_str),
                    item.get("prefix").and_then(Value::as_u64),
                ) {
                    if addr.contains(':') {
                        form.tun_ipv6 = format!("{addr}/{prefix}");
                    } else {
                        form.tun_ipv4 = format!("{addr}/{prefix}");
                    }
                }
            }
        }
        form.write_route = tun.get("routes").is_some();
        form.sniffing = tun
            .get("sniffing_settings")
            .or_else(|| tun.get("sniffingSettings"))
            .and_then(|s| s.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }
}

fn extract_tls_fields(form: &mut FormState, tls_val: &Value) {
    if let Some(sni) = tls_val
        .get("server_name")
        .or_else(|| tls_val.get("serverName"))
        .and_then(Value::as_str)
    {
        form.tls_sni = sni.to_string();
    }
    if let Some(pins) = tls_val
        .get("pinned_peer_certificate_chain_sha256")
        .or_else(|| tls_val.get("pinnedPeerCertificateChainSha256"))
        .and_then(Value::as_array)
    {
        if let Some(first) = pins.first().and_then(Value::as_str) {
            form.tls_cert_hash = first.to_string();
        }
    }
}

fn extract_ip_or_domain(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => Some(s.clone()),
        Value::Object(map) => map
            .get("domain")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        _ => None,
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Overlay `~/.v2/tui.json` onto `form`. Missing file → no-op. Invalid JSON → `Err`.
pub fn overlay_tui_json(form: &mut FormState, path: &Path) -> Result<()> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let value: Value =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    if !value.is_object() {
        bail!("tui.json is not a JSON object");
    }
    let parsed: TuiJson =
        serde_json::from_value(value).with_context(|| format!("parse {}", path.display()))?;

    if let Some(m) = parsed.route_mode {
        form.route_mode = RouteMode::parse(&m);
    }
    if let Some(u) = parsed.route_url {
        form.route_url = u;
    }
    if let Some(l) = parsed.route_local {
        form.route_local_path = l;
    }
    if let Some(ex) = parsed.ipv4_exclude {
        form.ipv4_exclude = ex;
    }
    if let Some(wr) = parsed.write_route {
        form.write_route = wr;
    }
    if let Some(p) = parsed.protocol.as_deref().and_then(Protocol::from_str_lossy) {
        form.protocol = p;
    }
    if let Some(t) = parsed
        .transport
        .as_deref()
        .and_then(Transport::from_str_lossy)
    {
        form.transport = t;
    }
    if let Some(h) = parsed.tls_cert_hash {
        form.tls_cert_hash = h;
    }
    if let Some(fp) = parsed.utls_fingerprint {
        form.utls_fingerprint = fp;
    }
    if let Some(ss) = parsed.ss_method {
        form.ss_method = ss;
    }
    if let Some(tp) = parsed.transport_path {
        form.transport_path = tp;
    }
    if let Some(gp) = parsed.geoip_path {
        form.geoip_path = gp;
    }
    if let Some(dm) = parsed.darwin_dns_magnet {
        form.darwin_dns_magnet = dm;
    }
    if let Some(ut) = parsed.use_tls {
        form.use_tls = ut;
    }
    if let Some(sn) = parsed.sniffing {
        form.sniffing = sn;
    }
    if let Some(m) = parsed.mtu {
        form.mtu = m;
    }
    if let Some(s5) = parsed.socks5_listen {
        form.socks5_listen = s5;
    }
    if let Some(hp) = parsed.http_listen {
        form.http_listen = hp;
    }
    if let Some(vp) = parsed.v2ray_path {
        form.v2ray_path = vp;
    }
    Ok(())
}

/// Restore `FormState` from `home/.v2/client.v5.json` + `home/.v2/tui.json`.
/// Missing files stay default without creating `~/.v2`.
pub fn load_from_home(home: &Path) -> Result<FormState> {
    let v2_dir = home.join(".v2");
    let cfg_path = crate::spawn::client_config_path(home);
    let mut form = match std::fs::read_to_string(&cfg_path) {
        Ok(text) => from_v5_json(&text).with_context(|| format!("parse {}", cfg_path.display()))?,
        Err(e) if e.kind() == ErrorKind::NotFound => FormState::default(),
        Err(e) => return Err(e).with_context(|| format!("read {}", cfg_path.display())),
    };
    overlay_tui_json(&mut form, &v2_dir.join("tui.json"))?;
    Ok(form)
}

pub fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("HOME is not set"))
}

/// Atomically save `~/.v2/client.v5.json` (0600) and `~/.v2/tui.json` (0600) synchronously.
pub fn save_to_sync(
    form: &FormState,
    home: &Path,
    compiled_route: Option<&CompiledRoute>,
) -> Result<(PathBuf, String)> {
    let v5_json = to_v5_json(form, compiled_route)?;
    let v2_dir = home.join(".v2");
    ensure_dir_sync(&v2_dir, 0o700)?;

    let cfg_dest = crate::spawn::client_config_path(home);
    write_atomic_0600_sync(&cfg_dest, v5_json.as_bytes())?;

    let tui_dest = save_tui_json_sync(form, home)?;
    let _ = tui_dest;

    Ok((cfg_dest, v5_json))
}

/// Persist `~/.v2/tui.json` (0600) without requiring `server`/`auth` validation for `client.v5.json`.
pub fn save_tui_json_sync(form: &FormState, home: &Path) -> Result<PathBuf> {
    let v2_dir = home.join(".v2");
    ensure_dir_sync(&v2_dir, 0o700)?;
    let tui_body = build_tui_json(form);
    let mut tui_bytes = serde_json::to_vec_pretty(&tui_body).context("serialize tui.json")?;
    tui_bytes.push(b'\n');
    let tui_dest = v2_dir.join("tui.json");
    write_atomic_0600_sync(&tui_dest, &tui_bytes)?;
    Ok(tui_dest)
}

/// Create `~/.v2` (0700 if missing) and atomically write `client.v5.json` + `tui.json` (0600).
/// On Save, if `RouteMode::Local` points to an existing file, compiles it into `client.v5.json`
/// without doing any network I/O; otherwise writes without compiled routes.
pub async fn save_to_home(form: &FormState) -> Result<PathBuf> {
    save_to(form, &home_dir()?).await
}

pub async fn save_to(form: &FormState, home: &Path) -> Result<PathBuf> {
    let compiled = compile_existing_route_for_save(form, home);
    let form_clone = form.clone();
    let home_clone = home.to_path_buf();
    let (path, _json) = tokio::task::spawn_blocking(move || {
        save_to_sync(&form_clone, &home_clone, compiled.as_ref())
    })
    .await
    .context("save task join error")??;
    Ok(path)
}

fn compile_existing_route_for_save(form: &FormState, home: &Path) -> Option<CompiledRoute> {
    let geoip_resolved = crate::fetch_route::resolve_geoip_path(home, &form.geoip_path);
    let path = match form.route_mode {
        RouteMode::Off => return None,
        RouteMode::Local => {
            let p = form.route_local_path.trim();
            if p.is_empty() {
                return None;
            }
            PathBuf::from(p)
        }
        RouteMode::Url => crate::fetch_route::default_route_conf(home),
    };
    let body = std::fs::read_to_string(&path).ok()?;
    Some(route_compiler::compile_shadowrocket(
        &body,
        geoip_resolved.as_deref(),
    ))
}

fn build_tui_json(form: &FormState) -> TuiJson {
    TuiJson {
        route_mode: Some(form.route_mode.as_str().to_string()),
        route_url: Some(form.route_url.clone()),
        route_local: Some(form.route_local_path.clone()),
        ipv4_exclude: Some(form.ipv4_exclude.clone()),
        write_route: Some(form.write_route),
        protocol: Some(form.protocol.as_str().to_string()),
        transport: Some(form.transport.as_str().to_string()),
        tls_cert_hash: Some(form.tls_cert_hash.clone()),
        utls_fingerprint: Some(form.utls_fingerprint.clone()),
        ss_method: Some(form.ss_method.clone()),
        transport_path: Some(form.transport_path.clone()),
        geoip_path: Some(form.geoip_path.clone()),
        darwin_dns_magnet: Some(form.darwin_dns_magnet),
        use_tls: Some(form.use_tls),
        sniffing: Some(form.sniffing),
        mtu: Some(form.mtu.clone()),
        socks5_listen: Some(form.socks5_listen.clone()),
        http_listen: Some(form.http_listen.clone()),
        v2ray_path: Some(form.v2ray_path.clone()),
    }
}

fn write_atomic_0600_sync(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("dest has no parent: {}", dest.display()))?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    struct Cleanup<'a>(&'a Path);
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }
    let _cleanup = Cleanup(&tmp);
    std::fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    set_mode(&tmp, 0o600)?;
    std::fs::rename(&tmp, dest)
        .with_context(|| format!("rename {} -> {}", tmp.display(), dest.display()))?;
    set_mode(dest, 0o600)?;
    Ok(())
}

fn ensure_dir_sync(dir: &Path, mode: u32) -> Result<()> {
    match std::fs::metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                bail!("{} exists and is not a directory", dir.display());
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
            set_mode(dir, mode)?;
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("stat {}", dir.display())),
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .with_context(|| format!("metadata {}", path.display()))?
            .permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(path, perms)
            .with_context(|| format!("chmod {:o} {}", mode, path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch_route::SR_CNIP_FIXTURE;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "v2-tui-cfg-{tag}-{nanos}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn v2ray_test_bin() -> Option<PathBuf> {
        if let Ok(p) = std::env::var("V2RAY_TEST_BIN") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        let local = PathBuf::from("/home/antigravity/v2-core/target/release/v2ray");
        if local.is_file() {
            return Some(local);
        }
        None
    }

    fn run_v2ray_test(label: &str, json_str: &str) {
        let Some(bin) = v2ray_test_bin() else {
            eprintln!("skip v2ray test ({label}): /home/antigravity/v2-core/target/release/v2ray not found");
            return;
        };
        let dir = scratch_dir(&format!("v2test-{label}"));
        let cfg = dir.join("client.v5.json");
        std::fs::write(&cfg, json_str).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["test", "-c"])
            .arg(&cfg)
            .output()
            .expect("invoke v2ray test");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "v2ray test failed for `{label}` (status {:?}):\nstdout: {stdout}\nstderr: {stderr}\n--- config ---\n{json_str}",
            out.status
        );
        assert!(
            stdout.contains("Configuration OK") || stderr.contains("Configuration OK"),
            "expected 'Configuration OK' for `{label}`, got stdout={stdout} stderr={stderr}"
        );
    }

    #[test]
    fn default_v5_json_shape_and_never_allow_insecure() {
        let form = FormState::default();
        let json_str = to_v5_json(&form, None).unwrap();
        assert!(!json_str.contains("allow_insecure\""), "{json_str}");
        assert!(!json_str.contains("::/0"), "{json_str}");
        let v: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["log"]["error"]["type"], "Console");
        assert_eq!(v["log"]["error"]["level"], "Info");
        assert_eq!(v["inbounds"][0]["tag"], "socks-in");
        assert_eq!(v["inbounds"][0]["port"], 1080);
        assert_eq!(v["outbounds"][0]["tag"], "proxy");
        assert_eq!(v["outbounds"][0]["protocol"], "vless");
        assert_eq!(v["outbounds"][1]["tag"], "direct");
        assert_eq!(v["outbounds"][2]["tag"], "block");
        assert_eq!(v["services"]["tun"]["tag"], "tun-in");
        assert_eq!(v["services"]["tun"]["mtu"], 1500);
        assert!(v["services"]["tun"]["routes"].is_array());
        assert_eq!(v["services"]["tun"]["sniffing_settings"]["enabled"], true);
        run_v2ray_test("default-vless-tls-tun", &json_str);
    }

    #[test]
    fn cert_hash_hex_and_base64_pinning_never_emits_allow_insecure() {
        let hex_pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let expected_b64 = B64_STD.encode(hex::decode(hex_pin).unwrap());
        assert_eq!(normalize_cert_hash_b64(hex_pin).unwrap(), expected_b64);
        assert_eq!(
            normalize_cert_hash_b64(&expected_b64).unwrap(),
            expected_b64
        );
        assert!(normalize_cert_hash_b64("not-a-hash").is_err());

        let mut form = FormState::default();
        form.tls_cert_hash = hex_pin.into();
        let json_str = to_v5_json(&form, None).unwrap();
        let v: Value = serde_json::from_str(&json_str).unwrap();
        let sec = &v["outbounds"][0]["streamSettings"]["securitySettings"];
        assert_eq!(
            sec["pinned_peer_certificate_chain_sha256"],
            json!([expected_b64])
        );
        assert_eq!(sec["allow_insecure_if_pinned_peer_certificate"], true);
        assert!(sec.get("allow_insecure").is_none());
        run_v2ray_test("vless-pinned-cert", &json_str);
    }

    #[test]
    fn darwin_utun_sets_bind_to_device_auto_and_excludes_zero_slash_8() {
        let mut form = FormState::default();
        form.tun_name = "utun123".into();
        form.ipv4_exclude = "203.0.113.1/32".into();
        let json_str = to_v5_json_with_platform(&form, None, true).unwrap();
        let v: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["socketSettings"]["bindToDevice"],
            "auto"
        );
        assert_eq!(
            v["outbounds"][1]["streamSettings"]["socketSettings"]["bindToDevice"],
            "auto"
        );
        let routes = v["services"]["tun"]["routes"].as_array().unwrap();
        assert!(!routes.is_empty());
        assert!(!routes.iter().any(|r| r["prefix"] == 0));
        assert!(!json_str.contains("::/0"));
        run_v2ray_test("darwin-utun-vless", &json_str);
    }

    #[test]
    fn write_route_false_omits_routes() {
        let mut form = FormState::default();
        form.write_route = false;
        let json_str = to_v5_json(&form, None).unwrap();
        let v: Value = serde_json::from_str(&json_str).unwrap();
        assert!(v["services"]["tun"].get("routes").is_none());
        run_v2ray_test("write-route-off", &json_str);
    }

    #[test]
    fn all_protocols_transports_and_compiled_sr_cnip_pass_v2ray_test() {
        // 1. VMess + WS + uTLS + TUN + HTTP inbound
        let mut f_vmess = FormState::default();
        f_vmess.protocol = Protocol::Vmess;
        f_vmess.transport = Transport::Ws;
        f_vmess.transport_path = "/ws".into();
        f_vmess.utls_fingerprint = "chrome_auto".into();
        f_vmess.http_listen = "127.0.0.1:8080".into();
        f_vmess.ipv4_exclude = "203.0.113.5/32".into();
        let j_vmess = to_v5_json(&f_vmess, None).unwrap();
        let v_vmess: Value = serde_json::from_str(&j_vmess).unwrap();
        assert_eq!(v_vmess["outbounds"][0]["protocol"], "vmess");
        assert_eq!(v_vmess["outbounds"][0]["streamSettings"]["security"], "utls");
        assert_eq!(
            v_vmess["outbounds"][0]["streamSettings"]["securitySettings"]["imitate"],
            "chrome_auto"
        );
        assert_eq!(
            v_vmess["outbounds"][0]["streamSettings"]["transportSettings"]["path"],
            "/ws"
        );
        run_v2ray_test("vmess-ws-utls-tun", &j_vmess);

        // 2. Trojan + gRPC + TLS + TUN
        let mut f_trojan = FormState::default();
        f_trojan.protocol = Protocol::Trojan;
        f_trojan.auth = "strong-trojan-pass".into();
        f_trojan.transport = Transport::Grpc;
        f_trojan.transport_path = "GunService".into();
        let j_trojan = to_v5_json(&f_trojan, None).unwrap();
        let v_trojan: Value = serde_json::from_str(&j_trojan).unwrap();
        assert_eq!(v_trojan["outbounds"][0]["protocol"], "trojan");
        assert_eq!(
            v_trojan["outbounds"][0]["streamSettings"]["transportSettings"]["service_name"],
            "GunService"
        );
        run_v2ray_test("trojan-grpc-tls-tun", &j_trojan);

        // 3. Shadowsocks + HTTPUpgrade + no TLS + TUN
        let mut f_ss = FormState::default();
        f_ss.protocol = Protocol::Shadowsocks;
        f_ss.auth = "ss-secret".into();
        f_ss.ss_method = "chacha20-poly1305".into();
        f_ss.use_tls = false;
        f_ss.transport = Transport::HttpUpgrade;
        f_ss.transport_path = "/up".into();
        let j_ss = to_v5_json(&f_ss, None).unwrap();
        let v_ss: Value = serde_json::from_str(&j_ss).unwrap();
        assert_eq!(v_ss["outbounds"][0]["protocol"], "shadowsocks");
        assert_eq!(
            v_ss["outbounds"][0]["settings"]["method"]["value"],
            "CHACHA20_POLY1305"
        );
        assert_eq!(v_ss["outbounds"][0]["streamSettings"]["security"], "none");
        run_v2ray_test("shadowsocks-httpupgrade-tun", &j_ss);

        // 4. VLESS + H2 + compiled Shadowrocket sr_cnip rules (including FINAL ordering!)
        let compiled = route_compiler::compile_shadowrocket(SR_CNIP_FIXTURE, None);
        let mut f_route = FormState::default();
        f_route.transport = Transport::H2;
        f_route.transport_path = "/h2".into();
        f_route.ipv4_exclude = "198.51.100.2/32".into();
        let j_route = to_v5_json(&f_route, Some(&compiled)).unwrap();
        let v_route: Value = serde_json::from_str(&j_route).unwrap();
        assert_eq!(v_route["router"]["domainStrategy"], "IpIfNonMatch");
        assert!(!v_route["router"]["rule"].as_array().unwrap().is_empty());
        assert_eq!(v_route["outbounds"][0]["tag"], "proxy");
        run_v2ray_test("vless-h2-sr-cnip", &j_route);

        // 5. FINAL,DIRECT puts `direct` outbound FIRST!
        let compiled_direct = route_compiler::compile_shadowrocket(
            "[Rule]\nDOMAIN-SUFFIX,google.com,PROXY\nFINAL,DIRECT\n",
            None,
        );
        let j_dir = to_v5_json(&f_route, Some(&compiled_direct)).unwrap();
        let v_dir: Value = serde_json::from_str(&j_dir).unwrap();
        assert_eq!(v_dir["outbounds"][0]["tag"], "direct");
        assert_eq!(v_dir["outbounds"][1]["tag"], "proxy");
        run_v2ray_test("final-direct-ordering", &j_dir);

        // 6. VLESS + QUIC + TLS
        let mut f_quic = FormState::default();
        f_quic.transport = Transport::Quic;
        let j_quic = to_v5_json(&f_quic, None).unwrap();
        run_v2ray_test("vless-quic-tls", &j_quic);

        // 7. Full sr_cnip.conf bypass-tun with `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`
        // (tested with `tun_name` empty so `v2ray test -c` validates router CIDRs without touching any OS TUN interface)
        let real_sr_cnip = "\
[General]
bypass-system = true
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, fe80::/10, fc00::/7, localhost, *.local
bypass-tun = 10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,233.252.0.0/24,224.0.0.0/4,255.255.255.255/32,::1/128,::ffff:0:0/96,::ffff:0:0:0/96,64:ff9b::/96,64:ff9b:1::/48,100::/64,2001::/32,2001:20::/28,2001:db8::/32,2002::/16,3fff::/20,5f00::/16,fc00::/7,fe80::/10,ff00::/8
[Rule]
DOMAIN-SUFFIX,google.com,PROXY
IP-CIDR,91.108.56.0/22,PROXY
GEOIP,CN,DIRECT
FINAL,proxy
";
        let compiled_real = route_compiler::compile_shadowrocket(real_sr_cnip, None);
        let mut f_no_tun = FormState::default();
        f_no_tun.tun_name.clear();
        let j_real = to_v5_json(&f_no_tun, Some(&compiled_real)).unwrap();
        assert!(j_real.contains("\"::ffff:0:0\""));
        assert!(!j_real.contains("\"::ffff:0.0.0.0\""));
        run_v2ray_test("real-sr-cnip-no-tun", &j_real);
    }

    #[tokio::test]
    async fn save_and_load_roundtrip_0600_and_no_auth_in_tui_json() {
        let home = scratch_dir("roundtrip");
        let mut form = FormState::default();
        form.protocol = Protocol::Trojan;
        form.server = "198.51.100.10:8443".into();
        form.auth = "super-secret-trojan-pw".into();
        form.tls_sni = "proxy.example.com".into();
        form.tls_cert_hash =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
        form.transport = Transport::Ws;
        form.transport_path = "/tunnel".into();
        form.utls_fingerprint = "firefox_auto".into();
        form.tun_name = "utun88".into();
        form.tun_ipv4 = "100.100.100.101/30".into();
        form.tun_ipv6 = "fd00::1/126".into();
        form.ipv4_exclude = "198.51.100.10/32".into();
        form.write_route = true;
        form.mtu = "1420".into();
        form.sniffing = true;
        form.route_mode = RouteMode::Url;
        form.route_url = "https://example.com/sr_cnip.conf".into();
        form.socks5_listen = "127.0.0.1:10808".into();
        form.http_listen = "127.0.0.1:10809".into();
        form.geoip_path = "/usr/share/v2ray/geoip.dat".into();
        form.darwin_dns_magnet = true;
        form.v2ray_path = "/opt/bin/v2ray".into();

        let cfg_path = save_to(&form, &home).await.unwrap();
        assert_eq!(cfg_path, home.join(".v2").join("client.v5.json"));
        let tui_path = home.join(".v2").join("tui.json");
        assert!(cfg_path.is_file());
        assert!(tui_path.is_file());

        let cfg_mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        let tui_mode = std::fs::metadata(&tui_path).unwrap().permissions().mode() & 0o777;
        let dir_mode = std::fs::metadata(home.join(".v2"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cfg_mode, 0o600);
        assert_eq!(tui_mode, 0o600);
        assert_eq!(dir_mode, 0o700);

        // tui.json must NEVER contain auth!
        let tui_text = std::fs::read_to_string(&tui_path).unwrap();
        assert!(!tui_text.contains("super-secret-trojan-pw"), "{tui_text}");
        assert!(!tui_text.contains("\"auth\""), "{tui_text}");

        // Reload full form
        let loaded = load_from_home(&home).unwrap();
        assert_eq!(loaded.protocol, form.protocol);
        assert_eq!(loaded.server, form.server);
        assert_eq!(loaded.auth, form.auth);
        assert_eq!(loaded.tls_sni, form.tls_sni);
        assert_eq!(loaded.tls_cert_hash, form.tls_cert_hash);
        assert_eq!(loaded.use_tls, form.use_tls);
        assert_eq!(loaded.transport, form.transport);
        assert_eq!(loaded.transport_path, form.transport_path);
        assert_eq!(loaded.utls_fingerprint, form.utls_fingerprint);
        assert_eq!(loaded.tun_name, form.tun_name);
        assert_eq!(loaded.tun_ipv4, form.tun_ipv4);
        assert_eq!(loaded.tun_ipv6, form.tun_ipv6);
        assert_eq!(loaded.ipv4_exclude, form.ipv4_exclude);
        assert_eq!(loaded.write_route, form.write_route);
        assert_eq!(loaded.mtu, form.mtu);
        assert_eq!(loaded.sniffing, form.sniffing);
        assert_eq!(loaded.route_mode, form.route_mode);
        assert_eq!(loaded.route_url, form.route_url);
        assert_eq!(loaded.socks5_listen, form.socks5_listen);
        assert_eq!(loaded.http_listen, form.http_listen);
        assert_eq!(loaded.geoip_path, form.geoip_path);
        assert_eq!(loaded.darwin_dns_magnet, form.darwin_dns_magnet);
        assert_eq!(loaded.v2ray_path, form.v2ray_path);

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn missing_home_stays_default_and_corrupt_json_errors_without_clobbering() {
        let home = scratch_dir("missing-and-bad");
        assert_eq!(load_from_home(&home).unwrap(), FormState::default());
        assert!(!home.join(".v2").exists());

        std::fs::create_dir_all(home.join(".v2")).unwrap();
        let cfg = home.join(".v2").join("client.v5.json");
        std::fs::write(&cfg, "not valid json").unwrap();
        assert!(load_from_home(&home).is_err());
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "not valid json");

        let _ = std::fs::remove_dir_all(&home);
    }
}
