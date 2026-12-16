//! Shadowrocket-style `.conf` parser & compiler for `v2-core` V5 JSON routing + TUN CIDR math.
//!
//! - Parses `[General]` (`skip-proxy`, `bypass-tun`, `tun-excluded-routes`) and `[Rule]`
//!   (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `GEOIP`, `FINAL`).
//! - Preserves exact top-to-bottom precedence by coalescing ONLY adjacent domain rules with
//!   the same target tag, and adjacent IP/GEOIP rules with the same target tag (never mixing
//!   `domain` and `geoip` on the same V2Ray rule, since V2Ray ANDs different matchers).
//! - Provides portable IPv4/IPv6 CIDR prefix subtraction for Linux TUN and Darwin `utun`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{bail, Result};
use serde_json::{json, Value};

/// Compiled result of a Shadowrocket `.conf` file.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledRoute {
    /// Final fallback outbound tag: `"proxy"`, `"direct"`, or `"block"`.
    pub final_tag: &'static str,
    /// Ordered V5 `SimplifiedRoutingRule` JSON objects.
    pub rules: Vec<Value>,
    /// IPv4 CIDRs from `[General]` (`skip-proxy`, `bypass-tun`, `tun-excluded-routes`).
    tun_exclude_v4: Vec<(Ipv4Addr, u8)>,
    /// IPv6 CIDRs from `[General]` (`skip-proxy`, `bypass-tun`, `tun-excluded-routes`).
    tun_exclude_v6: Vec<(Ipv6Addr, u8)>,
    pub domain_rule_count: usize,
    pub ip_rule_count: usize,
    pub geoip_rule_count: usize,
    pub geoip_skipped: usize,
    pub ruleset_skipped: usize,
    pub unknown_skipped: usize,
}

impl CompiledRoute {
    pub fn tun_exclude_v4_cidrs(&self) -> &[(Ipv4Addr, u8)] {
        &self.tun_exclude_v4
    }

    #[allow(dead_code)]
    pub fn tun_exclude_v6_cidrs(&self) -> &[(Ipv6Addr, u8)] {
        &self.tun_exclude_v6
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DomainEntry {
    kind: &'static str, // "Full" | "RootDomain" | "Plain"
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CidrEntry {
    ip_addr: String,
    prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GeoIpCodeEntry {
    code: String,
    file_path: String,
}

enum RuleGroupKind {
    Domain(Vec<DomainEntry>),
    GeoIp {
        cidrs: Vec<CidrEntry>,
        codes: Vec<GeoIpCodeEntry>,
    },
}

struct RuleGroup {
    tag: &'static str,
    kind: RuleGroupKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    General,
    Rule,
    Other,
}

/// Compile a Shadowrocket `.conf` body into V5 `SimplifiedRoutingRule` JSON objects.
///
/// `geoip_path`: if `Some(p)` and `p` exists as a regular file on disk, `GEOIP` rules emit
/// `{"code": "<CC>", "file_path": p}`. Otherwise `GEOIP` lines are counted in `geoip_skipped`
/// instead of causing `v2ray` startup to fail.
pub fn compile_shadowrocket(body: &str, geoip_path: Option<&str>) -> CompiledRoute {
    let valid_geoip_path: Option<String> = geoip_path
        .map(str::trim)
        .filter(|p| !p.is_empty() && Path::new(p).is_file())
        .map(ToOwned::to_owned);

    let mut section = Section::None;
    let mut skip_domains: Vec<DomainEntry> = Vec::new();
    let mut exclude_v4: Vec<(Ipv4Addr, u8)> = Vec::new();
    let mut exclude_v6: Vec<(Ipv6Addr, u8)> = Vec::new();
    let mut groups: Vec<RuleGroup> = Vec::new();
    let mut final_tag: &'static str = "proxy";

    let mut domain_rule_count = 0usize;
    let mut ip_rule_count = 0usize;
    let mut geoip_rule_count = 0usize;
    let mut geoip_skipped = 0usize;
    let mut ruleset_skipped = 0usize;
    let mut unknown_skipped = 0usize;

    // Pass 1: parse `[General]` first, collect `[Rule]` lines in order so `[General]`
    // skip-proxy / bypass-tun are ALWAYS emitted at top priority before any `[Rule]` lines,
    // even if a file places `[General]` after `[Rule]`.
    let mut rule_lines: Vec<String> = Vec::new();

    for raw in body.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        let line = strip_inline_hash(trimmed);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "general" => Section::General,
                "rule" => Section::Rule,
                _ => Section::Other,
            };
            continue;
        }

        match section {
            Section::General => {
                if let Some((key, val)) = line.split_once('=') {
                    let key = key.trim().to_ascii_lowercase();
                    let val = val.trim();
                    match key.as_str() {
                        "skip-proxy" => {
                            parse_skip_proxy_list(
                                val,
                                &mut skip_domains,
                                &mut exclude_v4,
                                &mut exclude_v6,
                            );
                        }
                        "bypass-tun" | "tun-excluded-routes" => {
                            parse_cidr_list(val, &mut exclude_v4, &mut exclude_v6);
                        }
                        _ => {}
                    }
                }
            }
            Section::Rule | Section::None => {
                // In Section::None ignore `key = value` lines, accept comma-separated rules.
                if section == Section::None && line.contains('=') && !line.contains(',') {
                    continue;
                }
                rule_lines.push(line.to_string());
            }
            Section::Other => {}
        }
    }

    // Deduplicate general CIDRs while preserving insertion order.
    dedup_preserve(&mut exclude_v4);
    dedup_preserve(&mut exclude_v6);

    // Emit `[General]` top-priority direct rules.
    if !skip_domains.is_empty() {
        domain_rule_count += skip_domains.len();
        groups.push(RuleGroup {
            tag: "direct",
            kind: RuleGroupKind::Domain(skip_domains),
        });
    }
    if !exclude_v4.is_empty() || !exclude_v6.is_empty() {
        let mut cidrs = Vec::with_capacity(exclude_v4.len() + exclude_v6.len());
        for &(ip, prefix) in &exclude_v4 {
            cidrs.push(CidrEntry {
                ip_addr: ip.to_string(),
                prefix,
            });
        }
        for &(ip, prefix) in &exclude_v6 {
            cidrs.push(CidrEntry {
                ip_addr: format_ipv6_cidr_addr(ip),
                prefix,
            });
        }
        ip_rule_count += cidrs.len();
        groups.push(RuleGroup {
            tag: "direct",
            kind: RuleGroupKind::GeoIp {
                cidrs,
                codes: Vec::new(),
            },
        });
    }

    // Pass 2: compile `[Rule]` lines in exact top-to-bottom order.
    for line in &rule_lines {
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.is_empty() || parts[0].is_empty() {
            continue;
        }
        let kind_upper = parts[0].to_ascii_uppercase();
        match kind_upper.as_str() {
            "FINAL" => {
                // FINAL,<POLICY>[,dns-failed] (or FINAL,dns-failed,<POLICY>)
                if let Some(tag) = parts
                    .get(1)
                    .and_then(|p| map_policy(p))
                    .or_else(|| parts.get(2).and_then(|p| map_policy(p)))
                {
                    final_tag = tag;
                } else {
                    unknown_skipped += 1;
                }
            }
            "RULE-SET" => {
                ruleset_skipped += 1;
            }
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" => {
                let (Some(raw_val), Some(raw_policy)) = (parts.get(1), parts.get(2)) else {
                    unknown_skipped += 1;
                    continue;
                };
                let Some(tag) = map_policy(raw_policy) else {
                    unknown_skipped += 1;
                    continue;
                };
                let val = if kind_upper == "DOMAIN-SUFFIX" {
                    raw_val.trim_start_matches('.')
                } else {
                    raw_val
                };
                if val.is_empty() {
                    unknown_skipped += 1;
                    continue;
                }
                let domain_type = match kind_upper.as_str() {
                    "DOMAIN" => "Full",
                    "DOMAIN-SUFFIX" => "RootDomain",
                    "DOMAIN-KEYWORD" => "Plain",
                    _ => unreachable!(),
                };
                push_domain_rule(
                    &mut groups,
                    tag,
                    DomainEntry {
                        kind: domain_type,
                        value: val.to_string(),
                    },
                );
                domain_rule_count += 1;
            }
            "IP-CIDR" | "IP-CIDR6" => {
                let (Some(raw_cidr), Some(raw_policy)) = (parts.get(1), parts.get(2)) else {
                    unknown_skipped += 1;
                    continue;
                };
                let Some(tag) = map_policy(raw_policy) else {
                    unknown_skipped += 1;
                    continue;
                };
                match parse_ip_cidr_entry(raw_cidr) {
                    Some(cidr) => {
                        push_cidr_rule(&mut groups, tag, cidr);
                        ip_rule_count += 1;
                    }
                    None => {
                        unknown_skipped += 1;
                    }
                }
            }
            "GEOIP" => {
                let (Some(raw_cc), Some(raw_policy)) = (parts.get(1), parts.get(2)) else {
                    unknown_skipped += 1;
                    continue;
                };
                let Some(tag) = map_policy(raw_policy) else {
                    unknown_skipped += 1;
                    continue;
                };
                let cc = raw_cc.trim();
                if cc.is_empty() {
                    unknown_skipped += 1;
                    continue;
                }
                if let Some(ref gpath) = valid_geoip_path {
                    push_geoip_code_rule(
                        &mut groups,
                        tag,
                        GeoIpCodeEntry {
                            code: cc.to_ascii_uppercase(),
                            file_path: gpath.clone(),
                        },
                    );
                    geoip_rule_count += 1;
                } else {
                    geoip_skipped += 1;
                }
            }
            _ => {
                unknown_skipped += 1;
            }
        }
    }

    let rules = groups
        .into_iter()
        .filter_map(rule_group_to_json)
        .collect();

    CompiledRoute {
        final_tag,
        rules,
        tun_exclude_v4: exclude_v4,
        tun_exclude_v6: exclude_v6,
        domain_rule_count,
        ip_rule_count,
        geoip_rule_count,
        geoip_skipped,
        ruleset_skipped,
        unknown_skipped,
    }
}

fn map_policy(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => Some("direct"),
        "PROXY" => Some("proxy"),
        "REJECT" | "REJECT-TINYGIF" | "REJECT-DROP" | "REJECT-NO-DROP" => Some("block"),
        _ => None,
    }
}

fn strip_inline_hash(line: &str) -> &str {
    match line.find('#') {
        Some(i) => line[..i].trim_end(),
        None => line,
    }
}

fn parse_skip_proxy_list(
    val: &str,
    domains: &mut Vec<DomainEntry>,
    v4: &mut Vec<(Ipv4Addr, u8)>,
    v6: &mut Vec<(Ipv6Addr, u8)>,
) {
    for raw_item in val.split(',') {
        let item = raw_item.trim();
        if item.is_empty() || item == "*" {
            continue;
        }
        if let Ok(c4) = parse_ipv4_cidr(item) {
            v4.push(c4);
            continue;
        }
        if let Ok((ip6, prefix)) = parse_ipv6_cidr(item) {
            if let (Some(ip4), true) = (ip6.to_ipv4_mapped(), prefix > 96) {
                v4.push((ip4, prefix - 96));
            } else {
                v6.push((ip6, prefix));
            }
            continue;
        }
        if let Some(c4) = parse_ipv4_wildcard(item) {
            v4.push(c4);
            continue;
        }
        if let Some(root) = item
            .strip_prefix("*.")
            .or_else(|| item.strip_prefix('.'))
        {
            let root = root.trim();
            if !root.is_empty() && !root.contains('*') {
                domains.push(DomainEntry {
                    kind: "RootDomain",
                    value: root.to_string(),
                });
            }
        } else if !item.contains('*') && !item.contains('/') {
            domains.push(DomainEntry {
                kind: "Full",
                value: item.to_string(),
            });
        }
    }
}

fn parse_cidr_list(
    val: &str,
    v4: &mut Vec<(Ipv4Addr, u8)>,
    v6: &mut Vec<(Ipv6Addr, u8)>,
) {
    for raw_item in val.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        if let Ok(c4) = parse_ipv4_cidr(item) {
            v4.push(c4);
        } else if let Ok((ip6, prefix)) = parse_ipv6_cidr(item) {
            if let (Some(ip4), true) = (ip6.to_ipv4_mapped(), prefix > 96) {
                v4.push((ip4, prefix - 96));
            } else {
                v6.push((ip6, prefix));
            }
        } else if let Some(c4) = parse_ipv4_wildcard(item) {
            v4.push(c4);
        }
    }
}

/// Handle macOS/Shadowrocket wildcard IPv4 notation like `192.168.*` or `10.*` or `172.16.1.*`.
fn parse_ipv4_wildcard(s: &str) -> Option<(Ipv4Addr, u8)> {
    let prefix_part = s.strip_suffix(".*")?;
    let octets: Vec<u8> = prefix_part
        .split('.')
        .map(|p| p.parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    match octets.as_slice() {
        [a] => Some((Ipv4Addr::new(*a, 0, 0, 0), 8)),
        [a, b] => Some((Ipv4Addr::new(*a, *b, 0, 0), 16)),
        [a, b, c] => Some((Ipv4Addr::new(*a, *b, *c, 0), 24)),
        _ => None,
    }
}

fn format_ipv6_cidr_addr(ip: Ipv6Addr) -> String {
    if let Some(v4) = ip.to_ipv4_mapped() {
        let [a, b, c, d] = v4.octets();
        let hi = u16::from_be_bytes([a, b]);
        let lo = u16::from_be_bytes([c, d]);
        format!("::ffff:{hi:x}:{lo:x}")
    } else {
        ip.to_string()
    }
}

/// True when `body` contains at least one active `GEOIP,<CC>,<POLICY>` rule line.
pub fn has_geoip_rules(body: &str) -> bool {
    let mut section = Section::None;
    for raw in body.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        let line = strip_inline_hash(trimmed);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "general" => Section::General,
                "rule" => Section::Rule,
                _ => Section::Other,
            };
            continue;
        }
        if matches!(section, Section::Rule | Section::None) {
            let mut parts = line.split(',').map(str::trim);
            if let (Some(kind), Some(cc), Some(pol)) = (parts.next(), parts.next(), parts.next()) {
                if kind.eq_ignore_ascii_case("GEOIP") && !cc.is_empty() && map_policy(pol).is_some()
                {
                    return true;
                }
            }
        }
    }
    false
}

fn parse_ip_cidr_entry(s: &str) -> Option<CidrEntry> {
    if let Ok((ip, prefix)) = parse_ipv4_cidr(s) {
        return Some(CidrEntry {
            ip_addr: ip.to_string(),
            prefix,
        });
    }
    if let Ok((ip, prefix)) = parse_ipv6_cidr(s) {
        if let (Some(v4), true) = (ip.to_ipv4_mapped(), prefix > 96) {
            return Some(CidrEntry {
                ip_addr: v4.to_string(),
                prefix: prefix - 96,
            });
        }
        return Some(CidrEntry {
            ip_addr: format_ipv6_cidr_addr(ip),
            prefix,
        });
    }
    None
}

fn push_domain_rule(groups: &mut Vec<RuleGroup>, tag: &'static str, entry: DomainEntry) {
    if let Some(last) = groups.last_mut() {
        if last.tag == tag {
            if let RuleGroupKind::Domain(ref mut list) = last.kind {
                list.push(entry);
                return;
            }
        }
    }
    groups.push(RuleGroup {
        tag,
        kind: RuleGroupKind::Domain(vec![entry]),
    });
}

fn push_cidr_rule(groups: &mut Vec<RuleGroup>, tag: &'static str, entry: CidrEntry) {
    if let Some(last) = groups.last_mut() {
        if last.tag == tag {
            if let RuleGroupKind::GeoIp { ref mut cidrs, .. } = last.kind {
                cidrs.push(entry);
                return;
            }
        }
    }
    groups.push(RuleGroup {
        tag,
        kind: RuleGroupKind::GeoIp {
            cidrs: vec![entry],
            codes: Vec::new(),
        },
    });
}

fn push_geoip_code_rule(groups: &mut Vec<RuleGroup>, tag: &'static str, entry: GeoIpCodeEntry) {
    if let Some(last) = groups.last_mut() {
        if last.tag == tag {
            if let RuleGroupKind::GeoIp { ref mut codes, .. } = last.kind {
                codes.push(entry);
                return;
            }
        }
    }
    groups.push(RuleGroup {
        tag,
        kind: RuleGroupKind::GeoIp {
            cidrs: Vec::new(),
            codes: vec![entry],
        },
    });
}

fn rule_group_to_json(group: RuleGroup) -> Option<Value> {
    match group.kind {
        RuleGroupKind::Domain(list) => {
            if list.is_empty() {
                return None;
            }
            let domains: Vec<Value> = list
                .into_iter()
                .map(|d| json!({ "type": d.kind, "value": d.value }))
                .collect();
            Some(json!({
                "tag": group.tag,
                "domain": domains,
            }))
        }
        RuleGroupKind::GeoIp { cidrs, codes } => {
            let mut geoip_arr: Vec<Value> = Vec::new();
            if !cidrs.is_empty() {
                let cidr_vals: Vec<Value> = cidrs
                    .into_iter()
                    .map(|c| json!({ "ip_addr": c.ip_addr, "prefix": c.prefix }))
                    .collect();
                geoip_arr.push(json!({ "cidr": cidr_vals }));
            }
            for code in codes {
                geoip_arr.push(json!({
                    "code": code.code,
                    "file_path": code.file_path,
                }));
            }
            if geoip_arr.is_empty() {
                return None;
            }
            Some(json!({
                "tag": group.tag,
                "geoip": geoip_arr,
            }))
        }
    }
}

fn dedup_preserve<T: Eq>(items: &mut Vec<T>) {
    let mut out = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    *items = out;
}

// ============================================================================
// Portable IPv4 / IPv6 CIDR parsing & prefix subtraction
// ============================================================================

/// Parse an IPv4 CIDR (`a.b.c.d/p`) or bare IPv4 address (treated as `/32`).
/// Normalizes the network address by masking host bits.
pub fn parse_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8)> {
    let s = raw.trim();
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let ip: Ipv4Addr = ip_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv4 address in CIDR `{s}`"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv4 prefix in CIDR `{s}`"))?;
        if prefix > 32 {
            bail!("IPv4 prefix > 32 in `{s}`");
        }
        let masked = Ipv4Addr::from(net32(ip, prefix));
        Ok((masked, prefix))
    } else {
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv4 address `{s}`"))?;
        Ok((ip, 32))
    }
}

/// Parse an IPv4 address with explicit `/prefix` WITHOUT masking host bits (used for TUN interface IP).
pub fn parse_ipv4_interface_cidr(raw: &str) -> Result<(Ipv4Addr, u8)> {
    let s = raw.trim();
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let ip: Ipv4Addr = ip_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv4 interface address `{s}`"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv4 interface prefix `{s}`"))?;
        if prefix > 32 {
            bail!("IPv4 prefix > 32 in `{s}`");
        }
        Ok((ip, prefix))
    } else {
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv4 interface address `{s}`"))?;
        Ok((ip, 32))
    }
}

/// Parse an IPv6 CIDR (`addr/p`) or bare IPv6 address (treated as `/128`), masking host bits.
pub fn parse_ipv6_cidr(raw: &str) -> Result<(Ipv6Addr, u8)> {
    let s = raw.trim();
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let unbracketed = ip_str
            .trim()
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(ip_str.trim());
        let ip: Ipv6Addr = unbracketed
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 address in CIDR `{s}`"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 prefix in CIDR `{s}`"))?;
        if prefix > 128 {
            bail!("IPv6 prefix > 128 in `{s}`");
        }
        let masked = Ipv6Addr::from(net128(ip, prefix));
        Ok((masked, prefix))
    } else {
        let unbracketed = s
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(s);
        let ip: Ipv6Addr = unbracketed
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 address `{s}`"))?;
        Ok((ip, 128))
    }
}

/// Parse an IPv6 interface address with `/prefix` WITHOUT masking host bits.
pub fn parse_ipv6_interface_cidr(raw: &str) -> Result<(Ipv6Addr, u8)> {
    let s = raw.trim();
    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let unbracketed = ip_str
            .trim()
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(ip_str.trim());
        let ip: Ipv6Addr = unbracketed
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 interface address `{s}`"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 interface prefix `{s}`"))?;
        if prefix > 128 {
            bail!("IPv6 prefix > 128 in `{s}`");
        }
        Ok((ip, prefix))
    } else {
        let unbracketed = s
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(s);
        let ip: Ipv6Addr = unbracketed
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 interface address `{s}`"))?;
        Ok((ip, 128))
    }
}

/// Split IPv4 default route excluding `0.0.0.0/8` (`1.0.0.0/8` .. `128.0.0.0/1`).
pub fn darwin_default_ipv4() -> Vec<(Ipv4Addr, u8)> {
    vec![
        (Ipv4Addr::new(1, 0, 0, 0), 8),
        (Ipv4Addr::new(2, 0, 0, 0), 7),
        (Ipv4Addr::new(4, 0, 0, 0), 6),
        (Ipv4Addr::new(8, 0, 0, 0), 5),
        (Ipv4Addr::new(16, 0, 0, 0), 4),
        (Ipv4Addr::new(32, 0, 0, 0), 3),
        (Ipv4Addr::new(64, 0, 0, 0), 2),
        (Ipv4Addr::new(128, 0, 0, 0), 1),
    ]
}

fn mask32(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        !0u32 << (32 - bits)
    }
}

fn net32(addr: Ipv4Addr, bits: u8) -> u32 {
    u32::from(addr) & mask32(bits)
}

fn subtract32(base: (u32, u8), excl: (u32, u8)) -> Vec<(u32, u8)> {
    let (bn, bb) = base;
    let (en, eb) = excl;
    let maxb = bb.min(eb);
    if (bn ^ en) & mask32(maxb) != 0 {
        return vec![base];
    }
    if eb <= bb {
        return vec![];
    }
    let mut out = Vec::new();
    let mut cur_bits = bb;
    let mut cur_net = bn;
    while cur_bits < eb {
        let next_bits = cur_bits + 1;
        let half = 1u32 << (32 - next_bits);
        let left = cur_net;
        let right = cur_net + half;
        if (en & mask32(next_bits)) == right {
            out.push((left, next_bits));
            cur_net = right;
        } else {
            out.push((right, next_bits));
            cur_net = left;
        }
        cur_bits = next_bits;
    }
    out
}

/// Subtract `excludes` IPv4 prefixes from `bases`.
pub fn subtract_ipv4(bases: &[(Ipv4Addr, u8)], excludes: &[(Ipv4Addr, u8)]) -> Vec<(Ipv4Addr, u8)> {
    let mut cur: Vec<(u32, u8)> = bases.iter().map(|(a, b)| (net32(*a, *b), *b)).collect();
    for (ea, eb) in excludes {
        let e = (net32(*ea, *eb), *eb);
        let mut next = Vec::new();
        for b in cur {
            next.extend(subtract32(b, e));
        }
        cur = next;
    }
    cur.into_iter().map(|(n, b)| (Ipv4Addr::from(n), b)).collect()
}

fn mask128(bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        !0u128 << (128 - bits)
    }
}

fn net128(addr: Ipv6Addr, bits: u8) -> u128 {
    u128::from(addr) & mask128(bits)
}

fn subtract128(base: (u128, u8), excl: (u128, u8)) -> Vec<(u128, u8)> {
    let (bn, bb) = base;
    let (en, eb) = excl;
    let maxb = bb.min(eb);
    if (bn ^ en) & mask128(maxb) != 0 {
        return vec![base];
    }
    if eb <= bb {
        return vec![];
    }
    let mut out = Vec::new();
    let mut cur_bits = bb;
    let mut cur_net = bn;
    while cur_bits < eb {
        let next_bits = cur_bits + 1;
        let half = 1u128 << (128 - next_bits);
        let left = cur_net;
        let right = cur_net + half;
        if (en & mask128(next_bits)) == right {
            out.push((left, next_bits));
            cur_net = right;
        } else {
            out.push((right, next_bits));
            cur_net = left;
        }
        cur_bits = next_bits;
    }
    out
}

/// Subtract `excludes` IPv6 prefixes from `bases`.
#[allow(dead_code)]
pub fn subtract_ipv6(bases: &[(Ipv6Addr, u8)], excludes: &[(Ipv6Addr, u8)]) -> Vec<(Ipv6Addr, u8)> {
    let mut cur: Vec<(u128, u8)> = bases.iter().map(|(a, b)| (net128(*a, *b), *b)).collect();
    for (ea, eb) in excludes {
        let e = (net128(*ea, *eb), *eb);
        let mut next = Vec::new();
        for b in cur {
            next.extend(subtract128(b, e));
        }
        cur = next;
    }
    cur.into_iter().map(|(n, b)| (Ipv6Addr::from(n), b)).collect()
}

/// Compute TUN IPv4 routes from the default route minus `exclude_cidrs`.
///
/// - On Darwin (`is_darwin == true`): expands default `0.0.0.0/0` to
///   `1/8, 2/7, 4/6, 8/5, 16/4, 32/3, 64/2, 128/1` and ALWAYS subtracts `0.0.0.0/8` + `exclude_cidrs`.
/// - On Linux (`is_darwin == false`): starts from `0.0.0.0/0` and subtracts `exclude_cidrs`.
pub fn compute_tun_ipv4_routes(
    exclude_cidrs: &[(Ipv4Addr, u8)],
    is_darwin: bool,
) -> Vec<(Ipv4Addr, u8)> {
    if is_darwin {
        let bases = darwin_default_ipv4();
        let mut excludes = Vec::with_capacity(exclude_cidrs.len() + 1);
        excludes.push((Ipv4Addr::UNSPECIFIED, 8));
        excludes.extend_from_slice(exclude_cidrs);
        subtract_ipv4(&bases, &excludes)
    } else {
        let bases = [(Ipv4Addr::UNSPECIFIED, 0)];
        subtract_ipv4(&bases, exclude_cidrs)
    }
}

/// Helper checking whether an IPv4 address falls inside any CIDR in `routes`.
#[cfg(test)]
pub(crate) fn ipv4_in_routes(ip: Ipv4Addr, routes: &[(Ipv4Addr, u8)]) -> bool {
    let v = u32::from(ip);
    routes
        .iter()
        .any(|&(net, bits)| (v & mask32(bits)) == net32(net, bits))
}

#[allow(dead_code)]
pub fn is_valid_ip(s: &str) -> bool {
    s.trim().parse::<IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch_route::{LAZY_FIXTURE, SR_CNIP_FIXTURE};

    #[test]
    fn compile_sr_cnip_coalesces_adjacent_and_preserves_precedence() {
        let compiled = compile_shadowrocket(SR_CNIP_FIXTURE, None);
        assert_eq!(compiled.final_tag, "proxy");
        // GEOIP,CN,DIRECT skipped because geoip_path is None
        assert_eq!(compiled.geoip_skipped, 1);
        assert_eq!(compiled.geoip_rule_count, 0);
        assert_eq!(compiled.ruleset_skipped, 0);

        // General skip-proxy + bypass-tun CIDRs exported for TUN exclude
        let ex4 = compiled.tun_exclude_v4_cidrs();
        assert!(ex4.contains(&(Ipv4Addr::new(192, 168, 0, 0), 16)));
        assert!(ex4.contains(&(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(ex4.contains(&(Ipv4Addr::new(172, 16, 0, 0), 12)));
        assert!(ex4.contains(&(Ipv4Addr::new(100, 64, 0, 0), 10)));

        // Rule 0: [General] skip-proxy domains -> direct
        assert_eq!(compiled.rules[0]["tag"], "direct");
        let r0_domains = compiled.rules[0]["domain"].as_array().unwrap();
        assert_eq!(r0_domains[0], json!({"type": "RootDomain", "value": "local"}));
        assert_eq!(r0_domains[1], json!({"type": "Full", "value": "localhost"}));
        assert!(compiled.rules[0].get("geoip").is_none());

        // Rule 1: [General] skip-proxy + bypass-tun CIDRs -> direct
        assert_eq!(compiled.rules[1]["tag"], "direct");
        assert!(compiled.rules[1].get("domain").is_none());
        let r1_cidrs = compiled.rules[1]["geoip"][0]["cidr"].as_array().unwrap();
        assert_eq!(r1_cidrs.len(), 4);

        // Rule 2: DOMAIN,ads.example.com,REJECT -> block
        assert_eq!(compiled.rules[2]["tag"], "block");
        assert_eq!(
            compiled.rules[2]["domain"],
            json!([{"type": "Full", "value": "ads.example.com"}])
        );

        // Rule 3: 3 DOMAIN-SUFFIX + 1 DOMAIN-KEYWORD -> coalesced proxy domain rule
        assert_eq!(compiled.rules[3]["tag"], "proxy");
        let r3_domains = compiled.rules[3]["domain"].as_array().unwrap();
        assert_eq!(r3_domains.len(), 4);
        assert_eq!(r3_domains[0]["type"], "RootDomain");
        assert_eq!(r3_domains[3], json!({"type": "Plain", "value": "google"}));

        // Rule 4: 2 IP-CIDR -> coalesced proxy geoip rule (NOT mixed with domain!)
        assert_eq!(compiled.rules[4]["tag"], "proxy");
        assert!(compiled.rules[4].get("domain").is_none());
        let r4_cidrs = compiled.rules[4]["geoip"][0]["cidr"].as_array().unwrap();
        assert_eq!(r4_cidrs.len(), 2);

        // Rule 5: DOMAIN-SUFFIX,github.com,PROXY -> separate domain rule after IP-CIDR
        assert_eq!(compiled.rules[5]["tag"], "proxy");
        assert_eq!(
            compiled.rules[5]["domain"],
            json!([{"type": "RootDomain", "value": "github.com"}])
        );
    }

    #[test]
    fn precedence_not_broken_by_coalescing_across_different_tags() {
        let conf = "\
[Rule]
DOMAIN-SUFFIX,a.com,PROXY
DOMAIN,special.a.com,DIRECT
DOMAIN-SUFFIX,b.com,PROXY
DOMAIN,ad.b.com,REJECT-TINYGIF
DOMAIN,ad2.b.com,REJECT-DROP
FINAL,DIRECT
";
        let c = compile_shadowrocket(conf, None);
        assert_eq!(c.final_tag, "direct");
        assert_eq!(c.rules.len(), 4);
        assert_eq!(c.rules[0]["tag"], "proxy");
        assert_eq!(c.rules[1]["tag"], "direct");
        assert_eq!(c.rules[2]["tag"], "proxy");
        assert_eq!(c.rules[3]["tag"], "block");
        assert_eq!(c.rules[3]["domain"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn geoip_emitted_only_when_file_exists_on_disk() {
        let conf = "[Rule]\nGEOIP,CN,DIRECT\nIP-CIDR,1.1.1.0/24,DIRECT\nFINAL,PROXY\n";

        // Missing file -> skipped
        let c_missing = compile_shadowrocket(conf, Some("/no/such/geoip.dat"));
        assert_eq!(c_missing.geoip_skipped, 1);
        assert_eq!(c_missing.geoip_rule_count, 0);
        assert_eq!(c_missing.rules.len(), 1);
        assert_eq!(c_missing.rules[0]["geoip"].as_array().unwrap().len(), 1);

        // Existing file -> emitted and coalesced with adjacent same-tag IP-CIDR
        let tmp = std::env::temp_dir().join(format!("v2-tui-geoip-{}.dat", std::process::id()));
        std::fs::write(&tmp, b"dummy").unwrap();
        let path_str = tmp.to_string_lossy().into_owned();
        let c_ok = compile_shadowrocket(conf, Some(&path_str));
        assert_eq!(c_ok.geoip_skipped, 0);
        assert_eq!(c_ok.geoip_rule_count, 1);
        assert_eq!(c_ok.rules.len(), 1);
        let geoips = c_ok.rules[0]["geoip"].as_array().unwrap();
        assert_eq!(geoips.len(), 2);
        assert_eq!(
            geoips[0]["cidr"],
            json!([{"ip_addr": "1.1.1.0", "prefix": 24}])
        );
        assert_eq!(
            geoips[1],
            json!({"code": "CN", "file_path": path_str})
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn lazy_conf_counts_ruleset_skipped_and_keeps_general_and_final() {
        let c = compile_shadowrocket(LAZY_FIXTURE, None);
        assert_eq!(c.ruleset_skipped, 8);
        assert_eq!(c.geoip_skipped, 1);
        assert_eq!(c.final_tag, "proxy");
        assert_eq!(c.tun_exclude_v4_cidrs().len(), 2);
    }

    #[test]
    fn ipv6_cidr_and_tun_excluded_routes_supported() {
        let conf = "\
[General]
tun-excluded-routes = 10.0.0.0/8, fd00::/8, 192.168.*
[Rule]
IP-CIDR6,2001:db8::/32,PROXY
FINAL,REJECT
";
        let c = compile_shadowrocket(conf, None);
        assert_eq!(c.final_tag, "block");
        assert!(c.tun_exclude_v4_cidrs().contains(&(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(c.tun_exclude_v4_cidrs().contains(&(Ipv4Addr::new(192, 168, 0, 0), 16)));
        assert_eq!(
            c.tun_exclude_v6_cidrs(),
            &[(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 8)]
        );
        assert_eq!(c.rules.len(), 2);
        assert_eq!(c.rules[1]["tag"], "proxy");
        assert_eq!(
            c.rules[1]["geoip"][0]["cidr"][0],
            json!({"ip_addr": "2001:db8::", "prefix": 32})
        );
    }

    #[test]
    fn compute_tun_ipv4_routes_darwin_excludes_zero_slash_8_and_server() {
        let server = (Ipv4Addr::new(203, 0, 113, 1), 32);
        let lan = (Ipv4Addr::new(192, 168, 0, 0), 16);
        let routes = compute_tun_ipv4_routes(&[server, lan], true);
        assert!(!ipv4_in_routes(Ipv4Addr::new(0, 0, 0, 0), &routes));
        assert!(!ipv4_in_routes(Ipv4Addr::new(0, 1, 2, 3), &routes));
        assert!(!ipv4_in_routes(Ipv4Addr::new(203, 0, 113, 1), &routes));
        assert!(!ipv4_in_routes(Ipv4Addr::new(192, 168, 1, 1), &routes));
        assert!(ipv4_in_routes(Ipv4Addr::new(203, 0, 113, 2), &routes));
        assert!(ipv4_in_routes(Ipv4Addr::new(1, 1, 1, 1), &routes));
        assert!(ipv4_in_routes(Ipv4Addr::new(8, 8, 8, 8), &routes));
        // Must never emit 0.0.0.0/0 on Darwin
        assert!(!routes.iter().any(|&(_, p)| p == 0));
    }

    #[test]
    fn compute_tun_ipv4_routes_linux_starts_from_default() {
        let empty = compute_tun_ipv4_routes(&[], false);
        assert_eq!(empty, vec![(Ipv4Addr::UNSPECIFIED, 0)]);

        let server = (Ipv4Addr::new(203, 0, 113, 1), 32);
        let routes = compute_tun_ipv4_routes(&[server], false);
        assert!(!ipv4_in_routes(Ipv4Addr::new(203, 0, 113, 1), &routes));
        assert!(ipv4_in_routes(Ipv4Addr::new(203, 0, 113, 2), &routes));
        assert!(ipv4_in_routes(Ipv4Addr::new(0, 0, 0, 1), &routes));
        assert!(ipv4_in_routes(Ipv4Addr::new(1, 1, 1, 1), &routes));
    }

    #[test]
    fn subtract_ipv6_works() {
        let base = [(Ipv6Addr::UNSPECIFIED, 0)];
        let excl = [(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)];
        let out = subtract_ipv6(&base, &excl);
        assert!(!out.is_empty());
        assert!(!out.iter().any(|&(ip, p)| ip == Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0) && p == 7));
    }

    #[test]
    fn ipv4_mapped_ipv6_cidrs_supported_in_bypass_tun_and_rules() {
        let conf = "\
[General]
bypass-tun = 10.0.0.0/8, ::1/128, ::ffff:0:0/96, ::ffff:0:0:0/96, ::ffff:192.168.1.0/120
[Rule]
IP-CIDR6,::ffff:1.2.3.0/120,PROXY
IP-CIDR6,::ffff:0:0/96,DIRECT
FINAL,PROXY
";
        let c = compile_shadowrocket(conf, None);
        assert!(c.tun_exclude_v4_cidrs().contains(&(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(c.tun_exclude_v4_cidrs().contains(&(Ipv4Addr::new(192, 168, 1, 0), 24)));
        assert!(c
            .tun_exclude_v6_cidrs()
            .contains(&(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96)));

        let r0_cidrs = c.rules[0]["geoip"][0]["cidr"].as_array().unwrap();
        assert!(r0_cidrs.contains(&json!({"ip_addr": "192.168.1.0", "prefix": 24})));
        assert!(r0_cidrs.contains(&json!({"ip_addr": "::ffff:0:0", "prefix": 96})));
        assert!(!r0_cidrs.iter().any(|v| v["ip_addr"] == "::ffff:0.0.0.0"));

        assert_eq!(
            c.rules[1]["geoip"][0]["cidr"][0],
            json!({"ip_addr": "1.2.3.0", "prefix": 24})
        );
        assert_eq!(
            c.rules[2]["geoip"][0]["cidr"][0],
            json!({"ip_addr": "::ffff:0:0", "prefix": 96})
        );
        assert!(!has_geoip_rules(conf));
        assert!(has_geoip_rules(SR_CNIP_FIXTURE));
    }
}
