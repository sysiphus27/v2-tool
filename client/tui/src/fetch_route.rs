//! Download a Shadowrocket-style rules file over HTTPS into `~/.v2/route.conf`.
//!
//! The URL is treated as data only: the file is never executed. HTTPS only;
//! a small number of redirects (max 5); 8 MiB cap. After write, a RULE-SET-heavy
//! body (lazy.conf style) sets a warning flag so the UI can warn without blocking Start.

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};

const USER_AGENT: &str = "v2-tui/0.0.1 (+https://github.com/sysiphus27/v2-tool)";
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: u32 = 5;

/// Hard cap on a downloaded (or installed) rules file.
pub const MAX_ROUTE_BYTES: u64 = 8 * 1024 * 1024;

/// Hard cap on an auto-downloaded `geoip.dat` database.
pub const MAX_GEOIP_BYTES: u64 = 64 * 1024 * 1024;

/// Upstream HTTPS mirrors for V2Ray `geoip.dat` (jsDelivr CDN first, GitHub release fallback).
pub const DEFAULT_GEOIP_URLS: &[&str] = &[
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
];

/// Shown in Config/Run status when >= 80% of actionable rules are `RULE-SET`.
pub const RULESET_UNUSABLE: &str = "这份规则 v2ray 用不了";

/// Result of writing `~/.v2/route.conf`.
#[derive(Debug, Clone)]
pub struct FetchResult {
    pub path: PathBuf,
    pub ruleset_warning: bool,
}

/// Result of an explicit route download action from the TUI `[下载路由]` button.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RouteDownloadOutcome {
    pub path: PathBuf,
    pub bytes: usize,
    pub ruleset_warning: bool,
    pub geoip_downloaded: bool,
    pub geoip_err: Option<String>,
}

pub fn default_route_conf(home: &Path) -> PathBuf {
    home.join(".v2").join("route.conf")
}

/// True when `home/.v2/route.conf` already exists as a non-empty regular file.
pub fn has_cached_route(home: &Path) -> bool {
    fs::metadata(default_route_conf(home))
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

pub fn default_geoip_dat(home: &Path) -> PathBuf {
    home.join(".v2").join("geoip.dat")
}

/// Resolve `geoip.dat` path: explicit user path if non-empty, else `home/.v2/geoip.dat` if present on disk.
pub fn resolve_geoip_path(home: &Path, custom: &str) -> Option<String> {
    let trimmed = custom.trim();
    if !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    let candidate = default_geoip_dat(home);
    if candidate.is_file() {
        Some(candidate.to_string_lossy().into_owned())
    } else {
        None
    }
}

/// Best-effort download of `geoip.dat` into `home/.v2/geoip.dat` (0600) when not already present.
pub fn ensure_default_geoip_dat(home: &Path) -> Result<PathBuf> {
    let dest = default_geoip_dat(home);
    if dest.is_file() {
        return Ok(dest);
    }
    let mut last_err = None;
    for &url in DEFAULT_GEOIP_URLS {
        match download_https_with_cap(url, MAX_GEOIP_BYTES) {
            Ok(bytes) if !bytes.is_empty() => {
                let v2_dir = home.join(".v2");
                ensure_dir(&v2_dir, 0o700)?;
                let tmp = v2_dir.join(format!(".geoip.dat.{}.tmp", std::process::id()));
                let _cleanup = TmpCleanup(&tmp);
                fs::write(&tmp, &bytes).with_context(|| format!("write {}", tmp.display()))?;
                set_mode(&tmp, 0o600)?;
                fs::rename(&tmp, &dest)
                    .with_context(|| format!("rename {} -> {}", tmp.display(), dest.display()))?;
                set_mode(&dest, 0o600)?;
                return Ok(dest);
            }
            Ok(_) => {
                last_err = Some(anyhow::anyhow!("downloaded empty geoip.dat from {url}"));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to download geoip.dat")))
}

/// Fetch `url` (HTTPS only) and atomically install as `home/.v2/route.conf` (0600).
pub fn fetch_to_home(home: &Path, url: &str) -> Result<FetchResult> {
    let bytes = download_https(url)?;
    if bytes.is_empty() {
        bail!("downloaded empty route file: {}", url.trim());
    }
    install_bytes(home, &bytes)
}

/// Explicitly download `url` into `home/.v2/route.conf` (overwriting any previous cached file),
/// and if `custom_geoip_path` is empty, `~/.v2/geoip.dat` is missing, and the downloaded rules
/// reference `GEOIP,`, also download `~/.v2/geoip.dat` while the user's proxy is active.
pub fn fetch_route_and_geoip(
    home: &Path,
    url: &str,
    custom_geoip_path: &str,
) -> Result<RouteDownloadOutcome> {
    let bytes = download_https(url)?;
    if bytes.is_empty() {
        bail!("downloaded empty route file: {}", url.trim());
    }
    let byte_len = bytes.len();
    let res = install_bytes(home, &bytes)?;
    let text = String::from_utf8_lossy(&bytes);

    let mut geoip_downloaded = false;
    let mut geoip_err = None;
    if custom_geoip_path.trim().is_empty()
        && !default_geoip_dat(home).is_file()
        && crate::route_compiler::has_geoip_rules(&text)
    {
        match ensure_default_geoip_dat(home) {
            Ok(_) => geoip_downloaded = true,
            Err(e) => geoip_err = Some(e.to_string()),
        }
    }

    Ok(RouteDownloadOutcome {
        path: res.path,
        bytes: byte_len,
        ruleset_warning: res.ruleset_warning,
        geoip_downloaded,
        geoip_err,
    })
}

/// Download the URL body. Rejects `http://` and non-HTTPS schemes. Does not write any dest file.
pub fn download_https(url: &str) -> Result<Vec<u8>> {
    download_https_with_cap(url, MAX_ROUTE_BYTES)
}

fn download_https_with_cap(url: &str, max_bytes: u64) -> Result<Vec<u8>> {
    let url = url.trim();
    require_https(url)?;

    let agent = ureq::AgentBuilder::new()
        .user_agent(USER_AGENT)
        .timeout(DOWNLOAD_TIMEOUT)
        .https_only(true)
        .redirects(MAX_REDIRECTS)
        .build();

    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(e) => return Err(map_ureq(e)),
    };
    let status = resp.status();
    if status == 404 {
        bail!("download 404: {url}");
    }
    if !(200..300).contains(&status) {
        bail!("download HTTP {status}: {url}");
    }
    if let Some(len) = resp
        .header("Content-Length")
        .and_then(|s| s.parse::<u64>().ok())
    {
        if len > max_bytes {
            bail!("route file exceeds {max_bytes} bytes");
        }
    }

    read_capped(resp.into_reader(), max_bytes).with_context(|| format!("read {url}"))
}

fn require_https(url: &str) -> Result<()> {
    if url.is_empty() {
        bail!("route URL is empty");
    }
    let scheme = url.split_once("://").map(|(s, _)| s).unwrap_or("");
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(());
    }
    if scheme.eq_ignore_ascii_case("http") {
        bail!("HTTPS only: http:// is not allowed");
    }
    bail!("HTTPS only");
}

fn read_capped(reader: impl Read, max: u64) -> Result<Vec<u8>> {
    let mut reader = reader.take(max.saturating_add(1));
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        bail!("route file exceeds {max} bytes");
    }
    Ok(buf)
}

/// Write `bytes` to `home/.v2/route.conf` via temp+rename (0600). Creates `~/.v2` (0700).
///
/// Oversize bodies error and do not write dest. The file is never marked executable.
pub fn install_bytes(home: &Path, bytes: &[u8]) -> Result<FetchResult> {
    if bytes.len() as u64 > MAX_ROUTE_BYTES {
        bail!("route file exceeds {MAX_ROUTE_BYTES} bytes");
    }
    let v2_dir = home.join(".v2");
    ensure_dir(&v2_dir, 0o700)?;

    let dest = default_route_conf(home);
    let tmp = v2_dir.join(format!(".route.conf.{}.tmp", std::process::id()));
    let _cleanup = TmpCleanup(&tmp);

    fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    set_mode(&tmp, 0o600)?;
    fs::rename(&tmp, &dest)
        .with_context(|| format!("rename {} -> {}", tmp.display(), dest.display()))?;
    set_mode(&dest, 0o600)?;

    let text = String::from_utf8_lossy(bytes);
    Ok(FetchResult {
        path: dest,
        ruleset_warning: ruleset_heavy(&text),
    })
}

/// True when >= 80% of actionable rule lines are `RULE-SET` (comments/blank ignored).
///
/// Actionable = Shadowrocket rule rows (`TYPE,...`). `[General]` assignments are skipped.
pub fn ruleset_heavy(body: &str) -> bool {
    let mut actionable = 0u64;
    let mut ruleset = 0u64;
    for raw in body.lines() {
        let line = strip_inline_comment(raw.trim());
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') || line.starts_with("//") {
            continue;
        }
        let Some(kind) = rule_kind(line) else {
            continue;
        };
        actionable += 1;
        if kind.eq_ignore_ascii_case("RULE-SET") {
            ruleset += 1;
        }
    }
    if actionable == 0 || ruleset == 0 {
        return false;
    }
    ruleset.saturating_mul(5) >= actionable.saturating_mul(4)
}

fn strip_inline_comment(line: &str) -> &str {
    match line.find('#') {
        Some(i) => line[..i].trim_end(),
        None => line,
    }
}

fn rule_kind(line: &str) -> Option<&str> {
    let first = line.split(',').next()?.trim();
    if first.is_empty() || first.contains('=') {
        return None;
    }
    if !first
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    if !first.as_bytes().first()?.is_ascii_alphabetic() {
        return None;
    }
    Some(first)
}

struct TmpCleanup<'a>(&'a Path);

impl Drop for TmpCleanup<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    match fs::metadata(path) {
        Ok(meta) => {
            if !meta.is_dir() {
                bail!("{} exists and is not a directory", path.display());
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))?;
            set_mode(path, mode)?;
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("stat {}", path.display())),
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)
            .with_context(|| format!("metadata {}", path.display()))?
            .permissions();
        perms.set_mode(mode);
        fs::set_permissions(path, perms)
            .with_context(|| format!("chmod {:o} {}", mode, path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn map_ureq(err: ureq::Error) -> anyhow::Error {
    match err {
        ureq::Error::Status(404, _) => anyhow::anyhow!("download 404"),
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            let body = body.trim();
            if body.is_empty() {
                anyhow::anyhow!("HTTP {code}")
            } else {
                anyhow::anyhow!("HTTP {code}: {body}")
            }
        }
        ureq::Error::Transport(t) => {
            let msg = t.to_string();
            if msg.to_ascii_lowercase().contains("https_only")
                || msg.to_ascii_lowercase().contains("non https")
            {
                anyhow::anyhow!("HTTPS only: {msg}")
            } else {
                anyhow::anyhow!("network error: {t}")
            }
        }
    }
}

#[cfg(test)]
pub(crate) const LAZY_FIXTURE: &str = "\
# lazy-like: almost all RULE-SET
[General]
bypass-system = true
skip-proxy = 192.168.0.0/16, 10.0.0.0/8

[Rule]
RULE-SET,https://example.com/ai.txt,PROXY
RULE-SET,https://example.com/youtube.list,PROXY
RULE-SET,https://example.com/netflix.list,PROXY
RULE-SET,https://example.com/telegram.list,PROXY
RULE-SET,https://example.com/github.list,PROXY
RULE-SET,https://example.com/google.list,PROXY
RULE-SET,https://example.com/china.list,DIRECT
RULE-SET,https://example.com/lan.list,DIRECT
GEOIP,CN,DIRECT
FINAL,PROXY
";

#[cfg(test)]
pub(crate) const SR_CNIP_FIXTURE: &str = "\
# sr_cnip-like: suffix / CIDR
[General]
bypass-system = true
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, *.local, localhost
bypass-tun = 172.16.0.0/12, 100.64.0.0/10

[Rule]
DOMAIN,ads.example.com,REJECT
DOMAIN-SUFFIX,tedcdn.com,PROXY
DOMAIN-SUFFIX,telegram.org,PROXY
DOMAIN-SUFFIX,t.me,PROXY
DOMAIN-KEYWORD,google,PROXY
IP-CIDR,91.108.56.0/22,PROXY,no-resolve
IP-CIDR,149.154.160.0/20,PROXY
DOMAIN-SUFFIX,github.com,PROXY
GEOIP,CN,DIRECT
FINAL,proxy
";

#[cfg(test)]
pub(crate) fn temp_home(tag: &str) -> PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "v2-tui-route-{tag}-{nanos}-{}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn https_only_http_rejected_does_not_write() {
        let home = temp_home("http");
        let dest = default_route_conf(&home);
        let err = fetch_to_home(&home, "http://example.com/sr_cnip.conf").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.to_ascii_lowercase().contains("https"),
            "expected HTTPS-only error, got {msg}"
        );
        assert!(!dest.exists(), "http:// must not write {}", dest.display());
        assert!(
            !home.join(".v2").exists(),
            "must not create ~/.v2 on rejected URL"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn https_only_rejects_http_uppercase_and_file_scheme() {
        assert!(download_https("HTTP://example.com/x.conf")
            .unwrap_err()
            .to_string()
            .to_ascii_lowercase()
            .contains("https"));
        assert!(download_https("file:///etc/passwd")
            .unwrap_err()
            .to_string()
            .to_ascii_lowercase()
            .contains("https"));
        assert!(download_https("").is_err());
    }

    #[test]
    fn size_cap_rejected_dest_not_written_and_keeps_good() {
        let home = temp_home("oversize");
        let dest = default_route_conf(&home);
        let too_big = vec![b'x'; (MAX_ROUTE_BYTES as usize) + 1];
        let err = install_bytes(&home, &too_big).unwrap_err();
        assert!(err.to_string().contains(&MAX_ROUTE_BYTES.to_string()));
        assert!(!dest.exists());

        let good = install_bytes(&home, SR_CNIP_FIXTURE.as_bytes()).unwrap();
        assert!(install_bytes(&home, &too_big).is_err());
        assert_eq!(fs::read(&good.path).unwrap(), SR_CNIP_FIXTURE.as_bytes());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn fixture_write_temp_home_mode_0600_non_executable() {
        let home = temp_home("0600");
        let result = install_bytes(&home, SR_CNIP_FIXTURE.as_bytes()).unwrap();
        let dest = default_route_conf(&home);
        assert_eq!(result.path, dest);
        assert!(dest.is_file());
        assert_eq!(fs::read(&dest).unwrap(), SR_CNIP_FIXTURE.as_bytes());
        let file_mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "route.conf must be 0600, got {file_mode:o}");
        assert_eq!(file_mode & 0o111, 0, "route.conf must not be executable");
        let dir_mode = fs::metadata(home.join(".v2"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, ".v2 must be 0700");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn ruleset_heavy_lazy_warns_sr_cnip_does_not() {
        assert!(ruleset_heavy(LAZY_FIXTURE));
        assert!(!ruleset_heavy(SR_CNIP_FIXTURE));
        assert_eq!(RULESET_UNUSABLE, "这份规则 v2ray 用不了");

        let home = temp_home("lazy");
        let r1 = install_bytes(&home, LAZY_FIXTURE.as_bytes()).unwrap();
        assert!(r1.ruleset_warning);
        let r2 = install_bytes(&home, SR_CNIP_FIXTURE.as_bytes()).unwrap();
        assert!(!r2.ruleset_warning);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn comments_and_blank_ignored() {
        assert!(!ruleset_heavy("\n# comment\n\n  \nDOMAIN-SUFFIX,a.com,PROXY\n"));
        assert!(!ruleset_heavy("# hi\n\n[Rule]\n// still comment\n"));
    }

    #[test]
    fn has_cached_route_requires_non_empty_file() {
        let home = temp_home("cached-check");
        assert!(!has_cached_route(&home));

        fs::create_dir_all(home.join(".v2")).unwrap();
        fs::write(default_route_conf(&home), b"").unwrap();
        assert!(
            !has_cached_route(&home),
            "empty route.conf must not count as cached"
        );

        install_bytes(&home, SR_CNIP_FIXTURE.as_bytes()).unwrap();
        assert!(has_cached_route(&home));
        let _ = fs::remove_dir_all(&home);
    }
}
