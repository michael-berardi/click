// Update contract v1: anonymous daily check, verified SHA-256 download, cross-platform atomic swap with verified rollback.

use std::io::{Write, IsTerminal};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const VERSION: &str = "0.5.0";

const AGENT: &str = "click-update-check";
const DAY: u64 = 86400;
const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpdateState {
    pub checked_at: u64,
    pub latest: String,
    pub skipped: String,
    pub noticed_at: u64,
    pub noticed_version: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpdateConfig {
    pub auto: bool,
    pub check_disabled: bool,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn home() -> PathBuf {
    if std::env::consts::OS == "windows" {
        if let Ok(p) = std::env::var("USERPROFILE") {
            if !p.is_empty() {
                return PathBuf::from(p);
            }
        }
    }
    if let Ok(p) = std::env::var("HOME") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(p) = std::env::var("USERPROFILE") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::temp_dir()
}

fn cache_dir() -> PathBuf {
    if std::env::consts::OS == "windows" {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return PathBuf::from(local).join("click").join("cache");
            }
        }
        return home().join("AppData").join("Local").join("click").join("cache");
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("click");
        }
    }
    if std::env::consts::OS == "macos" {
        home().join("Library").join("Caches").join("click")
    } else {
        home().join(".cache").join("click")
    }
}

fn config_dir() -> PathBuf {
    if std::env::consts::OS == "windows" {
        if let Ok(app) = std::env::var("APPDATA") {
            if !app.is_empty() {
                return PathBuf::from(app).join("click");
            }
        }
        return home().join("AppData").join("Roaming").join("click");
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("click");
        }
    }
    home().join(".config").join("click")
}

fn state_path() -> PathBuf {
    cache_dir().join("update.json")
}

fn config_path() -> PathBuf {
    config_dir().join("update.json")
}

fn set_mode_private(_path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        std::fs::set_permissions(_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 600 {}: {}", _path.display(), e))?;
    }
    Ok(())
}

fn set_mode_executable(_path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        std::fs::set_permissions(_path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod 755 {}: {}", _path.display(), e))?;
    }
    Ok(())
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    }
    let tmp = PathBuf::from(format!("{}.{}.tmp", path.display(), std::process::id()));
    let write_res = std::fs::write(&tmp, text)
        .map_err(|e| format!("write {}: {}", tmp.display(), e))
        .and_then(|_| set_mode_private(&tmp))
        .and_then(|_| {
            // Windows fs::rename fails if target exists; remove-then-rename fallback only on Windows
            if std::env::consts::OS == "windows" && path.exists() {
                let _ = std::fs::remove_file(path);
            }
            std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {}", path.display(), e))
        });
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

pub fn load_state() -> UpdateState {
    let text = std::fs::read_to_string(state_path()).unwrap_or_default();
    serde_json::from_str(text.as_str()).unwrap_or(UpdateState::default())
}

pub fn load_config() -> UpdateConfig {
    let text = std::fs::read_to_string(config_path()).unwrap_or_default();
    serde_json::from_str(text.as_str()).unwrap_or(UpdateConfig::default())
}

fn save_state(s: &UpdateState) {
    let _ = write_private(&state_path(), serde_json::to_string(s).unwrap_or("{}".to_string()).as_str());
}

fn save_config(c: &UpdateConfig) -> Result<(), String> {
    write_private(&config_path(), serde_json::to_string(c).unwrap_or("{}".to_string()).as_str())
}

pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let t = text.trim();
    let t = t.strip_prefix('v').unwrap_or(t);
    let parts: Vec<String> = t.split('.').map(|p| p.to_string()).collect();
    if parts.len() != 3 {
        return None;
    }
    let mut nums: Vec<u64> = Vec::new();
    for p in &parts {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums.push(p.parse::<u64>().ok()?);
    }
    Some((nums[0], nums[1], nums[2]))
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

fn repo_slug() -> Option<String> {
    for line in include_str!("../clack.toml").lines() {
        let Some((k, v)) = line.split_once('=') else { continue; };
        if k.trim() != "repository" {
            continue;
        }
        let url = v.trim().trim_matches('"');
        if let Some(slug) = url.strip_prefix("https://github.com/") {
            let clean = slug.trim_end_matches('/').trim_end_matches(".git");
            if clean.split('/').count() == 2 {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn is_ci_or_disabled(cfg: &UpdateConfig) -> bool {
    if cfg.check_disabled {
        return true;
    }
    for var in ["CI", "CLICK_NO_UPDATE_CHECK", "DO_NOT_TRACK"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() && v != "0" && v != "false" {
                return true;
            }
        }
    }
    false
}

fn curl_bytes(url: &str, timeout_s: &str) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS update URL: {}", url));
    }
    let max_sz = MAX_DOWNLOAD_BYTES.to_string();
    let out = Command::new("curl")
        .args([
            "-q", "--fail", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
            "--max-time", timeout_s,
            "--max-filesize", max_sz.as_str(),
            "--user-agent", AGENT,
            "--", url,
        ])
        .output()
        .map_err(|e| format!("curl failed: {}", e))?;
    if !out.status.success() {
        return Err(format!("download failed for {}", url));
    }
    if out.stdout.len() > MAX_DOWNLOAD_BYTES {
        return Err(format!("download exceeded {} byte limit", MAX_DOWNLOAD_BYTES));
    }
    Ok(out.stdout)
}

fn fetch_latest_tag() -> Result<String, String> {
    let slug = repo_slug().ok_or("no release repository configured".to_string())?;
    let url = format!("https://api.github.com/repos/{}/releases/latest", slug);
    let raw = curl_bytes(url.as_str(), "5")?;
    let body = String::from_utf8_lossy(&raw);
    let json: serde_json::Value = serde_json::from_str(body.as_ref())
        .map_err(|_| "invalid release JSON".to_string())?;
    let tag = json["tag_name"].as_str().unwrap_or("").trim().to_string();
    if tag.is_empty() || parse_version(tag.as_str()).is_none() {
        Err("no valid stable release tag found".to_string())
    } else {
        Ok(tag)
    }
}

pub fn platform_asset_name_for(os_name: &str, arch_name: &str) -> Result<String, String> {
    let (os, ext) = match os_name {
        "macos" => ("darwin", ""),
        "linux" => ("linux", ""),
        "windows" => ("windows", ".exe"),
        other => return Err(format!("unsupported OS: {}", other)),
    };
    let arch = match arch_name {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => return Err(format!("unsupported architecture: {}", other)),
    };
    Ok(format!("click-{}-{}{}", os, arch, ext))
}

fn platform_asset_name() -> Result<String, String> {
    platform_asset_name_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn cleanup_stale_windows_old(target: &Path) {
    if std::env::consts::OS != "windows" {
        return;
    }
    let Some(dir) = target.parent() else { return; };
    let Some(fname) = target.file_name().and_then(|s| s.to_str()) else { return; };
    let prefix = format!("{}.click-update.old.", fname);
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str() {
                if let Some(rest) = n.strip_prefix(prefix.as_str()) {
                    if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
        }
    }
}

fn atomic_swap_binary(new_bytes: &[u8], target: &Path, save_rollback: bool) -> Result<(), String> {
    cleanup_stale_windows_old(target);
    if save_rollback {
        let cdir = cache_dir();
        std::fs::create_dir_all(&cdir).map_err(|e| format!("rollback dir: {}", e))?;
        let rb = cdir.join(if std::env::consts::OS == "windows" { "click.rollback.exe" } else { "click.rollback" });
        let rb_sha = cdir.join("click.rollback.sha256");
        let rb_tmp = PathBuf::from(format!("{}.{}.tmp", rb.display(), std::process::id()));
        let cur = std::fs::read(target).map_err(|e| format!("read current binary for rollback: {}", e))?;
        let cur_hex = std::crypto::sha256::hex(&cur).to_ascii_lowercase();
        std::fs::write(&rb_tmp, &cur).map_err(|e| format!("write rollback: {}", e))?;
        set_mode_executable(&rb_tmp)?;
        if std::env::consts::OS == "windows" && rb.exists() {
            let _ = std::fs::remove_file(&rb);
        }
        std::fs::rename(&rb_tmp, &rb).map_err(|e| format!("save rollback: {}", e))?;
        write_private(&rb_sha, cur_hex.as_str()).map_err(|e| format!("save rollback checksum: {}", e))?;
    }
    let staged = PathBuf::from(format!("{}.{}.new", target.display(), std::process::id()));
    std::fs::write(&staged, new_bytes)
        .map_err(|e| format!("write staged binary {}: {}", staged.display(), e))?;
    set_mode_executable(&staged)?;

    if std::env::consts::OS == "windows" {
        // Windows allows renaming a running .exe aside, then renaming the new binary into place.
        let aside = PathBuf::from(format!("{}.click-update.old.{}", target.display(), std::process::id()));
        if target.exists() {
            if let Err(e) = std::fs::rename(target, &aside) {
                let _ = std::fs::remove_file(&staged);
                return Err(format!("move running binary aside {}: {}", target.display(), e));
            }
        }
        if let Err(e) = std::fs::rename(&staged, target) {
            let _ = std::fs::rename(&aside, target);
            let _ = std::fs::remove_file(&staged);
            return Err(format!("replace binary {}: {}", target.display(), e));
        }
        let _ = std::fs::remove_file(&aside);
    } else {
        if let Err(e) = std::fs::rename(&staged, target) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("atomic replace {}: {}", target.display(), e));
        }
    }
    Ok(())
}

fn install_release(tag: &str) -> Result<(), String> {
    let slug = repo_slug().ok_or("no release repository configured".to_string())?;
    let asset = platform_asset_name()?;
    let base = format!("https://github.com/{}/releases/download/{}", slug, tag);
    let sums_raw = curl_bytes(&format!("{}/SHA256SUMS", base), "15")?;
    let sums = String::from_utf8_lossy(&sums_raw);
    let mut expected_hex = String::new();
    for line in sums.lines() {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() == 2 && parts[1] == asset.as_str() {
            expected_hex = parts[0].to_ascii_lowercase();
            break;
        }
    }
    if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("missing valid SHA256SUMS entry for {}", asset));
    }
    let bin_bytes = curl_bytes(&format!("{}/{}", base, asset), "60")?;
    let actual_hex = std::crypto::sha256::hex(&bin_bytes).to_ascii_lowercase();
    if actual_hex != expected_hex {
        return Err(format!("SHA-256 mismatch: expected {}, got {}", expected_hex, actual_hex));
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
    atomic_swap_binary(&bin_bytes, &exe, true)?;
    Ok(())
}

pub fn maybe_print_notice() {
    if let Ok(exe) = std::env::current_exe() {
        cleanup_stale_windows_old(&exe);
    }
    if !std::io::stderr().is_terminal() {
        return;
    }
    let cfg = load_config();
    if is_ci_or_disabled(&cfg) {
        return;
    }
    let mut state = load_state();
    let t = now();
    if !state.latest.is_empty() && is_newer(state.latest.as_str(), VERSION) && state.skipped != state.latest {
        if t.saturating_sub(state.noticed_at) >= DAY || state.noticed_version != state.latest {
            let _ = writeln!(
                std::io::stderr(),
                "click {} is available (you have {}). Run `click update` or `click update --skip`.",
                state.latest, VERSION
            );
            state.noticed_at = t;
            state.noticed_version = state.latest.clone();
            save_state(&state);
        }
    }
    if t.saturating_sub(state.checked_at) >= DAY {
        if let Ok(exe) = std::env::current_exe() {
            let _ = Command::new(exe)
                .args(["update", "--bg-check"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
}

pub fn run_update_cli(args: &[String]) -> i32 {
    let mut cfg = load_config();
    let mut state = load_state();
    let first = args.first().map(|s| s.as_str()).unwrap_or("");

    match first {
        "--bg-check" => {
            state.checked_at = now();
            if let Ok(tag) = fetch_latest_tag() {
                state.latest = tag.clone();
                if cfg.auto && is_newer(tag.as_str(), VERSION) && state.skipped != tag {
                    let _ = install_release(tag.as_str());
                }
            }
            save_state(&state);
            0
        }
        "--check" => {
            state.checked_at = now();
            match fetch_latest_tag() {
                Ok(tag) => {
                    state.latest = tag.clone();
                    save_state(&state);
                    if is_newer(tag.as_str(), VERSION) {
                        println!("Update available: {} -> {}", VERSION, tag);
                    } else {
                        println!("click {} is up to date.", VERSION);
                    }
                    0
                }
                Err(e) => {
                    eprintln!("click update --check: {}", e);
                    1
                }
            }
        }
        "--skip" => {
            if !state.latest.is_empty() {
                state.skipped = state.latest.clone();
                save_state(&state);
                println!("Skipped {}.", state.skipped);
            } else {
                println!("No pending update to skip.");
            }
            0
        }
        "--disable" => {
            cfg.check_disabled = true;
            match save_config(&cfg) {
                Ok(_) => { println!("Update checks disabled."); 0 }
                Err(e) => { eprintln!("click update: {}", e); 1 }
            }
        }
        "--auto" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "on" => {
                    cfg.auto = true;
                    cfg.check_disabled = false;
                    match save_config(&cfg) {
                        Ok(_) => { println!("Automatic updates: on"); 0 }
                        Err(e) => { eprintln!("click update: {}", e); 1 }
                    }
                }
                "off" => {
                    cfg.auto = false;
                    match save_config(&cfg) {
                        Ok(_) => { println!("Automatic updates: off"); 0 }
                        Err(e) => { eprintln!("click update: {}", e); 1 }
                    }
                }
                _ => {
                    println!("Automatic updates: {}", if cfg.auto { "on" } else { "off" });
                    0
                }
            }
        }
        "--rollback" => {
            let cdir = cache_dir();
            let rollback = cdir.join(if std::env::consts::OS == "windows" { "click.rollback.exe" } else { "click.rollback" });
            let rb_sha = cdir.join("click.rollback.sha256");
            let Ok(bytes) = std::fs::read(&rollback) else {
                eprintln!("No rollback binary found at {}", rollback.display());
                return 1;
            };
            let Ok(expected) = std::fs::read_to_string(&rb_sha) else {
                eprintln!("Rollback aborted: missing or unreadable checksum file {}", rb_sha.display());
                return 1;
            };
            let exp = expected.trim().to_ascii_lowercase();
            if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
                eprintln!("Rollback aborted: invalid SHA-256 checksum in {}", rb_sha.display());
                return 1;
            }
            let act = std::crypto::sha256::hex(&bytes).to_ascii_lowercase();
            if act != exp {
                eprintln!("Rollback aborted: SHA-256 mismatch for {}", rollback.display());
                return 1;
            }
            let Ok(exe) = std::env::current_exe() else {
                eprintln!("Cannot determine current binary path");
                return 1;
            };
            match atomic_swap_binary(&bytes, &exe, false) {
                Ok(_) => {
                    println!("Rolled back click atomically from {}", rollback.display());
                    0
                }
                Err(e) => {
                    eprintln!("Rollback failed: {}", e);
                    1
                }
            }
        }
        _ => {
            match fetch_latest_tag() {
                Ok(tag) => {
                    state.checked_at = now();
                    state.latest = tag.clone();
                    save_state(&state);
                    if !is_newer(tag.as_str(), VERSION) {
                        println!("click {} is already the latest version.", VERSION);
                        return 0;
                    }
                    match install_release(tag.as_str()) {
                        Ok(_) => {
                            println!("Updated click {} -> {} (SHA-256 verified, rollback saved).", VERSION, tag);
                            0
                        }
                        Err(e) => {
                            eprintln!("click update: {}", e);
                            1
                        }
                    }
                }
                Err(e) => {
                    eprintln!("click update: {}", e);
                    1
                }
            }
        }
    }
}
