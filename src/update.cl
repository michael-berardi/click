// Update contract v1: anonymous daily check, verified SHA-256 download, atomic swap with rollback.

use std::io::{Write, IsTerminal};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

pub const VERSION: &str = "0.1.0";

const AGENT: &str = "click-update-check";
const DAY: u64 = 86400;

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

fn home() -> String {
    std::env::var("HOME").unwrap_or(".".to_string())
}

fn cache_dir() -> String {
    let xdg = std::env::var("XDG_CACHE_HOME").unwrap_or(String::new());
    if !xdg.is_empty() {
        format!("{}/click", xdg)
    } else if std::env::consts::OS == "macos" {
        format!("{}/Library/Caches/click", home())
    } else {
        format!("{}/.cache/click", home())
    }
}

fn config_dir() -> String {
    let xdg = std::env::var("XDG_CONFIG_HOME").unwrap_or(String::new());
    if !xdg.is_empty() {
        format!("{}/click", xdg)
    } else {
        format!("{}/.config/click", home())
    }
}

fn state_path() -> String {
    format!("{}/update.json", cache_dir())
}

fn config_path() -> String {
    format!("{}/update.json", config_dir())
}

fn write_private(path: &str, text: &str) -> Result<(), String> {
    if let Some((dir, _)) = path.rsplit_once('/') {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {}", dir, e))?;
    }
    let tmp = format!("{}.{}.tmp", path, std::process::id());
    let ok = std::fs::write(tmp.as_str(), text).is_ok()
        && std::fs::set_permissions(tmp.as_str(), std::fs::Permissions::from_mode(0o600)).is_ok()
        && std::fs::rename(tmp.as_str(), path).is_ok();
    if ok {
        Ok(())
    } else {
        let _ = std::fs::remove_file(tmp.as_str());
        Err(format!("cannot write {}", path))
    }
}

pub fn load_state() -> UpdateState {
    let text = std::fs::read_to_string(state_path().as_str()).unwrap_or(String::new());
    serde_json::from_str(text.as_str()).unwrap_or(UpdateState::default())
}

pub fn load_config() -> UpdateConfig {
    let text = std::fs::read_to_string(config_path().as_str()).unwrap_or(String::new());
    serde_json::from_str(text.as_str()).unwrap_or(UpdateConfig::default())
}

fn save_state(s: &UpdateState) {
    let _ = write_private(state_path().as_str(), serde_json::to_string(s).unwrap_or("{}".to_string()).as_str());
}

fn save_config(c: &UpdateConfig) -> Result<(), String> {
    write_private(config_path().as_str(), serde_json::to_string(c).unwrap_or("{}".to_string()).as_str())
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
    let out = Command::new("curl")
        .args([
            "-q", "--fail", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
            "--max-time", timeout_s, "--user-agent", AGENT,
            url,
        ])
        .output()
        .map_err(|e| format!("curl failed: {}", e))?;
    if !out.status.success() {
        return Err(format!("download failed for {}", url));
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

fn platform_asset_name() -> Result<String, String> {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        other => return Err(format!("unsupported OS: {}", other)),
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => return Err(format!("unsupported architecture: {}", other)),
    };
    Ok(format!("click-{}-{}", os, arch))
}

fn atomic_swap_binary(new_bytes: &[u8], target_path: &str, save_rollback: bool) -> Result<(), String> {
    if save_rollback {
        std::fs::create_dir_all(cache_dir().as_str()).map_err(|e| format!("rollback dir: {}", e))?;
        let rb = format!("{}/click.rollback", cache_dir());
        let rb_tmp = format!("{}.{}.tmp", rb, std::process::id());
        let cur = std::fs::read(target_path).map_err(|e| format!("read current binary for rollback: {}", e))?;
        std::fs::write(rb_tmp.as_str(), &cur).map_err(|e| format!("write rollback: {}", e))?;
        std::fs::set_permissions(rb_tmp.as_str(), std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("chmod rollback: {}", e))?;
        std::fs::rename(rb_tmp.as_str(), rb.as_str()).map_err(|e| format!("save rollback: {}", e))?;
    }
    let staged = format!("{}.{}.new", target_path, std::process::id());
    std::fs::write(staged.as_str(), new_bytes)
        .map_err(|e| format!("write staged binary {}: {}", staged, e))?;
    std::fs::set_permissions(staged.as_str(), std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod {}: {}", staged, e))?;
    if let Err(e) = std::fs::rename(staged.as_str(), target_path) {
        let _ = std::fs::remove_file(staged.as_str());
        return Err(format!("atomic replace {}: {}", target_path, e));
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
    if expected_hex.len() != 64 {
        return Err(format!("missing SHA256SUMS entry for {}", asset));
    }
    let bin_bytes = curl_bytes(&format!("{}/{}", base, asset), "60")?;
    let actual_hex = std::crypto::sha256::hex(&bin_bytes).to_ascii_lowercase();
    if actual_hex != expected_hex {
        return Err(format!("SHA-256 mismatch: expected {}, got {}", expected_hex, actual_hex));
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
    let target = exe.to_string_lossy().to_string();
    atomic_swap_binary(&bin_bytes, target.as_str(), true)?;
    Ok(())
}

pub fn maybe_print_notice() {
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
                    let _ = save_config(&cfg);
                    println!("Automatic updates: on");
                    0
                }
                "off" => {
                    cfg.auto = false;
                    let _ = save_config(&cfg);
                    println!("Automatic updates: off");
                    0
                }
                _ => {
                    println!("Automatic updates: {}", if cfg.auto { "on" } else { "off" });
                    0
                }
            }
        }
        "--rollback" => {
            let rollback = format!("{}/click.rollback", cache_dir());
            let Ok(bytes) = std::fs::read(rollback.as_str()) else {
                eprintln!("No rollback binary found at {}", rollback);
                return 1;
            };
            let Ok(exe) = std::env::current_exe() else {
                eprintln!("Cannot determine current binary path");
                return 1;
            };
            let target = exe.to_string_lossy().to_string();
            match atomic_swap_binary(&bytes, target.as_str(), false) {
                Ok(_) => {
                    println!("Rolled back click atomically from {}", rollback);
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
