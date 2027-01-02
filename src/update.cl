// Update contract v1: anonymous daily check, verified SHA-256 download, cross-platform atomic swap with HMAC-verified rollback.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write, IsTerminal};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[cfg(unix)]
unsafe extern "C" {
    #[axiom]
    fn geteuid() -> u32;
}

#[cfg(windows)]
#[link(name = "bcrypt")]
unsafe extern "system" {
    #[axiom]
    fn BCryptGenRandom(hAlgorithm: *mut std::ffi::c_void, pbBuffer: *mut u8, cbBuffer: u32, dwFlags: u32) -> i32;
}
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

pub const VERSION: &str = "0.9.5";

const AGENT: &str = "click-update-check";
const DAY: u64 = 86400;
const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let b = hex.trim().as_bytes();
    if b.len() != 64 { return None; }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn sha256_raw(data: &[u8]) -> [u8; 32] {
    let h = std::crypto::sha256::hex(data);
    hex_decode_32(&h).unwrap_or([0u8; 32])
}

/// RFC 2104 HMAC-SHA256 returning lowercase 64-char hex.
fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_raw(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for i in 0..64 { inner.push(k_block[i] ^ 0x36); }
    inner.extend_from_slice(msg);
    let inner_hash = sha256_raw(&inner);

    let mut outer = [0u8; 96];
    for i in 0..64 { outer[i] = k_block[i] ^ 0x5c; }
    outer[64..96].copy_from_slice(&inner_hash);
    std::crypto::sha256::hex(&outer[..]).to_ascii_lowercase()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn random_bytes_32() -> Result<[u8; 32], String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 32];
        let mut f = File::open("/dev/urandom")
            .map_err(|e| format!("open /dev/urandom: {}", e))?;
        f.read_exact(&mut buf)
            .map_err(|e| format!("read /dev/urandom: {}", e))?;
        return Ok(buf);
    }
    #[cfg(windows)]
    {
        let mut buf = [0u8; 32];
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let status = unsafe {
            BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom failed: 0x{:08x}", status as u32));
        }
        return Ok(buf);
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let seq = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seed = format!("click-entropy:{}:{}:{}:{}", std::process::id(), seq, ns, VERSION);
        Ok(sha256_raw(seed.as_bytes()))
    }
}

fn random_hex(n_bytes: usize) -> String {
    let take = n_bytes.min(32);
    if let Ok(bytes) = random_bytes_32() {
        return hex_encode(&bytes[..take]);
    }
    let seq = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("click-tmp:{}:{}:{}", std::process::id(), seq, ns);
    let fallback = sha256_raw(seed.as_bytes());
    hex_encode(&fallback[..take])
}

fn home() -> Result<PathBuf, String> {
    if std::env::consts::OS == "windows" {
        if let Ok(p) = std::env::var("USERPROFILE") {
            if !p.is_empty() {
                return Ok(PathBuf::from(p));
            }
        }
        if let Ok(p) = std::env::var("HOME") {
            if !p.is_empty() {
                return Ok(PathBuf::from(p));
            }
        }
        return Err("cannot determine home directory: USERPROFILE/HOME is not set".to_string());
    }
    if let Ok(p) = std::env::var("HOME") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    Err("cannot determine home directory: HOME is not set".to_string())
}

fn cache_dir() -> Result<PathBuf, String> {
    if std::env::consts::OS == "windows" {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return Ok(PathBuf::from(local).join("click").join("cache"));
            }
        }
        return Ok(home()?.join("AppData").join("Local").join("click").join("cache"));
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("click"));
        }
    }
    if std::env::consts::OS == "macos" {
        Ok(home()?.join("Library").join("Caches").join("click"))
    } else {
        Ok(home()?.join(".cache").join("click"))
    }
}

fn config_dir() -> Result<PathBuf, String> {
    if std::env::consts::OS == "windows" {
        if let Ok(app) = std::env::var("APPDATA") {
            if !app.is_empty() {
                return Ok(PathBuf::from(app).join("click"));
            }
        }
        return Ok(home()?.join("AppData").join("Roaming").join("click"));
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("click"));
        }
    }
    Ok(home()?.join(".config").join("click"))
}

fn state_path() -> Result<PathBuf, String> {
    Ok(cache_dir()?.join("update.json"))
}

fn config_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("update.json"))
}

fn rollback_key_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("click.rollback.key"))
}

fn refuse_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink at {}", path.display()));
        }
    }
    Ok(())
}

fn verify_private_dir(dir: &Path, create: bool) -> Result<(), String> {
    let existed = std::fs::symlink_metadata(dir).is_ok();
    if !existed {
        if !create {
            return Err(format!("directory does not exist: {}", dir.display()));
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
        #[cfg(unix)]
        {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("stat {}: {}", dir.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink directory {}", dir.display()));
    }
    if !meta.is_dir() {
        return Err(format!("not a directory: {}", dir.display()));
    }
    #[cfg(unix)]
    {
        let uid = unsafe { geteuid() };
        if meta.uid() != uid {
            return Err(format!(
                "refusing directory {} owned by uid {} (expected {})",
                dir.display(),
                meta.uid(),
                uid
            ));
        }
        let mode = meta.permissions().mode();
        if (mode & 0o002) != 0 {
            return Err(format!(
                "refusing world-writable directory {} (mode {:04o})",
                dir.display(),
                mode & 0o7777
            ));
        }
        if (mode & 0o020) != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod 700 {}: {}", dir.display(), e))?;
            let re_meta = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("stat {}: {}", dir.display(), e))?;
            if re_meta.file_type().is_symlink() || !re_meta.is_dir() || re_meta.uid() != uid || (re_meta.permissions().mode() & 0o022) != 0 {
                return Err(format!(
                    "refusing group/world-writable directory {} (mode {:04o})",
                    dir.display(),
                    re_meta.permissions().mode() & 0o7777
                ));
            }
        }
    }
    Ok(())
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

fn write_exclusive_temp(base: &Path, suffix: &str, bytes: &[u8], private: bool) -> Result<PathBuf, String> {
    let tmp = PathBuf::from(format!("{}.{}.{}", base.display(), random_hex(16), suffix));
    refuse_symlink(&tmp)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create {}: {}", tmp.display(), e))?;
    if private {
        if let Err(e) = set_mode_private(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = file.write_all(bytes).and_then(|_| file.flush()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {}", tmp.display(), e));
    }
    Ok(tmp)
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        verify_private_dir(dir, true)?;
    }
    refuse_symlink(path)?;
    let tmp = write_exclusive_temp(path, "tmp", text.as_bytes(), true)?;
    if std::env::consts::OS == "windows" && path.exists() {
        let _ = std::fs::remove_file(path);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename {}: {}", path.display(), e));
    }
    Ok(())
}

fn load_rollback_key() -> Result<[u8; 32], String> {
    let cfg_dir = config_dir()?;
    verify_private_dir(&cfg_dir, false)?;
    let key_path = cfg_dir.join("click.rollback.key");
    let meta = std::fs::symlink_metadata(&key_path)
        .map_err(|_| format!("missing rollback HMAC key at {}", key_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("refusing non-regular rollback key at {}", key_path.display()));
    }
    #[cfg(unix)]
    {
        let uid = unsafe { geteuid() };
        if meta.uid() != uid {
            return Err(format!(
                "refusing rollback key {} owned by uid {} (expected {})",
                key_path.display(),
                meta.uid(),
                uid
            ));
        }
        let mode = meta.permissions().mode();
        if (mode & 0o077) != 0 {
            return Err(format!(
                "refusing overly permissive rollback key {} (mode {:04o}; expected 0600)",
                key_path.display(),
                mode & 0o7777
            ));
        }
    }
    let raw = std::fs::read_to_string(&key_path)
        .map_err(|e| format!("read rollback key {}: {}", key_path.display(), e))?;
    hex_decode_32(&raw)
        .ok_or_else(|| format!("invalid rollback HMAC key in {}", key_path.display()))
}

fn load_or_create_rollback_key() -> Result<[u8; 32], String> {
    let cfg_dir = config_dir()?;
    verify_private_dir(&cfg_dir, true)?;
    let key_path = cfg_dir.join("click.rollback.key");
    refuse_symlink(&key_path)?;
    if std::fs::symlink_metadata(&key_path).is_ok() {
        return load_rollback_key();
    }
    let key = random_bytes_32()?;
    let hex_key = hex_encode(&key);
    write_private(&key_path, hex_key.as_str())
        .map_err(|e| format!("save rollback HMAC key: {}", e))?;
    Ok(key)
}

pub fn load_state() -> UpdateState {
    let Ok(p) = state_path() else { return UpdateState::default(); };
    if refuse_symlink(&p).is_err() { return UpdateState::default(); }
    let text = std::fs::read_to_string(p).unwrap_or_default();
    serde_json::from_str(text.as_str()).unwrap_or(UpdateState::default())
}

pub fn load_config() -> UpdateConfig {
    let Ok(p) = config_path() else { return UpdateConfig::default(); };
    if refuse_symlink(&p).is_err() { return UpdateConfig::default(); }
    let text = std::fs::read_to_string(p).unwrap_or_default();
    serde_json::from_str(text.as_str()).unwrap_or(UpdateConfig::default())
}

fn save_state(s: &UpdateState) {
    let Ok(p) = state_path() else { return; };
    let _ = write_private(&p, serde_json::to_string(s).unwrap_or("{}".to_string()).as_str());
}

fn save_config(c: &UpdateConfig) -> Result<(), String> {
    let p = config_path()?;
    write_private(&p, serde_json::to_string(c).unwrap_or("{}".to_string()).as_str())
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
        "macos" => ("macos", ""),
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
                    if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
        }
    }
}

fn atomic_swap_binary(new_bytes: &[u8], target: &Path, save_rollback: bool) -> Result<(), String> {
    cleanup_stale_windows_old(target);
    refuse_symlink(target)?;
    if save_rollback {
        let cdir = cache_dir()?;
        verify_private_dir(&cdir, true)?;
        let key = load_or_create_rollback_key()?;
        let rb = cdir.join(if std::env::consts::OS == "windows" { "click.rollback.exe" } else { "click.rollback" });
        let rb_hmac = cdir.join("click.rollback.hmac");
        let rb_legacy_sha = cdir.join("click.rollback.sha256");
        refuse_symlink(&rb)?;
        refuse_symlink(&rb_hmac)?;
        let cur = std::fs::read(target).map_err(|e| format!("read current binary for rollback: {}", e))?;
        let cur_mac = hmac_sha256_hex(&key, &cur);
        let rb_tmp = write_exclusive_temp(&rb, "tmp", &cur, false)?;
        if let Err(e) = set_mode_executable(&rb_tmp) {
            let _ = std::fs::remove_file(&rb_tmp);
            return Err(e);
        }
        if std::env::consts::OS == "windows" && rb.exists() {
            let _ = std::fs::remove_file(&rb);
        }
        if let Err(e) = std::fs::rename(&rb_tmp, &rb) {
            let _ = std::fs::remove_file(&rb_tmp);
            return Err(format!("save rollback: {}", e));
        }
        write_private(&rb_hmac, cur_mac.as_str()).map_err(|e| format!("save rollback HMAC: {}", e))?;
        let _ = std::fs::remove_file(&rb_legacy_sha);
    }
    let staged = write_exclusive_temp(target, "new", new_bytes, false)?;
    if let Err(e) = set_mode_executable(&staged) {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }

    if std::env::consts::OS == "windows" {
        // Windows allows renaming a running .exe aside, then renaming the new binary into place.
        let aside = PathBuf::from(format!("{}.click-update.old.{}", target.display(), random_hex(12)));
        refuse_symlink(&aside)?;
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
    if !constant_time_eq(actual_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err(format!("SHA-256 mismatch: expected {}, got {}", expected_hex, actual_hex));
    }
    let exe_raw = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
    let exe = std::fs::canonicalize(&exe_raw).map_err(|e| format!("resolve {}: {}", exe_raw.display(), e))?;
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
                        Ok(_) => { println!("Auto-update enabled (verified daily background updates)."); 0 }
                        Err(e) => { eprintln!("click update: {}", e); 1 }
                    }
                }
                "off" => {
                    cfg.auto = false;
                    match save_config(&cfg) {
                        Ok(_) => { println!("Auto-update disabled."); 0 }
                        Err(e) => { eprintln!("click update: {}", e); 1 }
                    }
                }
                _ => {
                    println!("auto-update: {}", if cfg.auto { "on" } else { "off" });
                    println!("update-checks: {}", if cfg.check_disabled { "disabled" } else { "enabled" });
                    0
                }
            }
        }
        "--rollback" => {
            let cdir = match cache_dir() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Rollback aborted: {}", e);
                    return 1;
                }
            };
            let key_path = match rollback_key_path() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Rollback aborted: {}", e);
                    return 1;
                }
            };
            if let Err(e) = refuse_symlink(&key_path) {
                eprintln!("Rollback aborted: {}", e);
                return 1;
            }
            let key_exists = std::fs::symlink_metadata(&key_path).is_ok();
            if !key_exists {
                // Check strict user-owned 0700 BEFORE verify_private_dir can auto-tighten group-writable dirs
                let meta = match std::fs::symlink_metadata(&cdir) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("Rollback aborted: stat {}: {}", cdir.display(), e);
                        return 1;
                    }
                };
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    eprintln!("Rollback aborted: invalid rollback directory {}", cdir.display());
                    return 1;
                }
                #[cfg(unix)]
                {
                    let uid = unsafe { geteuid() };
                    let perm = meta.permissions().mode() & 0o777;
                    if meta.uid() != uid || (perm & 0o022) != 0 {
                        eprintln!(
                            "Rollback aborted: legacy rollback requires user-owned non-group/world-writable directory {} (got mode {:04o})",
                            cdir.display(),
                            perm
                        );
                        return 1;
                    }
                }
            }
            if let Err(e) = verify_private_dir(&cdir, false) {
                eprintln!("Rollback aborted: {}", e);
                return 1;
            }
            let rollback = cdir.join(if std::env::consts::OS == "windows" { "click.rollback.exe" } else { "click.rollback" });
            if let Err(e) = refuse_symlink(&rollback) {
                eprintln!("Rollback aborted: {}", e);
                return 1;
            }
            let Ok(bytes) = std::fs::read(&rollback) else {
                eprintln!("No rollback binary found at {}", rollback.display());
                return 1;
            };
            let mut legacy_sha_to_remove: Option<PathBuf> = None;
            if key_exists {
                // Once click.rollback.key exists, strictly require a valid HMAC.
                let key = match load_rollback_key() {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("Rollback aborted: {}", e);
                        return 1;
                    }
                };
                let rb_hmac = cdir.join("click.rollback.hmac");
                if let Err(e) = refuse_symlink(&rb_hmac) {
                    eprintln!("Rollback aborted: {}", e);
                    return 1;
                }
                let Ok(expected) = std::fs::read_to_string(&rb_hmac) else {
                    eprintln!("Rollback aborted: missing or unreadable HMAC file {}", rb_hmac.display());
                    return 1;
                };
                let exp = expected.trim().to_ascii_lowercase();
                if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
                    eprintln!("Rollback aborted: invalid HMAC-SHA256 in {}", rb_hmac.display());
                    return 1;
                }
                let act = hmac_sha256_hex(&key, &bytes);
                if !constant_time_eq(act.as_bytes(), exp.as_bytes()) {
                    eprintln!("Rollback aborted: HMAC-SHA256 mismatch for {}", rollback.display());
                    return 1;
                }
            } else {
                // One-time legacy rollback (upgrading from 0.8.3) via click.rollback.sha256,
                // permitted ONLY when click.rollback.key does not exist yet and rollback dir is user-owned 0700.
                #[cfg(unix)]
                {
                    let meta = match std::fs::symlink_metadata(&cdir) {
                        Ok(m) => m,
                        Err(e) => {
                            eprintln!("Rollback aborted: stat {}: {}", cdir.display(), e);
                            return 1;
                        }
                    };
                    let uid = unsafe { geteuid() };
                    let perm = meta.permissions().mode() & 0o777;
                    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid || (perm & 0o022) != 0 {
                        eprintln!(
                            "Rollback aborted: legacy rollback requires user-owned non-group/world-writable directory {} (got mode {:04o})",
                            cdir.display(),
                            perm
                        );
                        return 1;
                    }
                }
                let rb_sha = cdir.join("click.rollback.sha256");
                if let Err(e) = refuse_symlink(&rb_sha) {
                    eprintln!("Rollback aborted: {}", e);
                    return 1;
                }
                let Ok(expected) = std::fs::read_to_string(&rb_sha) else {
                    eprintln!("Rollback aborted: missing rollback key {} and legacy checksum {}", key_path.display(), rb_sha.display());
                    return 1;
                };
                let exp = expected.trim().to_ascii_lowercase();
                if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
                    eprintln!("Rollback aborted: invalid SHA-256 in {}", rb_sha.display());
                    return 1;
                }
                let act = std::crypto::sha256::hex(&bytes).to_ascii_lowercase();
                if !constant_time_eq(act.as_bytes(), exp.as_bytes()) {
                    eprintln!("Rollback aborted: SHA-256 mismatch for {}", rollback.display());
                    return 1;
                }
                legacy_sha_to_remove = Some(rb_sha);
            }
            let Ok(exe_raw) = std::env::current_exe() else {
                eprintln!("Cannot determine current binary path");
                return 1;
            };
            let Ok(exe) = std::fs::canonicalize(&exe_raw) else {
                eprintln!("Cannot resolve current binary path {}", exe_raw.display());
                return 1;
            };
            match atomic_swap_binary(&bytes, &exe, false) {
                Ok(_) => {
                    if let Some(rb_sha) = legacy_sha_to_remove {
                        let _ = std::fs::remove_file(&rb_sha);
                    }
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

#[test]
fn test_update_verify_private_dir_tightens_group_writable_and_rejects_world_writable() {
    let base = std::env::temp_dir().join(format!("click-upd-dir-{}", random_hex(8)));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    #[cfg(unix)]
    {
        let gdir = base.join("group");
        std::fs::create_dir(&gdir).unwrap();
        std::fs::set_permissions(&gdir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(verify_private_dir(&gdir, false).is_ok());
        let mode = std::fs::symlink_metadata(&gdir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let wdir = base.join("world");
        std::fs::create_dir(&wdir).unwrap();
        std::fs::set_permissions(&wdir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify_private_dir(&wdir, false).is_err());
    }
    let _ = std::fs::remove_dir_all(&base);
}
