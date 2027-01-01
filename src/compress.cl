// Compile-time parallel multi-codec precompression (Brotli-11, Zstd-19, Gzip-9)
// with SHA-256 content-addressed atomic caching (.click-cache/), symlink-safe cache
// integrity verification (RT-09), global concurrency semaphore, and a LUT-accelerated
// zero-dependency pure-Clack RFC 1952 Gzip fallback for Windows & minimal Linux.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;

#[derive(Clone)]
pub struct CompressedSet {
    pub raw_bytes: usize,
    pub br_bytes: usize,
    pub zst_bytes: usize,
    pub gz_bytes: usize,
    pub br_ok: bool,
    pub zst_ok: bool,
    pub gz_ok: bool,
}

struct CodecLimiter {
    state: Mutex<usize>,
    cvar: Condvar,
}

impl CodecLimiter {
    fn new(permits: usize) -> CodecLimiter {
        CodecLimiter {
            state: Mutex::new(permits.max(1)),
            cvar: Condvar::new(),
        }
    }
    fn acquire(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *g == 0 {
            g = self.cvar.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        *g -= 1;
    }
    fn release(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *g += 1;
        self.cvar.notify_one();
    }
}

struct SemGuard<'a> {
    sem: &'a CodecLimiter,
}

impl<'a> Drop for SemGuard<'a> {
    fn drop(&mut self) {
        self.sem.release();
    }
}

static CODEC_SEM: OnceLock<CodecLimiter> = OnceLock::new();

fn codec_sem() -> &'static CodecLimiter {
    CODEC_SEM.get_or_init(|| {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        CodecLimiter::new(cpus.clamp(2, 16))
    })
}

fn ends_with_ci(s: &str, suffix: &[u8]) -> bool {
    let b = s.as_bytes();
    if b.len() < suffix.len() {
        return false;
    }
    b[b.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Asset types worth precompressing into `.br`/`.zst`/`.gz` sidecars.
/// Incompressible payloads are automatically skipped because sidecars require `compressed.len() < raw_bytes`.
pub fn is_compressible_asset(path: &str) -> bool {
    const EXTS: [&[u8]; 23] = [
        b".html", b".htm", b".css", b".svg", b".xml", b".txt",
        b".json", b".webmanifest", b".csv", b".js", b".mjs", b".wasm",
        b".ics", b".ico", b".ttf", b".otf", b".eot", b".rss",
        b".atom", b".vcf", b".geojson", b".gltf", b".map",
    ];
    for ext in EXTS {
        if ends_with_ci(path, ext) {
            return true;
        }
    }
    false
}

/// Cross-platform executable discovery (handles POSIX `:` and Windows `;` + `PATHEXT`).
pub fn has_tool(name: &str) -> bool {
    let Some(path_os) = std::env::var_os("PATH") else {
        return false;
    };
    let is_win = std::env::consts::OS == "windows";
    let exts: Vec<String> = if is_win {
        let pe = std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string());
        let mut v: Vec<String> = pe
            .split(';')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !v.iter().any(|e| e == ".exe") {
            v.insert(0, ".exe".to_string());
        }
        v
    } else {
        Vec::new()
    };
    for dir in std::env::split_paths(&path_os) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let base = dir.join(name);
        if let Ok(m) = std::fs::metadata(&base) {
            if m.is_file() {
                return true;
            }
        }
        if is_win {
            for ext in &exts {
                let cand = dir.join(format!("{}{}", name, ext));
                if let Ok(m) = std::fs::metadata(&cand) {
                    if m.is_file() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn valid_codec_bytes(codec: &str, data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    match codec {
        "gz" => data.len() >= 18 && data[0] == 0x1f && data[1] == 0x8b && data[2] == 0x08,
        "zst" => data[0] == 0x28 && data[1] == 0xb5 && data[2] == 0x2f && data[3] == 0xfd,
        "br" => !data.is_empty(),
        _ => false,
    }
}

/// Refuse symlinks on the cache directory itself (RT-09).
fn is_safe_cache_dir(cache_dir: &str) -> bool {
    if cache_dir.is_empty() {
        return false;
    }
    match std::fs::symlink_metadata(cache_dir) {
        Ok(m) => !m.file_type().is_symlink() && m.is_dir(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// True only when `path` exists as a regular non-symlink file (RT-09).
fn is_regular_non_symlink(path: &str) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(m) => !m.file_type().is_symlink() && m.is_file(),
        Err(_) => false,
    }
}

/// True when `path` does not exist or is a regular non-symlink file (safe write target).
fn is_safe_cache_file_target(path: &str) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(m) => !m.file_type().is_symlink() && m.is_file(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Host-local secret key stored outside any repository to authenticate cached compressed blobs
/// against pre-populated `.click-cache/` poisoning (RT-09).
static HOST_CACHE_KEY: OnceLock<Option<String>> = OnceLock::new();

fn host_cache_base_from(xdg: Option<&str>, home: Option<&str>, local_appdata: Option<&str>) -> Option<String> {
    xdg.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| format!("{}/click", v.trim_end_matches(['/', '\\'])))
        .or_else(|| {
            home.map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| format!("{}/.cache/click", v.trim_end_matches(['/', '\\'])))
        })
        .or_else(|| {
            local_appdata
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| format!("{}/click", v.trim_end_matches(['/', '\\'])))
        })
}

fn host_cache_key() -> Option<&'static str> {
    HOST_CACHE_KEY
        .get_or_init(|| {
            let xdg = std::env::var("XDG_CACHE_HOME").ok();
            let home = std::env::var("HOME").ok();
            let local = std::env::var("LOCALAPPDATA").ok();
            let base = host_cache_base_from(xdg.as_deref(), home.as_deref(), local.as_deref())?;
            if !is_safe_cache_dir(base.as_str()) {
                return None;
            }
            let key_path = format!("{}/cache.key", base);
            if is_regular_non_symlink(key_path.as_str()) {
                if let Ok(existing) = std::fs::read_to_string(key_path.as_str()) {
                    let t = existing.trim();
                    if t.len() >= 32 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Some(t.to_string());
                    }
                }
            }
            if !is_safe_cache_file_target(key_path.as_str()) {
                return None;
            }
            let _ = std::fs::create_dir_all(base.as_str());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(base.as_str(), std::fs::Permissions::from_mode(0o700));
            }
            let mut entropy = Vec::with_capacity(64);
            #[cfg(unix)]
            {
                if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                    let mut buf = [0u8; 32];
                    if f.read_exact(&mut buf).is_ok() {
                        entropy.extend_from_slice(&buf);
                    }
                }
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            entropy.extend_from_slice(&now.to_le_bytes());
            entropy.extend_from_slice(&std::process::id().to_le_bytes());
            entropy.extend_from_slice(base.as_bytes());
            let key = std::crypto::sha256::hex(&entropy);
            let tmp = format!("{}.{}.tmp", key_path, std::process::id());
            if std::fs::write(tmp.as_str(), format!("{}\n", key)).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(tmp.as_str(), std::fs::Permissions::from_mode(0o600));
                }
                if std::fs::rename(tmp.as_str(), key_path.as_str()).is_ok() {
                    return Some(key);
                }
                let _ = std::fs::remove_file(tmp.as_str());
            }
            // If another process won the race, read what it wrote.
            if is_regular_non_symlink(key_path.as_str()) {
                if let Ok(existing) = std::fs::read_to_string(key_path.as_str()) {
                    let t = existing.trim();
                    if t.len() >= 32 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Some(t.to_string());
                    }
                }
            }
            None
        })
        .as_deref()
}

fn cache_mac(host_key: &str, raw_hash: &str, codec: &str, data: &[u8]) -> String {
    let data_hash = std::crypto::sha256::hex(data);
    std::crypto::sha256::str(&format!("{}|{}|{}|{}", host_key, raw_hash, codec, data_hash))
}

/// Decompress `data` through the external codec binary with a strict output cap `max_out`
/// to prevent zip-bomb OOMs. Returns `None` on failure or if output exceeds `max_out`.
fn decompress_with_tool(tool: &str, args: &[&str], data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let payload = data.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let mut out = Vec::new();
    let mut overflow = false;
    if let Some(mut stdout) = child.stdout.take() {
        let mut buf = [0u8; 8192];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len().saturating_add(n) > max_out {
                        overflow = true;
                        let _ = child.kill();
                        break;
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(_) => {
                    overflow = true;
                    let _ = child.kill();
                    break;
                }
            }
        }
    }
    let status = child.wait().ok();
    if let Some(h) = writer {
        let _ = h.join();
    }
    if overflow || !status.map(|s| s.success()).unwrap_or(false) {
        return None;
    }
    Some(out)
}

/// Bounded Gzip decompression helper (also used by builder.cl to audit `.svgz` assets safely).
pub fn decompress_gzip_checked(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if !valid_codec_bytes("gz", data) {
        return None;
    }
    decompress_with_tool("gzip", &["-d", "-c"], data, max_out)
}

/// Verify that a cached compressed blob actually decompresses to exact `raw_len` bytes with SHA-256 == `raw_hash` (RT-09).
fn verify_decompressed_hash(codec: &str, data: &[u8], raw_hash: &str, raw_len: usize) -> bool {
    let decompressed = match codec {
        "br" => decompress_with_tool("brotli", &["-d", "-c"], data, raw_len),
        "zst" => decompress_with_tool("zstd", &["-d", "-q", "-c"], data, raw_len),
        "gz" => decompress_with_tool("gzip", &["-d", "-c"], data, raw_len),
        _ => None,
    };
    match decompressed {
        Some(raw) => raw.len() == raw_len && std::crypto::sha256::hex(&raw) == raw_hash,
        None => false,
    }
}

fn write_atomic_sidecar(out_path: &str, data: &[u8]) -> bool {
    let tid = format!("{:?}", thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = format!("{}.{}.{}.tmp", out_path, std::process::id(), tid);
    if std::fs::write(tmp.as_str(), data).is_ok() {
        if std::env::consts::OS == "windows" {
            let _ = std::fs::remove_file(out_path);
        }
        if std::fs::rename(tmp.as_str(), out_path).is_ok() {
            return true;
        }
    }
    let _ = std::fs::remove_file(tmp.as_str());
    let _ = std::fs::remove_file(out_path);
    false
}

fn write_cache_mac(cache_dir: &str, key: &str, raw_hash: &str, codec: &str, data: &[u8]) {
    let Some(hk) = host_cache_key() else {
        return;
    };
    let mac = cache_mac(hk, raw_hash, codec, data);
    let dst = format!("{}/{}.mac", cache_dir, key);
    if !is_safe_cache_file_target(dst.as_str()) {
        return;
    }
    let tid = format!("{:?}", thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = format!("{}/{}.{}.{}.mac.tmp", cache_dir, key, std::process::id(), tid);
    if std::fs::write(tmp.as_str(), mac.as_bytes()).is_ok() {
        if std::fs::rename(tmp.as_str(), dst.as_str()).is_err() {
            let _ = std::fs::remove_file(tmp.as_str());
        }
    } else {
        let _ = std::fs::remove_file(tmp.as_str());
    }
}

fn cache_get(cache_dir: &str, key: &str, codec: &str, raw_hash: &str, raw_len: usize) -> Option<Vec<u8>> {
    if !is_safe_cache_dir(cache_dir) {
        return None;
    }
    let p = format!("{}/{}", cache_dir, key);
    if !is_regular_non_symlink(p.as_str()) {
        return None;
    }
    let data = std::fs::read(p.as_str()).ok()?;
    if !valid_codec_bytes(codec, &data) {
        let _ = std::fs::remove_file(p.as_str());
        return None;
    }
    if codec == "gz" {
        let isize_trailer = u32::from_le_bytes([
            data[data.len() - 4],
            data[data.len() - 3],
            data[data.len() - 2],
            data[data.len() - 1],
        ]);
        if isize_trailer != (raw_len as u32) {
            let _ = std::fs::remove_file(p.as_str());
            return None;
        }
    }
    let mp = format!("{}.mac", p);
    if let Some(hk) = host_cache_key() {
        if is_regular_non_symlink(mp.as_str()) {
            let expected = cache_mac(hk, raw_hash, codec, &data);
            if let Ok(stored) = std::fs::read_to_string(mp.as_str()) {
                if stored.trim() == expected {
                    return Some(data);
                }
            }
        }
    }
    // Untrusted or unstamped cache entry: verify decompressed bytes strictly match raw_hash (RT-09)
    if verify_decompressed_hash(codec, &data, raw_hash, raw_len) {
        write_cache_mac(cache_dir, key, raw_hash, codec, &data);
        return Some(data);
    }
    let _ = std::fs::remove_file(p.as_str());
    if is_regular_non_symlink(mp.as_str()) {
        let _ = std::fs::remove_file(mp.as_str());
    }
    None
}

fn cache_put(cache_dir: &str, key: &str, codec: &str, raw_hash: &str, data: &[u8]) {
    if !is_safe_cache_dir(cache_dir) || !valid_codec_bytes(codec, data) {
        return;
    }
    if std::fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    if !is_safe_cache_dir(cache_dir) {
        return;
    }
    let dst = format!("{}/{}", cache_dir, key);
    if !is_safe_cache_file_target(dst.as_str()) {
        return;
    }
    let tid = format!("{:?}", thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = format!("{}/{}.{}.{}.tmp", cache_dir, key, std::process::id(), tid);
    if std::fs::write(tmp.as_str(), data).is_ok() {
        if std::fs::rename(tmp.as_str(), dst.as_str()).is_ok() {
            write_cache_mac(cache_dir, key, raw_hash, codec, data);
        } else {
            let _ = std::fs::remove_file(tmp.as_str());
        }
    } else {
        let _ = std::fs::remove_file(tmp.as_str());
    }
}

/// Prune .click-cache if it grows past `max_entries` files (keeps cache bounded with zero debris).
/// Refuses symlinked cache_dir or symlinked entries (RT-09).
pub fn prune_cache(cache_dir: &str, max_entries: usize) {
    if cache_dir.is_empty() || max_entries == 0 || !is_safe_cache_dir(cache_dir) {
        return;
    }
    let Ok(rd) = std::fs::read_dir(cache_dir) else { return; };
    let mut files: Vec<(u64, String)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let is_codec_blob = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| [".br", ".zst", ".gz", ".wasm", ".mjs", ".mts"].iter().any(|ext| n.ends_with(*ext)))
            .unwrap_or(false);
        if !is_codec_blob {
            continue;
        }
        // Use symlink_metadata (never follow symlinks!)
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                files.push((mtime, p.to_string_lossy().to_string()));
            }
        }
    }
    if files.len() <= max_entries {
        return;
    }
    files.sort_by_key(|(t, _)| *t);
    let remove_count = files.len() - max_entries;
    for (_, path) in files.iter().take(remove_count) {
        let _ = std::fs::remove_file(path.as_str());
        let mac_path = format!("{}.mac", path);
        if is_regular_non_symlink(mac_path.as_str()) {
            let _ = std::fs::remove_file(mac_path.as_str());
        }
    }
}

// ============================================================================
// LUT-Accelerated Pure-Clack RFC 1952 Gzip + RFC 1951 Fixed-Huffman LZ77 DEFLATE
// Guarantees fast, deterministic Gzip compression on Windows & minimal Linux
// even with zero external compression binaries installed (A7, B9).
// ============================================================================

static CRC32_TABLE: OnceLock<[u32; 256]> = OnceLock::new();

fn crc32_table() -> &'static [u32; 256] {
    CRC32_TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        let mut i = 0usize;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                if (c & 1) != 0 {
                    c = (c >> 1) ^ 0xEDB8_8320;
                } else {
                    c >>= 1;
                }
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    })
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let table = crc32_table();
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc = table[((crc ^ (b as u32)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

fn rev_bits_slow(mut code: u32, count: u32) -> u32 {
    let mut rev: u32 = 0;
    let mut k = 0;
    while k < count {
        rev = (rev << 1) | (code & 1);
        code >>= 1;
        k += 1;
    }
    rev
}

const REV5: [u32; 32] = [
    0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30,
    1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31,
];

static FIXED_LITLEN_LUT: OnceLock<[(u16, u8); 288]> = OnceLock::new();

fn fixed_litlen_lut() -> &'static [(u16, u8); 288] {
    FIXED_LITLEN_LUT.get_or_init(|| {
        let mut t = [(0u16, 0u8); 288];
        let mut sym = 0u32;
        while sym < 288 {
            let (code, bits) = if sym <= 143 {
                (0x30 + sym, 8)
            } else if sym <= 255 {
                (0x190 + (sym - 144), 9)
            } else if sym <= 279 {
                (sym - 256, 7)
            } else {
                (0xC0 + (sym - 280), 8)
            };
            t[sym as usize] = (rev_bits_slow(code, bits) as u16, bits as u8);
            sym += 1;
        }
        t
    })
}

static LEN_LUT: OnceLock<[(u16, u8, u8); 259]> = OnceLock::new();

fn len_lut() -> &'static [(u16, u8, u8); 259] {
    LEN_LUT.get_or_init(|| {
        const BASE: [usize; 29] = [
            3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
            35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
        ];
        const EXTRA: [u8; 29] = [
            0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
            3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
        ];
        let mut t = [(0u16, 0u8, 0u8); 259];
        let mut len = 3usize;
        while len <= 258 {
            if len == 258 {
                t[len] = (285, 0, 0);
            } else {
                let mut idx = 0usize;
                while idx + 1 < 28 && len >= BASE[idx + 1] {
                    idx += 1;
                }
                t[len] = ((257 + idx) as u16, (len - BASE[idx]) as u8, EXTRA[idx]);
            }
            len += 1;
        }
        t
    })
}

static DIST_LUT_LOW: OnceLock<[(u8, u16, u8); 257]> = OnceLock::new();

fn dist_lut_low() -> &'static [(u8, u16, u8); 257] {
    DIST_LUT_LOW.get_or_init(|| {
        const BASE: [usize; 16] = [
            1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        ];
        const EXTRA: [u8; 16] = [
            0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        ];
        let mut t = [(0u8, 0u16, 0u8); 257];
        let mut dist = 1usize;
        while dist <= 256 {
            let mut idx = 0usize;
            while idx + 1 < 16 && dist >= BASE[idx + 1] {
                idx += 1;
            }
            t[dist] = (idx as u8, (dist - BASE[idx]) as u16, EXTRA[idx]);
            dist += 1;
        }
        t
    })
}

#[inline]
fn dist_code_extra_fast(dist: usize, low: &[(u8, u16, u8); 257]) -> (u32, u32, u32) {
    if dist <= 256 {
        let (c, e, b) = low[dist];
        (c as u32, e as u32, b as u32)
    } else {
        let dm1 = (dist - 1) as u32;
        let msb = 31 - dm1.leading_zeros();
        let extra = msb - 1;
        let half = (dm1 >> extra) & 1;
        let code = 2 * msb + half;
        let extra_val = dm1 & ((1u32 << extra) - 1);
        (code, extra_val, extra)
    }
}

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    nbits: u32,
}

impl BitWriter {
    fn new(cap: usize) -> BitWriter {
        BitWriter {
            out: Vec::with_capacity(cap),
            buf: 0,
            nbits: 0,
        }
    }
    #[inline]
    fn write_bits(&mut self, val: u32, count: u32) {
        self.buf |= (val as u64) << self.nbits;
        self.nbits += count;
        while self.nbits >= 8 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.nbits -= 8;
        }
    }
    #[inline]
    fn write_fixed_litlen(&mut self, sym: usize, lut: &[(u16, u8); 288]) {
        let (rev_code, bits) = lut[sym];
        self.write_bits(rev_code as u32, bits as u32);
    }
    fn flush_byte(&mut self) {
        if self.nbits > 0 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf = 0;
            self.nbits = 0;
        }
    }
}

/// Compress bytes into a deterministic RFC 1952 Gzip stream (mtime=0, OS=255) in pure Clack.
pub fn native_gzip_compress(input: &[u8]) -> Vec<u8> {
    let litlen = fixed_litlen_lut();
    let llut = len_lut();
    let dlut = dist_lut_low();

    let mut bw = BitWriter::new(input.len() / 2 + 32);
    // RFC 1952 10-byte Gzip header: ID1=1f ID2=8b CM=08 FLG=00 MTIME=0 XFL=00 OS=ff
    bw.out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
    // Final block (BFINAL=1), Fixed Huffman (BTYPE=01 -> bits 1, 0)
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    const HASH_BITS: usize = 14;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const WIN_SIZE: usize = 32768;
    const MAX_CHAIN: usize = 24;

    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; WIN_SIZE];
    let hash3 = |buf: &[u8], pos: usize| -> usize {
        let v = ((buf[pos] as usize) << 16) ^ ((buf[pos + 1] as usize) << 8) ^ (buf[pos + 2] as usize);
        ((v.wrapping_mul(2654435761)) >> (32 - HASH_BITS)) & (HASH_SIZE - 1)
    };

    let find_best = |buf: &[u8], pos: usize, mut cur: u32, prev: &[u32], max_steps: usize| -> (usize, usize) {
        let n = buf.len();
        let max_len = (n - pos).min(258);
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let mut steps = 0usize;
        while cur != u32::MAX && steps < max_steps {
            let p = cur as usize;
            let dist = pos.saturating_sub(p);
            if dist == 0 || dist > WIN_SIZE {
                break;
            }
            if buf[p] == buf[pos] && buf[p + 1] == buf[pos + 1] && buf[p + 2] == buf[pos + 2] {
                let mut mlen = 3usize;
                while mlen < max_len && buf[p + mlen] == buf[pos + mlen] {
                    mlen += 1;
                }
                if mlen > best_len {
                    best_len = mlen;
                    best_dist = dist;
                    if best_len >= 96 {
                        break;
                    }
                }
            }
            let next_cur = prev[p & (WIN_SIZE - 1)];
            if next_cur == cur || next_cur as usize >= p {
                break;
            }
            cur = next_cur;
            steps += 1;
        }
        (best_len, best_dist)
    };

    let n = input.len();
    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= n {
            let h = hash3(input, i);
            let cur = head[h];
            prev[i & (WIN_SIZE - 1)] = cur;
            head[h] = i as u32;
            let (bl, bd) = find_best(input, i, cur, &prev, MAX_CHAIN);
            best_len = bl;
            best_dist = bd;

            // 1-byte lazy match: if i+1 has a strictly longer match (by >= 2), emit literal i first
            if best_len >= 3 && best_len < 32 && i + 4 <= n {
                let h_next = hash3(input, i + 1);
                let (next_len, _) = find_best(input, i + 1, head[h_next], &prev, MAX_CHAIN / 2);
                if next_len > best_len + 1 {
                    best_len = 0;
                }
            }
        }

        if best_len >= 3 {
            let (lcode, lextra, lbits) = llut[best_len];
            bw.write_fixed_litlen(lcode as usize, litlen);
            if lbits > 0 {
                bw.write_bits(lextra as u32, lbits as u32);
            }
            let (dcode, dextra, dbits) = dist_code_extra_fast(best_dist, dlut);
            bw.write_bits(REV5[dcode as usize], 5);
            if dbits > 0 {
                bw.write_bits(dextra, dbits);
            }
            // Insert intermediate positions into hash chain
            let end_i = i + best_len;
            let mut j = i + 1;
            while j < end_i && j + 3 <= n {
                let h = hash3(input, j);
                prev[j & (WIN_SIZE - 1)] = head[h];
                head[h] = j as u32;
                j += 1;
            }
            i = end_i;
        } else {
            bw.write_fixed_litlen(input[i] as usize, litlen);
            i += 1;
        }
    }

    // End of block (256)
    bw.write_fixed_litlen(256, litlen);
    bw.flush_byte();

    let crc = crc32_ieee(input);
    let isize_val = (n as u32).to_le_bytes();
    bw.out.extend_from_slice(&crc.to_le_bytes());
    bw.out.extend_from_slice(&isize_val);
    bw.out
}

fn run_brotli(path: &str, out_path: &str, raw_bytes: usize, cache_dir: &str, hash: &str, fast: bool) -> (usize, bool) {
    let q = if fast { "4" } else { "11" };
    let ckey = if fast { format!("{}.q4.br", hash) } else { format!("{}.br", hash) };
    let sem = codec_sem();
    sem.acquire();
    let _guard = SemGuard { sem };
    if let Ok(out) = Command::new("brotli")
        .args(["-q", q, "-c", "--", path])
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() && out.stdout.len() < raw_bytes && valid_codec_bytes("br", &out.stdout) {
            if write_atomic_sidecar(out_path, &out.stdout) {
                cache_put(cache_dir, ckey.as_str(), "br", hash, &out.stdout);
                return (out.stdout.len(), true);
            }
        }
    }
    let _ = std::fs::remove_file(out_path);
    (raw_bytes, false)
}

fn run_zstd(path: &str, out_path: &str, raw_bytes: usize, cache_dir: &str, hash: &str, fast: bool) -> (usize, bool) {
    let lvl = if fast { "-3" } else { "-19" };
    let ckey = if fast { format!("{}.l3.zst", hash) } else { format!("{}.zst", hash) };
    let sem = codec_sem();
    sem.acquire();
    let _guard = SemGuard { sem };
    if let Ok(out) = Command::new("zstd")
        .args([lvl, "-q", "-c", "--", path])
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() && out.stdout.len() < raw_bytes && valid_codec_bytes("zst", &out.stdout) {
            if write_atomic_sidecar(out_path, &out.stdout) {
                cache_put(cache_dir, ckey.as_str(), "zst", hash, &out.stdout);
                return (out.stdout.len(), true);
            }
        }
    }
    let _ = std::fs::remove_file(out_path);
    (raw_bytes, false)
}

fn run_gzip(path: &str, out_path: &str, raw: &[u8], cache_dir: &str, hash: &str, use_ext_gz: bool, fast: bool) -> (usize, bool) {
    let raw_bytes = raw.len();
    let ckey = if fast { format!("{}.f.gz", hash) } else { format!("{}.gz", hash) };
    if use_ext_gz {
        let sem = codec_sem();
        sem.acquire();
        let _guard = SemGuard { sem };
        let lvl = if fast { "-3" } else { "-9" };
        if let Ok(out) = Command::new("gzip")
            .args([lvl, "-n", "-c", "--", path])
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() && out.stdout.len() < raw_bytes && valid_codec_bytes("gz", &out.stdout) {
                if write_atomic_sidecar(out_path, &out.stdout) {
                    cache_put(cache_dir, ckey.as_str(), "gz", hash, &out.stdout);
                    return (out.stdout.len(), true);
                }
            }
        }
    }
    // Zero-dependency pure-Clack RFC 1952 Gzip fallback (Windows / minimal Linux / Alpine)
    let gz_bytes = native_gzip_compress(raw);
    if gz_bytes.len() < raw_bytes && valid_codec_bytes("gz", &gz_bytes) {
        if write_atomic_sidecar(out_path, &gz_bytes) {
            cache_put(cache_dir, ckey.as_str(), "gz", hash, &gz_bytes);
            return (gz_bytes.len(), true);
        }
    }
    (raw_bytes, false)
}

/// Compressed size of a page as a browser downloads it, and the codec that gave it.
#[derive(Clone)]
pub struct TransferSize {
    pub bytes: usize,
    pub codec: &'static str,
}

/// Size of what a codec makes of `path`, from the cache or its standard output. None when it fails.
fn codec_size(
    tool: &str,
    args: &[&str],
    path: &str,
    codec: &str,
    cache_dir: &str,
    key: &str,
    raw_hash: &str,
    raw_len: usize,
) -> Option<usize> {
    if let Some(cached) = cache_get(cache_dir, key, codec, raw_hash, raw_len) {
        return Some(cached.len());
    }
    let sem = codec_sem();
    sem.acquire();
    let _guard = SemGuard { sem };
    let out = Command::new(tool).args(args).arg("--").arg(path).stderr(Stdio::null()).output().ok()?;
    if !out.status.success() || !valid_codec_bytes(codec, &out.stdout) {
        return None;
    }
    cache_put(cache_dir, key, codec, raw_hash, &out.stdout);
    Some(out.stdout.len())
}

/// Measure `raw` (the bytes of `path`) without writing sidecars, reusing a precomputed SHA-256 `hash`
/// and checking `.click-cache` first so warm Cloudflare builds skip redundant compression (A2, A7).
pub fn measure_transfer_hashed(
    path: &str,
    raw: &[u8],
    hash: &str,
    budget: usize,
    use_br: bool,
    use_gz: bool,
    cache_dir: &str,
    fast: bool,
) -> Option<TransferSize> {
    let plain = TransferSize { bytes: raw.len(), codec: "identity" };
    if raw.len() < 128 {
        return Some(plain);
    }
    let br_key = format!("{}{}.br", hash, if fast { ".q4" } else { "" });
    let gz_key = format!("{}{}.gz", hash, if fast { ".f" } else { "" });
    let ngz_key = format!("{}.n.gz", hash);

    // Fast path on warm Cloudflare builds: reuse verified cached br / gz / native-gz measurement
    if use_br {
        if let Some(cached) = cache_get(cache_dir, br_key.as_str(), "br", hash, raw.len()) {
            let n = cached.len();
            return Some(if n < raw.len() { TransferSize { bytes: n, codec: "br" } } else { plain });
        }
    }
    if use_gz {
        if let Some(cached) = cache_get(cache_dir, gz_key.as_str(), "gz", hash, raw.len()) {
            let n = cached.len();
            if n <= budget || !use_br {
                return Some(if n < raw.len() { TransferSize { bytes: n, codec: "gzip" } } else { plain });
            }
        }
    }
    if let Some(cached) = cache_get(cache_dir, ngz_key.as_str(), "gz", hash, raw.len()) {
        let n = cached.len();
        if n <= budget || (!use_gz && !use_br) {
            return Some(if n < raw.len() { TransferSize { bytes: n, codec: "gzip" } } else { plain });
        }
    }

    let quick = native_gzip_compress(raw);
    let mut best = if valid_codec_bytes("gz", &quick) {
        if quick.len() <= budget && quick.len() < raw.len() {
            cache_put(cache_dir, ngz_key.as_str(), "gz", hash, &quick);
        }
        Some(TransferSize { bytes: quick.len(), codec: "gzip" })
    } else {
        None
    };
    let above = |size: &Option<TransferSize>, limit: usize| -> bool {
        size.as_ref().map(|b| b.bytes > limit).unwrap_or(true)
    };
    if above(&best, budget) && (use_gz || use_br) {
        if use_gz {
            if let Some(n) = codec_size(
                "gzip",
                &[if fast { "-3" } else { "-9" }, "-n", "-c"],
                path,
                "gz",
                cache_dir,
                gz_key.as_str(),
                hash,
                raw.len(),
            ) {
                best = Some(TransferSize { bytes: n, codec: "gzip" });
            }
        }
        if use_br && above(&best, budget) {
            if let Some(n) = codec_size(
                "brotli",
                &["-q", if fast { "4" } else { "11" }, "-c"],
                path,
                "br",
                cache_dir,
                br_key.as_str(),
                hash,
                raw.len(),
            ) {
                best = Some(TransferSize { bytes: n, codec: "br" });
            }
        }
    }
    best.map(|b| if b.bytes < raw.len() { b } else { plain })
}

/// Measure `raw` (the bytes of `path`) without writing sidecars.
pub fn measure_transfer(path: &str, raw: &[u8], budget: usize, use_br: bool, use_gz: bool, cache_dir: &str, fast: bool) -> Option<TransferSize> {
    if raw.len() < 128 {
        return Some(TransferSize { bytes: raw.len(), codec: "identity" });
    }
    let hash = std::crypto::sha256::hex(raw);
    measure_transfer_hashed(path, raw, hash.as_str(), budget, use_br, use_gz, cache_dir, fast)
}

/// Precompress a file on disk into .br, .zst, and .gz sidecars with SHA-256 caching
/// and built-in pure-Clack Gzip fallback so Windows and minimal Linux always compress.
pub fn precompress_file(path: &str, use_br: bool, use_zst: bool, use_gz: bool, cache_dir: &str) -> CompressedSet {
    precompress_file_ex(path, use_br, use_zst, use_gz, cache_dir, false)
}

pub fn precompress_file_ex(path: &str, use_br: bool, use_zst: bool, use_gz: bool, cache_dir: &str, fast: bool) -> CompressedSet {
    let raw = std::fs::read(path).unwrap_or_default();
    if raw.len() < 128 {
        return precompress_bytes_ex(path, &raw, "", use_br, use_zst, use_gz, cache_dir, fast);
    }
    let hash = std::crypto::sha256::hex(&raw);
    precompress_bytes_ex(path, &raw, hash.as_str(), use_br, use_zst, use_gz, cache_dir, fast)
}

/// Precompress in-memory bytes already written to `path`, avoiding disk re-reads and duplicate SHA-256 (A2).
pub fn precompress_bytes_ex(
    path: &str,
    raw: &[u8],
    hash: &str,
    use_br: bool,
    use_zst: bool,
    use_gz: bool,
    cache_dir: &str,
    fast: bool,
) -> CompressedSet {
    let raw_bytes = raw.len();
    for ext in ["br", "zst", "gz"] {
        let _ = std::fs::remove_file(format!("{}.{}", path, ext).as_str());
    }
    let mut res = CompressedSet {
        raw_bytes,
        br_bytes: raw_bytes,
        zst_bytes: raw_bytes,
        gz_bytes: raw_bytes,
        br_ok: false,
        zst_ok: false,
        gz_ok: false,
    };
    if raw_bytes < 128 {
        return res;
    }
    let computed_hash;
    let hash = if hash.is_empty() {
        computed_hash = std::crypto::sha256::hex(raw);
        computed_hash.as_str()
    } else {
        hash
    };

    let o_br = format!("{}.br", path);
    let o_zst = format!("{}.zst", path);
    let o_gz = format!("{}.gz", path);

    let br_key = if fast { format!("{}.q4.br", hash) } else { format!("{}.br", hash) };
    let zst_key = if fast { format!("{}.l3.zst", hash) } else { format!("{}.zst", hash) };
    let gz_key = if fast { format!("{}.f.gz", hash) } else { format!("{}.gz", hash) };

    // Fast-path: serve from SHA-256 verified disk cache synchronously without spawning threads
    let mut br_done = false;
    if use_br {
        if let Some(cached) = cache_get(cache_dir, br_key.as_str(), "br", hash, raw_bytes) {
            if cached.len() < raw_bytes && write_atomic_sidecar(o_br.as_str(), &cached) {
                res.br_bytes = cached.len();
                res.br_ok = true;
            }
            br_done = true;
        }
    }
    let mut zst_done = false;
    if use_zst {
        if let Some(cached) = cache_get(cache_dir, zst_key.as_str(), "zst", hash, raw_bytes) {
            if cached.len() < raw_bytes && write_atomic_sidecar(o_zst.as_str(), &cached) {
                res.zst_bytes = cached.len();
                res.zst_ok = true;
            }
            zst_done = true;
        }
    }
    let mut gz_done = false;
    if let Some(cached) = cache_get(cache_dir, gz_key.as_str(), "gz", hash, raw_bytes) {
        if cached.len() < raw_bytes && write_atomic_sidecar(o_gz.as_str(), &cached) {
            res.gz_bytes = cached.len();
            res.gz_ok = true;
        }
        gz_done = true;
    }

    let p_br = path.to_string();
    let c_br = cache_dir.to_string();
    let h_br = hash.to_string();
    let t_br = if use_br && !br_done {
        Some(thread::spawn(move || {
            run_brotli(p_br.as_str(), o_br.as_str(), raw_bytes, c_br.as_str(), h_br.as_str(), fast)
        }))
    } else {
        None
    };

    let p_zst = path.to_string();
    let c_zst = cache_dir.to_string();
    let h_zst = hash.to_string();
    let t_zst = if use_zst && !zst_done {
        Some(thread::spawn(move || {
            run_zstd(p_zst.as_str(), o_zst.as_str(), raw_bytes, c_zst.as_str(), h_zst.as_str(), fast)
        }))
    } else {
        None
    };

    // Always run Gzip (external gzip -9 -n when available, pure-Clack RFC 1952 fallback otherwise)
    if !gz_done {
        let (gz_len, gz_ok) = run_gzip(path, o_gz.as_str(), raw, cache_dir, hash, use_gz, fast);
        res.gz_bytes = gz_len;
        res.gz_ok = gz_ok;
    }

    if let Some(h) = t_br {
        let (n, ok) = h.join().unwrap_or((raw_bytes, false));
        res.br_bytes = n;
        res.br_ok = ok;
    }
    if let Some(h) = t_zst {
        let (n, ok) = h.join().unwrap_or((raw_bytes, false));
        res.zst_bytes = n;
        res.zst_ok = ok;
    }
    res
}

#[test]
fn test_review_compress_host_cache_empty_env_fallthrough() {
    assert_eq!(
        host_cache_base_from(Some(""), Some("/home/dev"), Some("C:\\AppData")),
        Some("/home/dev/.cache/click".to_string())
    );
    assert_eq!(
        host_cache_base_from(Some("  "), Some(""), Some("C:\\AppData\\")),
        Some("C:\\AppData/click".to_string())
    );
    assert_eq!(host_cache_base_from(Some(""), Some(""), Some("")), None);
}
