// Compile-time parallel multi-codec precompression (Brotli-11, Zstd-19, Gzip-9)
// with SHA-256 content-addressed caching (.click-cache/) for sub-10ms incremental builds.

use std::process::{Command, Stdio};
use std::thread;

#[derive(Clone)]
pub struct CompressedSet {
    pub raw_bytes: usize,
    pub br_bytes: usize,
    pub zst_bytes: usize,
    pub gz_bytes: usize,
}

pub fn has_tool(name: &str) -> bool {
    let path_env = std::env::var("PATH").unwrap_or_default();
    for dir in path_env.split(':') {
        if dir.is_empty() { continue; }
        let candidate = format!("{}/{}", dir, name);
        if let Ok(m) = std::fs::metadata(candidate.as_str()) {
            if m.is_file() { return true; }
        }
    }
    false
}

fn cache_get(cache_dir: &str, key: &str) -> Option<Vec<u8>> {
    if cache_dir.is_empty() {
        return None;
    }
    let p = format!("{}/{}", cache_dir, key);
    std::fs::read(p.as_str()).ok()
}

fn cache_put(cache_dir: &str, key: &str, data: &[u8]) {
    if cache_dir.is_empty() {
        return;
    }
    let _ = std::fs::create_dir_all(cache_dir);
    let p = format!("{}/{}", cache_dir, key);
    let _ = std::fs::write(p.as_str(), data);
}

fn run_brotli(path: &str, out_path: &str, raw_bytes: usize, cache_dir: &str, hash: &str) -> usize {
    let ckey = format!("{}.br", hash);
    if let Some(cached) = cache_get(cache_dir, ckey.as_str()) {
        if cached.len() < raw_bytes && std::fs::write(out_path, &cached).is_ok() {
            return cached.len();
        }
        return raw_bytes;
    }
    let ok = Command::new("brotli")
        .args(["-q", "11", "-f", "-o", out_path, path])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        if let Ok(bytes) = std::fs::read(out_path) {
            if bytes.len() < raw_bytes {
                cache_put(cache_dir, ckey.as_str(), &bytes);
                return bytes.len();
            }
        }
        let _ = std::fs::remove_file(out_path);
    }
    raw_bytes
}

fn run_zstd(path: &str, out_path: &str, raw_bytes: usize, cache_dir: &str, hash: &str) -> usize {
    let ckey = format!("{}.zst", hash);
    if let Some(cached) = cache_get(cache_dir, ckey.as_str()) {
        if cached.len() < raw_bytes && std::fs::write(out_path, &cached).is_ok() {
            return cached.len();
        }
        return raw_bytes;
    }
    let ok = Command::new("zstd")
        .args(["-19", "-q", "-f", "-o", out_path, path])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        if let Ok(bytes) = std::fs::read(out_path) {
            if bytes.len() < raw_bytes {
                cache_put(cache_dir, ckey.as_str(), &bytes);
                return bytes.len();
            }
        }
        let _ = std::fs::remove_file(out_path);
    }
    raw_bytes
}

fn run_gzip(path: &str, out_path: &str, raw_bytes: usize, cache_dir: &str, hash: &str) -> usize {
    let ckey = format!("{}.gz", hash);
    if let Some(cached) = cache_get(cache_dir, ckey.as_str()) {
        if cached.len() < raw_bytes && std::fs::write(out_path, &cached).is_ok() {
            return cached.len();
        }
        return raw_bytes;
    }
    if let Ok(out) = Command::new("gzip").args(["-9", "-c", path]).output() {
        if out.status.success() && out.stdout.len() < raw_bytes {
            if std::fs::write(out_path, &out.stdout).is_ok() {
                cache_put(cache_dir, ckey.as_str(), &out.stdout);
                return out.stdout.len();
            }
        }
    }
    raw_bytes
}

/// Precompress a file on disk into .br, .zst, and .gz sidecars IN PARALLEL with SHA-256 caching.
pub fn precompress_file(path: &str, use_br: bool, use_zst: bool, use_gz: bool, cache_dir: &str) -> CompressedSet {
    let raw = std::fs::read(path).unwrap_or_default();
    let raw_bytes = raw.len();
    // A sidecar left from an older version must never outlive its source
    for ext in ["br", "zst", "gz"] {
        let _ = std::fs::remove_file(format!("{}.{}", path, ext).as_str());
    }
    let mut res = CompressedSet {
        raw_bytes: raw_bytes,
        br_bytes: raw_bytes,
        zst_bytes: raw_bytes,
        gz_bytes: raw_bytes,
    };
    if raw_bytes < 128 {
        return res;
    }
    // Hash content for cache key
    let hash = std::crypto::sha256::hex(&raw);

    let p_br = path.to_string();
    let o_br = format!("{}.br", path);
    let c_br = cache_dir.to_string();
    let h_br = hash.clone();

    let p_zst = path.to_string();
    let o_zst = format!("{}.zst", path);
    let c_zst = cache_dir.to_string();
    let h_zst = hash.clone();

    let p_gz = path.to_string();
    let o_gz = format!("{}.gz", path);
    let c_gz = cache_dir.to_string();
    let h_gz = hash.clone();

    // Fast-path: serve from SHA-256 disk cache synchronously without spawning threads
    let mut br_done = false;
    if use_br {
        if let Some(cached) = cache_get(cache_dir, format!("{}.br", hash).as_str()) {
            if cached.len() < raw_bytes && std::fs::write(o_br.as_str(), &cached).is_ok() {
                res.br_bytes = cached.len();
            }
            br_done = true;
        }
    }
    let mut zst_done = false;
    if use_zst {
        if let Some(cached) = cache_get(cache_dir, format!("{}.zst", hash).as_str()) {
            if cached.len() < raw_bytes && std::fs::write(o_zst.as_str(), &cached).is_ok() {
                res.zst_bytes = cached.len();
            }
            zst_done = true;
        }
    }
    let mut gz_done = false;
    if use_gz {
        if let Some(cached) = cache_get(cache_dir, format!("{}.gz", hash).as_str()) {
            if cached.len() < raw_bytes && std::fs::write(o_gz.as_str(), &cached).is_ok() {
                res.gz_bytes = cached.len();
            }
            gz_done = true;
        }
    }
    let t_br = if use_br && !br_done {
        Some(thread::spawn(move || run_brotli(p_br.as_str(), o_br.as_str(), raw_bytes, c_br.as_str(), h_br.as_str())))
    } else {
        None
    };
    let t_zst = if use_zst && !zst_done {
        Some(thread::spawn(move || run_zstd(p_zst.as_str(), o_zst.as_str(), raw_bytes, c_zst.as_str(), h_zst.as_str())))
    } else {
        None
    };
    let t_gz = if use_gz && !gz_done {
        Some(thread::spawn(move || run_gzip(p_gz.as_str(), o_gz.as_str(), raw_bytes, c_gz.as_str(), h_gz.as_str())))
    } else {
        None
    };

    if let Some(h) = t_br {
        res.br_bytes = h.join().unwrap_or(raw_bytes);
    }
    if let Some(h) = t_zst {
        res.zst_bytes = h.join().unwrap_or(raw_bytes);
    }
    if let Some(h) = t_gz {
        res.gz_bytes = h.join().unwrap_or(raw_bytes);
    }
    res
}
