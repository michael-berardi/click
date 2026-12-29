// Compile-time parallel multi-codec precompression (Brotli-11, Zstd-19, Gzip-9)
// with SHA-256 content-addressed atomic caching (.click-cache/), global concurrency
// semaphore, and a zero-dependency pure-Clack RFC 1952 Gzip fallback for Windows & minimal Linux.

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
        CodecLimiter::new(cpus.clamp(2, 8))
    })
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

fn cache_get(cache_dir: &str, key: &str, codec: &str) -> Option<Vec<u8>> {
    if cache_dir.is_empty() {
        return None;
    }
    let p = format!("{}/{}", cache_dir, key);
    let data = std::fs::read(p.as_str()).ok()?;
    if !valid_codec_bytes(codec, &data) {
        let _ = std::fs::remove_file(p.as_str());
        return None;
    }
    Some(data)
}

fn cache_put(cache_dir: &str, key: &str, codec: &str, data: &[u8]) {
    if cache_dir.is_empty() || !valid_codec_bytes(codec, data) {
        return;
    }
    let _ = std::fs::create_dir_all(cache_dir);
    let dst = format!("{}/{}", cache_dir, key);
    let tid = format!("{:?}", thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = format!("{}/{}.{}.{}.tmp", cache_dir, key, std::process::id(), tid);
    if std::fs::write(tmp.as_str(), data).is_ok() {
        if std::fs::rename(tmp.as_str(), dst.as_str()).is_err() {
            let _ = std::fs::remove_file(tmp.as_str());
        }
    } else {
        let _ = std::fs::remove_file(tmp.as_str());
    }
}

/// Prune .click-cache if it grows past `max_entries` files (keeps cache bounded with zero debris).
pub fn prune_cache(cache_dir: &str, max_entries: usize) {
    if cache_dir.is_empty() || max_entries == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(cache_dir) else { return; };
    let mut files: Vec<(u64, String)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let is_codec_blob = p.file_name().and_then(|n| n.to_str()).map(|n| n.ends_with(".br") || n.ends_with(".zst") || n.ends_with(".gz")).unwrap_or(false);
        if !is_codec_blob { continue; }
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                let mtime = meta.modified()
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
    }
}

// ============================================================================
// Pure-Clack RFC 1952 Gzip + RFC 1951 Fixed-Huffman LZ77 DEFLATE Compressor
// Guarantees fast, deterministic Gzip compression on Windows & minimal Linux
// even with zero external compression binaries installed.
// ============================================================================

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

struct BitWriter {
    out: Vec<u8>,
    buf: u32,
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
    fn write_bits(&mut self, val: u32, count: u32) {
        self.buf |= val << self.nbits;
        self.nbits += count;
        while self.nbits >= 8 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.nbits -= 8;
        }
    }
    fn write_rev_bits(&mut self, code: u32, count: u32) {
        let mut rev: u32 = 0;
        let mut c = code;
        for _ in 0..count {
            rev = (rev << 1) | (c & 1);
            c >>= 1;
        }
        self.write_bits(rev, count);
    }
    fn write_fixed_litlen(&mut self, sym: u32) {
        if sym <= 143 {
            self.write_rev_bits(0x30 + sym, 8);
        } else if sym <= 255 {
            self.write_rev_bits(0x190 + (sym - 144), 9);
        } else if sym <= 279 {
            self.write_rev_bits(sym - 256, 7);
        } else {
            self.write_rev_bits(0xC0 + (sym - 280), 8);
        }
    }
    fn flush_byte(&mut self) {
        if self.nbits > 0 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf = 0;
            self.nbits = 0;
        }
    }
}

fn len_code_extra(len: usize) -> (u32, u32, u32) {
    // RFC 1951 §3.2.5 length codes 257..=285
    const BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
    ];
    const EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    if len == 258 {
        return (285, 0, 0);
    }
    let mut idx = 0usize;
    while idx + 1 < 28 && len >= BASE[idx + 1] {
        idx += 1;
    }
    (257 + idx as u32, (len - BASE[idx]) as u32, EXTRA[idx])
}

fn dist_code_extra(dist: usize) -> (u32, u32, u32) {
    // RFC 1951 §3.2.5 distance codes 0..=29
    const BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
    ];
    let mut idx = 0usize;
    while idx + 1 < 30 && dist >= BASE[idx + 1] {
        idx += 1;
    }
    (idx as u32, (dist - BASE[idx]) as u32, EXTRA[idx])
}

/// Compress bytes into a deterministic RFC 1952 Gzip stream (mtime=0, OS=255) in pure Clack.
pub fn native_gzip_compress(input: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new(input.len() / 2 + 32);
    // RFC 1952 10-byte Gzip header: ID1=1f ID2=8b CM=08 FLG=00 MTIME=0 XFL=00 OS=ff
    bw.out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
    // Final block (BFINAL=1), Fixed Huffman (BTYPE=01 -> bits 1, 0)
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    const HASH_BITS: usize = 14;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const WIN_SIZE: usize = 32768;
    const MAX_CHAIN: usize = 16;

    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; WIN_SIZE];
    let hash3 = |buf: &[u8], pos: usize| -> usize {
        let v = ((buf[pos] as usize) << 16) ^ ((buf[pos + 1] as usize) << 8) ^ (buf[pos + 2] as usize);
        ((v.wrapping_mul(2654435761)) >> (32 - HASH_BITS)) & (HASH_SIZE - 1)
    };

    let n = input.len();
    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= n {
            let h = hash3(input, i);
            let mut cur = head[h];
            prev[i & (WIN_SIZE - 1)] = cur;
            head[h] = i as u32;

            let max_len = (n - i).min(258);
            let mut steps = 0usize;
            while cur != u32::MAX && steps < MAX_CHAIN {
                let pos = cur as usize;
                let dist = i.saturating_sub(pos);
                if dist == 0 || dist > WIN_SIZE {
                    break;
                }
                if input[pos] == input[i] && input[pos + 1] == input[i + 1] && input[pos + 2] == input[i + 2] {
                    let mut mlen = 3usize;
                    while mlen < max_len && input[pos + mlen] == input[i + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if best_len >= 64 {
                            break;
                        }
                    }
                }
                let next_cur = prev[pos & (WIN_SIZE - 1)];
                if next_cur == cur || next_cur as usize >= pos {
                    break;
                }
                cur = next_cur;
                steps += 1;
            }
        }

        if best_len >= 3 {
            let (lcode, lextra, lbits) = len_code_extra(best_len);
            bw.write_fixed_litlen(lcode);
            if lbits > 0 {
                bw.write_bits(lextra, lbits);
            }
            let (dcode, dextra, dbits) = dist_code_extra(best_dist);
            bw.write_rev_bits(dcode, 5);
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
            bw.write_fixed_litlen(input[i] as u32);
            i += 1;
        }
    }

    // End of block (256)
    bw.write_fixed_litlen(256);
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
    if let Some(cached) = cache_get(cache_dir, ckey.as_str(), "br") {
        if cached.len() < raw_bytes && write_atomic_sidecar(out_path, &cached) {
            return (cached.len(), true);
        }
        return (raw_bytes, false);
    }
    let sem = codec_sem();
    sem.acquire();
    let _guard = SemGuard { sem };
    let tmp_out = format!("{}.{}.tmp", out_path, std::process::id());
    let ok = Command::new("brotli")
        .args(["-q", q, "-f", "-o", tmp_out.as_str(), "--", path])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        if let Ok(bytes) = std::fs::read(tmp_out.as_str()) {
            if bytes.len() < raw_bytes && valid_codec_bytes("br", &bytes) {
                if std::fs::rename(tmp_out.as_str(), out_path).is_ok() {
                    cache_put(cache_dir, ckey.as_str(), "br", &bytes);
                    return (bytes.len(), true);
                }
            }
        }
    }
    let _ = std::fs::remove_file(tmp_out.as_str());
    let _ = std::fs::remove_file(out_path);
    (raw_bytes, false)
}

fn run_zstd(path: &str, out_path: &str, raw_bytes: usize, cache_dir: &str, hash: &str, fast: bool) -> (usize, bool) {
    let lvl = if fast { "-3" } else { "-19" };
    let ckey = if fast { format!("{}.l3.zst", hash) } else { format!("{}.zst", hash) };
    if let Some(cached) = cache_get(cache_dir, ckey.as_str(), "zst") {
        if cached.len() < raw_bytes && write_atomic_sidecar(out_path, &cached) {
            return (cached.len(), true);
        }
        return (raw_bytes, false);
    }
    let sem = codec_sem();
    sem.acquire();
    let _guard = SemGuard { sem };
    let tmp_out = format!("{}.{}.tmp", out_path, std::process::id());
    let ok = Command::new("zstd")
        .args([lvl, "-q", "-f", "-o", tmp_out.as_str(), "--", path])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        if let Ok(bytes) = std::fs::read(tmp_out.as_str()) {
            if bytes.len() < raw_bytes && valid_codec_bytes("zst", &bytes) {
                if std::fs::rename(tmp_out.as_str(), out_path).is_ok() {
                    cache_put(cache_dir, ckey.as_str(), "zst", &bytes);
                    return (bytes.len(), true);
                }
            }
        }
    }
    let _ = std::fs::remove_file(tmp_out.as_str());
    let _ = std::fs::remove_file(out_path);
    (raw_bytes, false)
}

fn run_gzip(path: &str, out_path: &str, raw: &[u8], cache_dir: &str, hash: &str, use_ext_gz: bool, fast: bool) -> (usize, bool) {
    let raw_bytes = raw.len();
    let ckey = if fast { format!("{}.f.gz", hash) } else { format!("{}.gz", hash) };
    if let Some(cached) = cache_get(cache_dir, ckey.as_str(), "gz") {
        if cached.len() < raw_bytes && write_atomic_sidecar(out_path, &cached) {
            return (cached.len(), true);
        }
        return (raw_bytes, false);
    }
    if use_ext_gz {
        let sem = codec_sem();
        sem.acquire();
        let _guard = SemGuard { sem };
        let lvl = if fast { "-3" } else { "-9" };
        if let Ok(out) = Command::new("gzip").args([lvl, "-n", "-c", "--", path]).output() {
            if out.status.success() && out.stdout.len() < raw_bytes && valid_codec_bytes("gz", &out.stdout) {
                if write_atomic_sidecar(out_path, &out.stdout) {
                    cache_put(cache_dir, ckey.as_str(), "gz", &out.stdout);
                    return (out.stdout.len(), true);
                }
            }
        }
    }
    // Zero-dependency pure-Clack RFC 1952 Gzip fallback (Windows / minimal Linux / Alpine)
    let gz_bytes = native_gzip_compress(raw);
    if gz_bytes.len() < raw_bytes && valid_codec_bytes("gz", &gz_bytes) {
        if write_atomic_sidecar(out_path, &gz_bytes) {
            cache_put(cache_dir, ckey.as_str(), "gz", &gz_bytes);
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
fn codec_size(tool: &str, args: &[&str], path: &str, codec: &str, cache_dir: &str, key: &str) -> Option<usize> {
    if let Some(cached) = cache_get(cache_dir, key, codec) { return Some(cached.len()); }
    let sem = codec_sem();
    sem.acquire();
    let _guard = SemGuard { sem };
    let out = Command::new(tool).args(args).arg("--").arg(path).stderr(Stdio::null()).output().ok()?;
    if !out.status.success() || !valid_codec_bytes(codec, &out.stdout) { return None; }
    cache_put(cache_dir, key, codec, &out.stdout);
    Some(out.stdout.len())
}

/// Measure `raw` (the bytes of `path`) without writing sidecars. The built-in Gzip settles most pages within
/// `budget`. It compresses less than the codecs that write sidecars, so a page above the budget is measured
/// again with `gzip`, then with Brotli: builds with and without sidecars judge a page alike. Brotli makes
/// pages about a fifth smaller than `gzip`, so it is skipped for its cost at more than 1.5 times the budget.
/// None when no codec produced a valid result.
pub fn measure_transfer(path: &str, raw: &[u8], budget: usize, use_br: bool, use_gz: bool, cache_dir: &str, fast: bool) -> Option<TransferSize> {
    let plain = TransferSize { bytes: raw.len(), codec: "identity" };
    if raw.len() < 128 { return Some(plain); }
    let quick = native_gzip_compress(raw);
    let mut best = if valid_codec_bytes("gz", &quick) { Some(TransferSize { bytes: quick.len(), codec: "gzip" }) } else { None };
    let above = |size: &Option<TransferSize>, limit: usize| -> bool { size.as_ref().map(|b| b.bytes > limit).unwrap_or(true) };
    if above(&best, budget) && (use_gz || use_br) {
        // Same keys as the sidecars, so either kind of build reuses the other's work
        let hash = std::crypto::sha256::hex(raw);
        if use_gz {
            let key = format!("{}{}.gz", hash, if fast { ".f" } else { "" });
            if let Some(n) = codec_size("gzip", &[if fast { "-3" } else { "-9" }, "-n", "-c"], path, "gz", cache_dir, key.as_str()) {
                best = Some(TransferSize { bytes: n, codec: "gzip" });
            }
        }
        if use_br && above(&best, budget) && (best.is_none() || !above(&best, budget.saturating_add(budget / 2))) {
            let key = format!("{}{}.br", hash, if fast { ".q4" } else { "" });
            if let Some(n) = codec_size("brotli", &["-q", if fast { "4" } else { "11" }, "-c"], path, "br", cache_dir, key.as_str()) {
                best = Some(TransferSize { bytes: n, codec: "br" });
            }
        }
    }
    best.map(|b| if b.bytes < raw.len() { b } else { plain })
}

/// Precompress a file on disk into .br, .zst, and .gz sidecars with SHA-256 caching
/// and built-in pure-Clack Gzip fallback so Windows and minimal Linux always compress.
pub fn precompress_file(path: &str, use_br: bool, use_zst: bool, use_gz: bool, cache_dir: &str) -> CompressedSet {
    precompress_file_ex(path, use_br, use_zst, use_gz, cache_dir, false)
}

pub fn precompress_file_ex(path: &str, use_br: bool, use_zst: bool, use_gz: bool, cache_dir: &str, fast: bool) -> CompressedSet {
    let raw = std::fs::read(path).unwrap_or_default();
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
    let hash = std::crypto::sha256::hex(&raw);

    let o_br = format!("{}.br", path);
    let o_zst = format!("{}.zst", path);
    let o_gz = format!("{}.gz", path);

    let br_key = if fast { format!("{}.q4.br", hash) } else { format!("{}.br", hash) };
    let zst_key = if fast { format!("{}.l3.zst", hash) } else { format!("{}.zst", hash) };
    let gz_key = if fast { format!("{}.f.gz", hash) } else { format!("{}.gz", hash) };

    // Fast-path: serve from SHA-256 disk cache synchronously without spawning threads
    let mut br_done = false;
    if use_br {
        if let Some(cached) = cache_get(cache_dir, br_key.as_str(), "br") {
            if cached.len() < raw_bytes && write_atomic_sidecar(o_br.as_str(), &cached) {
                res.br_bytes = cached.len();
                res.br_ok = true;
            }
            br_done = true;
        }
    }
    let mut zst_done = false;
    if use_zst {
        if let Some(cached) = cache_get(cache_dir, zst_key.as_str(), "zst") {
            if cached.len() < raw_bytes && write_atomic_sidecar(o_zst.as_str(), &cached) {
                res.zst_bytes = cached.len();
                res.zst_ok = true;
            }
            zst_done = true;
        }
    }
    let mut gz_done = false;
    if let Some(cached) = cache_get(cache_dir, gz_key.as_str(), "gz") {
        if cached.len() < raw_bytes && write_atomic_sidecar(o_gz.as_str(), &cached) {
            res.gz_bytes = cached.len();
            res.gz_ok = true;
        }
        gz_done = true;
    }

    let p_br = path.to_string();
    let c_br = cache_dir.to_string();
    let h_br = hash.clone();
    let t_br = if use_br && !br_done {
        Some(thread::spawn(move || run_brotli(p_br.as_str(), o_br.as_str(), raw_bytes, c_br.as_str(), h_br.as_str(), fast)))
    } else {
        None
    };

    let p_zst = path.to_string();
    let c_zst = cache_dir.to_string();
    let h_zst = hash.clone();
    let t_zst = if use_zst && !zst_done {
        Some(thread::spawn(move || run_zstd(p_zst.as_str(), o_zst.as_str(), raw_bytes, c_zst.as_str(), h_zst.as_str(), fast)))
    } else {
        None
    };

    // Always run Gzip (external gzip -9 -n when available, pure-Clack RFC 1952 fallback otherwise)
    if !gz_done {
        let (gz_len, gz_ok) = run_gzip(path, o_gz.as_str(), &raw, cache_dir, hash.as_str(), use_gz, fast);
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
