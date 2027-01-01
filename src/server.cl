// Click HTTP/1.1 server. Pre-bake small representations and their invariant
// headers; keep only a path and metadata for large downloads and media.
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, TcpListener, TcpStream, Shutdown};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::builder;
use crate::config;
use crate::security;

const MAX_HEADER_BYTES: usize = 8192;
const HEADER_DEADLINE: Duration = Duration::from_secs(10);
const MAX_KEEPALIVE_REQS: usize = 1000;
const MAX_CONNS_CAP: usize = 4096;
const STREAM_THRESHOLD: u64 = 2 * 1024 * 1024;
const STREAM_CHUNK: usize = 64 * 1024;
const COMBINE_LIMIT: usize = 16 * 1024;
const TEXT: &str = "text/plain; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";

#[cfg(unix)]
unsafe extern "C" {
    #[axiom] #[link_name("recv")] fn c_recv(fd: i32, to: *mut u8, n: usize, flags: i32) -> isize;
    #[axiom] #[link_name("send")] fn c_send(fd: i32, from: *const u8, n: usize, flags: i32) -> isize;
}

#[cfg(all(unix, target_os = "linux"))]
const SEND_FLAGS: i32 = 0x4000;
#[cfg(all(unix, not(target_os = "linux")))]
const SEND_FLAGS: i32 = 0;

// Direct POSIX recv/send on Unix bypasses Clack's task wake-pipe poll loop:
// restores kernel SO_RCVTIMEO/SO_SNDTIMEO, keeps 1 FD per connection, and
// avoids 2 KiB write fragmentation. Non-Unix platforms use std::io directly.
fn sock_read(stream: &TcpStream, buf: &mut [u8]) -> Option<usize> {
    #[cfg(unix)]
    {
        let fd = stream.as_raw_fd();
        loop {
            let n = unsafe { c_recv(fd, buf.as_mut_ptr(), buf.len(), 0) };
            if n >= 0 { return Some(n as usize); }
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted { continue; }
            return None;
        }
    }
    #[cfg(not(unix))]
    {
        let mut s = stream;
        loop {
            match s.read(buf) {
                Ok(n) => return Some(n),
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
    }
}

fn write_deadline_for(len: u64) -> Instant {
    Instant::now() + Duration::from_secs(10 + len / 16384)
}

fn sock_write_all(stream: &TcpStream, data: &[u8], deadline: Instant) -> bool {
    #[cfg(unix)]
    {
        let fd = stream.as_raw_fd();
        let mut at = 0usize;
        while at < data.len() {
            if at > 0 && Instant::now() >= deadline { return false; }
            let part = &data[at..];
            let n = unsafe { c_send(fd, part.as_ptr(), part.len(), SEND_FLAGS) };
            if n > 0 {
                at += n as usize;
            } else if n < 0 && std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            } else {
                return false;
            }
        }
        true
    }
    #[cfg(not(unix))]
    {
        let mut s = stream;
        let mut at = 0usize;
        while at < data.len() {
            if at > 0 && Instant::now() >= deadline { return false; }
            match s.write(&data[at..]) {
                Ok(0) => return false,
                Ok(n) => at += n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    }
}

#[derive(Clone)]
pub struct ServerOptions {
    pub max_conns: usize,
    pub max_conns_per_ip: usize,
    pub trusted_proxies: Vec<String>,
    pub behind_tls: bool,
    pub dev_watch: bool,
}

impl Default for ServerOptions {
    fn default() -> Self {
        ServerOptions {
            max_conns: 512, max_conns_per_ip: 128, trusted_proxies: Vec::new(),
            behind_tls: false, dev_watch: false,
        }
    }
}

impl ServerOptions {
    pub fn defaults() -> Self { Self::default() }
}

#[derive(Clone)]
struct DiskFile {
    path: String,
    modified: Option<SystemTime>,
}

#[derive(Clone)]
struct Representation {
    headers: String,
    length: u64,
    body: Vec<u8>,
    disk: Option<DiskFile>,
}

#[derive(Clone)]
pub struct PrebuiltRoute {
    pub etag: String,
    raw: Representation,
    br: Option<Representation>,
    zstd: Option<Representation>,
    gzip: Option<Representation>,
}

#[derive(Clone)]
pub struct RouteTable {
    pub routes: HashMap<String, Arc<PrebuiltRoute>>,
    pub route_count: usize,
    pub total_ram_bytes: usize,
    pub script_mode: &'static str,
    not_found: Arc<PrebuiltRoute>,
    not_found_dirs: HashMap<String, Arc<PrebuiltRoute>>,
    security_http: String,
    security_https: String,
}

fn content_type_for(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("");
    if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") { HTML }
    else if ext.eq_ignore_ascii_case("css") { "text/css; charset=utf-8" }
    else if ext.eq_ignore_ascii_case("txt") { TEXT }
    else if ext.eq_ignore_ascii_case("csv") { "text/csv; charset=utf-8" }
    else if ext.eq_ignore_ascii_case("svg") { "image/svg+xml" }
    else if ext.eq_ignore_ascii_case("webp") { "image/webp" }
    else if ext.eq_ignore_ascii_case("avif") { "image/avif" }
    else if ext.eq_ignore_ascii_case("png") { "image/png" }
    else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") { "image/jpeg" }
    else if ext.eq_ignore_ascii_case("gif") { "image/gif" }
    else if ext.eq_ignore_ascii_case("ico") { "image/x-icon" }
    else if ext.eq_ignore_ascii_case("woff2") { "font/woff2" }
    else if ext.eq_ignore_ascii_case("woff") { "font/woff" }
    else if ext.eq_ignore_ascii_case("ttf") { "font/ttf" }
    else if ext.eq_ignore_ascii_case("otf") { "font/otf" }
    else if ext.eq_ignore_ascii_case("xml") { "application/xml; charset=utf-8" }
    else if ext.eq_ignore_ascii_case("xsl") || ext.eq_ignore_ascii_case("xslt") { "application/xslt+xml; charset=utf-8" }
    else if ext.eq_ignore_ascii_case("json") { "application/json; charset=utf-8" }
    else if ext.eq_ignore_ascii_case("webmanifest") { "application/manifest+json" }
    else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") { "application/javascript; charset=utf-8" }
    else if ext.eq_ignore_ascii_case("wasm") { "application/wasm" }
    else if ext.eq_ignore_ascii_case("pdf") { "application/pdf" }
    else if ext.eq_ignore_ascii_case("mp4") { "video/mp4" }
    else if ext.eq_ignore_ascii_case("webm") { "video/webm" }
    else if ext.eq_ignore_ascii_case("mp3") { "audio/mpeg" }
    else if ext.eq_ignore_ascii_case("wav") { "audio/wav" }
    else if ext.eq_ignore_ascii_case("ogg") || ext.eq_ignore_ascii_case("oga") { "audio/ogg" }
    else if ext.eq_ignore_ascii_case("m4a") { "audio/mp4" }
    else if ext.eq_ignore_ascii_case("gz") { "application/gzip" }
    else if ext.eq_ignore_ascii_case("zst") { "application/zstd" }
    else { "application/octet-stream" }
}

fn cache_control_for(url: &str) -> &'static str {
    if let Some(policy) = security::framework_cache_control(url) {
        policy
    } else if matches!(url.rsplit('.').next().unwrap_or(""), "webp" | "avif" | "woff2" | "png" | "jpg" | "svg") {
        "public, max-age=86400"
    } else {
        "public, max-age=0, must-revalidate"
    }
}

fn is_internal_platform_file(url: &str) -> bool {
    url == "/_headers"
        || url == "/_redirects"
        || url == "/_routes.json"
        || url == "/_worker.js"
        || url.starts_with("/_worker.js/")
        || url == "/.assetsignore"
        || url == "/click-manifest.json"
}

fn collect_dist_files(dir: &str, out: &mut Vec<String>) {
    let Ok(meta) = fs::symlink_metadata(dir) else { return; };
    if !meta.is_dir() || meta.file_type().is_symlink() { return; }
    let Ok(entries) = fs::read_dir(dir) else { return; };
    for entry in entries {
        let Ok(e) = entry else { continue; };
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') && name != ".well-known" { continue; }
        let full = format!("{}/{}", dir, name);
        if let Ok(meta) = fs::symlink_metadata(full.as_str()) {
            if meta.file_type().is_symlink() { continue; }
            if meta.is_dir() { collect_dist_files(&full, out); }
            else if meta.is_file() { out.push(full); }
        }
    }
}

fn load_asset(path: &str, encoding: &str, ram: &mut usize) -> Result<Representation, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {}", path, e))?;
    if meta.file_type().is_symlink() || !meta.is_file() { return Err(format!("not a regular asset: {}", path)); }
    let mut disk = None;
    let mut body = Vec::new();
    if meta.len() > STREAM_THRESHOLD {
        disk = Some(DiskFile { path: path.to_string(), modified: meta.modified().ok() });
    } else {
        body = fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        if body.len() as u64 != meta.len() { return Err(format!("asset changed while loading: {}", path)); }
        *ram += body.len();
    }
    let headers = if encoding.is_empty() { String::new() } else { format!("Content-Encoding: {}\r\n", encoding) };
    Ok(Representation { headers, length: meta.len(), body, disk })
}

fn sidecar(path: &str, suffix: &str, encoding: &str, base: &str, ram: &mut usize) -> Result<Option<Representation>, String> {
    let file = format!("{}.{}", path, suffix);
    let Ok(meta) = fs::symlink_metadata(file.as_str()) else { return Ok(None); };
    if !meta.is_file() || meta.file_type().is_symlink() { return Ok(None); }
    let mut rep = load_asset(&file, encoding, ram)?;
    rep.headers.push_str(base);
    *ram += rep.headers.len();
    Ok(Some(rep))
}

fn builtin(body: &[u8], mime: &str) -> Arc<PrebuiltRoute> {
    let headers = format!("Content-Type: {}\r\nCache-Control: no-store\r\n", mime);
    let raw = Representation { headers, length: body.len() as u64, body: body.to_vec(), disk: None };
    Arc::new(PrebuiltRoute { etag: String::new(), raw, br: None, zstd: None, gzip: None })
}

/// The closest `<dir>/404.html` above `path`, as static hosts choose it, else the site-wide page.
/// Uses pre-indexed `not_found_dirs` so lookups allocate nothing and are O(1) when no nested 404s exist.
fn nearest_not_found<'a>(tbl: &'a RouteTable, path: &str) -> &'a Arc<PrebuiltRoute> {
    if tbl.not_found_dirs.is_empty() { return &tbl.not_found; }
    let mut dir = path;
    while let Some(at) = dir.rfind('/') {
        dir = &dir[..at];
        if dir.is_empty() { break; }
        if let Some(route) = tbl.not_found_dirs.get(dir) { return route; }
    }
    &tbl.not_found
}

/// Load compiled routes without retaining large file contents or following symlinks.
pub fn load_route_table(project_dir: &str) -> Result<RouteTable, String> {
    let mut cfg = config::load_config_checked(project_dir)?;
    let dist_dir = format!("{}/{}", project_dir, cfg.out_dir);
    // The build writes this script only for sites that use `persist`; the policy has to allow it then
    cfg.own_scripts = fs::metadata(format!("{}{}", dist_dir, crate::primitives::persist_path())).is_ok();
    let mut files = Vec::new();
    collect_dist_files(&dist_dir, &mut files);
    let mut routes: HashMap<String, Arc<PrebuiltRoute>> = HashMap::new();
    let mut ram = 0usize;
    // The site's own cache rules count here as they do on Cloudflare
    let own_headers = format!("{}/{}/_headers", project_dir, cfg.public_dir);
    let own_headers = match fs::symlink_metadata(own_headers.as_str()) {
        Ok(meta) if meta.is_file() => fs::read_to_string(own_headers.as_str()).map_err(|e| format!("read {}: {}", own_headers, e))?,
        _ => String::new(),
    };
    let site_cache = security::SiteCacheRules::new(own_headers.trim_start_matches('\u{feff}'), &cfg);
    for full in &files {
        let url = full.strip_prefix(dist_dir.as_str()).unwrap_or(full);
        if is_internal_platform_file(url) { continue; }
        if let Some((base, ext)) = full.rsplit_once('.') {
            if matches!(ext, "br" | "zst" | "gz") {
                let base_url = base.strip_prefix(dist_dir.as_str()).unwrap_or(base);
                if is_internal_platform_file(base_url) { continue; }
                if let Ok(meta) = fs::symlink_metadata(base) {
                    if meta.is_file() && !meta.file_type().is_symlink() { continue; }
                }
            }
        }
        let mut raw = load_asset(full, "", &mut ram)?;
        let etag = if raw.disk.is_some() {
            let hex = std::crypto::sha256::file(full.as_str()).map_err(|e| format!("{}: {}", full, e))?;
            format!("W/\"{}\"", &hex[..32])
        } else { security::weak_etag(&raw.body) };
        let cache = site_cache.get(&crate::guards::file_url(url.trim_start_matches('/'), &cfg)).unwrap_or_else(|| cache_control_for(url).to_string());
        let cache = if cache.is_empty() { cache } else { format!("Cache-Control: {}\r\n", cache) };
        raw.headers = format!("Content-Type: {}\r\n{}Vary: Accept-Encoding\r\nETag: {}\r\nAccept-Ranges: bytes\r\n",
                              content_type_for(url), cache, etag);
        ram += raw.headers.len();
        let br = sidecar(full, "br", "br", &raw.headers, &mut ram)?;
        let zstd = sidecar(full, "zst", "zstd", &raw.headers, &mut ram)?;
        let gzip = sidecar(full, "gz", "gzip", &raw.headers, &mut ram)?;
        let entry = Arc::new(PrebuiltRoute { etag, raw, br, zstd, gzip });
        if let Some(prefix) = url.strip_suffix("/index.html") {
            routes.insert(format!("{}/", prefix), Arc::clone(&entry));
            if !prefix.is_empty() { routes.insert(prefix.to_string(), Arc::clone(&entry)); }
        } else if !url.ends_with("/404.html") && url.ends_with(".html") {
            let prefix = url.strip_suffix(".html").unwrap_or(url);
            routes.insert(prefix.to_string(), Arc::clone(&entry));
            routes.insert(format!("{}/", prefix), Arc::clone(&entry));
        }
        routes.insert(url.to_string(), entry);
    }
    if !cfg.base_path.is_empty() {
        let bp = cfg.base_path.trim_end_matches('/');
        let snapshot: Vec<(String, Arc<PrebuiltRoute>)> = routes.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect();
        for (k, v) in snapshot {
            let prefixed = if k == "/" { format!("{}/", bp) } else { format!("{}{}", bp, k) };
            routes.entry(prefixed).or_insert_with(|| Arc::clone(&v));
            if k == "/" {
                routes.entry(bp.to_string()).or_insert(v);
            }
        }
    }
    let not_found = match routes.get("/404.html") {
        Some(route) => Arc::clone(route),
        None => builtin(b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><main id=\"main-content\"><h1>404 Not Found</h1><p><a href=\"/\">Return home</a></p></main></body></html>", HTML),
    };
    let mut not_found_dirs: HashMap<String, Arc<PrebuiltRoute>> = HashMap::new();
    for (k, v) in &routes {
        if let Some(dir) = k.strip_suffix("/404.html") {
            if !dir.is_empty() {
                not_found_dirs.insert(dir.to_string(), Arc::clone(v));
            }
        }
    }
    routes.insert("/healthz".to_string(), builtin(b"ok\n", TEXT));
    Ok(RouteTable {
        route_count: routes.len(), total_ram_bytes: ram, routes, not_found, not_found_dirs,
        script_mode: builder::script_mode(&cfg),
        security_http: security::build_security_headers_http(&cfg, true, false),
        security_https: security::build_security_headers_http(&cfg, true, true),
    })
}

fn token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() { return None; }
    let mut n = 0u64;
    for b in value.bytes() {
        if !b.is_ascii_digit() { return None; }
        n = n.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(n)
}

fn valid_authority(auth: &str) -> bool {
    let (host, port) = if let Some(literal) = auth.strip_prefix('[') {
        let Some((ip, tail)) = literal.split_once(']') else { return false; };
        if ip.parse::<std::net::Ipv6Addr>().is_err() { return false; }
        if tail.is_empty() { return true; }
        let Some(port) = tail.strip_prefix(':') else { return false; };
        return decimal(port).map(|p| p <= 65535).unwrap_or(false);
    } else {
        match auth.split_once(':') { Some((h, p)) => (h, Some(p)), None => (auth, None) }
    };
    if let Some(p) = port {
        if !decimal(p).map(|n| n <= 65535).unwrap_or(false) { return false; }
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    !name.is_empty() && name.len() <= 253 && name.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') &&
        label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn request_path(target: &str) -> Option<String> {
    if target.contains('#') || target.contains('\\') { return None; }
    let mut path = target;
    if !target.starts_with('/') {
        let (scheme, rest) = target.split_once("://")?;
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") { return None; }
        let pos = rest.find(|c| c == '/' || c == '?').unwrap_or(rest.len());
        if !valid_authority(&rest[..pos]) { return None; }
        path = if rest[pos..].starts_with('/') { &rest[pos..] } else { "/" };
    }
    security::normalize_request_path(path)
}

// Thousandths, avoiding floating-point acceptance of signs, exponents or NaN.
fn qvalue(s: &str) -> i32 {
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    if fraction.len() > 3 || (whole != "0" && whole != "1") { return 0; }
    let mut result = if whole == "1" { 1000 } else { 0 };
    let mut weight = 100;
    for b in fraction.bytes() {
        if !b.is_ascii_digit() { return 0; }
        result += (b - b'0') as i32 * weight;
        weight /= 10;
    }
    if result <= 1000 { result } else { 0 }
}

// -1 = not listed. Wildcard never overrides an explicit exclusion.
fn add_encodings(q: &mut [i32; 5], value: &str) {
    for item in value.split(',') {
        let mut fields = item.split(';');
        let coding = fields.next().unwrap_or("").trim();
        let index = if coding.eq_ignore_ascii_case("br") { 0 }
            else if coding.eq_ignore_ascii_case("zstd") { 1 }
            else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") { 2 }
            else if coding.eq_ignore_ascii_case("identity") { 3 }
            else if coding == "*" { 4 } else { continue; };
        let mut score = 1000;
        if let Some(param) = fields.next() {
            score = match param.trim().split_once('=') {
                Some((k, v)) if k.eq_ignore_ascii_case("q") => qvalue(v),
                _ => 0,
            };
            if fields.next().is_some() { score = 0; }
        }
        if score > q[index] { q[index] = score; }
    }
}

fn select_representation<'a>(route: &'a PrebuiltRoute, q: &[i32; 5]) -> Option<&'a Representation> {
    let mut best = None;
    let mut score = 0;
    let choices = [route.br.as_ref(), route.zstd.as_ref(), route.gzip.as_ref(), Some(&route.raw)];
    for i in 0..4 {
        let weight = if q[i] >= 0 { q[i] } else if i == 3 { 0 } else { q[4] };
        if choices[i].is_some() && weight > score { best = choices[i]; score = weight; }
    }
    if best.is_none() && q[3] < 0 && q[4] != 0 { return Some(&route.raw); }
    best
}

fn etag_matches(value: &str, etag: &str) -> bool {
    if value == "*" { return true; }
    if etag.is_empty() { return false; }
    let target = etag.strip_prefix("W/").unwrap_or(etag);
    value.split(',').any(|v| {
        let tag = v.trim();
        tag.strip_prefix("W/").unwrap_or(tag) == target
    })
}

fn normalize_ip_addr(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
    }
}

fn normalize_ip_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"');
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return Some(normalize_ip_addr(addr));
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(normalize_ip_addr(sock.ip()));
    }
    let unwrapped = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(trimmed);
    unwrapped.parse::<IpAddr>().ok().map(normalize_ip_addr)
}

fn ip_bucket(ip: &str) -> String {
    let Ok(addr) = ip.parse::<IpAddr>() else { return ip.to_string(); };
    match addr {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else if v6.is_loopback() {
                "::1".to_string()
            } else {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        }
    }
}

/// Extract the rightmost untrusted IP from `X-Forwarded-For` when the L4 peer is a trusted proxy.
fn client_ip_from_xff(xff: &str, trusted_proxies: &[String]) -> Option<String> {
    for raw in xff.rsplit(',') {
        let hop = raw.trim();
        if hop.is_empty() { continue; }
        let ip = normalize_ip_str(hop)?;
        if trusted_proxies.iter().any(|p| p == &ip) { continue; }
        return Some(ip);
    }
    None
}

struct Request {
    path: String,
    head: bool,
    unsupported: bool,
    close: bool,
    forwarded_https: bool,
    forwarded_for: String,
    encodings: [i32; 5],
    if_none_match: String,
    range: String,
}

fn parse_request(buf: &[u8]) -> Option<Request> {
    let mut lines = buf.split(|b| *b == b'\n');
    let line = lines.next()?.strip_suffix(b"\r")?;
    if line.iter().any(|b| *b < 32 || *b == 127) { return None; }
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if !token(method.as_bytes()) || parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") { return None; }
    let mut req = Request {
        path: request_path(target)?, head: method == "HEAD", unsupported: method != "HEAD" && method != "GET",
        close: version == "HTTP/1.0", forwarded_https: false, forwarded_for: String::new(),
        encodings: [-1; 5], if_none_match: String::new(), range: String::new(),
    };
    let mut host = false;
    let mut forwarded = false;
    let mut length = None;
    let mut transfer = false;
    let mut ignore_range = false;
    for raw in lines {
        let field = raw.strip_suffix(b"\r")?;
        if field.is_empty() { break; }
        let colon = field.iter().position(|c| *c == b':')?;
        let key = &field[..colon];
        let bytes = &field[colon + 1..];
        if !token(key) || bytes.iter().any(|b| (*b < 32 && *b != 9) || *b == 127) { return None; }
        // Unknown field values may contain obs-text; never lossy-decode framing fields.
        if key.eq_ignore_ascii_case(b"transfer-encoding") { transfer = true; continue; }
        if key.eq_ignore_ascii_case(b"if-range") { ignore_range = true; continue; }
        if key.eq_ignore_ascii_case(b"if-none-match") {
            if !req.if_none_match.is_empty() { req.if_none_match.push(','); }
            req.if_none_match.push_str(&String::from_utf8_lossy(bytes.trim_ascii()));
            continue;
        }
        if !key.eq_ignore_ascii_case(b"host") && !key.eq_ignore_ascii_case(b"content-length") &&
           !key.eq_ignore_ascii_case(b"connection") && !key.eq_ignore_ascii_case(b"accept-encoding") &&
           !key.eq_ignore_ascii_case(b"range") && !key.eq_ignore_ascii_case(b"x-forwarded-proto") &&
           !key.eq_ignore_ascii_case(b"x-forwarded-for") { continue; }
        if !bytes.is_ascii() { return None; }
        let value = std::str::from_utf8(bytes.trim_ascii()).ok()?;
        if key.eq_ignore_ascii_case(b"host") {
            if host || !valid_authority(value) { return None; }
            host = true;
        } else if key.eq_ignore_ascii_case(b"content-length") {
            for part in value.split(',') {
                let n = decimal(part.trim())?;
                if length.is_some() && length != Some(n) { return None; }
                length = Some(n);
            }
        } else if key.eq_ignore_ascii_case(b"connection") {
            if value.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) { req.close = true; }
        } else if key.eq_ignore_ascii_case(b"accept-encoding") {
            add_encodings(&mut req.encodings, value);
        } else if key.eq_ignore_ascii_case(b"range") {
            if !req.range.is_empty() { ignore_range = true; }
            req.range = value.to_string();
        } else if key.eq_ignore_ascii_case(b"x-forwarded-proto") {
            req.forwarded_https = !forwarded && value.eq_ignore_ascii_case("https");
            forwarded = true;
        } else if key.eq_ignore_ascii_case(b"x-forwarded-for") {
            if !req.forwarded_for.is_empty() { req.forwarded_for.push(','); }
            req.forwarded_for.push_str(value);
        }
    }
    // This static origin accepts no transfer codings or request payloads.
    // Validate all framing before responding even to unsupported methods.
    if (!host && version == "HTTP/1.1") || transfer || (!req.unsupported && length.unwrap_or(0) != 0) { return None; }
    // Only weak validators are available, so If-Range cannot match strongly.
    if ignore_range || req.head { req.range.clear(); }
    Some(req)
}

// Returns an inclusive single byte interval. Ignore unsupported units and
// multipart requests rather than interpreting them as a different range.
fn byte_range(value: &str, len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some((unit, spec)) = value.split_once('=') else { return Ok(None); };
    if !unit.eq_ignore_ascii_case("bytes") || spec.contains(',') { return Ok(None); }
    if len == 0 { return Err(()); }
    let (a, b) = spec.trim().split_once('-').ok_or(())?;
    if a.is_empty() {
        let suffix = decimal(b).ok_or(())?;
        if suffix == 0 { return Err(()); }
        return Ok(Some((len.saturating_sub(suffix), len - 1)));
    }
    let start = decimal(a).ok_or(())?;
    let end = if b.is_empty() { len - 1 } else { decimal(b).ok_or(())?.min(len - 1) };
    if start > end { return Err(()); }
    Ok(Some((start, end)))
}

fn http_date(seconds: u64) -> String {
    let weekdays = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mut days = seconds / 86400;
    let weekday = weekdays[(days % 7) as usize];
    let mut year = 1970;
    loop {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let year_days = if leap { 366 } else { 365 };
        if days < year_days {
            let feb = if leap { 29 } else { 28 };
            let month_days = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
            let mut m = 0;
            while days >= month_days[m] { days -= month_days[m]; m += 1; }
            return format!("{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT", weekday, days + 1, months[m], year,
                           (seconds / 3600) % 24, (seconds / 60) % 60, seconds % 60);
        }
        days -= year_days;
        year += 1;
    }
}

struct DateCache {
    seconds: u64,
    date: String,
}

impl DateCache {
    fn new() -> Self { DateCache { seconds: 0, date: String::new() } }

    fn current(&mut self) -> &str {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        if self.seconds != now || self.date.is_empty() {
            self.date = http_date(now);
            self.seconds = now;
        }
        self.date.as_str()
    }
}

struct ServerState {
    table: RwLock<Arc<RouteTable>>,
    gen: AtomicU64,
    clock: Mutex<DateCache>,
}

impl ServerState {
    fn date(&self) -> String {
        let mut cache = self.clock.lock().unwrap_or_else(|e| e.into_inner());
        cache.current().to_string()
    }
}

fn error_response_with_deadline(stream: &TcpStream, status: &str, extra: &str, sec: &str, date: &str, deadline: Instant) {
    let wire = format!("HTTP/1.1 {}\r\n{}Content-Length: 0\r\nConnection: close\r\nDate: {}\r\nCache-Control: no-store\r\n{}\r\n",
                       status, extra, date, sec);
    let _ = sock_write_all(stream, wire.as_bytes(), deadline);
}

fn error_response(stream: &TcpStream, status: &str, extra: &str, sec: &str, date: &str) {
    error_response_with_deadline(stream, status, extra, sec, date, Instant::now() + HEADER_DEADLINE);
}

fn open_stream(disk: &DiskFile, length: u64, offset: u64) -> Option<File> {
    let meta = fs::symlink_metadata(disk.path.as_str()).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() { return None; }
    let mut file = File::open(disk.path.as_str()).ok()?;
    let current = file.metadata().ok()?;
    if !current.is_file() || current.len() != length || current.modified().ok() != disk.modified { return None; }
    if offset != 0 { file.seek(SeekFrom::Start(offset)).ok()?; }
    Some(file)
}

// Connection-local scratch (`wire`) and reusable 64 KiB stream buffer (`stream_buf`):
// small bodies coalesce with headers into one send(), large bodies avoid pinning wire RAM.
fn send_response(stream: &TcpStream, wire: &mut Vec<u8>, stream_buf: &mut Vec<u8>, tbl: &RouteTable, req: &Request,
                 close: bool, sec: &str, date: &str) -> bool {
    if req.unsupported {
        error_response(stream, "405 Method Not Allowed", "Allow: GET, HEAD\r\n", sec, date);
        return false;
    }
    let found = tbl.routes.get(&req.path);
    let route = found.unwrap_or_else(|| nearest_not_found(tbl, req.path.as_str()));
    let missing = found.is_none();
    let mut status = if missing { "404 Not Found" } else { "200 OK" };
    let mut extra = String::new();
    let mut start = 0u64;
    let mut not_modified = false;
    let rep = if missing { &route.raw } else {
        let Some(chosen) = select_representation(route, &req.encodings) else {
            error_response(stream, "406 Not Acceptable", "Vary: Accept-Encoding\r\n", sec, date);
            return false;
        };
        chosen
    };
    let mut length = rep.length;
    if !missing && etag_matches(&req.if_none_match, &route.etag) {
        status = "304 Not Modified";
        not_modified = true;
    } else if !missing && !route.etag.is_empty() && !req.range.is_empty() {
        match byte_range(&req.range, length) {
            Ok(Some((a, b))) => {
                status = "206 Partial Content";
                extra = format!("Content-Range: bytes {}-{}/{}\r\n", a, b, length);
                start = a;
                length = b - a + 1;
            }
            Err(_) => {
                let fields = format!("Content-Range: bytes */{}\r\nAccept-Ranges: bytes\r\n", length);
                error_response(stream, "416 Range Not Satisfiable", &fields, sec, date);
                return false;
            }
            Ok(None) => {}
        }
    }
    let close_conn = close;
    let send_body = !req.head && !not_modified && length > 0;
    let deadline = write_deadline_for(if send_body { length } else { 0 });
    wire.clear();
    wire.extend_from_slice(b"HTTP/1.1 ");
    wire.extend_from_slice(status.as_bytes());
    wire.extend_from_slice(b"\r\nDate: ");
    wire.extend_from_slice(date.as_bytes());
    wire.extend_from_slice(b"\r\nServer: Click\r\n");
    if close_conn { wire.extend_from_slice(b"Connection: close\r\n"); }
    if !not_modified { wire.extend_from_slice(format!("Content-Length: {}\r\n", length).as_bytes()); }
    if missing {
        wire.extend_from_slice(b"Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n");
    } else {
        wire.extend_from_slice(rep.headers.as_bytes());
    }
    wire.extend_from_slice(extra.as_bytes());
    wire.extend_from_slice(sec.as_bytes());
    wire.extend_from_slice(b"\r\n");
    if !send_body { return sock_write_all(stream, wire, deadline) && !close_conn; }
    if let Some(ref disk) = rep.disk {
        let Some(mut file) = open_stream(disk, rep.length, start) else {
            error_response(stream, "503 Service Unavailable", "Retry-After: 1\r\n", sec, date);
            return false;
        };
        if !sock_write_all(stream, wire, deadline) { return false; }
        if stream_buf.len() < STREAM_CHUNK { stream_buf.resize(STREAM_CHUNK, 0); }
        while length > 0 {
            if Instant::now() >= deadline { return false; }
            let take = length.min(STREAM_CHUNK as u64) as usize;
            let Ok(n) = file.read(&mut stream_buf[..take]) else { return false; };
            if n == 0 || !sock_write_all(stream, &stream_buf[..n], deadline) { return false; }
            length -= n as u64;
        }
    } else {
        let body = &rep.body[start as usize..(start + length) as usize];
        if body.len() <= COMBINE_LIMIT {
            wire.extend_from_slice(body);
            if !sock_write_all(stream, wire, deadline) { return false; }
        } else if !sock_write_all(stream, wire, deadline) || !sock_write_all(stream, body, deadline) {
            return false;
        }
    }
    !close_conn
}

// Scan only newly read bytes, stopping before pipelined data. Reject bare line
// endings immediately; an incomplete final CR can be split across two reads.
fn header_end(buf: &[u8], from: usize) -> Result<Option<usize>, ()> {
    for i in from..buf.len() {
        if buf[i] == b'\n' {
            if i == 0 || buf[i - 1] != b'\r' { return Err(()); }
            if i >= 3 && &buf[i - 3..i + 1] == b"\r\n\r\n" { return Ok(Some(i + 1)); }
        } else if i > 0 && buf[i - 1] == b'\r' { return Err(()); }
    }
    Ok(None)
}

fn handle_connection(stream: &TcpStream, state: &ServerState, behind_tls: bool, trusted: bool,
                     _peer_ip: &str, trusted_proxies: &[String], max_conns_per_ip: usize,
                     mut guard: ConnGuard) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(HEADER_DEADLINE));
    let _ = stream.set_write_timeout(Some(HEADER_DEADLINE));
    let mut buf = vec![0u8; MAX_HEADER_BYTES];
    let mut wire = Vec::with_capacity(2048);
    let mut stream_buf: Vec<u8> = Vec::new();
    let mut local_date = DateCache::new();
    let mut tbl_gen = state.gen.load(Ordering::Acquire);
    let mut tbl = state.table.read().unwrap().clone();
    let mut have = 0;
    for count in 1..=MAX_KEEPALIVE_REQS {
        let started = Instant::now();
        let mut scan = 0;
        let mut slow = false;
        let mut bad_status = "400 Bad Request";
        let end = loop {
            match header_end(&buf[..have], scan) {
                Ok(Some(end)) => break end,
                Err(_) => break 0,
                Ok(None) => {}
            }
            if have == MAX_HEADER_BYTES {
                bad_status = "431 Request Header Fields Too Large";
                break 0;
            }
            if have != 0 {
                let spent = started.elapsed();
                if spent >= HEADER_DEADLINE { return; }
                let _ = stream.set_read_timeout(Some(HEADER_DEADLINE - spent));
                slow = true;
            }
            scan = have;
            match sock_read(stream, &mut buf[have..]) {
                Some(0) | None => return,
                Some(n) => have += n,
            }
        };
        if slow { let _ = stream.set_read_timeout(Some(HEADER_DEADLINE)); }
        let cur_gen = state.gen.load(Ordering::Acquire);
        if cur_gen != tbl_gen {
            tbl = state.table.read().unwrap().clone();
            tbl_gen = cur_gen;
        }
        let date = local_date.current();
        let Some(req) = parse_request(&buf[..end]) else {
            let sec = if behind_tls { &tbl.security_https } else { &tbl.security_http };
            error_response(stream, bad_status, "", sec, date);
            break;
        };
        let https = behind_tls || (trusted && req.forwarded_https);
        let sec = if https { &tbl.security_https } else { &tbl.security_http };
        if trusted && max_conns_per_ip > 0 {
            if let Some(client_ip) = client_ip_from_xff(&req.forwarded_for, trusted_proxies) {
                if !guard.bind_client_ip(&client_ip, max_conns_per_ip) {
                    error_response(stream, "503 Service Unavailable", "Retry-After: 1\r\n", sec, date);
                    break;
                }
            } else {
                guard.unbind_client_ip();
            }
        }
        let close = req.close || count == MAX_KEEPALIVE_REQS;
        if !send_response(stream, &mut wire, &mut stream_buf, &tbl, &req, close, sec, date) { break; }
        buf.copy_within(end..have, 0);
        have -= end;
    }
    finish_connection(stream);
}

// Unread request bytes can turn close into a TCP reset (especially on 431 or
// overload). Half-close first and drain only bytes already queued, with a cap.
fn finish_connection(stream: &TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    if stream.set_nonblocking(true).is_err() { return; }
    let mut discard = [0u8; 4096];
    for _ in 0..16 {
        match sock_read(stream, &mut discard) {
            Some(0) | None => break,
            Some(_) => {}
        }
    }
}

struct Connections {
    active: usize,
    per_ip: HashMap<String, usize>,
}

struct ConnGuard {
    counts: Arc<Mutex<Connections>>,
    ip: Option<String>,
}

impl ConnGuard {
    fn reserve(counts: &Arc<Mutex<Connections>>, ip: &str, trusted: bool, max_conns: usize, max_conns_per_ip: usize) -> Option<ConnGuard> {
        let mut slots = counts.lock().unwrap_or_else(|e| e.into_inner());
        if slots.active >= max_conns { return None; }
        let mut key = None;
        if !trusted && max_conns_per_ip > 0 {
            let bucket = ip_bucket(ip);
            let used = slots.per_ip.get(&bucket).copied().unwrap_or(0);
            if used >= max_conns_per_ip { return None; }
            slots.per_ip.insert(bucket.clone(), used + 1);
            key = Some(bucket);
        }
        slots.active += 1;
        Some(ConnGuard { counts: Arc::clone(counts), ip: key })
    }

    fn bind_client_ip(&mut self, client_ip: &str, max_conns_per_ip: usize) -> bool {
        if max_conns_per_ip == 0 { return true; }
        let bucket = ip_bucket(client_ip);
        if self.ip.as_deref() == Some(bucket.as_str()) { return true; }
        let mut slots = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = self.ip.take() {
            if let Some(n) = slots.per_ip.get_mut(&prev) {
                if *n <= 1 { slots.per_ip.remove(&prev); } else { *n -= 1; }
            }
        }
        let used = slots.per_ip.get(&bucket).copied().unwrap_or(0);
        if used >= max_conns_per_ip { return false; }
        slots.per_ip.insert(bucket.clone(), used + 1);
        self.ip = Some(bucket);
        true
    }

    fn unbind_client_ip(&mut self) {
        if let Some(prev) = self.ip.take() {
            let mut slots = self.counts.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = slots.per_ip.get_mut(&prev) {
                if *n <= 1 { slots.per_ip.remove(&prev); } else { *n -= 1; }
            }
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut slots = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        slots.active -= 1;
        if let Some(ref ip) = self.ip {
            if let Some(n) = slots.per_ip.get_mut(ip) {
                if *n <= 1 { slots.per_ip.remove(ip); } else { *n -= 1; }
            }
        }
    }
}

fn dir_fingerprint(project_dir: &str, cfg: &config::SiteConfig) -> String {
    let mut files = Vec::new();
    collect_dist_files(&format!("{}/{}", project_dir, cfg.src_dir), &mut files);
    collect_dist_files(&format!("{}/{}", project_dir, cfg.public_dir), &mut files);
    for m in &cfg.wasm_modules { files.append(&mut crate::wasm::source_files(project_dir, &m.src)); }
    files.push(format!("{}/click.toml", project_dir));
    files.sort();
    files.dedup();
    let mut acc = String::new();
    for f in files {
        if let Ok(meta) = fs::symlink_metadata(f.as_str()) {
            let stamp = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).unwrap_or_default();
            acc.push_str(&format!("{}:{}:{}:{};", f.len(), f, stamp.as_nanos(), meta.len()));
        }
    }
    std::crypto::sha256::str(&acc)
}

fn watch(project_dir: &str, state: &ServerState, mut cfg: config::SiteConfig) {
    let mut previous = dir_fingerprint(project_dir, &cfg);
    loop {
        thread::sleep(Duration::from_millis(300));
        let current = dir_fingerprint(project_dir, &cfg);
        if current == previous { continue; }
        previous = current;
        if let Ok(next) = config::load_config_checked(project_dir) {
            if cfg.src_dir != next.src_dir || cfg.public_dir != next.public_dir || cfg.wasm_modules != next.wasm_modules {
                cfg = next;
                previous = dir_fingerprint(project_dir, &cfg);
            }
        }
        match builder::build_site(project_dir, false) {
            Ok(rep) => match load_route_table(project_dir) {
                Ok(table) => {
                    *state.table.write().unwrap() = Arc::new(table);
                    state.gen.fetch_add(1, Ordering::Release);
                    println!("click dev: rebuilt {} pages in {} ms ({})", rep.pages.len(), rep.duration_ms, rep.script_summary());
                }
                Err(e) => eprintln!("click dev reload error: {}", e),
            },
            Err(e) => eprintln!("click dev rebuild error: {}", e),
        }
    }
}

pub fn serve(project_dir: &str, host: &str, port: u16, dev_watch: bool) -> Result<(), String> {
    let mut opts = ServerOptions::default();
    opts.dev_watch = dev_watch;
    serve_opts(project_dir, host, port, &opts)
}

fn busy(stream: &TcpStream, state: &ServerState, tls: bool) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let table = state.table.read().unwrap().clone();
    let sec = if tls { &table.security_https } else { &table.security_http };
    error_response_with_deadline(stream, "503 Service Unavailable", "Retry-After: 1\r\n", sec, &state.date(),
                                 Instant::now() + Duration::from_millis(250));
    finish_connection(stream);
}

pub fn serve_opts(project_dir: &str, host: &str, port: u16, opts: &ServerOptions) -> Result<(), String> {
    let t0 = Instant::now();
    if opts.dev_watch {
        let report = builder::build_site(project_dir, false)?;
        println!("click dev: built {} pages in {} ms ({}, {} B HTML brotli)",
                 report.pages.len(), report.duration_ms, report.script_summary(), report.total_br_html);
    }
    let table = load_route_table(project_dir)?;
    let max_conns = opts.max_conns.clamp(1, MAX_CONNS_CAP);
    let max_conns_per_ip = opts.max_conns_per_ip.min(max_conns);
    let trusted_proxies: Arc<Vec<String>> = Arc::new(
        opts.trusted_proxies.iter()
            .map(|p| normalize_ip_str(p).unwrap_or_else(|| p.trim().to_string()))
            .collect()
    );
    let addr = if host.contains(':') && !host.starts_with('[') { format!("[{}]:{}", host, port) }
        else { format!("{}:{}", host, port) };
    let listener = TcpListener::bind(addr.as_str()).map_err(|e| format!("cannot bind {}: {}", addr, e))?;
    println!("click serve: http://{}/ ({} routes in {:.1} KiB RAM, ready in {} ms, {})",
             addr, table.route_count, table.total_ram_bytes as f64 / 1024.0, t0.elapsed().as_millis(), table.script_mode);
    // Move, don't clone: replaced dev tables live only as long as in-flight responses.
    let shared = Arc::new(ServerState {
        table: RwLock::new(Arc::new(table)),
        gen: AtomicU64::new(0),
        clock: Mutex::new(DateCache::new()),
    });
    if opts.dev_watch {
        let state = Arc::clone(&shared);
        let project = project_dir.to_string();
        let cfg = config::load_config_checked(project_dir)?;
        thread::Builder::new().spawn(move || watch(&project, &state, cfg))
            .map_err(|e| format!("cannot start watcher: {}", e))?;
    }
    let counts = Arc::new(Mutex::new(Connections { active: 0, per_ip: HashMap::new() }));
    let behind_tls = opts.behind_tls;
    loop {
        let Ok((stream, peer)) = listener.accept() else {
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        let _ = stream.set_nodelay(true);
        let ip = normalize_ip_addr(peer.ip());
        let trusted = trusted_proxies.iter().any(|proxy| proxy == &ip);
        let Some(guard) = ConnGuard::reserve(&counts, &ip, trusted, max_conns, max_conns_per_ip) else {
            busy(&stream, &shared, behind_tls);
            continue;
        };
        let state = Arc::clone(&shared);
        let proxies = Arc::clone(&trusted_proxies);
        // Retain the socket until spawn succeeds so resource exhaustion can be
        // reported without duplicating a descriptor for each connection.
        let socket = Arc::new(stream);
        let worker = Arc::clone(&socket);
        if thread::Builder::new().spawn(move || {
            handle_connection(&worker, &state, behind_tls, trusted, &ip, &proxies, max_conns_per_ip, guard);
        }).is_err() {
            busy(&socket, &shared, behind_tls);
        }
    }
}

#[test]
fn test_server_xff_strips_ports_and_trusted_proxy_no_xff_skips_per_ip_cap() {
    let proxies = vec!["10.0.0.1".to_string()];
    assert_eq!(client_ip_from_xff("203.0.113.5:54321, 10.0.0.1:443", &proxies).as_deref(), Some("203.0.113.5"));
    assert_eq!(client_ip_from_xff("[2001:db8::1]:443, 10.0.0.1", &proxies).as_deref(), Some("2001:db8::1"));
    assert_eq!(client_ip_from_xff("", &proxies), None);

    let counts = Arc::new(Mutex::new(Connections { active: 0, per_ip: HashMap::new() }));
    let mut g1 = ConnGuard::reserve(&counts, "10.0.0.1", true, 4, 1).unwrap();
    let mut g2 = ConnGuard::reserve(&counts, "10.0.0.1", true, 4, 1).unwrap();
    // Without XFF, neither consumes the proxy's per-IP bucket
    assert!(counts.lock().unwrap().per_ip.is_empty());
    // With valid XFF, per-IP cap is enforced per client IP
    assert!(g1.bind_client_ip("203.0.113.5", 1));
    assert!(!g2.bind_client_ip("203.0.113.5", 1));
    assert!(g2.bind_client_ip("203.0.113.6", 1));
    g1.unbind_client_ip();
    assert!(g2.bind_client_ip("203.0.113.5", 1));
}
