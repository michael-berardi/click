// Physical-limit HTTP/1.1 server built in Clack.
// Every route and content-encoding (br, zstd, gzip, identity) is pre-baked at startup into
// a single contiguous HTTP wire buffer (status + security headers + ETag + body) in RAM,
// backed by Clack's OS-entropy SipHash-2-4 HashMap. Each GET request executes in ONE write().

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, Shutdown};
use std::sync::{Arc, Mutex, RwLock};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::builder;
use crate::config::{load_config, SiteConfig};
use crate::security;

const MAX_HEADER_BYTES: usize = 8192;
const HEADER_DEADLINE: Duration = Duration::from_secs(10);
const MAX_KEEPALIVE_REQS: usize = 1000;
const MAX_ACTIVE_CONNS: usize = 512;
const MAX_CONNS_PER_IP: usize = 32;

#[derive(Clone)]
pub struct PrebuiltRoute {
    pub etag: String,
    pub wire_br: Option<Vec<u8>>,
    pub wire_zst: Option<Vec<u8>>,
    pub wire_gz: Option<Vec<u8>>,
    pub wire_raw: Vec<u8>,
    pub wire_head: Vec<u8>,
    pub wire_304: Vec<u8>,
}

#[derive(Clone)]
pub struct RouteTable {
    pub routes: HashMap<String, Arc<PrebuiltRoute>>,
    pub not_found_wire: Vec<u8>,
    pub not_found_head_len: usize,
    pub bad_request_wire: Vec<u8>,
    pub method_not_allowed_wire: Vec<u8>,
    pub route_count: usize,
    pub total_ram_bytes: usize,
}

fn content_type_for(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".avif") {
        "image/avif"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".woff") {
        "font/woff"
    } else if lower.ends_with(".xml") {
        "application/xml; charset=utf-8"
    } else if lower.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else if lower.ends_with(".json") || lower.ends_with(".webmanifest") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else {
        "application/octet-stream"
    }
}

fn cache_control_for(url_path: &str) -> &'static str {
    if url_path.starts_with("/_click/") || url_path.starts_with("/_astro/fonts/") {
        "public, max-age=31536000, immutable"
    } else if url_path.ends_with(".webp") || url_path.ends_with(".avif") || url_path.ends_with(".woff2") || url_path.ends_with(".png") || url_path.ends_with(".jpg") || url_path.ends_with(".svg") {
        "public, max-age=86400"
    } else {
        "public, max-age=0, must-revalidate"
    }
}

fn bake_wire(
    status: &str,
    ctype: &str,
    encoding: &str,
    cache_ctrl: &str,
    etag: &str,
    sec_headers: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut head = String::with_capacity(512);
    head.push_str("HTTP/1.1 ");
    head.push_str(status);
    head.push_str("\r\nContent-Type: ");
    head.push_str(ctype);
    head.push_str("\r\nContent-Length: ");
    head.push_str(&format!("{}", body.len()));
    head.push_str("\r\n");
    if !encoding.is_empty() {
        head.push_str("Content-Encoding: ");
        head.push_str(encoding);
        head.push_str("\r\n");
    }
    head.push_str("Vary: Accept-Encoding\r\n");
    head.push_str("Cache-Control: ");
    head.push_str(cache_ctrl);
    head.push_str("\r\n");
    if !etag.is_empty() {
        head.push_str("ETag: ");
        head.push_str(etag);
        head.push_str("\r\n");
    }
    head.push_str(sec_headers);
    head.push_str("Connection: keep-alive\r\nServer: Click\r\n\r\n");

    let mut wire = Vec::with_capacity(head.len() + body.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body);
    wire
}

fn bake_head_only(ctype: &str, cache_ctrl: &str, etag: &str, sec_headers: &str, content_len: usize) -> Vec<u8> {
    let mut head = String::with_capacity(512);
    head.push_str("HTTP/1.1 200 OK\r\nContent-Type: ");
    head.push_str(ctype);
    head.push_str("\r\nContent-Length: ");
    head.push_str(&format!("{}", content_len));
    head.push_str("\r\nCache-Control: ");
    head.push_str(cache_ctrl);
    head.push_str("\r\nETag: ");
    head.push_str(etag);
    head.push_str("\r\n");
    head.push_str("Vary: Accept-Encoding\r\n");
    head.push_str(sec_headers);
    head.push_str("Connection: keep-alive\r\nServer: Click\r\n\r\n");
    head.into_bytes()
}

fn bake_304(etag: &str, cache_ctrl: &str, sec_headers: &str) -> Vec<u8> {
    let mut head = String::with_capacity(384);
    head.push_str("HTTP/1.1 304 Not Modified\r\nETag: ");
    head.push_str(etag);
    head.push_str("\r\nCache-Control: ");
    head.push_str(cache_ctrl);
    head.push_str("\r\n");
    head.push_str("Vary: Accept-Encoding\r\n");
    head.push_str(sec_headers);
    head.push_str("Content-Length: 0\r\nConnection: keep-alive\r\nServer: Click\r\n\r\n");
    head.into_bytes()
}

fn collect_dist_files(dir: &str, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let Ok(e) = entry else { continue; };
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') && name != ".well-known" {
            continue;
        }
        let full = format!("{}/{}", dir, name);
        if let Ok(meta) = std::fs::symlink_metadata(full.as_str()) {
            if meta.file_type().is_symlink() { continue; }
            if meta.is_dir() {
                collect_dist_files(full.as_str(), out);
            } else if meta.is_file() {
                out.push(full);
            }
        }
    }
}

/// Load all compiled assets from `dist/` and pre-bake complete HTTP/1.1 wire buffers into RAM.
pub fn load_route_table(project_dir: &str) -> Result<RouteTable, String> {
    let cfg: SiteConfig = load_config(project_dir);
    let dist_dir = format!("{}/{}", project_dir, cfg.out_dir);
    let mut files: Vec<String> = Vec::new();
    collect_dist_files(dist_dir.as_str(), &mut files);

    let sec_html = security::build_security_headers_http(&cfg, true, false);
    let sec_asset = security::build_security_headers_http(&cfg, false, false);

    let mut routes: HashMap<String, Arc<PrebuiltRoute>> = HashMap::new();
    let mut total_ram: usize = 0;

    for full in &files {
        // Skip precompressed sidecars & internal metadata files as standalone routes
        if full.ends_with(".br") || full.ends_with(".zst") || full.ends_with(".gz")
            || full.ends_with("/_headers") || full.ends_with("/click-manifest.json")
        {
            continue;
        }
        let rel = full.strip_prefix(dist_dir.as_str()).unwrap_or(full.as_str()).trim_start_matches('/');
        let Ok(raw_bytes) = std::fs::read(full.as_str()) else {
            continue;
        };
        let is_html = rel.ends_with(".html");
        let ctype = content_type_for(rel);
        let url_path = format!("/{}", rel);
        let cache_ctrl = cache_control_for(url_path.as_str());
        let sec = if is_html { sec_html.as_str() } else { sec_asset.as_str() };
        let etag = format!("W/\"{}\"", &std::crypto::sha256::hex(&raw_bytes)[..32]);

        let wire_raw = bake_wire("200 OK", ctype, "", cache_ctrl, etag.as_str(), sec, &raw_bytes);
        let wire_br = std::fs::read(format!("{}.br", full).as_str())
            .ok()
            .map(|b| bake_wire("200 OK", ctype, "br", cache_ctrl, etag.as_str(), sec, &b));
        let wire_zst = std::fs::read(format!("{}.zst", full).as_str())
            .ok()
            .map(|b| bake_wire("200 OK", ctype, "zstd", cache_ctrl, etag.as_str(), sec, &b));
        let wire_gz = std::fs::read(format!("{}.gz", full).as_str())
            .ok()
            .map(|b| bake_wire("200 OK", ctype, "gzip", cache_ctrl, etag.as_str(), sec, &b));
        let wire_head = bake_head_only(ctype, cache_ctrl, etag.as_str(), sec, raw_bytes.len());
        let wire_304 = bake_304(etag.as_str(), cache_ctrl, sec);

        total_ram += wire_raw.len()
            + wire_br.as_ref().map(|v| v.len()).unwrap_or(0)
            + wire_zst.as_ref().map(|v| v.len()).unwrap_or(0)
            + wire_gz.as_ref().map(|v| v.len()).unwrap_or(0);

        let entry = Arc::new(PrebuiltRoute {
            etag: etag,
            wire_br: wire_br,
            wire_zst: wire_zst,
            wire_gz: wire_gz,
            wire_raw: wire_raw,
            wire_head: wire_head,
            wire_304: wire_304,
        });

        // Map clean URLs (e.g. /index.html -> /, /about/index.html -> /about/ and /about)
        if rel == "index.html" {
            routes.insert("/".to_string(), Arc::clone(&entry));
            routes.insert("/index.html".to_string(), entry);
        } else if let Some(prefix) = rel.strip_suffix("/index.html") {
            let with_slash = format!("/{}/", prefix);
            let no_slash = format!("/{}", prefix);
            routes.insert(with_slash, Arc::clone(&entry));
            routes.insert(no_slash, entry);
        } else if rel != "404.html" && rel.ends_with(".html") {
            let prefix = rel.strip_suffix(".html").unwrap_or(rel);
            let no_slash = format!("/{}", prefix);
            let with_slash = format!("/{}/", prefix);
            routes.insert(no_slash, Arc::clone(&entry));
            routes.insert(with_slash, Arc::clone(&entry));
            routes.insert(url_path, entry);
        } else {
            routes.insert(url_path, entry);
        }
    }

    let not_found_body = std::fs::read(format!("{}/404.html", dist_dir).as_str())
        .unwrap_or_else(|_| b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><main id=\"main-content\"><h1>404 Not Found</h1><p><a href=\"/\">Return home</a></p></main></body></html>".to_vec());
    let not_found_wire = bake_wire("404 Not Found", "text/html; charset=utf-8", "", "no-store", "", sec_html.as_str(), &not_found_body);
    let bad_request_wire = bake_wire("400 Bad Request", "text/plain; charset=utf-8", "", "no-store", "", sec_asset.as_str(), b"400 Bad Request\n");
    let method_not_allowed_wire = format!(
        "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 23\r\n{}Connection: close\r\nServer: Click\r\n\r\n405 Method Not Allowed\n",
        sec_asset
    ).into_bytes();
    let route_count = routes.len();
    Ok(RouteTable {
        routes: routes,
        not_found_head_len: not_found_wire.len() - not_found_body.len(),
        not_found_wire: not_found_wire,
        bad_request_wire: bad_request_wire,
        method_not_allowed_wire: method_not_allowed_wire,
        route_count: route_count,
        total_ram_bytes: total_ram,
    })
}

fn find_header_end(buf: &[u8], from: usize) -> Option<usize> {
    let mut i: usize = from;
    while i + 3 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

fn accepts(header: &str, coding: &str) -> bool {
    for item in header.split(',') {
        let mut p = item.split(';');
        if !p.next().unwrap_or("").trim().eq_ignore_ascii_case(coding) { continue; }
        let q = p.next().unwrap_or("").trim().to_ascii_lowercase();
        return match q.strip_prefix("q=") {
            Some(v) => v.trim().parse::<f64>().unwrap_or(0.0) > 0.0,
            None => true,
        };
    }
    false
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed.is_empty() { return false; }
    if trimmed == "*" { return true; }
    let target = etag.strip_prefix("W/").unwrap_or(etag);
    for part in trimmed.split(',') {
        let p = part.trim();
        let clean = p.strip_prefix("W/").unwrap_or(p);
        if clean == target { return true; }
    }
    false
}

fn is_fast_clean_path(p: &str) -> bool {
    let b = p.as_bytes();
    if b.is_empty() || b.len() > 256 || b[0] != b'/' { return false; }
    let mut i: usize = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'?' || c == b'%' || c == b'\\' || c == 0 {
            return false;
        }
        if c == b'.' && i > 0 && b[i - 1] == b'/' {
            return false;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            return false;
        }
        i += 1;
    }
    true
}

fn handle_connection(mut stream: TcpStream, static_tbl: Option<Arc<RouteTable>>, dev_state: Option<Arc<RwLock<Arc<RouteTable>>>>, active: Arc<AtomicUsize>, per_ip: Arc<Mutex<HashMap<String, usize>>>, peer_ip: String) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut read_buf: Vec<u8> = vec![0u8; MAX_HEADER_BYTES];
    let mut req_count: usize = 0;
    let mut have: usize = 0;
    let mut consumed: usize = 0;

    while req_count < MAX_KEEPALIVE_REQS {
        // Keep pipelined bytes that followed the previous request
        if consumed > 0 {
            read_buf.copy_within(consumed..have, 0);
            have -= consumed;
            consumed = 0;
        }
        let started = Instant::now();
        let mut header_end = find_header_end(&read_buf[..have], 0);
        let mut slow = false;
        while header_end.is_none() && have < MAX_HEADER_BYTES {
            // One deadline for the whole request head, not one per read
            if have > 0 {
                let spent = started.elapsed();
                if spent >= HEADER_DEADLINE {
                    break;
                }
                let _ = stream.set_read_timeout(Some(HEADER_DEADLINE - spent));
                slow = true;
            }
            match stream.read(&mut read_buf[have..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let from = have.saturating_sub(3);
                    have += n;
                    header_end = find_header_end(&read_buf[..have], from);
                }
            }
        }
        if slow {
            let _ = stream.set_read_timeout(Some(HEADER_DEADLINE));
        }
        let Some(hend) = header_end else {
            break;
        };
        consumed = hend;
        req_count += 1;

        let Ok(head_str) = std::str::from_utf8(&read_buf[..hend]) else {
            let tbl = match &static_tbl { Some(t) => t.clone(), None => dev_state.as_ref().unwrap().read().unwrap().clone() };
            let _ = stream.write_all(&tbl.bad_request_wire);
            break;
        };

        let mut lines = head_str.split("\r\n");
        let Some(req_line) = lines.next() else {
            break;
        };
        let mut parts = req_line.split(' ');
        let method = parts.next().unwrap_or("");
        let raw_target = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("");

        let mut accept_enc = "";
        let mut if_none_match = "";
        let mut host_count: usize = 0;
        let mut bad = parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0");
        let mut has_body = false;
        let mut close_conn = version == "HTTP/1.0";

        for line in lines {
            if line.is_empty() {
                break;
            }
            let Some((kt, v)) = line.split_once(':') else { bad = true; break; };
            // Space before the colon, folded lines and bare CR/LF are smuggling vectors
            if kt.is_empty() || kt.contains(' ') || kt.contains('\t') || line.contains('\n') || line.contains('\r') {
                bad = true;
                break;
            }
            let val = v.trim();
            if kt.eq_ignore_ascii_case("accept-encoding") {
                accept_enc = val;
            } else if kt.eq_ignore_ascii_case("if-none-match") {
                if_none_match = val;
            } else if kt.eq_ignore_ascii_case("host") {
                host_count += 1;
            } else if kt.eq_ignore_ascii_case("connection") {
                if val.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
                    close_conn = true;
                }
            } else if kt.eq_ignore_ascii_case("content-length") {
                if val != "0" { has_body = true; }
            } else if kt.eq_ignore_ascii_case("transfer-encoding") {
                has_body = true;
            }
        }
        if host_count > 1 || (version == "HTTP/1.1" && host_count == 0) {
            bad = true;
        }

        let dev_tbl_holder: Option<Arc<RouteTable>> = match &static_tbl {
            Some(_) => None,
            None => Some(dev_state.as_ref().unwrap().read().unwrap().clone()),
        };
        let tbl: &RouteTable = match &static_tbl {
            Some(t) => t.as_ref(),
            None => dev_tbl_holder.as_ref().unwrap().as_ref(),
        };

        if bad {
            let _ = stream.write_all(&tbl.bad_request_wire);
            break;
        }
        if method != "GET" && method != "HEAD" {
            let _ = stream.write_all(&tbl.method_not_allowed_wire);
            break;
        }

        // A static server takes no request body: refuse and close, so it is never read as a request
        if has_body {
            let _ = stream.write_all(&tbl.bad_request_wire);
            break;
        }

        let fast_hit = is_fast_clean_path(raw_target);
        let owned_clean: String;
        let clean_key: &str = if fast_hit {
            raw_target
        } else {
            match security::normalize_request_path(raw_target) {
                Some(p) => { owned_clean = p; owned_clean.as_str() }
                None => {
                    let _ = stream.write_all(&tbl.bad_request_wire);
                    break;
                }
            }
        };

        // Fast-path route lookup -> ONE single write_all syscall!
        let write_res = if let Some(entry) = tbl.routes.get(clean_key) {
            if method == "HEAD" {
                stream.write_all(&entry.wire_head)
            } else if etag_matches(if_none_match, entry.etag.as_str()) {
                stream.write_all(&entry.wire_304)
            } else if accepts(accept_enc, "br") && entry.wire_br.is_some() {
                stream.write_all(entry.wire_br.as_ref().unwrap())
            } else if accepts(accept_enc, "zstd") && entry.wire_zst.is_some() {
                stream.write_all(entry.wire_zst.as_ref().unwrap())
            } else if accepts(accept_enc, "gzip") && entry.wire_gz.is_some() {
                stream.write_all(entry.wire_gz.as_ref().unwrap())
            } else {
                stream.write_all(&entry.wire_raw)
            }
        } else if method == "HEAD" {
            stream.write_all(&tbl.not_found_wire[..tbl.not_found_head_len])
        } else {
            stream.write_all(&tbl.not_found_wire)
        };

        if write_res.is_err() || close_conn {
            break;
        }
    }

    let _ = stream.shutdown(Shutdown::Both);
    active.fetch_sub(1, Ordering::Relaxed);
    if let Ok(mut m) = per_ip.lock() {
        if let Some(cnt) = m.get_mut(&peer_ip) {
            if *cnt <= 1 { m.remove(&peer_ip); } else { *cnt -= 1; }
        }
    }
}

fn dir_fingerprint(project_dir: &str) -> String {
    let cfg = crate::config::load_config_checked(project_dir).unwrap_or_else(|_| crate::config::SiteConfig::defaults());
    let mut files: Vec<String> = Vec::new();
    collect_dist_files(&format!("{}/{}", project_dir, cfg.src_dir), &mut files);
    collect_dist_files(&format!("{}/{}", project_dir, cfg.public_dir), &mut files);
    let toml_path = format!("{}/click.toml", project_dir);
    if std::fs::metadata(toml_path.as_str()).is_ok() { files.push(toml_path); }
    files.sort();
    let mut acc = String::new();
    for f in files {
        if let Ok(bytes) = std::fs::read(f.as_str()) {
            acc.push_str(f.as_str());
            acc.push(':');
            acc.push_str(&std::crypto::sha256::hex(&bytes));
            acc.push(';');
        }
    }
    std::crypto::sha256::str(acc.as_str())
}

pub fn serve(project_dir: &str, host: &str, port: u16, dev_watch: bool) -> Result<(), String> {
    let t0 = Instant::now();
    if dev_watch {
        let report = builder::build_site(project_dir, false)?;
        println!(
            "click dev: built {} pages in {} ms (0 B JS, {} B HTML brotli)",
            report.pages.len(),
            report.duration_ms,
            report.total_br_html
        );
    }

    let table = Arc::new(load_route_table(project_dir)?);
    let boot_ms = t0.elapsed().as_millis();
    println!(
        "click serve: http://{}:{}/ ({} routes pre-baked in {:.1} KiB RAM, ready in {} ms, 0 B JS)",
        host,
        port,
        table.route_count,
        (table.total_ram_bytes as f64) / 1024.0,
        boot_ms
    );

    let shared = Arc::new(RwLock::new(Arc::clone(&table)));
    let active = Arc::new(AtomicUsize::new(0));
    let per_ip: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    if dev_watch {
        let watch_state = Arc::clone(&shared);
        let watch_proj = project_dir.to_string();
        thread::spawn(move || {
            let mut last_fp = dir_fingerprint(watch_proj.as_str());
            loop {
                thread::sleep(Duration::from_millis(300));
                let cur_fp = dir_fingerprint(watch_proj.as_str());
                if cur_fp != last_fp {
                    last_fp = cur_fp;
                    match builder::build_site(watch_proj.as_str(), false) {
                        Ok(rep) => {
                            if let Ok(new_tbl) = load_route_table(watch_proj.as_str()) {
                                let mut w = watch_state.write().unwrap();
                                *w = Arc::new(new_tbl);
                                println!(
                                    "click dev: rebuilt {} pages in {} ms (0 B JS)",
                                    rep.pages.len(),
                                    rep.duration_ms
                                );
                            }
                        }
                        Err(e) => eprintln!("click dev rebuild error: {}", e),
                    }
                }
            }
        });
    }

    let addr = format!("{}:{}", host, port);
    let listener = TcpListener::bind(addr.as_str())
        .map_err(|e| format!("cannot bind {}: {}", addr, e))?;

    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                let peer_ip = peer.ip().to_string();
                let prev = active.fetch_add(1, Ordering::Relaxed);
                if prev >= MAX_ACTIVE_CONNS {
                    active.fetch_sub(1, Ordering::Relaxed);
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let ip_allowed = {
                    let mut m = per_ip.lock().unwrap();
                    let c = m.get(&peer_ip).copied().unwrap_or(0);
                    if c >= MAX_CONNS_PER_IP {
                        false
                    } else {
                        m.insert(peer_ip.clone(), c + 1);
                        true
                    }
                };
                if !ip_allowed {
                    active.fetch_sub(1, Ordering::Relaxed);
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let act = Arc::clone(&active);
                let ip_map = Arc::clone(&per_ip);
                if dev_watch {
                    let st = Arc::clone(&shared);
                    thread::spawn(move || {
                        handle_connection(stream, None, Some(st), act, ip_map, peer_ip);
                    });
                } else {
                    let st = Arc::clone(&table);
                    thread::spawn(move || {
                        handle_connection(stream, Some(st), None, act, ip_map, peer_ip);
                    });
                }
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}
