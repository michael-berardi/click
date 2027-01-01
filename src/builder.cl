// Click site compiler: atomic staging builds, strict project-root symlink confinement (RT-06),
// dynamic work-stealing parallel page & asset compilation (A5), pre-parsed CSS AST memoization (A3),
// public HTML/SVG/XHT/SVGZ/XSL/_headers/_redirects security auditing (RT-08), route collision detection,
// HTTP 103 Early Hints & CWV head preload hoisting (B1, B3, B4), deploy-target profiles
// (local/Cloudflare/AWS), and Brotli-11/Zstd-19/Gzip-9 precompression.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use crate::config::{is_preloadable_font, is_safe_path_segment, load_config_checked, strip_bom, SiteConfig};
use crate::compress;
use crate::css_purge;
use crate::minify;
use crate::security;
use crate::primitives;
use crate::wasm::{self, BuiltWasm};
use crate::template::{parse_click_doc, parse_markdown_doc, render_template, seal, unseal, ParsedDoc, RenderContext};

#[derive(Clone)]
pub struct BuiltPage {
    pub route: String,
    pub out_path: String,
    pub title: String,
    pub description: String,
    pub raw_bytes: usize,
    pub br_bytes: usize,
    pub zst_bytes: usize,
    pub gz_bytes: usize,
    pub br_ok: bool,
    pub zst_ok: bool,
    pub gz_ok: bool,
    /// Compressed HTML size checked against `iw10_budget_bytes`, also without sidecars. None when not measured.
    pub transfer: Option<compress::TransferSize>,
    pub css_bytes: usize,
    /// Uncompressed JavaScript and WebAssembly that the page loads, following literal imports. None when it
    /// loads something that only a browser can resolve.
    pub js_bytes: Option<usize>,
    pub wasm_bytes: Option<usize>,
    pub etag: String,
    pub alternates: Vec<(String, String)>,
    pub lastmod: String,
    /// A robots meta tag keeps this page out of search, so the sitemap leaves it out too.
    pub noindex: bool,
}

#[derive(Clone)]
pub struct BuildReport {
    pub pages: Vec<BuiltPage>,
    pub assets_copied: usize,
    pub duration_ms: u64,
    pub findings: Vec<security::AuditFinding>,
    pub total_raw_html: usize,
    pub total_br_html: usize,
    pub total_js_bytes: usize,
    pub script_mode: &'static str,
}

/// A mode, not a claim about the scripts loaded by any given page.
pub fn script_mode(cfg: &SiteConfig) -> &'static str {
    if cfg.wasm { "WASM/module opt-in" }
    else if cfg.allow_unsafe_scripts { "JavaScript enabled" }
    else if cfg.turnstile || !cfg.csp_extra_script.is_empty() { "external scripts enabled" }
    else if !cfg.wasm_modules.is_empty() { "Click WASM modules" }
    else if cfg.own_scripts { "Click scripts only" }
    else { "Zero-JS" }
}

impl BuildReport {
    pub fn script_summary(&self) -> String {
        format!("{}; public JS assets: {} B", self.script_mode, self.total_js_bytes)
    }
}

#[derive(Clone)]
pub struct BuildOptions {
    pub fail_on_audit_error: bool,
    pub fail_on_warning: bool,
    pub publish_output: bool,
    pub fast_compress: bool,
    pub deploy_target_override: String,
}

impl BuildOptions {
    pub fn defaults() -> BuildOptions {
        BuildOptions {
            fail_on_audit_error: true,
            fail_on_warning: false,
            publish_output: true,
            fast_compress: false,
            deploy_target_override: String::new(),
        }
    }
}

// ============================================================================
// Zero-allocation ASCII helpers (A8)
// ============================================================================

#[inline]
fn starts_with_ci(bytes: &[u8], pos: usize, lit: &[u8]) -> bool {
    if pos + lit.len() > bytes.len() {
        return false;
    }
    bytes[pos..pos + lit.len()].eq_ignore_ascii_case(lit)
}

#[inline]
fn ends_with_ci(s: &str, lit: &[u8]) -> bool {
    let b = s.as_bytes();
    b.len() >= lit.len() && b[b.len() - lit.len()..].eq_ignore_ascii_case(lit)
}

/// Zero-allocation ASCII case-insensitive substring search (`needle` must be lowercase ASCII).
fn find_ascii_ci(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(start.min(haystack.len()));
    }
    if start + needle.len() > haystack.len() {
        return None;
    }
    let first_lo = needle[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let last = haystack.len() - needle.len();
    let mut i = start;
    while i <= last {
        let b = haystack[i];
        if (b == first_lo || b == first_hi) && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn has_bad_header_ctl(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' {
            if i + 1 >= bytes.len() || bytes[i + 1] != b'\n' {
                return true;
            }
        } else if (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f {
            return true;
        }
        i += 1;
    }
    false
}

fn has_crlf_or_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

// ============================================================================
// Strict Project-Root Symlink Confinement (RT-06)
// ============================================================================

fn check_no_symlink_path(path: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(format!("refused symlink path: {}", path));
            }
            Ok(())
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(format!("stat {}: {}", path, e))
            }
        }
    }
}

/// Strictly confine `path` inside canonicalized `root`, rejecting symlinks on existing paths
/// and intermediate ancestors as well as `..` traversals (RT-06).
pub fn ensure_inside_root(root: &str, path: &str) -> Result<(), String> {
    check_no_symlink_path(root)?;
    let canon_root = std::fs::canonicalize(root)
        .map_err(|e| format!("canonicalize project root {}: {}", root, e))?;
    let target = Path::new(path);
    // Reject `..` traversal only within the relative suffix inside `root` so `click build ../site` works.
    let suffix_to_check = target
        .strip_prefix(Path::new(root))
        .or_else(|_| target.strip_prefix(&canon_root))
        .unwrap_or(target);
    for comp in suffix_to_check.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("refused parent traversal outside root: {}", path));
        }
    }
    match std::fs::symlink_metadata(target) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(format!("refused symlink path: {}", path));
            }
            let canon = std::fs::canonicalize(target)
                .map_err(|e| format!("canonicalize {}: {}", path, e))?;
            if !canon.starts_with(&canon_root) {
                return Err(format!("refused path escaping project root: {}", path));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Walk up to deepest existing ancestor and verify it is non-symlink and inside canon_root
            let mut anc = target;
            while let Some(p) = anc.parent() {
                let probe = if p.as_os_str().is_empty() { Path::new(".") } else { p };
                match std::fs::symlink_metadata(probe) {
                    Ok(m) => {
                        if m.file_type().is_symlink() {
                            return Err(format!("refused symlink ancestor '{}' for '{}'", probe.display(), path));
                        }
                        let canon = std::fs::canonicalize(probe)
                            .map_err(|e| format!("canonicalize {}: {}", probe.display(), e))?;
                        if !canon.starts_with(&canon_root) {
                            return Err(format!("refused path escaping project root: {}", path));
                        }
                        return Ok(());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        if p.as_os_str().is_empty() {
                            break;
                        }
                        anc = p;
                    }
                    Err(err) => {
                        return Err(format!("stat {}: {}", probe.display(), err));
                    }
                }
            }
            Err(format!("refused path escaping project root: {}", path))
        }
        Err(e) => Err(format!("stat {}: {}", path, e)),
    }
}

pub fn check_rel_ancestors_no_symlink(base: &str, rel: &str) -> Result<(), String> {
    check_no_symlink_path(base)?;
    let mut cur = base.trim_end_matches('/').to_string();
    for seg in rel.split('/') {
        if seg.is_empty() { continue; }
        if !is_safe_path_segment(seg) {
            return Err(format!("unsafe or non-portable path segment '{}' in '{}'", seg, rel));
        }
        cur = format!("{}/{}", cur, seg);
        check_no_symlink_path(cur.as_str())?;
    }
    ensure_inside_root(base, cur.as_str())?;
    Ok(())
}

pub fn collect_files_no_symlinks(dir: &str, required: bool, out: &mut Vec<String>) -> Result<(), String> {
    check_no_symlink_path(dir)?;
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            if !required && e.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(format!("read directory {}: {}", dir, e));
        }
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let e = entry.map_err(|e| format!("read entry in {}: {}", dir, e))?;
        names.push(e.file_name().to_string_lossy().to_string());
    }
    names.sort();
    for name in names {
        if name.starts_with('.') && name != ".well-known" {
            continue;
        }
        let full = format!("{}/{}", dir, name);
        let meta = std::fs::symlink_metadata(full.as_str())
            .map_err(|e| format!("stat {}: {}", full, e))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink in project tree: {}", full));
        }
        if meta.is_dir() {
            collect_files_no_symlinks(full.as_str(), true, out)?;
        } else if meta.is_file() {
            out.push(full);
        }
    }
    Ok(())
}

fn load_click_dir(dir: &str) -> Result<HashMap<String, ParsedDoc>, String> {
    let mut map: HashMap<String, ParsedDoc> = HashMap::new();
    let mut origins: HashMap<String, String> = HashMap::new();
    let mut files: Vec<String> = Vec::new();
    collect_files_no_symlinks(dir, false, &mut files)?;
    for f in files {
        if !f.ends_with(".click") {
            continue;
        }
        let src = std::fs::read_to_string(f.as_str())
            .map_err(|e| format!("read {}: {}", f, e))?;
        let stem = f.rsplit('/').next().unwrap_or("")
            .strip_suffix(".click").unwrap_or("").to_string();
        if !stem.is_empty() {
            if let Some(prev) = origins.get(&stem) {
                return Err(format!("duplicate template '{}' found in both {} and {}", stem, prev, f));
            }
            origins.insert(stem.clone(), f.clone());
            map.insert(stem, parse_click_doc(src.as_str()));
        }
    }
    Ok(map)
}

fn page_file_to_route(pages_dir: &str, file_path: &str, trailing_slash: &str) -> String {
    let rel = file_path.strip_prefix(pages_dir).unwrap_or(file_path)
        .trim_start_matches('/');
    let no_ext = rel
        .strip_suffix(".click")
        .or_else(|| rel.strip_suffix(".md"))
        .unwrap_or(rel);
    let never = trailing_slash == "never";
    if no_ext == "index" {
        "/".to_string()
    } else if let Some(prefix) = no_ext.strip_suffix("/index") {
        if never { format!("/{}", prefix) } else { format!("/{}/", prefix) }
    } else if no_ext == "404" || no_ext.ends_with("/404") {
        // Static hosts look for the nearest `<dir>/404.html`, whatever the trailing-slash style
        format!("/{}.html", no_ext)
    } else {
        if never { format!("/{}", no_ext) } else { format!("/{}/", no_ext) }
    }
}

/// Root or nested (`/es/404.html`) not-found page.
fn is_not_found_route(route: &str) -> bool {
    route.ends_with("/404.html")
}

/// Match `url` against `site_url` with a strict origin boundary (`/` or end-of-string, RT-17).
/// Prevents `https://example.com.evil.com` or `https://example.com:8443` from matching `https://example.com`.
fn same_origin_path<'a>(url: &'a str, site_url: &str) -> Option<&'a str> {
    let origin = site_url.trim_end_matches('/');
    if origin.is_empty() || url.len() < origin.len() {
        return None;
    }
    if !url.as_bytes()[..origin.len()].eq_ignore_ascii_case(origin.as_bytes()) {
        return None;
    }
    let rest = &url[origin.len()..];
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

/// Compare local alternate URLs with the same routes omitted from <loc>. Never
/// suppress another site's language variant just because its path matches.
fn excluded_alternate(href: &str, cfg: &SiteConfig, excluded: &HashSet<&str>) -> bool {
    let url = href.split(['?', '#']).next().unwrap_or("");
    let path = if url.starts_with('/') && !url.starts_with("//") {
        url
    } else if let Some(p) = same_origin_path(url, cfg.site_url.as_str()) {
        p
    } else {
        return false;
    };
    if !path.is_empty() && !path.starts_with('/') { return false; }
    let Some(route) = path.strip_prefix(&cfg.base_path) else { return false; };
    if !route.is_empty() && !route.starts_with('/') { return false; }
    let key = route.trim_end_matches('/');
    is_not_found_route(key) || key.ends_with("/404") || excluded.contains(key)
}

fn is_valid_alternate(lang: &str, href: &str) -> bool {
    if lang.is_empty() || lang.len() > 35 || !lang.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return false;
    }
    if href.is_empty() || href.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    if !security::is_safe_url(href) {
        return false;
    }
    let root_rel = href.starts_with('/') && !href.starts_with("//");
    let http_abs = starts_with_ci(href.as_bytes(), 0, b"https://")
        || starts_with_ci(href.as_bytes(), 0, b"http://");
    root_rel || http_abs
}

fn route_to_out_file(out_dir: &str, route: &str, trailing_slash: &str) -> String {
    if route == "/" {
        format!("{}/index.html", out_dir)
    } else if is_not_found_route(route) {
        format!("{}{}", out_dir, route)
    } else if trailing_slash == "never" {
        let clean = route.trim_matches('/');
        format!("{}/{}.html", out_dir, clean)
    } else {
        let clean = route.trim_matches('/');
        format!("{}/{}/index.html", out_dir, clean)
    }
}

fn find_tag_end_quoted(html: &str, start: usize) -> Option<usize> {
    let b = html.as_bytes();
    let mut i = start;
    let mut q: u8 = 0;
    while i < b.len() {
        let c = b[i];
        if q != 0 {
            if c == q { q = 0; }
        } else if c == b'"' || c == b'\'' {
            q = c;
        } else if c == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Skip HTML comment or rawtext element starting at `pos` (where `bytes[pos] == b'<'`).
/// Returns `Some(next_pos)` if a comment or rawtext block was skipped, `None` otherwise (RT-18).
fn skip_comment_or_rawtext(html: &str, pos: usize) -> Option<usize> {
    let b = html.as_bytes();
    let n = b.len();
    if pos + 3 < n && b[pos + 1] == b'!' && b[pos + 2] == b'-' && b[pos + 3] == b'-' {
        if let Some(close) = html[pos + 4..].find("-->") {
            return Some(pos + 4 + close + 3);
        }
        return Some(n);
    }
    for (open, close) in [
        (b"<script" as &[u8], b"</script" as &[u8]),
        (b"<style", b"</style"),
        (b"<textarea", b"</textarea"),
        (b"<title", b"</title"),
        (b"<noscript", b"</noscript"),
    ] {
        if starts_with_ci(b, pos, open) {
            let after = pos + open.len();
            if after < n && matches!(b[after], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
                let open_end = find_tag_end_quoted(html, pos).map(|g| g + 1).unwrap_or(n);
                if let Some(cpos) = find_ascii_ci(b, open_end, close) {
                    let close_end = find_tag_end_quoted(html, cpos).map(|g| g + 1).unwrap_or(n);
                    return Some(close_end);
                }
                return Some(n);
            }
        }
    }
    None
}

/// Case-insensitive `</head>` finder that ignores HTML comments and rawtext tags (RT-18).
fn find_head_close(html: &str) -> Option<usize> {
    let b = html.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        let Some(rel) = html[i..].find('<') else { return None; };
        let pos = i + rel;
        if starts_with_ci(b, pos, b"</head") {
            let mut j = pos + 6;
            while j < n && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j < n && b[j] == b'>' {
                return Some(pos);
            }
        }
        if let Some(next) = skip_comment_or_rawtext(html, pos) {
            i = next;
            continue;
        }
        i = pos + 1;
    }
    None
}

/// Byte offset immediately after `<meta charset...>` / `<meta name="viewport"...>` at the top of `<head>`,
/// so `<link rel="preload">` tags are discovered by the browser preload scanner before stylesheets/scripts (B3).
fn head_preload_position(html: &str) -> Option<usize> {
    let head_close = find_head_close(html)?;
    let b = html.as_bytes();
    let mut i = 0usize;
    let mut head_body_start: Option<usize> = None;
    while i < head_close {
        let Some(rel) = html[i..head_close].find('<') else { break; };
        let pos = i + rel;
        if pos + 3 < head_close && b[pos + 1] == b'!' && b[pos + 2] == b'-' && b[pos + 3] == b'-' {
            if let Some(c) = html[pos + 4..head_close].find("-->") {
                i = pos + 4 + c + 3;
                continue;
            }
            break;
        }
        if starts_with_ci(b, pos, b"<head") {
            let after = pos + 5;
            if after < head_close && matches!(b[after], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
                if let Some(gt) = find_tag_end_quoted(html, pos) {
                    if gt < head_close {
                        head_body_start = Some(gt + 1);
                    }
                }
                break;
            }
        }
        i = pos + 1;
    }
    let Some(mut cur) = head_body_start else {
        return Some(head_close);
    };
    // Advance past leading whitespace, comments, and early <meta charset / viewport> tags
    let mut insert_at = cur;
    while cur < head_close {
        while cur < head_close && matches!(b[cur], b' ' | b'\t' | b'\n' | b'\r') {
            cur += 1;
        }
        if cur >= head_close { break; }
        if cur + 3 < head_close && b[cur] == b'<' && b[cur + 1] == b'!' && b[cur + 2] == b'-' && b[cur + 3] == b'-' {
            if let Some(c) = html[cur + 4..head_close].find("-->") {
                cur = cur + 4 + c + 3;
                continue;
            }
            break;
        }
        if starts_with_ci(b, cur, b"<meta") {
            let after = cur + 5;
            if after < head_close && matches!(b[after], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
                if let Some(gt) = find_tag_end_quoted(html, cur) {
                    if gt < head_close {
                        let tag = &html[cur..=gt];
                        let is_early_meta = tag_has_exact_attr(tag, "charset")
                            || find_ascii_ci(tag.as_bytes(), 0, b"viewport").is_some();
                        if is_early_meta {
                            cur = gt + 1;
                            insert_at = cur;
                            continue;
                        }
                    }
                }
            }
        }
        break;
    }
    Some(insert_at)
}

fn tag_has_exact_attr(tag: &str, attr_name: &str) -> bool {
    let b = tag.as_bytes();
    let n = b.len();
    let mut i = 1usize;
    while i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
        i += 1;
    }
    while i < n {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'/') { i += 1; }
        if i >= n || b[i] == b'>' { break; }
        let ks = i;
        while i < n && !matches!(b[i], b'=' | b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') { i += 1; }
        let ke = i;
        if tag[ks..ke].eq_ignore_ascii_case(attr_name) {
            return true;
        }
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
        if i < n && b[i] == b'=' {
            i += 1;
            while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
            if i < n && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                while i < n && b[i] != q { i += 1; }
                if i < n { i += 1; }
            } else {
                while i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>') { i += 1; }
            }
        }
    }
    false
}

fn strip_exact_disabled_attr(tag: &str) -> String {
    let b = tag.as_bytes();
    let n = b.len();
    let mut i = 1usize;
    while i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
        i += 1;
    }
    let mut out = String::with_capacity(n);
    out.push_str(&tag[..i]);
    while i < n {
        let ws_s = i;
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
        if i >= n || b[i] == b'>' || b[i] == b'/' {
            out.push_str(&tag[ws_s..]);
            break;
        }
        let ks = i;
        while i < n && !matches!(b[i], b'=' | b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') { i += 1; }
        let ke = i;
        let is_disabled = tag[ks..ke].eq_ignore_ascii_case("disabled");
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
        if i < n && b[i] == b'=' {
            i += 1;
            while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
            if i < n && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                while i < n && b[i] != q { i += 1; }
                if i < n { i += 1; }
            } else {
                while i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>') { i += 1; }
            }
        }
        if !is_disabled {
            out.push_str(&tag[ws_s..i]);
        }
    }
    out
}

fn enable_submit_and_names_in_form(form_body: &str) -> String {
    let mut out = String::with_capacity(form_body.len() + 64);
    let b = form_body.as_bytes();
    let mut pos: usize = 0;
    while pos < form_body.len() {
        let Some(rel) = form_body[pos..].find('<') else {
            out.push_str(&form_body[pos..]);
            break;
        };
        let s = pos + rel;
        out.push_str(&form_body[pos..s]);
        // Skip HTML comments without rewriting inside them (RT-18)
        if s + 3 < b.len() && b[s + 1] == b'!' && b[s + 2] == b'-' && b[s + 3] == b'-' {
            if let Some(close) = form_body[s + 4..].find("-->") {
                let end = s + 4 + close + 3;
                out.push_str(&form_body[s..end]);
                pos = end;
                continue;
            }
            out.push_str(&form_body[s..]);
            break;
        }
        let Some(gt) = find_tag_end_quoted(form_body, s) else {
            out.push_str(&form_body[s..]);
            break;
        };
        let tag = &form_body[s..gt + 1];
        let tb = tag.as_bytes();
        if starts_with_ci(tb, 0, b"<button")
            && (find_ascii_ci(tb, 0, b"type=\"submit\"").is_some()
                || find_ascii_ci(tb, 0, b"type='submit'").is_some()
                || find_ascii_ci(tb, 0, b"type=submit").is_some())
            && !tag_has_exact_attr(tag, "data-click-keep-disabled")
        {
            out.push_str(strip_exact_disabled_attr(tag).as_str());
        } else if (starts_with_ci(tb, 0, b"<input")
            || starts_with_ci(tb, 0, b"<textarea")
            || starts_with_ci(tb, 0, b"<select"))
            && !tag_has_exact_attr(tag, "name") && tag_has_exact_attr(tag, "id")
        {
            if let Some(ip) = find_ascii_ci(tb, 0, b" id=\"") {
                let vs = ip + 5;
                if let Some(ve) = tag[vs..].find('"') {
                    let id_v = &tag[vs..vs + ve];
                    if !id_v.is_empty() && !id_v.contains('"') {
                        let self_close = tag.ends_with("/>");
                        let cut = if self_close { tag.len() - 2 } else { tag.len() - 1 };
                        out.push_str(&tag[..cut]);
                        out.push_str(&format!(" name=\"{}\"", id_v));
                        out.push_str(if self_close { "/>" } else { ">" });
                        pos = gt + 1;
                        continue;
                    }
                }
            }
            out.push_str(tag);
        } else {
            out.push_str(tag);
        }
        pos = gt + 1;
    }
    out
}

/// Find the next `<form` or `</form>` outside HTML comments and rawtext tags (RT-18, A8).
fn find_form_tag_skip_inert(html: &str, start: usize, needle: &[u8]) -> Option<usize> {
    let b = html.as_bytes();
    let n = b.len();
    let mut i = start;
    while i < n {
        let Some(rel) = html[i..].find('<') else { return None; };
        let pos = i + rel;
        if starts_with_ci(b, pos, needle) {
            let after = pos + needle.len();
            if after >= n || matches!(b[after], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
                return Some(pos);
            }
        }
        if let Some(next) = skip_comment_or_rawtext(html, pos) {
            i = next;
            continue;
        }
        i = pos + 1;
    }
    None
}

fn apply_configured_forms(html: &str, route: &str, cfg: &SiteConfig) -> String {
    let action_opt = cfg.forms.get(route)
        .or_else(|| cfg.forms.get(route.trim_end_matches('/')))
        .or_else(|| cfg.forms.get("default"));
    let Some(action) = action_opt else {
        return html.to_string();
    };
    if action.is_empty() {
        return html.to_string();
    }
    let safe_action = security::escape_html(action.as_str());
    let mut out = String::with_capacity(html.len() + 128);
    let mut pos: usize = 0;
    while pos < html.len() {
        let Some(s) = find_form_tag_skip_inert(html, pos, b"<form") else {
            out.push_str(&html[pos..]);
            break;
        };
        let Some(gt) = find_tag_end_quoted(html, s) else {
            out.push_str(&html[pos..]);
            break;
        };
        let open_tag = &html[s..gt + 1];
        let body_s = gt + 1;
        let close_abs = find_form_tag_skip_inert(html, body_s, b"</form");
        let (form_body, close_tag_slice, next_pos) = match close_abs {
            Some(cpos) => {
                let cend = find_tag_end_quoted(html, cpos).map(|g| g + 1).unwrap_or(html.len());
                (&html[body_s..cpos], &html[cpos..cend], cend)
            }
            None => (&html[body_s..], "", html.len()),
        };

        out.push_str(&html[pos..s]);
        if !tag_has_exact_attr(open_tag, "action") && !tag_has_exact_attr(open_tag, "data-click-no-form-rewrite") {
            let mut patched = open_tag[..open_tag.len() - 1].to_string();
            patched.push_str(&format!(" action=\"{}\"", safe_action));
            if !tag_has_exact_attr(open_tag, "method") {
                patched.push_str(" method=\"post\"");
            }
            let fb = form_body.as_bytes();
            let has_file = find_ascii_ci(fb, 0, b"type=\"file\"").is_some()
                || find_ascii_ci(fb, 0, b"type='file'").is_some()
                || find_ascii_ci(fb, 0, b"type=file ").is_some()
                || find_ascii_ci(fb, 0, b"type=file>").is_some()
                || find_ascii_ci(fb, 0, b"type=file/").is_some();
            if has_file && !tag_has_exact_attr(open_tag, "enctype") {
                patched.push_str(" enctype=\"multipart/form-data\"");
            }
            patched.push('>');
            out.push_str(patched.as_str());
            out.push_str(enable_submit_and_names_in_form(form_body).as_str());
        } else {
            out.push_str(open_tag);
            out.push_str(form_body);
        }
        out.push_str(close_tag_slice);
        pos = next_pos;
    }
    out
}

fn ensure_parent(path: &str) -> Result<(), String> {
    if let Some((dir, _)) = path.rsplit_once('/') {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {}", dir, e))?;
    }
    Ok(())
}

fn is_compressible_asset(path: &str) -> bool {
    compress::is_compressible_asset(path)
}

fn mime_for_aws(path: &str) -> &'static str {
    if ends_with_ci(path, b".html") || ends_with_ci(path, b".htm") { "text/html; charset=utf-8" }
    else if ends_with_ci(path, b".css") { "text/css; charset=utf-8" }
    else if ends_with_ci(path, b".svg") { "image/svg+xml" }
    else if ends_with_ci(path, b".webp") { "image/webp" }
    else if ends_with_ci(path, b".avif") { "image/avif" }
    else if ends_with_ci(path, b".png") { "image/png" }
    else if ends_with_ci(path, b".jpg") || ends_with_ci(path, b".jpeg") { "image/jpeg" }
    else if ends_with_ci(path, b".gif") { "image/gif" }
    else if ends_with_ci(path, b".ico") { "image/x-icon" }
    else if ends_with_ci(path, b".woff2") { "font/woff2" }
    else if ends_with_ci(path, b".woff") { "font/woff" }
    else if ends_with_ci(path, b".ttf") { "font/ttf" }
    else if ends_with_ci(path, b".otf") { "font/otf" }
    else if ends_with_ci(path, b".mp4") { "video/mp4" }
    else if ends_with_ci(path, b".webm") { "video/webm" }
    else if ends_with_ci(path, b".mp3") { "audio/mpeg" }
    else if ends_with_ci(path, b".xml") { "application/xml; charset=utf-8" }
    else if ends_with_ci(path, b".json") || ends_with_ci(path, b".webmanifest") { "application/json; charset=utf-8" }
    else if ends_with_ci(path, b".txt") { "text/plain; charset=utf-8" }
    else if ends_with_ci(path, b".pdf") { "application/pdf" }
    else if ends_with_ci(path, b".js") || ends_with_ci(path, b".mjs") { "application/javascript; charset=utf-8" }
    else if ends_with_ci(path, b".wasm") { "application/wasm" }
    else { "application/octet-stream" }
}

/// Audit `public/_redirects` against control-char injection, unsafe URL schemes,
/// external open redirects, and `200` proxy rewrites (RT-08).
fn audit_redirects_file(rel: &str, text: &str, cfg: &SiteConfig) -> Vec<security::AuditFinding> {
    let mut out = Vec::new();
    if rel != "_redirects" {
        out.push(security::AuditFinding {
            severity: "error".to_string(),
            rule: "redirects-case".to_string(),
            message: format!("public/{}: use lowercase '_redirects' (case-insensitive filesystems treat this as _redirects)", rel),
        });
    }
    if has_bad_header_ctl(text) {
        out.push(security::AuditFinding {
            severity: "error".to_string(),
            rule: "redirects-control-chars".to_string(),
            message: format!("public/{}: contains bare CR or control characters", rel),
        });
    }
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            out.push(security::AuditFinding {
                severity: "warn".to_string(),
                rule: "redirects-syntax".to_string(),
                message: format!("public/{}:{}: malformed redirect rule '{}'", rel, idx + 1, line),
            });
            continue;
        }
        let target = parts[1];
        if starts_with_ci(target.as_bytes(), 0, b"javascript:")
            || starts_with_ci(target.as_bytes(), 0, b"data:")
            || starts_with_ci(target.as_bytes(), 0, b"vbscript:")
            || has_crlf_or_ctl(target)
        {
            out.push(security::AuditFinding {
                severity: "error".to_string(),
                rule: "redirects-unsafe-target".to_string(),
                message: format!("public/{}:{}: unsafe redirect target '{}'", rel, idx + 1, target),
            });
        } else if starts_with_ci(target.as_bytes(), 0, b"http://")
            || starts_with_ci(target.as_bytes(), 0, b"https://")
            || target.starts_with("//")
        {
            if same_origin_path(target, cfg.site_url.as_str()).is_none() {
                out.push(security::AuditFinding {
                    severity: "warn".to_string(),
                    rule: "redirects-external".to_string(),
                    message: format!("public/{}:{}: external redirect target '{}'", rel, idx + 1, target),
                });
            }
        }
        if parts.len() >= 3 {
            let st = parts[2].trim_end_matches('!');
            if st == "200" {
                out.push(security::AuditFinding {
                    severity: "warn".to_string(),
                    rule: "redirects-proxy".to_string(),
                    message: format!("public/{}:{}: 200 proxy rewrite to '{}'", rel, idx + 1, target),
                });
            }
        }
    }
    out
}

fn check_xml_stylesheet_pi(route: &str, text: &str, findings: &mut Vec<security::AuditFinding>) {
    if find_ascii_ci(text.as_bytes(), 0, b"<?xml-stylesheet").is_some() {
        let already = findings.iter().any(|f| {
            f.severity == "error" && (f.message.contains("xml-stylesheet") || f.rule.contains("xslt"))
        });
        if !already {
            findings.push(security::AuditFinding {
                severity: "error".to_string(),
                rule: "xml-stylesheet".to_string(),
                message: format!("{}: <?xml-stylesheet?> processing instruction is forbidden (XSLT script execution risk)", route),
            });
        }
    }
}

struct AssetJobResult {
    idx: usize,
    counted: bool,
    js_bytes: usize,
    custom_headers: Option<String>,
    findings: Vec<security::AuditFinding>,
    share_refs: Vec<String>,
}

fn process_single_public_asset(
    idx: usize,
    src: &str,
    public_dir: &str,
    out_dir: &str,
    cfg: &SiteConfig,
    emit_sidecars: bool,
    use_br: bool,
    use_zst: bool,
    use_gz: bool,
    fast_compress: bool,
    cache_dir: &str,
) -> Result<AssetJobResult, String> {
    let rel = src.strip_prefix(public_dir).unwrap_or(src).trim_start_matches('/');
    for seg in rel.split('/') {
        if !is_safe_path_segment(seg) {
            return Err(format!("public/{}: unsafe or non-portable filename segment '{}'", rel, seg));
        }
    }
    let mut findings: Vec<security::AuditFinding> = Vec::new();
    let mut share_refs: Vec<String> = Vec::new();
    let mut js_bytes: usize = 0;
    let mut custom_headers: Option<String> = None;

    // Case-insensitive `_headers` handling (RT-08)
    if rel.eq_ignore_ascii_case("_headers") {
        if rel != "_headers" {
            findings.push(security::AuditFinding {
                severity: "error".to_string(),
                rule: "headers-case".to_string(),
                message: format!("public/{}: use lowercase '_headers' (case-insensitive filesystems treat this as _headers)", rel),
            });
        }
        let bytes = std::fs::read(src).map_err(|e| format!("read {}: {}", src, e))?;
        match String::from_utf8(bytes) {
            Ok(text) => {
                if has_bad_header_ctl(text.as_str()) {
                    findings.push(security::AuditFinding {
                        severity: "error".to_string(),
                        rule: "headers-control-chars".to_string(),
                        message: format!("public/{}: contains bare CR or control characters", rel),
                    });
                } else {
                    custom_headers = Some(strip_bom(text.as_str()).to_string());
                }
            }
            Err(_) => {
                findings.push(security::AuditFinding {
                    severity: "error".to_string(),
                    rule: "utf8-markup".to_string(),
                    message: format!("public/{}: _headers is not valid UTF-8", rel),
                });
            }
        }
        if cfg.generate_cf_headers {
            return Ok(AssetJobResult {
                idx,
                counted: false,
                js_bytes: 0,
                custom_headers,
                findings,
                share_refs,
            });
        }
    }

    let dst = format!("{}/{}", out_dir, rel);
    ensure_parent(dst.as_str())?;
    let mut in_mem_bytes: Option<Vec<u8>> = None;

    if rel.eq_ignore_ascii_case("_redirects") {
        let bytes = std::fs::read(src).map_err(|e| format!("read {}: {}", src, e))?;
        match std::str::from_utf8(&bytes) {
            Ok(text) => {
                findings.append(&mut audit_redirects_file(rel, strip_bom(text), cfg));
            }
            Err(_) => {
                findings.push(security::AuditFinding {
                    severity: "error".to_string(),
                    rule: "utf8-markup".to_string(),
                    message: format!("public/{}: _redirects is not valid UTF-8", rel),
                });
            }
        }
        std::fs::write(dst.as_str(), &bytes).map_err(|e| format!("write {}: {}", dst, e))?;
        in_mem_bytes = Some(bytes);
    } else if ends_with_ci(rel, b".js") || ends_with_ci(rel, b".mjs") {
        let bytes = std::fs::read(src).map_err(|e| format!("read {}: {}", src, e))?;
        js_bytes += bytes.len();
        let allowed = if cfg.wasm { security::allows_wasm_script(cfg, &format!("/{}", rel)) } else { cfg.allow_unsafe_scripts };
        if !allowed {
            findings.push(security::AuditFinding {
                severity: "error".to_string(),
                rule: "zero-js".to_string(),
                message: if cfg.wasm { format!("/{}: JavaScript file not allowed by security.wasm_scripts", rel) }
                    else { format!("/{}: JavaScript file forbidden in Zero-JS mode", rel) },
            });
        }
        std::fs::write(dst.as_str(), &bytes).map_err(|e| format!("write {}: {}", dst, e))?;
        in_mem_bytes = Some(bytes);
    } else if ends_with_ci(rel, b".svgz") {
        let bytes = std::fs::read(src).map_err(|e| format!("read {}: {}", src, e))?;
        match compress::decompress_gzip_checked(&bytes, 16 * 1024 * 1024) {
            Some(decompressed) => match String::from_utf8(decompressed) {
                Ok(text) => {
                    let route_svg = format!("/{}.svg", rel);
                    let mut af = security::audit_markup_asset(route_svg.as_str(), text.as_str(), cfg);
                    for f in &mut af {
                        f.message = f.message.replace(route_svg.as_str(), &format!("/{}", rel));
                    }
                    check_xml_stylesheet_pi(&format!("/{}", rel), text.as_str(), &mut af);
                    findings.append(&mut af);
                }
                Err(_) => {
                    findings.push(security::AuditFinding {
                        severity: "error".to_string(),
                        rule: "utf8-markup".to_string(),
                        message: format!("/{}: decompressed .svgz markup is not valid UTF-8", rel),
                    });
                }
            },
            None => {
                findings.push(security::AuditFinding {
                    severity: "error".to_string(),
                    rule: "svgz-audit".to_string(),
                    message: format!("/{}: failed to decompress .svgz asset for security audit", rel),
                });
            }
        }
        std::fs::write(dst.as_str(), &bytes).map_err(|e| format!("write {}: {}", dst, e))?;
    } else if ends_with_ci(rel, b".xsl") || ends_with_ci(rel, b".xslt") {
        let bytes = std::fs::read(src).map_err(|e| format!("read {}: {}", src, e))?;
        match std::str::from_utf8(&bytes) {
            Ok(text) => {
                let route = format!("/{}", rel);
                let mut af = security::audit_xsl_asset(route.as_str(), text, cfg);
                findings.append(&mut af);
            }
            Err(_) => {
                findings.push(security::AuditFinding {
                    severity: "error".to_string(),
                    rule: "xsl-utf8".to_string(),
                    message: format!("/{}: non-UTF-8 XSLT stylesheet cannot be audited", rel),
                });
            }
        }
        std::fs::write(dst.as_str(), &bytes).map_err(|e| format!("write {}: {}", dst, e))?;
        in_mem_bytes = Some(bytes);
    } else if ends_with_ci(rel, b".html")
        || ends_with_ci(rel, b".htm")
        || ends_with_ci(rel, b".svg")
        || ends_with_ci(rel, b".xml")
        || ends_with_ci(rel, b".rss")
        || ends_with_ci(rel, b".atom")
        || ends_with_ci(rel, b".rdf")
        || ends_with_ci(rel, b".xsd")
        || ends_with_ci(rel, b".mathml")
        || ends_with_ci(rel, b".mml")
        || ends_with_ci(rel, b".opml")
        || ends_with_ci(rel, b".kml")
        || ends_with_ci(rel, b".gpx")
        || ends_with_ci(rel, b".xhtml")
        || ends_with_ci(rel, b".xht")
    {
        let bytes = std::fs::read(src).map_err(|e| format!("read {}: {}", src, e))?;
        match std::str::from_utf8(&bytes) {
            Ok(raw_text) => {
                let text = raw_text.to_string();
                if ends_with_ci(rel, b".html") || ends_with_ci(rel, b".htm") {
                    share_refs.append(&mut security::share_image_refs(text.as_str()));
                }
                let is_xht = ends_with_ci(rel, b".xht");
                let audit_route = if is_xht { format!("/{}.xhtml", rel) } else { format!("/{}", rel) };
                let mut af = security::audit_markup_asset(audit_route.as_str(), text.as_str(), cfg);
                if is_xht {
                    for f in &mut af {
                        f.message = f.message.replace(audit_route.as_str(), &format!("/{}", rel));
                    }
                }
                if ends_with_ci(rel, b".svg")
                    || ends_with_ci(rel, b".xhtml")
                    || is_xht
                {
                    check_xml_stylesheet_pi(&format!("/{}", rel), text.as_str(), &mut af);
                }
                findings.append(&mut af);
            }
            Err(_) => {
                findings.push(security::AuditFinding {
                    severity: "error".to_string(),
                    rule: "utf8-markup".to_string(),
                    message: format!("/{}: public markup asset is not valid UTF-8", rel),
                });
            }
        }
        std::fs::write(dst.as_str(), &bytes).map_err(|e| format!("write {}: {}", dst, e))?;
        in_mem_bytes = Some(bytes);
    } else {
        // Stream-copy known binary/media/non-XML assets directly without RAM overhead;
        // stream-sniff unrecognized-extension files past any BOM/whitespace for XML/XSLT payloads.
        let known_non_xml = ends_with_ci(rel, b".png") || ends_with_ci(rel, b".jpg") || ends_with_ci(rel, b".jpeg")
            || ends_with_ci(rel, b".webp") || ends_with_ci(rel, b".avif") || ends_with_ci(rel, b".gif")
            || ends_with_ci(rel, b".ico") || ends_with_ci(rel, b".woff2") || ends_with_ci(rel, b".woff")
            || ends_with_ci(rel, b".ttf") || ends_with_ci(rel, b".otf") || ends_with_ci(rel, b".mp4")
            || ends_with_ci(rel, b".webm") || ends_with_ci(rel, b".mp3") || ends_with_ci(rel, b".wav")
            || ends_with_ci(rel, b".ogg") || ends_with_ci(rel, b".pdf") || ends_with_ci(rel, b".wasm")
            || ends_with_ci(rel, b".zip") || ends_with_ci(rel, b".gz") || ends_with_ci(rel, b".br")
            || ends_with_ci(rel, b".zst") || ends_with_ci(rel, b".js") || ends_with_ci(rel, b".mjs")
            || ends_with_ci(rel, b".css") || ends_with_ci(rel, b".json") || ends_with_ci(rel, b".webmanifest")
            || ends_with_ci(rel, b".txt") || ends_with_ci(rel, b".csv") || ends_with_ci(rel, b".ics")
            || ends_with_ci(rel, b".map");
        let mut sniff_xml = false;
        let mut bad_utf16_markup = false;
        if !known_non_xml {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open(src) {
                let mut buf = [0u8; 4096];
                let mut first_chunk = true;
                let mut saw_nul = false;
                let mut decided = false;
                while !decided {
                    let got = match f.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let mut h = &buf[..got];
                    if first_chunk {
                        first_chunk = false;
                        let has_utf16_bom = (h.len() >= 2 && ((h[0] == 0xFF && h[1] == 0xFE) || (h[0] == 0xFE && h[1] == 0xFF)))
                            || (h.len() >= 4 && ((h[0] == 0x00 && h[1] == 0x00 && h[2] == 0xFE && h[3] == 0xFF)
                                || (h[0] == 0xFF && h[1] == 0xFE && h[2] == 0x00 && h[3] == 0x00)));
                        if has_utf16_bom {
                            bad_utf16_markup = true;
                            break;
                        }
                        if h.len() >= 3 && h[0] == 0xEF && h[1] == 0xBB && h[2] == 0xBF {
                            h = &h[3..];
                        }
                    }
                    for &b in h {
                        if b == 0 {
                            saw_nul = true;
                            continue;
                        }
                        if b.is_ascii_whitespace() {
                            continue;
                        }
                        if b == b'<' {
                            if saw_nul {
                                bad_utf16_markup = true;
                            } else {
                                sniff_xml = true;
                            }
                        }
                        decided = true;
                        break;
                    }
                }
            }
        }
        if bad_utf16_markup {
            findings.push(security::AuditFinding {
                severity: "error".to_string(),
                rule: "utf8-markup".to_string(),
                message: format!("/{}: UTF-16/UTF-32 encoded file with unknown extension cannot be audited; ship UTF-8 instead", rel),
            });
            std::fs::copy(src, dst.as_str()).map_err(|e| format!("copy {} -> {}: {}", src, dst, e))?;
        } else if sniff_xml {
            let bytes = std::fs::read(src).map_err(|e| format!("read {}: {}", src, e))?;
            match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    let mut af = security::audit_xml_asset(&format!("/{}", rel), text, cfg);
                    findings.append(&mut af);
                }
                Err(_) => {
                    findings.push(security::AuditFinding {
                        severity: "error".to_string(),
                        rule: "utf8-markup".to_string(),
                        message: format!("/{}: markup-like file with unknown extension is not valid UTF-8", rel),
                    });
                }
            }
            std::fs::write(dst.as_str(), &bytes).map_err(|e| format!("write {}: {}", dst, e))?;
            in_mem_bytes = Some(bytes);
        } else {
            std::fs::copy(src, dst.as_str()).map_err(|e| format!("copy {} -> {}: {}", src, dst, e))?;
        }
    }

    if emit_sidecars && is_compressible_asset(rel) {
        if let Some(bytes) = in_mem_bytes {
            let _ = compress::precompress_bytes_ex(dst.as_str(), &bytes, "", use_br, use_zst, use_gz, cache_dir, fast_compress);
        } else {
            let _ = compress::precompress_file_ex(dst.as_str(), use_br, use_zst, use_gz, cache_dir, fast_compress);
        }
    }

    Ok(AssetJobResult {
        idx,
        counted: true,
        js_bytes,
        custom_headers,
        findings,
        share_refs,
    })
}

fn copy_and_audit_public_assets(
    public_dir: &str,
    out_dir: &str,
    cfg: &SiteConfig,
    emit_sidecars: bool,
    use_br: bool,
    use_zst: bool,
    use_gz: bool,
    fast_compress: bool,
    cache_dir: &str,
    findings: &mut Vec<security::AuditFinding>,
    share_refs: &mut Vec<String>,
) -> Result<(usize, usize, Option<String>), String> {
    let mut files: Vec<String> = Vec::new();
    collect_files_no_symlinks(public_dir, false, &mut files)?;
    if files.is_empty() {
        return Ok((0, 0, None));
    }

    // Pre-create parent directories once sequentially to avoid concurrent create_dir_all races on Windows
    let mut parents: HashSet<String> = HashSet::new();
    for src in &files {
        let rel = src.strip_prefix(public_dir).unwrap_or(src.as_str()).trim_start_matches('/');
        if let Some((dir, _)) = rel.rsplit_once('/') {
            if parents.insert(dir.to_string()) {
                let d = format!("{}/{}", out_dir, dir);
                std::fs::create_dir_all(d.as_str()).map_err(|e| format!("mkdir {}: {}", d, e))?;
            }
        }
    }

    let mut results: Vec<AssetJobResult> = Vec::with_capacity(files.len());
    if files.len() <= 2 {
        for (idx, src) in files.iter().enumerate() {
            results.push(process_single_public_asset(
                idx, src.as_str(), public_dir, out_dir, cfg,
                emit_sidecars, use_br, use_zst, use_gz, fast_compress, cache_dir,
            )?);
        }
    } else {
        // Dynamic work-stealing parallel asset pipeline (A5), sorted by input index for 100% determinism
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let workers = std::cmp::min(cpus.clamp(2, 16), files.len());
        let shared_files = Arc::new(files);
        let next_idx = Arc::new(AtomicUsize::new(0));
        let cfg_arc = Arc::new(cfg.clone());
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let files_ref = Arc::clone(&shared_files);
            let idx_ref = Arc::clone(&next_idx);
            let cfg_ref = Arc::clone(&cfg_arc);
            let pub_s = public_dir.to_string();
            let out_s = out_dir.to_string();
            let cache_s = cache_dir.to_string();
            handles.push(thread::spawn(move || {
                let mut local: Vec<Result<AssetJobResult, String>> = Vec::new();
                loop {
                    let idx = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= files_ref.len() {
                        break;
                    }
                    local.push(process_single_public_asset(
                        idx, files_ref[idx].as_str(), pub_s.as_str(), out_s.as_str(),
                        cfg_ref.as_ref(), emit_sidecars, use_br, use_zst, use_gz, fast_compress, cache_s.as_str(),
                    ));
                }
                local
            }));
        }
        for h in handles {
            match h.join() {
                Ok(batch) => {
                    for item in batch {
                        results.push(item?);
                    }
                }
                Err(_) => return Err("public asset worker panicked".to_string()),
            }
        }
        results.sort_by_key(|r| r.idx);
    }

    let mut count: usize = 0;
    let mut js_bytes: usize = 0;
    let mut custom_headers: Option<String> = None;
    for mut r in results {
        if r.counted {
            count += 1;
        }
        js_bytes += r.js_bytes;
        if let Some(ch) = r.custom_headers {
            custom_headers = Some(ch);
        }
        findings.append(&mut r.findings);
        share_refs.append(&mut r.share_refs);
    }
    Ok((count, js_bytes, custom_headers))
}

#[derive(Clone)]
struct PageBuildResult {
    persist: bool,
    binder: bool,
    page: BuiltPage,
    findings: Vec<security::AuditFinding>,
    share_refs: Vec<String>,
    preload_fonts: Vec<String>,
    external_css_url: Option<String>,
}

/// A shared stylesheet, trimmed, hashed, and pre-parsed once for the whole build (A3).
struct StyleChunk {
    css: String,
    hash: String,
    parsed: Arc<css_purge::ParsedCss>,
}

impl StyleChunk {
    fn new(css: &str) -> StyleChunk {
        let css = css.trim().to_string();
        let hash = std::crypto::sha256::str(css.as_str());
        let parsed = Arc::new(css_purge::parse_css(css.as_str()));
        StyleChunk { css, hash, parsed }
    }

    fn add_to(&self, ctx: &mut RenderContext) {
        if !self.css.is_empty() { ctx.add_hashed_style(self.css.as_str(), self.hash.as_str()); }
    }
}

/// The final stylesheet of a page and everything the page needs to reference it.
struct PageCss {
    /// Text of the external file; empty with `inline_css`, where `tag` has it.
    file_text: String,
    file_hash: String,
    bytes: usize,
    tag: String,
    /// The face that `preload_fonts = true` picks.
    auto_font: Option<String>,
}

/// Goes right before the link of an external stylesheet on pages with executable scripts.
/// A script that reads layout while that file loads makes WebKit style the page with browser defaults,
/// and every transition then runs from them. Elements inside a `display: none` body have no style to
/// start from. If the file never arrives, the animation shows the page after three seconds.
const STYLE_GATE: &str = "<style>@layer click-gate{html{animation:click-gate 1ms 3s both}body{display:var(--click-gate)}}@keyframes click-gate{0%{--click-gate:none}to{--click-gate:block}}</style>";
/// Undoes the gate from inside the stylesheet. `revert-layer` gives way to any `display` the site sets, layered or not.
const STYLE_GATE_RELEASE: &str = "@layer click-gate{html{animation:revert-layer}body{display:revert-layer}}";

/// First in the file, so an unclosed block in the site's CSS cannot swallow it; last when the file has
/// `@import` or `@namespace`, which browsers ignore after other rules.
fn release_style_gate(css: &str) -> String {
    let b = css.as_bytes();
    if find_ascii_ci(b, 0, b"@import").is_some() || find_ascii_ci(b, 0, b"@namespace").is_some() {
        format!("{}\n{}", css, STYLE_GATE_RELEASE)
    } else if starts_with_ci(b, 0, b"@charset") {
        let end = css.find(';').map(|i| i + 1).unwrap_or(0);
        format!("{}{}{}", &css[..end], STYLE_GATE_RELEASE, &css[end..])
    } else {
        format!("{}{}", STYLE_GATE_RELEASE, css)
    }
}

fn finish_css_ex(css: String, cfg: &SiteConfig, use_gate: bool) -> PageCss {
    let css = if cfg.minify { minify::minify_css(css.as_str()) } else { css };
    let auto_font = if cfg.preload_fonts && cfg.preload_font_list.is_empty() {
        css_purge::extract_local_woff2_urls(css.as_str()).into_iter().next()
    } else { None };
    let bytes = css.len();
    if css.is_empty() {
        PageCss { file_text: css, file_hash: String::new(), bytes, tag: String::new(), auto_font }
    } else if cfg.inline_css {
        PageCss { file_text: String::new(), file_hash: String::new(), bytes, tag: format!("<style>{}</style>", escape_style_close(css.as_str())), auto_font }
    } else {
        let css = if use_gate { release_style_gate(css.as_str()) } else { css };
        let bytes = css.len();
        let file_hash = std::crypto::sha256::str(css.as_str())[..12].to_string();
        let safe_bp = security::escape_html(cfg.base_path.as_str());
        let tag = if use_gate {
            format!("{}<link rel=\"stylesheet\" href=\"{}/_click/style.{}.css\">", STYLE_GATE, safe_bp, file_hash)
        } else {
            format!("<link rel=\"stylesheet\" href=\"{}/_click/style.{}.css\">", safe_bp, file_hash)
        };
        PageCss { file_text: css, file_hash, bytes, tag, auto_font }
    }
}

/// Where the page stylesheet goes: before the first script of the head, so a script that reads layout never
/// sees the browser's default styles (WebKit then animates every transition from them). At the end of the
/// head when other styles follow that script, which keeps the cascade order the author wrote.
pub fn stylesheet_position(html: &str) -> usize {
    let Some(end) = find_head_close(html) else { return 0; };
    let b = html.as_bytes();
    let mut at = 0usize;
    while at < end {
        let Some(offset) = html[at..end].find('<') else { break; };
        let pos = at + offset;
        if pos + 3 < end && b[pos + 1] == b'!' && b[pos + 2] == b'-' && b[pos + 3] == b'-' {
            let Some(close) = html[pos + 4..end].find("-->") else { return end; };
            at = pos + 4 + close + 3;
            continue;
        }
        if starts_with_ci(b, pos, b"<script") {
            let tag_end = html[pos..end].find('>').map(|o| pos + o).unwrap_or(end);
            let tag_b = &b[pos..tag_end];
            // JSON-LD, import maps and speculation rules are data: they never read layout.
            if find_ascii_ci(tag_b, 0, b"json").is_none()
                && find_ascii_ci(tag_b, 0, b"importmap").is_none()
                && find_ascii_ci(tag_b, 0, b"speculationrules").is_none()
            {
                let rest_b = &b[pos..end];
                return if find_ascii_ci(rest_b, 0, b"<style").is_some()
                    || find_ascii_ci(rest_b, 0, b"stylesheet").is_some()
                {
                    end
                } else {
                    pos
                };
            }
            let Some(close) = find_ascii_ci(b, pos, b"</script") else { return end; };
            if close >= end { return end; }
            at = close + 8;
            continue;
        }
        at = pos + 1;
    }
    end
}

type CssCell = Arc<OnceLock<PageCss>>;

/// Finished stylesheets & pre-parsed CSS ASTs for one build (A3).
/// Memoizes both unpurged shared stylesheets AND purged stylesheets (by purged CSS digest + gate flag),
/// plus every distinct style chunk's `ParsedCss` AST so CSS is never re-parsed across pages.
struct CssMemo {
    cells: Mutex<HashMap<String, CssCell>>,
    parsed: Mutex<HashMap<String, Arc<css_purge::ParsedCss>>>,
}

impl CssMemo {
    fn new() -> CssMemo {
        CssMemo {
            cells: Mutex::new(HashMap::new()),
            parsed: Mutex::new(HashMap::new()),
        }
    }

    fn seed_parsed(&self, hash: &str, ast: Arc<css_purge::ParsedCss>) {
        if hash.is_empty() { return; }
        let mut g = self.parsed.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(hash.to_string(), ast);
    }

    fn get_or_parse(&self, hash: &str, css: &str) -> Arc<css_purge::ParsedCss> {
        {
            let g = self.parsed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ast) = g.get(hash) {
                return Arc::clone(ast);
            }
        }
        let ast = Arc::new(css_purge::parse_css(css));
        {
            let mut g = self.parsed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = g.get(hash) {
                return Arc::clone(existing);
            }
            g.insert(hash.to_string(), Arc::clone(&ast));
        }
        ast
    }

    /// The caller fills the cell after the lock is released, so other stylesheets never wait for it.
    fn cell_with_key(&self, key: String) -> CssCell {
        let mut cells = self.cells.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cell) = cells.get(&key) { return Arc::clone(cell); }
        let cell: CssCell = Arc::new(OnceLock::new());
        cells.insert(key, Arc::clone(&cell));
        cell
    }

    fn cell(&self, style_hashes: &[String], use_gate: bool) -> CssCell {
        let key = format!("U:{}:{}", if use_gate { 1 } else { 0 }, style_hashes.join(","));
        self.cell_with_key(key)
    }

    fn purged_cell(&self, purged_hash: &str, use_gate: bool) -> CssCell {
        let key = format!("P:{}:{}", if use_gate { 1 } else { 0 }, purged_hash);
        self.cell_with_key(key)
    }
}

/// Safe position for inserting `<style>` when `stylesheet_position` returns 0 (missing `</head>`):
/// never insert before `<!doctype ...>` so browsers stay in Standards Mode (RT-18).
fn safe_stylesheet_insert_pos(html: &str) -> usize {
    let pos = stylesheet_position(html);
    if pos > 0 {
        return pos;
    }
    let trimmed_ws = html.len() - html.trim_start().len();
    if starts_with_ci(html.as_bytes(), trimmed_ws, b"<!doctype") {
        if let Some(gt) = html[trimmed_ws..].find('>') {
            return trimmed_ws + gt + 1;
        }
    }
    0
}

fn compile_single_page(
    project_dir: &str,
    src_dir: &str,
    staging_dir: &str,
    cache_dir: &str,
    cfg: &SiteConfig,
    pf: &str,
    route: &str,
    components: &Arc<HashMap<String, ParsedDoc>>,
    layouts: &Arc<HashMap<String, ParsedDoc>>,
    global_css: &StyleChunk,
    style_map: &HashMap<String, StyleChunk>,
    css_memo: &CssMemo,
    written_css_chunks: &Mutex<HashSet<String>>,
    script_refs: Option<&Arc<css_purge::ScriptRefs>>,
    modules: &Arc<Vec<BuiltWasm>>,
    emit_sidecars: bool,
    use_br: bool,
    use_zst: bool,
    use_gz: bool,
    fast_compress: bool,
) -> Result<PageBuildResult, String> {
    let source = std::fs::read_to_string(pf)
        .map_err(|e| format!("read {}: {}", pf, e))?;
    let doc = if pf.ends_with(".md") {
        parse_markdown_doc(source.as_str())
    } else {
        parse_click_doc(source.as_str())
    };

    let mut ctx = RenderContext::new(project_dir, src_dir);
    // Zero-clone shared maps via Arc (A6)
    ctx.shared_components = Some(Arc::clone(components));
    ctx.shared_layouts = Some(Arc::clone(layouts));
    ctx.base_path = cfg.base_path.clone();
    ctx.trailing_slash = cfg.trailing_slash.clone();
    ctx.wasm = Arc::clone(modules);

    if let Some(style_list) = doc.frontmatter.get("styles") {
        for raw_name in style_list.split(',') {
            let nm = raw_name.trim();
            if nm.is_empty() {
                continue;
            }
            if !is_safe_path_segment(nm) {
                return Err(format!("{}: unsafe style name '{}'", pf, nm));
            }
            let Some(css_chunk) = style_map.get(nm) else {
                return Err(format!("{}: style '{}' not found in {}/styles", pf, nm, cfg.src_dir));
            };
            css_chunk.add_to(&mut ctx);
        }
    } else {
        global_css.add_to(&mut ctx);
    }
    let layout_opt = if let Some(layout_name) = doc.frontmatter.get("layout") {
        let Some(layout_doc) = layouts.get(layout_name) else {
            return Err(format!("{}: layout '{}' not found in {}/layouts", pf, layout_name, cfg.src_dir));
        };
        for st in &layout_doc.styles {
            ctx.add_style(st.as_str());
        }
        for st in &layout_doc.scoped_styles {
            ctx.add_style(st.as_str());
        }
        Some(layout_doc)
    } else {
        None
    };
    // Every style so far is shared between pages; what the page or a component adds is its own
    let shared_styles = ctx.collected_styles.len();

    let mut scope_map = serde_json::Map::new();
    let full_route = if cfg.base_path.is_empty() {
        route.to_string()
    } else if route == "/" {
        format!("{}/", cfg.base_path)
    } else {
        format!("{}{}", cfg.base_path, route)
    };
    scope_map.insert("site_name".to_string(), serde_json::Value::String(cfg.name.clone()));
    scope_map.insert("site_url".to_string(), serde_json::Value::String(cfg.site_url.clone()));
    scope_map.insert("base_path".to_string(), serde_json::Value::String(cfg.base_path.clone()));
    scope_map.insert("route".to_string(), serde_json::Value::String(full_route.clone()));
    scope_map.insert("canonical".to_string(), serde_json::Value::String(format!("{}{}", cfg.site_url, full_route)));
    scope_map.insert("lang".to_string(), serde_json::Value::String(cfg.default_lang.clone()));

    if let Some(data_rel) = doc.frontmatter.get("data") {
        if data_rel.starts_with('/') || data_rel.contains("..") || data_rel.contains('\\') || data_rel.contains(':') {
            return Err(format!("{}: unsafe data path '{}'", pf, data_rel));
        }
        check_rel_ancestors_no_symlink(project_dir, data_rel.as_str())?;
        let data_path = format!("{}/{}", project_dir, data_rel);
        ensure_inside_root(project_dir, data_path.as_str())?;
        let data_text = std::fs::read_to_string(data_path.as_str())
            .map_err(|e| format!("read data {}: {}", data_path, e))?;
        let data_val: serde_json::Value = serde_json::from_str(strip_bom(data_text.as_str()))
            .map_err(|e| format!("parse JSON {}: {}", data_path, e))?;
        if let Some(obj) = data_val.as_object() {
            for (k, v) in obj {
                scope_map.insert(k.clone(), v.clone());
            }
        }
    }
    for (k, v) in &doc.frontmatter {
        scope_map.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    let scope = serde_json::Value::Object(scope_map);

    let page_html = if pf.ends_with(".md") {
        seal(doc.body.as_str())
    } else {
        render_template(&mut ctx, doc.body.as_str(), &scope, "", 0)?
    };
    for st in &doc.styles {
        ctx.add_style(st.as_str());
    }
    for st in &doc.scoped_styles {
        ctx.add_style(st.as_str());
    }

    ctx.watch_undefined = false;
    let mut final_html = if let Some(layout_doc) = layout_opt {
        render_template(&mut ctx, layout_doc.body.as_str(), &scope, page_html.as_str(), 0)?
    } else {
        page_html
    };
    final_html = unseal(final_html.as_str());
    if let Some(hf) = doc.frontmatter.get("head_file") {
        let nm = hf.trim();
        if !nm.is_empty() {
            if !is_safe_path_segment(nm) {
                return Err(format!("{}: unsafe head_file '{}'", pf, nm));
            }
            // Check intermediate `src/head` directory AND leaf file for symlinks + root confinement (RT-06)
            check_rel_ancestors_no_symlink(src_dir, &format!("head/{}", nm))?;
            let hpath = format!("{}/head/{}", src_dir, nm);
            ensure_inside_root(project_dir, hpath.as_str())?;
            let hmeta = std::fs::symlink_metadata(hpath.as_str())
                .map_err(|e| format!("read head_file {}: {}", hpath, e))?;
            if hmeta.file_type().is_symlink() || !hmeta.is_file() {
                return Err(format!("refused non-regular or symlink head_file: {}", hpath));
            }
            let hsrc = std::fs::read_to_string(hpath.as_str())
                .map_err(|e| format!("read head_file {}: {}", hpath, e))?;
            if let Some(pos) = find_head_close(final_html.as_str()) {
                final_html = format!("{}{}{}", &final_html[..pos], strip_bom(hsrc.as_str()), &final_html[pos..]);
            }
        }
    }

    final_html = primitives::finish(&mut ctx, final_html);
    final_html = apply_configured_forms(final_html.as_str(), route, cfg);

    // Detect executable <script> tags once so STYLE_GATE (B4) and Zero-JS @keyframes pruning (B6) are 100% sound
    let has_exec_script = !security::live_scripts(final_html.as_str()).is_empty();
    let use_gate = !cfg.inline_css && has_exec_script;
    let has_external_css = css_purge::html_has_external_stylesheet(final_html.as_str())
        || ctx.collected_styles.iter().any(|st| find_ascii_ci(st.as_bytes(), 0, b"@import").is_some());
    let prune_keyframes = !has_exec_script && script_refs.is_none() && !has_external_css;

    let mut keep_classes: Vec<String> = Vec::new();
    if let Some(kc) = doc.frontmatter.get("css_keep") {
        for tok in kc.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let t = tok.trim();
            if !t.is_empty() {
                keep_classes.push(t.to_string());
            }
        }
    }

    let css_cell: CssCell;
    let page_css: &PageCss;
    if cfg.purge_css {
        // Pre-parsed CSS ASTs + purged-output memoization (A3, B6)
        let asts: Vec<Arc<css_purge::ParsedCss>> = ctx
            .style_hashes
            .iter()
            .zip(ctx.collected_styles.iter())
            .map(|(h, c)| css_memo.get_or_parse(h.as_str(), c.as_str()))
            .collect();
        let ast_refs: Vec<&css_purge::ParsedCss> = asts.iter().map(|a| a.as_ref()).collect();
        let purged_raw = css_purge::purge_parsed_chunks(
            &ast_refs,
            final_html.as_str(),
            &keep_classes,
            script_refs,
            prune_keyframes,
            has_external_css,
        );
        let p_hash = std::crypto::sha256::str(purged_raw.as_str());
        css_cell = css_memo.purged_cell(p_hash.as_str(), use_gate);
        page_css = css_cell.get_or_init(|| finish_css_ex(purged_raw, cfg, use_gate));
    } else if ctx.collected_styles.len() == shared_styles {
        css_cell = css_memo.cell(&ctx.style_hashes, use_gate);
        page_css = css_cell.get_or_init(|| {
            let raw = ctx.collected_styles.join("\n");
            finish_css_ex(raw, cfg, use_gate)
        });
    } else {
        css_cell = Arc::new(OnceLock::new());
        page_css = css_cell.get_or_init(|| {
            let raw = ctx.collected_styles.join("\n");
            finish_css_ex(raw, cfg, use_gate)
        });
    }

    let mut preload_fonts: Vec<String> = Vec::new();
    if cfg.preload_fonts {
        let fonts: Vec<String> = if cfg.preload_font_list.is_empty() {
            page_css.auto_font.iter().cloned().collect()
        } else {
            cfg.preload_font_list.clone()
        };
        let mut preloads = String::new();
        for u in fonts {
            if !is_preloadable_font(u.as_str()) { continue; }
            if has_crlf_or_ctl(u.as_str()) || u.bytes().any(|b| matches!(b, b'"' | b'\'' | b'<' | b'>')) {
                continue;
            }
            let esc = security::escape_html(u.as_str());
            let needle = format!("href=\"{}\"", esc);
            if !final_html.contains(needle.as_str()) {
                // Drop fetchpriority="high" so fonts don't compete with LCP hero images (B3)
                preloads.push_str(&format!("<link rel=\"preload\" href=\"{}\" as=\"font\" type=\"font/woff2\" crossorigin>", esc));
            }
            if !preload_fonts.contains(&u) {
                preload_fonts.push(u);
            }
        }
        if !preloads.is_empty() {
            // Hoist font preloads to top of <head> right after charset/viewport, before stylesheets/scripts (B3)
            if let Some(pos) = head_preload_position(final_html.as_str()) {
                final_html = format!("{}{}{}", &final_html[..pos], preloads, &final_html[pos..]);
            }
        }
    }

    let css_bytes = page_css.bytes;
    let mut external_css_url: Option<String> = None;

    if css_bytes > 0 {
        if !cfg.inline_css {
            external_css_url = Some(format!("{}/_click/style.{}.css", cfg.base_path, page_css.file_hash));
            let should_write = {
                let mut guard = written_css_chunks.lock().unwrap_or_else(|e| e.into_inner());
                guard.insert(page_css.file_hash.clone())
            };
            // Single-producer guarantee prevents parallel workers racing on identical CSS chunks (P1.11)
            if should_write {
                let css_out = format!("{}/_click/style.{}.css", staging_dir, page_css.file_hash);
                ensure_parent(css_out.as_str())?;
                std::fs::write(css_out.as_str(), page_css.file_text.as_bytes())
                    .map_err(|e| format!("write {}: {}", css_out, e))?;
                if emit_sidecars {
                    let _ = compress::precompress_bytes_ex(
                        css_out.as_str(),
                        page_css.file_text.as_bytes(),
                        "",
                        use_br,
                        use_zst,
                        use_gz,
                        cache_dir,
                        fast_compress,
                    );
                }
            }
        }
        let pos = safe_stylesheet_insert_pos(final_html.as_str());
        final_html = format!("{}{}{}", &final_html[..pos], page_css.tag, &final_html[pos..]);
    }

    if cfg.minify {
        final_html = minify::minify_html(final_html.as_str());
    }

    let out_path = route_to_out_file(staging_dir, route, cfg.trailing_slash.as_str());
    ensure_parent(out_path.as_str())?;
    std::fs::write(out_path.as_str(), final_html.as_bytes())
        .map_err(|e| format!("write {}: {}", out_path, e))?;

    // Compute SHA-256 ONCE and reuse for etag, precompress_bytes_ex, and measure_transfer_hashed (A2, A7)
    let html_sha = std::crypto::sha256::hex(final_html.as_bytes());
    let etag = format!("W/\"{}\"", &html_sha[..32]);

    let cset = if emit_sidecars {
        compress::precompress_bytes_ex(
            out_path.as_str(),
            final_html.as_bytes(),
            html_sha.as_str(),
            use_br,
            use_zst,
            use_gz,
            cache_dir,
            fast_compress,
        )
    } else {
        compress::CompressedSet {
            raw_bytes: final_html.len(),
            br_bytes: final_html.len(),
            zst_bytes: final_html.len(),
            gz_bytes: final_html.len(),
            br_ok: false,
            zst_ok: false,
            gz_ok: false,
        }
    };

    // The IW10 budget is about what browsers download, with or without sidecars in the output (H13)
    let transfer = if cset.br_ok {
        Some(compress::TransferSize { bytes: cset.br_bytes, codec: "br" })
    } else if cset.gz_ok {
        Some(compress::TransferSize { bytes: cset.gz_bytes, codec: "gzip" })
    } else {
        compress::measure_transfer_hashed(
            out_path.as_str(),
            final_html.as_bytes(),
            html_sha.as_str(),
            cfg.iw10_budget_bytes,
            use_br,
            use_gz,
            cache_dir,
            fast_compress,
        )
    };
    let mut findings = security::audit_html(route, final_html.as_str(), transfer.as_ref().map(|t| t.bytes).unwrap_or(0), cfg);
    for problem in &ctx.problems {
        findings.push(security::AuditFinding { severity: "error".to_string(), rule: "primitive-structure".to_string(), message: format!("{}: {}", route, problem) });
    }
    if !ctx.undefined.is_empty() {
        let names: Vec<String> = ctx.undefined.iter().take(8).map(|n| format!("{{{}}}", n)).collect();
        findings.push(security::AuditFinding {
            severity: "warn".to_string(), rule: "undefined-value".to_string(),
            message: format!("{}: {} is not defined and renders as nothing. Define it in the frontmatter or data, or write {{{{name}}}} for literal braces.", route, names.join(", ")),
        });
    }
    let hb = final_html.as_bytes();
    let share_refs = if find_ascii_ci(hb, 0, b"og:image").is_some() {
        security::share_image_refs(final_html.as_str())
    } else {
        Vec::new()
    };
    let noindex = if find_ascii_ci(hb, 0, b"<meta").is_some()
        && (find_ascii_ci(hb, 0, b"robots").is_some()
            || find_ascii_ci(hb, 0, b"googlebot").is_some()
            || final_html.contains("&#"))
    {
        security::is_noindex(final_html.as_str())
    } else {
        false
    };
    let mut alternates: Vec<(String, String)> = Vec::new();
    if let Some(alts) = doc.frontmatter.get("alternates") {
        for part in alts.split('|') {
            if let Some((lang_k, href_v)) = part.split_once('=') {
                let lk = lang_k.trim();
                let hv = href_v.trim();
                if is_valid_alternate(lk, hv) {
                    alternates.push((lk.to_string(), hv.to_string()));
                }
            }
        }
    }
    let lastmod = doc.frontmatter.get("lastmod").cloned().unwrap_or_default();
    let title = doc.frontmatter.get("title").cloned().unwrap_or_else(|| cfg.name.clone());
    let description = doc.frontmatter.get("description").cloned().unwrap_or_default();

    Ok(PageBuildResult {
        persist: ctx.persist,
        binder: ctx.binder,
        page: BuiltPage {
            route: route.to_string(),
            out_path,
            title,
            description,
            raw_bytes: cset.raw_bytes,
            br_bytes: cset.br_bytes,
            zst_bytes: cset.zst_bytes,
            gz_bytes: cset.gz_bytes,
            br_ok: cset.br_ok,
            zst_ok: cset.zst_ok,
            gz_ok: cset.gz_ok,
            transfer,
            css_bytes,
            js_bytes: Some(0),
            wasm_bytes: Some(0),
            etag,
            alternates,
            lastmod,
            noindex,
        },
        findings,
        share_refs,
        preload_fonts,
        external_css_url,
    })
}

/// Local script text for the CSS purge, or None when the site runs no scripts of its own.
fn load_script_refs(staging_dir: &str, cfg: &SiteConfig) -> Result<Option<Arc<css_purge::ScriptRefs>>, String> {
    if !cfg.purge_css || !(cfg.wasm || cfg.allow_unsafe_scripts) { return Ok(None); }
    let mut files: Vec<String> = Vec::new();
    collect_files_no_symlinks(staging_dir, true, &mut files)?;
    let mut text = String::new();
    let mut binary = String::new();
    for f in &files {
        let target = if ends_with_ci(f.as_str(), b".js") || ends_with_ci(f.as_str(), b".mjs") {
            &mut text
        } else if ends_with_ci(f.as_str(), b".wasm") {
            &mut binary
        } else {
            continue;
        };
        let bytes = std::fs::read(f.as_str()).map_err(|e| format!("read {}: {}", f, e))?;
        target.push_str(&String::from_utf8_lossy(&bytes));
        target.push('\n');
    }
    Ok(Some(Arc::new(css_purge::ScriptRefs::new(text, binary))))
}

fn rename_with_retry(src: &str, dst: &str) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..4 {
        match std::fs::rename(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                if std::env::consts::OS == "windows" && attempt < 3 {
                    thread::sleep(Duration::from_millis(40));
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err)
}

/// Removes the staging folder on every way out of a build. After publishing it has been renamed, so nothing is left to remove.
struct StagingDir {
    path: String,
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path.as_str());
    }
}

fn build_dir_pid(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    let (pid, nonce) = name.strip_prefix(prefix)?.strip_suffix(suffix)?.split_once('.')?;
    if nonce.is_empty() || !nonce.bytes().all(|b| b.is_ascii_digit()) { return None; }
    pid.parse::<u32>().ok()
}

/// True unless the process is known to be gone (RT-16: EPERM means process IS alive, not dead!).
fn may_be_running(pid: u32, age_secs: u64) -> bool {
    if std::env::consts::OS == "windows" {
        return age_secs < 3600;
    }
    if std::env::consts::OS == "linux" && Path::new(&format!("/proc/{}", pid)).exists() {
        return true;
    }
    let kill_bin = if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        "kill"
    };
    match std::process::Command::new(kill_bin)
        .env("LC_ALL", "C")
        .arg("-0")
        .arg(pid.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                return true;
            }
            let err_s = String::from_utf8_lossy(&out.stderr);
            // EPERM ("Operation not permitted") means the PID IS alive (owned by another UID)!
            if find_ascii_ci(err_s.as_bytes(), 0, b"not permitted").is_some()
                || find_ascii_ci(err_s.as_bytes(), 0, b"eperm").is_some()
            {
                return true;
            }
            // ESRCH ("No such process") confirms the process is dead
            if find_ascii_ci(err_s.as_bytes(), 0, b"no such process").is_some()
                || find_ascii_ci(err_s.as_bytes(), 0, b"esrch").is_some()
            {
                return false;
            }
            if std::env::consts::OS == "linux" && !Path::new(&format!("/proc/{}", pid)).exists() {
                return false;
            }
            true
        }
        Err(_) => true,
    }
}

/// Remove what killed builds left beside `out_dir`: each folder can hold a whole copy of the site.
fn cleanup_stale_build_dirs(out_dir: &str) {
    let out = out_dir.trim_end_matches('/');
    let Some((parent, leaf)) = out.rsplit_once('/') else { return; };
    if check_no_symlink_path(parent).is_err() {
        return;
    }
    let prefix = format!("{}.", leaf);
    let Ok(rd) = std::fs::read_dir(parent) else { return; };
    for entry in rd.flatten() {
        // Never remove symlinks!
        if entry.file_type().map(|t| t.is_symlink()).unwrap_or(true) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let path = format!("{}/{}", parent, name);
        if build_dir_pid(&name, &prefix, ".prev").is_some() {
            // The previous output is only needed for a rollback, while nothing is published
            if std::fs::symlink_metadata(out).is_ok() { let _ = std::fs::remove_dir_all(path.as_str()); }
        } else if let Some(pid) = build_dir_pid(&name, &prefix, ".staging") {
            // A concurrent build of the same site keeps its folder
            let age = entry.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok()).map(|d| d.as_secs()).unwrap_or(0);
            if !may_be_running(pid, age) { let _ = std::fs::remove_dir_all(path.as_str()); }
        }
    }
}

/// Collect unanimous HTTP 103 Early Hints (`Link: <...>; rel=preload`) across all non-404 pages (B1).
fn is_safe_hint_url(url: &str) -> bool {
    url.starts_with('/')
        && !url.starts_with("//")
        && !url.contains("..")
        && !has_crlf_or_ctl(url)
        && !url.bytes().any(|b| matches!(b, b' ' | b'\t' | b'<' | b'>' | b'"' | b'\'' | b';'))
}

fn collect_early_hints(page_metas: &[(bool, Option<String>, Vec<String>, bool)], cfg: &SiteConfig) -> Vec<String> {
    // Each tuple: (is_404, external_css_url, preload_fonts, persist)
    let live: Vec<&(bool, Option<String>, Vec<String>, bool)> = page_metas.iter().filter(|m| !m.0).collect();
    if live.is_empty() {
        return Vec::new();
    }
    let mut hints: Vec<String> = Vec::new();

    // 1. Shared external CSS if every non-404 page uses the exact same stylesheet URL
    if !cfg.inline_css {
        if let Some(ref first_css) = live[0].1 {
            if is_safe_hint_url(first_css.as_str())
                && live.iter().all(|m| m.1.as_deref() == Some(first_css.as_str()))
            {
                hints.push(format!("<{}>; rel=preload; as=style", first_css));
            }
        }
    }

    // 2. Unanimous preloaded fonts (capped at 2)
    let mut font_count = 0usize;
    for font in &live[0].2 {
        if font_count >= 2 { break; }
        if is_preloadable_font(font.as_str())
            && is_safe_hint_url(font.as_str())
            && live.iter().all(|m| m.2.iter().any(|f| f == font))
        {
            hints.push(format!("<{}>; rel=preload; as=font; type=\"font/woff2\"; crossorigin", font));
            font_count += 1;
        }
    }

    // 3. click-persist modulepreload if every non-404 page uses click-persist
    if live.iter().all(|m| m.3) {
        let persist_url = format!("{}{}", cfg.base_path, primitives::persist_path());
        if is_safe_hint_url(persist_url.as_str()) {
            hints.push(format!("<{}>; rel=modulepreload", persist_url));
        }
    }

    hints
}

/// Compress a batch of generated files in parallel when `emit_sidecars` is enabled (A5).
fn precompress_generated_parallel(
    items: Vec<(String, Option<Vec<u8>>)>,
    use_br: bool,
    use_zst: bool,
    use_gz: bool,
    cache_dir: &str,
    fast_compress: bool,
) {
    if items.is_empty() {
        return;
    }
    if items.len() == 1 {
        let (path, bytes_opt) = &items[0];
        if let Some(bytes) = bytes_opt {
            let _ = compress::precompress_bytes_ex(path.as_str(), bytes, "", use_br, use_zst, use_gz, cache_dir, fast_compress);
        } else {
            let _ = compress::precompress_file_ex(path.as_str(), use_br, use_zst, use_gz, cache_dir, fast_compress);
        }
        return;
    }
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let workers = std::cmp::min(cpus.clamp(2, 16), items.len());
    let shared = Arc::new(items);
    let next = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let s = Arc::clone(&shared);
        let n = Arc::clone(&next);
        let c = cache_dir.to_string();
        handles.push(thread::spawn(move || {
            loop {
                let idx = n.fetch_add(1, Ordering::Relaxed);
                if idx >= s.len() { break; }
                let (ref path, ref bytes_opt) = s[idx];
                if let Some(bytes) = bytes_opt {
                    let _ = compress::precompress_bytes_ex(path.as_str(), bytes, "", use_br, use_zst, use_gz, c.as_str(), fast_compress);
                } else {
                    let _ = compress::precompress_file_ex(path.as_str(), use_br, use_zst, use_gz, c.as_str(), fast_compress);
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}

pub fn build_site(project_dir: &str, fail_on_audit_error: bool) -> Result<BuildReport, String> {
    build_site_opts(project_dir, fail_on_audit_error, true)
}

pub fn build_site_opts(project_dir: &str, fail_on_audit_error: bool, publish_output: bool) -> Result<BuildReport, String> {
    build_site_ex(project_dir, &BuildOptions {
        fail_on_audit_error,
        fail_on_warning: false,
        publish_output,
        fast_compress: false,
        deploy_target_override: String::new(),
    })
}

pub fn build_site_ex(project_dir: &str, opts: &BuildOptions) -> Result<BuildReport, String> {
    let t0 = Instant::now();
    // RT-06: verify project_dir and click.toml are not symlinks before reading config
    check_no_symlink_path(project_dir)?;
    check_rel_ancestors_no_symlink(project_dir, "click.toml")?;

    let mut cfg: SiteConfig = load_config_checked(project_dir)?;

    // RT-08 defense-in-depth: reject CR/LF/control chars or HTML breakout chars in base_path / site_url
    if has_crlf_or_ctl(cfg.base_path.as_str())
        || cfg.base_path.bytes().any(|b| matches!(b, b'"' | b'\'' | b'<' | b'>' | b' ' | b'\t'))
    {
        return Err(format!("click.toml: unsafe characters in base_path '{}'", cfg.base_path));
    }
    if has_crlf_or_ctl(cfg.site_url.as_str())
        || cfg.site_url.bytes().any(|b| matches!(b, b'"' | b'\'' | b'<' | b'>' | b' ' | b'\t'))
    {
        return Err(format!("click.toml: unsafe characters in site_url '{}'", cfg.site_url));
    }

    // Explicit entries may be public-root paths or already include base_path. Use
    // the same mounted URL for HTML and the existence check, once per font.
    if !cfg.base_path.is_empty() {
        let prefix = format!("{}/", cfg.base_path);
        let mut seen = HashSet::new();
        for font in &mut cfg.preload_font_list {
            if !font.starts_with(&prefix) { *font = format!("{}{}", cfg.base_path, font); }
        }
        cfg.preload_font_list.retain(|font| seen.insert(font.clone()));
    }
    let deploy_target = if !opts.deploy_target_override.is_empty() {
        opts.deploy_target_override.to_ascii_lowercase()
    } else {
        cfg.deploy_target.to_ascii_lowercase()
    };

    // RT-06: strictly verify all intermediate ancestors for src_dir, public_dir, out_dir, and .click-cache
    // BEFORE touching staging dirs or deleting stale build dirs!
    check_rel_ancestors_no_symlink(project_dir, cfg.src_dir.as_str())?;
    check_rel_ancestors_no_symlink(project_dir, cfg.public_dir.as_str())?;
    check_rel_ancestors_no_symlink(project_dir, cfg.out_dir.as_str())?;
    check_rel_ancestors_no_symlink(project_dir, ".click-cache")?;

    let src_dir = format!("{}/{}", project_dir, cfg.src_dir);
    let pages_dir = format!("{}/pages", src_dir);
    let components_dir = format!("{}/components", src_dir);
    let layouts_dir = format!("{}/layouts", src_dir);
    let styles_dir = format!("{}/styles", src_dir);
    let public_dir = format!("{}/{}", project_dir, cfg.public_dir);
    let out_dir = format!("{}/{}", project_dir, cfg.out_dir);
    let cache_dir = format!("{}/.click-cache", project_dir);

    ensure_inside_root(project_dir, src_dir.as_str())?;
    ensure_inside_root(project_dir, public_dir.as_str())?;
    ensure_inside_root(project_dir, out_dir.as_str())?;
    ensure_inside_root(project_dir, cache_dir.as_str())?;
    check_rel_ancestors_no_symlink(project_dir, &format!("{}/pages", cfg.src_dir))?;
    check_rel_ancestors_no_symlink(project_dir, &format!("{}/components", cfg.src_dir))?;
    check_rel_ancestors_no_symlink(project_dir, &format!("{}/layouts", cfg.src_dir))?;
    check_rel_ancestors_no_symlink(project_dir, &format!("{}/styles", cfg.src_dir))?;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_dir = format!("{}.{}.{}.staging", out_dir, std::process::id(), nonce % 1_000_000);
    ensure_inside_root(project_dir, staging_dir.as_str())?;

    cleanup_stale_build_dirs(out_dir.as_str());
    let _ = std::fs::remove_dir_all(staging_dir.as_str());
    let _staging = StagingDir { path: staging_dir.clone() };
    std::fs::create_dir_all(staging_dir.as_str()).map_err(|e| format!("mkdir {}: {}", staging_dir, e))?;

    let components = match load_click_dir(components_dir.as_str()) { Ok(v) => Arc::new(v), Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); } };
    let layouts = match load_click_dir(layouts_dir.as_str()) { Ok(v) => Arc::new(v), Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); } };

    let mut global_style_files: Vec<String> = Vec::new();
    if let Err(e) = collect_files_no_symlinks(styles_dir.as_str(), false, &mut global_style_files) { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    global_style_files.sort();
    let mut global_css = String::new();
    let mut style_map_raw: HashMap<String, StyleChunk> = HashMap::new();
    let styles_prefix = format!("{}/", styles_dir.trim_end_matches('/'));
    for sf in &global_style_files {
        if sf.ends_with(".css") {
            let raw_c = std::fs::read_to_string(sf.as_str()).map_err(|e| {
                let _ = std::fs::remove_dir_all(staging_dir.as_str());
                format!("read {}: {}", sf, e)
            })?;
            let c = strip_bom(raw_c.as_str()).to_string();
            let rel_key = sf.strip_prefix(styles_prefix.as_str()).unwrap_or(sf.as_str());
            if !rel_key.contains('/') {
                style_map_raw.insert(rel_key.to_string(), StyleChunk::new(c.as_str()));
            }
            global_css.push_str(c.as_str());
            global_css.push('\n');
        }
    }
    let shared_css = Arc::new(StyleChunk::new(global_css.as_str()));
    let css_memo = Arc::new(CssMemo::new());
    // Pre-seed CssMemo with pre-parsed shared stylesheet ASTs (A3)
    if !shared_css.css.is_empty() {
        css_memo.seed_parsed(shared_css.hash.as_str(), Arc::clone(&shared_css.parsed));
    }
    for sc in style_map_raw.values() {
        if !sc.css.is_empty() {
            css_memo.seed_parsed(sc.hash.as_str(), Arc::clone(&sc.parsed));
        }
    }
    let shared_style_map = Arc::new(style_map_raw);
    let written_css_chunks = Arc::new(Mutex::new(HashSet::<String>::new()));

    // Cloudflare Pages/Workers compresses at edge automatically -> skip redundant sidecars to stay 4x below 20k-file cap (M8, E10)
    let emit_sidecars = cfg.precompress && deploy_target != "cloudflare";
    // Brotli and Gzip also measure pages for the IW10 budget when no sidecars are written
    let use_br = compress::has_tool("brotli");
    let use_zst = emit_sidecars && compress::has_tool("zstd");
    let use_gz = compress::has_tool("gzip");
    let fast_compress = opts.fast_compress;

    let mut all_findings: Vec<security::AuditFinding> = Vec::new();
    let mut share_refs: Vec<String> = Vec::new();
    if !cfg.site_url_explicit && deploy_target != "local" {
        all_findings.push(security::AuditFinding {
            severity: "info".to_string(),
            rule: "site-url".to_string(),
            message: "click.toml has no explicit site_url; canonicals and sitemap default to http://127.0.0.1:4321".to_string(),
        });
    }

    let (assets_copied, mut total_js_bytes, custom_headers) = match copy_and_audit_public_assets(
        public_dir.as_str(),
        staging_dir.as_str(),
        &cfg,
        emit_sidecars,
        use_br,
        use_zst,
        use_gz,
        fast_compress,
        cache_dir.as_str(),
        &mut all_findings,
        &mut share_refs,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(e);
        }
    };

    // A listed font that is not in the output would be a preload that always 404s
    for font in &cfg.preload_font_list {
        let rel = font.strip_prefix(&format!("{}/", cfg.base_path)).unwrap_or(font.as_str()).trim_start_matches('/');
        if !std::path::Path::new(&format!("{}/{}", staging_dir, rel)).is_file() {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("click.toml: preload_fonts lists '{}', but {}/{} does not exist", font, cfg.public_dir, rel));
        }
    }

    // Scripts that Click writes itself are the only ones a page may load without a script setting
    let modules = match wasm::build_modules(wasm::TOOL, project_dir, cache_dir.as_str(), staging_dir.as_str(), &cfg) {
        Ok(v) => Arc::new(v),
        Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    };
    cfg.generated_scripts = vec![primitives::persist_path(), wasm::binder_path()];
    let mut wasm_compress_queue: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    for m in modules.iter() {
        cfg.generated_scripts.push(m.loader.clone());
        cfg.generated_scripts.extend(m.alias.iter().cloned());
        total_js_bytes += std::fs::metadata(format!("{}{}", staging_dir, m.loader).as_str()).map(|f| f.len() as usize).unwrap_or(0);
        if emit_sidecars {
            wasm_compress_queue.push((format!("{}{}", staging_dir, m.loader), None));
            wasm_compress_queue.push((format!("{}{}", staging_dir, m.wasm), None));
            if let Some(ref alias_url) = m.alias {
                wasm_compress_queue.push((format!("{}{}", staging_dir, alias_url), None));
            }
        }
    }
    if emit_sidecars && !wasm_compress_queue.is_empty() {
        precompress_generated_parallel(wasm_compress_queue, use_br, use_zst, use_gz, cache_dir.as_str(), fast_compress);
    }
    for url in &mut cfg.generated_scripts { *url = format!("{}{}", cfg.base_path, url); }
    let shared_cfg = Arc::new(cfg.clone());

    // Classes that local scripts add at runtime must survive the CSS purge (lock-free ScriptRefs, A4)
    let script_refs = match load_script_refs(staging_dir.as_str(), &cfg) {
        Ok(v) => v,
        Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    };

    // Require readable pages directory (never silently replace a site with an empty build, P0.5)
    let mut page_files: Vec<String> = Vec::new();
    if let Err(e) = collect_files_no_symlinks(pages_dir.as_str(), true, &mut page_files) {
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        return Err(e);
    }

    let mut page_jobs: Vec<(String, String)> = Vec::new();
    let mut seen_routes: HashMap<String, String> = HashMap::new();
    let mut seen_out_files: HashMap<String, String> = HashMap::new();
    for pf in page_files {
        if !pf.ends_with(".click") && !pf.ends_with(".md") {
            continue;
        }
        let route = page_file_to_route(pages_dir.as_str(), pf.as_str(), cfg.trailing_slash.as_str());
        let out_key = route_to_out_file("", route.as_str(), cfg.trailing_slash.as_str()).to_ascii_lowercase();
        if let Some(prev) = seen_routes.get(&route) {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("route collision for '{}': both {} and {}", route, prev, pf));
        }
        if let Some(prev) = seen_out_files.get(&out_key) {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("case-insensitive output collision for '{}': both {} and {}", out_key, prev, pf));
        }
        seen_routes.insert(route.clone(), pf.clone());
        seen_out_files.insert(out_key, pf.clone());
        page_jobs.push((pf, route));
    }
    if page_jobs.is_empty() {
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        return Err(format!("no .click or .md pages found in {}", pages_dir));
    }

    let mut results: Vec<(usize, Result<PageBuildResult, String>)> = Vec::new();
    if page_jobs.len() <= 1 {
        for (idx, (pf, route)) in page_jobs.iter().enumerate() {
            results.push((idx, compile_single_page(
                project_dir, src_dir.as_str(), staging_dir.as_str(), cache_dir.as_str(),
                &cfg, pf.as_str(), route.as_str(), &components, &layouts,
                shared_css.as_ref(), shared_style_map.as_ref(), css_memo.as_ref(), written_css_chunks.as_ref(), script_refs.as_ref(), &modules,
                emit_sidecars, use_br, use_zst, use_gz, fast_compress,
            )));
        }
    } else {
        // Dynamic work-stealing page compilation queue via Arc<AtomicUsize> (A5)
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let workers = std::cmp::min(cpus.clamp(2, 16), page_jobs.len());
        let shared_jobs = Arc::new(page_jobs);
        let next_job = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let jobs_arc = Arc::clone(&shared_jobs);
            let next_arc = Arc::clone(&next_job);
            let p_dir = project_dir.to_string();
            let s_dir = src_dir.clone();
            let st_dir = staging_dir.clone();
            let c_dir = cache_dir.clone();
            let cfg_arc = Arc::clone(&shared_cfg);
            let comp_arc = Arc::clone(&components);
            let lay_arc = Arc::clone(&layouts);
            let css_arc = Arc::clone(&shared_css);
            let smap_arc = Arc::clone(&shared_style_map);
            let memo_arc = Arc::clone(&css_memo);
            let wcss_arc = Arc::clone(&written_css_chunks);
            let refs_arc = script_refs.clone();
            let mods_arc = Arc::clone(&modules);
            handles.push(thread::spawn(move || {
                let mut local_res: Vec<(usize, Result<PageBuildResult, String>)> = Vec::new();
                loop {
                    let idx = next_arc.fetch_add(1, Ordering::Relaxed);
                    if idx >= jobs_arc.len() {
                        break;
                    }
                    let (ref pf, ref route) = jobs_arc[idx];
                    local_res.push((idx, compile_single_page(
                        p_dir.as_str(), s_dir.as_str(), st_dir.as_str(), c_dir.as_str(),
                        cfg_arc.as_ref(), pf.as_str(), route.as_str(),
                        &comp_arc, &lay_arc, css_arc.as_ref(),
                        smap_arc.as_ref(), memo_arc.as_ref(), wcss_arc.as_ref(), refs_arc.as_ref(), &mods_arc,
                        emit_sidecars, use_br, use_zst, use_gz, fast_compress,
                    )));
                }
                local_res
            }));
        }
        for h in handles {
            match h.join() {
                Ok(mut v) => results.append(&mut v),
                Err(_) => results.push((usize::MAX, Err("page compiler worker panicked".to_string()))),
            }
        }
    }
    // Sort by original input index so findings, share_refs, and Early Hints are 100% deterministic
    results.sort_by_key(|(idx, _)| *idx);

    let mut built_pages: Vec<BuiltPage> = Vec::new();
    let mut page_hint_metas: Vec<(bool, Option<String>, Vec<String>, bool)> = Vec::new();
    let mut total_raw_html: usize = 0;
    let mut total_br_html: usize = 0;
    let (mut persist, mut binder) = (false, false);

    for (_, r) in results {
        match r {
            Ok(mut res) => {
                total_raw_html += res.page.raw_bytes;
                total_br_html += res.page.transfer.as_ref().map(|t| t.bytes).unwrap_or(res.page.raw_bytes);
                all_findings.append(&mut res.findings);
                share_refs.append(&mut res.share_refs);
                persist = persist || res.persist;
                binder = binder || res.binder;
                page_hint_metas.push((
                    is_not_found_route(res.page.route.as_str()),
                    res.external_css_url,
                    res.preload_fonts,
                    res.persist,
                ));
                built_pages.push(res.page);
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(staging_dir.as_str());
                return Err(e);
            }
        }
    }
    built_pages.sort_by(|a, b| a.route.cmp(&b.route));

    let mut gen_compress_queue: Vec<(String, Option<Vec<u8>>)> = Vec::new();

    for (used, url, js) in [(persist, primitives::persist_path(), primitives::PERSIST_JS), (binder, wasm::binder_path(), wasm::BINDER_JS)] {
        if !used { continue; }
        let path = format!("{}{}", staging_dir, url);
        ensure_parent(path.as_str())?;
        std::fs::write(path.as_str(), js).map_err(|e| format!("write {}: {}", path, e))?;
        if emit_sidecars {
            gen_compress_queue.push((path, Some(js.as_bytes().to_vec())));
        }
        total_js_bytes += js.len();
        cfg.own_scripts = true;
    }

    let not_found_out = format!("{}/404.html", staging_dir);
    if std::fs::metadata(not_found_out.as_str()).is_err() {
        let default_404 = format!(
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>404 Not Found — {}</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#070a0f;color:#f4f7fb;font-family:system-ui,-apple-system,sans-serif}}main{{text-align:center;padding:2rem}}a{{color:#38bdf8}}</style></head><body><main id=\"main-content\"><h1>404 — Page Not Found</h1><p><a href=\"/\">Return home</a></p></main></body></html>",
            security::escape_html(cfg.default_lang.as_str()),
            security::escape_html(cfg.name.as_str())
        );
        std::fs::write(not_found_out.as_str(), default_404.as_bytes()).map_err(|e| format!("write 404.html: {}", e))?;
        if emit_sidecars {
            gen_compress_queue.push((not_found_out, Some(default_404.into_bytes())));
        }
    }

    if cfg.generate_sitemap {
        let excluded: HashSet<&str> = built_pages.iter().filter(|p| p.noindex || is_not_found_route(&p.route))
            .map(|p| p.route.trim_end_matches('/')).collect();
        let has_alts = built_pages.iter().any(|p| !p.alternates.is_empty());
        let mut sm = if has_alts {
            String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n")
        } else {
            String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
        };
        for p in &built_pages {
            if is_not_found_route(p.route.as_str()) || p.noindex {
                continue;
            }
            let loc = if p.route == "/" { format!("{}{}/", cfg.site_url, cfg.base_path) } else { format!("{}{}{}", cfg.site_url, cfg.base_path, p.route) };
            if p.alternates.is_empty() && p.lastmod.is_empty() {
                sm.push_str(&format!("  <url><loc>{}</loc></url>\n", security::escape_html(loc.as_str())));
            } else {
                sm.push_str(&format!("  <url>\n    <loc>{}</loc>\n", security::escape_html(loc.as_str())));
                if !p.lastmod.is_empty() {
                    sm.push_str(&format!("    <lastmod>{}</lastmod>\n", security::escape_html(p.lastmod.as_str())));
                }
                for (lang_k, href_v) in &p.alternates {
                    if !is_valid_alternate(lang_k.as_str(), href_v.as_str()) { continue; }
                    if excluded_alternate(href_v, &cfg, &excluded) { continue; }
                    sm.push_str(&format!(
                        "    <xhtml:link rel=\"alternate\" hreflang=\"{}\" href=\"{}\"/>\n",
                        security::escape_html(lang_k.as_str()),
                        security::escape_html(href_v.as_str())
                    ));
                }
                sm.push_str("  </url>\n");
            }
        }
        sm.push_str("</urlset>\n");
        let sm_path = format!("{}/sitemap.xml", staging_dir);
        if std::path::Path::new(&sm_path).is_file() {
            all_findings.push(security::AuditFinding {
                severity: "warn".to_string(), rule: "sitemap-override".to_string(),
                message: format!("generated sitemap replaces {}/sitemap.xml; set build.sitemap = false to keep yours", cfg.public_dir),
            });
        }
        std::fs::write(sm_path.as_str(), sm.as_bytes()).map_err(|e| format!("write sitemap: {}", e))?;
        if emit_sidecars {
            gen_compress_queue.push((sm_path, Some(sm.into_bytes())));
        }
    }

    if cfg.generate_rss {
        let mut rss = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\">\n<channel>\n  <title>{}</title>\n  <link>{}/</link>\n  <description>{}</description>\n",
            security::escape_html(cfg.name.as_str()),
            security::escape_html(cfg.site_url.as_str()),
            security::escape_html(cfg.name.as_str()),
        );
        for p in &built_pages {
            if is_not_found_route(p.route.as_str()) { continue; }
            let link = if p.route == "/" { format!("{}{}/", cfg.site_url, cfg.base_path) } else { format!("{}{}{}", cfg.site_url, cfg.base_path, p.route) };
            rss.push_str(&format!(
                "  <item>\n    <title>{}</title>\n    <link>{}</link>\n    <description>{}</description>\n  </item>\n",
                security::escape_html(p.title.as_str()),
                security::escape_html(link.as_str()),
                security::escape_html(p.description.as_str()),
            ));
        }
        rss.push_str("</channel>\n</rss>\n");
        let rss_path = format!("{}/rss.xml", staging_dir);
        std::fs::write(rss_path.as_str(), rss.as_bytes()).map_err(|e| format!("write rss.xml: {}", e))?;
        if emit_sidecars {
            gen_compress_queue.push((rss_path, Some(rss.into_bytes())));
        }
    }

    let robots_path = format!("{}/robots.txt", staging_dir);
    if cfg.generate_robots {
        if let Ok(existing) = std::fs::read_to_string(robots_path.as_str()) {
            // Rewrite ported Astro `sitemap-index.xml` reference to Click's `sitemap.xml` (M9)
            if cfg.generate_sitemap && existing.contains("sitemap-index.xml") {
                let updated = existing.replace("sitemap-index.xml", "sitemap.xml");
                std::fs::write(robots_path.as_str(), updated.as_bytes()).map_err(|e| format!("write robots.txt: {}", e))?;
                if emit_sidecars {
                    gen_compress_queue.push((robots_path, Some(updated.into_bytes())));
                }
            }
        } else {
            // Sanitize robots.txt sitemap URL against CR/LF/control injection (RT-08)
            let clean_site: String = cfg.site_url.chars().filter(|c| !c.is_control()).collect();
            let clean_bp: String = cfg.base_path.chars().filter(|c| !c.is_control()).collect();
            let robots = format!("User-agent: *\nAllow: /\nSitemap: {}{}/sitemap.xml\n", clean_site, clean_bp);
            std::fs::write(robots_path.as_str(), robots.as_bytes()).map_err(|e| format!("write robots.txt: {}", e))?;
            if emit_sidecars {
                gen_compress_queue.push((robots_path, Some(robots.into_bytes())));
            }
        }
    }

    // Parallel compression of generated scripts/404/sitemap/rss/robots (A5, B9)
    if emit_sidecars && !gen_compress_queue.is_empty() {
        precompress_generated_parallel(gen_compress_queue, use_br, use_zst, use_gz, cache_dir.as_str(), fast_compress);
    }

    let site_headers = custom_headers.as_deref().unwrap_or("");
    let manifest_csp = if deploy_target == "aws" { Some(security::build_csp_ex(&cfg, true)) } else { None };
    if manifest_csp.is_some() && security::has_other_headers(site_headers) {
        all_findings.push(security::AuditFinding {
            severity: "info".to_string(), rule: "headers-aws".to_string(),
            message: "aws-deploy-manifest.json takes only Cache-Control from public/_headers; set other headers in CloudFront".to_string(),
        });
    }
    if !cfg.generate_cf_headers && deploy_target != "aws" {
        if let Some(f) = security::header_rules_finding(site_headers, false) { all_findings.push(f); }
    }

    // Single staging directory walk reused for _headers and AWS manifest (A2)
    let mut staged_files: Option<Vec<String>> = None;
    if cfg.generate_cf_headers && deploy_target != "aws" {
        let mut staged: Vec<String> = Vec::new();
        collect_files_no_symlinks(staging_dir.as_str(), true, &mut staged)?;
        let assets: Vec<String> = staged.iter().filter_map(|f| f.strip_prefix(staging_dir.as_str())).map(|f| f.to_string()).collect();
        let share_rules = security::share_image_rules(&assets, &share_refs, &cfg);
        let early_hints = collect_early_hints(&page_hint_metas, &cfg);
        let (cf_headers, mut header_findings) = security::cloudflare_headers_with_hints(&cfg, &assets, &share_rules, &early_hints, custom_headers.as_deref());
        all_findings.append(&mut header_findings);
        let h_path = format!("{}/_headers", staging_dir);
        std::fs::write(h_path.as_str(), cf_headers.as_bytes()).map_err(|e| format!("write _headers: {}", e))?;
        staged_files = Some(staged);
    }

    match crate::guards::run(project_dir, staging_dir.as_str(), &cfg, manifest_csp.as_deref()) {
        Ok(mut found) => all_findings.append(&mut found),
        Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    }

    match crate::guards::weigh_pages(staging_dir.as_str(), &cfg, &mut built_pages) {
        Ok(mut found) => all_findings.append(&mut found),
        Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    }

    // Emit AWS S3 + CloudFront deployment manifest when targeting AWS (M3, E10)
    if let Some(csp) = &manifest_csp {
        let site_cache = security::SiteCacheRules::new(site_headers, &cfg);
        let all_staged = match staged_files {
            Some(v) => v,
            None => {
                let mut v: Vec<String> = Vec::new();
                collect_files_no_symlinks(staging_dir.as_str(), true, &mut v)?;
                v
            }
        };
        let mut objects: Vec<serde_json::Value> = Vec::new();
        let st_prefix = format!("{}/", staging_dir.trim_end_matches('/'));
        for f in &all_staged {
            let rel = f.strip_prefix(st_prefix.as_str()).unwrap_or(f.as_str());
            if rel.ends_with(".br") || rel.ends_with(".zst") || rel.ends_with(".gz") {
                continue;
            }
            let cache_ctrl = match site_cache.get(&crate::guards::file_url(rel, &cfg)) {
                Some(own) => if own.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(own) },
                None => serde_json::Value::String(security::framework_cache_control(&format!("/{}", rel)).unwrap_or("public, max-age=0, must-revalidate").to_string()),
            };
            objects.push(serde_json::json!({
                "key": rel,
                "content_type": mime_for_aws(rel),
                "cache_control": cache_ctrl,
                "has_br": std::fs::metadata(format!("{}.br", f).as_str()).is_ok(),
                "has_gz": std::fs::metadata(format!("{}.gz", f).as_str()).is_ok(),
            }));
        }
        let aws_manifest = serde_json::json!({
            "framework": "click",
            "version": crate::update::VERSION,
            "target": "aws-s3-cloudfront",
            "security_headers": {
                "Content-Security-Policy": csp,
                "Strict-Transport-Security": if !cfg.hsts { serde_json::Value::Null } else if cfg.hsts_preload { serde_json::Value::String("max-age=63072000; includeSubDomains; preload".to_string()) } else { serde_json::Value::String("max-age=31536000".to_string()) },
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": security::permissions_policy(&cfg),
                "Cross-Origin-Opener-Policy": security::opener_policy(&cfg),
            },
            "objects": objects,
        });
        let aws_path = format!("{}/aws-deploy-manifest.json", staging_dir);
        std::fs::write(aws_path.as_str(), serde_json::to_string_pretty(&aws_manifest).unwrap_or_else(|_| "{}".to_string()))
            .map_err(|e| format!("write aws-deploy-manifest.json: {}", e))?;
    }

    let mut routes_json: Vec<serde_json::Value> = Vec::new();
    for p in &built_pages {
        routes_json.push(serde_json::json!({
            "route": p.route,
            "raw_bytes": p.raw_bytes,
            "br_bytes": if p.br_ok { Some(p.br_bytes) } else { None },
            "zst_bytes": if p.zst_ok { Some(p.zst_bytes) } else { None },
            "gz_bytes": if p.gz_ok { Some(p.gz_bytes) } else { None },
            "transfer_bytes": p.transfer.as_ref().map(|t| t.bytes),
            "transfer_codec": p.transfer.as_ref().map(|t| t.codec),
            "css_bytes": p.css_bytes,
            "js_bytes": p.js_bytes,
            "wasm_bytes": p.wasm_bytes,
            "etag": p.etag
        }));
    }
    let duration_ms = t0.elapsed().as_millis() as u64;
    let manifest = serde_json::json!({
        "framework": "click",
        "version": crate::update::VERSION,
        "deploy_target": deploy_target,
        "duration_ms": duration_ms,
        "total_js_bytes": total_js_bytes,
        "script_mode": script_mode(&cfg),
        "pages": routes_json
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".to_string());
    // Defer writing cache ownership record until AFTER out_dir ownership is verified & published
    if deploy_target != "cloudflare" {
        let manifest_path = format!("{}/click-manifest.json", staging_dir);
        std::fs::write(manifest_path.as_str(), manifest_text.as_str())
            .map_err(|e| format!("write click-manifest.json: {}", e))?;
    }
    std::fs::write(format!("{}/.click-owned", staging_dir).as_str(), "click\n")
        .map_err(|e| format!("write .click-owned: {}", e))?;
    // The ownership marker is for the next local build; keep it out of the Cloudflare upload
    if deploy_target == "cloudflare" {
        let site_ignore = format!("{}/.assetsignore", public_dir);
        let mut ignore = String::new();
        if std::fs::symlink_metadata(site_ignore.as_str()).is_ok() {
            let read = check_rel_ancestors_no_symlink(public_dir.as_str(), ".assetsignore")
                .and_then(|_| ensure_inside_root(project_dir, site_ignore.as_str()))
                .and_then(|_| std::fs::read_to_string(site_ignore.as_str()).map_err(|e| format!("read {}: {}", site_ignore, e)));
            match read {
                Ok(text) => ignore = strip_bom(text.as_str()).trim_end().to_string(),
                Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
            }
            if !ignore.is_empty() { ignore.push('\n'); }
        }
        // Ignore patterns are ordered: a later negation can undo an earlier exclusion.
        if ignore.lines().last() != Some(".click-owned") { ignore.push_str(".click-owned\n"); }
        std::fs::write(format!("{}/.assetsignore", staging_dir).as_str(), ignore.as_str())
            .map_err(|e| format!("write .assetsignore: {}", e))?;
    }

    all_findings.append(&mut crate::guards::asset_sizes(project_dir, staging_dir.as_str(), deploy_target.as_str())?);

    // Evaluate BOTH audit errors AND strict warnings BEFORE publishing output (P0.3)
    let error_count = all_findings.iter().filter(|f| f.severity == "error").count();
    let warn_count = all_findings.iter().filter(|f| f.severity == "warn").count();
    if (opts.fail_on_audit_error && error_count > 0) || (opts.fail_on_warning && warn_count > 0) {
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        let mut msg = format!("build failed security/a11y audit ({} errors, {} warnings):\n", error_count, warn_count);
        for f in &all_findings {
            if f.severity == "error" || (opts.fail_on_warning && f.severity == "warn") {
                msg.push_str(&format!("  [{}] [{}] {}\n", f.severity.to_uppercase(), f.rule, f.message));
            }
        }
        return Err(msg);
    }

    // Keep compression cache bounded so it never accumulates unbounded debris (L1, RT-09)
    let cache_cap = std::cmp::max(4000usize, built_pages.len().saturating_mul(6));
    compress::prune_cache(cache_dir.as_str(), cache_cap);
    compress::prune_cache(&format!("{}/wasm", cache_dir), wasm::CACHE_ENTRIES);

    if !opts.publish_output {
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        return Ok(BuildReport {
            pages: built_pages,
            assets_copied,
            duration_ms,
            findings: all_findings,
            total_raw_html,
            total_br_html,
            total_js_bytes,
            script_mode: script_mode(&cfg),
        });
    }

    // Guard: refuse symlinked out_dir (RT-06, RT-16) and refuse to overwrite an existing non-empty out_dir not owned by Click
    check_rel_ancestors_no_symlink(project_dir, cfg.out_dir.as_str())?;
    ensure_inside_root(project_dir, out_dir.as_str())?;
    let had_prev = match std::fs::symlink_metadata(out_dir.as_str()) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                let _ = std::fs::remove_dir_all(staging_dir.as_str());
                return Err(format!("refused symlink out_dir: {}", out_dir));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("stat {}: {}", out_dir, e));
        }
    };
    if had_prev {
        let manifest_marker = format!("{}/click-manifest.json", out_dir);
        let dot_marker = format!("{}/.click-owned", out_dir);
        let is_empty_dir = std::fs::read_dir(out_dir.as_str()).map(|mut rd| rd.next().is_none()).unwrap_or(false);
        let marker_ok = |p: &str| {
            std::fs::symlink_metadata(p).map(|m| !m.file_type().is_symlink() && m.is_file()).unwrap_or(false)
        };
        let looks_like_click = marker_ok(manifest_marker.as_str()) || marker_ok(dot_marker.as_str());
        if !is_empty_dir && !looks_like_click {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("refused to overwrite non-empty out_dir '{}' without click-manifest.json", out_dir));
        }
    }

    let prev_dir = format!("{}.{}.{}.prev", out_dir, std::process::id(), nonce % 1_000_000);
    let _ = std::fs::remove_dir_all(prev_dir.as_str());
    if had_prev {
        if let Err(e) = rename_with_retry(out_dir.as_str(), prev_dir.as_str()) {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("swap out_dir {}: {}", out_dir, e));
        }
    }
    if let Err(e) = rename_with_retry(staging_dir.as_str(), out_dir.as_str()) {
        let mut rb_note = String::new();
        if had_prev {
            if let Err(rbe) = rename_with_retry(prev_dir.as_str(), out_dir.as_str()) {
                rb_note = format!(" (rollback from {} also failed: {})", prev_dir, rbe);
            }
        }
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        return Err(format!("publish {}: {}{}", out_dir, e, rb_note));
    }
    if had_prev {
        let _ = std::fs::remove_dir_all(prev_dir.as_str());
    }

    // RT-06 / RT-09: verify .click-cache and last-manifest.json are non-symlinks inside project_dir before writing
    if check_rel_ancestors_no_symlink(project_dir, ".click-cache").is_ok()
        && ensure_inside_root(project_dir, cache_dir.as_str()).is_ok()
    {
        let _ = std::fs::create_dir_all(cache_dir.as_str());
        let lm_path = format!("{}/last-manifest.json", cache_dir);
        if check_no_symlink_path(lm_path.as_str()).is_ok() {
            let _ = std::fs::write(lm_path.as_str(), manifest_text.as_str());
        }
    }

    for bp in &mut built_pages {
        if let Some(rest) = bp.out_path.strip_prefix(staging_dir.as_str()) {
            bp.out_path = format!("{}{}", out_dir, rest);
        }
    }
    Ok(BuildReport {
        pages: built_pages,
        assets_copied,
        duration_ms,
        findings: all_findings,
        total_raw_html,
        total_br_html,
        total_js_bytes,
        script_mode: script_mode(&cfg),
    })
}

fn escape_style_close(css: &str) -> String {
    let b = css.as_bytes();
    if find_ascii_ci(b, 0, b"</style").is_none() {
        return css.to_string();
    }
    let mut out = String::with_capacity(css.len() + 16);
    let mut pos = 0;
    while let Some(abs) = find_ascii_ci(b, pos, b"</style") {
        out.push_str(&css[pos..abs]);
        out.push_str("<\\/style");
        pos = abs + 7;
    }
    out.push_str(&css[pos..]);
    out
}

#[test]
fn test_review_builder_parent_root_and_form_optout() {
    // `click build ../<dir>` must allow paths inside a `../` project root while rejecting `..` inside root
    let sc = crate::port_render::create_scratch_dir("builder-rel-root").expect("scratch");
    let site_dir = format!("{}/site", sc.path);
    let src_dir = format!("{}/src", site_dir);
    std::fs::create_dir_all(src_dir.as_str()).unwrap();
    let rel_root = format!("{}/../site", site_dir);
    let rel_src = format!("{}/src", rel_root);
    let rel_new_dist = format!("{}/dist/sub", rel_root);
    let rel_escape = format!("{}/src/../../outside", rel_root);
    assert!(ensure_inside_root(rel_root.as_str(), rel_src.as_str()).is_ok());
    assert!(ensure_inside_root(rel_root.as_str(), rel_new_dist.as_str()).is_ok());
    assert!(ensure_inside_root(rel_root.as_str(), rel_escape.as_str()).is_err());

    // `data-click-no-form-rewrite` must prevent form action injection
    let mut cfg = SiteConfig::defaults();
    cfg.forms.insert("default".to_string(), "https://api.example.com/submit".to_string());
    let html = r#"<form data-click-no-form-rewrite="1"><input name="x"></form><form><button>Go</button></form>"#;
    let out = apply_configured_forms(html, "/", &cfg);
    assert!(out.contains(r#"<form data-click-no-form-rewrite="1">"#), "opt-out form rewritten: {}", out);
    assert!(out.contains(r#"<form action="https://api.example.com/submit" method="post">"#), "normal form not rewritten: {}", out);
}
