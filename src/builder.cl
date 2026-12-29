// Click site compiler: atomic staging builds, symlink-escape rejection, parallel page builds,
// public HTML/SVG security auditing, route collision detection, deploy-target profiles
// (local/Cloudflare/AWS), and Brotli-11/Zstd-19/Gzip-9 precompression.

use std::collections::{HashMap, HashSet};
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

pub fn check_rel_ancestors_no_symlink(base: &str, rel: &str) -> Result<(), String> {
    let mut cur = base.to_string();
    for seg in rel.split('/') {
        if seg.is_empty() { continue; }
        if !is_safe_path_segment(seg) {
            return Err(format!("unsafe or non-portable path segment '{}' in '{}'", seg, rel));
        }
        cur = format!("{}/{}", cur, seg);
        check_no_symlink_path(cur.as_str())?;
    }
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

/// Compare local alternate URLs with the same routes omitted from <loc>. Never
/// suppress another site's language variant just because its path matches.
fn excluded_alternate(href: &str, cfg: &SiteConfig, excluded: &HashSet<&str>) -> bool {
    let url = href.split(['?', '#']).next().unwrap_or("");
    let path = if url.starts_with('/') && !url.starts_with("//") { url }
        else if url.get(..cfg.site_url.len()).map(|s| s.eq_ignore_ascii_case(&cfg.site_url)).unwrap_or(false) {
            &url[cfg.site_url.len()..]
        } else { return false; };
    if !path.is_empty() && !path.starts_with('/') { return false; }
    let Some(route) = path.strip_prefix(&cfg.base_path) else { return false; };
    if !route.is_empty() && !route.starts_with('/') { return false; }
    let key = route.trim_end_matches('/');
    is_not_found_route(key) || key.ends_with("/404") || excluded.contains(key)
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
    let mut pos: usize = 0;
    while pos < form_body.len() {
        let Some(rel) = form_body[pos..].find('<') else {
            out.push_str(&form_body[pos..]);
            break;
        };
        let s = pos + rel;
        out.push_str(&form_body[pos..s]);
        let Some(gt) = find_tag_end_quoted(form_body, s) else {
            out.push_str(&form_body[s..]);
            break;
        };
        let tag = &form_body[s..gt + 1];
        let tlow = tag.to_ascii_lowercase();
        if tlow.starts_with("<button")
            && (tlow.contains("type=\"submit\"") || tlow.contains("type='submit'") || tlow.contains("type=submit"))
            && !tag_has_exact_attr(tag, "data-click-keep-disabled")
        {
            out.push_str(strip_exact_disabled_attr(tag).as_str());
        } else if (tlow.starts_with("<input") || tlow.starts_with("<textarea") || tlow.starts_with("<select"))
            && !tag_has_exact_attr(tag, "name") && tag_has_exact_attr(tag, "id")
        {
            if let Some(ip) = tlow.find(" id=\"") {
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
        let low_rest = html[pos..].to_ascii_lowercase();
        let Some(rel) = low_rest.find("<form") else {
            out.push_str(&html[pos..]);
            break;
        };
        let s = pos + rel;
        let after = s + 5;
        let ok_b = after >= html.len() || matches!(html.as_bytes()[after], b' ' | b'\t' | b'\n' | b'\r' | b'>');
        if !ok_b {
            out.push_str(&html[pos..after]);
            pos = after;
            continue;
        }
        let Some(gt) = find_tag_end_quoted(html, s) else {
            out.push_str(&html[pos..]);
            break;
        };
        let open_tag = &html[s..gt + 1];
        out.push_str(&html[pos..s]);
        let body_s = gt + 1;
        let close_rel = html[body_s..].to_ascii_lowercase().find("</form>");
        let (body_e, next_pos) = match close_rel {
            Some(r) => (body_s + r, body_s + r + 7),
            None => (html.len(), html.len()),
        };
        let form_body = &html[body_s..body_e];
        let should_rewrite = !tag_has_exact_attr(open_tag, "action")
            && !tag_has_exact_attr(open_tag, "data-click-no-form-rewrite");
        if should_rewrite {
            let mut patched = open_tag[..open_tag.len() - 1].to_string();
            patched.push_str(&format!(" action=\"{}\"", safe_action));
            if !tag_has_exact_attr(open_tag, "method") {
                patched.push_str(" method=\"post\"");
            }
            let fb_low = form_body.to_ascii_lowercase();
            let has_file = fb_low.contains("type=\"file\"")
                || fb_low.contains("type='file'")
                || fb_low.contains("type=file ")
                || fb_low.contains("type=file>")
                || fb_low.contains("type=file/");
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
        if close_rel.is_some() {
            out.push_str("</form>");
        }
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
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".css")
        || lower.ends_with(".svg")
        || lower.ends_with(".xml")
        || lower.ends_with(".txt")
        || lower.ends_with(".json")
        || lower.ends_with(".webmanifest")
        || lower.ends_with(".csv")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".wasm")
}

fn mime_for_aws(path: &str) -> &'static str {
    let l = path.to_ascii_lowercase();
    if l.ends_with(".html") || l.ends_with(".htm") { "text/html; charset=utf-8" }
    else if l.ends_with(".css") { "text/css; charset=utf-8" }
    else if l.ends_with(".svg") { "image/svg+xml" }
    else if l.ends_with(".webp") { "image/webp" }
    else if l.ends_with(".avif") { "image/avif" }
    else if l.ends_with(".png") { "image/png" }
    else if l.ends_with(".jpg") || l.ends_with(".jpeg") { "image/jpeg" }
    else if l.ends_with(".gif") { "image/gif" }
    else if l.ends_with(".ico") { "image/x-icon" }
    else if l.ends_with(".woff2") { "font/woff2" }
    else if l.ends_with(".woff") { "font/woff" }
    else if l.ends_with(".ttf") { "font/ttf" }
    else if l.ends_with(".otf") { "font/otf" }
    else if l.ends_with(".mp4") { "video/mp4" }
    else if l.ends_with(".webm") { "video/webm" }
    else if l.ends_with(".mp3") { "audio/mpeg" }
    else if l.ends_with(".xml") { "application/xml; charset=utf-8" }
    else if l.ends_with(".json") || l.ends_with(".webmanifest") { "application/json; charset=utf-8" }
    else if l.ends_with(".txt") { "text/plain; charset=utf-8" }
    else if l.ends_with(".pdf") { "application/pdf" }
    else if l.ends_with(".js") || l.ends_with(".mjs") { "application/javascript; charset=utf-8" }
    else if l.ends_with(".wasm") { "application/wasm" }
    else { "application/octet-stream" }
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
    let mut count: usize = 0;
    let mut js_bytes: usize = 0;
    let mut custom_headers: Option<String> = None;

    for src in files {
        let rel = src.strip_prefix(public_dir).unwrap_or(src.as_str()).trim_start_matches('/');
        for seg in rel.split('/') {
            if !is_safe_path_segment(seg) {
                return Err(format!("public/{}: unsafe or non-portable filename segment '{}'", rel, seg));
            }
        }
        let lower = rel.to_ascii_lowercase();
        if rel == "_headers" {
            // Capture user-provided public/_headers so it merges into the generated Click headers (H11)
            let user_h = std::fs::read_to_string(src.as_str())
                .map_err(|e| format!("read {}: {}", src, e))?;
            custom_headers = Some(strip_bom(user_h.as_str()).to_string());
            if cfg.generate_cf_headers { continue; }
        }

        let dst = format!("{}/{}", out_dir, rel);
        ensure_parent(dst.as_str())?;

        if lower.ends_with(".js") || lower.ends_with(".mjs") {
            let bytes = std::fs::read(src.as_str()).map_err(|e| format!("read {}: {}", src, e))?;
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
        } else if lower.ends_with(".html") || lower.ends_with(".htm") || lower.ends_with(".svg") || lower.ends_with(".xml") || lower.ends_with(".xhtml") {
            let bytes = std::fs::read(src.as_str()).map_err(|e| format!("read {}: {}", src, e))?;
            // Reject invalid UTF-8 in public markup instead of lossy-auditing different bytes than published (P1.16)
            match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    if lower.ends_with(".html") || lower.ends_with(".htm") { share_refs.append(&mut security::share_image_refs(&text)); }
                    let mut af = security::audit_markup_asset(&format!("/{}", rel), text, cfg);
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
        } else {
            // Stream-copy non-markup binary/media files directly without loading multi-hundred-MiB media into RAM (E3)
            std::fs::copy(src.as_str(), dst.as_str()).map_err(|e| format!("copy {} -> {}: {}", src, dst, e))?;
        }

        if emit_sidecars && is_compressible_asset(rel) {
            let _ = compress::precompress_file_ex(dst.as_str(), use_br, use_zst, use_gz, cache_dir, fast_compress);
        }
        count += 1;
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
}

/// A shared stylesheet, trimmed and hashed once for the whole build.
struct StyleChunk {
    css: String,
    hash: String,
}

impl StyleChunk {
    fn new(css: &str) -> StyleChunk {
        let css = css.trim().to_string();
        let hash = std::crypto::sha256::str(css.as_str());
        StyleChunk { css, hash }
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

/// Goes right before the link of an external stylesheet. A script that reads layout while that file loads makes
/// WebKit style the page with browser defaults, and every transition then runs from them. Elements inside a
/// `display: none` body have no style to start from. If the file never arrives, the animation shows the page
/// after three seconds. Where the animation does not run, the property is unset and the body is visible.
const STYLE_GATE: &str = "<style>@layer click-gate{html{animation:click-gate 1ms 3s both}body{display:var(--click-gate)}}@keyframes click-gate{0%{--click-gate:none}to{--click-gate:block}}</style>";
/// Undoes the gate from inside the stylesheet. `revert-layer` gives way to any `display` the site sets, layered or not.
const STYLE_GATE_RELEASE: &str = "@layer click-gate{html{animation:revert-layer}body{display:revert-layer}}";

/// First in the file, so an unclosed block in the site's CSS cannot swallow it; last when the file has
/// `@import` or `@namespace`, which browsers ignore after other rules.
fn release_style_gate(css: &str) -> String {
    let lower = css.to_ascii_lowercase();
    if lower.contains("@import") || lower.contains("@namespace") {
        format!("{}\n{}", css, STYLE_GATE_RELEASE)
    } else if lower.starts_with("@charset") {
        let end = css.find(';').map(|i| i + 1).unwrap_or(0);
        format!("{}{}{}", &css[..end], STYLE_GATE_RELEASE, &css[end..])
    } else {
        format!("{}{}", STYLE_GATE_RELEASE, css)
    }
}

fn finish_css(css: String, cfg: &SiteConfig) -> PageCss {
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
        let css = release_style_gate(css.as_str());
        let bytes = css.len();
        let file_hash = std::crypto::sha256::str(css.as_str())[..12].to_string();
        let tag = format!("{}<link rel=\"stylesheet\" href=\"{}/_click/style.{}.css\">", STYLE_GATE, cfg.base_path, file_hash);
        PageCss { file_text: css, file_hash, bytes, tag, auto_font }
    }
}

/// Where the page stylesheet goes: before the first script of the head, so a script that reads layout never
/// sees the browser's default styles (WebKit then animates every transition from them). At the end of the
/// head when other styles follow that script, which keeps the cascade order the author wrote.
pub fn stylesheet_position(html: &str) -> usize {
    let Some(end) = html.find("</head>") else { return 0; };
    let head = html[..end].to_ascii_lowercase();
    let mut at = 0usize;
    while let Some(offset) = head[at..].find('<') {
        let pos = at + offset;
        let rest = &head[pos..];
        if rest.starts_with("<!--") {
            let Some(close) = rest.find("-->") else { return end; };
            at = pos + close + 3;
            continue;
        }
        if rest.starts_with("<script") {
            let tag = &rest[..rest.find('>').unwrap_or(rest.len())];
            // JSON-LD, import maps and speculation rules are data: they never read layout.
            if !tag.contains("json") && !tag.contains("importmap") && !tag.contains("speculationrules") {
                return if rest.contains("<style") || rest.contains("stylesheet") { end } else { pos };
            }
            let Some(close) = rest.find("</script") else { return end; };
            at = pos + close + 8;
            continue;
        }
        at = pos + 1;
    }
    end
}

type CssCell = Arc<OnceLock<PageCss>>;

/// Finished stylesheets of one build, by the ordered digests of their sources. Base path and options are
/// the same for the whole build. Used only without the purge, whose result depends on each page.
struct CssMemo {
    cells: Mutex<HashMap<String, CssCell>>,
}

impl CssMemo {
    fn new() -> CssMemo {
        CssMemo { cells: Mutex::new(HashMap::new()) }
    }

    /// The caller fills the cell after the lock is released, so other stylesheets never wait for it.
    fn cell(&self, style_hashes: &[String]) -> CssCell {
        let key = style_hashes.join(",");
        let mut cells = self.cells.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cell) = cells.get(&key) { return Arc::clone(cell); }
        let cell: CssCell = Arc::new(OnceLock::new());
        cells.insert(key, Arc::clone(&cell));
        cell
    }
}

fn compile_single_page(
    project_dir: &str,
    src_dir: &str,
    staging_dir: &str,
    cache_dir: &str,
    cfg: &SiteConfig,
    pf: &str,
    route: &str,
    components: &HashMap<String, ParsedDoc>,
    layouts: &HashMap<String, ParsedDoc>,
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
    ctx.components = components.clone();
    ctx.layouts = layouts.clone();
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
        let Some(layout_doc) = layouts.get(layout_name).cloned() else {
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
            let hpath = format!("{}/head/{}", src_dir, nm);
            check_no_symlink_path(hpath.as_str())?;
            let hsrc = std::fs::read_to_string(hpath.as_str())
                .map_err(|e| format!("read head_file {}: {}", hpath, e))?;
            if let Some(pos) = final_html.find("</head>") {
                final_html = format!("{}{}{}", &final_html[..pos], strip_bom(hsrc.as_str()), &final_html[pos..]);
            }
        }
    }

    final_html = primitives::finish(&mut ctx, final_html);
    final_html = apply_configured_forms(final_html.as_str(), route, cfg);
    let mut keep_classes: Vec<String> = Vec::new();
    if let Some(kc) = doc.frontmatter.get("css_keep") {
        for tok in kc.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let t = tok.trim();
            if !t.is_empty() {
                keep_classes.push(t.to_string());
            }
        }
    }
    let css_cell: CssCell = if !cfg.purge_css && ctx.collected_styles.len() == shared_styles {
        css_memo.cell(&ctx.style_hashes)
    } else {
        Arc::new(OnceLock::new())
    };
    let page_css = css_cell.get_or_init(|| {
        let raw = ctx.collected_styles.join("\n");
        finish_css(if cfg.purge_css { css_purge::purge_css_with_scripts(raw.as_str(), final_html.as_str(), &keep_classes, script_refs) } else { raw }, cfg)
    });
    if cfg.preload_fonts {
        let fonts: Vec<String> = if cfg.preload_font_list.is_empty() {
            page_css.auto_font.iter().cloned().collect()
        } else {
            cfg.preload_font_list.clone()
        };
        let mut preloads = String::new();
        for u in fonts {
            if !is_preloadable_font(u.as_str()) { continue; }
            let esc = security::escape_html(u.as_str());
            let needle = format!("href=\"{}\"", esc);
            if !final_html.contains(needle.as_str()) {
                preloads.push_str(&format!("<link rel=\"preload\" href=\"{}\" as=\"font\" type=\"font/woff2\" crossorigin fetchpriority=\"high\">", esc));
            }
        }
        if !preloads.is_empty() {
            if let Some(pos) = final_html.find("</head>") {
                final_html = format!("{}{}{}", &final_html[..pos], preloads, &final_html[pos..]);
            }
        }
    }
    let css_bytes = page_css.bytes;

    if css_bytes > 0 {
        if !cfg.inline_css {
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
                    let _ = compress::precompress_file_ex(css_out.as_str(), use_br, use_zst, use_gz, cache_dir, fast_compress);
                }
            }
        }
        let pos = stylesheet_position(final_html.as_str());
        final_html = format!("{}{}{}", &final_html[..pos], page_css.tag, &final_html[pos..]);
    }

    if cfg.minify {
        final_html = minify::minify_html(final_html.as_str());
    }

    let out_path = route_to_out_file(staging_dir, route, cfg.trailing_slash.as_str());
    ensure_parent(out_path.as_str())?;
    std::fs::write(out_path.as_str(), final_html.as_bytes())
        .map_err(|e| format!("write {}: {}", out_path, e))?;

    let cset = if emit_sidecars {
        compress::precompress_file_ex(out_path.as_str(), use_br, use_zst, use_gz, cache_dir, fast_compress)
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

    let etag = format!("W/\"{}\"", &std::crypto::sha256::str(final_html.as_str())[..32]);
    // The IW10 budget is about what browsers download, with or without sidecars in the output (H13)
    let transfer = if cset.br_ok {
        Some(compress::TransferSize { bytes: cset.br_bytes, codec: "br" })
    } else if cset.gz_ok {
        Some(compress::TransferSize { bytes: cset.gz_bytes, codec: "gzip" })
    } else {
        compress::measure_transfer(out_path.as_str(), final_html.as_bytes(), cfg.iw10_budget_bytes, use_br, use_gz, cache_dir, fast_compress)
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
    let share_refs = security::share_image_refs(final_html.as_str());
    let noindex = security::is_noindex(final_html.as_str());
    let mut alternates: Vec<(String, String)> = Vec::new();
    if let Some(alts) = doc.frontmatter.get("alternates") {
        for part in alts.split('|') {
            if let Some((lang_k, href_v)) = part.split_once('=') {
                let lk = lang_k.trim();
                let hv = href_v.trim();
                if !lk.is_empty() && !hv.is_empty() {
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
        let low = f.to_ascii_lowercase();
        let target = if low.ends_with(".js") || low.ends_with(".mjs") { &mut text } else if low.ends_with(".wasm") { &mut binary } else { continue; };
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

/// The process id in `<out>.<pid>.<nonce>.<kind>`, for exactly that shape.
fn build_dir_pid(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    let (pid, nonce) = name.strip_prefix(prefix)?.strip_suffix(suffix)?.split_once('.')?;
    if nonce.is_empty() || !nonce.bytes().all(|b| b.is_ascii_digit()) { return None; }
    pid.parse::<u32>().ok()
}

/// True unless the process is known to be gone.
fn may_be_running(pid: u32, age_secs: u64) -> bool {
    if std::env::consts::OS == "windows" { return age_secs < 3600; }
    std::process::Command::new("/bin/kill").arg("-0").arg(pid.to_string())
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .status().map(|s| s.success()).unwrap_or(true)
}

/// Remove what killed builds left beside `out_dir`: each folder can hold a whole copy of the site.
fn cleanup_stale_build_dirs(out_dir: &str) {
    let out = out_dir.trim_end_matches('/');
    let Some((parent, leaf)) = out.rsplit_once('/') else { return; };
    let prefix = format!("{}.", leaf);
    let Ok(rd) = std::fs::read_dir(parent) else { return; };
    for entry in rd.flatten() {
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
    let mut cfg: SiteConfig = load_config_checked(project_dir)?;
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
    let src_dir = format!("{}/{}", project_dir, cfg.src_dir);
    let pages_dir = format!("{}/pages", src_dir);
    let components_dir = format!("{}/components", src_dir);
    let layouts_dir = format!("{}/layouts", src_dir);
    let styles_dir = format!("{}/styles", src_dir);
    let public_dir = format!("{}/{}", project_dir, cfg.public_dir);
    let out_dir = format!("{}/{}", project_dir, cfg.out_dir);
    let cache_dir = format!("{}/.click-cache", project_dir);

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_dir = format!("{}.{}.{}.staging", out_dir, std::process::id(), nonce % 1_000_000);

    cleanup_stale_build_dirs(out_dir.as_str());
    let _ = std::fs::remove_dir_all(staging_dir.as_str());
    let _staging = StagingDir { path: staging_dir.clone() };
    std::fs::create_dir_all(staging_dir.as_str()).map_err(|e| format!("mkdir {}: {}", staging_dir, e))?;

    if let Err(e) = check_no_symlink_path(src_dir.as_str()) { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    if let Err(e) = check_no_symlink_path(public_dir.as_str()) { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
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
    let shared_style_map = Arc::new(style_map_raw);
    let css_memo = Arc::new(CssMemo::new());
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
    for m in modules.iter() {
        cfg.generated_scripts.push(m.loader.clone());
        cfg.generated_scripts.extend(m.alias.iter().cloned());
        total_js_bytes += std::fs::metadata(format!("{}{}", staging_dir, m.loader).as_str()).map(|f| f.len() as usize).unwrap_or(0);
        if emit_sidecars {
            let mut urls = vec![m.loader.clone(), m.wasm.clone()];
            urls.extend(m.alias.iter().cloned());
            for url in urls {
                let _ = compress::precompress_file_ex(&format!("{}{}", staging_dir, url), use_br, use_zst, use_gz, cache_dir.as_str(), fast_compress);
            }
        }
    }
    for url in &mut cfg.generated_scripts { *url = format!("{}{}", cfg.base_path, url); }
    let shared_cfg = Arc::new(cfg.clone());

    // Classes that local scripts add at runtime must survive the CSS purge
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

    let mut results: Vec<Result<PageBuildResult, String>> = Vec::new();
    if page_jobs.len() <= 2 {
        for (pf, route) in &page_jobs {
            results.push(compile_single_page(
                project_dir, src_dir.as_str(), staging_dir.as_str(), cache_dir.as_str(),
                &cfg, pf.as_str(), route.as_str(), components.as_ref(), layouts.as_ref(),
                shared_css.as_ref(), shared_style_map.as_ref(), css_memo.as_ref(), written_css_chunks.as_ref(), script_refs.as_ref(), &modules,
                emit_sidecars, use_br, use_zst, use_gz, fast_compress,
            ));
        }
    } else {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let workers = std::cmp::min(cpus.clamp(2, 8), page_jobs.len());
        let mut buckets: Vec<Vec<(String, String)>> = vec![Vec::new(); workers];
        for (i, job) in page_jobs.into_iter().enumerate() {
            buckets[i % workers].push(job);
        }
        let mut handles = Vec::new();
        for bucket in buckets {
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
                let mut local_res: Vec<Result<PageBuildResult, String>> = Vec::with_capacity(bucket.len());
                for (pf, route) in bucket {
                    local_res.push(compile_single_page(
                        p_dir.as_str(), s_dir.as_str(), st_dir.as_str(), c_dir.as_str(),
                        cfg_arc.as_ref(), pf.as_str(), route.as_str(),
                        comp_arc.as_ref(), lay_arc.as_ref(), css_arc.as_ref(),
                        smap_arc.as_ref(), memo_arc.as_ref(), wcss_arc.as_ref(), refs_arc.as_ref(), &mods_arc,
                        emit_sidecars, use_br, use_zst, use_gz, fast_compress,
                    ));
                }
                local_res
            }));
        }
        for h in handles {
            match h.join() {
                Ok(mut v) => results.append(&mut v),
                Err(_) => results.push(Err("page compiler worker panicked".to_string())),
            }
        }
    }

    let mut built_pages: Vec<BuiltPage> = Vec::new();
    let mut total_raw_html: usize = 0;
    let mut total_br_html: usize = 0;
    let (mut persist, mut binder) = (false, false);

    for r in results {
        match r {
            Ok(mut res) => {
                total_raw_html += res.page.raw_bytes;
                total_br_html += res.page.transfer.as_ref().map(|t| t.bytes).unwrap_or(res.page.raw_bytes);
                all_findings.append(&mut res.findings);
                share_refs.append(&mut res.share_refs);
                persist = persist || res.persist;
                binder = binder || res.binder;
                built_pages.push(res.page);
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(staging_dir.as_str());
                return Err(e);
            }
        }
    }
    built_pages.sort_by(|a, b| a.route.cmp(&b.route));

    for (used, url, js) in [(persist, primitives::persist_path(), primitives::PERSIST_JS), (binder, wasm::binder_path(), wasm::BINDER_JS)] {
        if !used { continue; }
        let path = format!("{}{}", staging_dir, url);
        ensure_parent(path.as_str())?;
        std::fs::write(path.as_str(), js).map_err(|e| format!("write {}: {}", path, e))?;
        if emit_sidecars { let _ = compress::precompress_file_ex(path.as_str(), use_br, use_zst, use_gz, cache_dir.as_str(), fast_compress); }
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
            let _ = compress::precompress_file_ex(not_found_out.as_str(), use_br, use_zst, use_gz, cache_dir.as_str(), fast_compress);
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
            let _ = compress::precompress_file_ex(sm_path.as_str(), use_br, use_zst, use_gz, cache_dir.as_str(), fast_compress);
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
            let _ = compress::precompress_file_ex(rss_path.as_str(), use_br, use_zst, use_gz, cache_dir.as_str(), fast_compress);
        }
    }

    let robots_path = format!("{}/robots.txt", staging_dir);
    if cfg.generate_robots {
        if let Ok(existing) = std::fs::read_to_string(robots_path.as_str()) {
            // Rewrite ported Astro `sitemap-index.xml` reference to Click's `sitemap.xml` (M9)
            if cfg.generate_sitemap && existing.contains("sitemap-index.xml") {
                let updated = existing.replace("sitemap-index.xml", "sitemap.xml");
                std::fs::write(robots_path.as_str(), updated.as_bytes()).map_err(|e| format!("write robots.txt: {}", e))?;
            }
        } else {
            let robots = format!("User-agent: *\nAllow: /\nSitemap: {}{}/sitemap.xml\n", cfg.site_url, cfg.base_path);
            std::fs::write(robots_path.as_str(), robots.as_bytes()).map_err(|e| format!("write robots.txt: {}", e))?;
        }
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
    if cfg.generate_cf_headers && deploy_target != "aws" {
        let mut staged: Vec<String> = Vec::new();
        collect_files_no_symlinks(staging_dir.as_str(), true, &mut staged)?;
        let assets: Vec<String> = staged.iter().filter_map(|f| f.strip_prefix(staging_dir.as_str())).map(|f| f.to_string()).collect();
        let share_rules = security::share_image_rules(&assets, &share_refs, &cfg);
        let (cf_headers, mut header_findings) = security::cloudflare_headers_with_share(&cfg, &assets, &share_rules, custom_headers.as_deref());
        all_findings.append(&mut header_findings);
        let h_path = format!("{}/_headers", staging_dir);
        std::fs::write(h_path.as_str(), cf_headers.as_bytes()).map_err(|e| format!("write _headers: {}", e))?;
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
        let mut all_staged: Vec<String> = Vec::new();
        collect_files_no_symlinks(staging_dir.as_str(), true, &mut all_staged)?;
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
            let read = check_no_symlink_path(site_ignore.as_str())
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

    // Keep compression cache bounded so it never accumulates unbounded debris (L1)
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

    // Guard: refuse to overwrite an existing non-empty out_dir not owned by Click
    let had_prev = std::fs::symlink_metadata(out_dir.as_str()).is_ok();
    if had_prev {
        let manifest_marker = format!("{}/click-manifest.json", out_dir);
        let dot_marker = format!("{}/.click-owned", out_dir);
        let is_empty_dir = std::fs::read_dir(out_dir.as_str()).map(|mut rd| rd.next().is_none()).unwrap_or(false);
        let looks_like_click = std::fs::metadata(manifest_marker.as_str()).is_ok() || std::fs::metadata(dot_marker.as_str()).is_ok();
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
    let _ = std::fs::create_dir_all(cache_dir.as_str());
    let _ = std::fs::write(format!("{}/last-manifest.json", cache_dir).as_str(), manifest_text.as_str());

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
    let lower = css.to_ascii_lowercase();
    if !lower.contains("</style") {
        return css.to_string();
    }
    let mut out = String::with_capacity(css.len() + 16);
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("</style") {
        let abs = pos + rel;
        out.push_str(&css[pos..abs]);
        out.push_str("<\\/style");
        pos = abs + 7;
    }
    out.push_str(&css[pos..]);
    out
}
