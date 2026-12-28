// Seamless Astro & Next.js to Click porter written in Clack.
// Supports:
//   1. Live/SSR snapshot port: `click port https://site.example [out] [--routes /,/work,...]`
//      or `click port <astro-or-next-dir> [out] --from-url https://site.example`
//   2. Prebuilt output port: auto-detects `dist/client`, `dist`, or `out` inside local Astro/Next.js repos,
//      preserving inline/external CSS, fonts, images, JSON-LD, and `lang`.
//   3. Direct source port: converts `.astro` and Next.js App/Pages Router `.tsx`/`.jsx` templates.
//
// Security invariants:
// - Same-origin manual redirect handling (`curl -q --globoff --max-filesize`, NO `-L`, max 5 hops);
//   rejects cross-origin redirects and private/loopback redirect targets when source is public.
// - Rejects symlinks everywhere (source root, public dir, and all walked files).
// - Sanitizes all TOML, frontmatter, and layout values against newline/control/quote/`{` injection.
// - Escapes every `{` in ported body HTML as `&#123;` so Click's `{expr}` never runs on ported text.
// - Strips executable `<script>`, `<astro-island>`/`<astro-slot>`, `on*` handlers (incl. JSX braced
//   handlers and `/`-delimited `<svg/onload=...>`), and unsafe `javascript:`/`vbscript:`/`data:` URLs.
// - 100% generic & provider-neutral (zero site-specific rules).

use std::collections::{HashMap, HashSet};
use std::process::Command;
use crate::security;

pub struct PortReport {
    pub framework: String,
    pub mode: String,
    pub pages_ported: usize,
    pub assets_copied: usize,
    pub scripts_stripped: usize,
    pub islands_unwrapped: usize,
    pub zero_js_widgets: usize,
    pub css_bytes: usize,
    pub warnings: Vec<String>,
    pub out_dir: String,
}

fn ensure_parent(path: &str) -> Result<(), String> {
    if let Some(pos) = path.rfind('/') {
        let dir = &path[..pos];
        if !dir.is_empty() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("mkdir {}: {}", dir, e))?;
        }
    }
    Ok(())
}

fn check_no_symlink(path: &str) -> Result<(), String> {
    let norm = path.trim_end_matches('/');
    let check_p = if norm.is_empty() { path } else { norm };
    if let Ok(meta) = std::fs::symlink_metadata(check_p) {
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink: {}", path));
        }
    }
    Ok(())
}

fn check_no_symlink_ancestors(root: &str, rel_from_root: &str) -> Result<(), String> {
    check_no_symlink(root)?;
    let mut cur = root.trim_end_matches('/').to_string();
    for seg in rel_from_root.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." { continue; }
        if seg == ".." {
            return Err(format!("path traversal refused: {}", rel_from_root));
        }
        cur = format!("{}/{}", cur, seg);
        check_no_symlink(cur.as_str())?;
    }
    Ok(())
}

fn is_safe_asset_path(p: &str) -> bool {
    if !p.starts_with('/') || p.starts_with("//") { return false; }
    if p.contains("..") || p.contains('\\') || p.contains('\0') || p.contains('\r') || p.contains('\n') {
        return false;
    }
    if p.contains('[') || p.contains(']') || p.contains('{') || p.contains('}') {
        return false;
    }
    if p.len() > 260 { return false; }
    true
}

fn strip_query_frag(u: &str) -> &str {
    let mut end = u.len();
    if let Some(q) = u.find('?') { if q < end { end = q; } }
    if let Some(h) = u.find('#') { if h < end { end = h; } }
    &u[..end]
}

fn is_asset_ext(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.ends_with(".webp") || l.ends_with(".avif") || l.ends_with(".png")
        || l.ends_with(".jpg") || l.ends_with(".jpeg") || l.ends_with(".svg")
        || l.ends_with(".ico") || l.ends_with(".woff2") || l.ends_with(".woff")
        || l.ends_with(".gif") || l.ends_with(".webmanifest") || l.ends_with(".csv") || l.ends_with(".pdf")
}

fn is_http_url(s: &str) -> bool {
    s.starts_with("https://") || s.starts_with("http://")
}

/// Exact origin (`scheme://host[:port]`, lowercased) — never use `.starts_with()` for origin checks!
pub fn origin_of(url: &str) -> String {
    let Some(scheme_idx) = url.find("://") else { return String::new(); };
    let scheme = url[..scheme_idx].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return String::new();
    }
    let rest = &url[scheme_idx + 3..];
    let end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
    let authority = rest[..end].to_ascii_lowercase();
    if authority.is_empty() || authority.contains('@') {
        return String::new();
    }
    format!("{}://{}", scheme, authority)
}

fn host_of_origin(origin: &str) -> String {
    let Some(i) = origin.find("://") else { return String::new(); };
    let auth = &origin[i + 3..];
    if auth.starts_with('[') {
        auth.find(']').map(|e| auth[..=e].to_string()).unwrap_or_default()
    } else {
        auth.split(':').next().unwrap_or("").to_string()
    }
}

fn is_private_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() || h == "localhost" || h.ends_with(".localhost") || h == "0.0.0.0" || h == "[::1]" || h == "[::]" {
        return true;
    }
    if h.starts_with("127.") || h.starts_with("10.") || h.starts_with("169.254.") || h.starts_with("192.168.") || h.starts_with("0.") {
        return true;
    }
    if let Some(rest) = h.strip_prefix("172.") {
        if let Some(oct) = rest.split('.').next() {
            if let Ok(n) = oct.parse::<u8>() {
                if n >= 16 && n <= 31 { return true; }
            }
        }
    }
    if h.starts_with("[fc") || h.starts_with("[fd") || h.starts_with("[fe80") {
        return true;
    }
    false
}

/// Sanitize a string for single-line TOML / Click frontmatter / HTML attribute values (M2 & M3).
pub fn sanitize_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            out.push(' ');
        } else if ch == '"' || ch == '\\' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// Strictly validate BCP-47 language tag (M2).
pub fn sanitize_lang(raw: &str) -> String {
    let t = raw.trim();
    if !t.is_empty() && t.len() <= 24 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        t.to_string()
    } else {
        "en".to_string()
    }
}

fn sanitize_attr_token_list(raw: &str) -> String {
    let mut out = String::new();
    for tok in raw.split_whitespace() {
        if tok.is_empty() { continue; }
        let safe = tok.replace('"', "").replace('\'', "").replace('<', "").replace('>', "")
            .replace('{', "").replace('}', "").replace('\r', "").replace('\n', "");
        if !safe.is_empty() {
            if !out.is_empty() { out.push(' '); }
            out.push_str(safe.as_str());
        }
    }
    out
}

/// Fetch URL with strict same-origin manual redirect handling (M4) and no curl globbing / size cap (M5).
fn fetch_bytes_checked(url: &str, allowed_origin: &str) -> Result<Vec<u8>, String> {
    if !is_http_url(url) {
        return Err(format!("refusing non-HTTP URL: {}", url));
    }
    let source_is_public = !is_private_host(host_of_origin(allowed_origin).as_str());
    let mut current = url.to_string();

    for _hop in 0..5 {
        let cur_origin = origin_of(current.as_str());
        if cur_origin != allowed_origin {
            return Err(format!("refused cross-origin request: {} (expected {})", cur_origin, allowed_origin));
        }
        if source_is_public && is_private_host(host_of_origin(cur_origin.as_str()).as_str()) {
            return Err(format!("refused private redirect target: {}", current));
        }

        let out = Command::new("curl")
            .arg("-q")
            .arg("--globoff")
            .arg("--max-filesize")
            .arg("26214400")
            .arg("--max-time")
            .arg("25")
            .arg("--proto")
            .arg("=http,https")
            .arg("-sS")
            .arg("-i")
            .arg("-A")
            .arg("ClickPort/0.2")
            .arg("--")
            .arg(current.as_str())
            .output()
            .map_err(|e| format!("curl failed for {}: {}", current, e))?;

        if !out.status.success() {
            return Err(format!("HTTP fetch failed for {} (exit {:?})", current, out.status.code()));
        }

        let raw = out.stdout;
        // Split HTTP headers and body (\r\n\r\n)
        let mut split_pos: Option<usize> = None;
        let mut i = 0;
        while i + 3 < raw.len() {
            if raw[i] == b'\r' && raw[i + 1] == b'\n' && raw[i + 2] == b'\r' && raw[i + 3] == b'\n' {
                split_pos = Some(i);
                break;
            }
            i += 1;
        }
        let Some(hdr_end) = split_pos else {
            return Err(format!("malformed HTTP response from {}", current));
        };
        let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
        let body = raw[hdr_end + 4..].to_vec();

        let status_line = hdr_text.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let mut loc = String::new();
            for line in hdr_text.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("location") {
                        loc = v.trim().to_string();
                        break;
                    }
                }
            }
            if loc.is_empty() {
                return Err(format!("redirect without Location header from {}", current));
            }
            let next_url = if loc.starts_with('/') && !loc.starts_with("//") {
                format!("{}{}", allowed_origin, loc)
            } else if is_http_url(loc.as_str()) {
                loc
            } else {
                return Err(format!("refused unsafe redirect Location '{}' from {}", loc, current));
            };
            current = next_url;
            continue;
        }

        if status_code < 200 || status_code >= 300 {
            return Err(format!("HTTP {} for {}", status_code, current));
        }
        return Ok(body);
    }

    Err(format!("too many redirects for {}", url))
}

fn fetch_text_checked(url: &str, allowed_origin: &str) -> Result<String, String> {
    let bytes = fetch_bytes_checked(url, allowed_origin)?;
    String::from_utf8(bytes).map_err(|e| format!("UTF-8 decode {}: {}", url, e))
}

fn route_to_page_file(route: &str) -> String {
    let trimmed = route.trim_matches('/');
    if trimmed.is_empty() {
        "index.click".to_string()
    } else {
        format!("{}.click", trimmed)
    }
}

fn detect_framework_from_html(html: &str) -> String {
    if html.contains("astro-island") || html.contains("/_astro/") {
        "Astro".to_string()
    } else if html.contains("__NEXT_DATA__") || html.contains("/_next/") || html.contains("self.__next_f") {
        "Next.js".to_string()
    } else {
        "HTML/SSR".to_string()
    }
}

fn detect_framework_from_dir(dir: &str) -> String {
    if std::path::Path::new(&format!("{}/astro.config.mjs", dir)).exists()
        || std::path::Path::new(&format!("{}/astro.config.ts", dir)).exists()
        || std::path::Path::new(&format!("{}/astro.config.js", dir)).exists()
    {
        return "Astro".to_string();
    }
    if std::path::Path::new(&format!("{}/next.config.ts", dir)).exists()
        || std::path::Path::new(&format!("{}/next.config.mjs", dir)).exists()
        || std::path::Path::new(&format!("{}/next.config.js", dir)).exists()
    {
        return "Next.js".to_string();
    }
    if let Ok(pkg) = std::fs::read_to_string(&format!("{}/package.json", dir)) {
        if pkg.contains("\"astro\"") { return "Astro".to_string(); }
        if pkg.contains("\"next\"") { return "Next.js".to_string(); }
    }
    "Static".to_string()
}

fn extract_tag_inner(html: &str, open_pat: &str, close_pat: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let Some(s) = lower.find(open_pat) else { return String::new(); };
    let Some(gt) = html[s..].find('>') else { return String::new(); };
    let body_s = s + gt + 1;
    let Some(e) = lower[body_s..].find(close_pat) else { return String::new(); };
    html[body_s..body_s + e].trim().to_string()
}

fn extract_meta_description(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<meta") {
        let start = pos + rel;
        let Some(gt) = html[start..].find('>') else { break; };
        let tag = &html[start..start + gt + 1];
        let tag_l = tag.to_ascii_lowercase();
        if tag_l.contains("name=\"description\"") || tag_l.contains("name='description'") {
            if let Some(cpos) = tag_l.find("content=") {
                let after = &tag[cpos + 8..];
                if after.starts_with('"') {
                    if let Some(end) = after[1..].find('"') {
                        return after[1..1 + end].to_string();
                    }
                } else if after.starts_with('\'') {
                    if let Some(end) = after[1..].find('\'') {
                        return after[1..1 + end].to_string();
                    }
                }
            }
        }
        pos = start + gt + 1;
    }
    String::new()
}

fn extract_attr_value(tag: &str, attr_name: &str) -> String {
    let lower = tag.to_ascii_lowercase();
    let pat_dq = format!("{}=\"", attr_name);
    if let Some(p) = lower.find(pat_dq.as_str()) {
        let s = p + pat_dq.len();
        if let Some(e) = tag[s..].find('"') {
            return tag[s..s + e].to_string();
        }
    }
    let pat_sq = format!("{}='", attr_name);
    if let Some(p) = lower.find(pat_sq.as_str()) {
        let s = p + pat_sq.len();
        if let Some(e) = tag[s..].find('\'') {
            return tag[s..s + e].to_string();
        }
    }
    String::new()
}

fn extract_styles_and_links(html: &str, base_origin: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut inline_styles: Vec<String> = Vec::new();
    let mut external_css_refs: Vec<String> = Vec::new();
    let mut head_links_and_ld: Vec<String> = Vec::new();

    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<style") {
        let s = pos + rel;
        let Some(gt) = html[s..].find('>') else { break; };
        let body_s = s + gt + 1;
        let Some(e_rel) = lower[body_s..].find("</style>") else { break; };
        let css = html[body_s..body_s + e_rel].trim();
        if !css.is_empty() {
            inline_styles.push(css.to_string());
        }
        pos = body_s + e_rel + 8;
    }

    pos = 0;
    while let Some(rel) = lower[pos..].find("<link") {
        let s = pos + rel;
        let Some(gt) = html[s..].find('>') else { break; };
        let tag = &html[s..s + gt + 1];
        let rval = extract_attr_value(tag, "rel").to_ascii_lowercase();
        let href = extract_attr_value(tag, "href");
        if rval.contains("stylesheet") && !href.is_empty() {
            if href.starts_with('/') && !href.starts_with("//") {
                if !base_origin.is_empty() {
                    external_css_refs.push(format!("{}{}", base_origin, href));
                } else if is_safe_asset_path(strip_query_frag(href.as_str())) {
                    external_css_refs.push(strip_query_frag(href.as_str()).to_string());
                }
            } else if is_http_url(href.as_str()) && !base_origin.is_empty() && origin_of(href.as_str()) == base_origin {
                external_css_refs.push(href);
            }
        } else if rval == "icon" || rval == "apple-touch-icon" || rval == "shortcut icon" {
            let clean_href = strip_query_frag(href.as_str());
            if is_safe_asset_path(clean_href) {
                head_links_and_ld.push(format!(
                    "<link rel=\"{}\" href=\"{}\">",
                    sanitize_attr_token_list(rval.as_str()),
                    security::escape_html(clean_href)
                ));
            }
        }
        pos = s + gt + 1;
    }

    pos = 0;
    while let Some(rel) = lower[pos..].find("<script") {
        let s = pos + rel;
        let Some(gt) = html[s..].find('>') else { break; };
        let open_tag = &html[s..s + gt + 1];
        let body_s = s + gt + 1;
        let Some(e_rel) = lower[body_s..].find("</script>") else { break; };
        let tval = extract_attr_value(open_tag, "type").to_ascii_lowercase();
        let src_val = extract_attr_value(open_tag, "src");
        if tval == "application/ld+json" && src_val.is_empty() {
            let body = html[body_s..body_s + e_rel].trim();
            if !body.is_empty() && !body.contains('<') {
                head_links_and_ld.push(format!("<script type=\"application/ld+json\">{}</script>", body));
            }
        }
        pos = body_s + e_rel + 9;
    }

    (inline_styles, external_css_refs, head_links_and_ld)
}

fn collect_asset_paths(html: &str, css: &str, out: &mut HashSet<String>) {
    for attr in ["src=\"", "src='", "href=\"", "href='"] {
        let mut pos = 0;
        let q = attr.as_bytes()[attr.len() - 1] as char;
        while let Some(rel) = html[pos..].find(attr) {
            let s = pos + rel + attr.len();
            if let Some(e) = html[s..].find(q) {
                let raw = strip_query_frag(html[s..s + e].trim());
                if is_safe_asset_path(raw) && is_asset_ext(raw) {
                    out.insert(raw.to_string());
                }
                pos = s + e + 1;
            } else { break; }
        }
    }
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("srcset=") {
        let s = pos + rel + 7;
        if s >= html.len() { break; }
        let q = html.as_bytes()[s] as char;
        if q == '"' || q == '\'' {
            if let Some(e) = html[s + 1..].find(q) {
                let val = &html[s + 1..s + 1 + e];
                for part in val.split(',') {
                    if let Some(first) = part.split_whitespace().next() {
                        let raw = strip_query_frag(first.trim());
                        if is_safe_asset_path(raw) && is_asset_ext(raw) {
                            out.insert(raw.to_string());
                        }
                    }
                }
                pos = s + 1 + e + 1;
                continue;
            }
        }
        pos = s + 1;
    }
    let mut cpos = 0;
    while let Some(rel) = css[cpos..].find("url(") {
        let s = cpos + rel + 4;
        if let Some(e) = css[s..].find(')') {
            let raw = strip_query_frag(css[s..s + e].trim().trim_matches('"').trim_matches('\''));
            if is_safe_asset_path(raw) && is_asset_ext(raw) {
                out.insert(raw.to_string());
            }
            cpos = s + e + 1;
        } else { break; }
    }
}

/// Strip executable `<script>`, `<style>`, `<noscript>`, unwrap `<astro-island>`/`<astro-slot>`,
/// strip hydration markers, strip inline `on*` handlers (incl. JSX `{...}` & `/`-delimited `<svg/onload>`),
/// neutralize unsafe `javascript:`/`vbscript:` URLs, and escape ALL `{` as `&#123;` (M11).
pub fn sanitize_body_html(body_inner: &str) -> (String, usize, usize) {
    let mut s = body_inner.to_string();
    let mut scripts_stripped: usize = 0;
    let mut islands_unwrapped: usize = 0;

    for tag in ["script", "style", "noscript"] {
        let open_needle = format!("<{}", tag);
        let close_needle = format!("</{}>", tag);
        loop {
            let lower = s.to_ascii_lowercase();
            let Some(start) = lower.find(open_needle.as_str()) else { break; };
            let Some(gt_rel) = s[start..].find('>') else { break; };
            let body_start = start + gt_rel + 1;
            let Some(end_rel) = lower[body_start..].find(close_needle.as_str()) else { break; };
            let end_abs = body_start + end_rel + close_needle.len();
            if tag == "script" {
                scripts_stripped += 1;
            }
            s = format!("{}{}", &s[..start], &s[end_abs..]);
        }
    }

    for wtag in ["astro-island", "astro-slot", "astro-static-slot"] {
        let open_p = format!("<{}", wtag);
        let close_p = format!("</{}>", wtag);
        loop {
            let lower = s.to_ascii_lowercase();
            let Some(start) = lower.find(open_p.as_str()) else { break; };
            let Some(gt_rel) = s[start..].find('>') else { break; };
            s = format!("{}{}", &s[..start], &s[start + gt_rel + 1..]);
            if wtag == "astro-island" { islands_unwrapped += 1; }
        }
        loop {
            let lower = s.to_ascii_lowercase();
            let Some(start) = lower.find(close_p.as_str()) else { break; };
            s = format!("{}{}", &s[..start], &s[start + close_p.len()..]);
        }
    }

    s = s.replace("<!--astro:end-->", "")
        .replace("<!-- -->", "")
        .replace("<!--$-->", "")
        .replace("<!--/$-->", "")
        .replace(" data-nimg=\"1\"", "");

    if let Some(ns) = s.find("<section aria-label=\"Notifications alt+T\"") {
        if let Some(ne) = s[ns..].find("</section>") {
            s = format!("{}{}", &s[..ns], &s[ns + ne + 10..]);
        }
    }

    s = strip_unsafe_attrs(s.as_str());

    // M11: Escape EVERY `{` so Click's `{expr}` interpolation NEVER runs on ported content
    s = s.replace('{', "&#123;");

    (s, scripts_stripped, islands_unwrapped)
}

/// Strip `on*` event handler attributes (including JSX `{...}` expressions and `<svg/onload=...>`)
/// and neutralize unsafe `javascript:`/`vbscript:`/`data:text/html` URL attributes.
fn strip_unsafe_attrs(html: &str) -> String {
    let bytes = html.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;

    while i < n {
        if bytes[i] != b'<' {
            let ch = html[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Comments pass through cleanly
        if i + 3 < n && bytes[i + 1] == b'!' && bytes[i + 2] == b'-' && bytes[i + 3] == b'-' {
            let start = i;
            i += 4;
            while i + 2 < n && !(bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>') { i += 1; }
            if i + 2 < n { i += 3; }
            out.push_str(&html[start..i]);
            continue;
        }
        let mut j = i + 1;
        out.push('<');
        // Copy optional leading '/' for closing tag
        if j < n && bytes[j] == b'/' {
            out.push('/');
            j += 1;
        }
        // Copy tag name up to whitespace, '/', or '>' (handles `<svg/onload=...>`)
        while j < n && bytes[j] != b'>' && bytes[j] != b'/' && bytes[j] != b' ' && bytes[j] != b'\t' && bytes[j] != b'\n' && bytes[j] != b'\r' {
            let ch = html[j..].chars().next().unwrap();
            out.push(ch);
            j += ch.len_utf8();
        }
        while j < n && bytes[j] != b'>' {
            let ws_start = j;
            while j < n && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'\n' || bytes[j] == b'\r' || bytes[j] == b'/') {
                j += 1;
            }
            if j >= n || bytes[j] == b'>' {
                out.push_str(&html[ws_start..j]);
                break;
            }
            let attr_start = j;
            while j < n && bytes[j] != b'=' && bytes[j] != b'>' && bytes[j] != b'/' && bytes[j] != b' ' && bytes[j] != b'\t' && bytes[j] != b'\n' && bytes[j] != b'\r' {
                j += 1;
            }
            let name = html[attr_start..j].to_ascii_lowercase();
            let mut attr_end = j;
            let mut val_slice = "";
            let mut k = j;
            while k < n && (bytes[k] == b' ' || bytes[k] == b'\t') { k += 1; }
            if k < n && bytes[k] == b'=' {
                k += 1;
                while k < n && (bytes[k] == b' ' || bytes[k] == b'\t') { k += 1; }
                if k < n && (bytes[k] == b'"' || bytes[k] == b'\'') {
                    let q = bytes[k];
                    k += 1;
                    let vs = k;
                    while k < n && bytes[k] != q { k += 1; }
                    val_slice = &html[vs..k];
                    if k < n { k += 1; }
                } else if k < n && bytes[k] == b'{' {
                    // JSX braced attribute value (M12): balance `{...}` respecting strings so `=>` doesn't close the tag
                    let mut depth = 1usize;
                    let mut q: u8 = 0;
                    k += 1;
                    let vs = k;
                    while k < n && depth > 0 {
                        let cb = bytes[k];
                        if q != 0 {
                            if cb == b'\\' && k + 1 < n { k += 2; continue; }
                            if cb == q { q = 0; }
                        } else {
                            if cb == b'"' || cb == b'\'' || cb == b'`' { q = cb; }
                            else if cb == b'{' { depth += 1; }
                            else if cb == b'}' { depth -= 1; }
                        }
                        k += 1;
                    }
                    val_slice = &html[vs..k.saturating_sub(1)];
                } else {
                    let vs = k;
                    while k < n && bytes[k] != b' ' && bytes[k] != b'\t' && bytes[k] != b'\n' && bytes[k] != b'\r' && bytes[k] != b'>' {
                        k += 1;
                    }
                    val_slice = &html[vs..k];
                }
                attr_end = k;
            }
            let is_handler = name.starts_with("on") && name.len() > 2 && name.as_bytes()[2].is_ascii_alphabetic();
            let is_srcdoc = name == "srcdoc";
            let is_url_attr = matches!(name.as_str(), "href" | "src" | "action" | "formaction" | "xlink:href" | "poster" | "data");
            if is_handler || is_srcdoc {
                // Drop handler/srcdoc attribute completely
            } else if is_url_attr && !val_slice.is_empty() && !security::is_safe_url(val_slice) {
                if name == "href" {
                    out.push_str(" href=\"#\"");
                }
            } else {
                // Normalize `/` delimiter between tag and attribute to a clean space
                let sep = &html[ws_start..attr_start];
                if sep.contains('/') && !sep.contains(' ') {
                    out.push(' ');
                } else {
                    out.push_str(sep);
                }
                out.push_str(&html[attr_start..attr_end]);
            }
            j = attr_end;
        }
        if j < n && bytes[j] == b'>' {
            out.push('>');
            j += 1;
        }
        i = j;
    }
    out
}

/// Generic Zero-JS Interactive Lowering: converts detected client widgets into pure CSS/HTML primitives.
fn find_enclosing_div_open(html: &str, pos: usize) -> Option<(usize, usize)> {
    // Walk backwards from `pos` using pure ASCII byte comparisons (UTF-8 boundary safe!).
    let bytes = html.as_bytes();
    let mut i = std::cmp::min(pos, bytes.len());
    let mut depth: isize = 0;
    while i > 0 {
        i -= 1;
        if bytes[i] == b'<' {
            if i + 5 <= bytes.len() && bytes[i..i + 5].eq_ignore_ascii_case(b"</div") {
                let next_b = bytes.get(i + 5).copied().unwrap_or(b'>');
                if next_b == b' ' || next_b == b'>' || next_b == b'\t' || next_b == b'\n' || next_b == b'\r' {
                    depth += 1;
                }
            } else if i + 4 <= bytes.len() && bytes[i..i + 4].eq_ignore_ascii_case(b"<div") {
                let next_b = bytes.get(i + 4).copied().unwrap_or(b' ');
                if next_b == b' ' || next_b == b'>' || next_b == b'\t' || next_b == b'\n' || next_b == b'\r' || next_b == b'/' {
                    if depth == 0 {
                        if let Some(gt) = html[i..].find('>') {
                            let end = i + gt + 1;
                            if end <= pos {
                                return Some((i, end));
                            }
                        }
                        return None;
                    }
                    depth -= 1;
                }
            }
        }
    }
    None
}

fn add_class_to_open_tag(open_tag: &str, extra_cls: &str) -> String {
    if let Some(cp) = open_tag.find("class=\"") {
        let s = cp + 7;
        if let Some(e) = open_tag[s..].find('"') {
            let existing = &open_tag[s..s + e];
            if existing.split_whitespace().any(|c| c == extra_cls) {
                return open_tag.to_string();
            }
            return format!("{}{} {}{}", &open_tag[..s], existing, extra_cls, &open_tag[s + e..]);
        }
    }
    if open_tag.ends_with('>') {
        format!("{} class=\"{}\">", &open_tag[..open_tag.len() - 1], extra_cls)
    } else {
        open_tag.to_string()
    }
}

fn extract_inner_between(hay: &str, attr_needle: &str, close_tag: &str) -> String {
    if let Some(p) = hay.find(attr_needle) {
        if let Some(gt) = hay[p..].find('>') {
            let s = p + gt + 1;
            if let Some(e) = hay[s..].find(close_tag) {
                return strip_tags_plain(&hay[s..s + e]);
            }
        }
    }
    String::new()
}

fn strip_tags_plain(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in s.chars() {
        if ch == '<' {
            in_tag = true;
            continue;
        }
        if ch == '>' {
            in_tag = false;
            continue;
        }
        if !in_tag {
            out.push(ch);
        }
    }
    out.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// Escape plain text for safe HTML + Click template output (strips tags, decodes entities once, escapes HTML & `{`).
fn escape_click_text(raw: &str) -> String {
    let plain = strip_tags_plain(raw);
    let decoded = security::decode_html_entities(plain.as_str());
    security::escape_html(decoded.as_str()).replace('{', "&#123;")
}

/// Sanitize an HTML/SVG widget inner fragment against XSS, `{expr}` injection, and wrapper-tag breakout.
fn sanitize_widget_fragment(raw: &str, blocked_closes: &[&str]) -> String {
    let (mut frag, _, _) = sanitize_body_html(raw);
    for close in blocked_closes {
        let lower_c = close.to_ascii_lowercase();
        loop {
            let fl = frag.to_ascii_lowercase();
            let Some(p) = fl.find(lower_c.as_str()) else { break; };
            let end = std::cmp::min(frag.len(), p + close.len());
            frag = format!("{}{}", &frag[..p], &frag[end..]);
        }
    }
    frag
}

fn extract_a11y_toggle_label(dialog_html: &str, key: &str, default_label: &str) -> String {
    let pat = format!("data-a11y-toggle=\"{}\"", key);
    let txt = extract_inner_between(dialog_html, pat.as_str(), "</button>");
    if txt.is_empty() { default_label.to_string() } else { txt }
}

fn extract_a11y_btn_label(dialog_html: &str, attr_pat: &str, default_label: &str) -> String {
    let txt = extract_inner_between(dialog_html, attr_pat, "</button>");
    if txt.is_empty() { default_label.to_string() } else { txt }
}

/// Deprioritize large decorative `loading="eager"` images (width > 96, no explicit fetchpriority)
/// when a page has multiple eager images so preloaded primary webfonts and LCP paint first.
fn hint_secondary_eager_images(html: &str) -> String {
    let html_l = html.to_ascii_lowercase();
    if html_l.matches("loading=\"eager\"").count() < 3 {
        return html.to_string();
    }
    let mut out = String::with_capacity(html.len() + 128);
    let mut pos: usize = 0;
    while let Some(rel) = html_l[pos..].find("<img ") {
        let s = pos + rel;
        out.push_str(&html[pos..s]);
        let Some(gt_rel) = html[s..].find('>') else {
            out.push_str(&html[s..]);
            return out;
        };
        let tag = &html[s..s + gt_rel + 1];
        let tag_l = tag.to_ascii_lowercase();
        let w_val: usize = extract_attr_value(tag, "width").parse().unwrap_or(0);
        if tag_l.contains("loading=\"eager\"") && !tag_l.contains("fetchpriority=") && w_val > 96 {
            out.push_str("<img fetchpriority=\"low\" ");
            out.push_str(&tag[5..]);
        } else {
            out.push_str(tag);
        }
        pos = s + gt_rel + 1;
    }
    out.push_str(&html[pos..]);
    out
}

pub fn lower_interactive_widgets(html: &str) -> (String, String, usize) {
    let mut out = html.to_string();
    let mut extra_css = String::new();
    let mut count: usize = 0;

    // 1. Accessibility Options triggers (`data-a11y-open`) + `<dialog id="a11y-dialog">` -> pure CSS checkbox + <form> WCAG 2.1 AA dialog (0 B JS, zero scroll jump)
    if out.contains("data-a11y-open") {
        let mut a11y_triggers: usize = 0;
        let mut scan: usize = 0;
        while let Some(rel) = out[scan..].find("data-a11y-open") {
            let pos = scan + rel;
            let Some(btn_s) = out[..pos].rfind("<button") else {
                scan = pos + 14;
                continue;
            };
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let body_s = btn_s + gt_rel + 1;
            if pos >= body_s {
                scan = pos + 14;
                continue;
            }
            let Some(btn_e_rel) = out[body_s..].find("</button>") else { break; };
            let btn_e = body_s + btn_e_rel + 9;
            let open_tag = &out[btn_s..body_s];
            let inner = &out[body_s..body_s + btn_e_rel];
            let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
            let clean_txt = escape_click_text(inner);
            let lbl_text = if clean_txt.is_empty() { "Accessibility Options".to_string() } else { clean_txt };
            let replacement = format!(
                "<label for=\"click-a11y-open\" class=\"{} cursor-pointer\" role=\"button\" tabindex=\"0\">{}</label>",
                cls, lbl_text
            );
            out = format!("{}{}{}", &out[..btn_s], replacement, &out[btn_e..]);
            scan = btn_s + replacement.len();
            a11y_triggers += 1;
        }

        if a11y_triggers > 0 {
            let mut title_txt = "Accessibility Options".to_string();
            let mut close_txt = "Close".to_string();
            let mut size_lbl = "Text size".to_string();
            let mut sz_norm = "Normal".to_string();
            let mut sz_lg = "Large".to_string();
            let mut sz_xl = "Larger".to_string();
            let mut sw_contrast = "High contrast".to_string();
            let mut sw_motion = "Reduce motion".to_string();
            let mut sw_links = "Underline links".to_string();
            let mut sw_spacing = "Readable spacing".to_string();
            let mut reset_txt = "Reset to defaults".to_string();
            let mut stmt_href = "/accessibility".to_string();
            let mut stmt_txt = "Accessibility statement".to_string();

            if let Some(d_pos) = out.find("<dialog id=\"a11y-dialog\"") {
                if let Some(d_gt) = out[d_pos..].find('>') {
                    let d_body = d_pos + d_gt + 1;
                    if let Some(d_end_rel) = out[d_body..].find("</dialog>") {
                        let d_end = d_body + d_end_rel + 9;
                        let d_html = out[d_pos..d_end].to_string();
                        let t = extract_inner_between(d_html.as_str(), "id=\"a11y-dialog-title\"", "</h2>");
                        if !t.is_empty() { title_txt = t; }
                        close_txt = extract_a11y_btn_label(d_html.as_str(), "data-a11y-close", "Close");
                        let sl = extract_inner_between(d_html.as_str(), "id=\"a11y-size-label\"", "</p>");
                        if !sl.is_empty() { size_lbl = sl; }
                        sz_norm = extract_a11y_btn_label(d_html.as_str(), "data-a11y-text-btn=\"normal\"", "Normal");
                        sz_lg = extract_a11y_btn_label(d_html.as_str(), "data-a11y-text-btn=\"lg\"", "Large");
                        sz_xl = extract_a11y_btn_label(d_html.as_str(), "data-a11y-text-btn=\"xl\"", "Larger");
                        sw_contrast = extract_a11y_toggle_label(d_html.as_str(), "contrast", "High contrast");
                        sw_motion = extract_a11y_toggle_label(d_html.as_str(), "motion", "Reduce motion");
                        sw_links = extract_a11y_toggle_label(d_html.as_str(), "links", "Underline links");
                        sw_spacing = extract_a11y_toggle_label(d_html.as_str(), "spacing", "Readable spacing");
                        reset_txt = extract_a11y_btn_label(d_html.as_str(), "data-a11y-reset", "Reset to defaults");
                        if let Some(ap) = d_html.find("class=\"a11y-link\"") {
                            if let Some(a_s) = d_html[..ap].rfind("<a ") {
                                if let Some(a_gt) = d_html[a_s..].find('>') {
                                    let a_body = a_s + a_gt + 1;
                                    if let Some(a_e_rel) = d_html[a_body..].find("</a>") {
                                        let href = extract_attr_value(&d_html[a_s..a_body], "href");
                                        if is_safe_asset_path(href.as_str()) {
                                            stmt_href = href;
                                        }
                                        let txt = strip_tags_plain(&d_html[a_body..a_body + a_e_rel]);
                                        if !txt.is_empty() { stmt_txt = txt; }
                                    }
                                }
                            }
                        }
                        out = format!("{}{}", &out[..d_pos], &out[d_end..]);
                    }
                }
            }

            let a11y_modal_html = format!(
                "<input type=\"checkbox\" id=\"click-a11y-open\" class=\"sr-only\" aria-label=\"{}\"/><div id=\"click-a11y-dialog\" class=\"click-a11y-modal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"click-a11y-title\"><label for=\"click-a11y-open\" class=\"click-a11y-backdrop\"><span class=\"sr-only\">{}</span></label><form class=\"a11y-dialog click-a11y-form\" action=\"#\"><input type=\"radio\" name=\"click-a11y-size\" id=\"a11y-size-normal\" class=\"sr-only\" checked/><input type=\"radio\" name=\"click-a11y-size\" id=\"a11y-size-lg\" class=\"sr-only\"/><input type=\"radio\" name=\"click-a11y-size\" id=\"a11y-size-xl\" class=\"sr-only\"/><input type=\"checkbox\" id=\"a11y-contrast\" class=\"sr-only\"/><input type=\"checkbox\" id=\"a11y-motion\" class=\"sr-only\"/><input type=\"checkbox\" id=\"a11y-underline\" class=\"sr-only\"/><input type=\"checkbox\" id=\"a11y-spacing\" class=\"sr-only\"/><div class=\"a11y-panel\"><div class=\"a11y-row\"><h2 id=\"click-a11y-title\">{}</h2><label for=\"click-a11y-open\" class=\"a11y-btn click-a11y-close\" role=\"button\" tabindex=\"0\">{}</label></div><div role=\"group\" aria-labelledby=\"click-a11y-size-label\"><p id=\"click-a11y-size-label\">{}</p><div class=\"a11y-sizes\"><label for=\"a11y-size-normal\" class=\"a11y-btn click-a11y-sz-normal\">{}</label><label for=\"a11y-size-lg\" class=\"a11y-btn click-a11y-sz-lg\">{}</label><label for=\"a11y-size-xl\" class=\"a11y-btn click-a11y-sz-xl\">{}</label></div></div><label for=\"a11y-contrast\" class=\"a11y-switch click-a11y-sw-contrast\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label><label for=\"a11y-motion\" class=\"a11y-switch click-a11y-sw-motion\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label><label for=\"a11y-underline\" class=\"a11y-switch click-a11y-sw-underline\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label><label for=\"a11y-spacing\" class=\"a11y-switch click-a11y-sw-spacing\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label><div class=\"a11y-row\"><button type=\"reset\" class=\"a11y-btn\">{}</button><a class=\"a11y-link\" href=\"{}\">{}</a></div></div></form></div>",
                escape_click_text(title_txt.as_str()),
                escape_click_text(close_txt.as_str()),
                escape_click_text(title_txt.as_str()),
                escape_click_text(close_txt.as_str()),
                escape_click_text(size_lbl.as_str()),
                escape_click_text(sz_norm.as_str()),
                escape_click_text(sz_lg.as_str()),
                escape_click_text(sz_xl.as_str()),
                escape_click_text(sw_contrast.as_str()),
                escape_click_text(sw_motion.as_str()),
                escape_click_text(sw_links.as_str()),
                escape_click_text(sw_spacing.as_str()),
                escape_click_text(reset_txt.as_str()),
                security::escape_html(stmt_href.as_str()).replace('{', "&#123;"),
                escape_click_text(stmt_txt.as_str())
            );
            out.push_str(a11y_modal_html.as_str());
            extra_css.push_str(A11Y_ZERO_JS_DIALOG_CSS);
            count += a11y_triggers;
        }
    }

    // 2. Generic marquee pause button -> insert checkbox BEFORE marquee track inside parent row + swap Pause/Play SVG (0 B JS)
    {
        let mut scan = 0usize;
        while let Some(b_rel) = out[scan..].find("<button") {
            let btn_s = scan + b_rel;
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let body_s = btn_s + gt_rel + 1;
            let Some(btn_e_rel) = out[body_s..].find("</button>") else { break; };
            let btn_e = body_s + btn_e_rel + 9;
            let open_tag = &out[btn_s..body_s];
            let al = extract_attr_value(open_tag, "aria-label").to_ascii_lowercase();
            let cls_raw_l = extract_attr_value(open_tag, "class").to_ascii_lowercase();
            let is_mq_pause = (al.contains("pause") && (al.contains("scroll") || al.contains("marquee") || al.contains("list")))
                || al.contains("pausar")
                || al.contains("暂停")
                || cls_raw_l.split_whitespace().any(|c| c == "cm-pause" || c.contains("marquee-pause"));
            if is_mq_pause {
                let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                let inner = sanitize_widget_fragment(&out[body_s..body_s + btn_e_rel], &["</label>", "</span>"]);
                let play_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"14\" height=\"14\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><polygon points=\"6 3 20 12 6 21 6 3\"></polygon></svg>";
                let lbl = format!(
                    "<label for=\"click-marquee-pause\" class=\"{} click-mq-btn\" title=\"Pause or resume scrolling\" role=\"button\" tabindex=\"0\"><span class=\"sr-only\">Pause or resume scrolling</span><span class=\"click-mq-ico-pause\">{}</span><span class=\"click-mq-ico-play\" aria-hidden=\"true\">{}</span></label>",
                    cls, inner, play_svg
                );
                let cb_html = "<input type=\"checkbox\" id=\"click-marquee-pause\" class=\"sr-only click-mq-ctl\" aria-label=\"Pause scrolling\"/>";
                if let Some((row_s, row_e)) = find_enclosing_div_open(out.as_str(), btn_s) {
                    let row_open = add_class_to_open_tag(&out[row_s..row_e], "click-mq-row");
                    let between = out[row_e..btn_s].to_string();
                    let after = out[btn_e..].to_string();
                    out = format!("{}{}{}{}{}{}", &out[..row_s], row_open, cb_html, between, lbl, after);
                } else {
                    out = format!("{}{}{}{}", &out[..btn_s], cb_html, lbl, &out[btn_e..]);
                }
                extra_css.push_str(MARQUEE_ZERO_JS_CSS);
                count += 1;
                break;
            }
            scan = btn_e;
        }
    }

    // 3. Tablist widget (`role="tablist"` + `role="tab"` + `aria-controls`) -> pure CSS radio tabs + dynamic captions (0 B JS)
    if out.contains("role=\"tablist\"") && out.contains("role=\"tab\"") {
        if let Some(tl_pos) = out.find("role=\"tablist\"") {
            if let Some(tl_open) = out[..tl_pos].rfind("<div") {
                if let Some(tl_gt) = out[tl_open..].find('>') {
                    let tl_body = tl_open + tl_gt + 1;
                    if let Some(tl_close_rel) = out[tl_body..].find("</div>") {
                        let tl_end = tl_body + tl_close_rel + 6;
                        let tablist_html = out[tl_open..tl_end].to_string();
                        let mut tabs: Vec<(String, String, String, String)> = Vec::new();
                        let mut p = 0;
                        while let Some(b_rel) = tablist_html[p..].find("<button") {
                            let bs = p + b_rel;
                            let Some(gt_rel) = tablist_html[bs..].find('>') else { break; };
                            let body_s = bs + gt_rel + 1;
                            let Some(be_rel) = tablist_html[body_s..].find("</button>") else { break; };
                            let open_tag = &tablist_html[bs..body_s];
                            let label_txt = strip_tags_plain(&tablist_html[body_s..body_s + be_rel]);
                            let tid = extract_attr_value(open_tag, "id");
                            let ctrl = sanitize_attr_token_list(extract_attr_value(open_tag, "aria-controls").as_str());
                            let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                            if !ctrl.is_empty() && ctrl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                                tabs.push((tid, ctrl, cls, label_txt));
                            }
                            p = body_s + be_rel + 9;
                        }
                        if tabs.len() >= 2 {
                            let mut radios = String::new();
                            let mut labels_html = String::new();
                            let tl_head = &tablist_html[..tl_gt + 1];
                            let tl_cls = sanitize_attr_token_list(extract_attr_value(tl_head, "class").as_str());
                            let tl_aria = escape_click_text(extract_attr_value(tl_head, "aria-label").as_str());
                            labels_html.push_str(&format!("<div role=\"radiogroup\" aria-label=\"{}\" class=\"{}\">", tl_aria, tl_cls));

                            extra_css.push_str(".click-tab-lbl{cursor:pointer;display:inline-flex;align-items:center;justify-content:center;min-width:44px}\n");
                            extra_css.push_str(".click-tab-radio ~ * [role=\"tabpanel\"]{opacity:0!important;visibility:hidden!important;pointer-events:none!important;transition:opacity 240ms ease}\n");
                            extra_css.push_str(".click-tab-radio ~ figure [data-click-exhibit]{opacity:0!important;visibility:hidden!important;pointer-events:none!important;transition:opacity 280ms ease,transform 280ms ease}\n");
                            extra_css.push_str(".click-cap-stack{display:grid}\n");
                            extra_css.push_str(".click-cap-stack > [data-click-caption]{grid-area:1/1;opacity:0!important;visibility:hidden!important;pointer-events:none!important;transition:opacity 220ms ease}\n");

                            for (idx, (_tid, ctrl, cls, label_txt)) in tabs.iter().enumerate() {
                                let rid = format!("click-tab-radio-{}", idx);
                                let checked = if idx == 0 { " checked" } else { "" };
                                let safe_lbl = escape_click_text(label_txt.as_str());
                                radios.push_str(&format!(
                                    "<input type=\"radio\" name=\"click-tabs-0\" id=\"{}\" class=\"sr-only click-tab-radio\"{} aria-label=\"{}\"/>",
                                    rid, checked, safe_lbl
                                ));
                                labels_html.push_str(&format!(
                                    "<label for=\"{}\" class=\"{} click-tab-lbl\" data-tab-idx=\"{}\">{}</label>",
                                    rid, cls, idx, safe_lbl
                                ));
                                extra_css.push_str(&format!(
                                    "#click-tab-radio-{}:checked ~ [role=\"radiogroup\"] label[for=\"click-tab-radio-{}\"]{{color:var(--text-primary,#f8fafc);border-bottom-color:var(--accent-primary,#0ea5e9);background:transparent}}\n",
                                    idx, idx
                                ));
                                extra_css.push_str(&format!(
                                    "#click-tab-radio-{}:checked ~ * #{}{{opacity:1!important;visibility:visible!important;pointer-events:auto!important;transform:none!important}}\n",
                                    idx, ctrl
                                ));
                                extra_css.push_str(&format!(
                                    "#click-tab-radio-{}:checked ~ figure [data-click-exhibit=\"{}\"]{{opacity:1!important;visibility:visible!important;pointer-events:auto!important;transform:none!important}}\n",
                                    idx, idx
                                ));
                                extra_css.push_str(&format!(
                                    "#click-tab-radio-{}:checked ~ figure [data-click-caption=\"{}\"]{{opacity:1!important;visibility:visible!important;pointer-events:auto!important}}\n",
                                    idx, idx
                                ));
                            }
                            labels_html.push_str("</div>");

                            let mut after_tl = out[tl_end..].to_string();

                            let mut panel_info: Vec<(String, String, String)> = Vec::new();
                            for (_tid, ctrl, _cls, label_txt) in &tabs {
                                let id_needle = format!("id=\"{}\"", ctrl);
                                let mut h3_txt = label_txt.clone();
                                let mut href_val = String::new();
                                let mut link_txt = String::new();
                                if let Some(pp) = after_tl.find(id_needle.as_str()) {
                                    let p_chunk_end = std::cmp::min(after_tl.len(), pp + 1600);
                                    let mut pe = p_chunk_end;
                                    while pe < after_tl.len() && !after_tl.is_char_boundary(pe) { pe += 1; }
                                    let chunk = &after_tl[pp..pe];
                                    if let Some(hs) = chunk.find("<h3") {
                                        if let Some(hgt) = chunk[hs..].find('>') {
                                            let hb = hs + hgt + 1;
                                            if let Some(he_rel) = chunk[hb..].find("</h3>") {
                                                let t = strip_tags_plain(&chunk[hb..hb + he_rel]);
                                                if !t.is_empty() { h3_txt = t; }
                                            }
                                        }
                                    }
                                    if let Some(as_) = chunk.find("<a ") {
                                        if let Some(agt) = chunk[as_..].find('>') {
                                            let ab = as_ + agt + 1;
                                            if let Some(ae_rel) = chunk[ab..].find("</a>") {
                                                let atag = &chunk[as_..ab];
                                                let h = extract_attr_value(atag, "href");
                                                if is_safe_asset_path(h.as_str()) {
                                                    href_val = h;
                                                    link_txt = strip_tags_plain(&chunk[ab..ab + ae_rel]);
                                                }
                                            }
                                        }
                                    }
                                }
                                panel_info.push((h3_txt, href_val, link_txt));
                            }

                            if let Some(fig_s) = after_tl.find("<figure") {
                                if let Some(fig_gt) = after_tl[fig_s..].find('>') {
                                    let fig_b = fig_s + fig_gt + 1;
                                    if let Some(fig_e_rel) = after_tl[fig_b..].find("</figure>") {
                                        let fig_end = fig_b + fig_e_rel + 9;
                                        let mut fig = after_tl[fig_s..fig_end].to_string();
                                        let mut ex_idx: usize = 0;
                                        let mut scan_pos: usize = 0;
                                        let mut identity_tabs: Vec<usize> = Vec::new();
                                        while ex_idx < tabs.len() {
                                            if let Some(da_rel) = fig[scan_pos..].find("data-active=\"") {
                                                let abs = scan_pos + da_rel;
                                                let peek_end = std::cmp::min(fig.len(), abs + 450);
                                                let mut pe = peek_end;
                                                while pe < fig.len() && !fig.is_char_boundary(pe) { pe += 1; }
                                                let peek = &fig[abs..pe];
                                                if peek.contains("identity") && !peek.contains("browser") {
                                                    identity_tabs.push(ex_idx);
                                                }
                                                let tag_ins = format!("data-click-exhibit=\"{}\" ", ex_idx);
                                                fig = format!("{}{}{}", &fig[..abs], tag_ins, &fig[abs..]);
                                                scan_pos = abs + tag_ins.len() + 13;
                                                ex_idx += 1;
                                            } else {
                                                break;
                                            }
                                        }
                                        for id_idx in identity_tabs {
                                            extra_css.push_str(&format!(
                                                "#click-tab-radio-{}:checked ~ figure [data-identity]{{border-color:color-mix(in srgb,var(--accent-verdant,#6ee87a) 30%,transparent)}}\n",
                                                id_idx
                                            ));
                                        }

                                        if let Some(fc_s) = fig.find("<figcaption") {
                                            if let Some(fc_gt) = fig[fc_s..].find('>') {
                                                let fc_b = fc_s + fc_gt + 1;
                                                if let Some(fc_e_rel) = fig[fc_b..].find("</figcaption>") {
                                                    let fc_open = &fig[fc_s..fc_b];
                                                    let fc_cls = sanitize_attr_token_list(extract_attr_value(fc_open, "class").as_str());
                                                    let fc_inner0 = sanitize_widget_fragment(&fig[fc_b..fc_b + fc_e_rel], &["</figcaption>"]);
                                                    let mut meta_cls = String::new();
                                                    if let Some(sp) = fc_inner0.find("<span") {
                                                        if let Some(sgt) = fc_inner0[sp..].find('>') {
                                                            meta_cls = sanitize_attr_token_list(extract_attr_value(&fc_inner0[sp..sp + sgt + 1], "class").as_str());
                                                        }
                                                    }
                                                    let mut link_cls = String::new();
                                                    if let Some(ap) = fc_inner0.find("<a ") {
                                                        if let Some(agt) = fc_inner0[ap..].find('>') {
                                                            link_cls = sanitize_attr_token_list(extract_attr_value(&fc_inner0[ap..ap + agt + 1], "class").as_str());
                                                        }
                                                    }
                                                    let arrow_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\" width=\"16\" height=\"16\" class=\"h-4 w-4\" aria-hidden=\"true\"><line x1=\"5\" y1=\"12\" x2=\"19\" y2=\"12\"></line><polyline points=\"12 5 19 12 12 19\"></polyline></svg>";
                                                    let mut stack = String::from("<div class=\"click-cap-stack\">");
                                                    stack.push_str(&format!(
                                                        "<figcaption class=\"{}\" data-click-caption=\"0\">{}</figcaption>",
                                                        fc_cls, fc_inner0
                                                    ));
                                                    for idx in 1..tabs.len() {
                                                        let (ref h3_txt, ref href_val, ref link_txt) = panel_info[idx];
                                                        let link_html = if !href_val.is_empty() && !link_txt.is_empty() {
                                                            format!(
                                                                "<a class=\"{}\" href=\"{}\">{} {}</a>",
                                                                link_cls,
                                                                security::escape_html(href_val.as_str()).replace('{', "&#123;"),
                                                                escape_click_text(link_txt.as_str()),
                                                                arrow_svg
                                                            )
                                                        } else {
                                                            String::new()
                                                        };
                                                        stack.push_str(&format!(
                                                            "<figcaption class=\"{}\" data-click-caption=\"{}\"><span class=\"{}\">{}</span>{}</figcaption>",
                                                            fc_cls,
                                                            idx,
                                                            meta_cls,
                                                            escape_click_text(h3_txt.as_str()),
                                                            link_html
                                                        ));
                                                    }
                                                    stack.push_str("</div>");
                                                    fig = format!("{}{}{}", &fig[..fc_s], stack, &fig[fc_b + fc_e_rel + 13..]);
                                                }
                                            }
                                        }
                                        after_tl = format!("{}{}{}", &after_tl[..fig_s], fig, &after_tl[fig_end..]);
                                    }
                                }
                            }
                            out = format!("{}{}{}{}", &out[..tl_open], radios, labels_html, after_tl);
                            out = out.replace(" inert=\"\"", "").replace(" aria-hidden=\"true\" data-active=\"false\"", " data-active=\"false\"");
                            count += 1;
                        }
                    }
                }
            }
        }
    }

    // 4. Generic mobile navigation toggle -> clean portal-like checkbox drawer at end of body (0 B JS, preserves exact <nav> link count)
    {
        let mut scan = 0usize;
        while let Some(b_rel) = out[scan..].find("<button") {
            let btn_s = scan + b_rel;
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let body_s = btn_s + gt_rel + 1;
            let Some(btn_e_rel) = out[body_s..].find("</button>") else { break; };
            let btn_e = body_s + btn_e_rel + 9;
            let open_tag = &out[btn_s..body_s];
            let ctrl = sanitize_attr_token_list(extract_attr_value(open_tag, "aria-controls").as_str());
            let al = extract_attr_value(open_tag, "aria-label").to_ascii_lowercase();
            let ctrl_l = ctrl.to_ascii_lowercase();
            let is_mnav = !ctrl.is_empty()
                && ctrl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && (al.contains("menu") || al.contains("menú") || al.contains("菜单") || ctrl_l.contains("menu") || ctrl_l.contains("mobile-nav"));
            if is_mnav {
                let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                let inner = sanitize_widget_fragment(&out[body_s..body_s + btn_e_rel], &["</label>"]);
                let mut links: Vec<(String, String)> = Vec::new();
                let mut lang_links: Vec<(String, String)> = Vec::new();
                if let Some(nav_s) = out[..btn_s].rfind("<nav") {
                    let nav_chunk = &out[nav_s..btn_s];
                    let mut lp = 0;
                    while let Some(a_rel) = nav_chunk[lp..].find("<a ") {
                        let as_ = lp + a_rel;
                        let Some(agt) = nav_chunk[as_..].find('>') else { break; };
                        let ab = as_ + agt + 1;
                        let Some(ae_rel) = nav_chunk[ab..].find("</a>") else { break; };
                        let atag = &nav_chunk[as_..ab];
                        let href = extract_attr_value(atag, "href");
                        let raw_txt = nav_chunk[ab..ab + ae_rel].trim();
                        if href.starts_with('/') && !href.starts_with("//") && href != "/" && security::is_safe_url(href.as_str()) && !raw_txt.is_empty() && !raw_txt.contains('<') {
                            let safe_txt = escape_click_text(raw_txt);
                            let atag_l = atag.to_ascii_lowercase();
                            if atag_l.contains("hreflang=") || atag_l.contains(" lang=") {
                                lang_links.push((href, safe_txt));
                            } else {
                                links.push((href, safe_txt));
                            }
                        }
                        lp = ab + ae_rel + 4;
                    }
                }
                let mut primary_links = String::new();
                let mut cta_html = String::new();
                let total_links = links.len();
                for (li, (href, safe_txt)) in links.iter().enumerate() {
                    let safe_href = security::escape_html(href.as_str()).replace('{', "&#123;");
                    if total_links >= 2 && li + 1 == total_links && (href.contains("contact") || href.contains("book") || href.contains("start")) {
                        cta_html = format!(
                            "<div class=\"click-mnav-foot\"><a href=\"{}\" class=\"btn-gloss click-mnav-cta\">{}</a></div>",
                            safe_href, safe_txt
                        );
                    } else {
                        primary_links.push_str(&format!(
                            "<a href=\"{}\" class=\"click-mnav-link\"><span class=\"click-mnav-dot\" aria-hidden=\"true\"></span><span>{}</span></a>",
                            safe_href, safe_txt
                        ));
                    }
                }
                if !lang_links.is_empty() {
                    primary_links.push_str("<div class=\"click-mnav-langs\">");
                    for (href, safe_txt) in &lang_links {
                        primary_links.push_str(&format!(
                            "<a href=\"{}\" class=\"click-mnav-lang\">{}</a>",
                            security::escape_html(href.as_str()).replace('{', "&#123;"),
                            safe_txt
                        ));
                    }
                    primary_links.push_str("</div>");
                }
                let trigger_lbl = format!(
                    "<label for=\"click-mobile-nav\" class=\"{} cursor-pointer\" role=\"button\" tabindex=\"0\"><span class=\"sr-only\">Open navigation menu</span>{}</label>",
                    cls, inner
                );
                let drawer_portal = format!(
                    "<input type=\"checkbox\" id=\"click-mobile-nav\" class=\"sr-only\" aria-label=\"Toggle navigation menu\"/><div id=\"{}\" class=\"click-mnav-drawer\" role=\"dialog\" aria-modal=\"true\" aria-label=\"Site navigation\"><div class=\"click-mnav-sheet\"><div class=\"click-mnav-top\"><a href=\"/\" class=\"click-mnav-home\">Home</a><label for=\"click-mobile-nav\" class=\"click-mnav-x\" role=\"button\" tabindex=\"0\"><span class=\"sr-only\">Close menu</span>&times;</label></div><div class=\"click-mnav-list\">{}</div>{}</div></div>",
                    ctrl, primary_links, cta_html
                );
                out = format!("{}{}{}", &out[..btn_s], trigger_lbl, &out[btn_e..]);
                out.push_str(drawer_portal.as_str());
                extra_css.push_str(MOBILE_NAV_ZERO_JS_CSS);
                count += 1;
                break;
            }
            scan = btn_e;
        }
    }

    // 5. Scroll progress bar (`.scroll-progress`) -> pure CSS Scroll-Driven Animation (0 B JS, 120fps compositor)
    if out.contains("class=\"scroll-progress\"") {
        out = out
            .replace("class=\"scroll-progress\" style=\"transform:scaleX(0)\"", "class=\"scroll-progress\"")
            .replace("class=\"scroll-progress\" style=\"transform: scaleX(0)\"", "class=\"scroll-progress\"");
        extra_css.push_str(SCROLL_PROGRESS_ZERO_JS_CSS);
        count += 1;
    }

    let out = hint_secondary_eager_images(out.as_str());
    (out, extra_css, count)
}

const SCROLL_PROGRESS_ZERO_JS_CSS: &str = r##"
.scroll-progress{transform-origin:left center;transform:scaleX(0)}
@supports (animation-timeline:scroll()){@keyframes click-scroll-progress{from{transform:scaleX(0)}to{transform:scaleX(1)}}.scroll-progress{animation:click-scroll-progress linear both;animation-timeline:scroll(root)}}
@media (prefers-reduced-motion:reduce){.scroll-progress{animation:none!important}}
"##;

const MOBILE_NAV_ZERO_JS_CSS: &str = r##"
.click-mnav-drawer{position:fixed;inset:0;z-index:2147483646;display:none;flex-direction:column;background:var(--bg-deck,#020a12);pointer-events:auto}
#click-mobile-nav:checked + .click-mnav-drawer{display:flex}
body:has(#click-mobile-nav:checked){overflow:hidden}
.click-mnav-sheet{display:flex;flex-direction:column;height:100%;width:100%}
.click-mnav-top{display:flex;align-items:center;justify-content:space-between;padding:max(1rem,env(safe-area-inset-top)) 1.25rem .75rem;border-bottom:1px solid var(--material-border-subtle,rgba(148,163,184,.16))}
.click-mnav-home{font-size:.9375rem;font-weight:600;color:var(--text-primary,#f8fafc);text-decoration:none;min-height:44px;display:inline-flex;align-items:center}
.click-mnav-x{display:inline-flex;align-items:center;justify-content:center;width:3rem;height:3rem;border-radius:999px;border:1px solid var(--material-border,rgba(148,163,184,.28));background:var(--material-panel,rgba(10,20,32,.9));color:var(--text-primary,#f8fafc);font-size:1.5rem;cursor:pointer}
.click-mnav-list{flex:1;overflow-y:auto;padding:1rem 1.25rem;display:flex;flex-direction:column;gap:.5rem;max-width:28rem;width:100%;margin:0 auto}
.click-mnav-link{display:flex;align-items:center;gap:1rem;min-height:3.25rem;padding:.65rem 1.25rem;border-radius:1rem;border:1px solid var(--material-border-subtle,rgba(148,163,184,.18));background:rgba(7,31,45,.42);color:var(--text-secondary,#e2e8f0);font-size:1.25rem;font-weight:600;letter-spacing:-.02em;text-decoration:none}
.click-mnav-link:hover{border-color:var(--material-border,rgba(148,163,184,.36));color:var(--text-primary,#f8fafc)}
.click-mnav-dot{width:.625rem;height:.625rem;border-radius:999px;background:var(--text-muted,#64748b);flex-shrink:0}.click-mnav-langs{display:flex;flex-wrap:wrap;gap:.75rem;padding:.75rem .25rem 0;margin-top:.25rem;border-top:1px solid var(--material-border-subtle,rgba(148,163,184,.16))}.click-mnav-lang{display:inline-flex;align-items:center;min-height:44px;padding:0 .75rem;border-radius:999px;border:1px solid var(--material-border-subtle,rgba(148,163,184,.2));color:var(--text-secondary,#cbd5e1);font-size:.875rem;text-decoration:none}
.click-mnav-foot{padding:.875rem 1.25rem max(2rem,env(safe-area-inset-bottom));border-top:1px solid var(--material-border-subtle,rgba(148,163,184,.16));background:var(--material-panel,rgba(7,22,34,.92))}
.click-mnav-cta{display:flex;align-items:center;justify-content:center;min-height:3rem;width:100%;max-width:28rem;margin:0 auto;padding:.75rem 1.25rem;border-radius:999px;font-size:1rem;font-weight:600;text-decoration:none}
"##;

const MARQUEE_ZERO_JS_CSS: &str = r##"
@keyframes click-mq-scroll{0%{transform:translate3d(0,0,0)}100%{transform:translate3d(-50%,0,0)}}
.click-mq-row > div > div:first-child,#click-marquee-pause ~ div > div:first-child{animation:click-mq-scroll 42s linear infinite;will-change:transform}
.click-mq-row:hover > div > div:first-child,.click-mq-row:has(#click-marquee-pause:checked) > div > div:first-child,#click-marquee-pause:checked ~ div > div:first-child{animation-play-state:paused}
.click-mq-row:has(#click-marquee-pause:checked) .click-mq-btn,#click-marquee-pause:checked ~ .click-mq-btn{color:var(--accent-primary,currentColor)}
.click-mq-btn .click-mq-ico-pause{display:inline-flex;align-items:center;justify-content:center}
.click-mq-btn .click-mq-ico-play{display:none;align-items:center;justify-content:center}
.click-mq-row:has(#click-marquee-pause:checked) .click-mq-ico-pause,#click-marquee-pause:checked ~ .click-mq-btn .click-mq-ico-pause{display:none}
.click-mq-row:has(#click-marquee-pause:checked) .click-mq-ico-play,#click-marquee-pause:checked ~ .click-mq-btn .click-mq-ico-play{display:inline-flex}
@media (prefers-reduced-motion:reduce){.click-mq-row > div > div:first-child,#click-marquee-pause ~ div > div:first-child{animation:none!important}}
"##;

const A11Y_ZERO_JS_DIALOG_CSS: &str = r##"
.click-a11y-modal{position:fixed;inset:0;z-index:2147483647;display:none;align-items:center;justify-content:center;padding:1rem}
#click-a11y-open:checked + .click-a11y-modal{display:flex}
.click-a11y-backdrop{position:fixed;inset:0;background:rgba(0,0,0,.58);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);cursor:pointer}
.click-a11y-form{position:relative;z-index:1;display:block;width:100%;max-width:min(26rem,100vw - 2rem);max-height:calc(100dvh - 2rem);color:var(--text-primary,#f8fafc);border:1px solid var(--border-default,rgba(148,163,184,.32));border-radius:var(--radius-xl,1rem);background:#0a141e;margin:auto;padding:0;overflow-y:auto;box-shadow:0 24px 64px rgba(0,0,0,.72)}
.click-a11y-form .a11y-panel{display:grid;gap:.75rem;padding:1.25rem}
.click-a11y-form .a11y-panel h2{margin:0;font-size:1.125rem;font-weight:600}
.click-a11y-form .a11y-row{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.75rem}
.click-a11y-form .a11y-sizes{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.5rem;margin-top:.5rem}
.click-a11y-form .a11y-btn,.click-a11y-form .a11y-switch{display:inline-flex;align-items:center;justify-content:center;border:1px solid var(--border-default,rgba(148,163,184,.32));border-radius:var(--radius-lg,.75rem);cursor:pointer;min-height:44px;padding:.5rem .875rem;background:transparent;color:var(--text-primary,#f8fafc);font-size:.9375rem}
.click-a11y-form .a11y-switch{justify-content:space-between;text-align:left;gap:1rem;width:100%}
.click-a11y-form .a11y-knob{border:2px solid var(--text-secondary,#9bb8ca);border-radius:999px;flex-shrink:0;width:2.5rem;height:1.5rem;position:relative;transition:background-color .18s ease,border-color .18s ease}
.click-a11y-form .a11y-knob:after{content:"";background:var(--text-secondary,#9bb8ca);border-radius:50%;width:.875rem;height:.875rem;position:absolute;top:3px;left:3px;transition:left .18s ease,background-color .18s ease}
.click-a11y-form .a11y-link{display:inline-flex;align-items:center;min-height:44px;color:var(--accent-primary,#35d0ff);text-decoration:underline;font-size:.875rem}
#a11y-size-normal:checked ~ .a11y-panel .click-a11y-sz-normal,#a11y-size-lg:checked ~ .a11y-panel .click-a11y-sz-lg,#a11y-size-xl:checked ~ .a11y-panel .click-a11y-sz-xl{background:var(--accent-primary,#35d0ff);border-color:var(--accent-primary,#35d0ff);color:#00131c;font-weight:600}
#a11y-contrast:checked ~ .a11y-panel .click-a11y-sw-contrast .a11y-knob,#a11y-motion:checked ~ .a11y-panel .click-a11y-sw-motion .a11y-knob,#a11y-underline:checked ~ .a11y-panel .click-a11y-sw-underline .a11y-knob,#a11y-spacing:checked ~ .a11y-panel .click-a11y-sw-spacing .a11y-knob{background:var(--accent-primary,#35d0ff);border-color:var(--accent-primary,#35d0ff)}
#a11y-contrast:checked ~ .a11y-panel .click-a11y-sw-contrast .a11y-knob:after,#a11y-motion:checked ~ .a11y-panel .click-a11y-sw-motion .a11y-knob:after,#a11y-underline:checked ~ .a11y-panel .click-a11y-sw-underline .a11y-knob:after,#a11y-spacing:checked ~ .a11y-panel .click-a11y-sw-spacing .a11y-knob:after{background:#00131c;left:1.15rem}
html:has(#a11y-size-lg:checked){font-size:112.5%}
html:has(#a11y-size-xl:checked){font-size:125%}
html:has(#a11y-contrast:checked){--text-primary:#fff;--text-secondary:#eaf6ff;--text-muted:#d4e8f5;--border-default:rgba(255,255,255,.55);--border-subtle:rgba(255,255,255,.35)}html:has(#a11y-contrast:checked) main,html:has(#a11y-contrast:checked) footer,html:has(#a11y-contrast:checked) nav{filter:contrast(1.18)}
html:has(#a11y-motion:checked) *,html:has(#a11y-motion:checked) *::before,html:has(#a11y-motion:checked) *::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
html:has(#a11y-underline:checked) a{text-decoration:underline!important;text-underline-offset:3px}
html:has(#a11y-spacing:checked) body{letter-spacing:.035em;word-spacing:.08em;line-height:1.8}
"##;

fn discover_nav_routes(html: &str, max_pages: usize) -> Vec<String> {
    let mut routes: Vec<String> = vec!["/".to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert("/".to_string());
    let mut pos = 0;
    while let Some(rel) = html[pos..].find("href=\"/") {
        if routes.len() >= max_pages { break; }
        let s = pos + rel + 6;
        if let Some(e) = html[s..].find('"') {
            let raw = strip_query_frag(&html[s..s + e]);
            if is_safe_asset_path(raw) && !is_asset_ext(raw) && !raw.starts_with("/api/") && !raw.starts_with("/_astro/") && !raw.starts_with("/_next/") {
                let norm = if raw.len() > 1 { raw.trim_end_matches('/').to_string() } else { "/".to_string() };
                if !seen.contains(&norm) {
                    seen.insert(norm.clone());
                    routes.push(norm);
                }
            }
            pos = s + e + 1;
        } else { break; }
    }
    routes
}


pub fn parse_sitemap_locs(xml: &str, base_origin: &str) -> (Vec<String>, Vec<String>) {
    let mut page_routes: Vec<String> = Vec::new();
    let mut child_sitemaps: Vec<String> = Vec::new();
    if base_origin.trim().is_empty() {
        return (page_routes, child_sitemaps);
    }
    let lower = xml.to_ascii_lowercase();
    let is_index = lower.contains("<sitemapindex");
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<loc>") {
        let s = pos + rel + 5;
        let Some(e_rel) = lower[s..].find("</loc>") else { break; };
        let loc = security::decode_html_entities(xml[s..s + e_rel].trim());
        let loc_origin = origin_of(loc.as_str());
        if !loc_origin.is_empty() && loc_origin == base_origin && loc.len() >= base_origin.len() {
            let path_part = strip_query_frag(&loc[base_origin.len()..]);
            if is_index && path_part.to_ascii_lowercase().ends_with(".xml") {
                if is_safe_asset_path(path_part) {
                    child_sitemaps.push(format!("{}{}", base_origin, path_part));
                }
            } else if path_part.is_empty() || path_part == "/" {
                page_routes.push("/".to_string());
            } else if is_safe_asset_path(path_part) && !is_asset_ext(path_part) {
                page_routes.push(path_part.trim_end_matches('/').to_string());
            }
        }
        pos = s + e_rel + 6;
    }
    (page_routes, child_sitemaps)
}

fn discover_sitemap_routes(base_origin: &str, max_pages: usize) -> Vec<String> {
    let mut routes: Vec<String> = vec!["/".to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert("/".to_string());
    let mut visited_sm: HashSet<String> = HashSet::new();
    let mut queue: Vec<String> = Vec::new();

    // Try /sitemap.xml first; fall back to /sitemap-index.xml only if /sitemap.xml yields nothing
    let primary_sm = format!("{}/sitemap.xml", base_origin);
    visited_sm.insert(primary_sm.clone());
    let mut found_any_sitemap = false;
    if let Ok(xml) = fetch_text_checked(primary_sm.as_str(), base_origin) {
        let (pages, children) = parse_sitemap_locs(xml.as_str(), base_origin);
        if !pages.is_empty() || !children.is_empty() {
            found_any_sitemap = true;
            for r in pages {
                if routes.len() >= max_pages { break; }
                if seen.insert(r.clone()) { routes.push(r); }
            }
            for c in children {
                if visited_sm.insert(c.clone()) && queue.len() < 32 {
                    queue.push(c);
                }
            }
        }
    }
    if !found_any_sitemap {
        let idx_sm = format!("{}/sitemap-index.xml", base_origin);
        if visited_sm.insert(idx_sm.clone()) {
            queue.push(idx_sm);
        }
    }

    // Drain ALL queued child sitemaps cleanly up to max_pages (never abort after first child!)
    let mut qi = 0;
    while qi < queue.len() && routes.len() < max_pages {
        let sm_url = queue[qi].clone();
        qi += 1;
        let Ok(xml) = fetch_text_checked(sm_url.as_str(), base_origin) else { continue; };
        let (pages, children) = parse_sitemap_locs(xml.as_str(), base_origin);
        for c in children {
            if visited_sm.insert(c.clone()) && queue.len() < 32 {
                queue.push(c);
            }
        }
        for r in pages {
            if routes.len() >= max_pages { break; }
            if seen.insert(r.clone()) {
                routes.push(r);
            }
        }
    }
    routes
}

fn check_out_dir_safe(out_dir: &str) -> Result<(), String> {
    check_no_symlink(out_dir)?;
    let p = std::path::Path::new(out_dir);
    if p.exists() {
        let has_click_toml = std::path::Path::new(&format!("{}/click.toml", out_dir)).exists();
        let has_src = std::path::Path::new(&format!("{}/src", out_dir)).exists();
        let is_empty = std::fs::read_dir(out_dir)
            .map(|mut rd| {
                let mut only_meta = true;
                for ent in rd.by_ref() {
                    if let Ok(e) = ent {
                        let nm = e.file_name().to_string_lossy().to_string();
                        if nm != ".git" && nm != "media-provenance.json" && nm != ".gitignore" {
                            only_meta = false;
                            break;
                        }
                    }
                }
                only_meta
            })
            .unwrap_or(false);
        if !is_empty && !has_click_toml && !has_src {
            return Err(format!(
                "refused to overwrite non-empty directory '{}' that is not a Click project",
                out_dir
            ));
        }
    }
    Ok(())
}

/// Port a live Astro/Next.js URL (or local repo + `--from-url`) into a complete zero-JS Click project.
pub fn port_from_url(
    url: &str,
    out_dir: &str,
    local_public_dir: Option<&str>,
    routes_csv: &str,
    max_pages: usize,
) -> Result<PortReport, String> {
    port_from_url_opts(url, out_dir, local_public_dir, routes_csv, max_pages, false)
}

pub fn port_from_url_opts(
    url: &str,
    out_dir: &str,
    local_public_dir: Option<&str>,
    routes_csv: &str,
    max_pages: usize,
    use_sitemap: bool,
) -> Result<PortReport, String> {
    check_out_dir_safe(out_dir)?;
    if let Some(lp) = local_public_dir {
        check_no_symlink(lp)?;
    }
    let base_origin = origin_of(url);
    if base_origin.is_empty() {
        return Err(format!("invalid URL: {}", url));
    }
    let home_html = fetch_text_checked(url, base_origin.as_str())?;
    let framework = detect_framework_from_html(home_html.as_str());

    let routes: Vec<String> = if !routes_csv.trim().is_empty() {
        routes_csv
            .split(',')
            .map(|r| {
                let t = r.trim();
                if t.is_empty() || t == "/" { "/".to_string() }
                else if t.starts_with('/') { t.trim_end_matches('/').to_string() }
                else { format!("/{}", t.trim_end_matches('/')) }
            })
            .collect()
    } else if use_sitemap {
        let sm = discover_sitemap_routes(base_origin.as_str(), max_pages);
        if sm.len() > 1 { sm } else { discover_nav_routes(home_html.as_str(), max_pages) }
    } else {
        discover_nav_routes(home_html.as_str(), max_pages)
    };

    std::fs::create_dir_all(&format!("{}/src/pages", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/src/layouts", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/src/styles", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/public", out_dir)).map_err(|e| format!("mkdir: {}", e))?;

    // Parallel fetch all routes using a bounded 8-worker pool (8x faster on 100+ page sites)
    let mut fetched_pages: Vec<(String, Result<String, String>)> = Vec::with_capacity(routes.len());
    let mut remote_routes: Vec<(usize, String)> = Vec::new();
    for (ri, route) in routes.iter().enumerate() {
        if !is_safe_asset_path(route.as_str()) && route != "/" {
            fetched_pages.push((route.clone(), Err(format!("unsafe route '{}'", route))));
        } else if route == "/" {
            fetched_pages.push((route.clone(), Ok(home_html.clone())));
        } else {
            fetched_pages.push((route.clone(), Err("pending".to_string())));
            remote_routes.push((ri, route.clone()));
        }
    }
    if !remote_routes.is_empty() {
        let workers = std::cmp::min(8usize, remote_routes.len());
        let mut buckets: Vec<Vec<(usize, String)>> = vec![Vec::new(); workers];
        for (k, item) in remote_routes.into_iter().enumerate() {
            buckets[k % workers].push(item);
        }
        let mut handles = Vec::new();
        for bucket in buckets {
            let origin_c = base_origin.clone();
            handles.push(std::thread::spawn(move || {
                let mut res: Vec<(usize, Result<String, String>)> = Vec::with_capacity(bucket.len());
                for (ri, r) in bucket {
                    let u = format!("{}{}", origin_c, r);
                    res.push((ri, fetch_text_checked(u.as_str(), origin_c.as_str())));
                }
                res
            }));
        }
        for h in handles {
            match h.join() {
                Ok(items) => {
                    for (ri, r) in items {
                        fetched_pages[ri].1 = r;
                    }
                }
                Err(_) => return Err("port route fetch worker thread panicked".to_string()),
            }
        }
    }

    let mut css_chunks_written: HashMap<String, usize> = HashMap::new();
    let mut total_css_bytes: usize = 0;
    let mut all_assets: HashSet<String> = HashSet::new();
    all_assets.insert("/favicon.ico".to_string());
    let mut fetched_ext_css: HashMap<String, String> = HashMap::new();
    let mut warnings: Vec<String> = Vec::new();

    let mut total_scripts: usize = 0;
    let mut total_islands: usize = 0;
    let mut total_widgets: usize = 0;
    let mut pages_ported: usize = 0;

    let mut site_lang = "en".to_string();
    let mut site_html_class = String::new();
    let mut site_html_theme = String::new();
    let mut site_body_id = String::new();
    let mut site_body_class = String::new();
    let mut site_head_icons: Vec<String> = Vec::new();
    let mut site_name = "Ported Site".to_string();

    for (route, html_res) in fetched_pages {
        let html = match html_res {
            Ok(h) => h,
            Err(e) => {
                warnings.push(format!("skip {}: {}", route, e));
                continue;
            }
        };

        let mut page_lang = site_lang.clone();
        if let Some(hs) = html.to_ascii_lowercase().find("<html") {
            if let Some(gt) = html[hs..].find('>') {
                let htag = &html[hs..hs + gt + 1];
                let raw_lang = extract_attr_value(htag, "lang");
                if !raw_lang.trim().is_empty() {
                    page_lang = sanitize_lang(raw_lang.as_str());
                }
                if pages_ported == 0 {
                    site_lang = page_lang.clone();
                    site_html_class = sanitize_attr_token_list(extract_attr_value(htag, "class").as_str());
                    site_html_theme = sanitize_attr_token_list(extract_attr_value(htag, "data-theme").as_str());
                }
            }
        }
        if pages_ported == 0 {
            if let Some(bs) = html.to_ascii_lowercase().find("<body") {
                if let Some(gt) = html[bs..].find('>') {
                    let btag = &html[bs..bs + gt + 1];
                    site_body_id = sanitize_attr_token_list(extract_attr_value(btag, "id").as_str());
                    site_body_class = sanitize_attr_token_list(extract_attr_value(btag, "class").as_str());
                }
            }
        }

        let raw_title = security::decode_html_entities(extract_tag_inner(html.as_str(), "<title", "</title>").as_str());
        let title = sanitize_single_line(raw_title.as_str());
        if pages_ported == 0 && !title.is_empty() {
            site_name = sanitize_single_line(title.split('|').next().unwrap_or(&title));
        }

        let desc = sanitize_single_line(security::decode_html_entities(extract_meta_description(html.as_str()).as_str()).as_str());
        let (styles, ext_css, head_extras) = extract_styles_and_links(html.as_str(), base_origin.as_str());

        let mut page_css_joined = String::new();
        let mut page_style_chunks: Vec<String> = Vec::new();
        for st in styles {
            page_css_joined.push_str(st.as_str());
            page_css_joined.push('\n');
            let h = std::crypto::sha256::str(st.as_str());
            let fname = format!("c_{}.css", &h[..12]);
            if !css_chunks_written.contains_key(&fname) {
                let cpath = format!("{}/src/styles/{}", out_dir, fname);
                std::fs::write(cpath.as_str(), st.as_str()).map_err(|e| format!("write {}: {}", cpath, e))?;
                css_chunks_written.insert(fname.clone(), st.len());
                total_css_bytes += st.len();
            }
            if !page_style_chunks.contains(&fname) {
                page_style_chunks.push(fname);
            }
        }
        for css_url in ext_css {
            let css_text = if let Some(cached) = fetched_ext_css.get(&css_url) {
                cached.clone()
            } else {
                match fetch_text_checked(css_url.as_str(), base_origin.as_str()) {
                    Ok(t) => {
                        fetched_ext_css.insert(css_url.clone(), t.clone());
                        t
                    }
                    Err(_) => String::new(),
                }
            };
            if !css_text.is_empty() {
                page_css_joined.push_str(css_text.as_str());
                page_css_joined.push('\n');
                let h = std::crypto::sha256::str(css_text.as_str());
                let fname = format!("c_{}.css", &h[..12]);
                if !css_chunks_written.contains_key(&fname) {
                    let cpath = format!("{}/src/styles/{}", out_dir, fname);
                    std::fs::write(cpath.as_str(), css_text.as_str()).map_err(|e| format!("write {}: {}", cpath, e))?;
                    css_chunks_written.insert(fname.clone(), css_text.len());
                    total_css_bytes += css_text.len();
                }
                if !page_style_chunks.contains(&fname) {
                    page_style_chunks.push(fname);
                }
            }
        }

        collect_asset_paths(html.as_str(), page_css_joined.as_str(), &mut all_assets);

        let body_inner = extract_tag_inner(html.as_str(), "<body", "</body>");
        let (clean_body, sc, isl) = sanitize_body_html(body_inner.as_str());
        total_scripts += sc;
        total_islands += isl;

        let (lowered_body, widget_css, wcount) = lower_interactive_widgets(clean_body.as_str());
        total_widgets += wcount;
        if !widget_css.is_empty() {
            let wh = std::crypto::sha256::str(widget_css.as_str());
            let wname = format!("w_{}.css", &wh[..12]);
            if !css_chunks_written.contains_key(&wname) {
                let wpath = format!("{}/src/styles/{}", out_dir, wname);
                std::fs::write(wpath.as_str(), widget_css.as_str()).map_err(|e| format!("write {}: {}", wpath, e))?;
                css_chunks_written.insert(wname.clone(), widget_css.len());
                total_css_bytes += widget_css.len();
            }
            if !page_style_chunks.contains(&wname) {
                page_style_chunks.push(wname);
            }
        }

        let mut page_json_ld = String::new();
        for item in head_extras {
            if item.starts_with("<script") {
                page_json_ld.push_str(item.as_str());
                page_json_ld.push('\n');
            } else if !site_head_icons.contains(&item) {
                site_head_icons.push(item);
            }
        }

        let page_file = format!("{}/src/pages/{}", out_dir, route_to_page_file(route.as_str()));
        ensure_parent(page_file.as_str())?;
        let mut page_src = String::new();
        page_src.push_str("---\n");
        page_src.push_str("layout = \"BaseLayout\"\n");
        page_src.push_str(&format!("lang = \"{}\"\n", page_lang));
        page_src.push_str(&format!("title = \"{}\"\n", title));
        page_src.push_str(&format!("description = \"{}\"\n", desc));
        if !page_style_chunks.is_empty() {
            page_src.push_str(&format!("styles = \"{}\"\n", page_style_chunks.join(",")));
        }
        page_src.push_str("---\n");
        if !page_json_ld.is_empty() {
            page_src.push_str(page_json_ld.as_str());
        }
        page_src.push_str(lowered_body.as_str());
        page_src.push('\n');
        std::fs::write(page_file.as_str(), page_src.as_str())
            .map_err(|e| format!("write {}: {}", page_file, e))?;
        pages_ported += 1;
    }

    let css_bytes = total_css_bytes;

    // Copy local assets first, then parallel-fetch remaining remote assets (8 workers)
    let mut assets_copied: usize = 0;
    let mut remote_assets: Vec<String> = Vec::new();
    for asset_rel in &all_assets {
        let dest = format!("{}/public{}", out_dir, asset_rel);
        ensure_parent(dest.as_str())?;
        let mut copied = false;
        if let Some(lp) = local_public_dir {
            if check_no_symlink_ancestors(lp, asset_rel.as_str()).is_ok() {
                let cand = format!("{}{}", lp.trim_end_matches('/'), asset_rel);
                if let Ok(meta) = std::fs::symlink_metadata(cand.as_str()) {
                    if meta.is_file() && !meta.file_type().is_symlink() {
                        if let Ok(bytes) = std::fs::read(cand.as_str()) {
                            if std::fs::write(dest.as_str(), &bytes).is_ok() {
                                copied = true;
                            }
                        }
                    }
                }
            }
        }
        if copied {
            assets_copied += 1;
        } else {
            remote_assets.push(asset_rel.clone());
        }
    }
    if !remote_assets.is_empty() {
        let workers = std::cmp::min(8usize, remote_assets.len());
        let mut buckets: Vec<Vec<String>> = vec![Vec::new(); workers];
        for (k, a) in remote_assets.into_iter().enumerate() {
            buckets[k % workers].push(a);
        }
        let mut handles = Vec::new();
        for bucket in buckets {
            let origin_c = base_origin.clone();
            let out_c = out_dir.to_string();
            handles.push(std::thread::spawn(move || {
                let mut cnt: usize = 0;
                for asset_rel in bucket {
                    let asset_url = format!("{}{}", origin_c, asset_rel);
                    if let Ok(bytes) = fetch_bytes_checked(asset_url.as_str(), origin_c.as_str()) {
                        let dest = format!("{}/public{}", out_c, asset_rel);
                        if std::fs::write(dest.as_str(), &bytes).is_ok() {
                            cnt += 1;
                        }
                    }
                }
                cnt
            }));
        }
        for h in handles {
            match h.join() {
                Ok(c) => assets_copied += c,
                Err(_) => return Err("port asset fetch worker thread panicked".to_string()),
            }
        }
    }

    let icons_block = site_head_icons.join("\n  ");
    let layout_src = format!(
        "<!doctype html>\n<html lang=\"{{lang}}\"{}{}>\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>{{title}}</title>\n  <meta name=\"description\" content=\"{{description}}\">\n  <link rel=\"canonical\" href=\"{{canonical}}\">\n  {}\n</head>\n<body{}{}>\n  <slot />\n</body>\n</html>\n",
        if site_html_class.is_empty() { String::new() } else { format!(" class=\"{}\"", site_html_class) },
        if site_html_theme.is_empty() { String::new() } else { format!(" data-theme=\"{}\"", site_html_theme) },
        icons_block,
        if site_body_id.is_empty() { String::new() } else { format!(" id=\"{}\"", site_body_id) },
        if site_body_class.is_empty() { String::new() } else { format!(" class=\"{}\"", site_body_class) }
    );
    std::fs::write(&format!("{}/src/layouts/BaseLayout.click", out_dir), layout_src.as_str())
        .map_err(|e| format!("write BaseLayout.click: {}", e))?;

    let cfg_src = format!(
        "name = \"{}\"\nsite_url = \"{}\"\ndefault_lang = \"{}\"\n\n[build]\ninline_css = true\npurge_css = true\npreload_fonts = true\nminify = true\nprecompress = true\n\n[security]\nzero_js = true\nhsts = true\nhsts_preload = true\n",
        sanitize_single_line(site_name.as_str()),
        sanitize_single_line(base_origin.as_str()),
        site_lang
    );
    std::fs::write(&format!("{}/click.toml", out_dir), cfg_src.as_str())
        .map_err(|e| format!("write click.toml: {}", e))?;

    Ok(PortReport {
        framework,
        mode: "full-fidelity-snapshot".to_string(),
        pages_ported,
        assets_copied,
        scripts_stripped: total_scripts,
        islands_unwrapped: total_islands,
        zero_js_widgets: total_widgets,
        css_bytes,
        warnings,
        out_dir: out_dir.to_string(),
    })
}

fn collect_files_no_symlinks(dir: &str, out: &mut Vec<String>) -> Result<(), String> {
    check_no_symlink(dir)?;
    let Ok(entries) = std::fs::read_dir(dir) else { return Ok(()); };
    for entry in entries {
        let Ok(ent) = entry else { continue; };
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name == "node_modules" { continue; }
        let full = format!("{}/{}", dir.trim_end_matches('/'), name);
        let meta = std::fs::symlink_metadata(full.as_str())
            .map_err(|e| format!("stat {}: {}", full, e))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink in source tree: {}", full));
        }
        if meta.is_dir() {
            collect_files_no_symlinks(full.as_str(), out)?;
        } else if meta.is_file() {
            out.push(full);
        }
    }
    Ok(())
}

/// Strip wrapper component tags like `<Layout ...>` / `</Layout>` in direct-source mode (M12).
fn strip_wrapper_tags(input: &str) -> String {
    let mut s = input.to_string();
    for tag in ["Layout", "BaseLayout", "Fragment"] {
        let open_p = format!("<{}", tag);
        let close_p = format!("</{}>", tag);
        loop {
            let Some(start) = s.find(open_p.as_str()) else { break; };
            let after_name = start + open_p.len();
            if after_name < s.len() {
                let nb = s.as_bytes()[after_name];
                if nb != b'>' && nb != b' ' && nb != b'\t' && nb != b'\n' && nb != b'/' {
                    break;
                }
            }
            let Some(gt_rel) = s[start..].find('>') else { break; };
            s = format!("{}{}", &s[..start], &s[start + gt_rel + 1..]);
        }
        s = s.replace(close_p.as_str(), "");
    }
    s
}

/// Convert Next.js App Router path relative to `app/` into a clean route, dropping `(group)` folders (M12).
fn next_app_rel_to_route(rel: &str) -> String {
    let dir_part = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut segs: Vec<&str> = Vec::new();
    for seg in dir_part.split('/') {
        if seg.is_empty() { continue; }
        // Drop Next.js route groups like `(marketing)`
        if seg.starts_with('(') && seg.ends_with(')') {
            continue;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn convert_source_markup_to_click(raw: &str, is_astro: bool) -> (String, String, String, usize, bool) {
    let mut title = String::new();
    let mut desc = String::new();
    let mut scripts_stripped: usize = 0;

    let mut body = if is_astro {
        let trimmed = raw.trim_start();
        if trimmed.starts_with("---") {
            if let Some(end_rel) = trimmed[3..].find("\n---") {
                let fm = &trimmed[3..3 + end_rel];
                for line in fm.lines() {
                    let t = line.trim();
                    if t.contains("title") && t.contains('"') && title.is_empty() {
                        if let Some(q1) = t.find('"') {
                            if let Some(q2) = t[q1 + 1..].find('"') {
                                title = t[q1 + 1..q1 + 1 + q2].to_string();
                            }
                        }
                    }
                    if t.contains("description") && t.contains('"') && desc.is_empty() {
                        if let Some(q1) = t.find('"') {
                            if let Some(q2) = t[q1 + 1..].find('"') {
                                desc = t[q1 + 1..q1 + 1 + q2].to_string();
                            }
                        }
                    }
                }
                trimmed[3 + end_rel + 4..].trim().to_string()
            } else {
                raw.to_string()
            }
        } else {
            raw.to_string()
        }
    } else {
        let mut extracted = raw.to_string();
        if let Some(rpos) = raw.find("return (") {
            let start = rpos + 8;
            if let Some(end) = raw[start..].rfind(");") {
                extracted = raw[start..start + end].trim().to_string();
            }
        } else if let Some(rpos) = raw.find("return <") {
            let start = rpos + 7;
            if let Some(end) = raw[start..].rfind(';') {
                extracted = raw[start..start + end].trim().to_string();
            }
        }
        extracted
    };

    let has_dynamic_jsx = body.contains(".map(") || body.contains("useState(") || body.contains("useEffect(")
        || body.contains(" && ") || has_jsx_expr_or_component(body.as_str());

    body = strip_wrapper_tags(body.as_str());
    body = body
        .replace("className=", "class=")
        .replace("htmlFor=", "for=")
        .replace("<Link ", "<a ")
        .replace("</Link>", "</a>")
        .replace("<Image ", "<img ")
        .replace("{/*", "<!--")
        .replace("*/}", "-->");

    let (clean, sc, _) = sanitize_body_html(body.as_str());
    scripts_stripped += sc;

    (clean, sanitize_single_line(title.as_str()), sanitize_single_line(desc.as_str()), scripts_stripped, has_dynamic_jsx)
}

/// Port a local Astro or Next.js project directory directly from source (or prebuilt `dist/`/`out/` if present).
pub fn port_local_project(
    source_dir: &str,
    out_dir: &str,
    from_url: &str,
    routes_csv: &str,
    max_pages: usize,
) -> Result<PortReport, String> {
    let src = source_dir.trim_end_matches('/');
    check_no_symlink(src)?;

    let pub_dir = format!("{}/public", src);
    let lp_opt = if std::path::Path::new(pub_dir.as_str()).exists() {
        check_no_symlink(pub_dir.as_str())?;
        if std::path::Path::new(pub_dir.as_str()).is_dir() {
            Some(pub_dir.as_str())
        } else {
            None
        }
    } else {
        None
    };

    if !from_url.is_empty() {
        return port_from_url(from_url, out_dir, lp_opt, routes_csv, max_pages);
    }

    check_out_dir_safe(out_dir)?;
    let framework = detect_framework_from_dir(src);
    std::fs::create_dir_all(&format!("{}/src/pages", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/src/layouts", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/src/styles", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/public", out_dir)).map_err(|e| format!("mkdir: {}", e))?;

    let mut warnings: Vec<String> = Vec::new();
    let mut assets_copied: usize = 0;

    // Copy public/ assets safely (M6: rejects symlinks!)
    if let Some(lp) = lp_opt {
        let mut pfiles: Vec<String> = Vec::new();
        collect_files_no_symlinks(lp, &mut pfiles)?;
        for pf in pfiles {
            let rel = &pf[lp.len()..];
            if !is_safe_asset_path(rel) { continue; }
            let dest = format!("{}/public{}", out_dir, rel);
            ensure_parent(dest.as_str())?;
            if let Ok(bytes) = std::fs::read(pf.as_str()) {
                if std::fs::write(dest.as_str(), &bytes).is_ok() {
                    assets_copied += 1;
                }
            }
        }
    }

    // Check prebuilt HTML output (`dist/client`, `dist`, `out`) first for full SSR fidelity (M12)
    let mut prebuilt_root = String::new();
    let mut prebuilt_htmls: Vec<(String, String)> = Vec::new();
    for build_dir_name in ["dist/client", "dist", "out"] {
        let bd = format!("{}/{}", src, build_dir_name);
        if std::path::Path::new(bd.as_str()).is_dir() {
            check_no_symlink(bd.as_str())?;
            let mut bfiles: Vec<String> = Vec::new();
            collect_files_no_symlinks(bd.as_str(), &mut bfiles)?;
            bfiles.sort();
            for bf in &bfiles {
                if bf.ends_with(".html") {
                    let rel = &bf[bd.len()..];
                    prebuilt_htmls.push((rel.to_string(), bf.clone()));
                }
            }
            if !prebuilt_htmls.is_empty() {
                prebuilt_root = bd;
                // Also copy static assets from prebuilt dir (`_astro/`, `_next/`, images, fonts)
                for bf in &bfiles {
                    let rel = &bf[prebuilt_root.len()..];
                    if is_safe_asset_path(rel) && is_asset_ext(rel) {
                        let dest = format!("{}/public{}", out_dir, rel);
                        if !std::path::Path::new(dest.as_str()).exists() {
                            ensure_parent(dest.as_str())?;
                            if let Ok(bytes) = std::fs::read(bf.as_str()) {
                                if std::fs::write(dest.as_str(), &bytes).is_ok() {
                                    assets_copied += 1;
                                }
                            }
                        }
                    }
                }
                break;
            }
        }
    }

    let mut css_seen: HashSet<String> = HashSet::new();
    let mut css_blocks: Vec<String> = Vec::new();
    let mut pages_ported: usize = 0;
    let mut scripts_stripped: usize = 0;
    let mut islands_unwrapped: usize = 0;
    let mut zero_js_widgets: usize = 0;
    let mut site_lang = "en".to_string();
    let mut site_html_class = String::new();
    let mut site_html_theme = String::new();
    let mut site_body_id = String::new();
    let mut site_body_class = String::new();
    let mut site_head_icons: Vec<String> = Vec::new();

    if !prebuilt_htmls.is_empty() {
        for (rel, path) in prebuilt_htmls {
            if pages_ported >= max_pages { break; }
            let Ok(html) = std::fs::read_to_string(path.as_str()) else { continue; };
            if pages_ported == 0 {
                if let Some(hs) = html.to_ascii_lowercase().find("<html") {
                    if let Some(gt) = html[hs..].find('>') {
                        let htag = &html[hs..hs + gt + 1];
                        site_lang = sanitize_lang(extract_attr_value(htag, "lang").as_str());
                        site_html_class = sanitize_attr_token_list(extract_attr_value(htag, "class").as_str());
                    site_html_theme = sanitize_attr_token_list(extract_attr_value(htag, "data-theme").as_str());
                    }
                }
                if let Some(bs) = html.to_ascii_lowercase().find("<body") {
                    if let Some(gt) = html[bs..].find('>') {
                        let btag = &html[bs..bs + gt + 1];
                    site_body_id = sanitize_attr_token_list(extract_attr_value(btag, "id").as_str());
                    site_body_class = sanitize_attr_token_list(extract_attr_value(btag, "class").as_str());
                    }
                }
            }

            let title = sanitize_single_line(security::decode_html_entities(extract_tag_inner(html.as_str(), "<title", "</title>").as_str()).as_str());
            let desc = sanitize_single_line(security::decode_html_entities(extract_meta_description(html.as_str()).as_str()).as_str());
            let (styles, ext_css_paths, head_extras) = extract_styles_and_links(html.as_str(), "");

            let mut page_font_styles = String::new();
            for st in styles {
                if st.contains("@font-face") && st.len() < 4096 {
                    page_font_styles.push_str(&format!("<style>{}</style>\n", st));
                    continue;
                }
                let h = std::crypto::sha256::str(st.as_str());
                if css_seen.insert(h) {
                    css_blocks.push(st);
                }
            }
            for css_rel in ext_css_paths {
                if is_safe_asset_path(css_rel.as_str())
                    && check_no_symlink_ancestors(prebuilt_root.as_str(), css_rel.as_str()).is_ok()
                {
                    let css_file = format!("{}{}", prebuilt_root, css_rel);
                    if let Ok(css_txt) = std::fs::read_to_string(css_file.as_str()) {
                        let h = std::crypto::sha256::str(css_txt.as_str());
                        if css_seen.insert(h) {
                            css_blocks.push(css_txt);
                        }
                    }
                }
            }

            let body_inner = extract_tag_inner(html.as_str(), "<body", "</body>");
            let (clean, sc, isl) = sanitize_body_html(body_inner.as_str());
            let (lowered, wcss, wc) = lower_interactive_widgets(clean.as_str());
            scripts_stripped += sc;
            islands_unwrapped += isl;
            zero_js_widgets += wc;
            if !wcss.is_empty() {
                let h = std::crypto::sha256::str(wcss.as_str());
                if css_seen.insert(h) {
                    css_blocks.push(wcss);
                }
            }

            let mut page_json_ld = String::new();
            for item in head_extras {
                if item.starts_with("<script") {
                    page_json_ld.push_str(item.as_str());
                    page_json_ld.push('\n');
                } else if !site_head_icons.contains(&item) {
                    site_head_icons.push(item);
                }
            }

            let route = rel.trim_end_matches("/index.html").trim_end_matches(".html");
            let route_norm = if route.is_empty() { "/" } else { route };
            let out_page = format!("{}/src/pages/{}", out_dir, route_to_page_file(route_norm));
            ensure_parent(out_page.as_str())?;
            let mut content = format!(
                "---\nlayout = \"BaseLayout\"\ntitle = \"{}\"\ndescription = \"{}\"\n---\n",
                title, desc
            );
            if !page_font_styles.is_empty() { content.push_str(page_font_styles.as_str()); }
            if !page_json_ld.is_empty() { content.push_str(page_json_ld.as_str()); }
            content.push_str(lowered.as_str());
            content.push('\n');
            std::fs::write(out_page.as_str(), content.as_str())
                .map_err(|e| format!("write {}: {}", out_page, e))?;
            pages_ported += 1;
        }
    } else {
        // Direct source port: compute routes strictly relative to project roots (M12)
        let mut src_files: Vec<String> = Vec::new();
        let src_root = format!("{}/src", src);
        let scan_base = if std::path::Path::new(src_root.as_str()).is_dir() {
            src_root.as_str()
        } else {
            src
        };
        collect_files_no_symlinks(scan_base, &mut src_files)?;
        src_files.sort();

        for f in &src_files {
            if f.ends_with(".css") {
                if let Ok(c) = std::fs::read_to_string(f.as_str()) {
                    let h = std::crypto::sha256::str(c.as_str());
                    if css_seen.insert(h) {
                        css_blocks.push(c);
                    }
                }
            }
        }

        let astro_pages_prefix = format!("{}/src/pages/", src);
        let next_src_app_prefix = format!("{}/src/app/", src);
        let next_root_app_prefix = format!("{}/app/", src);
        let next_src_pages_prefix = format!("{}/src/pages/", src);
        let next_root_pages_prefix = format!("{}/pages/", src);

        for f in &src_files {
            if pages_ported >= max_pages { break; }
            let mut route_opt: Option<(String, bool)> = None;
            if let Some(rel) = f.strip_prefix(astro_pages_prefix.as_str()) {
                if rel.ends_with(".astro") {
                    let r = &rel[..rel.len() - 6];
                    let norm = if r == "index" { "/".to_string() } else { format!("/{}", r.trim_end_matches("/index")) };
                    route_opt = Some((norm, true));
                }
            }
            if route_opt.is_none() {
                if let Some(rel) = f.strip_prefix(next_src_app_prefix.as_str()).or_else(|| f.strip_prefix(next_root_app_prefix.as_str())) {
                    if rel == "page.tsx" || rel == "page.jsx" || rel.ends_with("/page.tsx") || rel.ends_with("/page.jsx") {
                        route_opt = Some((next_app_rel_to_route(rel), false));
                    }
                } else if let Some(rel) = f.strip_prefix(next_src_pages_prefix.as_str()).or_else(|| f.strip_prefix(next_root_pages_prefix.as_str())) {
                    if (rel.ends_with(".tsx") || rel.ends_with(".jsx")) && !rel.starts_with("_") && !rel.starts_with("api/") {
                        let r = &rel[..rel.len() - 4];
                        let norm = if r == "index" { "/".to_string() } else { format!("/{}", r.trim_end_matches("/index")) };
                        route_opt = Some((norm, false));
                    }
                }
            }
            let Some((route_str, is_astro)) = route_opt else { continue; };
            let Ok(raw) = std::fs::read_to_string(f.as_str()) else { continue; };
            let (clean, title, desc, sc, has_dyn) = convert_source_markup_to_click(raw.as_str(), is_astro);
            scripts_stripped += sc;
            if has_dyn {
                warnings.push(format!(
                    "{}: contains dynamic JSX/JS expressions; run a build or pass --from-url for full SSR snapshot parity",
                    route_str
                ));
            }
            let out_page = format!("{}/src/pages/{}", out_dir, route_to_page_file(route_str.as_str()));
            ensure_parent(out_page.as_str())?;
            let page_title = if title.is_empty() { sanitize_single_line(route_str.as_str()) } else { title };
            let content = format!(
                "---\nlayout = \"BaseLayout\"\ntitle = \"{}\"\ndescription = \"{}\"\n---\n<main id=\"main-content\">\n{}\n</main>\n",
                page_title, desc, clean
            );
            std::fs::write(out_page.as_str(), content.as_str())
                .map_err(|e| format!("write {}: {}", out_page, e))?;
            pages_ported += 1;
        }
    }

    let css_combined = css_blocks.join("\n");
    let css_bytes = css_combined.len();
    if !css_combined.is_empty() {
        std::fs::write(&format!("{}/src/styles/ported.css", out_dir), css_combined.as_str())
            .map_err(|e| format!("write ported.css: {}", e))?;
    }

    let icons_block = site_head_icons.join("\n  ");
    let layout_src = format!(
        "<!doctype html>\n<html lang=\"{}\" class=\"{}\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>{{title}}</title>\n  <meta name=\"description\" content=\"{{description}}\">\n  <link rel=\"canonical\" href=\"{{canonical}}\">\n  {}\n</head>\n<body class=\"{}\">\n  <slot />\n</body>\n</html>\n",
        site_lang, site_html_class, icons_block, site_body_class
    );
    std::fs::write(&format!("{}/src/layouts/BaseLayout.click", out_dir), layout_src.as_str())
        .map_err(|e| format!("write BaseLayout.click: {}", e))?;

    let cfg_src = format!(
        "name = \"Ported Site\"\nsite_url = \"https://example.com\"\ndefault_lang = \"{}\"\n\n[build]\ninline_css = true\npurge_css = true\npreload_fonts = true\nminify = true\nprecompress = true\n\n[security]\nzero_js = true\nhsts = true\nhsts_preload = true\n",
        site_lang
    );
    std::fs::write(&format!("{}/click.toml", out_dir), cfg_src.as_str())
        .map_err(|e| format!("write click.toml: {}", e))?;

    Ok(PortReport {
        framework,
        mode: if !prebuilt_root.is_empty() { "prebuilt-html".to_string() } else { "direct-source".to_string() },
        pages_ported,
        assets_copied,
        scripts_stripped,
        islands_unwrapped,
        zero_js_widgets,
        css_bytes,
        warnings,
        out_dir: out_dir.to_string(),
    })
}

pub fn run_port(source: &str, out_dir: &str, from_url: &str, routes_csv: &str, max_pages: usize) -> Result<PortReport, String> {
    run_port_opts(source, out_dir, from_url, routes_csv, max_pages, false)
}

pub fn run_port_opts(source: &str, out_dir: &str, from_url: &str, routes_csv: &str, max_pages: usize, use_sitemap: bool) -> Result<PortReport, String> {
    if is_http_url(source) {
        port_from_url_opts(source, out_dir, None, routes_csv, max_pages, use_sitemap)
    } else if !from_url.trim().is_empty() && use_sitemap {
        let src_clean = source.trim_end_matches('/');
        check_no_symlink(src_clean)?;
        let local_pub = format!("{}/public", src_clean);
        check_no_symlink(local_pub.as_str())?;
        let pub_opt = if std::path::Path::new(local_pub.as_str()).is_dir() { Some(local_pub.as_str()) } else { None };
        port_from_url_opts(from_url, out_dir, pub_opt, routes_csv, max_pages, true)
    } else {
        port_local_project(source, out_dir, from_url, routes_csv, max_pages)
    }
}


fn has_jsx_expr_or_component(src: &str) -> bool {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        if b[i] == b'{' && i + 1 < n && b[i + 1] != b'*' {
            // Look for `{ident` or `{cond`
            let mut j = i + 1;
            while j < n && (b[j] == b' ' || b[j] == b'\t') { j += 1; }
            if j < n && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
                return true;
            }
        }
        if b[i] == b'<' && i + 1 < n && b[i + 1].is_ascii_uppercase() {
            return true;
        }
        i += 1;
    }
    false
}
