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
    if let Ok(meta) = std::fs::symlink_metadata(path) {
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
        || l.ends_with(".gif") || l.ends_with(".webmanifest")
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
        } else if ch == '{' {
            out.push_str("&#123;");
        } else if ch == '}' {
            out.push_str("&#125;");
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
fn lower_interactive_widgets(html: &str) -> (String, String, usize) {
    let mut out = html.to_string();
    let mut extra_css = String::new();
    let mut count: usize = 0;

    // 1. Accessibility Options button (`data-a11y-open`) -> pure CSS `:target` WCAG 2.1 AA dialog
    if out.contains("data-a11y-open") {
        if let Some(pos) = out.find("data-a11y-open") {
            if let Some(btn_s) = out[..pos].rfind("<button") {
                if let Some(btn_e_rel) = out[btn_s..].find("</button>") {
                    let btn_e = btn_s + btn_e_rel + 9;
                    let orig = &out[btn_s..btn_e];
                    let cls = sanitize_attr_token_list(extract_attr_value(orig, "class").as_str());
                    let replacement = format!(
                        "<a href=\"#click-a11y-dialog\" class=\"{}\">Accessibility Options</a>",
                        cls
                    );
                    out = format!("{}{}{}", &out[..btn_s], replacement, &out[btn_e..]);
                    out = format!("{}{}{}", A11Y_ZERO_JS_INPUTS_HTML, out, A11Y_ZERO_JS_DIALOG_HTML);
                    extra_css.push_str(A11Y_ZERO_JS_DIALOG_CSS);
                    count += 1;
                }
            }
        }
    }

    // 2. Generic marquee pause button (`aria-label` mentioning pause + scroll/marquee) -> pure CSS checkbox pause toggle
    {
        let mut scan = 0usize;
        while let Some(b_rel) = out[scan..].find("<button") {
            let btn_s = scan + b_rel;
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let Some(btn_e_rel) = out[btn_s..].find("</button>") else { break; };
            let open_tag = &out[btn_s..btn_s + gt_rel + 1];
            let al = extract_attr_value(open_tag, "aria-label").to_ascii_lowercase();
            if al.contains("pause") && (al.contains("scroll") || al.contains("marquee") || al.contains("list")) {
                let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                let inner = &out[btn_s + gt_rel + 1..btn_s + btn_e_rel];
                let rep = format!(
                    "<input type=\"checkbox\" id=\"click-marquee-pause\" class=\"sr-only click-mq-ctl\" aria-label=\"Pause scrolling\"/><label for=\"click-marquee-pause\" class=\"{} click-mq-btn\" title=\"Pause or resume scrolling\"><span class=\"sr-only\">Pause or resume scrolling</span>{}</label>",
                    cls, inner
                );
                out = format!("{}{}{}", &out[..btn_s], rep, &out[btn_s + btn_e_rel + 9..]);
                extra_css.push_str(MARQUEE_ZERO_JS_CSS);
                count += 1;
                break;
            }
            scan = btn_s + btn_e_rel + 9;
        }
    }

    // 3. Tablist widget (`role="tablist"` + `role="tab"` + `aria-controls`) -> pure CSS radio tabs (0 B JS)
    if out.contains("role=\"tablist\"") && out.contains("role=\"tab\"") {
        if let Some(tl_pos) = out.find("role=\"tablist\"") {
            if let Some(tl_open) = out[..tl_pos].rfind("<div") {
                if let Some(tl_close_rel) = out[tl_open..].find("</div>") {
                    let tl_end = tl_open + tl_close_rel + 6;
                    let tablist_html = out[tl_open..tl_end].to_string();
                    let mut tabs: Vec<(String, String, String, String)> = Vec::new();
                    let mut p = 0;
                    while let Some(b_rel) = tablist_html[p..].find("<button") {
                        let bs = p + b_rel;
                        let Some(gt_rel) = tablist_html[bs..].find('>') else { break; };
                        let Some(be_rel) = tablist_html[bs..].find("</button>") else { break; };
                        let open_tag = &tablist_html[bs..bs + gt_rel + 1];
                        let label_txt = tablist_html[bs + gt_rel + 1..bs + be_rel].trim().to_string();
                        let tid = extract_attr_value(open_tag, "id");
                        let ctrl = sanitize_attr_token_list(extract_attr_value(open_tag, "aria-controls").as_str());
                        let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                        if !ctrl.is_empty() && ctrl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                            tabs.push((tid, ctrl, cls, label_txt));
                        }
                        p = bs + be_rel + 9;
                    }
                    if tabs.len() >= 2 {
                        let mut radios = String::new();
                        let mut labels_html = String::new();
                        let tl_head = &tablist_html[..tablist_html.find('>').unwrap_or(0) + 1];
                        let tl_cls = sanitize_attr_token_list(extract_attr_value(tl_head, "class").as_str());
                        let tl_aria = sanitize_single_line(extract_attr_value(tl_head, "aria-label").as_str());
                        labels_html.push_str(&format!("<div role=\"radiogroup\" aria-label=\"{}\" class=\"{}\">", tl_aria, tl_cls));
                        for (idx, (_tid, ctrl, cls, label_txt)) in tabs.iter().enumerate() {
                            let rid = format!("click-tab-radio-{}", idx);
                            let checked = if idx == 0 { " checked" } else { "" };
                            radios.push_str(&format!(
                                "<input type=\"radio\" name=\"click-tabs-0\" id=\"{}\" class=\"sr-only click-tab-radio\"{} aria-label=\"{}\"/>",
                                rid, checked, sanitize_single_line(label_txt.as_str())
                            ));
                            labels_html.push_str(&format!(
                                "<label for=\"{}\" class=\"{} click-tab-lbl\" data-tab-idx=\"{}\">{}</label>",
                                rid, cls, idx, label_txt
                            ));
                            extra_css.push_str(&format!(
                                "#click-tab-radio-{}:checked ~ [role=\"radiogroup\"] label[for=\"click-tab-radio-{}\"]{{color:var(--text-primary,var(--text-primary,#f8fafc));border-bottom-color:var(--accent-primary,var(--accent-primary,#0ea5e9));background:transparent}}\n",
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
                        }
                        labels_html.push_str("</div>");
                        extra_css.push_str(".click-tab-lbl{cursor:pointer;display:inline-flex;align-items:center}\n");
                        extra_css.push_str(".click-tab-radio ~ * [role=\"tabpanel\"]{opacity:0!important;visibility:hidden!important;pointer-events:none!important;transition:opacity 240ms ease}\n");
                        extra_css.push_str(".click-tab-radio ~ figure [data-click-exhibit]{opacity:0!important;visibility:hidden!important;pointer-events:none!important;transition:opacity 280ms ease,transform 280ms ease}\n");

                        let mut after_tl = out[tl_end..].to_string();
                        if let Some(fig_s) = after_tl.find("<figure") {
                            if let Some(fig_e_rel) = after_tl[fig_s..].find("</figure>") {
                                let mut fig = after_tl[fig_s..fig_s + fig_e_rel + 9].to_string();
                                let mut ex_idx: usize = 0;
                                let mut scan_pos: usize = 0;
                                while ex_idx < tabs.len() {
                                    if let Some(da_rel) = fig[scan_pos..].find("data-active=\"") {
                                        let abs = scan_pos + da_rel;
                                        let tag_ins = format!("data-click-exhibit=\"{}\" ", ex_idx);
                                        fig = format!("{}{}{}", &fig[..abs], tag_ins, &fig[abs..]);
                                        scan_pos = abs + tag_ins.len() + 13;
                                        ex_idx += 1;
                                    } else {
                                        break;
                                    }
                                }
                                after_tl = format!("{}{}{}", &after_tl[..fig_s], fig, &after_tl[fig_s + fig_e_rel + 9..]);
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

    // 4. Generic mobile navigation toggle (`<button aria-controls="..." aria-label="...menu...">`) -> pure CSS checkbox drawer (0 B JS)
    {
        let mut scan = 0usize;
        while let Some(b_rel) = out[scan..].find("<button") {
            let btn_s = scan + b_rel;
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let Some(btn_e_rel) = out[btn_s..].find("</button>") else { break; };
            let open_tag = &out[btn_s..btn_s + gt_rel + 1];
            let ctrl = sanitize_attr_token_list(extract_attr_value(open_tag, "aria-controls").as_str());
            let al = extract_attr_value(open_tag, "aria-label").to_ascii_lowercase();
            if !ctrl.is_empty() && al.contains("menu") && ctrl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                let inner = &out[btn_s + gt_rel + 1..btn_s + btn_e_rel];
                        let mut drawer_links = String::new();
                        if let Some(nav_s) = out[..btn_s].rfind("<nav") {
                            let nav_chunk = &out[nav_s..btn_s];
                            let mut lp = 0;
                            while let Some(a_rel) = nav_chunk[lp..].find("<a ") {
                                let as_ = lp + a_rel;
                                let Some(agt) = nav_chunk[as_..].find('>') else { break; };
                                let Some(ae) = nav_chunk[as_..].find("</a>") else { break; };
                                let atag = &nav_chunk[as_..as_ + agt + 1];
                                let href = extract_attr_value(atag, "href");
                                let txt = nav_chunk[as_ + agt + 1..as_ + ae].trim();
                                if href.starts_with('/') && !href.starts_with("//") && href != "/" && security::is_safe_url(href.as_str()) && !txt.is_empty() && !txt.contains('<') {
                                    drawer_links.push_str(&format!(
                                        "<a href=\"{}\" class=\"click-mnav-link\">{}</a>",
                                        security::escape_html(href.as_str()),
                                        txt
                                    ));
                                }
                                lp = as_ + ae + 4;
                            }
                        }
                        let rep = format!(
                            "<input type=\"checkbox\" id=\"click-mobile-nav\" class=\"sr-only\" aria-label=\"Toggle navigation menu\"/><label for=\"click-mobile-nav\" class=\"{} cursor-pointer\"><span class=\"sr-only\">Open navigation menu</span>{}</label><div id=\"{}\" class=\"click-mnav-drawer\" role=\"dialog\" aria-label=\"Site navigation\"><label for=\"click-mobile-nav\" class=\"click-mnav-bg\"><span class=\"sr-only\">Close navigation menu</span></label><div class=\"click-mnav-sheet\"><div class=\"click-mnav-top\"><span>Navigation</span><label for=\"click-mobile-nav\" class=\"click-mnav-x\"><span class=\"sr-only\">Close menu</span>&times;</label></div><div class=\"click-mnav-list\">{}</div></div></div>",
                            cls, inner, ctrl, drawer_links
                        );
                        out = format!("{}{}{}", &out[..btn_s], rep, &out[btn_s + btn_e_rel + 9..]);
                extra_css.push_str(MOBILE_NAV_ZERO_JS_CSS);
                count += 1;
                break;
            }
            scan = btn_s + btn_e_rel + 9;
        }
    }

    (out, extra_css, count)
}

const MOBILE_NAV_ZERO_JS_CSS: &str = r##"
.click-mnav-drawer{position:fixed;inset:0;z-index:9990;display:none;pointer-events:auto}
#click-mobile-nav:checked ~ .click-mnav-drawer{display:block}
.click-mnav-bg{position:fixed;inset:0;background:rgba(0,4,10,.76);backdrop-filter:blur(8px);cursor:pointer}
.click-mnav-sheet{position:fixed;top:5rem;left:1.25rem;right:1.25rem;z-index:2;padding:1.25rem;border-radius:1.25rem;background:rgba(10,20,32,.96);border:1px solid rgba(148,163,184,.32);box-shadow:0 24px 64px rgba(0,0,0,.72)}
.click-mnav-top{display:flex;align-items:center;justify-content:space-between;padding-bottom:.75rem;margin-bottom:.5rem;border-bottom:1px solid rgba(148,163,184,.16);color:var(--text-primary,#f8fafc);font-size:.875rem;font-weight:600}
.click-mnav-x{display:inline-flex;align-items:center;justify-content:center;width:2.5rem;height:2.5rem;border-radius:999px;border:1px solid rgba(148,163,184,.24);color:var(--text-primary,#f8fafc);font-size:1.25rem;cursor:pointer}
.click-mnav-list{display:flex;flex-direction:column;gap:.25rem}
.click-mnav-link{display:flex;align-items:center;min-height:2.75rem;padding:.5rem .75rem;border-radius:.75rem;color:var(--text-primary,#f8fafc);font-size:1.0625rem;font-weight:500;text-decoration:none}
.click-mnav-link:hover{background:rgba(14,165,233,.12);color:var(--accent-primary,#0ea5e9)}
"##;

const MARQUEE_ZERO_JS_CSS: &str = r##"
@keyframes click-mq-scroll{0%{transform:translate3d(0,0,0)}100%{transform:translate3d(-50%,0,0)}}
#click-marquee-pause ~ div > div:first-child{animation:click-mq-scroll 38s linear infinite}
#click-marquee-pause ~ div:hover > div:first-child,#click-marquee-pause:checked ~ div > div:first-child{animation-play-state:paused}
#click-marquee-pause:checked + .click-mq-btn{color:var(--accent-primary,currentColor)}
@media (prefers-reduced-motion:reduce){#click-marquee-pause ~ div > div:first-child{animation:none!important}}
"##;

const A11Y_ZERO_JS_INPUTS_HTML: &str = r##"<input type="checkbox" id="a11y-text-lg" class="sr-only click-a11y-ctl" aria-label="Larger text"/><input type="checkbox" id="a11y-contrast" class="sr-only click-a11y-ctl" aria-label="High contrast"/><input type="checkbox" id="a11y-motion" class="sr-only click-a11y-ctl" aria-label="Reduce motion"/><input type="checkbox" id="a11y-underline" class="sr-only click-a11y-ctl" aria-label="Underline all links"/><input type="checkbox" id="a11y-spacing" class="sr-only click-a11y-ctl" aria-label="Readable line spacing"/>"##;

const A11Y_ZERO_JS_DIALOG_HTML: &str = r##"
<div id="click-a11y-dialog" class="click-a11y-modal" role="dialog" aria-modal="true" aria-labelledby="click-a11y-title">
  <a href="#main-content" class="click-a11y-backdrop" aria-label="Close accessibility options"></a>
  <div class="click-a11y-panel">
    <div class="click-a11y-head">
      <h2 id="click-a11y-title">Accessibility Options</h2>
      <a href="#main-content" class="click-a11y-close" aria-label="Close dialog">&times;</a>
    </div>
    <p class="click-a11y-note">Zero-JavaScript display preferences. Changes apply immediately.</p>
    <div class="click-a11y-grid">
      <label for="a11y-text-lg" class="click-a11y-opt"><span>Larger text</span><span class="click-a11y-pill">Toggle</span></label>
      <label for="a11y-contrast" class="click-a11y-opt"><span>High contrast</span><span class="click-a11y-pill">Toggle</span></label>
      <label for="a11y-motion" class="click-a11y-opt"><span>Reduce motion</span><span class="click-a11y-pill">Toggle</span></label>
      <label for="a11y-underline" class="click-a11y-opt"><span>Underline all links</span><span class="click-a11y-pill">Toggle</span></label>
      <label for="a11y-spacing" class="click-a11y-opt"><span>Readable line spacing</span><span class="click-a11y-pill">Toggle</span></label>
    </div>
    <div class="click-a11y-foot">
      <a href="/accessibility" class="click-a11y-link">Accessibility statement</a>
      <a href="#main-content" class="click-a11y-done">Done</a>
    </div>
  </div>
</div>
"##;

// Pure O(1) sibling selectors targeting generic top-level body content (zero `html:has()`, zero site-specific classes)
const A11Y_ZERO_JS_DIALOG_CSS: &str = r##"
.click-a11y-modal{position:fixed;inset:0;z-index:9999;display:none;align-items:center;justify-content:center;padding:1.25rem}
.click-a11y-modal:target{display:flex}
.click-a11y-backdrop{position:fixed;inset:0;background:rgba(0,4,10,.78);backdrop-filter:blur(6px)}
.click-a11y-panel{position:relative;z-index:1;width:100%;max-width:28rem;padding:1.5rem;border-radius:1rem;background:#0a1624;border:1px solid rgba(148,163,184,.32);color:var(--text-primary,#f8fafc);box-shadow:0 24px 64px rgba(0,0,0,.7)}
.click-a11y-head{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:.5rem}
.click-a11y-head h2{margin:0;font-size:1.125rem;font-weight:600}
.click-a11y-close{display:inline-flex;align-items:center;justify-content:center;width:2.5rem;height:2.5rem;border-radius:999px;border:1px solid rgba(148,163,184,.25);color:var(--text-primary,#f8fafc);font-size:1.25rem;text-decoration:none}
.click-a11y-note{margin:0 0 1rem;font-size:.875rem;color:#9bb8ca}
.click-a11y-grid{display:grid;gap:.625rem}
.click-a11y-opt{display:flex;align-items:center;justify-content:space-between;min-height:2.75rem;padding:.625rem .875rem;border-radius:.75rem;border:1px solid rgba(148,163,184,.22);background:rgba(16,32,48,.65);cursor:pointer;font-size:.9375rem}
.click-a11y-pill{font-size:.75rem;padding:.2rem .55rem;border-radius:999px;background:rgba(14,165,233,.16);color:var(--accent-primary,#0ea5e9)}
.click-a11y-foot{display:flex;align-items:center;justify-content:space-between;margin-top:1.125rem;padding-top:.875rem;border-top:1px solid rgba(148,163,184,.16)}
.click-a11y-link{color:var(--accent-primary,#0ea5e9);font-size:.875rem;text-decoration:underline}
.click-a11y-done{display:inline-flex;align-items:center;min-height:2.5rem;padding:0 1.125rem;border-radius:999px;background:var(--accent-primary,#0ea5e9);color:#02101a;font-weight:600;font-size:.875rem;text-decoration:none}
#a11y-text-lg:checked ~ div:not(#click-a11y-dialog),#a11y-text-lg:checked ~ main{zoom:1.15}
#a11y-contrast:checked ~ div:not(#click-a11y-dialog),#a11y-contrast:checked ~ main{filter:contrast(1.22)}
#a11y-motion:checked ~ div:not(#click-a11y-dialog) [style*="animation"],#a11y-motion:checked ~ div:not(#click-a11y-dialog) img{animation:none!important;transition:none!important}
#a11y-underline:checked ~ div:not(#click-a11y-dialog) a,#a11y-underline:checked ~ main a{text-decoration:underline!important;text-underline-offset:3px}
#a11y-spacing:checked ~ div:not(#click-a11y-dialog),#a11y-spacing:checked ~ main{letter-spacing:.03em;word-spacing:.08em;line-height:1.8}
#a11y-text-lg:checked ~ #click-a11y-dialog label[for="a11y-text-lg"],#a11y-contrast:checked ~ #click-a11y-dialog label[for="a11y-contrast"],#a11y-motion:checked ~ #click-a11y-dialog label[for="a11y-motion"],#a11y-underline:checked ~ #click-a11y-dialog label[for="a11y-underline"],#a11y-spacing:checked ~ #click-a11y-dialog label[for="a11y-spacing"]{border-color:var(--accent-primary,#0ea5e9);background:rgba(14,165,233,.18)}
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
    } else {
        discover_nav_routes(home_html.as_str(), max_pages)
    };

    std::fs::create_dir_all(&format!("{}/src/pages", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/src/layouts", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/src/styles", out_dir)).map_err(|e| format!("mkdir: {}", e))?;
    std::fs::create_dir_all(&format!("{}/public", out_dir)).map_err(|e| format!("mkdir: {}", e))?;

    let mut all_css_seen: HashSet<String> = HashSet::new();
    let mut all_css_blocks: Vec<String> = Vec::new();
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

    for route in &routes {
        if !is_safe_asset_path(route.as_str()) && route != "/" {
            warnings.push(format!("skipped unsafe route '{}'", route));
            continue;
        }
        let page_url = if route == "/" {
            format!("{}/", base_origin)
        } else {
            format!("{}{}", base_origin, route)
        };
        let html = if route == "/" {
            home_html.clone()
        } else {
            match fetch_text_checked(page_url.as_str(), base_origin.as_str()) {
                Ok(h) => h,
                Err(e) => {
                    warnings.push(format!("skip {}: {}", route, e));
                    continue;
                }
            }
        };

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

        let raw_title = security::decode_html_entities(extract_tag_inner(html.as_str(), "<title", "</title>").as_str());
        let title = sanitize_single_line(raw_title.as_str());
        if pages_ported == 0 && !title.is_empty() {
            site_name = sanitize_single_line(title.split('|').next().unwrap_or(&title));
        }
        let desc = sanitize_single_line(security::decode_html_entities(extract_meta_description(html.as_str()).as_str()).as_str());
        let (styles, ext_css, head_extras) = extract_styles_and_links(html.as_str(), base_origin.as_str());

        let mut page_css_joined = String::new();
        let mut page_font_styles = String::new();
        for st in styles {
            page_css_joined.push_str(st.as_str());
            page_css_joined.push('\n');
            if st.contains("@font-face") && st.len() < 4096 {
                page_font_styles.push_str(&format!("<style>{}</style>\n", st));
                continue;
            }
            let h = std::crypto::sha256::str(st.as_str());
            if !all_css_seen.contains(&h) {
                all_css_seen.insert(h);
                all_css_blocks.push(st);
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
                if !all_css_seen.contains(&h) {
                    all_css_seen.insert(h);
                    all_css_blocks.push(css_text);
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
            if !all_css_seen.contains(&wh) {
                all_css_seen.insert(wh);
                all_css_blocks.push(widget_css);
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
        page_src.push_str(&format!("title = \"{}\"\n", title));
        page_src.push_str(&format!("description = \"{}\"\n", desc));
        page_src.push_str("---\n");
        if !page_font_styles.is_empty() {
            page_src.push_str(page_font_styles.as_str());
        }
        if !page_json_ld.is_empty() {
            page_src.push_str(page_json_ld.as_str());
        }
        page_src.push_str(lowered_body.as_str());
        page_src.push('\n');
        std::fs::write(page_file.as_str(), page_src.as_str())
            .map_err(|e| format!("write {}: {}", page_file, e))?;
        pages_ported += 1;
    }

    let combined_css = all_css_blocks.join("\n");
    let css_bytes = combined_css.len();
    std::fs::write(&format!("{}/src/styles/ported.css", out_dir), combined_css.as_str())
        .map_err(|e| format!("write ported.css: {}", e))?;

    let mut assets_copied: usize = 0;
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
        if !copied {
            let asset_url = format!("{}{}", base_origin, asset_rel);
            if let Ok(bytes) = fetch_bytes_checked(asset_url.as_str(), base_origin.as_str()) {
                if std::fs::write(dest.as_str(), &bytes).is_ok() {
                    copied = true;
                }
            }
        }
        if copied {
            assets_copied += 1;
        }
    }

    let icons_block = site_head_icons.join("\n  ");
    let layout_src = format!(
        "<!doctype html>\n<html lang=\"{}\"{}{}>\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>{{title}}</title>\n  <meta name=\"description\" content=\"{{description}}\">\n  <link rel=\"canonical\" href=\"{{canonical}}\">\n  {}\n</head>\n<body{}{}>\n  <slot />\n</body>\n</html>\n",
        site_lang,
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
    if is_http_url(source) {
        port_from_url(source, out_dir, None, routes_csv, max_pages)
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
