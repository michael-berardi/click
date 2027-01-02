// Click security engine: compile-time XSS elimination, zero-JS CSP on every response,
// HTML/SVG tag-tokenizer static auditor (entity-decoded URLs, every on* handler, srcdoc, strict JSON-LD),
// URL/path guards, fail-closed CSRF verification, and strict HTTP headers.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use crate::config::{self, SiteConfig};

/// Case-insensitive ASCII suffix check without heap allocation.
fn ends_with_ci(s: &str, suffix: &[u8]) -> bool {
    let b = s.as_bytes();
    b.len() >= suffix.len() && b[b.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn is_html_ext(url: &str) -> bool {
    ends_with_ci(url, b".html") || ends_with_ci(url, b".htm")
}

fn is_font_ext(url: &str) -> bool {
    ends_with_ci(url, b".woff2") || ends_with_ci(url, b".woff")
}

fn is_static_media_ext(url: &str) -> bool {
    is_font_ext(url)
        || ends_with_ci(url, b".webp")
        || ends_with_ci(url, b".avif")
        || ends_with_ci(url, b".png")
        || ends_with_ci(url, b".jpg")
        || ends_with_ci(url, b".jpeg")
        || ends_with_ci(url, b".wasm")
        || ends_with_ci(url, b".gif")
        || ends_with_ci(url, b".svg")
        || ends_with_ci(url, b".ico")
        || ends_with_ci(url, b".mp4")
        || ends_with_ci(url, b".webm")
}

const TURNSTILE_ORIGIN: &str = "https://challenges.cloudflare.com";

/// Weak across content codings; identical to the validator in the build manifest.
pub fn weak_etag(data: &[u8]) -> String {
    format!("W/\"{}\"", &std::crypto::sha256::hex(data)[..32])
}

/// Zero-alloc fast-path HTML escaper for body and quoted attribute contexts.
pub fn escape_html_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let Some(first) = bytes.iter().position(|&b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\'')) else {
        return Cow::Borrowed(input);
    };
    let mut out = String::with_capacity(input.len() + 16);
    out.push_str(&input[..first]);
    let mut last = first;
    for i in first..bytes.len() {
        let rep = match bytes[i] {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        if i > last {
            out.push_str(&input[last..i]);
        }
        out.push_str(rep);
        last = i + 1;
    }
    if last < bytes.len() {
        out.push_str(&input[last..]);
    }
    Cow::Owned(out)
}

/// Escape text for safe interpolation in HTML body and quoted attribute contexts.
pub fn escape_html(input: &str) -> String {
    escape_html_cow(input).into_owned()
}

/// Escape JSON-LD in O(N) time so it can never break out of <script type="application/ld+json">.
pub fn escape_json_ld(raw_json: &str) -> String {
    let bytes = raw_json.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut last = 0usize;
    let mut out: Option<String> = None;
    while i < n {
        let b = bytes[i];
        let (rep, step) = if b == b'<' {
            ("\\u003c", 1)
        } else if b == b'>' {
            ("\\u003e", 1)
        } else if b == b'&' {
            ("\\u0026", 1)
        } else if b == 0xE2 && i + 2 < n && bytes[i + 1] == 0x80 && (bytes[i + 2] == 0xA8 || bytes[i + 2] == 0xA9) {
            if bytes[i + 2] == 0xA8 { ("\\u2028", 3) } else { ("\\u2029", 3) }
        } else {
            i += 1;
            continue;
        };
        let buf = out.get_or_insert_with(|| String::with_capacity(n + 16));
        if i > last {
            buf.push_str(&raw_json[last..i]);
        }
        buf.push_str(rep);
        i += step;
        last = i;
    }
    match out {
        Some(mut buf) => {
            if last < n {
                buf.push_str(&raw_json[last..]);
            }
            buf
        }
        None => raw_json.to_string(),
    }
}

/// Zero-alloc fast-path HTML character reference decoder.
pub fn decode_html_entities_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'&') {
        return Cow::Borrowed(input);
    }
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i: usize = 0;
    while i < n {
        if bytes[i] == b'&' && i + 1 < n {
            if bytes[i + 1] == b'#' {
                let mut j = i + 2;
                let is_hex = j < n && (bytes[j] == b'x' || bytes[j] == b'X');
                if is_hex { j += 1; }
                let d_start = j;
                while j < n {
                    let b = bytes[j];
                    let ok = if is_hex { b.is_ascii_hexdigit() } else { b.is_ascii_digit() };
                    if !ok { break; }
                    j += 1;
                }
                if j > d_start {
                    let digits = input[d_start..j].trim_start_matches('0');
                    let norm = if digits.is_empty() { "0" } else { digits };
                    let radix = if is_hex { 16 } else { 10 };
                    if let Ok(code) = u32::from_str_radix(norm, radix) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            i = if j < n && bytes[j] == b';' { j + 1 } else { j };
                            continue;
                        }
                    }
                }
            } else {
                let mut j = i + 1;
                let limit = if i + 16 < n { i + 16 } else { n };
                while j < limit && bytes[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j > i + 1 {
                    let ent = &input[i + 1..j];
                    if let Some(ch) = decode_single_entity(ent) {
                        out.push(ch);
                        i = if j < n && bytes[j] == b';' { j + 1 } else { j };
                        continue;
                    }
                }
            }
        }
        // Pass through UTF-8 char safely
        let b = bytes[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else {
            let mut clen = 1;
            if b >= 0xF0 { clen = 4; }
            else if b >= 0xE0 { clen = 3; }
            else if b >= 0xC0 { clen = 2; }
            let end = if i + clen <= n { i + clen } else { n };
            if let Ok(s) = std::str::from_utf8(&bytes[i..end]) {
                out.push_str(s);
            }
            i = end;
        }
    }
    Cow::Owned(out)
}

/// Decode HTML character references (named, semicolon-optional & zero-padded decimal/hex) before validating URL schemes.
pub fn decode_html_entities(input: &str) -> String {
    decode_html_entities_cow(input).into_owned()
}

fn decode_single_entity(ent: &str) -> Option<char> {
    if let Some(hex_s) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
        let code = u32::from_str_radix(hex_s, 16).ok()?;
        return char::from_u32(code);
    }
    if let Some(dec_s) = ent.strip_prefix('#') {
        let code = dec_s.parse::<u32>().ok()?;
        return char::from_u32(code);
    }
    let eb = ent.as_bytes();
    if eb.is_empty() || eb.len() > 16 {
        return None;
    }
    let mut low = [0u8; 16];
    for (idx, &b) in eb.iter().enumerate() {
        low[idx] = b.to_ascii_lowercase();
    }
    let decoded = match &low[..eb.len()] {
        b"euro" => Some('€'),
        b"atilde" => Some('ã'),
        b"aring" => Some('å'),
        b"aelig" => Some('æ'),
        b"euml" => Some('ë'),
        b"igrave" => Some('ì'),
        b"icirc" => Some('î'),
        b"iuml" => Some('ï'),
        b"ograve" => Some('ò'),
        b"ocirc" => Some('ô'),
        b"otilde" => Some('õ'),
        b"oslash" => Some('ø'),
        b"ugrave" => Some('ù'),
        b"ucirc" => Some('û'),
        b"yacute" => Some('ý'),
        b"yuml" => Some('ÿ'),
        b"amp" => Some('&'),
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"quot" => Some('"'),
        b"apos" => Some('\''),
        b"colon" => Some(':'),
        b"tab" => Some('\t'),
        b"newline" => Some('\n'),
        b"nbsp" => Some('\u{00a0}'),
        b"eacute" => Some('é'),
        b"egrave" => Some('è'),
        b"ecirc" => Some('ê'),
        b"aacute" => Some('á'),
        b"agrave" => Some('à'),
        b"acirc" => Some('â'),
        b"auml" => Some('ä'),
        b"iacute" => Some('í'),
        b"oacute" => Some('ó'),
        b"ouml" => Some('ö'),
        b"uacute" => Some('ú'),
        b"uuml" => Some('ü'),
        b"ntilde" => Some('ñ'),
        b"ccedil" => Some('ç'),
        b"mdash" => Some('—'),
        b"ndash" => Some('–'),
        b"rsquo" => Some('’'),
        b"lsquo" => Some('‘'),
        b"rdquo" => Some('”'),
        b"ldquo" => Some('“'),
        b"copy" => Some('©'),
        b"reg" => Some('®'),
        b"trade" => Some('™'),
        b"middot" => Some('·'),
        b"hellip" => Some('…'),
        b"bull" => Some('•'),
        b"rarr" => Some('→'),
        b"larr" => Some('←'),
        b"times" => Some('×'),
        b"laquo" => Some('«'),
        b"raquo" => Some('»'),
        _ => None,
    }?;
    if eb[0].is_ascii_uppercase() && decoded.is_alphabetic() {
        return decoded.to_uppercase().next();
    }
    Some(decoded)
}

/// Validate that a URL for href/src/action/xlink:href cannot execute scripts.
pub fn is_safe_url(raw: &str) -> bool {
    safe_url_for(raw, false)
}

// SVG data URLs are inert in an HTML image context, not in navigable contexts.
fn safe_url_for(raw: &str, img_src: bool) -> bool {
    let decoded = decode_html_entities_cow(raw);
    let mut cleaned = String::new();
    for ch in decoded.chars() {
        let code = ch as u32;
        if code <= 0x20 || code == 0x7f {
            continue;
        }
        cleaned.push(ch.to_ascii_lowercase());
    }
    if cleaned.is_empty() {
        return true;
    }
    if cleaned.starts_with('/') && !cleaned.starts_with("//") {
        return true;
    }
    if cleaned.starts_with('#') || cleaned.starts_with('?') || cleaned.starts_with("./") {
        return true;
    }
    if cleaned.starts_with("javascript:")
        || cleaned.starts_with("vbscript:")
        || cleaned.starts_with("file:")
    {
        return false;
    }
    if cleaned.starts_with("data:") {
        return (img_src && (cleaned.starts_with("data:image/svg+xml;") || cleaned.starts_with("data:image/svg+xml,")))
            || cleaned.starts_with("data:image/png;")
            || cleaned.starts_with("data:image/webp;")
            || cleaned.starts_with("data:image/avif;")
            || cleaned.starts_with("data:image/jpeg;")
            || cleaned.starts_with("data:image/gif;");
    }
    if let Some(colon_pos) = cleaned.find(':') {
        let before = &cleaned[..colon_pos];
        if !before.contains('/') && !before.contains('?') && !before.contains('#') {
            return before == "https" || before == "http" || before == "mailto" || before == "tel" || before == "sms";
        }
    }
    true
}

/// Strict request path normalizer & traversal blocker.
pub fn normalize_request_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    let path_only = match raw.find('?') {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    if !path_only.starts_with('/') {
        return None;
    }
    if path_only.contains('\0') || path_only.contains('\\') {
        return None;
    }
    let decoded = percent_decode_strict(path_only)?;
    // Never leave a second layer of percent escapes for another path decoder.
    if decoded.as_bytes().windows(3).any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()) {
        return None;
    }
    let mut out = String::with_capacity(decoded.len());
    for seg in decoded.split('/') {
        if seg.is_empty() { continue; }
        if !config::is_safe_path_segment(seg) { return None; }
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() || decoded.ends_with('/') { out.push('/'); }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    if b >= b'0' && b <= b'9' {
        Some(b - b'0')
    } else if b >= b'a' && b <= b'f' {
        Some(10 + b - b'a')
    } else if b >= b'A' && b <= b'F' {
        Some(10 + b - b'A')
    } else {
        None
    }
}

fn percent_decode_strict(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i: usize = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            let ch = (hi << 4) | lo;
            if ch == 0 || ch == b'\\' {
                return None;
            }
            out.push(ch);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn build_csp(cfg: &SiteConfig) -> String {
    build_csp_ex(cfg, true)
}

// Only concrete HTTP(S) origins can grant script execution or be inferred from
// form URLs. In particular never interpolate wildcards, paths or CSP keywords.
pub fn csp_origin(url: &str) -> Option<String> {
    let origin = config::extract_origin(&url.trim().to_ascii_lowercase())?;
    let (_, auth) = origin.split_once("://")?;
    if !auth.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')) {
        return None;
    }
    let mut host = auth;
    if !auth.ends_with(']') {
        if let Some((h, port)) = auth.rsplit_once(':') {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                return None;
            }
            host = h;
        }
    }
    if host.is_empty() { return None; }
    if host.starts_with('[') {
        if !host.ends_with(']') || host[1..host.len() - 1].parse::<std::net::Ipv6Addr>().is_err() { return None; }
    } else if host.contains(':') || host.contains('[') || host.contains(']') { return None; }
    Some(origin)
}

/// The origin a `csp_extra_script` token grants, or None unless the token is exactly one bare origin.
pub fn script_origin(token: &str) -> Option<String> {
    let origin = csp_origin(token)?;
    if token.strip_suffix('/').unwrap_or(token).eq_ignore_ascii_case(&origin) { Some(origin) } else { None }
}

fn script_sources(cfg: &SiteConfig) -> Vec<String> {
    let mut sources: Vec<String> = Vec::new();
    let mut wasm = cfg.wasm || !cfg.wasm_modules.is_empty();
    for token in cfg.csp_extra_script.split_whitespace() {
        if cfg.allow_unsafe_scripts && token.eq_ignore_ascii_case("'wasm-unsafe-eval'") { wasm = true; }
    }
    if cfg.allow_unsafe_scripts || cfg.own_scripts || !cfg.wasm_modules.is_empty() || cfg.wasm { sources.push("'self'".to_string()); }
    if wasm { sources.push("'wasm-unsafe-eval'".to_string()); }
    if cfg.turnstile { sources.push(TURNSTILE_ORIGIN.to_string()); }
    for token in cfg.csp_extra_script.split_whitespace() {
        if let Some(origin) = script_origin(token) {
            if !sources.contains(&origin) { sources.push(origin); }
        }
    }
    sources
}

fn directive(base: &str, extra: &str) -> String {
    if extra.trim().is_empty() { base.to_string() } else { format!("{} {}", base, extra.trim()) }
}

/// `name` + base sources + Turnstile when enabled + the site's extras, without repeats. Empty when there are none.
fn additive_directive(name: &str, base: &[&str], extra: &str, cfg: &SiteConfig) -> String {
    let mut sources: Vec<&str> = base.to_vec();
    if cfg.turnstile { sources.push(TURNSTILE_ORIGIN); }
    for token in extra.split_whitespace() {
        if !sources.iter().any(|s| s.eq_ignore_ascii_case(token.trim_end_matches('/'))) { sources.push(token); }
    }
    if sources.is_empty() { String::new() } else { format!("{} {}", name, sources.join(" ")) }
}

pub fn build_csp_ex(cfg: &SiteConfig, https_mode: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push("default-src 'none'".to_string());
    let scripts = script_sources(cfg);
    if !scripts.is_empty() { parts.push(format!("script-src {}", scripts.join(" "))); }
    parts.push(directive("style-src 'self' 'unsafe-inline'", &cfg.csp_extra_style));
    parts.push(directive("img-src 'self' data:", &cfg.csp_extra_img));
    parts.push(directive("font-src 'self'", &cfg.csp_extra_font));
    parts.push(directive("media-src 'self'", &cfg.csp_extra_media));
    let frames = additive_directive("frame-src", &[], &cfg.csp_extra_frame, cfg);
    if !frames.is_empty() { parts.push(frames); }
    parts.push(additive_directive("connect-src", &["'self'"], &cfg.csp_extra_connect, cfg));
    let mut fa_tokens: Vec<String> = vec!["'self'".to_string()];
    for tok in cfg.csp_extra_form_action.split_whitespace() {
        if tok.contains('*') || tok.ends_with(':') || tok.bytes().any(|b| !(0x20..0x7f).contains(&b) || matches!(b, b';' | b',' | b'"' | b'[' | b']')) {
            continue;
        }
        if !fa_tokens.iter().any(|x| x == tok) { fa_tokens.push(tok.to_string()); }
    }
    let mut origins = Vec::new();
    for act in cfg.forms.values() {
        if let Some(origin) = csp_origin(act) {
            if !fa_tokens.contains(&origin) && !origins.contains(&origin) { origins.push(origin); }
        }
    }
    origins.sort();
    fa_tokens.extend(origins);
    parts.push(format!("form-action {}", fa_tokens.join(" ")));
    parts.push("base-uri 'none'".to_string());
    parts.push("frame-ancestors 'none'".to_string());
    parts.push("object-src 'none'".to_string());
    parts.push("manifest-src 'self'".to_string());
    if https_mode { parts.push("upgrade-insecure-requests".to_string()); }
    parts.join("; ")
}

fn hsts_header_value(cfg: &SiteConfig) -> &'static str {
    if cfg.hsts_preload {
        "max-age=63072000; includeSubDomains; preload"
    } else {
        "max-age=31536000"
    }
}

/// With `allow_payment`, `payment` is left out rather than set to `(self)`: the browser default already
/// allows same-origin use, and `(self)` would stop a checkout iframe that carries `allow="payment"`.
pub fn permissions_policy(cfg: &SiteConfig) -> String {
    format!("accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), {}usb=()",
            if cfg.allow_payment { "" } else { "payment=(), " })
}

/// Embedded checkouts may need to keep a cross-origin wallet popup's opener.
pub fn opener_policy(cfg: &SiteConfig) -> &'static str {
    if cfg.allow_payment { "same-origin-allow-popups" } else { "same-origin" }
}

/// Emit strict security headers — including CSP on EVERY response (HTML, SVG, XML, assets).
pub fn build_security_headers_http(cfg: &SiteConfig, _is_html: bool, https_mode: bool) -> String {
    let mut h = String::new();
    h.push_str("Content-Security-Policy: ");
    h.push_str(build_csp_ex(cfg, https_mode).as_str());
    h.push_str("\r\n");
    if cfg.hsts && https_mode {
        h.push_str("Strict-Transport-Security: ");
        h.push_str(hsts_header_value(cfg));
        h.push_str("\r\n");
    }
    h.push_str("X-Content-Type-Options: nosniff\r\n");
    h.push_str("X-Frame-Options: DENY\r\n");
    h.push_str("Referrer-Policy: strict-origin-when-cross-origin\r\n");
    h.push_str(&format!("Permissions-Policy: {}\r\n", permissions_policy(cfg)));
    h.push_str(&format!("Cross-Origin-Opener-Policy: {}\r\n", opener_policy(cfg)));
    h.push_str("Cross-Origin-Resource-Policy: same-origin\r\n");
    h.push_str("X-DNS-Prefetch-Control: off\r\n");
    h
}

pub const IMMUTABLE_CACHE: &str = "public, max-age=31536000, immutable";
pub const REVALIDATE_CACHE: &str = "public, max-age=300, stale-while-revalidate=86400";
/// Cloudflare reads at most this many rules from one `_headers` file.
const MAX_HEADER_RULES: usize = 100;
/// Cloudflare documents a 2,000-character limit per line in `_headers` and `_redirects`.
const MAX_HEADER_LINE_LEN: usize = 2000;

/// True when the last part of a file's name is a content hash: `style.3f2a9c1d04be.css`, `stage-3f2a9c1d.webp`.
/// Eight or more hex digits. One hash in 280 of twelve digits has no letter, so digits alone count unless they
/// read as a date; letters alone count from twelve on, longer than any word made of a to f.
pub fn is_content_hashed(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some((stem, _)) = name.rsplit_once('.') else { return false; };
    let hash = stem.rsplit(|c| matches!(c, '.' | '-' | '_')).next().unwrap_or("");
    if hash.len() < 8 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) { return false; }
    let digits = hash.bytes().filter(|b| b.is_ascii_digit()).count();
    if digits == 0 { hash.len() >= 12 } else { digits < hash.len() || !is_date_stamp(hash) }
}

/// `20261228`, also with a time after it: `202612281530`, `20261228153000`. `28122026` and `12282026` too.
fn is_date_stamp(digits: &str) -> bool {
    let part = |from: usize, to: usize| digits[from..to].parse::<u32>().unwrap_or(0);
    if !matches!(digits.len(), 8 | 12 | 14) { return false; }
    if digits.len() == 8 && (1970..2100).contains(&part(4, 8)) {
        let (a, b) = (part(0, 2), part(2, 4));
        if a >= 1 && b >= 1 && a.min(b) <= 12 && a.max(b) <= 31 { return true; }
    }
    let clock = digits.len() == 8 || (part(8, 10) < 24 && part(10, 12) < 60);
    (1970..2100).contains(&part(0, 4)) && (1..=12).contains(&part(4, 6)) && (1..=31).contains(&part(6, 8)) && clock
}

/// Cache policy for framework, content-hashed public assets, and static fonts; None for other unhashed files.
/// Only a name that changes with its content may be immutable.
pub fn framework_cache_control(url: &str) -> Option<&'static str> {
    if url.starts_with("/_astro/") { Some(IMMUTABLE_CACHE) }
    else if url.starts_with("/_click/") { Some(if is_content_hashed(url) { IMMUTABLE_CACHE } else { REVALIDATE_CACHE }) }
    else if is_content_hashed(url) && !is_html_ext(url) { Some(IMMUTABLE_CACHE) }
    else if is_font_ext(url) { Some(REVALIDATE_CACHE) }
    else { None }
}

/// Sorted URLs of the output files `assets` (paths such as `_click/style.<hash>.css`), without sidecars.
/// A compressed file is a sidecar only next to the file it was made from; an archive of its own stays in.
fn asset_urls(assets: &[String]) -> Vec<String> {
    let files: HashSet<&str> = assets.iter().map(|a| a.trim_start_matches('/')).collect();
    let sidecar = |f: &str| -> bool { [".br", ".zst", ".gz"].iter().any(|ext| f.strip_suffix(*ext).map(|own| files.contains(own)).unwrap_or(false)) };
    let mut urls: Vec<String> = assets.iter().map(|a| a.trim_start_matches('/')).filter(|f| !sidecar(f)).map(|f| format!("/{}", f)).collect();
    urls.sort();
    urls
}

/// Whether a URL means only itself in a `_headers` path: no splat, placeholder or character that needs escaping.
fn is_plain_url(url: &str) -> bool {
    url.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~'))
}

/// Sorted URLs with a yes/no property, to ask about everything under a prefix without a scan.
struct UrlIndex {
    urls: Vec<String>,
    /// How many of the first `i` URLs lack the property.
    lacking: Vec<usize>,
}

impl UrlIndex {
    fn new(urls: Vec<String>, has: &dyn Fn(&str) -> bool) -> UrlIndex {
        let mut lacking = vec![0usize];
        let mut n = 0usize;
        for url in &urls {
            if !has(url.as_str()) { n += 1; }
            lacking.push(n);
        }
        UrlIndex { urls, lacking }
    }

    /// How many URLs start with `prefix`, and whether all of them have the property.
    fn under(&self, prefix: &str) -> (usize, bool) {
        let from = self.urls.partition_point(|u| u.as_str() < prefix);
        let to = self.urls.partition_point(|u| u.as_str() < prefix || u.starts_with(prefix));
        (to - from, self.lacking[to] == self.lacking[from])
    }
}

/// `_headers` paths for content-hashed files among `urls` (both `/_click/` and hashed `public/` assets).
/// A family such as `/_click/style.*` or a directory holding only hashed assets shares one rule.
fn hashed_asset_rules(urls: &[String]) -> Vec<String> {
    let mut rules: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    // 1. `/_click/` hashed assets (family-collapsed)
    let click_index = UrlIndex::new(urls.iter().filter(|u| u.starts_with("/_click/")).cloned().collect(), &is_content_hashed);
    for url in click_index.urls.iter().filter(|u| is_content_hashed(u) && is_plain_url(u)) {
        let stem = url.rsplit_once('.').map(|(s, _)| s).unwrap_or(url);
        let family = &url[..stem.rfind(|c| matches!(c, '/' | '.' | '-' | '_')).map(|p| p + 1).unwrap_or(0)];
        let shared = !family.ends_with('/') && click_index.under(family).0 > 1 && click_index.under(family).1;
        let rule = if shared { format!("{}*", family) } else { url.clone() };
        if seen.insert(rule.clone()) { rules.push(rule); }
    }
    // 2. Content-hashed non-HTML public/ assets outside `/_click/` and `/_astro/`
    let pub_urls: Vec<String> = urls.iter().filter(|u| !u.starts_with("/_click/") && !u.starts_with("/_astro/")).cloned().collect();
    if pub_urls.iter().any(|u| is_content_hashed(u) && !is_html_ext(u)) {
        let pub_index = UrlIndex::new(pub_urls, &|u| is_content_hashed(u) && !is_html_ext(u));
        for url in pub_index.urls.iter().filter(|u| is_content_hashed(u) && !is_html_ext(u) && is_plain_url(u)) {
            let dir = &url[..url.rfind('/').unwrap_or(0) + 1];
            let rule = if dir != "/" && pub_index.under(dir).0 > 1 && pub_index.under(dir).1 {
                format!("{}*", dir)
            } else {
                url.clone()
            };
            if is_plain_url(&rule.replace('*', "")) && seen.insert(rule.clone()) {
                rules.push(rule);
            }
        }
    }
    rules
}

/// Safe SWR `_headers` paths for unhashed static fonts and font/media-only directories in `public/`.
fn static_media_cache_rules(urls: &[String]) -> Vec<String> {
    let pub_urls: Vec<String> = urls.iter().filter(|u| !u.starts_with("/_click/") && !u.starts_with("/_astro/")).cloned().collect();
    if pub_urls.is_empty() {
        return Vec::new();
    }
    let media_index = UrlIndex::new(pub_urls, &|u| is_static_media_ext(u) && !is_content_hashed(u));
    let mut rules: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for url in media_index.urls.iter().filter(|u| is_static_media_ext(u) && !is_content_hashed(u) && is_plain_url(u)) {
        let dir = &url[..url.rfind('/').unwrap_or(0) + 1];
        if dir != "/" && media_index.under(dir).1 {
            let rule = format!("{}*", dir);
            if is_plain_url(&rule.replace('*', "")) && seen.insert(rule.clone()) {
                rules.push(rule);
            }
        } else if is_font_ext(url) && seen.insert(url.clone()) {
            rules.push(url.clone());
        }
    }
    rules
}

/// `og:image` URLs of a page, as written.
pub fn share_image_refs(html: &str) -> Vec<String> {
    let mut refs: Vec<String> = Vec::new();
    if !html.contains("og:image") { return refs; }
    for (tag, attrs, _) in tokenize_open_tags(html, false) {
        if tag != "meta" { continue; }
        let named = attrs.iter().any(|(k, v)| (k == "property" || k == "name")
            && matches!(v.trim().to_ascii_lowercase().as_str(), "og:image" | "og:image:url" | "og:image:secure_url"));
        if !named { continue; }
        if let Some((_, url)) = attrs.iter().find(|(k, _)| k == "content") {
            let url = decode_html_entities(url).trim().to_string();
            if !url.is_empty() && !refs.contains(&url) { refs.push(url); }
        }
    }
    refs
}

/// Output file that an `og:image` value names, as a URL without `base_path`. None for another site.
fn share_image_file(value: &str, cfg: &SiteConfig) -> Option<String> {
    let path = value.strip_prefix(cfg.site_url.trim_end_matches('/')).unwrap_or(value);
    if !path.starts_with('/') || path.starts_with("//") { return None; }
    let path = path.split('#').next().unwrap_or("");
    let path = path.strip_prefix(cfg.base_path.as_str()).filter(|p| p.starts_with('/')).unwrap_or(path);
    normalize_request_path(path)
}

/// `_headers` paths, `base_path` included, for the share images among `assets`: `/og/`, `/images/og/`,
/// root `og*` files and what the pages name in `og:image` (`refs`). A folder gets one rule when it holds
/// nothing but share images; other files keep `Cross-Origin-Resource-Policy: same-origin`.
pub fn share_image_rules(assets: &[String], refs: &[String], cfg: &SiteConfig) -> Vec<String> {
    let is_image = |url: &str| -> bool {
        ends_with_ci(url, b".png") || ends_with_ci(url, b".jpg") || ends_with_ci(url, b".jpeg")
            || ends_with_ci(url, b".webp") || ends_with_ci(url, b".gif") || ends_with_ci(url, b".avif")
    };
    let conventional = |url: &str| -> bool {
        url.starts_with("/og/") || url.starts_with("/images/og/") || (url.starts_with("/og") && url.rfind('/') == Some(0))
    };
    let named: HashSet<String> = refs.iter().filter_map(|r| share_image_file(r, cfg)).collect();
    let shared = |url: &str| -> bool { is_image(url) && (conventional(url) || named.contains(url)) };
    let index = UrlIndex::new(asset_urls(assets), &shared);
    // What `/og*<ext>` covers, by extension: how many root files, and whether all files are share images
    let mut families: HashMap<&str, (usize, bool)> = HashMap::new();
    for url in index.urls.iter().filter(|u| u.starts_with("/og")) {
        let family = families.entry(&url[url.rfind('.').unwrap_or(url.len())..]).or_insert((0, true));
        if url.rfind('/') == Some(0) { family.0 += 1; }
        if !shared(url.as_str()) { family.1 = false; }
    }
    let mut images: Vec<&String> = index.urls.iter().filter(|u| shared(u.as_str())).collect();
    // When rules run out, the ones that cover most go first
    images.sort_by_key(|u| !conventional(u.as_str()));
    let mut rules: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for url in images {
        let dir = &url[..url.rfind('/').unwrap_or(0) + 1];
        let top = if url.starts_with("/og/") { "/og/" } else if url.starts_with("/images/og/") { "/images/og/" } else { dir };
        let rule = if top != "/" && index.under(top).1 && (top != dir || conventional(url) || index.under(top).0 > 1) {
            format!("{}*", top)
        } else if dir == "/" && conventional(url) {
            let ext = &url[url.rfind('.').unwrap_or(url.len())..];
            match families.get(ext) {
                Some((at_root, true)) if *at_root > 1 => format!("/og*{}", ext),
                _ => url.clone(),
            }
        } else {
            url.clone()
        };
        if !is_plain_url(&rule.replace('*', "")) { continue; }
        if seen.insert(rule.clone()) { rules.push(format!("{}{}", cfg.base_path, rule)); }
    }
    rules
}

/// Whether a `_headers` path (`*` splat, `:name` placeholder, optional origin) covers `url` on `site_url`.
/// Strict linear O(N*M) iterative two-pointer matcher (zero recursion, zero exponential backtracking).
fn header_path_matches(pattern: &str, site_url: &str, url: &str) -> bool {
    fn matches_linear(p: &[u8], u: &[u8]) -> bool {
        let mut pi = 0usize;
        let mut ui = 0usize;
        let mut star_p: Option<usize> = None;
        let mut star_u = 0usize;
        while ui < u.len() {
            if pi < p.len() && p[pi] == b'*' {
                star_p = Some(pi);
                star_u = ui;
                pi += 1;
            } else if pi + 1 < p.len() && p[pi] == b':' && p[pi + 1].is_ascii_alphabetic() {
                let mut end = pi + 2;
                while end < p.len() && (p[end].is_ascii_alphanumeric() || p[end] == b'_') {
                    end += 1;
                }
                let mut seg = 0usize;
                while ui + seg < u.len() && u[ui + seg] != b'/' {
                    seg += 1;
                }
                if seg > 0 {
                    pi = end;
                    ui += seg;
                } else if let Some(sp) = star_p {
                    star_u += 1;
                    ui = star_u;
                    pi = sp + 1;
                } else {
                    return false;
                }
            } else if pi < p.len() && p[pi] == u[ui] {
                pi += 1;
                ui += 1;
            } else if let Some(sp) = star_p {
                star_u += 1;
                ui = star_u;
                pi = sp + 1;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        pi == p.len()
    }
    match pattern.split_once("://") {
        Some((_, rest)) => {
            let (host, path) = match rest.find('/') { Some(p) => (&rest[..p], &rest[p..]), None => (rest, "/") };
            let site = site_url.split_once("://").map(|(_, r)| r.split('/').next().unwrap_or("")).unwrap_or("");
            host.eq_ignore_ascii_case(site) && matches_linear(path.as_bytes(), url.as_bytes())
        }
        None => matches_linear(pattern.as_bytes(), url.as_bytes()),
    }
}

/// Values of one header that Cloudflare sends for `url`: matching rules add up in file order, `! Name` clears.
pub fn effective_header(headers: &str, site_url: &str, url: &str, name: &str) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    for rule in parse_header_rules(headers).0 {
        if !header_path_matches(&rule.path, site_url, url) { continue; }
        for line in &rule.lines {
            if header_line_name(line) != name { continue; }
            if line.starts_with('!') { values.clear(); }
            else if let Some((_, v)) = line.split_once(':') { values.push(v.trim().to_string()); }
        }
    }
    values
}

/// Note for hashed files left out of `_headers`. They still work; browsers just revalidate them.
fn header_limit_finding(dropped: usize) -> Option<AuditFinding> {
    if dropped == 0 { return None; }
    Some(AuditFinding {
        severity: "info".to_string(), rule: "headers-limit".to_string(),
        message: format!("_headers holds at most {} rules: {} hashed /_click/ file(s) revalidate instead of caching for a year", MAX_HEADER_RULES, dropped),
    })
}

/// Site rules in `public/_headers` that take the one-year cache away from hashed `/_click/` files. A rule for
/// exactly one file, or for more than `/_click/`, is taken as meant.
fn shadowed_cache_findings(custom: &str, urls: &[String], cfg: &SiteConfig) -> Vec<AuditFinding> {
    let site = SiteCacheRules::new(custom, cfg);
    let mut hits: Vec<(String, String, String, usize)> = Vec::new();
    if site.rules.is_empty() { return Vec::new(); }
    for url in urls.iter().filter(|u| u.starts_with("/_click/") && is_content_hashed(u)) {
        let full = format!("{}{}", cfg.base_path, url);
        let Some((rule, value)) = site.winner(&full) else { continue; };
        if value.to_ascii_lowercase().contains("immutable") { continue; }
        let path = match rule.split_once("://") { Some((_, r)) => r.find('/').map(|p| &r[p..]).unwrap_or("/"), None => rule.as_str() };
        if path == full || !path.starts_with(&format!("{}/_click/", cfg.base_path)) { continue; }
        match hits.iter().position(|h| h.0 == rule) {
            Some(at) => hits[at].3 += 1,
            None => hits.push((rule.clone(), value, full, 1)),
        }
    }
    hits.into_iter().map(|(rule, value, example, count)| AuditFinding {
        severity: "warn".to_string(), rule: "headers-shadow-immutable".to_string(),
        message: format!("public/_headers: {} {} for {} hashed file(s) such as {}, which could be cached for a year; name only the unhashed files in that rule",
            rule, if value.is_empty() { "removes Cache-Control".to_string() } else { format!("sets Cache-Control: {}", value) }, count, example),
    }).collect()
}

/// Note for share images left out of `_headers`: other sites cannot embed them.
fn share_limit_finding(dropped: usize) -> Option<AuditFinding> {
    if dropped == 0 { return None; }
    Some(AuditFinding {
        severity: "info".to_string(), rule: "headers-limit".to_string(),
        message: format!("_headers holds at most {} rules: {} share image rule(s) left out, so other sites cannot embed those images; move share images to /og/", MAX_HEADER_RULES, dropped),
    })
}

/// One path rule of a Cloudflare `_headers` file; `lines` keeps comments and `! Name` resets as written.
struct HeaderRule {
    path: String,
    lines: Vec<String>,
}

/// Lowercase header name of a `Name: value` or `! Name` line, or "" for comments and anything else.
fn header_line_name(line: &str) -> String {
    if line.starts_with('#') { return String::new(); }
    let name = match line.strip_prefix('!') {
        Some(reset) => reset,
        None => match line.split_once(':') { Some((n, _)) => n, None => return String::new() },
    };
    name.trim().to_ascii_lowercase()
}

/// Whether a trimmed `_headers` line starts a rule: a path or an absolute URL.
fn is_header_path(line: &str) -> bool {
    line.starts_with('/') || line.find("://").map(|p| !line.starts_with('#') && !line[..p].contains(|c: char| c.is_whitespace() || c == ':')).unwrap_or(false)
}

/// Rules in file order, one per path; a comment belongs to the line after it. The second value lists header lines with no path.
fn parse_header_rules(text: &str) -> (Vec<HeaderRule>, Vec<String>) {
    let mut rules: Vec<HeaderRule> = Vec::new();
    let mut orphans: Vec<String> = Vec::new();
    let mut comments: Vec<String> = Vec::new();
    let mut current: Option<usize> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() { continue; }
        if line.starts_with('#') { comments.push(line.to_string()); continue; }
        if is_header_path(line) {
            let at = match rules.iter().position(|r| r.path == line) {
                Some(at) => at,
                None => { rules.push(HeaderRule { path: line.to_string(), lines: Vec::new() }); rules.len() - 1 }
            };
            rules[at].lines.append(&mut comments);
            current = Some(at);
        } else if let Some(at) = current {
            rules[at].lines.append(&mut comments);
            rules[at].lines.push(line.to_string());
        } else {
            orphans.push(line.to_string());
        }
    }
    if let Some(at) = current { rules[at].lines.append(&mut comments); }
    (rules, orphans)
}

/// Generate Cloudflare Pages / Workers `_headers`. `assets` lists the built files: hashed ones under
/// `/_click/` get one immutable rule each, everything else there revalidates.
pub fn build_cloudflare_headers(cfg: &SiteConfig, assets: &[String]) -> String {
    cloudflare_headers_file(cfg, assets, None).0
}

/// Click's own rule for every URL.
fn global_rule(cfg: &SiteConfig) -> HeaderRule {
    let mut lines = vec![format!("Content-Security-Policy: {}", build_csp(cfg))];
    if cfg.hsts { lines.push(format!("Strict-Transport-Security: {}", hsts_header_value(cfg))); }
    lines.push("X-Content-Type-Options: nosniff".to_string());
    lines.push("X-Frame-Options: DENY".to_string());
    lines.push("Referrer-Policy: strict-origin-when-cross-origin".to_string());
    lines.push(format!("Permissions-Policy: {}", permissions_policy(cfg)));
    lines.push(format!("Cross-Origin-Opener-Policy: {}", opener_policy(cfg)));
    lines.push("Cross-Origin-Resource-Policy: same-origin".to_string());
    lines.push("X-DNS-Prefetch-Control: off".to_string());
    lines.push("Cache-Control: public, max-age=0, must-revalidate".to_string());
    HeaderRule { path: "/*".to_string(), lines }
}

/// Whether the `_headers` path `pattern` matches every URL that `path` does. Rules for one origin never do.
fn header_path_covers(pattern: &str, path: &str) -> bool {
    !pattern.contains("://") && ["", "\u{1}", "\u{1}/\u{2}"].iter().all(|s| header_path_matches(pattern, "", &path.replace('*', s)))
}

fn share_lines() -> Vec<String> {
    vec!["! Cross-Origin-Resource-Policy".to_string(), "Cross-Origin-Resource-Policy: cross-origin".to_string()]
}

fn sets_cache(rule: &HeaderRule) -> bool {
    rule.lines.iter().any(|l| header_line_name(l) == "cache-control")
}

/// Error for a site file that alone breaks Cloudflare's limit: rules past it would be ignored without notice.
/// The merged file joins repeated paths; a file that ships as written (`merged` false) counts every one.
pub fn header_rules_finding(custom: &str, merged: bool) -> Option<AuditFinding> {
    let (rules, _) = parse_header_rules(custom);
    let extra = merged && !rules.iter().any(|r| r.path == "/*");
    let count = if merged { rules.len() } else { custom.lines().filter(|l| is_header_path(l.trim())).count() };
    if count + extra as usize <= MAX_HEADER_RULES { return None; }
    Some(AuditFinding {
        severity: "error".to_string(), rule: "headers-limit".to_string(),
        message: format!("public/_headers has {} rules{}, but Cloudflare reads at most {} and ignores the rest; combine paths with *",
            count, if extra { " and Click adds one for /*" } else { "" }, MAX_HEADER_RULES),
    })
}

/// Whether a site's `_headers` sets anything besides `Cache-Control`.
pub fn has_other_headers(custom: &str) -> bool {
    parse_header_rules(custom).0.iter().any(|r| r.lines.iter().map(|l| header_line_name(l)).any(|n| !n.is_empty() && n != "cache-control"))
}

/// `Cache-Control` rules of a site's `public/_headers`, for targets that do not read the file themselves.
pub struct SiteCacheRules {
    rules: Vec<HeaderRule>,
    site_url: String,
}

impl SiteCacheRules {
    pub fn new(custom: &str, cfg: &SiteConfig) -> SiteCacheRules {
        let mut rules = parse_header_rules(custom).0;
        rules.retain(|r| sets_cache(r));
        // As in the merged file, `/*` is the base for the narrower rules
        rules.sort_by_key(|r| r.path != "/*");
        SiteCacheRules { rules, site_url: cfg.site_url.clone() }
    }

    /// The site's value for `url`: "" when it removes the header, None when it has no say.
    pub fn get(&self, url: &str) -> Option<String> {
        self.winner(url).map(|(_, value)| value)
    }

    /// The path of the rule that decides for `url`, and its value as in `get`.
    fn winner(&self, url: &str) -> Option<(String, String)> {
        let rule = self.rules.iter().rev().find(|r| header_path_matches(&r.path, &self.site_url, url))?;
        let line = rule.lines.iter().rev().find(|l| header_line_name(l) == "cache-control")?;
        let value = if line.starts_with('!') { String::new() } else { line.split_once(':').map(|(_, v)| v.trim().to_string()).unwrap_or_default() };
        Some((rule.path.clone(), value))
    }
}

/// The complete `_headers` file for a build, with the site's `public/_headers` merged in when it has one.
///
/// Cloudflare joins a header that several matching rules set, so the merge leaves one value: the site's
/// value replaces Click's in the same rule, and every other site rule resets the header with `! Name`
/// first. Click's rules come before the site's, in the order the site declared them, and a cache rule of
/// Click's goes when a site rule covers its path. `/*` is the base that narrower rules build on.
/// The file never has more than 100 rules: Click's per-file rules make room for the site's.
fn has_unsafe_header_controls(text: &str) -> bool {
    let b = text.as_bytes();
    for i in 0..b.len() {
        let c = b[i];
        if c == b'\r' {
            if i + 1 >= b.len() || b[i + 1] != b'\n' { return true; }
        } else if (c < 0x20 && c != b'\t' && c != b'\n') || c == 0x7f {
            return true;
        }
    }
    false
}

fn sanitize_header_line(line: &str) -> String {
    line.chars().filter(|&c| c >= ' ' && c != '\u{7f}').collect()
}

/// Format an Early Hint entry (either an RFC 8288 `<url>; rel=...` header value or a plain local asset URL)
/// into a safe `Link: ...` header line, or None if invalid/unsafe.
fn format_early_hint_line(hint: &str) -> Option<String> {
    let h = hint.trim();
    if h.is_empty() || h.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return None;
    }
    let line = if h.starts_with('<') && h.contains("; rel=") {
        format!("Link: {}", h)
    } else if h.starts_with('/') && is_plain_url(h) {
        if ends_with_ci(h, b".woff2") {
            format!("Link: <{}>; rel=preload; as=font; type=\"font/woff2\"; crossorigin", h)
        } else if ends_with_ci(h, b".woff") {
            format!("Link: <{}>; rel=preload; as=font; type=\"font/woff\"; crossorigin", h)
        } else if ends_with_ci(h, b".css") {
            format!("Link: <{}>; rel=preload; as=style", h)
        } else if ends_with_ci(h, b".mjs") || ends_with_ci(h, b".js") {
            format!("Link: <{}>; rel=modulepreload", h)
        } else if ends_with_ci(h, b".webp") || ends_with_ci(h, b".avif") || ends_with_ci(h, b".png") || ends_with_ci(h, b".jpg") || ends_with_ci(h, b".jpeg") {
            format!("Link: <{}>; rel=preload; as=image", h)
        } else {
            return None;
        }
    } else {
        return None;
    };
    // Account for the 2-space indent in `_headers`
    if line.len() + 2 > MAX_HEADER_LINE_LEN {
        return None;
    }
    Some(line)
}

pub fn cloudflare_headers_file(cfg: &SiteConfig, assets: &[String], custom: Option<&str>) -> (String, Vec<AuditFinding>) {
    cloudflare_headers_with_hints(cfg, assets, &[], &[], custom)
}

/// `cloudflare_headers_file` that also lets other sites embed the paths `share` (see `share_image_rules`).
/// A site rule on `Cross-Origin-Resource-Policy` wins there too.
pub fn cloudflare_headers_with_share(cfg: &SiteConfig, assets: &[String], share: &[String], custom: Option<&str>) -> (String, Vec<AuditFinding>) {
    cloudflare_headers_with_hints(cfg, assets, share, &[], custom)
}

/// Complete Cloudflare Pages / Workers `_headers` generator supporting share rules, HTTP 103 Early Hints
/// (`Link: <...>; rel=preload`), extended content-hashed & static font/media caching, control-character
/// validation, and Cloudflare's 100-rule & 2,000-character line limits.
pub fn cloudflare_headers_with_hints(
    cfg: &SiteConfig,
    assets: &[String],
    share: &[String],
    early_hints: &[String],
    custom: Option<&str>,
) -> (String, Vec<AuditFinding>) {
    let custom = custom.unwrap_or("");
    let urls = asset_urls(assets);
    let mut findings: Vec<AuditFinding> = header_rules_finding(custom, true).into_iter().collect();
    if has_unsafe_header_controls(custom) {
        findings.push(AuditFinding {
            severity: "error".to_string(), rule: "headers-controls".to_string(),
            message: "public/_headers contains bare CR or unsafe control characters".to_string(),
        });
    }
    let (site_rules, orphans) = parse_header_rules(custom);
    for line in &orphans {
        findings.push(AuditFinding {
            severity: "warn".to_string(), rule: "headers-syntax".to_string(),
            message: format!("public/_headers: '{}' comes before any path and is ignored", line),
        });
    }
    for sr in &site_rules {
        if sr.path.bytes().filter(|&b| b == b'*').count() > 1 {
            findings.push(AuditFinding {
                severity: "warn".to_string(), rule: "headers-syntax".to_string(),
                message: format!("public/_headers: '{}' has more than one '*' splat (Cloudflare supports at most one per path)", sr.path),
            });
        }
    }
    let mut rules: Vec<HeaderRule> = vec![global_rule(cfg)];
    // HSTS is still a singleton when the site disables Click's generated value.
    // Build `managed` BEFORE adding repeatable `Link` Early Hints so site `Link` headers stay repeatable.
    let mut managed = vec!["strict-transport-security".to_string()];
    for line in &rules[0].lines { managed.push(header_line_name(line)); }

    // Emit HTTP 103 Early Hints on `/*` without consuming extra Cloudflare rules
    let mut seen_hints: HashSet<String> = HashSet::new();
    for hint in early_hints {
        if let Some(link_line) = format_early_hint_line(hint) {
            if seen_hints.insert(link_line.clone()) {
                rules[0].lines.push(link_line);
            }
        }
    }

    // Merging a site rule into Click's earlier one must not move it ahead of another site rule on the same header
    let reordered = |path: &str| -> bool {
        let Some(at) = site_rules.iter().position(|r| r.path == path) else { return false; };
        let names: Vec<String> = site_rules[at].lines.iter().map(|l| header_line_name(l)).filter(|n| managed.contains(n)).collect();
        site_rules[..at].iter().any(|r| r.path != "/*" && r.lines.iter().any(|l| names.contains(&header_line_name(l))))
    };
    let wanted = |path: &str| -> bool { !site_rules.iter().any(|r| sets_cache(r) && header_path_covers(&r.path, path)) && !reordered(path) };
    let known = |path: &str| -> bool { site_rules.iter().any(|r| r.path == path) };
    let mut room = MAX_HEADER_RULES.saturating_sub(site_rules.len() + !known("/*") as usize);
    let sets_share = |r: &HeaderRule| -> bool { r.lines.iter().any(|l| header_line_name(l) == "cross-origin-resource-policy") };
    // (path, cache_control, is_hashed_immutable)
    let mut cache_rules: Vec<(String, &str, bool)> = vec![
        (format!("{}/_click/*", cfg.base_path), REVALIDATE_CACHE, false),
        (format!("{}/_astro/*", cfg.base_path), IMMUTABLE_CACHE, false),
    ];
    let mut cache_paths_seen: HashSet<String> = cache_rules.iter().map(|(p, _, _)| p.clone()).collect();
    for path in hashed_asset_rules(&urls) {
        let full = format!("{}{}", cfg.base_path, path);
        if cache_paths_seen.insert(full.clone()) {
            cache_rules.push((full, IMMUTABLE_CACHE, true));
        }
    }
    for path in static_media_cache_rules(&urls) {
        let full = format!("{}{}", cfg.base_path, path);
        if cache_paths_seen.insert(full.clone()) {
            cache_rules.push((full, REVALIDATE_CACHE, false));
        }
    }
    cache_rules.retain(|(path, _, _)| wanted(path));
    // Share images may use what the cache rules leave, and at least half of the room
    let cache_need = cache_rules.iter().filter(|(path, _, _)| !known(path)).count();
    let mut share_room = std::cmp::max(room.saturating_sub(cache_need), room / 2);
    let mut share_dropped = 0usize;
    // Paths whose site rule has to stay behind an earlier one: the header joins that rule in place
    let mut share_in_place: Vec<&String> = Vec::new();
    let mut share_rules: Vec<HeaderRule> = Vec::new();
    for path in share {
        if site_rules.iter().any(|r| sets_share(r) && header_path_covers(&r.path, path)) { continue; }
        if reordered(path) {
            if !site_rules.iter().any(|r| sets_share(r)) { share_in_place.push(path); }
            continue;
        }
        if !known(path) {
            if share_room == 0 { share_dropped += 1; continue; }
            share_room -= 1;
            room -= 1;
        }
        share_rules.push(HeaderRule { path: path.clone(), lines: share_lines() });
    }
    if let Some(note) = share_limit_finding(share_dropped) { findings.push(note); }
    let mut dropped = 0usize;
    for (path, value, is_hashed) in &cache_rules {
        if !known(path) {
            if room == 0 { if *is_hashed { dropped += 1; } continue; }
            room -= 1;
        }
        rules.push(HeaderRule { path: path.clone(), lines: vec!["! Cache-Control".to_string(), format!("Cache-Control: {}", value)] });
    }
    if let Some(note) = header_limit_finding(dropped) { findings.push(note); }
    for mut rule in share_rules {
        match rules.iter().position(|r| r.path == rule.path) {
            Some(at) => rules[at].lines.append(&mut rule.lines),
            None => rules.push(rule),
        }
    }
    findings.append(&mut shadowed_cache_findings(custom, &urls, cfg));

    let merged = !site_rules.is_empty();
    for site in site_rules {
        let names: Vec<String> = site.lines.iter().map(|l| header_line_name(l)).collect();
        if names.iter().any(|n| n == "content-security-policy") {
            findings.push(AuditFinding {
                severity: "warn".to_string(), rule: "headers-override".to_string(),
                message: format!("public/_headers: {} replaces or removes Click's Content-Security-Policy", site.path),
            });
        }
        let at = match rules.iter().position(|r| r.path == site.path) {
            Some(at) => at,
            None => { rules.push(HeaderRule { path: site.path.clone(), lines: Vec::new() }); rules.len() - 1 }
        };
        rules[at].lines.retain(|l| {
            let n = header_line_name(l);
            n.is_empty() || !names.contains(&n) || !managed.contains(&n)
        });
        // The last managed directive wins, including removals. Keep one explicit reset
        // before a replacement, and leave repeatable headers (e.g. Link) untouched.
        for (i, line) in site.lines.iter().enumerate() {
            let name = &names[i];
            if managed.contains(name) {
                if names[i + 1..].contains(name) { continue; }
                if !line.starts_with('!') {
                    let explicit = site.lines[..i].iter().rev().find(|l| l.starts_with('!') && header_line_name(l) == *name);
                    if let Some(reset) = explicit { rules[at].lines.push(sanitize_header_line(reset)); }
                    else if site.path != "/*" { rules[at].lines.push(format!("! {}", sanitize_header_line(line.split(':').next().unwrap_or("").trim()))); }
                }
            }
            rules[at].lines.push(sanitize_header_line(line));
        }
        if share_in_place.contains(&&site.path) { rules[at].lines.append(&mut share_lines()); }
    }
    rules.truncate(MAX_HEADER_RULES);
    let mut out = String::from(if merged { "# Generated by Click framework, merged with public/_headers\n" }
        else { "# Generated by Click framework (Zero-JS strict security policy)\n" });
    for (i, rule) in rules.iter().enumerate() {
        if i > 0 { out.push('\n'); }
        let clean_path = sanitize_header_line(&rule.path);
        out.push_str(&format!("{}\n", clean_path));
        for line in &rule.lines {
            out.push_str(&format!("  {}\n", sanitize_header_line(line)));
        }
    }
    // Enforce Cloudflare's 2,000-character per-line limit (silently dropped headers weaken CSP/security)
    for (ln, line) in out.lines().enumerate() {
        if line.len() > MAX_HEADER_LINE_LEN {
            findings.push(AuditFinding {
                severity: "error".to_string(),
                rule: "headers-line-limit".to_string(),
                message: format!("_headers line {} is {} characters, exceeding Cloudflare's {}-character limit (Cloudflare may drop this header)", ln + 1, line.len(), MAX_HEADER_LINE_LEN),
            });
        }
    }
    (out, findings)
}

/// Audit a Cloudflare Pages `public/_redirects` file for control characters, line length limits,
/// unsafe redirect URLs, proxy rewrites (HTTP 200), and off-origin open redirects.
pub fn audit_redirects_file(content: &str, cfg: &SiteConfig) -> Vec<AuditFinding> {
    let mut findings: Vec<AuditFinding> = Vec::new();
    if has_unsafe_header_controls(content) {
        findings.push(AuditFinding {
            severity: "error".to_string(),
            rule: "redirects-controls".to_string(),
            message: "public/_redirects contains bare CR or unsafe control characters".to_string(),
        });
    }
    let site_origin = csp_origin(&cfg.site_url);
    for (ln, raw) in content.lines().enumerate() {
        if raw.len() > MAX_HEADER_LINE_LEN {
            findings.push(AuditFinding {
                severity: "error".to_string(),
                rule: "redirects-line-limit".to_string(),
                message: format!("public/_redirects:{}: line is {} characters, exceeding Cloudflare's {}-character limit", ln + 1, raw.len(), MAX_HEADER_LINE_LEN),
            });
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            findings.push(AuditFinding {
                severity: "warn".to_string(),
                rule: "redirects-syntax".to_string(),
                message: format!("public/_redirects:{}: incomplete redirect rule '{}'", ln + 1, line),
            });
            continue;
        }
        let to = parts[1];
        if !is_safe_url(to) {
            findings.push(AuditFinding {
                severity: "error".to_string(),
                rule: "redirects-unsafe-url".to_string(),
                message: format!("public/_redirects:{}: unsafe redirect target '{}'", ln + 1, to),
            });
        }
        if let Some(status_raw) = parts.get(2) {
            let status = status_raw.trim_end_matches('!');
            if status == "200" {
                findings.push(AuditFinding {
                    severity: "warn".to_string(),
                    rule: "redirects-proxy".to_string(),
                    message: format!("public/_redirects:{}: status 200 rewrite to '{}' can mask or proxy content", ln + 1, to),
                });
            }
        }
        let low_to = to.to_ascii_lowercase();
        let is_external = low_to.starts_with("http://") || low_to.starts_with("https://") || low_to.starts_with("//");
        if is_external {
            let abs = if low_to.starts_with("//") { format!("https:{}", to) } else { to.to_string() };
            let target_origin = csp_origin(&abs);
            if target_origin.is_none() || target_origin != site_origin {
                findings.push(AuditFinding {
                    severity: "warn".to_string(),
                    rule: "redirects-external".to_string(),
                    message: format!("public/_redirects:{}: external cross-origin redirect target '{}'", ln + 1, to),
                });
            }
        }
    }
    findings
}

/// Fail-closed CSRF verification: requires at least Origin or Sec-Fetch-Site and validates both when present.
pub fn verify_csrf_origin(host: &str, origin: &str, sec_fetch_site: &str) -> Result<(), String> {
    if origin.is_empty() && sec_fetch_site.is_empty() {
        return Err("CSRF blocked: missing both Origin and Sec-Fetch-Site headers".to_string());
    }
    if !sec_fetch_site.is_empty() {
        let s = sec_fetch_site.trim().to_ascii_lowercase();
        if s != "same-origin" && s != "none" {
            return Err(format!("CSRF blocked: Sec-Fetch-Site={}", s));
        }
    }
    if !origin.is_empty() {
        let o = origin.trim().to_ascii_lowercase();
        let h = host.trim().to_ascii_lowercase();
        if h.is_empty() {
            return Err("CSRF blocked: missing Host header".to_string());
        }
        let expected_http = format!("http://{}", h);
        let expected_https = format!("https://{}", h);
        if o != expected_http && o != expected_https {
            return Err(format!("CSRF blocked: Origin {} does not match Host {}", o, h));
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct AuditFinding {
    pub severity: String, // "error", "warn" or "info"
    pub rule: String,
    pub message: String,
}

fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0c
}

/// Parse tag attributes starting at `i` (after tag name), returning new index after `>`.
/// Quotes only delimit attribute values immediately following `=`, matching HTML5 attribute value state.
fn parse_tag_attrs(doc: &str, bytes: &[u8], start: usize) -> (usize, Vec<(String, String)>) {
    let (end, attrs, _) = parse_tag(doc, bytes, start);
    (end, attrs)
}

/// `parse_tag_attrs`, plus whether the tag closes itself: `<svg a=b/>` does not, its slash belongs to the value.
fn parse_tag(doc: &str, bytes: &[u8], start: usize) -> (usize, Vec<(String, String)>, bool) {
    let mut unquoted_end = 0usize;
    let n = bytes.len();
    let mut i = start;
    let mut attrs: Vec<(String, String)> = Vec::new();
    while i < n {
        while i < n && (is_ascii_ws(bytes[i]) || bytes[i] == b'/') {
            i += 1;
        }
        if i >= n || bytes[i] == b'>' {
            if i < n { i += 1; }
            break;
        }
        let a_start = i;
        if i < n && bytes[i] == b'=' {
            i += 1;
        }
        while i < n && !is_ascii_ws(bytes[i]) && bytes[i] != b'=' && bytes[i] != b'>' && bytes[i] != b'/' {
            i += 1;
        }
        let attr_name = doc[a_start..i].to_ascii_lowercase();
        while i < n && is_ascii_ws(bytes[i]) {
            i += 1;
        }
        let mut attr_val = String::new();
        if i < n && bytes[i] == b'=' {
            i += 1;
            while i < n && is_ascii_ws(bytes[i]) {
                i += 1;
            }
            if i < n && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < n && bytes[i] != q {
                    i += 1;
                }
                attr_val = doc[v_start..i].to_string();
                if i < n { i += 1; }
            } else {
                let v_start = i;
                while i < n && !is_ascii_ws(bytes[i]) && bytes[i] != b'>' {
                    i += 1;
                }
                attr_val = doc[v_start..i].to_string();
                unquoted_end = i;
            }
        }
        if !attr_name.is_empty() {
            attrs.push((attr_name, attr_val));
        }
    }
    (i, attrs, i >= 2 && bytes[i - 1] == b'>' && bytes[i - 2] == b'/' && unquoted_end != i - 1)
}

/// Tokenize HTML5 or XML(SVG) opening tags into (lowercase local tag name, Vec<(lowercase attr name, raw attr value)>, foreign).
pub fn tokenize_open_tags(doc: &str, is_xml: bool) -> Vec<(String, Vec<(String, String)>, bool)> {
    tokenize_with_inert(doc, is_xml).0
}

/// `tokenize_open_tags`, plus whether each tag sits inside a `<template>` or an SVG `<defs>`.
pub fn tokenize_with_inert(doc: &str, is_xml: bool) -> (Vec<(String, Vec<(String, String)>, bool)>, Vec<bool>) {
    let mut inert: Vec<bool> = Vec::new();
    let mut inert_depth: usize = 0;
    let bytes = doc.as_bytes();
    let n = bytes.len();
    let mut tags: Vec<(String, Vec<(String, String)>, bool)> = Vec::new();
    let mut i: usize = 0;
    // Open <svg> and <math>; `mixed` once the page holds anything after which browsers may read raw text as markup
    let mut foreign: Vec<&'static str> = Vec::new();
    let mut mixed = false;
    // Places where some browser state ends raw text. A token that spans one is read in two ways.
    let mut ends: Vec<usize> = Vec::new();
    let mut closes: HashMap<&'static str, usize> = HashMap::new();
    let mut from = 0usize;
    let mut unclear = false;

    while i < n {
        if !ends.is_empty() {
            ends.retain(|e| {
                if from < *e && *e < i { unclear = true; }
                *e >= i
            });
        }
        if bytes[i] != b'<' {
            i += 1;
            from = i;
            continue;
        }
        from = i;
        // HTML/XML comments respecting WHATWG abrupt closing (<!-->, <!--->) and --!>
        if i + 3 < n && bytes[i + 1] == b'!' && bytes[i + 2] == b'-' && bytes[i + 3] == b'-' {
            i += 4;
            if !is_xml && i < n && bytes[i] == b'>' { i += 1; continue; }
            if !is_xml && i + 1 < n && bytes[i] == b'-' && bytes[i + 1] == b'>' { i += 2; continue; }
            while i < n {
                if i + 2 < n && bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>' {
                    i += 3;
                    break;
                }
                if !is_xml && i + 3 < n && bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'!' && bytes[i + 3] == b'>' {
                    i += 4;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // XML CDATA sections <![CDATA[ ... ]]>
        if is_xml && i + 8 < n && &bytes[i..i + 9] == b"<![CDATA[" {
            i += 9;
            while i + 2 < n && !(bytes[i] == b']' && bytes[i + 1] == b']' && bytes[i + 2] == b'>') {
                i += 1;
            }
            if i + 2 < n { i += 3; }
            continue;
        }
        // XML processing instruction <? ... ?> ends at first ?> ignoring quotes
        if is_xml && i + 1 < n && bytes[i + 1] == b'?' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'?' && bytes[i + 1] == b'>') {
                i += 1;
            }
            if i + 1 < n { i += 2; }
            continue;
        }
        if mixed && bytes[i..].starts_with(b"<![CDATA[") {
            if let Some(end) = find_bytes(bytes, i + 9, b"]]>") { ends.push(end + 3); }
        }
        // HTML bogus comments / declarations (<!...>, <?...>) end at FIRST '>' ignoring quotes
        if i + 1 < n && (bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
            i += 2;
            while i < n && bytes[i] != b'>' {
                i += 1;
            }
            if i < n { i += 1; }
            continue;
        }
        // Closing tags </...>
        if i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            if i < n && (bytes[i].is_ascii_alphabetic() || (is_xml && (bytes[i] == b'_' || bytes[i] >= 0x80))) {
                let end_start = i;
                while i < n && !is_ascii_ws(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
                    i += 1;
                }
                let end_name = doc[end_start..i].to_ascii_lowercase();
                if end_name == "template" || end_name == "defs" { inert_depth = inert_depth.saturating_sub(1); }
                if !is_xml {
                    if let Some(at) = foreign.iter().rposition(|f| *f == end_name) {
                        foreign.truncate(at);
                    }
                }
                if is_xml {
                    while i < n && bytes[i] != b'>' { i += 1; }
                    if i < n { i += 1; }
                } else {
                    let (next_i, _) = parse_tag_attrs(doc, bytes, i);
                    i = next_i;
                }
            } else {
                // HTML bogus comment </non-letter ...> ends at FIRST '>' ignoring quotes
                while i < n && bytes[i] != b'>' {
                    i += 1;
                }
                if i < n { i += 1; }
            }
            continue;
        }

        // Open tag must start with an ASCII letter (in HTML, `<3` is plain text, not a tag)
        if i + 1 >= n || !(bytes[i + 1].is_ascii_alphabetic() || (is_xml && (bytes[i + 1] == b'_' || bytes[i + 1] >= 0x80))) {
            i += 1;
            continue;
        }
        i += 1;
        let name_start = i;
        while i < n && !is_ascii_ws(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
            i += 1;
        }
        let full_name = doc[name_start..i].to_ascii_lowercase();
        let tag_name = if is_xml || !foreign.is_empty() {
            match full_name.rsplit_once(':') {
                Some((_, local)) => local.to_string(),
                None => full_name,
            }
        } else {
            full_name
        };

        // Detect self-closing `/>` accurately via attribute parser
        let (next_i, attrs, self_closing) = parse_tag(doc, bytes, i);
        i = next_i;

        if !is_xml && !self_closing && (tag_name == "svg" || tag_name == "math") {
            foreign.push(if tag_name == "svg" { "svg" } else { "math" });
        }

        // In HTML mode, `<svg>`/`<math>` are tracked by the `foreign` stack until closed; only elements that
        // alter HTML raw-text parsing across ambiguity boundaries (`noscript`, `select`, `frameset`) set `mixed`.
        if !is_xml && matches!(tag_name.as_str(), "noscript" | "select" | "frameset") {
            mixed = true;
        }
        let raw_close = if is_xml {
            None
        } else if tag_name == "style" {
            Some("</style")
        } else if tag_name == "script" {
            Some("</script")
        } else if tag_name == "title" {
            Some("</title")
        } else if tag_name == "textarea" {
            Some("</textarea")
        } else if tag_name == "iframe" {
            Some("</iframe")
        } else if tag_name == "xmp" {
            Some("</xmp")
        } else if tag_name == "noembed" {
            Some("</noembed")
        } else if tag_name == "noframes" {
            Some("</noframes")
        } else if tag_name == "noscript" {
            Some("</noscript")
        } else {
            None
        };
        inert.push(inert_depth > 0);
        if tag_name == "template" || (tag_name == "defs" && !foreign.is_empty() && !self_closing) { inert_depth += 1; }
        tags.push((tag_name, attrs, is_xml || !foreign.is_empty()));
        if let Some(close_tok) = raw_close {
            // Scripts have a check of their own, which does not depend on the state of the parser
            if (mixed && tag_name_is_raw(close_tok)) || !foreign.is_empty() {
                let end = match closes.get(close_tok) {
                    Some(e) if *e >= i => *e,
                    _ => {
                        let e = find_close(bytes, i, close_tok);
                        closes.insert(close_tok, e);
                        e
                    }
                };
                if end < n && !ends.contains(&end) { ends.push(end); }
                continue;
            }
            let close_b = close_tok.as_bytes();
            while i + close_b.len() <= n {
                let mut m = true;
                let mut k = 0;
                while k < close_b.len() {
                    let c = bytes[i + k];
                    let cl = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
                    if cl != close_b[k] {
                        m = false;
                        break;
                    }
                    k += 1;
                }
                if m {
                    let next_b = bytes.get(i + close_b.len()).copied().unwrap_or(b'>');
                    if is_ascii_ws(next_b) || next_b == b'>' || next_b == b'/' {
                        break;
                    }
                }
                i += 1;
            }
        }
    }
    if ends.iter().any(|e| from < *e && *e < n) { unclear = true; }
    if unclear {
        tags.push((UNCLEAR.to_string(), Vec::new(), false));
        inert.push(false);
    }
    (tags, inert)
}

const UNCLEAR: &str = "#unclear";

fn tag_name_is_raw(close: &str) -> bool { close != "</script" }

fn find_bytes(bytes: &[u8], from: usize, what: &[u8]) -> Option<usize> {
    if what.is_empty() || from + what.len() > bytes.len() { return None; }
    let first = what[0];
    let first_alt = if first.is_ascii_alphabetic() { first ^ 0x20 } else { first };
    let mut i = from;
    while i + what.len() <= bytes.len() {
        let b = bytes[i];
        if (b == first || b == first_alt) && bytes[i..i + what.len()].eq_ignore_ascii_case(what) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_close(bytes: &[u8], from: usize, close: &str) -> usize {
    let mut i = from;
    while let Some(at) = find_bytes(bytes, i, close.as_bytes()) {
        let next = bytes.get(at + close.len()).copied().unwrap_or(b'>');
        if is_ascii_ws(next) || next == b'>' || next == b'/' { return at; }
        i = at + 1;
    }
    bytes.len()
}

/// Bodies of the inline scripts in `html` that a browser would run (JSON data blocks are left out).
pub fn inline_scripts(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<script") {
        let (body, attrs) = parse_tag_attrs(html, html.as_bytes(), pos + rel + 7);
        let end = lower[body..].find("</script").map(|e| body + e).unwrap_or(html.len());
        let data = attrs.iter().any(|(k, v)| k == "type" && v.to_ascii_lowercase().contains("json"));
        if !data && !attrs.iter().any(|(k, _)| k == "src") && !html[body..end].trim().is_empty() { out.push(html[body..end].to_string()); }
        pos = end;
    }
    out
}

/// Scripts that run when the page loads, as (`src`, inline text). Markup in comments, raw text, and `<template>`
/// is not live, except for declarative shadow roots; data blocks such as JSON-LD are no scripts.
pub fn live_scripts(html: &str) -> Vec<(String, String)> {
    let lower = html.to_ascii_lowercase();
    let b = html.as_bytes();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut templates: Vec<bool> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find('<') {
        let at = pos + rel;
        if lower[at..].starts_with("<!--") {
            pos = lower[at + 2..].find("-->").map(|e| at + 2 + e + 3).unwrap_or(html.len());
            continue;
        }
        let closing = lower[at..].starts_with("</");
        let start = at + 1 + closing as usize;
        let mut end = start;
        while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'-') { end += 1; }
        if end == start || !b[start].is_ascii_alphabetic() { pos = at + 1; continue; }
        let name = &lower[start..end];
        let (body, attrs) = parse_tag_attrs(html, b, end);
        pos = body;
        if name == "template" {
            if closing { templates.pop(); } else { templates.push(!attrs.iter().any(|(k, _)| k == "shadowrootmode")); }
            continue;
        }
        if closing || !matches!(name, "script" | "style" | "textarea" | "title" | "noscript") { continue; }
        pos = lower[body..].find(&format!("</{}", name)).map(|e| body + e).unwrap_or(html.len());
        if name != "script" || templates.contains(&true) { continue; }
        let kind = attrs.iter().find(|(k, _)| k == "type").map(|(_, v)| v.trim().to_ascii_lowercase()).unwrap_or_default();
        if !(kind.is_empty() || kind == "module" || kind.contains("javascript") || kind.contains("ecmascript")) { continue; }
        let src = attrs.iter().find(|(k, _)| k == "src").map(|(_, v)| decode_html_entities(v)).unwrap_or_default();
        out.push(if src.is_empty() { (src, html[body..pos].to_string()) } else { (src, String::new()) });
    }
    out
}

/// True when a robots meta tag keeps the page out of search results.
pub fn is_noindex(html: &str) -> bool {
    tokenize_open_tags(html, false).iter().any(|(tag, attrs, _)| {
        let attr = |name: &str| -> String {
            attrs.iter().find(|(k, _)| k == name).map(|(_, v)| decode_html_entities(v).trim().to_ascii_lowercase()).unwrap_or_default()
        };
        tag == "meta" && matches!(attr("name").as_str(), "robots" | "googlebot")
            && attr("content").split(|c: char| c == ',' || c.is_whitespace()).any(|t| t == "noindex" || t == "none")
    })
}

/// A canonical local loader path, without query, encoded separators or dot segments.
pub fn is_local_script_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path.starts_with('/') && !path.contains("//") && !path.contains("..") && !path.contains("/./")
        && (lower.ends_with(".js") || lower.ends_with(".mjs"))
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~'))
}

/// Use the same policy for script tags and for every JS file copied from public/.
pub fn allows_wasm_script(cfg: &SiteConfig, path: &str) -> bool {
    if !cfg.wasm || !is_local_script_path(path) { return false; }
    if cfg.wasm_scripts.is_empty() { path.starts_with("/_click/") }
    else { cfg.wasm_scripts.iter().any(|p| p == path) }
}

/// Click's own scripts load as one `type="module"` with the exact address that this build wrote.
fn is_generated_script(attrs: &[(String, String)], cfg: &SiteConfig) -> bool {
    let one = |name: &str| -> Option<&String> { let mut hits = attrs.iter().filter(|(k, _)| k == name).map(|(_, v)| v); let first = hits.next(); if hits.next().is_some() { None } else { first } };
    one("type").map(|t| t == "module").unwrap_or(false) && one("src").map(|s| cfg.generated_scripts.contains(s)).unwrap_or(false)
}

/// `security.wasm` loads same-origin module scripts only: one `type="module"` and one plain root-relative `src`.
fn is_local_module_script(attrs: &[(String, String)], cfg: &SiteConfig) -> bool {
    let types: Vec<&String> = attrs.iter().filter(|(k, _)| k == "type").map(|(_, v)| v).collect();
    let srcs: Vec<&String> = attrs.iter().filter(|(k, _)| k == "src").map(|(_, v)| v).collect();
    if types.len() != 1 || srcs.len() != 1 || !types[0].trim().eq_ignore_ascii_case("module") { return false; }
    let src = decode_html_entities_cow(srcs[0]);
    let path = src.split('?').next().unwrap_or("");
    allows_wasm_script(cfg, path) && src.bytes().all(|b| b.is_ascii_alphanumeric()
        || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~' | b'?' | b'=' | b'&'))
}

/// Scan independently of HTML comment and raw-text states. Scripts in XML are
/// always forbidden. JSON-LD must be valid JSON with all literal '<' escaped.
fn audit_scripts(route: &str, markup: &str, is_xml: bool, cfg: &SiteConfig) -> Vec<AuditFinding> {
    let mut findings = Vec::new();
    let lower = markup.to_ascii_lowercase();
    if is_xml && (lower.contains("<!doctype") || lower.contains("<!entity") || lower.contains("<!attlist")) {
        findings.push(AuditFinding {
            severity: "error".to_string(), rule: "zero-js".to_string(),
            message: format!("{}: XML DTD declarations forbidden in SVG/XML assets", route),
        });
    }
    let sources = script_sources(cfg);
    let bytes = markup.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' { i += 1; continue; }
        let mut j = i + 1;
        let mut local = j;
        while j < bytes.len() && !is_ascii_ws(bytes[j]) && !matches!(bytes[j], b'>' | b'/' | b'<') {
            if bytes[j] == b':' { local = j + 1; }
            j += 1;
        }
        if &lower[local..j] != "script" { i = j; continue; }
        let (end, attrs) = parse_tag_attrs(markup, bytes, j);
        let json = attrs.iter().any(|(k, v)| k == "type" && v.trim().eq_ignore_ascii_case("application/ld+json"));
        let mut allowed = false;
        if !is_xml && local == i + 1 && !markup[i + 1..end].contains('<') {
            if !json && cfg.allow_unsafe_scripts && !cfg.wasm { i = end; continue; }
            if let Some(pos) = lower[end..].find('<') {
                let close = end + pos;
                if lower[close..].starts_with("</script>") {
                    let body = &markup[end..close];
                    if json {
                        let clean = attrs.iter().all(|(k, v)| k == "id" || (k == "type" && v.trim().eq_ignore_ascii_case("application/ld+json")));
                        allowed = clean && serde_json::from_str::<serde_json::Value>(body).is_ok();
                    } else if body.trim().is_empty() && is_generated_script(&attrs, cfg) {
                        allowed = true;
                    } else if body.trim().is_empty() && !sources.is_empty() {
                        let mut count = 0;
                        for (k, v) in &attrs {
                            if k == "src" {
                                count += 1;
                                if let Some(origin) = csp_origin(&decode_html_entities_cow(v)) {
                                    allowed = sources.contains(&origin);
                                }
                            }
                        }
                        allowed = (allowed && count == 1) || is_local_module_script(&attrs, cfg);
                    }
                    if allowed { i = close + 9; continue; }
                }
            }
        }
        findings.push(AuditFinding {
            severity: "error".to_string(), rule: "zero-js".to_string(),
            message: if json { format!("{}: invalid or unsafe JSON-LD script", route) }
                else { format!("{}: executable <script> sequence forbidden in Zero-JS mode", route) },
        });
        break;
    }
    findings
}

fn csp_permits_src(raw: &str, frame: bool, cfg: &SiteConfig) -> bool {
    let decoded = decode_html_entities_cow(raw);
    let url = decoded.trim().to_ascii_lowercase().replace('\\', "/");
    let site = csp_origin(&cfg.site_url);
    let absolute = if url.starts_with("//") {
        let scheme = if cfg.site_url.starts_with("http:") { "http:" } else { "https:" };
        format!("{}{}", scheme, url)
    } else { url };
    let origin = csp_origin(&absolute);
    let same_site = if origin.is_some() { origin == site } else {
        !absolute.split('/').next().unwrap_or("").contains(':') && !absolute.starts_with("//")
    };
    if frame && cfg.turnstile && origin.as_deref() == Some(TURNSTILE_ORIGIN) { return true; }
    if !frame && same_site { return true; }
    let list = if frame { &cfg.csp_extra_frame } else { &cfg.csp_extra_media };
    for token in list.split_whitespace() {
        if token == "*" || (same_site && token == "'self'") { return true; }
        if token.ends_with(':') && absolute.starts_with(token) { return true; }
        if let Some(ref value) = origin {
            if value.eq_ignore_ascii_case(token.trim_end_matches('/')) { return true; }
            if let Some((scheme, suffix)) = token.split_once("://*.") {
                if value.starts_with(&format!("{}://", scheme)) && value.ends_with(&format!(".{}", suffix)) { return true; }
            }
        }
    }
    false
}

/// Last words of webhook event names such as `checkout.session.completed`. None is a top-level domain.
const PAYMENT_EVENT_WORDS: [&str; 11] = ["completed", "expired", "created", "updated", "deleted", "succeeded", "failed", "canceled", "cancelled", "refunded", "closed"];

/// Advisory only: a service subdomain is a clue, never grounds to grant permissions.
/// Keep just the origins, not checkout paths, query strings or session identifiers.
#[derive(Default)]
pub struct PaymentHints {
    pub origins: std::collections::BTreeSet<String>,
}

impl PaymentHints {
    pub fn note(&mut self, source: &str) {
        let lower = source.to_ascii_lowercase();
        let roles = ["js.", "buy.", "donate.", "checkout.", "billing."];
        if !roles.iter().any(|role| lower.contains(*role)) { return; }
        for host in lower.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '-' | '_' | '@')) {
            let Some(rest) = roles.iter().find_map(|role| host.strip_prefix(*role)) else { continue; };
            let Some((domain, suffix)) = rest.split_once('.') else { continue; };
            if domain.is_empty() || domain.len() > 63 || domain.starts_with('-') || domain.ends_with('-')
                || !domain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || PAYMENT_EVENT_WORDS.contains(&suffix)
                || !(2..=63).contains(&suffix.len()) || !suffix.bytes().all(|b| b.is_ascii_alphabetic()) { continue; }
            self.origins.insert(format!("https://{}", host));
        }
    }

    pub fn advisory(&self, cfg: &SiteConfig) -> Option<String> {
        if self.origins.is_empty() { return None; }
        let mut hints = Vec::new();
        if !cfg.allow_payment {
            hints.push("set allow_payment = true for embedded payments and wallet popups (delegate with iframe allow=\"payment\")".to_string());
        }
        let scripts = script_sources(cfg);
        let mut destinations = Vec::new();
        for origin in &self.origins {
            let sdk = origin.starts_with("https://js.");
            if sdk && !scripts.contains(origin) {
                hints.push(format!("if restoring the payment script, add {} to csp_extra_script", origin));
            }
            if (sdk || origin.starts_with("https://checkout.")) && !csp_permits_src(origin, true, cfg) {
                hints.push(format!("if embedding frames from {}, add that origin to csp_extra_frame", origin));
            }
            if !sdk && !cfg.csp_extra_form_action.split_whitespace().any(|s| s.trim_end_matches('/').eq_ignore_ascii_case(origin))
                && !cfg.forms.values().any(|url| csp_origin(url).as_ref() == Some(origin)) {
                destinations.push(origin.as_str());
            }
        }
        if !destinations.is_empty() || (cfg.csp_extra_form_action.is_empty() && !hints.is_empty()) {
            let example = if destinations.is_empty() { String::new() } else { format!(" ({})", destinations.join(" ")) };
            hints.push(format!("for form submissions, include the final payment origin{} in csp_extra_form_action even when a same-origin API redirects there (CSP form-action)", example));
        }
        if hints.is_empty() { return None; }
        Some(format!("Possible payment integration: review [security] in click.toml: {}. Plain links need no policy change.", hints.join("; ")))
    }
}

fn is_xslt_markup(xml: &str, tags: &[(String, Vec<(String, String)>, bool)]) -> bool {
    let b = xml.as_bytes();
    if find_bytes(b, 0, b"<xsl:stylesheet").is_some() || find_bytes(b, 0, b"<xsl:transform").is_some() {
        return true;
    }
    tags.iter().any(|(_, attrs, _)| {
        attrs.iter().any(|(k, v)| {
            (k == "xmlns" || k.starts_with("xmlns:"))
                && decode_html_entities_cow(v).to_ascii_lowercase().contains("1999/xsl/transform")
        })
    })
}

fn is_local_safe_path(h: &str) -> bool {
    !h.is_empty()
        && !h.starts_with("//")
        && !h.contains(':')
        && !h.contains("..")
        && !h.contains('\\')
        && !h.bytes().any(|b| b <= 0x20 || b == 0x7f)
        && is_safe_url(h)
}

fn is_local_audited_xsl_href(h: &str) -> bool {
    if !is_local_safe_path(h) { return false; }
    let path = h.split(['?', '#']).next().unwrap_or("");
    ends_with_ci(path, b".xsl") || ends_with_ci(path, b".xslt") || ends_with_ci(path, b".xml")
}

fn has_literal_safe_url_prefix(raw: &str) -> bool {
    let low = raw.trim_start().to_ascii_lowercase();
    low.starts_with("https://")
        || low.starts_with("http://")
        || (low.starts_with('/') && !low.starts_with("//"))
        || low.starts_with('#')
        || low.starts_with("mailto:")
        || low.starts_with("tel:")
}

fn has_xpath_document_call(expr: &str) -> bool {
    let decoded = decode_html_entities_cow(expr);
    let low = decoded.to_ascii_lowercase();
    let b = low.as_bytes();
    let mut pos = 0usize;
    while let Some(at) = find_bytes(b, pos, b"document") {
        let before_ok = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || matches!(b[at - 1], b'_' | b'-' | b':'));
        let mut j = at + 8;
        while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
        if before_ok && j < b.len() && b[j] == b'(' {
            return true;
        }
        pos = at + 8;
    }
    false
}

fn validate_xml_stylesheet_pis(route: &str, markup: &str, findings: &mut Vec<AuditFinding>) {
    let b = markup.as_bytes();
    let n = b.len();
    let mut pos = 0usize;
    while let Some(at) = find_bytes(b, pos, b"<?xml-stylesheet") {
        let after = at + 16;
        if after < n && !(b[after].is_ascii_whitespace() || b[after] == b'?') {
            pos = after;
            continue;
        }
        let end = match find_bytes(b, after, b"?>") {
            Some(e) => e,
            None => {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "zero-js".to_string(),
                    message: format!("{}: unterminated <?xml-stylesheet?> processing instruction", route),
                });
                return;
            }
        };
        let body = &markup[after..end];
        if body.contains('<') {
            findings.push(AuditFinding {
                severity: "error".to_string(),
                rule: "zero-js".to_string(),
                message: format!("{}: <?xml-stylesheet?> must not contain '<'", route),
            });
            pos = after;
            continue;
        }
        let mut href: Option<String> = None;
        let mut pi_type: Option<String> = None;
        let mut bad_attr = false;
        let bb = body.as_bytes();
        let bn = bb.len();
        let mut i = 0usize;
        while i < bn {
            while i < bn && bb[i].is_ascii_whitespace() { i += 1; }
            if i >= bn { break; }
            let ks = i;
            while i < bn && !bb[i].is_ascii_whitespace() && bb[i] != b'=' { i += 1; }
            let raw_key = &body[ks..i];
            while i < bn && bb[i].is_ascii_whitespace() { i += 1; }
            if i >= bn || bb[i] != b'=' { bad_attr = true; break; }
            i += 1;
            while i < bn && bb[i].is_ascii_whitespace() { i += 1; }
            if i >= bn || (bb[i] != b'"' && bb[i] != b'\'') { bad_attr = true; break; }
            let q = bb[i];
            i += 1;
            let vs = i;
            while i < bn && bb[i] != q { i += 1; }
            if i >= bn { bad_attr = true; break; }
            let val = &body[vs..i];
            i += 1;
            if raw_key == "href" {
                if href.is_some() { bad_attr = true; }
                href = Some(decode_html_entities_cow(val).trim().to_string());
            } else if raw_key.eq_ignore_ascii_case("href") {
                bad_attr = true;
            } else if raw_key == "type" {
                if pi_type.is_some() { bad_attr = true; }
                pi_type = Some(decode_html_entities_cow(val).trim().to_ascii_lowercase());
            } else if raw_key.eq_ignore_ascii_case("type") {
                bad_attr = true;
            }
        }
        let ok = if bad_attr {
            false
        } else {
            match (href.as_deref(), pi_type.as_deref()) {
                (Some(h), Some(t)) if is_local_safe_path(h) => {
                    let path = h.split(['?', '#']).next().unwrap_or("");
                    t == "text/css" && ends_with_ci(path, b".css")
                }
                _ => false,
            }
        };
        if !ok {
            findings.push(AuditFinding {
                severity: "error".to_string(),
                rule: "zero-js".to_string(),
                message: format!("{}: <?xml-stylesheet?> only permits type=\"text/css\" with a local .css href (XSLT is forbidden)", route),
            });
        }
        pos = after;
    }
}

fn xsl_body_has_unsafe_scheme(body: &str) -> bool {
    let decoded_raw = decode_html_entities_cow(body);
    let mut raw_clean = String::with_capacity(decoded_raw.len());
    for ch in decoded_raw.chars() {
        let code = ch as u32;
        if code <= 0x20 || code == 0x7f { continue; }
        raw_clean.push(ch.to_ascii_lowercase());
    }
    if raw_clean.contains("javascript:") || raw_clean.contains("vbscript:") || raw_clean.contains("data:text/html") {
        return true;
    }
    let mut text = String::with_capacity(body.len());
    let b = body.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        if b[i] == b'<' {
            if i + 3 < n && b[i + 1] == b'!' && b[i + 2] == b'-' && b[i + 3] == b'-' {
                i += 4;
                while i + 2 < n && !(b[i] == b'-' && b[i + 1] == b'-' && b[i + 2] == b'>') { i += 1; }
                if i + 2 < n { i += 3; }
                continue;
            }
            if i + 8 < n && &b[i..i + 9] == b"<![CDATA[" {
                i += 9;
                let cs = i;
                while i + 2 < n && !(b[i] == b']' && b[i + 1] == b']' && b[i + 2] == b'>') { i += 1; }
                text.push_str(&body[cs..i]);
                if i + 2 < n { i += 3; }
                continue;
            }
            let mut in_q = 0u8;
            i += 1;
            while i < n {
                if in_q != 0 {
                    if b[i] == in_q { in_q = 0; }
                } else if b[i] == b'"' || b[i] == b'\'' {
                    in_q = b[i];
                } else if b[i] == b'>' {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            let start = i;
            while i < n && b[i] != b'<' { i += 1; }
            text.push_str(&body[start..i]);
        }
    }
    let decoded_text = decode_html_entities_cow(text.as_str());
    let mut clean_text = String::with_capacity(decoded_text.len());
    for ch in decoded_text.chars() {
        let code = ch as u32;
        if code <= 0x20 || code == 0x7f { continue; }
        clean_text.push(ch.to_ascii_lowercase());
    }
    if clean_text.contains("javascript:") || clean_text.contains("vbscript:") || clean_text.contains("data:text/html") {
        return true;
    }
    !clean_text.is_empty() && !is_safe_url(decoded_text.as_ref())
}

fn check_xsl_url_attribute_bodies(route: &str, xsl: &str, findings: &mut Vec<AuditFinding>) {
    let bytes = xsl.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if bytes[i] != b'<' { i += 1; continue; }
        if i + 3 < n && bytes[i + 1] == b'!' && bytes[i + 2] == b'-' && bytes[i + 3] == b'-' {
            i += 4;
            while i + 2 < n && !(bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>') { i += 1; }
            if i + 2 < n { i += 3; }
            continue;
        }
        if i + 1 < n && bytes[i + 1] == b'?' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'?' && bytes[i + 1] == b'>') { i += 1; }
            if i + 1 < n { i += 2; }
            continue;
        }
        if i + 8 < n && &bytes[i..i + 9] == b"<![CDATA[" {
            i += 9;
            while i + 2 < n && !(bytes[i] == b']' && bytes[i + 1] == b']' && bytes[i + 2] == b'>') { i += 1; }
            if i + 2 < n { i += 3; }
            continue;
        }
        if i + 1 >= n || !(bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_' || bytes[i + 1] >= 0x80) { i += 1; continue; }
        let name_start = i + 1;
        let mut j = name_start;
        while j < n && !is_ascii_ws(bytes[j]) && bytes[j] != b'>' && bytes[j] != b'/' { j += 1; }
        let full_name = xsl[name_start..j].to_ascii_lowercase();
        let local_tag = full_name.rsplit(':').next().unwrap_or(full_name.as_str());
        let (body_start, attrs, self_closing) = parse_tag(xsl, bytes, j);
        i = body_start;
        if self_closing { continue; }
        if matches!(local_tag, "style" | "textarea" | "xmp" | "noscript" | "noembed" | "noframes" | "plaintext") {
            let close_pat = format!("</{}", full_name);
            let close_end = find_close(bytes, body_start, close_pat.as_str());
            let body = &xsl[body_start..close_end];
            let decoded_body = decode_html_entities_cow(body);
            if body.contains('<') || decoded_body.contains('<') {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "zero-js".to_string(),
                    message: format!("{}: <{}> in XML/XSLT must not contain '<', escaped tags, or dynamic XSL children", route, local_tag),
                });
            }
            continue;
        }
        if local_tag != "attribute" { continue; }
        let url_attr_name = attrs.iter().filter(|(k, _)| k == "name").find_map(|(_, v)| {
            let dec = decode_html_entities_cow(v);
            let t = dec.trim();
            let local_attr = t.rsplit(':').next().unwrap_or(t).to_ascii_lowercase();
            if matches!(local_attr.as_str(), "href" | "src" | "action" | "formaction") {
                Some(t.to_string())
            } else {
                None
            }
        });
        let Some(t) = url_attr_name else { continue; };
        let close_pat = format!("</{}", full_name);
        let close_end = find_close(bytes, body_start, close_pat.as_str());
        let body = &xsl[body_start..close_end];
        let dynamic_unsafe = if let Some(lt) = body.find('<') {
            let prefix = decode_html_entities_cow(&body[..lt]);
            !has_literal_safe_url_prefix(prefix.as_ref())
        } else {
            false
        };
        if xsl_body_has_unsafe_scheme(body) || dynamic_unsafe {
            findings.push(AuditFinding {
                severity: "error".to_string(), rule: "safe-urls".to_string(),
                message: format!("{}: unsafe or dynamic URL without safe literal prefix in <xsl:attribute name=\"{}\">", route, t),
            });
        }
    }
}

fn audit_xsl_tags(route: &str, xsl: &str, cfg: &SiteConfig,
                  tags: &[(String, Vec<(String, String)>, bool)]) -> Vec<AuditFinding> {
    let mut findings = audit_tags(route, xsl, cfg, true, tags);
    findings.push(AuditFinding {
        severity: "error".to_string(),
        rule: "zero-js".to_string(),
        message: format!("{}: XSLT stylesheets are forbidden (use pure CSS <?xml-stylesheet type=\"text/css\" href=\"/feed.css\"?> for styled feeds)", route),
    });
    for (tag, attrs, _) in tags {
        if tag == "element" {
            let names: Vec<String> = attrs.iter().filter(|(k, _)| k == "name").map(|(_, v)| decode_html_entities_cow(v).trim().to_string()).collect();
            let bad = names.len() != 1 || names.iter().any(|t| {
                let local = t.rsplit(':').next().unwrap_or(t).to_ascii_lowercase();
                t.is_empty() || t.contains('{') || t.contains('$')
                    || matches!(local.as_str(), "script" | "style" | "textarea" | "xmp" | "noscript" | "noembed" | "noframes" | "plaintext"
                        | "object" | "embed" | "applet" | "base" | "iframe" | "frameset" | "frame"
                        | "foreignobject" | "handler" | "animate" | "set" | "animatemotion" | "animatetransform"
                        | "animatecolor" | "mpath")
            });
            if bad {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "zero-js".to_string(),
                    message: format!("{}: forbidden, duplicate, or computed <xsl:element> name in XSLT", route),
                });
            }
        } else if tag == "attribute" {
            let names: Vec<String> = attrs.iter().filter(|(k, _)| k == "name").map(|(_, v)| decode_html_entities_cow(v).trim().to_string()).collect();
            let bad = names.len() != 1 || names.iter().any(|t| {
                let local = t.rsplit(':').next().unwrap_or(t).to_ascii_lowercase();
                t.is_empty() || t.contains('{') || t.contains('$')
                    || (local.starts_with("on") && local.len() > 2)
                    || local == "srcdoc"
            });
            if bad {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "zero-js".to_string(),
                    message: format!("{}: forbidden, duplicate, or computed <xsl:attribute> name in XSLT", route),
                });
            }
        }
        if matches!(tag.as_str(), "processing-instruction" | "copy-of" | "copy" | "comment" | "namespace-alias") {
            findings.push(AuditFinding {
                severity: "error".to_string(), rule: "zero-js".to_string(),
                message: format!("{}: <xsl:{}> is forbidden in XSLT", route, tag),
            });
        } else if tag == "output" {
            let bad_out = attrs.iter().any(|(k, v)| {
                let lk = k.rsplit(':').next().unwrap_or(k);
                lk == "cdata-section-elements"
                    || (lk == "method" && !matches!(decode_html_entities_cow(v).trim().to_ascii_lowercase().as_str(), "html" | "xml"))
            });
            if bad_out {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "zero-js".to_string(),
                    message: format!("{}: unsafe <xsl:output> configuration in XSLT", route),
                });
            }
        } else if tag == "include" || tag == "import" {
            let hrefs: Vec<String> = attrs.iter().filter(|(k, _)| k == "href").map(|(_, v)| decode_html_entities_cow(v).trim().to_string()).collect();
            if hrefs.len() != 1 || !hrefs.iter().all(|h| is_local_audited_xsl_href(h.as_str())) {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "zero-js".to_string(),
                    message: format!("{}: <xsl:{}> must have a single local .xsl, .xslt, or .xml href", route, tag),
                });
            }
        }
        for (k, v) in attrs {
            let local_k = k.rsplit(':').next().unwrap_or(k);
            if local_k == "disable-output-escaping"
                && decode_html_entities_cow(v).trim().eq_ignore_ascii_case("yes")
            {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "zero-js".to_string(),
                    message: format!("{}: disable-output-escaping=\"yes\" forbidden in XSLT", route),
                });
            }
            if has_xpath_document_call(v) {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "zero-js".to_string(),
                    message: format!("{}: XPath document() is forbidden in XSLT", route),
                });
            }
            if matches!(local_k, "href" | "src" | "action" | "formaction") {
                let decoded_v = decode_html_entities_cow(v);
                if let Some(brace) = decoded_v.find('{') {
                    if !has_literal_safe_url_prefix(&decoded_v[..brace]) {
                        findings.push(AuditFinding {
                            severity: "error".to_string(), rule: "safe-urls".to_string(),
                            message: format!("{}: dynamic XSLT attribute {}=\"{}\" requires a literal safe URL prefix", route, k, v),
                        });
                    }
                }
            }
        }
    }
    check_xsl_url_attribute_bodies(route, xsl, &mut findings);
    findings
}

/// Audit a public XSLT stylesheet (`.xsl` / `.xslt`): refuses script/handler synthesis, computed element/attribute names,
/// `disable-output-escaping="yes"`, unsafe URL schemes in `<xsl:attribute>`, XML DTDs, and all standard XML/markup hazards.
pub fn audit_xsl_asset(route: &str, xsl: &str, cfg: &SiteConfig) -> Vec<AuditFinding> {
    let tags = tokenize_open_tags(xsl, true);
    audit_xsl_tags(route, xsl, cfg, &tags)
}

/// Audit a public XML asset (`.xml`, `.svg`, `.xhtml`, `.xht`, `.xsl`, `.xslt`).
pub fn audit_xml_asset(route: &str, xml: &str, cfg: &SiteConfig) -> Vec<AuditFinding> {
    let tags = tokenize_open_tags(xml, true);
    if ends_with_ci(route, b".xsl") || ends_with_ci(route, b".xslt") || is_xslt_markup(xml, &tags) {
        return audit_xsl_tags(route, xml, cfg, &tags);
    }
    let mut findings = audit_tags(route, xml, cfg, true, &tags);
    check_xsl_url_attribute_bodies(route, xml, &mut findings);
    findings
}

/// Audit a public SVG/XML/XHTML/XSLT (XML mode) or HTML asset.
pub fn audit_markup_asset(route: &str, markup: &str, cfg: &SiteConfig) -> Vec<AuditFinding> {
    if ends_with_ci(route, b".svgz") {
        return vec![AuditFinding {
            severity: "error".to_string(), rule: "zero-js".to_string(),
            message: format!("{}: compressed .svgz assets cannot be statically audited; ship plain .svg instead", route),
        }];
    }
    if ends_with_ci(route, b".xsl") || ends_with_ci(route, b".xslt") {
        return audit_xsl_asset(route, markup, cfg);
    }
    let is_xml = ends_with_ci(route, b".svg")
        || ends_with_ci(route, b".xml")
        || ends_with_ci(route, b".rss")
        || ends_with_ci(route, b".atom")
        || ends_with_ci(route, b".rdf")
        || ends_with_ci(route, b".xsd")
        || ends_with_ci(route, b".mathml")
        || ends_with_ci(route, b".mml")
        || ends_with_ci(route, b".opml")
        || ends_with_ci(route, b".kml")
        || ends_with_ci(route, b".gpx")
        || ends_with_ci(route, b".xhtml")
        || ends_with_ci(route, b".xht");
    let tags = tokenize_open_tags(markup, is_xml);
    if is_xml && is_xslt_markup(markup, &tags) {
        return audit_xsl_tags(route, markup, cfg, &tags);
    }
    let mut findings = audit_tags(route, markup, cfg, is_xml, &tags);
    if is_xml && !ends_with_ci(route, b".svg") && !ends_with_ci(route, b".xhtml") && !ends_with_ci(route, b".xht") {
        check_xsl_url_attribute_bodies(route, markup, &mut findings);
    }
    findings
}

/// Parse `srcset` per WHATWG HTML5 spec (whitespace-separated URL + optional width/density descriptor),
/// preserving commas inside URLs such as Cloudinary transforms and `data:image/svg+xml,...`.
fn safe_srcset(raw: &str, img_src: bool) -> bool {
    let decoded = decode_html_entities_cow(raw);
    let b = decoded.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        while i < n && (is_ascii_ws(b[i]) || b[i] == b',') {
            i += 1;
        }
        if i >= n { break; }
        let start = i;
        while i < n && !is_ascii_ws(b[i]) {
            i += 1;
        }
        let tok = &decoded[start..i];
        if tok.ends_with(',') {
            let url = tok.trim_end_matches(',');
            if !url.is_empty() && !safe_url_for(url, img_src) {
                return false;
            }
            continue;
        }
        if !tok.is_empty() && !safe_url_for(tok, img_src) {
            return false;
        }
        let mut in_parens = false;
        while i < n {
            match b[i] {
                b'(' => in_parens = true,
                b')' => in_parens = false,
                b',' if !in_parens => {
                    i += 1;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
    }
    true
}

fn audit_tags(route: &str, markup: &str, cfg: &SiteConfig, is_xml: bool,
              tags: &[(String, Vec<(String, String)>, bool)]) -> Vec<AuditFinding> {
    let mut findings = audit_scripts(route, markup, is_xml, cfg);
    if markup.chars().any(|c| (c < ' ' && !matches!(c, '\t' | '\n' | '\r' | '\u{c}')) || c == '\u{7f}' || ('\u{202a}' <= c && c <= '\u{202e}') || ('\u{2066}' <= c && c <= '\u{2069}')) {
        findings.push(AuditFinding {
            severity: "error".to_string(), rule: "markup-controls".to_string(),
            message: format!("{}: control or bidirectional character in markup", route),
        });
    }
    if is_xml && find_bytes(markup.as_bytes(), 0, b"<?xml-stylesheet").is_some() {
        let is_feed_xml = ends_with_ci(route, b".xml")
            || ends_with_ci(route, b".rss")
            || ends_with_ci(route, b".atom")
            || ends_with_ci(route, b".rdf")
            || ends_with_ci(route, b".opml");
        if is_feed_xml {
            validate_xml_stylesheet_pis(route, markup, &mut findings);
        } else {
            findings.push(AuditFinding {
                severity: "error".to_string(), rule: "zero-js".to_string(),
                message: format!("{}: <?xml-stylesheet?> can run XSLT, which can write scripts", route),
            });
        }
    }
    for (tag, attrs, foreign) in tags {
        if tag == UNCLEAR {
            findings.push(AuditFinding {
                severity: "error".to_string(), rule: "unclear-markup".to_string(),
                message: format!("{}: a comment, attribute or CDATA section runs across the end of raw text, which browsers read in two ways", route),
            });
            continue;
        }
        if matches!(tag.as_str(), "base" | "object" | "embed" | "applet" | "foreignobject" | "animate" | "set" |
            "handler" | "animatemotion" | "animatetransform" | "animatecolor" | "mpath") || (*foreign && tag == "script") {
            findings.push(AuditFinding {
                severity: "error".to_string(), rule: "zero-js".to_string(),
                message: format!("{}: forbidden element <{}>", route, tag),
            });
        }
        for (k, v) in attrs {
            let local_k = k.rsplit(':').next().unwrap_or(k.as_str());
            let frame = tag == "iframe";
            if k == "src" && (frame || matches!(tag.as_str(), "video" | "audio" | "source" | "track")) && !csp_permits_src(v, frame, cfg) {
                let directive = if frame { "frame-src" } else { "media-src" };
                findings.push(AuditFinding {
                    severity: "warn".to_string(), rule: format!("csp-{}", directive),
                    message: format!("{}: <{}> origin blocked by CSP {}", route, tag, directive),
                });
            }
            if tag == "meta" && k == "http-equiv" && decode_html_entities_cow(v).trim().eq_ignore_ascii_case("set-cookie") {
                findings.push(AuditFinding {
                    severity: "error".to_string(), rule: "no-meta-cookie".to_string(),
                    message: format!("{}: forbidden meta http-equiv=set-cookie", route),
                });
            }
            if (k.starts_with("on") && k.len() > 2) || (local_k.starts_with("on") && local_k.len() > 2) {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "no-inline-handlers".to_string(),
                    message: format!("{}: inline event handler '{}' forbidden on <{}>", route, k, tag),
                });
            }
            if local_k == "srcdoc" {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "no-srcdoc".to_string(),
                    message: format!("{}: srcdoc attribute forbidden on <{}>", route, tag),
                });
            }
            if matches!(local_k, "href" | "src" | "action" | "formaction" | "poster" | "data" | "ping" | "background") {
                if !safe_url_for(v, tag == "img" && k == "src" && !*foreign) {
                    findings.push(AuditFinding {
                        severity: "error".to_string(),
                        rule: "safe-urls".to_string(),
                        message: format!("{}: unsafe URL in {} on <{}>", route, k, tag),
                    });
                }
            }
            if local_k == "srcset" && !safe_srcset(v, (tag == "img" || tag == "source") && !*foreign) {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "safe-urls".to_string(),
                    message: format!("{}: unsafe URL in {} on <{}>", route, k, tag),
                });
            }
        }
        if tag == "meta" {
            let mut is_refresh = false;
            let mut content_vals: Vec<String> = Vec::new();
            for (k, v) in attrs {
                if k == "http-equiv" && decode_html_entities_cow(v.as_str()).trim().eq_ignore_ascii_case("refresh") {
                    is_refresh = true;
                }
                if k == "content" {
                    content_vals.push(decode_html_entities(v.as_str()));
                }
            }
            if is_refresh {
                for content_val in content_vals {
                    let trimmed = content_val.trim_start();
                    let mut p = 0usize;
                    let cb = trimmed.as_bytes();
                    while p < cb.len() && (cb[p].is_ascii_digit() || cb[p] == b'.') { p += 1; }
                    let mut rest = trimmed[p..].trim_start();
                    if let Some(r) = rest.strip_prefix(';').or_else(|| rest.strip_prefix(',')) {
                        rest = r.trim_start();
                    }
                    let rest_l = rest.to_ascii_lowercase();
                    if rest_l.starts_with("url") {
                        let after_url = rest[3..].trim_start();
                        if let Some(after_eq) = after_url.strip_prefix('=') {
                            rest = after_eq.trim_start();
                        }
                    }
                    let raw_u = rest.trim_matches('"').trim_matches('\'').trim();
                    if !raw_u.is_empty() && !is_safe_url(raw_u) {
                        findings.push(AuditFinding {
                            severity: "error".to_string(),
                            rule: "safe-urls".to_string(),
                            message: format!("{}: unsafe URL in <meta http-equiv=refresh>", route),
                        });
                    }
                }
            }
        }
    }
    findings
}

/// Full static security + zero-JS + WCAG 2.1 AA + IW10 performance budget audit of compiled HTML.
/// `transfer_bytes` is its compressed size, 0 when that could not be measured.
pub fn audit_html(route: &str, html: &str, transfer_bytes: usize, cfg: &SiteConfig) -> Vec<AuditFinding> {
    let tags = tokenize_open_tags(html, false);
    let mut findings = audit_tags(route, html, cfg, false, &tags);
    if html.contains("cf-error-details") || html.contains("cf-footer-ip") || html.contains("Sorry, you have been blocked") {
        findings.push(AuditFinding {
            severity: "error".to_string(),
            rule: "waf-block-leak".to_string(),
            message: format!("{}: contains captured WAF block/error page markup", route),
        });
    }
    let mut has_html_lang = false;
    let mut has_main = false;
    let mut has_title = false;
    let mut has_meta_desc = false;

    for (tag, attrs, _) in &tags {
        if tag == "html" {
            for (k, v) in attrs {
                if k == "lang" && !v.trim().is_empty() {
                    has_html_lang = true;
                }
            }
        } else if tag == "main" {
            has_main = true;
        } else if tag == "title" {
            has_title = true;
        } else if tag == "meta" {
            let mut is_desc = false;
            let mut has_content = false;
            for (k, v) in attrs {
                if k == "name" && v.eq_ignore_ascii_case("description") {
                    is_desc = true;
                }
                if k == "content" && !v.trim().is_empty() {
                    has_content = true;
                }
            }
            if is_desc && has_content {
                has_meta_desc = true;
            }
        } else if tag == "img" {
            let mut has_alt = false;
            let mut has_w = false;
            let mut has_h = false;
            for (k, _) in attrs {
                if k == "alt" { has_alt = true; }
                if k == "width" { has_w = true; }
                if k == "height" { has_h = true; }
            }
            if !has_alt {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "a11y-img-alt".to_string(),
                    message: format!("{}: <img> missing alt attribute", route),
                });
            }
            if !has_w || !has_h {
                findings.push(AuditFinding {
                    severity: "warn".to_string(),
                    rule: "perf-cls-dims".to_string(),
                    message: format!("{}: <img> missing explicit width/height attributes", route),
                });
            }
        }
    }

    if !has_html_lang {
        findings.push(AuditFinding {
            severity: "error".to_string(),
            rule: "a11y-lang".to_string(),
            message: format!("{}: missing <html lang=\"...\">", route),
        });
    }
    if !has_main {
        findings.push(AuditFinding {
            severity: "warn".to_string(),
            rule: "a11y-main".to_string(),
            message: format!("{}: missing <main> landmark", route),
        });
    }
    if !has_title {
        findings.push(AuditFinding {
            severity: "warn".to_string(),
            rule: "seo-title".to_string(),
            message: format!("{}: missing <title>", route),
        });
    }
    if !has_meta_desc {
        findings.push(AuditFinding {
            severity: "warn".to_string(),
            rule: "seo-description".to_string(),
            message: format!("{}: missing meta description", route),
        });
    }
    if transfer_bytes == 0 {
        findings.push(AuditFinding {
            severity: "info".to_string(),
            rule: "perf-iw10-skipped".to_string(),
            message: format!("{}: no codec could compress the HTML, so the IW10 budget ({} B) was not checked", route, cfg.iw10_budget_bytes),
        });
    } else if transfer_bytes > cfg.iw10_budget_bytes {
        findings.push(AuditFinding {
            severity: "warn".to_string(),
            rule: "perf-iw10".to_string(),
            message: format!(
                "{}: compressed HTML {} B exceeds IW10 single-roundtrip budget ({} B)",
                route, transfer_bytes, cfg.iw10_budget_bytes
            ),
        });
    }

    findings
}

#[test]
fn test_security_srcset_xslt_in_xml_xsl_attr_and_textarea_after_svg() {
    let cfg = SiteConfig::defaults();
    assert!(safe_srcset("https://res.cloudinary.com/demo/image/upload/c_fill,g_auto:face,w_400/s.jpg 400w, https://res.cloudinary.com/demo/image/upload/c_fill,g_auto:face,w_800/s.jpg 800w", true));
    assert!(safe_srcset("data:image/svg+xml,<svg/> 1x", true));
    assert!(!safe_srcset("https://a.example/x.jpg 1x, javascript:alert(1) 2x", true));
    assert!(!safe_srcset("data:text/html,<script>alert(1)</script> 1x", true));

    let xsl_in_xml = "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:element name=\"script\">alert(1)</xsl:element></xsl:stylesheet>";
    assert!(audit_xml_asset("/sheet.xml", xsl_in_xml, &cfg).iter().any(|f| f.severity == "error"));

    let xsl_bad_href = "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><a><xsl:attribute name=\"href\">javascript:alert(1)</xsl:attribute></a></xsl:template></xsl:stylesheet>";
    assert!(audit_xsl_asset("/a.xsl", xsl_bad_href, &cfg).iter().any(|f| f.severity == "error"));
    let xsl_bad_xlink = "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><a><xsl:attribute name=\"xlink:href\">data:text/html,&lt;script&gt;1&lt;/script&gt;</xsl:attribute></a></xsl:template></xsl:stylesheet>";
    assert!(audit_xsl_asset("/b.xsl", xsl_bad_xlink, &cfg).iter().any(|f| f.severity == "error"));
    let css_feed = "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/css\" href=\"/feed.css\"?><rss version=\"2.0\"><channel><title>Feed</title></channel></rss>";
    assert!(!audit_xml_asset("/feed.xml", css_feed, &cfg).iter().any(|f| f.severity == "error"));
    let xsl_any = "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><h1>Hi</h1></xsl:template></xsl:stylesheet>";
    assert!(audit_xsl_asset("/any.xsl", xsl_any, &cfg).iter().any(|f| f.severity == "error"));

    let svg_then_ta = "<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main><svg><path d=\"M0 0\"/></svg><textarea>Write <!-- comment or <a title=\"x\"> here</textarea></main></body></html>";
    let f = audit_html("/page", svg_then_ta, svg_then_ta.len(), &cfg);
    assert!(!f.iter().any(|x| x.rule == "unclear-markup"), "unexpected unclear-markup: {:?}", f);
}
