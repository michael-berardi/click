// Click security engine: compile-time XSS elimination, zero-JS CSP on every response,
// HTML/SVG tag-tokenizer static auditor (entity-decoded URLs, every on* handler, srcdoc, strict JSON-LD),
// URL/path guards, fail-closed CSRF verification, and strict HTTP headers.

use crate::config::SiteConfig;

/// Escape text for safe interpolation in HTML body and quoted attribute contexts.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape JSON-LD in O(N) time so it can never break out of <script type="application/ld+json">.
pub fn escape_json_ld(raw_json: &str) -> String {
    let mut out = String::with_capacity(raw_json.len() + 16);
    for ch in raw_json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

/// Decode HTML character references (named, semicolon-optional & zero-padded decimal/hex) before validating URL schemes.
pub fn decode_html_entities(input: &str) -> String {
    let bytes = input.as_bytes();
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
    out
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
    match ent.to_ascii_lowercase().as_str() {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "colon" => Some(':'),
        "tab" => Some('\t'),
        "newline" => Some('\n'),
        "nbsp" => Some('\u{00a0}'),
        "eacute" => Some('é'),
        "egrave" => Some('è'),
        "ecirc" => Some('ê'),
        "aacute" => Some('á'),
        "agrave" => Some('à'),
        "acirc" => Some('â'),
        "auml" => Some('ä'),
        "iacute" => Some('í'),
        "oacute" => Some('ó'),
        "ouml" => Some('ö'),
        "uacute" => Some('ú'),
        "uuml" => Some('ü'),
        "ntilde" => Some('ñ'),
        "ccedil" => Some('ç'),
        "mdash" => Some('—'),
        "ndash" => Some('–'),
        "rsquo" => Some('’'),
        "lsquo" => Some('‘'),
        "rdquo" => Some('”'),
        "ldquo" => Some('“'),
        "copy" => Some('©'),
        "reg" => Some('®'),
        "trade" => Some('™'),
        "middot" => Some('·'),
        "hellip" => Some('…'),
        "bull" => Some('•'),
        "rarr" => Some('→'),
        "larr" => Some('←'),
        "times" => Some('×'),
        "laquo" => Some('«'),
        "raquo" => Some('»'),
        _ => None,
    }
}

/// Validate that a URL for href/src/action/xlink:href cannot execute scripts.
pub fn is_safe_url(raw: &str) -> bool {
    let decoded = decode_html_entities(raw);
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
        return cleaned.starts_with("data:image/png;")
            || cleaned.starts_with("data:image/webp;")
            || cleaned.starts_with("data:image/avif;")
            || cleaned.starts_with("data:image/jpeg;")
            || cleaned.starts_with("data:image/gif;");
    }
    if let Some(colon_pos) = cleaned.find(':') {
        let before = &cleaned[..colon_pos];
        if !before.contains('/') && !before.contains('?') && !before.contains('#') {
            return before == "https" || before == "http" || before == "mailto" || before == "tel";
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
    if decoded.contains('\0') || decoded.contains('\\') {
        return None;
    }
    let mut clean_parts: Vec<String> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return None;
        }
        clean_parts.push(seg.to_string());
    }
    if clean_parts.is_empty() {
        Some("/".to_string())
    } else {
        let mut out = String::new();
        for p in &clean_parts {
            out.push('/');
            out.push_str(p.as_str());
        }
        if decoded.ends_with('/') {
            out.push('/');
        }
        Some(out)
    }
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

pub fn build_csp_ex(cfg: &SiteConfig, https_mode: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push("default-src 'none'".to_string());
    if cfg.allow_unsafe_scripts {
        parts.push("script-src 'self'".to_string());
    }
    let style_src = if cfg.csp_extra_style.is_empty() {
        "style-src 'self' 'unsafe-inline'".to_string()
    } else {
        format!("style-src 'self' 'unsafe-inline' {}", cfg.csp_extra_style)
    };
    parts.push(style_src);
    let img_src = if cfg.csp_extra_img.is_empty() {
        "img-src 'self' data:".to_string()
    } else {
        format!("img-src 'self' data: {}", cfg.csp_extra_img)
    };
    parts.push(img_src);
    let font_src = if cfg.csp_extra_font.is_empty() {
        "font-src 'self'".to_string()
    } else {
        format!("font-src 'self' {}", cfg.csp_extra_font)
    };
    parts.push(font_src);
    let connect_src = if cfg.csp_extra_connect.is_empty() {
        "connect-src 'self'".to_string()
    } else {
        format!("connect-src 'self' {}", cfg.csp_extra_connect)
    };
    parts.push(connect_src);
    if !cfg.csp_extra_media.is_empty() {
        parts.push(format!("media-src {}", cfg.csp_extra_media));
    }
    let mut fa_tokens: Vec<String> = vec!["'self'".to_string()];
    if !cfg.csp_extra_form_action.is_empty() {
        for tok in cfg.csp_extra_form_action.split_whitespace() {
            if !tok.is_empty() && !fa_tokens.iter().any(|x| x == tok) {
                fa_tokens.push(tok.to_string());
            }
        }
    }
    for act in cfg.forms.values() {
        let a = act.trim();
        if let Some(scheme_end) = a.find("://") {
            let rest = &a[scheme_end + 3..];
            let host_end = rest.find('/').unwrap_or(rest.len());
            let orig = &a[..scheme_end + 3 + host_end];
            if (orig.starts_with("https://") || orig.starts_with("http://")) && !fa_tokens.iter().any(|x| x == orig) {
                fa_tokens.push(orig.to_string());
            }
        }
    }
    parts.push(format!("form-action {}", fa_tokens.join(" ")));
    parts.push("base-uri 'none'".to_string());
    parts.push("frame-ancestors 'none'".to_string());
    parts.push("object-src 'none'".to_string());
    parts.push("manifest-src 'self'".to_string());
    if https_mode {
        parts.push("upgrade-insecure-requests".to_string());
    }
    parts.join("; ")
}

fn hsts_header_value(cfg: &SiteConfig) -> &'static str {
    if cfg.hsts_preload {
        "max-age=63072000; includeSubDomains; preload"
    } else {
        "max-age=31536000"
    }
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
    h.push_str("Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\r\n");
    h.push_str("Cross-Origin-Opener-Policy: same-origin\r\n");
    h.push_str("Cross-Origin-Resource-Policy: same-origin\r\n");
    h.push_str("X-DNS-Prefetch-Control: off\r\n");
    h
}

/// Generate Cloudflare Pages / Workers `_headers` (immutable caching strictly for content-hashed `/_click/*`).
pub fn build_cloudflare_headers(cfg: &SiteConfig) -> String {
    let mut out = String::new();
    out.push_str("# Generated by Click framework (Zero-JS strict security policy)\n");
    out.push_str("/*\n");
    out.push_str(&format!("  Content-Security-Policy: {}\n", build_csp(cfg)));
    if cfg.hsts {
        out.push_str(&format!("  Strict-Transport-Security: {}\n", hsts_header_value(cfg)));
    }
    out.push_str("  X-Content-Type-Options: nosniff\n");
    out.push_str("  X-Frame-Options: DENY\n");
    out.push_str("  Referrer-Policy: strict-origin-when-cross-origin\n");
    out.push_str("  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\n");
    out.push_str("  Cross-Origin-Opener-Policy: same-origin\n");
    out.push_str("  Cross-Origin-Resource-Policy: same-origin\n");
    out.push_str("  X-DNS-Prefetch-Control: off\n");
    out.push_str("  Cache-Control: public, max-age=0, must-revalidate\n\n");
    out.push_str("/_click/*\n");
    out.push_str("  Cache-Control: public, max-age=31536000, immutable\n\n");
    out.push_str("/_astro/fonts/*\n");
    out.push_str("  Cache-Control: public, max-age=31536000, immutable\n");
    out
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
    pub severity: String, // "error" or "warn"
    pub rule: String,
    pub message: String,
}

fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0c
}

/// Parse tag attributes starting at `i` (after tag name), returning new index after `>`.
/// Quotes only delimit attribute values immediately following `=`, matching HTML5 attribute value state.
fn parse_tag_attrs(doc: &str, bytes: &[u8], start: usize) -> (usize, Vec<(String, String)>) {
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
            }
        }
        if !attr_name.is_empty() {
            attrs.push((attr_name, attr_val));
        }
    }
    (i, attrs)
}

/// Tokenize HTML5 or XML(SVG) opening tags into (lowercase local tag name, Vec<(lowercase attr name, raw attr value)>).
fn tokenize_open_tags(doc: &str, is_xml: bool) -> Vec<(String, Vec<(String, String)>)> {
    let bytes = doc.as_bytes();
    let n = bytes.len();
    let mut tags: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut i: usize = 0;
    let mut foreign_depth: usize = 0;

    while i < n {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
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
            if i < n && bytes[i].is_ascii_alphabetic() {
                let end_start = i;
                while i < n && !is_ascii_ws(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
                    i += 1;
                }
                let end_name = doc[end_start..i].to_ascii_lowercase();
                if !is_xml && (end_name == "svg" || end_name == "math") && foreign_depth > 0 {
                    foreign_depth -= 1;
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
        if i + 1 >= n || !bytes[i + 1].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        i += 1;
        let name_start = i;
        while i < n && !is_ascii_ws(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
            i += 1;
        }
        let full_name = doc[name_start..i].to_ascii_lowercase();
        let tag_name = if is_xml || foreign_depth > 0 {
            match full_name.rsplit_once(':') {
                Some((_, local)) => local.to_string(),
                None => full_name,
            }
        } else {
            full_name
        };

        // Detect self-closing `/>` before scanning attrs
        let (next_i, attrs) = parse_tag_attrs(doc, bytes, i);
        let self_closing = next_i >= 2 && bytes[next_i - 2] == b'/';
        i = next_i;

        if !is_xml && !self_closing && (tag_name == "svg" || tag_name == "math") {
            foreign_depth += 1;
        }

        // In HTML mode (outside SVG/MathML foreign content!), skip raw-text / RCDATA bodies
        let raw_close = if is_xml || foreign_depth > 0 {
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
        } else {
            None
        };
        tags.push((tag_name, attrs));
        if let Some(close_tok) = raw_close {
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
    tags
}

/// Fail-closed raw byte scan: catches ANY `<script` or `<prefix:script` anywhere in HTML/SVG
/// regardless of HTML5/XML parser differentials (comments, CDATA, foreignObject, noscript, RCDATA, etc.).
/// In HTML, only an exact attribute-clean `<script type="application/ld+json">` (no src/href/on*, no `<` in body) is permitted.
fn fail_closed_script_scan(route: &str, markup: &str, is_xml: bool) -> Vec<AuditFinding> {
    let mut findings: Vec<AuditFinding> = Vec::new();
    if is_xml {
        let lower = markup.to_ascii_lowercase();
        if lower.contains("<!doctype") || lower.contains("<!entity") || lower.contains("<!attlist") {
            findings.push(AuditFinding {
                severity: "error".to_string(),
                rule: "zero-js".to_string(),
                message: format!("{}: XML DTD declarations (DOCTYPE/ENTITY/ATTLIST) forbidden in SVG/XML assets", route),
            });
        }
    }
    let bytes = markup.as_bytes();
    let n = bytes.len();
    let mut i: usize = 0;

    while i < n {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        // Skip optional XML namespace prefix (any valid XML name chars up to ':')
        let mut name_start = j;
        while j < n && !is_ascii_ws(bytes[j]) && bytes[j] != b'>' && bytes[j] != b'/' && bytes[j] != b'<' {
            if bytes[j] == b':' {
                name_start = j + 1;
            }
            j += 1;
        }
        let local = markup[name_start..j].to_ascii_lowercase();
        if local == "script" {
            // In XML/SVG, NEVER allow any script tag at all.
            let mut allowed_json_ld = false;
            if !is_xml && name_start == i + 1 {
                let (tag_end, attrs) = parse_tag_attrs(markup, bytes, j);
                let mut has_json_ld = false;
                let mut clean_attrs = true;
                for (k, v) in &attrs {
                    if k == "type" && v.trim().eq_ignore_ascii_case("application/ld+json") {
                        has_json_ld = true;
                    } else if k == "id" {
                        // benign id attribute
                    } else {
                        clean_attrs = false;
                    }
                }
                let open_tag_safe = !markup[i + 1..tag_end].contains('<');
                if has_json_ld && clean_attrs && open_tag_safe {
                    // Verify closing </script> exists and body contains no raw '<'
                    let rest_lower = markup[tag_end..].to_ascii_lowercase();
                    if let Some(close_rel) = rest_lower.find("</script>") {
                        let body = &markup[tag_end..tag_end + close_rel];
                        if !body.contains('<') {
                            allowed_json_ld = true;
                            i = tag_end + close_rel + 9;
                            continue;
                        }
                    }
                }
            }
            if !allowed_json_ld {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "zero-js".to_string(),
                    message: format!("{}: executable <script> sequence forbidden in Zero-JS mode", route),
                });
            }
        }
        i += 1;
    }
    findings
}

/// Audit a public SVG (XML mode) or HTML asset strictly for scripts, event handlers, srcdoc, and unsafe URLs.
pub fn audit_markup_asset(route: &str, markup: &str, cfg: &SiteConfig) -> Vec<AuditFinding> {
    let is_xml = route.to_ascii_lowercase().ends_with(".svg") || route.to_ascii_lowercase().ends_with(".xml");
    let mut findings: Vec<AuditFinding> = Vec::new();
    if !cfg.allow_unsafe_scripts {
        findings.append(&mut fail_closed_script_scan(route, markup, is_xml));
    }
    let tags = tokenize_open_tags(markup, is_xml);
    for (tag, attrs) in &tags {
        if tag == "script" && !cfg.allow_unsafe_scripts {
            let mut is_json_ld = false;
            let mut has_src = false;
            for (k, v) in attrs {
                if !is_xml && k == "type" && v.trim().eq_ignore_ascii_case("application/ld+json") {
                    is_json_ld = true;
                }
                if k == "src" || k == "href" || k == "xlink:href" {
                    has_src = true;
                }
            }
            if (!is_json_ld || has_src) && !findings.iter().any(|f| f.rule == "zero-js") {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "zero-js".to_string(),
                    message: format!("{}: executable <script> tag forbidden in Zero-JS mode", route),
                });
            }
        }
        for (k, v) in attrs {
            if k.starts_with("on") && k.len() > 2 {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "no-inline-handlers".to_string(),
                    message: format!("{}: inline event handler '{}' forbidden on <{}>", route, k, tag),
                });
            }
            if k == "srcdoc" {
                findings.push(AuditFinding {
                    severity: "error".to_string(),
                    rule: "no-srcdoc".to_string(),
                    message: format!("{}: srcdoc attribute forbidden on <{}>", route, tag),
                });
            }
            if k == "href" || k == "src" || k == "action" || k == "formaction" || k == "xlink:href" || k == "poster" || k == "data" {
                if !is_safe_url(v.as_str()) {
                    findings.push(AuditFinding {
                        severity: "error".to_string(),
                        rule: "safe-urls".to_string(),
                        message: format!("{}: unsafe URL in {} on <{}>", route, k, tag),
                    });
                }
            }
            if matches!(tag.as_str(), "animate" | "set" | "animatemotion" | "animatetransform" | "mpath") {
                if k == "attributename" {
                    let target = decode_html_entities(v.as_str()).trim().to_ascii_lowercase();
                    if target == "href" || target == "xlink:href" || target == "src" || target == "action" || target == "formaction" || target.starts_with("on") {
                        findings.push(AuditFinding {
                            severity: "error".to_string(),
                            rule: "zero-js".to_string(),
                            message: format!("{}: SMIL <{}> targeting '{}' forbidden", route, tag, target),
                        });
                    }
                }
                if k == "to" || k == "from" || k == "by" || k == "values" {
                    for part in v.split(';') {
                        let p = part.trim();
                        if !p.is_empty() && !is_safe_url(p) {
                            findings.push(AuditFinding {
                                severity: "error".to_string(),
                                rule: "safe-urls".to_string(),
                                message: format!("{}: unsafe URL in SMIL {} on <{}>", route, k, tag),
                            });
                        }
                    }
                }
            }
        }
        if tag == "meta" {
            let mut is_refresh = false;
            let mut content_vals: Vec<String> = Vec::new();
            for (k, v) in attrs {
                if k == "http-equiv" && decode_html_entities(v.as_str()).trim().eq_ignore_ascii_case("refresh") {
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
pub fn audit_html(route: &str, html: &str, brotli_bytes: usize, cfg: &SiteConfig) -> Vec<AuditFinding> {
    let mut findings = audit_markup_asset(route, html, cfg);
    if html.contains("cf-error-details") || html.contains("cf-footer-ip") || html.contains("Sorry, you have been blocked") {
        findings.push(AuditFinding {
            severity: "error".to_string(),
            rule: "waf-block-leak".to_string(),
            message: format!("{}: contains captured WAF block/error page markup", route),
        });
    }
    let tags = tokenize_open_tags(html, false);

    let mut has_html_lang = false;
    let mut has_main = false;
    let mut has_title = false;
    let mut has_meta_desc = false;

    for (tag, attrs) in &tags {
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
    if brotli_bytes > 0 && brotli_bytes > cfg.iw10_budget_bytes {
        findings.push(AuditFinding {
            severity: "warn".to_string(),
            rule: "perf-iw10".to_string(),
            message: format!(
                "{}: compressed HTML {} B exceeds IW10 single-roundtrip budget ({} B)",
                route, brotli_bytes, cfg.iw10_budget_bytes
            ),
        });
    }

    findings
}
