// Project configuration parser for click.toml with strict cross-platform safety validation.

use std::collections::{HashMap, HashSet};
use crate::security;

/// One module of the `[wasm]` table, compiled from Clack to WebAssembly by `click build`.
#[derive(Clone, Debug, PartialEq)]
pub struct WasmModule {
    pub name: String,
    pub src: String,
    /// "full" or "numeric".
    pub mode: String,
    /// Also write the loader as `/_click/<name>.mjs`, for scripts that import it by name.
    pub alias: bool,
}

#[derive(Clone)]
pub struct SiteConfig {
    pub name: String,
    pub site_url: String,
    pub site_url_explicit: bool,
    pub base_path: String,
    pub src_dir: String,
    pub public_dir: String,
    pub out_dir: String,
    pub deploy_target: String,
    pub default_lang: String,
    pub trailing_slash: String,
    pub allow_unsafe_scripts: bool,
    pub turnstile: bool,
    /// Opt-in browser WebAssembly: same-origin module scripts plus 'wasm-unsafe-eval'.
    pub wasm: bool,
    /// Exact local loader paths. An empty list limits WASM loaders to /_click/.
    pub wasm_scripts: Vec<String>,
    /// Allow embedded checkouts to use the Payment Request API and keep their wallet popups connected.
    pub allow_payment: bool,
    /// Report Google Analytics or Tag Manager anywhere in the output (`--strict` fails).
    pub forbid_ga: bool,
    pub inline_css: bool,
    pub purge_css: bool,
    pub preload_fonts: bool,
    /// Explicit `preload_fonts = ["/fonts/a.woff2"]` list; empty means pick the face automatically.
    pub preload_font_list: Vec<String>,
    pub minify: bool,
    pub precompress: bool,
    pub iw10_budget_bytes: usize,
    /// Largest uncompressed JavaScript of one page; None means no limit.
    pub js_budget_bytes: Option<usize>,
    pub wasm_modules: Vec<WasmModule>,
    /// Scripts that Click itself wrote in this build, as page URLs. Only the build and the server set it.
    pub generated_scripts: Vec<String>,
    /// The output loads one of Click's own scripts, so the policy needs `'self'`.
    pub own_scripts: bool,
    pub csp_extra_img: String,
    pub csp_extra_font: String,
    pub csp_extra_style: String,
    pub csp_extra_connect: String,
    pub csp_extra_media: String,
    pub csp_extra_frame: String,
    pub csp_extra_script: String,
    pub csp_extra_form_action: String,
    pub forms: HashMap<String, String>,
    pub hsts: bool,
    pub hsts_preload: bool,
    pub generate_sitemap: bool,
    pub generate_robots: bool,
    pub generate_rss: bool,
    pub generate_cf_headers: bool,
}

impl SiteConfig {
    pub fn defaults() -> SiteConfig {
        SiteConfig {
            name: "click-site".to_string(),
            site_url: "http://127.0.0.1:4321".to_string(),
            site_url_explicit: false,
            base_path: String::new(),
            src_dir: "src".to_string(),
            public_dir: "public".to_string(),
            out_dir: "dist".to_string(),
            deploy_target: "all".to_string(),
            default_lang: "en".to_string(),
            trailing_slash: "always".to_string(),
            allow_unsafe_scripts: false,
            turnstile: false,
            wasm: false,
            wasm_scripts: Vec::new(),
            allow_payment: false,
            forbid_ga: false,
            inline_css: true,
            purge_css: true,
            preload_fonts: true,
            preload_font_list: Vec::new(),
            minify: true,
            precompress: true,
            iw10_budget_bytes: 14600,
            js_budget_bytes: None,
            wasm_modules: Vec::new(),
            generated_scripts: Vec::new(),
            own_scripts: false,
            csp_extra_img: String::new(),
            csp_extra_font: String::new(),
            csp_extra_style: String::new(),
            csp_extra_connect: String::new(),
            csp_extra_media: String::new(),
            csp_extra_frame: String::new(),
            csp_extra_script: String::new(),
            csp_extra_form_action: String::new(),
            forms: HashMap::new(),
            hsts: true,
            hsts_preload: false,
            generate_sitemap: true,
            generate_robots: true,
            generate_rss: false,
            generate_cf_headers: true,
        }
    }
}

/// Strip a leading UTF-8 BOM if present.
pub fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

/// Check whether a single path segment is portable and safe on macOS, Linux, AND Windows.
pub fn is_safe_path_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return false;
    }
    for ch in seg.chars() {
        let code = ch as u32;
        if code < 0x20 || ch == '\x7f' {
            return false;
        }
        if matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return false;
        }
    }
    // Reject Windows reserved device names (with or without extensions, e.g. NUL, con.txt, COM1.html)
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
        | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
        | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    ) {
        return false;
    }
    true
}

/// Extract a canonical serialized origin (`scheme://host[:port]`) from an HTTP(S) URL,
/// handling query-without-path (`https://api.example.com?a=1`) and fragments cleanly.
pub fn extract_origin(raw: &str) -> Option<String> {
    let t = raw.trim();
    let (scheme, rest) = if let Some(r) = t.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = t.strip_prefix("http://") {
        ("http", r)
    } else {
        return None;
    };
    let end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
    let auth = &rest[..end];
    if auth.is_empty() || auth.contains('@') || auth.bytes().any(|b| b <= 0x20 || b == b'\\') {
        return None;
    }
    Some(format!("{}://{}", scheme, auth))
}

fn unquote(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.starts_with('"') {
        if t.len() < 2 || !t.ends_with('"') {
            return Err(format!("unterminated double-quoted string '{}'", t));
        }
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => { out.push('\\'); out.push(other); }
                    None => return Err("trailing escape in double-quoted string".to_string()),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if t.starts_with('\'') {
        if t.len() < 2 || !t.ends_with('\'') {
            return Err(format!("unterminated single-quoted string '{}'", t));
        }
        Ok(t[1..t.len() - 1].to_string())
    } else {
        Ok(t.to_string())
    }
}

fn strip_inline_comment(s: &str) -> String {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    let mut out = String::new();
    for ch in s.chars() {
        if in_dq {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_dq = false;
            }
        } else if in_sq {
            out.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
        } else if ch == '"' {
            in_dq = true;
            out.push(ch);
        } else if ch == '\'' {
            in_sq = true;
            out.push(ch);
        } else if ch == '#' {
            break;
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

pub fn validate_csp_token(label: &str, val: &str) -> Result<(), String> {
    if val.bytes().any(|b| !(0x20..0x7f).contains(&b) || matches!(b, b';' | b',' | b'"' | b'[' | b']')) {
        return Err(format!("click.toml: {} must be one string of space-separated sources without ';', ',', quotes, brackets or control characters", label));
    }
    Ok(())
}

fn is_valid_subdomain_wildcard(low: &str) -> bool {
    let Some(rest) = low.strip_prefix("https://*.").or_else(|| low.strip_prefix("http://*.")) else {
        return false;
    };
    if rest.contains('*') { return false; }
    let end = rest.find('/').unwrap_or(rest.len());
    let auth = &rest[..end];
    let (host, port_opt) = match auth.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    if let Some(port) = port_opt {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
            return false;
        }
    }
    if !host.contains('.') || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn is_valid_site_url(url: &str) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\')) {
        return false;
    }
    let Some(origin) = extract_origin(url) else { return false; };
    let Some((_, auth)) = origin.split_once("://") else { return false; };
    let mut host = auth;
    if !auth.ends_with(']') {
        if let Some((h, port)) = auth.rsplit_once(':') {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                return false;
            }
            host = h;
        }
    }
    if host.is_empty() { return false; }
    if host.starts_with('[') {
        return host.ends_with(']') && host[1..host.len() - 1].parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.contains(':') || host.contains('[') || host.contains(']') {
        return false;
    }
    host.chars().all(|c| {
        if c.is_ascii() {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')
        } else {
            !c.is_control() && !c.is_whitespace()
        }
    })
}

/// Reject bare wildcards, bare schemes (`https:`, `http:`, `data:`, etc.), and unsafe schemes in
/// `csp_extra_form_action`, while allowing explicit subdomain wildcards like `https://*.stripe.com`.
pub fn validate_form_action_sources(val: &str) -> Result<(), String> {
    for token in val.split_whitespace() {
        let low = token.to_ascii_lowercase();
        if low.ends_with(':') {
            return Err(format!("click.toml: security.csp_extra_form_action token '{}' must not be a bare scheme", token));
        }
        if low.contains('*') {
            if !is_valid_subdomain_wildcard(&low) {
                return Err(format!("click.toml: security.csp_extra_form_action token '{}' must not be a bare or broad wildcard (use e.g. https://*.example.com)", token));
            }
            continue;
        }
        if matches!(low.as_str(), "'unsafe-inline'" | "'unsafe-eval'" | "'unsafe-hashes'" | "unsafe-inline" | "unsafe-eval") {
            return Err(format!("click.toml: security.csp_extra_form_action token '{}' is not allowed", token));
        }
        if low.contains(':') && !low.starts_with("https://") && !low.starts_with("http://") {
            return Err(format!("click.toml: security.csp_extra_form_action token '{}' must use https:// or http://", token));
        }
    }
    Ok(())
}

/// Check `csp_extra_script` token by token, so a token that cannot be honoured fails the build
/// instead of vanishing from the policy.
fn validate_script_sources(cfg: &SiteConfig) -> Result<(), String> {
    for token in cfg.csp_extra_script.split_whitespace() {
        let low = token.to_ascii_lowercase();
        let reason = match low.as_str() {
            "'unsafe-inline'" | "'unsafe-eval'" | "unsafe-inline" | "unsafe-eval" => "is never allowed",
            "'self'" | "'wasm-unsafe-eval'" => {
                if cfg.wasm || cfg.allow_unsafe_scripts { continue; }
                "needs security.wasm = true"
            }
            _ if low.contains('*') => "is never allowed: wildcards cannot grant script execution",
            _ if security::script_origin(token).is_some() => continue,
            _ => "is not a bare origin such as https://js.example.com (paths, hashes, nonces, and other keywords are not supported)",
        };
        return Err(format!("click.toml: security.csp_extra_script token {} {}", token, reason));
    }
    Ok(())
}

/// Parse a single-line list of local asset paths. Neither kind accepts commas in a path.
fn parse_asset_list(key: &str, raw: &str) -> Result<Vec<String>, String> {
    let Some(inner) = raw.trim().strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
        return Err(format!("{} expects a single-line list of local paths, got '{}'", key, raw));
    };
    let mut paths: Vec<String> = Vec::new();
    let items: Vec<&str> = inner.split(',').collect();
    for (i, item) in items.iter().enumerate() {
        if item.trim().is_empty() && i + 1 == items.len() { break; }
        let path = unquote(item).map_err(|e| format!("{}: {}", key, e))?;
        if key == "security.wasm_scripts" {
            if !security::is_local_script_path(&path) || !(item.trim().starts_with('"') || item.trim().starts_with('\'')) {
                return Err(format!("{} entry '{}' must be a quoted local .js or .mjs path such as /app/client.mjs", key, path));
            }
        } else if !is_preloadable_font(&path) {
            return Err(format!("{} entry '{}' must be a local .woff2 path such as /fonts/body.woff2", key, path));
        }
        if !paths.contains(&path) { paths.push(path); }
    }
    Ok(paths)
}

/// Local `.woff2` path that is safe to place in a preload link as written.
pub fn is_preloadable_font(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && !path.contains("..")
        && path.to_ascii_lowercase().ends_with(".woff2")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
}

pub fn validate_rel_dir(label: &str, dir: &str) -> Result<(), String> {
    let d = dir.trim();
    if d.is_empty() || d == "." || d == ".." || d.starts_with('/') || d.contains('\\') || d.contains('\0') || d.contains(':') {
        return Err(format!("click.toml: {} '{}' must be a safe relative subdirectory", label, dir));
    }
    for seg in d.split('/') {
        if !is_safe_path_segment(seg) {
            return Err(format!("click.toml: {} '{}' contains unsafe or non-portable path segment '{}'", label, dir, seg));
        }
    }
    Ok(())
}

/// `calc = "src/client/calc.cl"` or `calc = { src = "src/client/calc.cl", mode = "numeric", alias = false }`.
fn parse_wasm_module(name: &str, raw: &str) -> Result<WasmModule, String> {
    let safe = name.len() <= 64 && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !safe { return Err(format!("[wasm] module name '{}' must be lowercase letters, digits, '-' or '_' and start with a letter", name)); }
    if name == "style" || name.starts_with("click-") { return Err(format!("[wasm] module name '{}' is reserved for Click's own files", name)); }
    let mut m = WasmModule { name: name.to_string(), src: String::new(), mode: "full".to_string(), alias: true };
    let raw = raw.trim();
    if let Some(inner) = raw.strip_prefix('{') {
        let Some(inner) = inner.strip_suffix('}') else { return Err(format!("[wasm] {}: the table must close with '}}' on the same line", name)); };
        let mut seen: Vec<String> = Vec::new();
        for part in inner.split(',') {
            if part.trim().is_empty() { continue; }
            let Some((k, v)) = part.split_once('=') else { return Err(format!("[wasm] {}: '{}' is no key = value", name, part.trim())); };
            let (k, v) = (k.trim().to_string(), unquote(v)?);
            if seen.contains(&k) { return Err(format!("[wasm] {}: '{}' is there twice", name, k)); }
            match k.as_str() {
                "src" => m.src = v,
                "mode" if v == "full" || v == "numeric" => m.mode = v,
                "mode" => return Err(format!("[wasm] {}: mode must be \"full\" or \"numeric\", got '{}'", name, v)),
                "alias" if v == "true" || v == "false" => m.alias = v == "true",
                "alias" => return Err(format!("[wasm] {}: alias expects true or false, got '{}'", name, v)),
                _ => return Err(format!("[wasm] {}: unknown key '{}' (src, mode, alias)", name, k)),
            }
            seen.push(k);
        }
    } else {
        m.src = unquote(raw)?;
    }
    if m.src.is_empty() { return Err(format!("[wasm] {}: src is missing", name)); }
    validate_rel_dir(&format!("wasm.{}", name), &m.src).map_err(|e| e.trim_start_matches("click.toml: ").to_string())?;
    if !m.src.ends_with(".cl") && !m.src.ends_with(".clack") { return Err(format!("[wasm] {}: '{}' must be a .cl or .clack file", name, m.src)); }
    Ok(m)
}

pub fn load_config_checked(project_dir: &str) -> Result<SiteConfig, String> {
    let mut cfg = SiteConfig::defaults();
    let path = format!("{}/click.toml", project_dir);
    let raw_text = match std::fs::read_to_string(path.as_str()) {
        Ok(t) => t,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(cfg);
            }
            return Err(format!("click.toml: cannot read {}: {}", path, e));
        }
    };
    let text = strip_bom(raw_text.as_str());
    let mut section = String::new();
    let mut zero_js = false;
    let mut seen_keys: HashSet<String> = HashSet::new();
    for (ln, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("click.toml:{}: invalid syntax '{}'", ln + 1, line));
        };
        let key = k.trim();
        let val_str = strip_inline_comment(v);
        let val = unquote(val_str.as_str()).map_err(|e| format!("click.toml:{}: {}", ln + 1, e))?;
        let full_key = if section.is_empty() {
            key.to_string()
        } else {
            format!("{}.{}", section, key)
        };
        let canon_key = match full_key.as_str() {
            "name" => "site.name".to_string(),
            "site_url" | "url" => "site.url".to_string(),
            "default_lang" => "site.lang".to_string(),
            "base_path" => "site.base_path".to_string(),
            "src_dir" => "build.src_dir".to_string(),
            "public_dir" => "build.public_dir".to_string(),
            "out_dir" => "build.out_dir".to_string(),
            "deploy_target" => "build.deploy_target".to_string(),
            "inline_css" => "build.inline_css".to_string(),
            "purge_css" => "build.purge_css".to_string(),
            "preload_fonts" => "build.preload_fonts".to_string(),
            "minify" => "build.minify".to_string(),
            "precompress" => "build.precompress".to_string(),
            "trailing_slash" => "build.trailing_slash".to_string(),
            other => other.to_string(),
        };
        if !seen_keys.insert(canon_key.clone()) {
            return Err(format!("click.toml:{}: duplicate config key '{}'", ln + 1, full_key));
        }
        let parse_bool = |s: &str| -> Result<bool, String> {
            if s == "true" { Ok(true) }
            else if s == "false" { Ok(false) }
            else { Err(format!("click.toml:{}: '{}' expects true or false, got '{}'", ln + 1, full_key, s)) }
        };
        match full_key.as_str() {
            "site.name" | "name" => cfg.name = val,
            "site.url" | "site_url" | "url" => {
                let cleaned = val.trim_end_matches('/').to_string();
                if cleaned.is_empty() {
                    cfg.site_url.clear();
                    cfg.site_url_explicit = false;
                } else {
                    if !is_valid_site_url(&cleaned) {
                        return Err(format!("click.toml:{}: site_url must be a valid http:// or https:// address", ln + 1));
                    }
                    cfg.site_url = cleaned;
                    cfg.site_url_explicit = true;
                }
            }
            "site.lang" | "default_lang" => cfg.default_lang = val,
            "site.base_path" | "base_path" => {
                let bp = val.trim().trim_end_matches('/').to_string();
                if !bp.is_empty() && !bp.starts_with('/') {
                    return Err(format!("click.toml:{}: base_path '{}' must start with '/'", ln + 1, val));
                }
                if bp.contains("..") || bp.contains("//")
                    || !bp.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
                    || bp.split('/').filter(|seg| !seg.is_empty()).any(|seg| !is_safe_path_segment(seg))
                {
                    return Err(format!("click.toml:{}: invalid base_path '{}'", ln + 1, val));
                }
                cfg.base_path = bp;
            }
            "build.src_dir" | "src_dir" => cfg.src_dir = val,
            "build.public_dir" | "public_dir" => cfg.public_dir = val,
            "build.out_dir" | "out_dir" => cfg.out_dir = val,
            "build.deploy_target" | "deploy_target" => {
                let dt = val.to_ascii_lowercase();
                if !matches!(dt.as_str(), "all" | "cloudflare" | "aws" | "local") {
                    return Err(format!("click.toml:{}: deploy_target must be 'all', 'cloudflare', 'aws', or 'local'", ln + 1));
                }
                cfg.deploy_target = dt;
            }
            "build.inline_css" | "inline_css" => cfg.inline_css = parse_bool(val.as_str())?,
            "build.purge_css" | "purge_css" => cfg.purge_css = parse_bool(val.as_str())?,
            "build.preload_fonts" | "preload_fonts" => {
                if val == "true" || val == "false" {
                    cfg.preload_fonts = val == "true";
                } else {
                    cfg.preload_font_list = parse_asset_list("preload_fonts", val.as_str()).map_err(|e| format!("click.toml:{}: {}", ln + 1, e))?;
                    cfg.preload_fonts = !cfg.preload_font_list.is_empty();
                }
            }
            "build.minify" | "minify" => cfg.minify = parse_bool(val.as_str())?,
            "build.precompress" | "precompress" => cfg.precompress = parse_bool(val.as_str())?,
            "build.iw10_budget_bytes" => {
                cfg.iw10_budget_bytes = val.parse::<usize>()
                    .map_err(|_| format!("click.toml:{}: invalid integer for iw10_budget_bytes", ln + 1))?;
            }
            "build.js_budget_bytes" => {
                cfg.js_budget_bytes = Some(val.parse::<usize>()
                    .map_err(|_| format!("click.toml:{}: invalid integer for js_budget_bytes", ln + 1))?);
            }
            _ if section == "wasm" => {
                let name = unquote(key).map_err(|e| format!("click.toml:{}: {}", ln + 1, e))?;
                let module = parse_wasm_module(&name, &val_str).map_err(|e| format!("click.toml:{}: {}", ln + 1, e))?;
                cfg.wasm_modules.push(module);
            }
            "build.sitemap" => cfg.generate_sitemap = parse_bool(val.as_str())?,
            "build.robots" => cfg.generate_robots = parse_bool(val.as_str())?,
            "build.rss" => cfg.generate_rss = parse_bool(val.as_str())?,
            "build.cf_headers" => cfg.generate_cf_headers = parse_bool(val.as_str())?,
            "build.trailing_slash" | "trailing_slash" => {
                if val != "always" && val != "never" {
                    return Err(format!("click.toml:{}: trailing_slash must be 'always' or 'never'", ln + 1));
                }
                cfg.trailing_slash = val;
            }
            "security.zero_js" => { zero_js = parse_bool(val.as_str())?; cfg.allow_unsafe_scripts = !zero_js; }
            "security.allow_unsafe_scripts" => cfg.allow_unsafe_scripts = parse_bool(val.as_str())?,
            "security.turnstile" => cfg.turnstile = parse_bool(val.as_str())?,
            "security.wasm" => cfg.wasm = parse_bool(val.as_str())?,
            "security.wasm_scripts" => {
                cfg.wasm_scripts = parse_asset_list("security.wasm_scripts", &val_str)
                    .map_err(|e| format!("click.toml:{}: {}", ln + 1, e))?;
            }
            "security.allow_payment" => cfg.allow_payment = parse_bool(val.as_str())?,
            "security.forbid_ga" => cfg.forbid_ga = parse_bool(val.as_str())?,
            "security.hsts" => cfg.hsts = parse_bool(val.as_str())?,
            "security.hsts_preload" => cfg.hsts_preload = parse_bool(val.as_str())?,
            "security.csp_extra_img" => { validate_csp_token("csp_extra_img", val.as_str())?; cfg.csp_extra_img = val; }
            "security.csp_extra_font" => { validate_csp_token("csp_extra_font", val.as_str())?; cfg.csp_extra_font = val; }
            "security.csp_extra_style" => { validate_csp_token("csp_extra_style", val.as_str())?; cfg.csp_extra_style = val; }
            "security.csp_extra_connect" => { validate_csp_token("csp_extra_connect", val.as_str())?; cfg.csp_extra_connect = val; }
            "security.csp_extra_media" => { validate_csp_token("csp_extra_media", val.as_str())?; cfg.csp_extra_media = val; }
            "security.csp_extra_frame" => { validate_csp_token("csp_extra_frame", val.as_str())?; cfg.csp_extra_frame = val; }
            "security.csp_extra_script" => { validate_csp_token("csp_extra_script", val.as_str())?; cfg.csp_extra_script = val; }
            "security.csp_extra_form_action" => { validate_csp_token("csp_extra_form_action", val.as_str())?; validate_form_action_sources(val.as_str())?; cfg.csp_extra_form_action = val; }
            _ if section == "forms" => {
                if !security::is_safe_url(&val) || val.bytes().any(|b| b < 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'<')) {
                    return Err(format!("click.toml:{}: unsafe form action '{}'", ln + 1, val));
                }
                let clean_k = unquote(key).map_err(|e| format!("click.toml:{}: {}", ln + 1, e))?;
                cfg.forms.insert(clean_k, val);
            }
            _ => return Err(format!("click.toml:{}: unknown config key '{}'", ln + 1, full_key)),
        }
    }
    validate_script_sources(&cfg)?;
    if zero_js && cfg.allow_unsafe_scripts {
        return Err("click.toml: security.zero_js = true and security.allow_unsafe_scripts = true contradict each other".to_string());
    }
    validate_rel_dir("build.src_dir", cfg.src_dir.as_str())?;
    validate_rel_dir("build.public_dir", cfg.public_dir.as_str())?;
    validate_rel_dir("build.out_dir", cfg.out_dir.as_str())?;
    let overlaps = |a: &str, b: &str| -> bool {
        let al = a.trim_matches('/').to_ascii_lowercase();
        let bl = b.trim_matches('/').to_ascii_lowercase();
        al == bl || al.starts_with(&format!("{}/", bl)) || bl.starts_with(&format!("{}/", al))
    };
    if overlaps(cfg.out_dir.as_str(), cfg.src_dir.as_str()) || overlaps(cfg.out_dir.as_str(), cfg.public_dir.as_str()) {
        return Err("click.toml: build.out_dir must not overlap or nest with src_dir or public_dir".to_string());
    }
    Ok(cfg)
}

pub fn load_config(project_dir: &str) -> SiteConfig {
    load_config_checked(project_dir).unwrap_or_else(|_| SiteConfig::defaults())
}

#[test]
fn test_config_site_url_idn_empty_and_form_action_subdomains() {
    let base = std::env::temp_dir().join(format!("click-cfg-idn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let bs = base.to_string_lossy().to_string();

    std::fs::write(base.join("click.toml"), "site_url = \"\"\n").unwrap();
    let c1 = load_config_checked(&bs).unwrap();
    assert_eq!(c1.site_url, "");
    assert!(!c1.site_url_explicit);

    std::fs::write(base.join("click.toml"), "site_url = \"https://münchen.de:8443/\"\n").unwrap();
    let c2 = load_config_checked(&bs).unwrap();
    assert_eq!(c2.site_url, "https://münchen.de:8443");
    assert!(c2.site_url_explicit);

    std::fs::write(base.join("click.toml"), "site_url = \"javascript:alert(1)\"\n").unwrap();
    assert!(load_config_checked(&bs).is_err());
    std::fs::write(base.join("click.toml"), "site_url = \"https://a.example/<x>\"\n").unwrap();
    assert!(load_config_checked(&bs).is_err());
    let _ = std::fs::remove_dir_all(&base);

    assert!(validate_form_action_sources("https://*.stripe.com https://checkout.example.com").is_ok());
    assert!(validate_form_action_sources("*").is_err());
    assert!(validate_form_action_sources("https:").is_err());
    assert!(validate_form_action_sources("data:").is_err());
    assert!(validate_form_action_sources("javascript:alert(1)").is_err());
    assert!(validate_form_action_sources("https://*.com").is_err());
    assert!(validate_form_action_sources("*.stripe.com").is_err());
}
