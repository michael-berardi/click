// Release guards over the staged output and the project's Worker source.
// Every finding is a warning: `click build` and `click check` print it, `--strict` fails on it.

use std::collections::HashMap;
use crate::config::SiteConfig;
use crate::security::{self, AuditFinding};

fn warn(rule: &str, message: String) -> AuditFinding {
    AuditFinding { severity: "warn".to_string(), rule: rule.to_string(), message }
}

fn has_ext(path: &str, exts: &[&str]) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    name.rsplit_once('.').map(|(_, ext)| exts.contains(&ext)).unwrap_or(false)
}

fn read_lossy(path: &str) -> Result<String, String> {
    std::fs::read(path).map(|b| String::from_utf8_lossy(&b).to_string()).map_err(|e| format!("read {}: {}", path, e))
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// A `/` starts a regex literal unless the code before it ends in a value.
fn regex_can_start(out: &[u8]) -> bool {
    let mut end = out.len();
    while end > 0 && out[end - 1].is_ascii_whitespace() { end -= 1; }
    if end == 0 { return true; }
    let last = out[end - 1];
    if !is_ident(last) { return !matches!(last, b')' | b']' | b'}' | b'"' | b'\'' | b'`' | b'.'); }
    let mut start = end;
    while start > 0 && is_ident(out[start - 1]) { start -= 1; }
    [&b"return"[..], &b"typeof"[..], &b"case"[..], &b"in"[..], &b"of"[..], &b"void"[..], &b"await"[..], &b"yield"[..]].contains(&&out[start..end])
}

/// JavaScript or TypeScript without comments, regex bodies, and prose strings. Strings that are a single
/// identifier stay, so `"redirect": "error"` is still readable. Line breaks are kept for line numbers.
pub fn js_code(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut depth = 0usize;
    let mut templates: Vec<usize> = Vec::new();
    let mut in_template = false;
    let mut i = 0usize;
    while i < n {
        let c = b[i];
        if in_template {
            if c == b'\\' { i += 2; continue; }
            if c == b'`' { in_template = false; out.push(c); }
            else if c == b'$' && i + 1 < n && b[i + 1] == b'{' {
                in_template = false;
                templates.push(depth);
                depth += 1;
                out.push(b'{');
                i += 2;
                continue;
            } else if c == b'\n' { out.push(c); }
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < n && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' { i += 1; }
            continue;
        }
        if c == b'/' && i + 1 < n && b[i + 1] == b'*' {
            i += 2;
            while i < n && !(b[i] == b'*' && i + 1 < n && b[i + 1] == b'/') {
                if b[i] == b'\n' { out.push(b'\n'); }
                i += 1;
            }
            out.push(b' ');
            i += 2;
            continue;
        }
        if c == b'/' && regex_can_start(&out) {
            let mut j = i + 1;
            let mut class = false;
            while j < n && b[j] != b'\n' && (class || b[j] != b'/') {
                if b[j] == b'\\' { j += 1; }
                else if b[j] == b'[' { class = true; }
                else if b[j] == b']' { class = false; }
                j += 1;
            }
            if j < n && b[j] == b'/' {
                out.extend_from_slice(b"``");
                i = j + 1;
                continue;
            }
        }
        if c == b'"' || c == b'\'' {
            let start = i + 1;
            let mut j = start;
            while j < n && b[j] != c && b[j] != b'\n' {
                if b[j] == b'\\' { j += 1; }
                j += 1;
            }
            let end = j.min(n);
            out.push(c);
            if end - start <= 24 && b[start..end].iter().all(|x| is_ident(*x)) { out.extend_from_slice(&b[start..end]); }
            if end < n && b[end] == c { out.push(c); i = end + 1; } else { i = end; }
            continue;
        }
        if c == b'`' { in_template = true; }
        else if c == b'{' { depth += 1; }
        else if c == b'}' {
            depth = depth.saturating_sub(1);
            if templates.last().copied() == Some(depth) {
                templates.pop();
                in_template = true;
            }
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
    i
}

/// Byte offsets of `word` as a whole identifier.
fn word_offsets(code: &str, word: &str) -> Vec<usize> {
    let b = code.as_bytes();
    let mut found = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find(word) {
        let at = pos + rel;
        let end = at + word.len();
        if (at == 0 || !is_ident(b[at - 1])) && (end >= b.len() || !is_ident(b[end])) { found.push(at); }
        pos = end;
    }
    found
}

fn line_of(code: &str, at: usize) -> usize {
    code.as_bytes()[..at].iter().filter(|c| **c == b'\n').count() + 1
}

/// First line that calls `turnstile.ready(`.
pub fn turnstile_ready_line(src: &str) -> Option<usize> {
    if !src.contains("turnstile") || !src.contains("ready") { return None; }
    let code = js_code(src);
    let b = code.as_bytes();
    for at in word_offsets(&code, "turnstile") {
        let mut i = skip_ws(b, at + "turnstile".len());
        while i < b.len() && matches!(b[i], b'?' | b'!') { i += 1; }
        if i >= b.len() || b[i] != b'.' { continue; }
        i = skip_ws(b, i + 1);
        if !b[i..].starts_with(b"ready") { continue; }
        i = skip_ws(b, i + 5);
        if b[i..].starts_with(b"?.") { i += 2; }
        if i < b.len() && b[i] == b'(' { return Some(line_of(&code, at)); }
    }
    None
}

/// First line that sets a fetch option `redirect: "error"`. Type unions and ternaries do not count.
pub fn redirect_error_line(src: &str) -> Option<usize> {
    if !src.contains("redirect") || !src.contains("error") { return None; }
    let code = js_code(src);
    let b = code.as_bytes();
    for at in word_offsets(&code, "redirect") {
        let before = code[..at].trim_end().as_bytes().last().copied().unwrap_or(0);
        if before == b'?' { continue; }
        let mut i = at + "redirect".len();
        if i < b.len() && matches!(b[i], b'"' | b'\'') { i += 1; }
        i = skip_ws(b, i);
        if i < b.len() && b[i] == b']' { i = skip_ws(b, i + 1); }
        if i >= b.len() || !matches!(b[i], b':' | b'=') { continue; }
        i = skip_ws(b, i + 1);
        if !(b[i..].starts_with(b"\"error\"") || b[i..].starts_with(b"'error'")) { continue; }
        i = skip_ws(b, i + 7);
        if i < b.len() && b[i] == b'|' { continue; }
        return Some(line_of(&code, at));
    }
    None
}

/// `id` values used more than once in one document, in first-seen order. `<template>` content is a separate
/// fragment, and repeated icons commonly repeat `<defs>`, so neither counts.
pub fn duplicate_ids(html: &str) -> Vec<(String, usize)> {
    let (tags, inert) = security::tokenize_with_inert(html, false);
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for (i, (_, attrs, _)) in tags.iter().enumerate() {
        if inert[i] { continue; }
        let Some((_, raw)) = attrs.iter().find(|(k, _)| k == "id") else { continue; };
        let id = security::decode_html_entities(raw);
        if id.is_empty() { continue; }
        let seen = counts.entry(id.clone()).or_insert(0);
        *seen += 1;
        if *seen == 2 { order.push(id); }
    }
    order.into_iter().map(|id| { let c = counts.get(&id).copied().unwrap_or(0); (id, c) }).collect()
}

fn csp_allows_wasm(policy: &str) -> bool {
    let directive = |name: &str| -> Option<Vec<String>> {
        policy.split(';').map(|d| d.split_whitespace().map(|t| t.to_ascii_lowercase()).collect::<Vec<String>>())
            .find(|d| d.first().map(|f| f == name).unwrap_or(false))
    };
    directive("script-src").or_else(|| directive("default-src"))
        .map(|d| d.iter().any(|t| t == "'wasm-unsafe-eval'" || t == "'unsafe-eval'")).unwrap_or(false)
}

/// URL path a staged HTML file is served at.
fn html_url(rel: &str, cfg: &SiteConfig) -> String {
    let path = format!("/{}", rel);
    let url = if path.ends_with("/index.html") { path[..path.len() - 10].to_string() }
        else { path.strip_suffix(".html").unwrap_or(&path).to_string() };
    format!("{}{}", cfg.base_path, url)
}

fn wasm_csp_finding(rels: &[String], staging: &str, cfg: &SiteConfig, pages: &[(String, String)]) -> Result<Option<AuditFinding>, String> {
    let wasm = rels.iter().find(|r| has_ext(r, &["wasm"]));
    if wasm.is_none() && cfg.wasm_scripts.is_empty() { return Ok(None); }
    let headers = if rels.iter().any(|r| r == "_headers") { Some(read_lossy(&format!("{}/_headers", staging))?) } else { None };
    let allows = |url: &str| -> bool {
        let policies = match &headers {
            Some(text) => security::effective_header(text, &cfg.site_url, url, "content-security-policy"),
            None => vec![security::build_csp_ex(cfg, true)],
        };
        !policies.is_empty() && policies.iter().all(|p| csp_allows_wasm(p))
    };
    // Pages whose own script names WebAssembly must all allow it. Without one, some script page has to.
    let mut script_pages: Vec<String> = Vec::new();
    let mut wasm_pages: Vec<String> = Vec::new();
    for (rel, html) in pages {
        let mut scripted = !security::inline_scripts(html).is_empty();
        let mut loads = security::inline_scripts(html).iter().any(|s| s.contains("WebAssembly") || s.contains(".wasm"));
        for (tag, attrs, _) in security::tokenize_open_tags(html, false) {
            if tag != "script" { continue; }
            let Some((_, src)) = attrs.iter().find(|(k, _)| k == "src") else { continue; };
            scripted = true;
            let path = security::decode_html_entities(src);
            let path = path.split(|c| c == '?' || c == '#').next().unwrap_or("");
            let local = path.strip_prefix(cfg.base_path.as_str()).unwrap_or(path).trim_start_matches('/');
            if rels.iter().any(|r| r == local) {
                let js = read_lossy(&format!("{}/{}", staging, local))?;
                if js.contains("WebAssembly") || js.contains(".wasm") { loads = true; }
            }
        }
        if loads { wasm_pages.push(html_url(rel, cfg)); }
        if scripted { script_pages.push(html_url(rel, cfg)); }
    }
    if script_pages.is_empty() { script_pages.push(format!("{}/", cfg.base_path)); }
    let blocked: Option<String> = if wasm_pages.is_empty() {
        if script_pages.iter().any(|u| allows(u)) { None } else { script_pages.first().cloned() }
    } else {
        wasm_pages.into_iter().find(|u| !allows(u))
    };
    Ok(blocked.map(|url| warn("wasm-csp", format!(
        "{}: the Content-Security-Policy for {} has no 'wasm-unsafe-eval' in script-src, so browsers refuse to compile WebAssembly; set security.wasm = true or add it to public/_headers",
        wasm.map(|w| format!("/{}", w)).unwrap_or_else(|| "security.wasm_scripts".to_string()), url
    ))))
}

const SCRIPT_EXTS: [&str; 8] = ["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"];

/// Cloudflare Worker and Pages Functions source files of a project.
fn worker_files(project_dir: &str, findings: &mut Vec<AuditFinding>) -> Vec<String> {
    let mut files: Vec<String> = Vec::new();
    for dir in ["src/worker", "src/edge", "worker", "functions"] {
        let root = format!("{}/{}", project_dir, dir);
        if !std::path::Path::new(&root).is_dir() { continue; }
        if let Err(e) = crate::builder::collect_files_no_symlinks(root.as_str(), false, &mut files) {
            findings.push(warn("worker-scan", format!("{}: Worker code could not be checked: {}", dir, e)));
        }
    }
    for ext in SCRIPT_EXTS {
        let path = format!("{}/src/worker.{}", project_dir, ext);
        if std::path::Path::new(&path).is_file() { files.push(path); }
    }
    files.retain(|f| has_ext(f, &SCRIPT_EXTS) && !f.contains("/node_modules/") && !f.contains(".test.") && !f.contains(".spec."));
    files.sort();
    files
}

/// Run every guard on `staging` (the output about to be published) and the Worker source in `project_dir`.
pub fn run(project_dir: &str, staging: &str, cfg: &SiteConfig) -> Result<Vec<AuditFinding>, String> {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    crate::builder::collect_files_no_symlinks(staging, true, &mut files)?;
    let prefix = format!("{}/", staging.trim_end_matches('/'));
    let mut rels: Vec<String> = files.iter().map(|f| f.strip_prefix(prefix.as_str()).unwrap_or(f).to_string()).collect();
    rels.sort();

    let mut pages: Vec<(String, String)> = Vec::new();
    for rel in &rels {
        let path = format!("{}{}", prefix, rel);
        if has_ext(rel, &["html", "htm"]) {
            let html = read_lossy(&path)?;
            let dups = duplicate_ids(&html);
            if !dups.is_empty() {
                let list: Vec<String> = dups.iter().take(8).map(|(id, c)| format!("id=\"{}\" x{}", id, c)).collect();
                let more = if dups.len() > 8 { format!(" and {} more", dups.len() - 8) } else { String::new() };
                findings.push(warn("duplicate-id", format!("/{}: {}{}", rel, list.join(", "), more)));
            }
            if security::inline_scripts(&html).iter().any(|s| turnstile_ready_line(s).is_some()) {
                findings.push(warn("turnstile-ready", turnstile_message(&format!("/{} inline script", rel))));
            }
            pages.push((rel.clone(), html));
        } else if has_ext(rel, &["js", "mjs"]) {
            let js = read_lossy(&path)?;
            if let Some(line) = turnstile_ready_line(&js) {
                findings.push(warn("turnstile-ready", turnstile_message(&format!("/{}:{}", rel, line))));
            }
            if rel == "_worker.js" || rel.starts_with("_worker.js/") {
                if let Some(line) = redirect_error_line(&js) { findings.push(redirect_finding(&format!("/{}:{}", rel, line))); }
            }
        }
        if cfg.forbid_ga && (rel == "_headers" || has_ext(rel, &["html", "htm", "js", "mjs", "css", "json", "xml", "svg", "txt", "webmanifest", "wasm"])) {
            let text = read_lossy(&path)?.to_ascii_lowercase();
            let gtag = text.match_indices("gtag(").any(|(at, _)| at == 0 || !is_ident(text.as_bytes()[at - 1]));
            let hit = ["googletagmanager", "google-analytics"].iter().find(|t| text.contains(**t)).copied()
                .or(if gtag { Some("gtag(") } else { None });
            if let Some(token) = hit {
                findings.push(warn("forbid-ga", format!("/{}: contains '{}' while security.forbid_ga = true", rel, token)));
            }
        }
    }
    if let Some(f) = wasm_csp_finding(&rels, staging, cfg, &pages)? { findings.push(f); }

    for file in worker_files(project_dir, &mut findings) {
        if let Some(line) = redirect_error_line(&read_lossy(&file)?) {
            let rel = file.strip_prefix(project_dir).unwrap_or(&file).trim_start_matches('/');
            findings.push(redirect_finding(&format!("{}:{}", rel, line)));
        }
    }
    Ok(findings)
}

fn turnstile_message(place: &str) -> String {
    format!("{}: turnstile.ready() throws when api.js loads with async or defer (Turnstile error 3857); use ?onload=callback or the script's load event", place)
}

fn redirect_finding(place: &str) -> AuditFinding {
    warn("worker-redirect-error", format!("{}: redirect: \"error\" throws a TypeError in Cloudflare workerd; use redirect: \"manual\" and reject 3xx responses", place))
}
