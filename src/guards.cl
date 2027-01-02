// Release guards over the staged output and the project's Worker source.
// `click build` and `click check` print findings; `--strict` fails on warnings but not advisory notes.

use std::collections::{HashMap, HashSet};
use crate::config::SiteConfig;
use crate::security::{self, AuditFinding};

fn warn(rule: &str, message: String) -> AuditFinding {
    AuditFinding { severity: "warn".to_string(), rule: rule.to_string(), message }
}

fn error(rule: &str, message: String) -> AuditFinding {
    AuditFinding { severity: "error".to_string(), rule: rule.to_string(), message }
}

fn has_ext(path: &str, exts: &[&str]) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').map(|(_, ext)| exts.iter().any(|e| ext.eq_ignore_ascii_case(e))).unwrap_or(false)
}

fn read_lossy(path: &str) -> Result<String, String> {
    std::fs::read(path).map(|b| String::from_utf8_lossy(&b).to_string()).map_err(|e| format!("read {}: {}", path, e))
}

/// Zero-allocation ASCII case-insensitive byte search (`needle` must be lowercase ASCII).
fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let m = needle.len();
    if m == 0 { return Some(0); }
    if haystack.len() < m { return None; }
    let first = needle[0];
    let last = haystack.len() - m;
    let mut i = 0usize;
    while i <= last {
        if haystack[i].to_ascii_lowercase() == first {
            let mut k = 1usize;
            while k < m && haystack[i + k].to_ascii_lowercase() == needle[k] { k += 1; }
            if k == m { return Some(i); }
        }
        i += 1;
    }
    None
}

fn contains_gtag_call_ci(haystack: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < haystack.len() {
        let Some(rel) = find_ascii_ci(&haystack[pos..], b"gtag(") else { return false; };
        let at = pos + rel;
        if at == 0 || !is_ident(haystack[at - 1]) { return true; }
        pos = at + 5;
    }
    false
}

/// Decode JavaScript `\uXXXX`, `\u{H...}`, `\xXX`, and line-continuation escapes so obfuscated
/// analytics tokens cannot bypass `forbid_ga`.
fn decode_js_escapes(src: &str) -> String {
    if !src.contains('\\') { return src.to_string(); }
    let b = src.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        if b[i] == b'\\' && i + 1 < n {
            match b[i + 1] {
                b'x' if i + 3 < n => {
                    if let Ok(hex_s) = std::str::from_utf8(&b[i + 2..i + 4]) {
                        if hex_s.bytes().all(|c| c.is_ascii_hexdigit()) {
                            if let Ok(val) = u8::from_str_radix(hex_s, 16) {
                                out.push(val as char);
                                i += 4;
                                continue;
                            }
                        }
                    }
                }
                b'u' if i + 2 < n && b[i + 2] == b'{' => {
                    let mut j = i + 3;
                    while j < n && b[j].is_ascii_hexdigit() && j - (i + 3) <= 6 { j += 1; }
                    if j > i + 3 && j < n && b[j] == b'}' {
                        if let Ok(hex_s) = std::str::from_utf8(&b[i + 3..j]) {
                            if let Ok(code) = u32::from_str_radix(hex_s, 16) {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                    i = j + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
                b'u' if i + 5 < n => {
                    if let Ok(hex_s) = std::str::from_utf8(&b[i + 2..i + 6]) {
                        if hex_s.bytes().all(|c| c.is_ascii_hexdigit()) {
                            if let Ok(code) = u32::from_str_radix(hex_s, 16) {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                    i += 6;
                                    continue;
                                }
                            }
                        }
                    }
                }
                b'\n' => {
                    i += 2;
                    continue;
                }
                b'\r' if i + 2 < n && b[i + 2] == b'\n' => {
                    i += 3;
                    continue;
                }
                _ => {}
            }
        }
        if b[i] < 0x80 {
            out.push(b[i] as char);
            i += 1;
        } else {
            let step = if (b[i] & 0xE0) == 0xC0 { 2 } else if (b[i] & 0xF0) == 0xE0 { 3 } else if (b[i] & 0xF8) == 0xF0 { 4 } else { 1 };
            let end = (i + step).min(n);
            out.push_str(&src[i..end]);
            i = end;
        }
    }
    out
}

pub fn is_ident(b: u8) -> bool {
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
pub fn js_code(src: &str) -> String { code_of(src, false) }

/// `js_code` that also keeps strings such as "aria-expanded".
pub fn js_code_with_dashes(src: &str) -> String { code_of(src, true) }

fn code_of(src: &str, dashes: bool) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut depth = 0usize;
    let mut templates: Vec<usize> = Vec::new();
    let mut in_template = false;
    // Linear-time guard against O(n^2) unterminated regex/class scans (e.g. `/[/[/[...`).
    let mut no_rbracket_until = 0usize;
    let mut failed_regex_budget = n.min(262144).max(8192);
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
        if c == b'/' && failed_regex_budget > 0 && regex_can_start(&out) {
            let mut j = i + 1;
            let mut class = false;
            let mut aborted = false;
            let limit = (i + 1).saturating_add(failed_regex_budget).min(n);
            while j < limit && b[j] != b'\n' && b[j] != b'\r' && (class || b[j] != b'/') {
                if b[j] == b'\\' {
                    j += 2;
                    continue;
                } else if b[j] == b'[' {
                    if j < no_rbracket_until {
                        aborted = true;
                        break;
                    }
                    class = true;
                } else if b[j] == b']' {
                    class = false;
                }
                j += 1;
            }
            if !aborted && !class && j < n && b[j] == b'/' {
                out.extend_from_slice(b"``");
                i = j + 1;
                continue;
            }
            if !aborted && class && (j >= n || b[j] == b'\n' || b[j] == b'\r') {
                no_rbracket_until = no_rbracket_until.max(j);
            }
            failed_regex_budget = failed_regex_budget.saturating_sub(j.saturating_sub(i));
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
            if end - start <= 24 && b[start..end].iter().all(|x| is_ident(*x) || (dashes && *x == b'-')) { out.extend_from_slice(&b[start..end]); }
            if end < n && b[end] == c { out.push(c); i = end + 1; } else { i = end; }
            continue;
        }
        if c == b'`' {
            // `error` is the same value as "error"
            let mut j = i + 1;
            while j < n && b[j] != b'$' && (is_ident(b[j]) || (dashes && b[j] == b'-')) { j += 1; }
            if j < n && b[j] == b'`' && j - i <= 25 { out.extend_from_slice(&b[i..=j]); i = j + 1; continue; }
            in_template = true;
        }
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

pub fn line_of(code: &str, at: usize) -> usize {
    code.as_bytes()[..at].iter().filter(|c| **c == b'\n').count() + 1
}

/// `js_code` output with TypeScript type declarations blanked: `interface`, `type X =`, and `declare`.
fn without_types(code: &str) -> String {
    let b = code.as_bytes();
    let n = b.len();
    let mut out = b.to_vec();
    for word in ["interface", "type", "declare"] {
        for at in word_offsets(code, word) {
            let head = code[..at].trim_end();
            let starts = head.is_empty() || code[head.len()..at].contains('\n') || head.ends_with(|c| matches!(c, ';' | '{' | '}'))
                || ["export", "declare", "default"].iter().any(|w| head.ends_with(w));
            let name = skip_ws(b, at + word.len());
            if !starts || name >= n || !is_ident(b[name]) { continue; }
            let mut i = name;
            while i < n && is_ident(b[i]) { i += 1; }
            let kind = &code[name..i];
            let block = word == "interface" || (word == "declare" && matches!(kind, "class" | "abstract" | "module" | "namespace" | "global" | "enum"));
            if word == "type" {
                i = skip_ws(b, i);
                if i < n && b[i] == b'<' {
                    let mut depth = 0usize;
                    while i < n {
                        if b[i] == b'<' { depth += 1; } else if b[i] == b'>' && b[i - 1] != b'=' { depth -= 1; }
                        i += 1;
                        if depth == 0 { break; }
                    }
                    i = skip_ws(b, i);
                }
                if i >= n || b[i] != b'=' { continue; }
                i += 1;
            }
            let from = i;
            let mut depth = 0usize;
            while i < n {
                let c = b[i];
                if matches!(c, b'{' | b'(' | b'[') { depth += 1; }
                else if matches!(c, b'}' | b')' | b']') {
                    if depth == 0 { break; }
                    depth -= 1;
                    if block && depth == 0 && c == b'}' { i += 1; break; }
                } else if depth == 0 && c == b';' { break; }
                else if depth == 0 && c == b'\n' && !block {
                    let done = code[from..i].trim_end();
                    let next = b.get(skip_ws(b, i)).copied().unwrap_or(b';');
                    let open = done.is_empty() || done.ends_with("=>") || done.ends_with(|c| matches!(c, '=' | '|' | '&' | '?' | ':' | ',' | '<'));
                    if !open && !matches!(next, b'|' | b'&' | b'?' | b':' | b'=' | b'>') { break; }
                }
                i += 1;
            }
            for k in at..i { if out[k] != b'\n' { out[k] = b' '; } }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// `name` in quotes of any kind at `i`; returns the offset after it.
fn quoted_word(b: &[u8], i: usize, name: &str) -> Option<usize> {
    let end = i + 1 + name.len();
    if end < b.len() && matches!(b[i], b'"' | b'\'' | b'`') && b[end] == b[i] && &b[i + 1..end] == name.as_bytes() { Some(end + 1) } else { None }
}

/// First line that calls `turnstile.ready(`, also written as `turnstile["ready"](`.
pub fn turnstile_ready_line(src: &str) -> Option<usize> {
    if !src.contains("turnstile") || !src.contains("ready") { return None; }
    let code = js_code(src);
    let b = code.as_bytes();
    for at in word_offsets(&code, "turnstile") {
        let mut i = at + "turnstile".len();
        if i < b.len() && matches!(b[i], b'"' | b'\'' | b'`') {
            i = skip_ws(b, i + 1);
            if i >= b.len() || b[i] != b']' { continue; }
            i += 1;
        }
        i = skip_ws(b, i);
        while i < b.len() && matches!(b[i], b'?' | b'!') { i += 1; }
        let dotted = i < b.len() && b[i] == b'.';
        if dotted { i = skip_ws(b, i + 1); }
        if i < b.len() && b[i] == b'[' {
            let Some(end) = quoted_word(b, skip_ws(b, i + 1), "ready") else { continue; };
            i = skip_ws(b, end);
            if i >= b.len() || b[i] != b']' { continue; }
            i += 1;
        } else if dotted && b[i..].starts_with(b"ready") { i += 5; }
        else { continue; }
        i = skip_ws(b, i);
        if b[i..].starts_with(b"?.") { i = skip_ws(b, i + 2); }
        if i < b.len() && b[i] == b'(' { return Some(line_of(&code, at)); }
    }
    None
}

/// Offset of the bracket that encloses `at`, or None at the top level.
fn enclosing(b: &[u8], at: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = at;
    while i > 0 {
        i -= 1;
        if matches!(b[i], b'}' | b')' | b']') { depth += 1; }
        else if matches!(b[i], b'{' | b'(' | b'[') {
            if depth == 0 { return Some(i); }
            depth -= 1;
        }
    }
    None
}

/// Start of the identifier that ends `head`; `head.len()` when it ends with anything else.
fn last_word(head: &str) -> usize {
    let b = head.as_bytes();
    let mut i = b.len();
    while i > 0 && is_ident(b[i - 1]) { i -= 1; }
    i
}

/// Whether the `{` around `at` opens a TypeScript object type (`options: { ... }`, `as { ... }`, `A & { ... }`)
/// and not an object value. A nested `key: { ... }` is what the object around it is.
fn in_type_literal(code: &str, at: usize) -> bool {
    let b = code.as_bytes();
    let mut from = at;
    while let Some(open) = enclosing(b, from) {
        if b[open] != b'{' { return false; }
        let head = code[..open].trim_end();
        if matches!(&head[last_word(head)..], "as" | "satisfies" | "extends") || head.ends_with('<') { return true; }
        if (head.ends_with('|') && !head.ends_with("||")) || (head.ends_with('&') && !head.ends_with("&&")) { return true; }
        let Some(name) = head.strip_suffix(':').map(|h| h.trim_end()) else { return false; };
        if name.ends_with('?') { return true; }

        // What follows the closing brace: `= value`, `[]`, `| null`, or the body of a function with this return type
        let mut depth = 0usize;
        let mut end = open;
        while end < b.len() {
            if matches!(b[end], b'{' | b'(' | b'[') { depth += 1; }
            else if matches!(b[end], b'}' | b')' | b']') { depth = depth.saturating_sub(1); }
            end += 1;
            if depth == 0 { break; }
        }
        let next = code[end..].trim_start();
        let arrow = next.starts_with("=>");
        if name.ends_with(')') && (arrow || next.starts_with('{')) { return true; }
        if next.starts_with('=') && !arrow && !next.starts_with("==") { return true; }
        if next.strip_prefix('[').map(|r| r.trim_start().starts_with(']')).unwrap_or(false) { return true; }
        if (next.starts_with('|') && !next.starts_with("||")) || (next.starts_with('&') && !next.starts_with("&&")) { return true; }

        // The name before the colon, or a destructured parameter
        let start = if name.ends_with(|c| matches!(c, '}' | ']')) { enclosing(b, name.len() - 1).unwrap_or(0) } else { last_word(name) };
        if start < name.len() {
            let mut before = code[..start].trim_end().trim_end_matches("...").trim_end();
            loop {
                let word = last_word(before);
                if matches!(&before[word..], "const" | "let" | "var") { return true; }
                if !matches!(&before[word..], "public" | "private" | "protected" | "readonly" | "static" | "override" | "declare") { break; }
                before = before[..word].trim_end();
            }
            let parameter = before.ends_with(|c| matches!(c, '(' | ',')) && enclosing(b, start).map(|p| b[p] == b'(').unwrap_or(false);
            let field = next.starts_with(';') && before.ends_with(|c| matches!(c, '{' | ';' | '}'));
            if parameter || field { return true; }
        }
        from = open;
    }
    false
}

/// First line that sets a fetch option `redirect: "error"`. Types and ternaries do not count.
pub fn redirect_error_line(src: &str) -> Option<usize> {
    if !src.contains("redirect") || !src.contains("error") { return None; }
    let code = without_types(&js_code(src));
    let b = code.as_bytes();
    for at in word_offsets(&code, "redirect") {
        let before = code[..at].trim_end().as_bytes().last().copied().unwrap_or(0);
        if before == b'?' { continue; }
        let mut i = at + "redirect".len();
        if i < b.len() && matches!(b[i], b'"' | b'\'' | b'`') { i += 1; }
        i = skip_ws(b, i);
        if i < b.len() && b[i] == b']' { i = skip_ws(b, i + 1); }
        if i >= b.len() || !matches!(b[i], b':' | b'=') { continue; }
        let property = b[i] == b':';
        let Some(end) = quoted_word(b, skip_ws(b, i + 1), "error") else { continue; };
        i = skip_ws(b, end);
        // `|` is a union; `;` after a property, or `}>`, only occurs in a type
        if i < b.len() && (b[i] == b'|' || (property && b[i] == b';')) { continue; }
        if property && i < b.len() && b[i] == b'}' && b.get(skip_ws(b, i + 1)).copied() == Some(b'>') { continue; }
        if property && in_type_literal(&code, at) { continue; }
        return Some(line_of(&code, at));
    }
    None
}

/// Whether script code calls `gtag(` (or `window["gtag"](`), with any spacing.
fn calls_gtag(src: &str) -> bool {
    if find_ascii_ci(src.as_bytes(), b"gtag").is_none() { return false; }
    let code = js_code(src);
    let b = code.as_bytes();
    for at in word_offsets(&code, "gtag") {
        let mut i = skip_ws(b, at + 4);
        if i < b.len() && matches!(b[i], b'"' | b'\'' | b'`') {
            i = skip_ws(b, i + 1);
            if i < b.len() && b[i] == b']' {
                i = skip_ws(b, i + 1);
            } else {
                continue;
            }
        }
        if b[i..].starts_with(b"?.") { i = skip_ws(b, i + 2); }
        if i < b.len() && b[i] == b'(' { return true; }
    }
    false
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

/// Tags on a not-found page that point search engines at another address, usually the home page's own.
pub fn not_found_signals(html: &str) -> Vec<&'static str> {
    let (tags, inert) = security::tokenize_with_inert(html, false);
    let mut found: Vec<&'static str> = Vec::new();
    for (i, (tag, attrs, _)) in tags.iter().enumerate() {
        if inert[i] { continue; }
        let get = |name: &str| attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.trim()).unwrap_or("");
        let signal = match tag.as_str() {
            "link" if get("rel").eq_ignore_ascii_case("canonical") => "canonical",
            "link" if get("rel").eq_ignore_ascii_case("alternate") && !get("hreflang").is_empty() => "hreflang",
            "meta" if get("property").eq_ignore_ascii_case("og:url") => "og:url",
            _ => continue,
        };
        if !found.contains(&signal) { found.push(signal); }
    }
    found
}

fn csp_allows_wasm(policy: &str) -> bool {
    let find_dir = |name: &str| -> Option<&str> {
        policy.split(';').find(|d| {
            d.split_whitespace().next().map(|f| f.eq_ignore_ascii_case(name)).unwrap_or(false)
        })
    };
    find_dir("script-src").or_else(|| find_dir("default-src"))
        .map(|d| d.split_whitespace().skip(1).any(|t| t.eq_ignore_ascii_case("'wasm-unsafe-eval'") || t.eq_ignore_ascii_case("'unsafe-eval'")))
        .unwrap_or(false)
}

/// URL path a staged file is served at.
pub fn file_url(rel: &str, cfg: &SiteConfig) -> String {
    let path = format!("/{}", rel);
    let url = if path.ends_with("/index.html") { path[..path.len() - 10].to_string() }
        else { path.strip_suffix(".html").unwrap_or(&path).to_string() };
    format!("{}{}", cfg.base_path, url)
}

/// Staged file that a page's script `src` loads, or None for another origin. Relative paths start at the page.
fn script_file(page: &str, src: &str, cfg: &SiteConfig) -> Option<String> {
    let src = src.trim();
    let path = src.split(|c| c == '?' || c == '#').next().unwrap_or("");
    let path = path.strip_prefix(cfg.site_url.trim_end_matches('/')).filter(|p| p.starts_with('/')).unwrap_or(path);
    if path.is_empty() || path.starts_with("//") || path.contains("://") { return None; }
    let path = path.strip_prefix(cfg.base_path.as_str()).filter(|p| p.starts_with('/')).unwrap_or(path);
    let full = crate::port::resolve_url_path(&format!("/{}", page), path);
    Some(security::normalize_request_path(&full).unwrap_or(full).trim_start_matches('/').to_string())
}

/// `manifest_csp` is the policy of the AWS manifest. That target never reads `_headers`.
fn wasm_csp_finding(rels: &[String], staging: &str, cfg: &SiteConfig, pages: &[(String, String)], manifest_csp: Option<&str>) -> Result<Option<AuditFinding>, String> {
    let wasm = rels.iter().find(|r| has_ext(r, &["wasm"]));
    if wasm.is_none() && cfg.wasm_scripts.is_empty() { return Ok(None); }
    let headers = if manifest_csp.is_none() && rels.iter().any(|r| r == "_headers") { Some(read_lossy(&format!("{}/_headers", staging))?) } else { None };
    let allows = |url: &str| -> bool {
        let policies = match &headers {
            Some(text) => security::effective_header(text, &cfg.site_url, url, "content-security-policy"),
            None => vec![manifest_csp.map(|p| p.to_string()).unwrap_or_else(|| security::build_csp_ex(cfg, true))],
        };
        !policies.is_empty() && policies.iter().all(|p| csp_allows_wasm(p))
    };
    // Pages whose own script names WebAssembly must all allow it. Without one, some script page has to.
    let mut script_pages: Vec<String> = Vec::new();
    let mut wasm_pages: Vec<String> = Vec::new();
    for (rel, html) in pages {
        let scripts = security::live_scripts(html);
        let mut loads = html.contains(" data-click-wasm=\"");
        for (src, inline) in &scripts {
            let names_wasm = |js: &str| js.contains("WebAssembly") || js.contains(".wasm");
            if names_wasm(inline) { loads = true; }
            let Some(local) = script_file(rel, src, cfg) else { continue; };
            if rels.contains(&local) && names_wasm(&read_lossy(&format!("{}/{}", staging, local))?) { loads = true; }
        }
        if loads { wasm_pages.push(file_url(rel, cfg)); }
        if !scripts.is_empty() { script_pages.push(file_url(rel, cfg)); }
    }
    if script_pages.is_empty() { script_pages.push(format!("{}/", cfg.base_path)); }
    let blocked: Option<String> = if wasm_pages.is_empty() {
        if script_pages.iter().any(|u| allows(u)) { None } else { script_pages.first().cloned() }
    } else {
        wasm_pages.into_iter().find(|u| !allows(u))
    };
    Ok(blocked.map(|url| warn("wasm-csp", format!(
        "{}: the Content-Security-Policy for {} has no 'wasm-unsafe-eval' in script-src, so browsers refuse to compile WebAssembly; set security.wasm = true{}",
        wasm.map(|w| format!("/{}", w)).unwrap_or_else(|| "security.wasm_scripts".to_string()), url,
        if manifest_csp.is_some() { " (the AWS manifest does not use public/_headers for this)" } else { " or add it to public/_headers" }
    ))))
}

const SCRIPT_EXTS: [&str; 8] = ["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"];

/// Cloudflare Worker and Pages Functions source files of a project.
fn worker_files(project_dir: &str, findings: &mut Vec<AuditFinding>) -> Vec<String> {
    let mut files: Vec<String> = Vec::new();
    for dir in ["src/worker", "src/edge", "worker", "functions", "_worker.js"] {
        let root = format!("{}/{}", project_dir, dir);
        if !std::path::Path::new(&root).is_dir() { continue; }
        if let Err(e) = crate::builder::collect_files_no_symlinks(root.as_str(), false, &mut files) {
            findings.push(warn("worker-scan", format!("{}: Worker code could not be checked: {}", dir, e)));
        }
    }
    for ext in SCRIPT_EXTS {
        for name in ["src/worker", "_worker"] {
            let path = format!("{}/{}.{}", project_dir, name, ext);
            if std::path::Path::new(&path).is_file() { files.push(path); }
        }
    }
    files.retain(|f| has_ext(f, &SCRIPT_EXTS) && !f.contains("/node_modules/") && !f.contains(".test.") && !f.contains(".spec."));
    files.sort();
    files
}

fn check_forbid_ga(rel: &str, path: &str, cached_text: Option<&str>) -> Result<Option<&'static str>, String> {
    if has_ext(rel, &["wasm"]) {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
        if find_ascii_ci(&bytes, b"googletagmanager").is_some() { return Ok(Some("googletagmanager")); }
        if find_ascii_ci(&bytes, b"google-analytics").is_some() { return Ok(Some("google-analytics")); }
        if contains_gtag_call_ci(&bytes) { return Ok(Some("gtag(")); }
        return Ok(None);
    }
    let owned_raw;
    let source = match cached_text {
        Some(t) => t,
        None => {
            owned_raw = read_lossy(path)?;
            owned_raw.as_str()
        }
    };
    let is_markup = has_ext(rel, &["html", "htm", "svg", "xml"]);
    let is_script = has_ext(rel, &["js", "mjs"]);
    let owned_html;
    let after_html = if is_markup && source.contains('&') {
        owned_html = security::decode_html_entities(source);
        owned_html.as_str()
    } else {
        source
    };
    let owned_js;
    let decoded = if after_html.contains('\\') {
        owned_js = decode_js_escapes(after_html);
        owned_js.as_str()
    } else {
        after_html
    };
    let bytes = decoded.as_bytes();
    if find_ascii_ci(bytes, b"googletagmanager").is_some() { return Ok(Some("googletagmanager")); }
    if find_ascii_ci(bytes, b"google-analytics").is_some() { return Ok(Some("google-analytics")); }
    let gtag = contains_gtag_call_ci(bytes)
        || (is_script && calls_gtag(decoded))
        || (has_ext(rel, &["html", "htm"]) && security::inline_scripts(decoded).iter().any(|s| calls_gtag(s)));
    if gtag { Ok(Some("gtag(")) } else { Ok(None) }
}

/// Run every guard on `staging` (the output about to be published) and the Worker source in `project_dir`.
/// `manifest_csp`: see `wasm_csp_finding`.
pub fn run(project_dir: &str, staging: &str, cfg: &SiteConfig, manifest_csp: Option<&str>) -> Result<Vec<AuditFinding>, String> {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    crate::builder::collect_files_no_symlinks(staging, true, &mut files)?;
    let prefix = format!("{}/", staging.trim_end_matches('/'));
    let mut rels: Vec<String> = files.iter().map(|f| f.strip_prefix(prefix.as_str()).unwrap_or(f).to_string()).collect();
    rels.sort();

    let mut payments = security::PaymentHints::default();
    let mut pages: Vec<(String, String)> = Vec::new();
    for rel in &rels {
        let path = format!("{}{}", prefix, rel);
        let mut cached_text: Option<String> = None;
        if has_ext(rel, &["html", "htm"]) {
            let html = read_lossy(&path)?;
            payments.note(&html);
            if rel == "404.html" || rel.ends_with("/404.html") || rel == "404/index.html" || rel.ends_with("/404/index.html") {
                let signals = not_found_signals(&html);
                if !signals.is_empty() {
                    findings.push(warn("not-found-canonical", format!("/{}: the not-found page declares {}. Remove it: a missing page has no address of its own, and these tags tell search engines it is another page.", rel, signals.join(", "))));
                }
            }
            let dups = duplicate_ids(&html);
            if !dups.is_empty() {
                let list: Vec<String> = dups.iter().take(8).map(|(id, c)| format!("id=\"{}\" x{}", id, c)).collect();
                let more = if dups.len() > 8 { format!(" and {} more", dups.len() - 8) } else { String::new() };
                findings.push(warn("duplicate-id", format!("/{}: {}{}", rel, list.join(", "), more)));
            }
            let scripts = security::live_scripts(&html);
            if scripts.iter().any(|(_, s)| turnstile_ready_line(s).is_some()) {
                findings.push(warn("turnstile-ready", turnstile_message(&format!("/{} inline script", rel))));
            }
            if scripts.iter().any(|(_, s)| crate::focusout::unguarded_close_line(s).is_some()) {
                findings.push(focusout_finding(&format!("/{} inline script", rel)));
            }
            if cfg.forbid_ga {
                if let Some(token) = check_forbid_ga(rel, &path, Some(&html))? {
                    findings.push(warn("forbid-ga", format!("/{}: contains '{}' while security.forbid_ga = true", rel, token)));
                }
            }
            pages.push((rel.clone(), html));
            continue;
        } else if has_ext(rel, &["js", "mjs"]) {
            let js = read_lossy(&path)?;
            payments.note(&js);
            if let Some(line) = turnstile_ready_line(&js) {
                findings.push(warn("turnstile-ready", turnstile_message(&format!("/{}:{}", rel, line))));
            }
            if let Some(line) = crate::focusout::unguarded_close_line(&js) { findings.push(focusout_finding(&format!("/{}:{}", rel, line))); }
            if rel == "_worker.js" || rel.starts_with("_worker.js/") {
                if let Some(line) = redirect_error_line(&js) { findings.push(redirect_finding(&format!("/{}:{}", rel, line))); }
            }
            cached_text = Some(js);
        }
        if cfg.forbid_ga && (rel == "_headers" || has_ext(rel, &["js", "mjs", "css", "json", "xml", "svg", "txt", "webmanifest", "wasm"])) {
            if let Some(token) = check_forbid_ga(rel, &path, cached_text.as_deref())? {
                findings.push(warn("forbid-ga", format!("/{}: contains '{}' while security.forbid_ga = true", rel, token)));
            }
        }
    }
    findings.append(&mut client_script_findings(&rels, &prefix, cfg, &pages)?);
    if let Some(f) = wasm_csp_finding(&rels, staging, cfg, &pages, manifest_csp)? { findings.push(f); }
    findings.append(&mut favicon_integrity(project_dir, staging, cfg, &pages)?);

    for file in worker_files(project_dir, &mut findings) {
        let source = read_lossy(&file)?;
        payments.note(&source);
        if let Some(line) = redirect_error_line(&source) {
            let rel = file.strip_prefix(project_dir).unwrap_or(&file).trim_start_matches('/');
            findings.push(redirect_finding(&format!("{}:{}", rel, line)));
        }
    }
    if manifest_csp.is_none() {
        findings.append(&mut cloudflare_worker_efficiency(project_dir, &rels));
    }
    if let Some(message) = payments.advisory(cfg) {
        findings.push(AuditFinding { severity: "info".to_string(), rule: "payment-policy".to_string(), message });
    }
    Ok(findings)
}

const MIB: u64 = 1024 * 1024;
/// Cloudflare Assets rejects a larger file and with it the whole deploy.
const MAX_ASSET_BYTES: u64 = 25 * MIB;

/// Finding for one output file that is near or above Cloudflare's limit for a single asset.
pub fn asset_size_finding(rel: &str, bytes: u64, deploy_target: &str) -> Option<AuditFinding> {
    // S3 and `click serve` have no such limit
    if bytes < 10 * MIB || !matches!(deploy_target, "cloudflare" | "all") { return None; }
    let over = bytes > MAX_ASSET_BYTES;
    let severity = if over && deploy_target == "cloudflare" { "error" } else if bytes >= 15 * MIB { "warn" } else { "info" };
    let limit = if over { format!("above the {} B that Cloudflare accepts per file; compress it, split it, or serve it from object storage", MAX_ASSET_BYTES) }
        else { format!("Cloudflare accepts at most {} B per file", MAX_ASSET_BYTES) };
    Some(AuditFinding { severity: severity.to_string(), rule: "asset-size".to_string(), message: format!("/{}: {} B ({:.1} MiB), {}", rel, bytes, bytes as f64 / MIB as f64, limit) })
}

/// `*` and `?` stay within one path segment, `**` does not.
/// Iterative O(P * S) matcher: zero-alloc two-pointer when there is no `**`,
/// and exact two-row NFA DP when `**` is present (never exponential).
fn glob_matches(p: &[u8], s: &[u8]) -> bool {
    let has_deep = p.len() >= 2 && p.windows(2).any(|w| w == b"**");
    if !has_deep {
        let (mut pi, mut si) = (0usize, 0usize);
        let (mut star_p, mut star_s) = (usize::MAX, 0usize);
        while si < s.len() {
            if pi < p.len() && ((p[pi] == b'?' && s[si] != b'/') || p[pi] == s[si]) {
                pi += 1;
                si += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star_p = pi;
                star_s = si;
                pi += 1;
            } else if star_p != usize::MAX && s[star_s] != b'/' {
                star_s += 1;
                si = star_s;
                pi = star_p + 1;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' { pi += 1; }
        return pi == p.len();
    }

    let m = s.len();
    let mut dp = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    dp[0] = true;
    let mut pi = 0usize;
    while pi < p.len() {
        for v in next.iter_mut() { *v = false; }
        if p[pi..].starts_with(b"**/") {
            let mut seen = false;
            for j in 0..=m {
                if dp[j] {
                    next[j] = true;
                    seen = true;
                }
                if seen && j > 0 && s[j - 1] == b'/' {
                    next[j] = true;
                }
            }
            pi += 3;
        } else if p[pi..].starts_with(b"**") {
            let mut seen = false;
            for j in 0..=m {
                if dp[j] { seen = true; }
                next[j] = seen;
            }
            pi += 2;
        } else if p[pi] == b'*' {
            let mut seen = false;
            for j in 0..=m {
                if dp[j] { seen = true; }
                next[j] = seen;
                if j < m && s[j] == b'/' { seen = false; }
            }
            pi += 1;
        } else if p[pi] == b'?' {
            for j in 0..m {
                if dp[j] && s[j] != b'/' { next[j + 1] = true; }
            }
            pi += 1;
        } else {
            let c = p[pi];
            for j in 0..m {
                if dp[j] && s[j] == c { next[j + 1] = true; }
            }
            pi += 1;
        }
        std::mem::swap(&mut dp, &mut next);
        if !dp.iter().any(|x| *x) { return false; }
    }
    dp[m]
}

/// JSON with comments and trailing commas, as wrangler reads it, turned into plain JSON.
fn plain_json(src: &str) -> String {
    let b = src.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'"' {
            let start = i;
            i += 1;
            while i < b.len() && b[i] != b'"' { i += if b[i] == b'\\' { 2 } else { 1 }; }
            i = (i + 1).min(b.len());
            out.extend_from_slice(&b[start..i]);
        } else if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' { i += 1; }
        } else if b[i..].starts_with(b"/*") {
            i += 2;
            while i < b.len() && !b[i..].starts_with(b"*/") { i += 1; }
            i = (i + 2).min(b.len());
        } else {
            if b[i] == b'}' || b[i] == b']' {
                let end = out.iter().rposition(|c| !c.is_ascii_whitespace()).unwrap_or(0);
                if end > 0 && out[end] == b',' { out.truncate(end); }
            }
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}


fn is_static_worker_first_pattern(pat: &str) -> bool {
    let p = pat.trim().to_ascii_lowercase();
    if p.is_empty() || p.starts_with('!') || !p.contains('*') { return false; }
    for prefix in ["/_click/", "/_astro/", "/images/", "/fonts/", "/assets/"] {
        if p.starts_with(prefix) { return true; }
    }
    for ext in [".css", ".js", ".mjs", ".wasm", ".webp", ".avif", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico"] {
        if p.ends_with(ext) { return true; }
    }
    false
}

fn cf_pattern_matches(pattern: &str, url_path: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() { return false; }
    if pat == "/*" { return url_path.starts_with('/'); }
    // Cloudflare run_worker_first supports '*' wildcards matching any characters including '/'
    let pb = pat.as_bytes();
    let sb = url_path.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s) = (usize::MAX, 0usize);
    while si < sb.len() {
        if pi < pb.len() && pb[pi] == sb[si] {
            pi += 1;
            si += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
            star_p = pi;
            star_s = si;
            pi += 1;
        } else if star_p != usize::MAX {
            star_s += 1;
            si = star_s;
            pi = star_p + 1;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' { pi += 1; }
    pi == pb.len()
}

fn parse_toml_run_worker_first(text: &str) -> (bool, Vec<String>) {
    let mut in_assets = false;
    let mut in_array = false;
    let mut arr_buf = String::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        if !in_array && line.starts_with('[') {
            let table = line.trim_start_matches('[').split(']').next().unwrap_or("").trim();
            in_assets = table == "assets";
            continue;
        }
        if in_array {
            arr_buf.push(' ');
            arr_buf.push_str(line);
            if line.contains(']') {
                in_array = false;
                break;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue; };
        let key = k.trim();
        let val = v.trim();
        if (in_assets && key == "run_worker_first") || key == "assets.run_worker_first" {
            if val == "true" { return (true, Vec::new()); }
            if val.starts_with('[') {
                arr_buf.push_str(val);
                if !val.contains(']') { in_array = true; } else { break; }
            }
        }
    }
    let mut pats = Vec::new();
    let bytes = arr_buf.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                if bytes[i] == b'\\' && i + 1 < bytes.len() { i += 2; } else { i += 1; }
            }
            if i <= bytes.len() {
                pats.push(String::from_utf8_lossy(&bytes[start..i]).to_string());
            }
            if i < bytes.len() { i += 1; }
        } else {
            i += 1;
        }
    }
    (false, pats)
}

/// Audit Cloudflare Workers config (`wrangler.json` / `wrangler.jsonc` / `wrangler.toml`) for static-asset
/// routing inefficiencies (`run_worker_first` invoking the Worker for immutable/static files).
pub fn cloudflare_worker_efficiency(project_dir: &str, rels: &[String]) -> Vec<AuditFinding> {
    let mut findings = Vec::new();
    for name in ["wrangler.json", "wrangler.jsonc", "wrangler.toml"] {
        let path = format!("{}/{}", project_dir, name);
        if !std::path::Path::new(&path).is_file() { continue; }
        let Ok(raw) = std::fs::read_to_string(&path) else { return findings; };
        let text = crate::config::strip_bom(&raw);
        let (all_true, patterns): (bool, Vec<String>) = if name != "wrangler.toml" {
            let Ok(config) = serde_json::from_str::<serde_json::Value>(&plain_json(text)) else { return findings; };
            if !config["pages_build_output_dir"].is_null() { return findings; }
            if !config["assets"].is_object() { return findings; }
            let rwf = &config["assets"]["run_worker_first"];
            if rwf.as_bool() == Some(true) {
                (true, Vec::new())
            } else if let Some(arr) = rwf.as_array() {
                (false, arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
            } else {
                (false, Vec::new())
            }
        } else {
            if text.lines().any(|l| l.trim_start().starts_with("pages_build_output_dir")) { return findings; }
            parse_toml_run_worker_first(text)
        };

        if all_true {
            findings.push(warn(
                "cf-worker-first",
                format!("{}: assets.run_worker_first = true invokes the Worker for every static asset (CSS, JS, images, fonts, WASM). List only dynamic/HTML/API routes or exclude static assets with '!' so Cloudflare Static Assets serves them at zero Worker CPU.", name),
            ));
            return findings;
        }
        if patterns.is_empty() { return findings; }

        let negations: Vec<&str> = patterns.iter().filter_map(|p| p.strip_prefix('!')).collect();
        let positive_static: Vec<&str> = patterns.iter()
            .filter(|p| is_static_worker_first_pattern(p))
            .map(|s| s.as_str())
            .filter(|p| !negations.iter().any(|neg| cf_pattern_matches(neg, p)))
            .collect();
        if !positive_static.is_empty() {
            let sample = positive_static.iter().take(4).copied().collect::<Vec<&str>>().join(", ");
            findings.push(warn(
                "cf-worker-first",
                format!("{}: assets.run_worker_first routes static asset pattern(s) ({}) through the Worker instead of serving them directly from Cloudflare Static Assets.", name, sample),
            ));
        }

        if patterns.iter().any(|p| p == "/*") {
            let uncovered: Vec<String> = rels.iter()
                .filter(|r| r.starts_with("_click/") && !r.ends_with(".br") && !r.ends_with(".gz"))
                .map(|r| format!("/{}", r))
                .filter(|url| !negations.iter().any(|neg| cf_pattern_matches(neg, url)))
                .collect();
            if !uncovered.is_empty() {
                let sample = uncovered.iter().take(3).cloned().collect::<Vec<String>>().join(", ");
                findings.push(warn(
                    "cf-worker-first",
                    format!("{}: assets.run_worker_first includes \"/*\" without excluding built static asset(s) ({}). Add \"!/_click/*\" so Cloudflare serves them without Worker invocations or CPU.", name, sample),
                ));
            }
        }
        return findings;
    }
    findings
}

/// Whether the wrangler config deploys to Workers, which reads `.assetsignore`. Cloudflare Pages does not.
/// False without a config, or with one that cannot be read: then no file counts as excluded.
pub fn is_workers_project(project_dir: &str) -> bool {
    // The order in which wrangler looks for its config
    for name in ["wrangler.json", "wrangler.jsonc", "wrangler.toml"] {
        let path = format!("{}/{}", project_dir, name);
        if !std::path::Path::new(&path).is_file() { continue; }
        let Ok(text) = std::fs::read_to_string(&path) else { return false; };
        let text = crate::config::strip_bom(&text);
        if name != "wrangler.toml" {
            let Ok(config) = serde_json::from_str::<serde_json::Value>(&plain_json(text)) else { return false; };
            return config["pages_build_output_dir"].is_null() && (config["assets"].is_object() || config["main"].is_string());
        }
        let (mut workers, mut top) = (false, true);
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                top = false;
                let table = line.trim_start_matches('[').split(']').next().unwrap_or("").trim();
                if table == "assets" { workers = true; }
            } else if top {
                let Some((key, _)) = line.split_once('=') else { continue; };
                match key.split('.').next().unwrap_or("").trim().trim_matches('"') {
                    "pages_build_output_dir" => return false,
                    "assets" | "main" => workers = true,
                    _ => {}
                }
            }
        }
        return workers;
    }
    false
}

/// An `.assetsignore` pattern that `assets_ignored` does not evaluate: `[...]`, escapes, and `**` inside a name.
fn is_unsure_pattern(pattern: &str) -> bool {
    pattern.contains(|c| c == '[' || c == '\\') || pattern.split('/').any(|seg| seg.contains("**") && seg != "**")
}

/// Whether `.assetsignore` (gitignore syntax) surely keeps the output file `rel` out of the upload. A line that
/// `is_unsure_pattern` excludes nothing, and a `!` line may bring back every file excluded before it.
pub fn assets_ignored(ignore: &str, rel: &str) -> bool {
    let mut ignored = false;
    for raw in ignore.lines() {
        let pattern = raw.trim_end();
        if pattern.is_empty() || pattern.starts_with('#') { continue; }
        if pattern.starts_with('!') { ignored = false; continue; }
        if ignored || is_unsure_pattern(pattern) { continue; }
        let dir_only = pattern.ends_with('/');
        let pattern = pattern.trim_end_matches('/');
        let rooted = pattern.contains('/');
        let pattern = pattern.trim_start_matches('/').as_bytes();
        // The file itself and each folder above it
        let mut ends: Vec<usize> = rel.match_indices('/').map(|(at, _)| at).collect();
        if !dir_only { ends.push(rel.len()); }
        ignored = ends.iter().any(|end| {
            let path = &rel[..*end];
            let name = if rooted { path } else { path.rsplit('/').next().unwrap_or(path) };
            glob_matches(pattern, name.as_bytes())
        });
    }
    ignored
}

/// Size findings for everything in `staging` that a deploy uploads, largest file first.
pub fn asset_sizes(project_dir: &str, staging: &str, deploy_target: &str) -> Result<Vec<AuditFinding>, String> {
    let mut files: Vec<String> = Vec::new();
    crate::builder::collect_files_no_symlinks(staging, true, &mut files)?;
    let ignore = std::fs::read_to_string(format!("{}/.assetsignore", staging)).unwrap_or_default();
    let workers = is_workers_project(project_dir);
    let unsure = ignore.lines().any(|l| l.starts_with('!') || (!l.starts_with('#') && is_unsure_pattern(l)));
    let mut found: Vec<(u64, AuditFinding)> = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(staging).unwrap_or(file).trim_start_matches('/');
        let bytes = std::fs::metadata(file.as_str()).map_err(|e| format!("stat {}: {}", file, e))?.len();
        let Some(mut f) = asset_size_finding(rel, bytes, deploy_target) else { continue; };
        let ignored = assets_ignored(&ignore, rel);
        if ignored && workers { continue; }
        if ignored {
            f.message.push_str("; .assetsignore lists it, but only Workers reads that file, and no wrangler config here has \"assets\" or \"main\" without \"pages_build_output_dir\"");
        } else if workers && unsure {
            f.message.push_str("; Click does not count on .assetsignore lines with !, [...], \\ or ** inside a name, so list the file by its path at the end if it is not uploaded");
        }
        found.push((bytes, f));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(found.into_iter().map(|(_, f)| f).collect())
}

fn turnstile_message(place: &str) -> String {
    format!("{}: turnstile.ready() throws when api.js loads with async or defer (Turnstile error 3857); use ?onload=callback or the script's load event", place)
}

fn focusout_finding(place: &str) -> AuditFinding {
    warn("webkit-focusout-close", format!("{}: a focusout or blur handler closes its menu when relatedTarget is null. Safari does not focus a clicked button or link, so mousedown closes the menu before the click arrives and the click is lost. Use if (e.relatedTarget && !el.contains(e.relatedTarget)) close(), and close on outside clicks with document.addEventListener(\"pointerdown\", e => {{ if (!el.contains(e.target)) close() }})", place))
}

fn redirect_finding(place: &str) -> AuditFinding {
    warn("worker-redirect-error", format!("{}: redirect: \"error\" throws a TypeError in Cloudflare workerd; use redirect: \"manual\" and reject 3xx responses", place))
}

/// Local files that a script names in its imports, the WebAssembly files it names, and whether it loads
/// anything that cannot be read from its text.
struct ScriptDeps { imports: Vec<String>, wasm: Vec<String>, unknown: bool }

fn script_deps(js: &str) -> ScriptDeps {
    let b = js.as_bytes();
    let mut deps = ScriptDeps { imports: Vec::new(), wasm: Vec::new(), unknown: false };
    let quoted = |at: usize| -> Option<String> {
        let q = *b.get(at)?;
        if !matches!(q, b'"' | b'\'' | b'`') { return None; }
        js[at + 1..].find(q as char).map(|end| js[at + 1..at + 1 + end].to_string())
    };
    for word in ["import", "from"] {
        for at in word_offsets(js, word) {
            if at > 0 && b[at - 1] == b'.' { continue; }
            let mut i = skip_ws(b, at + word.len());
            let call = word == "import" && b.get(i) == Some(&b'(');
            if call { i = skip_ws(b, i + 1); }
            match quoted(i) {
                Some(spec) if spec.starts_with('.') || spec.starts_with('/') => { if !spec.contains("${") { deps.imports.push(spec); } else { deps.unknown = true; } }
                // Prose may say `from "x"`; only an import can load something else
                // (`node:` modules are for the same loader outside a browser)
                Some(spec) => { if word == "import" && !spec.starts_with("node:") { deps.unknown = true; } }
                None => { if call { deps.unknown = true; } }
            }
        }
    }
    for (at, _) in js.match_indices(".wasm") {
        let end = at + 5;
        if !matches!(b.get(end), Some(b'"') | Some(b'\'') | Some(b'`') | Some(b'?')) { continue; }
        let Some(start) = js[..at].rfind(|c| matches!(c, '"' | '\'' | '`')) else { continue; };
        deps.wasm.push(js[start + 1..end].to_string());
    }
    deps
}

/// Uncompressed JavaScript and WebAssembly of one page. None for scripts that only a browser can resolve.
fn page_weight(staging: &str, cfg: &SiteConfig, rel: &str, html: &str, known: &mut HashMap<String, (usize, ScriptDeps)>) -> Result<(Option<usize>, Option<usize>), String> {
    let (mut js, mut wasm, mut unknown) = (0usize, 0usize, false);
    let mut queue: Vec<String> = Vec::new();
    let mut wasm_files: Vec<String> = Vec::new();
    let is_file = |f: &str| std::path::Path::new(&format!("{}/{}", staging, f)).is_file();
    let mut note = |deps: &ScriptDeps, from: &str, queue: &mut Vec<String>, unknown: &mut bool| {
        if deps.unknown { *unknown = true; }
        for spec in &deps.imports {
            match script_file(from, spec, cfg) { Some(f) if is_file(&f) => queue.push(f), _ => *unknown = true }
        }
        for spec in &deps.wasm {
            // `new URL("x.wasm", import.meta.url)` starts at the script, `fetch("x.wasm")` at the page
            let hit = [from, rel].iter().filter_map(|base| script_file(base, spec, cfg)).find(|f| is_file(f));
            if let Some(f) = hit { if !wasm_files.contains(&f) { wasm_files.push(f); } }
        }
    };
    for (src, inline) in security::live_scripts(html) {
        if src.is_empty() {
            js += inline.len();
            note(&script_deps(&inline), rel, &mut queue, &mut unknown);
            continue;
        }
        match script_file(rel, &src, cfg) { Some(f) if is_file(&f) => queue.push(f), _ => unknown = true }
    }
    if html.contains(" data-click-wasm=\"") {
        for (_, attrs, _) in security::tokenize_open_tags(html, false) {
            if let Some((_, src)) = attrs.iter().find(|(k, _)| k == "data-click-wasm") {
                if let Some(f) = script_file(rel, src, cfg) { queue.push(f); }
            }
        }
    }
    let binder = crate::wasm::binder_path();
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(file) = queue.pop() {
        if !seen.insert(file.clone()) { continue; }
        if !known.contains_key(&file) {
            let text = read_lossy(&format!("{}/{}", staging, file))?;
            // The binder loads only the modules named in `data-click-wasm`, which are in the queue already
            let deps = if format!("/{}", file) == binder { ScriptDeps { imports: Vec::new(), wasm: Vec::new(), unknown: false } } else { script_deps(&text) };
            known.insert(file.clone(), (text.len(), deps));
        }
        if let Some((bytes, deps)) = known.get(&file) {
            js += *bytes;
            note(deps, &file, &mut queue, &mut unknown);
        }
    }
    for f in &wasm_files { wasm += std::fs::metadata(format!("{}/{}", staging, f)).map(|m| m.len() as usize).unwrap_or(0); }
    Ok(if unknown { (None, None) } else { (Some(js), Some(wasm)) })
}

/// Fill in `js_bytes` and `wasm_bytes` of every page, and compare them with `build.js_budget_bytes`.
pub fn weigh_pages(staging: &str, cfg: &SiteConfig, pages: &mut Vec<crate::builder::BuiltPage>) -> Result<Vec<AuditFinding>, String> {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut known: HashMap<String, (usize, ScriptDeps)> = HashMap::new();
    for page in pages.iter_mut() {
        let html = read_lossy(&page.out_path)?;
        if html.contains("<script") {
            let rel = page.out_path.strip_prefix(staging).unwrap_or(&page.out_path).trim_start_matches('/').to_string();
            let (js, wasm) = page_weight(staging, cfg, &rel, &html, &mut known)?;
            page.js_bytes = js;
            page.wasm_bytes = wasm;
        }
        let Some(budget) = cfg.js_budget_bytes else { continue; };
        match page.js_bytes {
            Some(n) if n > budget => findings.push(warn("js-budget", format!("{}: {} B of uncompressed JavaScript exceeds build.js_budget_bytes ({} B)", page.route, n, budget))),
            Some(_) => {}
            None => findings.push(AuditFinding { severity: "info".to_string(), rule: "js-budget".to_string(), message: format!("{}: loads scripts from another site or by a computed address, so build.js_budget_bytes was not checked", page.route) }),
        }
    }
    Ok(findings)
}

/// Interface parts that a script builds by hand although Click has them without JavaScript.
pub fn replaceable_parts(js: &str) -> Vec<&'static str> {
    let jb = js.as_bytes();
    let has = |words: &[&str]| words.iter().any(|w| find_ascii_ci(jb, w.as_bytes()).is_some());
    let mut found: Vec<&'static str> = Vec::new();
    if !has(&["addeventlistener", "onclick"]) { return found; }
    let toggles = has(&["aria-expanded", "classlist.toggle", "classlist.add", ".hidden=", ".hidden ="]);
    if toggles && has(&["accordion", "faq-", "faq_", ".faq"]) { found.push("accordion (<ClickAccordion>)"); }
    if has(&["role=\"tab\"", "role='tab'", "role=tab]", "aria-selected"]) && has(&["tabpanel", "tablist", "role=\"tab\"", "role='tab'", "role=tab]", "data-tab"]) { found.push("tabs (<ClickTabs>)"); }
    if toggles && has(&["hamburger", "mobile-menu", "mobilemenu", "menu-toggle", "menutoggle", "nav-toggle", "navtoggle", "menu-btn", "menu-button", "burger"]) { found.push("mobile menu (<ClickMenu>)"); }
    if has(&["a11y", "accessibility"]) && has(&["fontsize", "font-size", "contrast"]) && has(&["localstorage", "classlist", "dataset", "setattribute"]) { found.push("accessibility options (<ClickA11yDialog>)"); }
    found
}

/// Names that survive minifying, because the library uses them as property names or texts. The first three
/// are heavy for what a page needs from them; the others matter only when they ship twice.
const LIBRARIES: [(&str, bool, &[&str]); 8] = [
    ("zod", true, &["ZodError"]),
    ("tailwind-merge", true, &["conflictingClassGroups"]),
    ("framer-motion", true, &["framerAppearId", "data-framer-appear-id", "whileInView"]),
    ("react-dom", false, &["__reactFiber$"]),
    ("three.js", false, &["__THREE__"]),
    ("gsap", false, &["GreenSock", "_gsap"]),
    ("jquery", false, &["jQuery.fn.init", "jQuery requires a window"]),
    ("lodash", false, &["__lodash_hash_undefined__"]),
];

/// Bytes in statements of 200 characters or more, by digest. Bundles that contain the same library share them.
fn long_statements(js: &str) -> HashMap<String, usize> {
    let mut found: HashMap<String, usize> = HashMap::new();
    if js.len() < 8192 { return found; }
    for part in js.split(|c| c == ';' || c == '\n') {
        if part.len() >= 200 { found.insert(std::crypto::sha256::str(part)[..24].to_string(), part.len()); }
    }
    found
}

fn info(rule: &str, message: String) -> AuditFinding {
    AuditFinding { severity: "info".to_string(), rule: rule.to_string(), message }
}

/// `js-replaceable`, `js-duplicate-lib` and `wasm-unused` over the scripts that browsers get.
fn client_script_findings(rels: &[String], prefix: &str, cfg: &SiteConfig, pages: &[(String, String)]) -> Result<Vec<AuditFinding>, String> {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let own = |rel: &str| cfg.generated_scripts.iter().any(|g| g.strip_prefix(cfg.base_path.as_str()).unwrap_or(g).trim_start_matches('/') == rel);
    let mut scripts: Vec<(String, String)> = Vec::new();
    for rel in rels {
        if has_ext(rel, &["js", "mjs"]) && !own(rel) && rel != "_worker.js" && !rel.starts_with("_worker.js/") {
            scripts.push((format!("/{}", rel), read_lossy(&format!("{}{}", prefix, rel))?));
        }
    }
    for (rel, html) in pages {
        for (_, inline) in security::live_scripts(html) { if !inline.trim().is_empty() { scripts.push((format!("/{} inline script", rel), inline)); } }
    }
    // The same inline script on every page is one finding
    let mut reported: HashSet<String> = HashSet::new();
    for (place, js) in &scripts {
        let parts = replaceable_parts(js);
        if parts.is_empty() { continue; }
        let digest = std::crypto::sha256::str(js);
        if !reported.insert(digest) { continue; }
        findings.push(info("js-replaceable", format!("{}: seems to build {} by hand; Click has this without JavaScript", place, parts.join(", "))));
    }

    let files: Vec<&(String, String)> = scripts.iter().filter(|(p, _)| !p.ends_with(" inline script")).collect();
    let mut named: HashSet<String> = HashSet::new();
    for (name, heavy, signs) in LIBRARIES {
        let hits: Vec<String> = files.iter().filter(|(_, js)| signs.iter().any(|s| js.contains(*s))).map(|(p, _)| p.clone()).collect();
        if hits.is_empty() || (!heavy && hits.len() < 2) { continue; }
        for h in &hits { if hits.len() > 1 { named.insert(h.clone()); } }
        let place = format!("{}{}", hits.iter().take(4).cloned().collect::<Vec<String>>().join(", "), if hits.len() > 4 { format!(" and {} more", hits.len() - 4) } else { String::new() });
        findings.push(info("js-duplicate-lib", if hits.len() > 1 { format!("{} is in {} client scripts: {}. Load one shared copy", name, hits.len(), place) }
            else { format!("{}: contains {}, a large library for browsers; do this work at build time or with a small function", place, name) }));
    }
    let statements: Vec<HashMap<String, usize>> = files.iter().map(|(_, js)| long_statements(js)).collect();
    for i in 0..files.len() {
        for j in i + 1..files.len() {
            if statements[i].is_empty() || statements[j].is_empty() { continue; }
            if named.contains(&files[i].0) && named.contains(&files[j].0) { continue; }
            let shared: usize = statements[i].iter().filter(|(k, _)| statements[j].contains_key(*k)).map(|(_, n)| *n).sum();
            if shared >= 10 * 1024 { findings.push(info("js-duplicate-lib", format!("{} and {} contain the same {} B of code; move it into one shared file", files[i].0, files[j].0, shared))); }
        }
    }

    for m in &cfg.wasm_modules {
        let alias = format!("/{}.mjs", m.name);
        let hashed = format!("/{}.", m.name);
        let names = |text: &str| text.contains(alias.as_str()) || text.match_indices(hashed.as_str()).any(|(at, _)| {
            let rest = &text[at + hashed.len()..];
            rest.len() > 12 && rest.as_bytes()[..12].iter().all(|b| b.is_ascii_hexdigit()) && (rest[12..].starts_with(".mjs") || rest[12..].starts_with(".wasm"))
        });
        if !pages.iter().any(|(_, html)| names(html)) && !scripts.iter().any(|(_, js)| names(js)) {
            findings.push(warn("wasm-unused", format!("[wasm] {} ({}) is compiled, but no page or script loads /_click/{}.mjs", m.name, m.src, m.name)));
        }
    }
    Ok(findings)
}

fn is_ico_magic(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] == 0x00 && b[1] == 0x00 && b[2] == 0x01 && b[3] == 0x00
}

fn is_png_magic(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47
}

fn is_webp_magic(b: &[u8]) -> bool {
    b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP"
}

fn is_jpeg_magic(b: &[u8]) -> bool {
    b.len() >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF
}

fn is_svg_text(text: &str) -> bool {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('<') { return false; }
    let tb = trimmed.as_bytes();
    let head = &tb[..tb.len().min(64)];
    if find_ascii_ci(head, b"<!doctype html").is_some() || find_ascii_ci(head, b"<html").is_some() {
        return false;
    }
    let mut pos = 0usize;
    while pos < tb.len() {
        let Some(rel) = find_ascii_ci(&tb[pos..], b"<svg") else { return false; };
        let after = pos + rel + 4;
        if after == tb.len() || matches!(tb[after], b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/') {
            return true;
        }
        pos = after;
    }
    false
}

fn is_svg_magic(b: &[u8]) -> bool {
    let slice = &b[..b.len().min(4096)];
    if slice.is_empty() || slice.contains(&0) { return false; }
    let slice = slice.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(slice);
    match std::str::from_utf8(slice) {
        Ok(text) => is_svg_text(text),
        Err(_) => {
            let text = String::from_utf8_lossy(slice);
            is_svg_text(&text)
        }
    }
}

fn describe_magic(b: &[u8]) -> &'static str {
    if b.is_empty() { return "empty file"; }
    if is_ico_magic(b) { return "ICO"; }
    if is_png_magic(b) { return "PNG"; }
    if is_webp_magic(b) { return "WebP"; }
    if is_jpeg_magic(b) { return "JPEG"; }
    if b.len() >= 6 && (&b[..6] == b"GIF87a" || &b[..6] == b"GIF89a") { return "GIF"; }
    if is_svg_magic(b) { return "SVG"; }
    let head = &b[..b.len().min(256)];
    if find_ascii_ci(head, b"<!doctype html").is_some() || find_ascii_ci(head, b"<html").is_some() {
        return "HTML";
    }
    "unknown/invalid format"
}

fn icon_ext(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = name.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("ico") { Some("ico") }
    else if ext.eq_ignore_ascii_case("png") { Some("png") }
    else if ext.eq_ignore_ascii_case("svg") { Some("svg") }
    else if ext.eq_ignore_ascii_case("webp") { Some("webp") }
    else if ext.eq_ignore_ascii_case("jpg") { Some("jpg") }
    else if ext.eq_ignore_ascii_case("jpeg") { Some("jpeg") }
    else { None }
}

fn magic_matches_ext(ext: &str, bytes: &[u8]) -> bool {
    match ext {
        "ico" => is_ico_magic(bytes),
        "png" => is_png_magic(bytes),
        "svg" => is_svg_magic(bytes),
        "webp" => is_webp_magic(bytes),
        "jpg" | "jpeg" => is_jpeg_magic(bytes),
        _ => true,
    }
}

fn is_regular_file(path: &str) -> bool {
    std::fs::symlink_metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

fn read_magic_head(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("read {}: {}", path, e))?;
    let mut buf = Vec::with_capacity(4096);
    f.take(4096).read_to_end(&mut buf).map_err(|e| format!("read {}: {}", path, e))?;
    Ok(buf)
}

fn is_not_found_rel(rel: &str) -> bool {
    rel == "404.html" || rel.ends_with("/404.html") || rel == "404/index.html" || rel.ends_with("/404/index.html")
}

fn is_locale_segment(seg: &str) -> bool {
    let mut parts = seg.split('-');
    let Some(lang) = parts.next() else { return false; };
    if !(lang.len() == 2 || lang.len() == 3) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(region) => {
            parts.next().is_none()
                && (2..=4).contains(&region.len())
                && region.bytes().all(|b| b.is_ascii_alphanumeric())
        }
    }
}

fn find_homepage<'a>(pages: &'a [(String, String)]) -> Option<&'a (String, String)> {
    if let Some(p) = pages.iter().find(|(r, _)| r == "index.html" || r == "index.htm") {
        return Some(p);
    }
    if let Some(p) = pages.iter().find(|(r, _)| {
        if let Some((seg, rest)) = r.split_once('/') {
            (rest == "index.html" || rest == "index.htm") && is_locale_segment(seg)
        } else {
            false
        }
    }) {
        return Some(p);
    }
    pages.iter().find(|(r, _)| {
        if r.contains('/') || is_not_found_rel(r) { return false; }
        let stem = r.strip_suffix(".html").or_else(|| r.strip_suffix(".htm")).unwrap_or("");
        is_locale_segment(stem)
    })
}

fn local_icon_file(page: &str, href: &str, cfg: &SiteConfig) -> Option<String> {
    let href = href.trim();
    if href.is_empty() || href.starts_with("//") { return None; }
    let prefix: String = href.chars().take(8).map(|c| c.to_ascii_lowercase()).collect();
    if prefix.starts_with("data:") || prefix.starts_with("http:") || prefix.starts_with("https:") {
        return None;
    }
    let path = href.split(|c| c == '?' || c == '#').next().unwrap_or("");
    if path.is_empty() { return None; }
    if let Some(colon) = path.find(':') {
        if !path[..colon].contains('/') { return None; }
    }
    let path = if !cfg.base_path.is_empty() {
        path.strip_prefix(cfg.base_path.as_str()).filter(|p| p.starts_with('/')).unwrap_or(path)
    } else {
        path
    };
    let full = crate::port::resolve_url_path(&format!("/{}", page), path);
    let norm = security::normalize_request_path(&full)?;
    let rel = norm.trim_start_matches('/');
    if rel.is_empty() { return None; }
    Some(rel.to_string())
}

/// Favicon integrity guard over staged HTML output and icon files.
/// Checks:
/// - `favicon-ico-missing` (warn): `/favicon.ico` missing when built site has a homepage.
/// - `favicon-ico-invalid` (error): `favicon.ico` exists but does not start with ICO magic `00 00 01 00`.
/// - `favicon-link-missing` (warn): homepage HTML has no `<link rel="...icon...">` tag.
/// - `favicon-apple-touch-format` (error): `<link rel="apple-touch-icon">` points to a non-PNG format or non-PNG bytes.
/// - `favicon-link-broken` (error): local icon / apple-touch-icon link to an image extension is missing or has mismatched magic bytes.
pub fn favicon_integrity(project_dir: &str, staging: &str, cfg: &SiteConfig, pages: &[(String, String)]) -> Result<Vec<AuditFinding>, String> {
    if pages.is_empty() { return Ok(Vec::new()); }
    let mut findings: Vec<AuditFinding> = Vec::new();
    let staging_root = staging.trim_end_matches('/');
    let homepage = find_homepage(pages);

    // Cache file magic headers by staged relative path so multi-page sites read each icon once.
    let mut magic_cache: HashMap<String, Option<Vec<u8>>> = HashMap::new();

    // 1 & 2. Check /favicon.ico presence and ICO magic bytes (00 00 01 00).
    let staged_ico = format!("{}/favicon.ico", staging_root);
    let public_ico = if !project_dir.is_empty() && !cfg.public_dir.is_empty() {
        format!("{}/{}/favicon.ico", project_dir.trim_end_matches('/'), cfg.public_dir.trim_matches('/'))
    } else {
        String::new()
    };
    let fallback_public_ico = if !project_dir.is_empty() && cfg.public_dir.trim_matches('/') != "public" {
        format!("{}/public/favicon.ico", project_dir.trim_end_matches('/'))
    } else {
        String::new()
    };
    let ico_path = if is_regular_file(&staged_ico) {
        Some(staged_ico.as_str())
    } else if !public_ico.is_empty() && is_regular_file(&public_ico) {
        Some(public_ico.as_str())
    } else if !fallback_public_ico.is_empty() && is_regular_file(&fallback_public_ico) {
        Some(fallback_public_ico.as_str())
    } else {
        None
    };

    match ico_path {
        Some(p) => {
            let bytes = read_magic_head(p)?;
            if p == staged_ico.as_str() {
                magic_cache.insert("favicon.ico".to_string(), Some(bytes.clone()));
            }
            if !is_ico_magic(&bytes) {
                findings.push(error(
                    "favicon-ico-invalid",
                    format!("/favicon.ico is not a valid ICO file (expected magic bytes 00 00 01 00, found {}); convert it to a real ICO instead of renaming another format", describe_magic(&bytes)),
                ));
            }
        }
        None => {
            if homepage.is_some() {
                findings.push(warn(
                    "favicon-ico-missing",
                    format!("/favicon.ico is missing from the built output; add a valid ICO file at {}/favicon.ico", cfg.public_dir),
                ));
            }
        }
    }

    let mut load_staged_magic = |rel_path: &str| -> Result<Option<Vec<u8>>, String> {
        if let Some(cached) = magic_cache.get(rel_path) {
            return Ok(cached.clone());
        }
        let full = format!("{}/{}", staging_root, rel_path);
        let fallback = if !project_dir.is_empty() && cfg.public_dir.trim_matches('/') != "public" {
            format!("{}/public/{}", project_dir.trim_end_matches('/'), rel_path)
        } else {
            String::new()
        };
        let res = if is_regular_file(&full) {
            Some(read_magic_head(&full)?)
        } else if !fallback.is_empty() && is_regular_file(&fallback) {
            Some(read_magic_head(&fallback)?)
        } else {
            None
        };
        magic_cache.insert(rel_path.to_string(), res.clone());
        Ok(res)
    };

    // Group per-page link errors so a shared layout issue is reported once with page count.
    let mut grouped_order: Vec<(String, String)> = Vec::new();
    let mut grouped: HashMap<(String, String), (String, usize, String)> = HashMap::new();
    let mut record_group = |rule: &str, key: String, page_rel: &str, detail: String| {
        let map_key = (rule.to_string(), key);
        if let Some(entry) = grouped.get_mut(&map_key) {
            entry.1 += 1;
        } else {
            grouped_order.push(map_key.clone());
            grouped.insert(map_key, (page_rel.to_string(), 0, detail));
        }
    };

    // Iterate homepage first so shared layout findings cite the homepage as the primary page.
    let mut ordered_pages: Vec<&(String, String)> = Vec::with_capacity(pages.len());
    if let Some(home) = homepage {
        ordered_pages.push(home);
        for p in pages {
            if p.0 != home.0 { ordered_pages.push(p); }
        }
    } else {
        for p in pages { ordered_pages.push(p); }
    }

    let mut home_has_icon_link = false;

    for (page_rel, html) in ordered_pages {
        let is_home = homepage.map(|(h, _)| h == page_rel).unwrap_or(false);
        let (tags, inert) = security::tokenize_with_inert(html, false);
        for (i, (tag, attrs, _)) in tags.iter().enumerate() {
            if inert[i] || tag != "link" { continue; }
            let get_attr = |name: &str| -> String {
                attrs.iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| security::decode_html_entities(v).trim().to_string())
                    .unwrap_or_default()
            };
            let rel_attr = get_attr("rel");
            if rel_attr.is_empty() { continue; }
            let is_icon = rel_attr.split_ascii_whitespace().any(|t| t.eq_ignore_ascii_case("icon"));
            let is_apple_touch = rel_attr.split_ascii_whitespace().any(|t| {
                t.eq_ignore_ascii_case("apple-touch-icon") || t.eq_ignore_ascii_case("apple-touch-icon-precomposed")
            });
            if !is_icon && !is_apple_touch { continue; }

            let href = get_attr("href");
            if is_home && is_icon && !href.is_empty() {
                home_has_icon_link = true;
            }
            if href.is_empty() { continue; }

            let type_attr = get_attr("type");
            let local_rel = local_icon_file(page_rel, &href, cfg);

            // 4. apple-touch-icon must be a PNG.
            if is_apple_touch {
                let lower_prefix: String = href.chars().take(16).map(|c| c.to_ascii_lowercase()).collect();
                let mut apple_bad: Option<String> = None;
                if lower_prefix.starts_with("data:") {
                    if !lower_prefix.starts_with("data:image/png") {
                        apple_bad = Some(format!("<link rel=\"{}\" href=\"data:...\"> must be PNG, not non-PNG data URI", rel_attr));
                    }
                } else {
                    let path_part = href.split(|c| c == '?' || c == '#').next().unwrap_or("");
                    let name = path_part.rsplit('/').next().unwrap_or(path_part);
                    if let Some((_, ext)) = name.rsplit_once('.') {
                        if !ext.is_empty() && !ext.eq_ignore_ascii_case("png") {
                            apple_bad = Some(format!("<link rel=\"{}\" href=\"{}\"> must be a PNG file (found .{}); iOS ignores non-PNG apple-touch-icon formats", rel_attr, href, ext));
                        }
                    }
                    if apple_bad.is_none() && !type_attr.is_empty() && !type_attr.eq_ignore_ascii_case("image/png") {
                        apple_bad = Some(format!("<link rel=\"{}\" href=\"{}\"> declares type=\"{}\", expected image/png", rel_attr, href, type_attr));
                    }
                    if apple_bad.is_none() {
                        if let Some(ref rel_path) = local_rel {
                            if let Some(bytes) = load_staged_magic(rel_path)? {
                                if !is_png_magic(&bytes) {
                                    apple_bad = Some(format!("<link rel=\"{}\" href=\"{}\"> must be a PNG (expected magic bytes 89 50 4E 47, found {})", rel_attr, href, describe_magic(&bytes)));
                                }
                            }
                        }
                    }
                }
                if let Some(detail) = apple_bad {
                    let key = local_rel.clone().unwrap_or_else(|| href.clone());
                    record_group("favicon-apple-touch-format", key, page_rel, detail);
                }
            }

            // 5. Local icon / apple-touch-icon links with an image extension must exist and match magic bytes.
            if let Some(ref rel_path) = local_rel {
                if let Some(ext) = icon_ext(rel_path) {
                    match load_staged_magic(rel_path)? {
                        None => {
                            let detail = format!("favicon link '{}' resolves to /{}, which does not exist in the built output", href, rel_path);
                            record_group("favicon-link-broken", format!("missing:{}", rel_path), page_rel, detail);
                        }
                        Some(bytes) => {
                            if !magic_matches_ext(ext, &bytes) {
                                let detail = format!("favicon link '{}' resolves to /{} (.{}), but file content is {}", href, rel_path, ext, describe_magic(&bytes));
                                record_group("favicon-link-broken", format!("magic:{}", rel_path), page_rel, detail);
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Homepage must declare a <link rel="...icon..."> tag.
    if let Some((home_rel, _)) = homepage {
        if !home_has_icon_link {
            findings.push(warn(
                "favicon-link-missing",
                format!("/{}: homepage has no <link rel=\"icon\"> tag; declare a favicon link in <head>", home_rel),
            ));
        }
    }

    for key in grouped_order {
        if let Some((first_page, extra, detail)) = grouped.remove(&key) {
            let place = if extra == 0 {
                format!("/{}", first_page)
            } else if extra == 1 {
                format!("/{} (and 1 more page)", first_page)
            } else {
                format!("/{} (and {} more pages)", first_page, extra)
            };
            findings.push(error(&key.0, format!("{}: {}", place, detail)));
        }
    }

    Ok(findings)
}
