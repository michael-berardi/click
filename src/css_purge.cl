// Sound, cascade-preserving per-page CSS tree-shaker written in Clack.
// - Pre-parses shared CSS into a reusable AST (ParsedCss) for zero per-page re-parsing (A3).
// - Lock-free ScriptRefs identifier index for zero parallel mutex contention (A4).
// - Decodes full HTML entities (including numeric &#34;, &#x22;, etc.) via crate::security.
// - Bounds nested selector recursion (M8) to prevent stack overflow DoS.
// - Preserves CSS cascade order strictly (M9): never strips @media/@supports around
//   @keyframes/@font-face, never moves @font-face before @import/@charset, never drops
//   empty @layer blocks or reorders layers, merges only strictly adjacent identical
//   @media/@supports blocks without @layer, and supports opt-in Zero-JS @keyframes pruning (B6).
// - Generic & provider-neutral (zero site-specific rules).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use crate::security;

pub struct DomTokens {
    pub classes: HashSet<String>,
    pub ids: HashSet<String>,
    pub tags: HashSet<String>,
    /// Names that the site's own scripts can add at runtime.
    pub scripts: Option<Arc<ScriptRefs>>,
    pub inline_script: String,
}

/// Classes that mark a runtime state. They are missing from static HTML by design, so a selector is never
/// dropped because of them; the rest of the selector still has to match.
const STATE_CLASSES: [&str; 25] = [
    "is-visible", "in-view", "visible", "active", "open", "scrolled", "is-active", "is-open", "is-scrolled", "is-in-view",
    "inview", "is-inview", "in-viewport", "revealed", "is-revealed", "is-shown", "animated", "is-animated", "aos-init", "aos-animate",
    "rv-in", "reveal-in", "has-entered", "is-in-viewport", "animate-in",
];

/// Text of the site's local scripts, for sites that opt into JavaScript or WebAssembly. A class or id that a
/// script names must keep its CSS although no static page has it.
/// Populated once before parallel page compilation so standard identifier lookups are 100% lock-free (A4).
pub struct ScriptRefs {
    text: String,
    binary: String,
    tokens: Arc<HashSet<String>>,
    /// Fallback cache ONLY for punctuated class names or `.wasm` binary substring lookups; never locked while scanning.
    extra_known: Mutex<HashMap<String, bool>>,
}

/// Script text plus what its string escapes stand for: `'w-1\/2'`, `"is\x2dopen"`, `"caf\u00e9"`. The second
/// round resolves a CSS escape inside a string, as in `querySelector('.md\\:flex')`.
fn with_unescaped(text: String) -> String {
    let mut out = text.clone();
    let mut last = text;
    for _ in 0..2 {
        if !last.contains('\\') { break; }
        last = unescape_js(&last);
        out.push('\n');
        out.push_str(&last);
    }
    out
}

fn unescape_js(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let rb = rest.as_bytes();
        if rb.is_empty() { break; }
        let step = if rb[0] < 0x80 { 1 } else if (rb[0] & 0xE0) == 0xC0 { 2 } else if (rb[0] & 0xF0) == 0xE0 { 3 } else if (rb[0] & 0xF8) == 0xF0 { 4 } else { 1 };
        let step = step.min(rb.len());
        let c = rest[..step].chars().next().unwrap_or(' ');
        rest = &rest[step..];
        let hex = match c {
            'x' => rest.get(..2).map(|h| (h, 2)),
            'u' if rest.starts_with('{') => rest.find('}').map(|e| (&rest[1..e], e + 1)),
            'u' => rest.get(..4).map(|h| (h, 4)),
            _ => None,
        };
        let decoded = hex.filter(|(h, _)| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|(h, len)| u32::from_str_radix(h, 16).ok().and_then(|n| char::from_u32(n)).map(|ch| (ch, len)));
        if let Some((ch, len)) = decoded { out.push(ch); rest = &rest[len..]; }
        else if matches!(c, 'n' | 'r' | 't' | 'b' | 'f' | 'v' | '0') { out.push(' '); }
        else if c != '\n' { out.push(c); }
    }
    out.push_str(rest);
    out
}

fn index_ident_tokens(text: &str) -> HashSet<String> {
    let mut tokens: HashSet<String> = HashSet::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        while i < n && !is_ident_char(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < n && is_ident_char(bytes[i]) {
            i += 1;
        }
        if i > start {
            if let Ok(tok) = std::str::from_utf8(&bytes[start..i]) {
                tokens.insert(tok.to_string());
            }
        }
    }
    tokens
}

impl ScriptRefs {
    pub fn new(text: String, binary: String) -> ScriptRefs {
        let unesc = with_unescaped(text);
        let tokens = Arc::new(index_ident_tokens(unesc.as_str()));
        ScriptRefs {
            text: unesc,
            binary,
            tokens,
            extra_known: Mutex::new(HashMap::new()),
        }
    }

    fn names(&self, name: &str) -> bool {
        if name.is_empty() {
            return true;
        }
        // Fast O(1) lock-free path for standard identifier tokens
        if self.tokens.contains(name) {
            return true;
        }
        let pure_ident = name.bytes().all(is_ident_char);
        if pure_ident && self.binary.is_empty() {
            return false;
        }
        // Check fallback memo without holding mutex during scan
        {
            let known = self.extra_known.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&hit) = known.get(name) {
                return hit;
            }
        }
        let hit = (!pure_ident && contains_ident_token(&self.text, name))
            || (!self.binary.is_empty() && self.binary.contains(name));
        {
            let mut known = self.extra_known.lock().unwrap_or_else(|e| e.into_inner());
            known.insert(name.to_string(), hit);
        }
        hit
    }
}

impl DomTokens {
    fn script_names(&self, name: &str) -> bool {
        match &self.scripts {
            Some(s) => (!self.inline_script.is_empty() && contains_ident_token(&self.inline_script, name)) || s.names(name),
            None => false,
        }
    }

    fn may_have_class(&self, name: &str) -> bool {
        self.classes.contains(name) || STATE_CLASSES.contains(&name) || self.script_names(name)
    }

    fn may_have_id(&self, name: &str) -> bool {
        self.ids.contains(name) || self.script_names(name)
    }
}

fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0C
}

fn starts_with_ci(bytes: &[u8], pos: usize, lit: &[u8]) -> bool {
    if pos + lit.len() > bytes.len() {
        return false;
    }
    bytes[pos..pos + lit.len()].eq_ignore_ascii_case(lit)
}

fn ends_with_ci(bytes: &[u8], lit: &[u8]) -> bool {
    if bytes.len() < lit.len() {
        return false;
    }
    bytes[bytes.len() - lit.len()..].eq_ignore_ascii_case(lit)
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

/// Extract all tag names, class tokens, and IDs from compiled HTML (skipping <style>/<script> bodies).
pub fn extract_dom_tokens(html: &str) -> DomTokens {
    let mut classes: HashSet<String> = HashSet::new();
    let mut ids: HashSet<String> = HashSet::new();
    let mut tags: HashSet<String> = HashSet::new();
    let bytes = html.as_bytes();
    let n = bytes.len();
    let mut i: usize = 0;

    while i < n {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if i + 3 < n && bytes[i + 1] == b'!' && bytes[i + 2] == b'-' && bytes[i + 3] == b'-' {
            i += 4;
            while i + 2 < n && !(bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>') {
                i += 1;
            }
            if i + 2 < n { i += 3; }
            continue;
        }
        if i + 1 >= n || bytes[i + 1] == b'/' || bytes[i + 1] == b'!' || bytes[i + 1] == b'?' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < n && !is_ascii_ws(bytes[j]) && bytes[j] != b'>' && bytes[j] != b'/' {
            j += 1;
        }
        let tag_raw = &html[i + 1..j];
        let is_style = tag_raw.eq_ignore_ascii_case("style");
        let is_script = !is_style && tag_raw.eq_ignore_ascii_case("script");
        if !tag_raw.is_empty() {
            if tag_raw.bytes().all(|b| !b.is_ascii_uppercase()) {
                if !tags.contains(tag_raw) {
                    tags.insert(tag_raw.to_string());
                }
            } else {
                tags.insert(tag_raw.to_ascii_lowercase());
            }
        }

        while j < n {
            while j < n && (is_ascii_ws(bytes[j]) || bytes[j] == b'/') {
                j += 1;
            }
            if j >= n || bytes[j] == b'>' {
                if j < n { j += 1; }
                break;
            }
            let k_start = j;
            while j < n && !is_ascii_ws(bytes[j]) && bytes[j] != b'=' && bytes[j] != b'>' && bytes[j] != b'/' {
                j += 1;
            }
            let k_end = j;
            while j < n && is_ascii_ws(bytes[j]) {
                j += 1;
            }
            let mut val_start = j;
            let mut val_end = j;
            if j < n && bytes[j] == b'=' {
                j += 1;
                while j < n && is_ascii_ws(bytes[j]) {
                    j += 1;
                }
                if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    val_start = j;
                    while j < n && bytes[j] != q {
                        j += 1;
                    }
                    val_end = j;
                    if j < n { j += 1; }
                } else {
                    val_start = j;
                    while j < n && !is_ascii_ws(bytes[j]) && bytes[j] != b'>' {
                        j += 1;
                    }
                    val_end = j;
                }
            }
            if k_end > k_start && val_end > val_start {
                let k = &html[k_start..k_end];
                if k.eq_ignore_ascii_case("class") {
                    let raw_v = &html[val_start..val_end];
                    if raw_v.contains('&') {
                        let v = security::decode_html_entities(raw_v);
                        for tok in v.split_whitespace() {
                            if !tok.is_empty() && !classes.contains(tok) {
                                classes.insert(tok.to_string());
                            }
                        }
                    } else {
                        for tok in raw_v.split_whitespace() {
                            if !tok.is_empty() && !classes.contains(tok) {
                                classes.insert(tok.to_string());
                            }
                        }
                    }
                } else if k.eq_ignore_ascii_case("id") {
                    let raw_v = &html[val_start..val_end];
                    if raw_v.contains('&') {
                        let v = security::decode_html_entities(raw_v).trim().to_string();
                        if !v.is_empty() {
                            ids.insert(v);
                        }
                    } else {
                        let v = raw_v.trim();
                        if !v.is_empty() && !ids.contains(v) {
                            ids.insert(v.to_string());
                        }
                    }
                }
            }
        }

        if is_style {
            while j < n {
                if bytes[j] == b'<' && starts_with_ci(bytes, j, b"</style") {
                    break;
                }
                j += 1;
            }
        } else if is_script {
            while j < n {
                if bytes[j] == b'<' && starts_with_ci(bytes, j, b"</script") {
                    break;
                }
                j += 1;
            }
        }
        i = j;
    }

    DomTokens { classes, ids, tags, scripts: None, inline_script: String::new() }
}

fn hex_digit(b: u8) -> Option<u32> {
    if b >= b'0' && b <= b'9' { Some((b - b'0') as u32) }
    else if b >= b'a' && b <= b'f' { Some((b - b'a' + 10) as u32) }
    else if b >= b'A' && b <= b'F' { Some((b - b'A' + 10) as u32) }
    else { None }
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b >= 0x80
}

fn parse_css_ident(s: &str, mut pos: usize) -> (String, usize) {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut out = String::new();
    while pos < n {
        let b = bytes[pos];
        if b == b'\\' {
            pos += 1;
            if pos >= n { break; }
            if hex_digit(bytes[pos]).is_some() {
                let mut val: u32 = 0;
                let mut cnt = 0;
                while pos < n && cnt < 6 {
                    if let Some(d) = hex_digit(bytes[pos]) {
                        val = val * 16 + d;
                        pos += 1;
                        cnt += 1;
                    } else {
                        break;
                    }
                }
                if pos < n && is_ascii_ws(bytes[pos]) {
                    pos += 1;
                }
                if let Some(ch) = char::from_u32(val) {
                    out.push(ch);
                }
            } else if pos < n {
                let step = if bytes[pos] < 0x80 { 1 } else if (bytes[pos] & 0xE0) == 0xC0 { 2 } else if (bytes[pos] & 0xF0) == 0xE0 { 3 } else if (bytes[pos] & 0xF8) == 0xF0 { 4 } else { 1 };
                let end = (pos + step).min(n);
                out.push_str(&s[pos..end]);
                pos = end;
            } else {
                break;
            }
        } else if is_ident_char(b) {
            if b < 0x80 {
                out.push(b as char);
                pos += 1;
            } else {
                let step = if (b & 0xE0) == 0xC0 { 2 } else if (b & 0xF0) == 0xE0 { 3 } else if (b & 0xF8) == 0xF0 { 4 } else { 1 };
                let end = (pos + step).min(n);
                out.push_str(&s[pos..end]);
                pos = end;
            }
        } else {
            break;
        }
    }
    (out, pos)
}

pub fn split_selectors(list: &str) -> Vec<&str> {
    let bytes = list.as_bytes();
    let n = bytes.len();
    let mut out: Vec<&str> = Vec::new();
    let mut start = 0;
    let mut i = 0;
    let mut paren: usize = 0;
    let mut bracket: usize = 0;
    let mut in_str: u8 = 0;

    while i < n {
        let b = bytes[i];
        if in_str != 0 {
            if b == b'\\' && i + 1 < n { i += 2; continue; }
            if b == in_str { in_str = 0; }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < n { i += 2; continue; }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            if i + 1 < n { i += 2; }
            continue;
        }
        if b == b'"' || b == b'\'' { in_str = b; i += 1; continue; }
        if b == b'(' { paren += 1; }
        else if b == b')' && paren > 0 { paren -= 1; }
        else if b == b'[' { bracket += 1; }
        else if b == b']' && bracket > 0 { bracket -= 1; }
        else if b == b',' && paren == 0 && bracket == 0 {
            let seg = list[start..i].trim();
            if !seg.is_empty() { out.push(seg); }
            start = i + 1;
        }
        i += 1;
    }
    let last = list[start..].trim();
    if !last.is_empty() { out.push(last); }
    out
}

pub fn strip_css_comments(s: &str) -> String {
    if !s.contains("/*") {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i = 0;
    let mut in_str: u8 = 0;
    while i < n {
        let b = bytes[i];
        if in_str != 0 {
            out.push(b);
            if b == b'\\' && i + 1 < n { i += 1; out.push(bytes[i]); }
            else if b == in_str { in_str = 0; }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' { in_str = b; out.push(b); i += 1; continue; }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            if i + 1 < n { i += 2; }
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Pre-analyzed CSS selector for O(1) per-page matching without re-tokenizing CSS (A3).
struct PreparsedSelector {
    raw: String,
    always_keep: bool,
    always_drop: bool,
    req_classes: Vec<String>,
    req_ids: Vec<String>,
    is_where_groups: Vec<Vec<PreparsedSelector>>,
}

impl PreparsedSelector {
    fn parse(raw_sel: &str, depth: usize) -> PreparsedSelector {
        if depth >= 16 {
            return PreparsedSelector {
                raw: raw_sel.to_string(),
                always_keep: true,
                always_drop: false,
                req_classes: Vec::new(),
                req_ids: Vec::new(),
                is_where_groups: Vec::new(),
            };
        }
        let owned;
        let trimmed = if raw_sel.contains("/*") {
            owned = strip_css_comments(raw_sel);
            owned.trim()
        } else {
            raw_sel.trim()
        };
        if trimmed.is_empty() {
            return PreparsedSelector {
                raw: raw_sel.to_string(),
                always_keep: false,
                always_drop: true,
                req_classes: Vec::new(),
                req_ids: Vec::new(),
                is_where_groups: Vec::new(),
            };
        }
        if trimmed.contains('&') {
            return PreparsedSelector {
                raw: raw_sel.to_string(),
                always_keep: true,
                always_drop: false,
                req_classes: Vec::new(),
                req_ids: Vec::new(),
                is_where_groups: Vec::new(),
            };
        }

        let mut req_classes: Vec<String> = Vec::new();
        let mut req_ids: Vec<String> = Vec::new();
        let mut is_where_groups: Vec<Vec<PreparsedSelector>> = Vec::new();

        let bytes = trimmed.as_bytes();
        let n = bytes.len();
        let mut i: usize = 0;
        let mut paren: usize = 0;
        let mut bracket: usize = 0;
        let mut in_str: u8 = 0;

        while i < n {
            let b = bytes[i];
            if in_str != 0 {
                if b == b'\\' && i + 1 < n { i += 2; continue; }
                if b == in_str { in_str = 0; }
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < n { i += 2; continue; }
            if b == b'"' || b == b'\'' { in_str = b; i += 1; continue; }

            if b == b'[' { bracket += 1; i += 1; continue; }
            if b == b']' { if bracket > 0 { bracket -= 1; } i += 1; continue; }
            if bracket > 0 { i += 1; continue; }

            if b == b'(' {
                if paren == 0 {
                    let mut pdepth = 1;
                    let mut j = i + 1;
                    let mut q: u8 = 0;
                    while j < n && pdepth > 0 {
                        let cb = bytes[j];
                        if q != 0 {
                            if cb == b'\\' && j + 1 < n { j += 2; continue; }
                            if cb == q { q = 0; }
                        } else {
                            if cb == b'\\' && j + 1 < n { j += 2; continue; }
                            if cb == b'"' || cb == b'\'' { q = cb; }
                            else if cb == b'(' { pdepth += 1; }
                            else if cb == b')' { pdepth -= 1; }
                        }
                        j += 1;
                    }
                    if pdepth != 0 {
                        return PreparsedSelector {
                            raw: raw_sel.to_string(),
                            always_keep: true,
                            always_drop: false,
                            req_classes: Vec::new(),
                            req_ids: Vec::new(),
                            is_where_groups: Vec::new(),
                        };
                    }
                    if ends_with_ci(&bytes[..i], b":is") || ends_with_ci(&bytes[..i], b":where") {
                        let inner = &trimmed[i + 1..j.saturating_sub(1)];
                        let branches = split_selectors(inner);
                        if !branches.is_empty() {
                            let parsed_branches: Vec<PreparsedSelector> = branches
                                .into_iter()
                                .map(|br| PreparsedSelector::parse(br, depth + 1))
                                .collect();
                            is_where_groups.push(parsed_branches);
                        }
                    }
                    i = j;
                    continue;
                }
                paren += 1;
                i += 1;
                continue;
            }
            if b == b')' { if paren > 0 { paren -= 1; } i += 1; continue; }
            if paren > 0 { i += 1; continue; }

            if b == b'.' {
                let (cls, next) = parse_css_ident(trimmed, i + 1);
                if !cls.is_empty() && !req_classes.contains(&cls) {
                    req_classes.push(cls);
                }
                i = next;
                continue;
            }
            if b == b'#' {
                let (id, next) = parse_css_ident(trimmed, i + 1);
                if !id.is_empty() && !req_ids.contains(&id) {
                    req_ids.push(id);
                }
                i = next;
                continue;
            }
            i += 1;
        }

        PreparsedSelector {
            raw: raw_sel.to_string(),
            always_keep: false,
            always_drop: false,
            req_classes,
            req_ids,
            is_where_groups,
        }
    }

    fn matches(&self, dom: &DomTokens) -> bool {
        if self.always_drop {
            return false;
        }
        if self.always_keep {
            return true;
        }
        for c in &self.req_classes {
            if !dom.may_have_class(c.as_str()) {
                return false;
            }
        }
        for id in &self.req_ids {
            if !dom.may_have_id(id.as_str()) {
                return false;
            }
        }
        for group in &self.is_where_groups {
            if !group.is_empty() && !group.iter().any(|br| br.matches(dom)) {
                return false;
            }
        }
        true
    }
}

pub fn find_matching_brace(bytes: &[u8], open_pos: usize) -> Option<usize> {
    let n = bytes.len();
    let mut i = open_pos + 1;
    let mut depth: usize = 1;
    let mut in_str: u8 = 0;

    while i < n {
        let b = bytes[i];
        if in_str != 0 {
            if b == b'\\' && i + 1 < n { i += 2; continue; }
            if b == in_str { in_str = 0; }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < n { i += 2; continue; }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            if i + 1 < n { i += 2; }
            continue;
        }
        if b == b'"' || b == b'\'' { in_str = b; i += 1; continue; }
        if b == b'{' { depth += 1; }
        else if b == b'}' {
            depth -= 1;
            if depth == 0 { return Some(i); }
        }
        i += 1;
    }
    None
}

fn extract_at_rule_name(prelude: &str) -> String {
    let s = prelude.trim_start();
    if !s.starts_with('@') { return String::new(); }
    let mut name = String::new();
    for ch in s[1..].chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            name.push(ch.to_ascii_lowercase());
        } else {
            break;
        }
    }
    name
}

fn extract_keyframe_name(prelude: &str) -> (String, bool) {
    let s = prelude.trim();
    let rest = if let Some(after) = s.strip_prefix('@') {
        let mut idx = 0;
        for b in after.bytes() {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                idx += 1;
            } else {
                break;
            }
        }
        after[idx..].trim()
    } else {
        return (String::new(), false);
    };
    let clean_owned;
    let raw = if rest.contains("/*") {
        clean_owned = strip_css_comments(rest);
        clean_owned.trim()
    } else {
        rest
    };
    let has_escape = raw.contains('\\');
    let name = raw.trim_matches('"').trim_matches('\'').trim().to_string();
    (name, has_escape)
}

fn extract_font_family_raw(inner: &str) -> (String, bool) {
    if let Some(fp) = find_ascii_ci(inner.as_bytes(), 0, b"font-family:") {
        let after = inner[fp + 12..].trim_start();
        let end = after.find(';').unwrap_or(after.len());
        let raw = after[..end].trim();
        let has_escape = raw.contains('\\');
        let cleaned = raw.trim_matches('"').trim_matches('\'').to_string();
        return (cleaned, has_escape);
    }
    (String::new(), false)
}

/// Collapse ASCII whitespace in an `@media`/`@supports` prelude outside quoted strings
/// while preserving UTF-8 characters so identical adjacent blocks merge cleanly.
fn normalize_at_prelude(prelude: &str) -> String {
    let mut out = String::with_capacity(prelude.len());
    let mut prev_ws = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in prelude.trim().chars() {
        if let Some(q) = quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            prev_ws = false;
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            out.push(ch);
            prev_ws = false;
        } else if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn contains_ident_token(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() { return true; }
    let hb = haystack.as_bytes();
    let ib = ident.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack[pos..].find(ident) {
        let abs = pos + rel;
        let before_ok = abs == 0 || !is_ident_char(hb[abs - 1]);
        let after = abs + ib.len();
        let after_ok = after >= hb.len() || !is_ident_char(hb[after]);
        if before_ok && after_ok {
            return true;
        }
        // Advance by one whole character so the next slice never lands inside a UTF-8 sequence.
        let b0 = ib.first().copied().unwrap_or(0);
        pos = abs + if b0 < 0x80 { 1 } else if (b0 & 0xE0) == 0xC0 { 2 } else if (b0 & 0xF0) == 0xE0 { 3 } else if (b0 & 0xF8) == 0xF0 { 4 } else { 1 };
    }
    false
}

/// Page text that decides which @font-face (and on Zero-JS pages, @keyframes) rules survive.
struct RefIndex {
    raw: String,
    lower: String,
    font_families: HashMap<String, bool>,
    prune_keyframes: bool,
    keyframes_used: HashMap<String, bool>,
}

impl RefIndex {
    fn build(items: &[CssItem], raw: String, prune_keyframes: bool) -> RefIndex {
        let mut families: HashSet<String> = HashSet::new();
        let mut kf_names: HashSet<String> = HashSet::new();
        for it in items {
            match it {
                CssItem::FontFace { family, has_escape, .. } => {
                    if !*has_escape && !family.is_empty() {
                        families.insert(family.to_ascii_lowercase());
                    }
                }
                CssItem::Keyframes { name, has_escape, .. } => {
                    if prune_keyframes && !*has_escape && !name.is_empty() {
                        kf_names.insert(name.clone());
                    }
                }
                CssItem::Rule { .. } | CssItem::Conditional { .. } => {}
            }
        }

        let lower = if families.is_empty() { String::new() } else { raw.to_ascii_lowercase() };
        let mut font_families: HashMap<String, bool> = HashMap::new();
        for fam in families {
            let used = lower.contains(fam.as_str());
            font_families.insert(fam, used);
        }
        let mut keyframes_used: HashMap<String, bool> = HashMap::new();
        if prune_keyframes {
            for kf in kf_names {
                let used = contains_ident_token(raw.as_str(), kf.as_str());
                keyframes_used.insert(kf, used);
            }
        }
        RefIndex {
            raw: if prune_keyframes { raw } else { String::new() },
            lower,
            font_families,
            prune_keyframes,
            keyframes_used,
        }
    }

    fn uses_font(&self, family: &str) -> bool {
        let key = family.to_ascii_lowercase();
        match self.font_families.get(&key) {
            Some(used) => *used,
            None => self.lower.contains(key.as_str()),
        }
    }

    fn uses_keyframe(&self, name: &str) -> bool {
        if !self.prune_keyframes {
            return true;
        }
        match self.keyframes_used.get(name) {
            Some(used) => *used,
            None => contains_ident_token(self.raw.as_str(), name),
        }
    }
}

/// Pre-parsed CSS AST node (built once per shared stylesheet, evaluated per page with zero re-parsing).
enum AstNode {
    Stmt { key: String, text: String },
    Raw { text: String },
    Keyframes { name: String, has_escape: bool, text: String },
    FontFace { family: String, has_escape: bool, text: String },
    Layer { prelude: String, children: Vec<AstNode> },
    Conditional {
        prelude: String,
        norm_prelude: String,
        mergeable: bool,
        children: Vec<AstNode>,
    },
    VerbatimAt { key: String, text: String },
    StyleRule {
        selectors: Vec<PreparsedSelector>,
        body: String,
        body_trimmed: String,
    },
}

/// Pre-parsed stylesheet AST for fast multi-page CSS purging (A3).
pub struct ParsedCss {
    nodes: Vec<AstNode>,
    fallback_raw: Option<String>,
}

impl ParsedCss {
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.fallback_raw.as_ref().map(|s| s.trim().is_empty()).unwrap_or(true)
    }
}

fn parse_ast_nodes(css: &str, depth: usize) -> Result<Vec<AstNode>, ()> {
    if depth > 16 {
        return Ok(vec![AstNode::Raw { text: css.to_string() }]);
    }
    let bytes = css.as_bytes();
    let n = bytes.len();
    let mut nodes: Vec<AstNode> = Vec::new();
    let mut i: usize = 0;

    while i < n {
        while i < n {
            if is_ascii_ws(bytes[i]) {
                i += 1;
            } else if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
                if i + 1 < n { i += 2; }
            } else {
                break;
            }
        }
        if i >= n { break; }

        let rule_start = i;
        let mut in_str: u8 = 0;
        let mut found_brace: Option<usize> = None;
        let mut found_semi: Option<usize> = None;

        while i < n {
            let b = bytes[i];
            if in_str != 0 {
                if b == b'\\' && i + 1 < n { i += 2; continue; }
                if b == in_str { in_str = 0; }
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < n { i += 2; continue; }
            if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
                if i + 1 < n { i += 2; }
                continue;
            }
            if b == b'"' || b == b'\'' { in_str = b; i += 1; continue; }
            if b == b'{' { found_brace = Some(i); break; }
            if b == b';' { found_semi = Some(i); break; }
            i += 1;
        }

        if let Some(semi) = found_semi {
            let stmt = css[rule_start..=semi].trim();
            if !stmt.is_empty() {
                nodes.push(AstNode::Stmt {
                    key: format!("S:{}", stmt),
                    text: format!("{}\n", stmt),
                });
            }
            i = semi + 1;
            continue;
        }

        let Some(open_b) = found_brace else {
            let rem = css[rule_start..].trim();
            if !rem.is_empty() {
                nodes.push(AstNode::Raw { text: rem.to_string() });
            }
            break;
        };

        let Some(close_b) = find_matching_brace(bytes, open_b) else {
            return Err(());
        };

        let prelude = css[rule_start..open_b].trim();
        let inner = &css[open_b + 1..close_b];
        i = close_b + 1;

        if prelude.starts_with('@') {
            let at_name = extract_at_rule_name(prelude);
            if at_name == "keyframes" || at_name == "-webkit-keyframes" {
                let (kf_name, has_esc) = extract_keyframe_name(prelude);
                nodes.push(AstNode::Keyframes {
                    name: kf_name,
                    has_escape: has_esc,
                    text: format!("{}{{{}}}\n", prelude, inner),
                });
            } else if at_name == "font-face" {
                let (fam, has_esc) = extract_font_family_raw(inner);
                nodes.push(AstNode::FontFace {
                    family: fam,
                    has_escape: has_esc,
                    text: format!("{}{{{}}}\n", prelude, inner),
                });
            } else if at_name == "layer" {
                let children = parse_ast_nodes(inner, depth + 1)?;
                nodes.push(AstNode::Layer {
                    prelude: prelude.to_string(),
                    children,
                });
            } else if matches!(
                at_name.as_str(),
                "media" | "supports" | "container" | "scope" | "document"
            ) {
                let children = parse_ast_nodes(inner, depth + 1)?;
                let mergeable = at_name == "media" || at_name == "supports";
                nodes.push(AstNode::Conditional {
                    prelude: prelude.to_string(),
                    norm_prelude: if mergeable { normalize_at_prelude(prelude) } else { String::new() },
                    mergeable,
                    children,
                });
            } else {
                nodes.push(AstNode::VerbatimAt {
                    key: format!("V:{}:{}", prelude, inner.trim()),
                    text: format!("{}{{{}}}\n", prelude, inner),
                });
            }
        } else {
            let selectors: Vec<PreparsedSelector> = split_selectors(prelude)
                .into_iter()
                .map(|s| PreparsedSelector::parse(s, 0))
                .collect();
            nodes.push(AstNode::StyleRule {
                selectors,
                body: inner.to_string(),
                body_trimmed: inner.trim().to_string(),
            });
        }
    }

    Ok(nodes)
}

/// Pre-parse CSS once into a reusable AST so multi-page purging avoids repeated CSS tokenization (A3).
pub fn parse_css(css: &str) -> ParsedCss {
    if css.trim().is_empty() {
        return ParsedCss { nodes: Vec::new(), fallback_raw: None };
    }
    match parse_ast_nodes(css, 0) {
        Ok(nodes) => ParsedCss { nodes, fallback_raw: None },
        Err(()) => ParsedCss { nodes: Vec::new(), fallback_raw: Some(css.to_string()) },
    }
}

/// Kind of item emitted inside a CSS block so cascade order is preserved strictly in-place.
enum CssItem {
    /// Verbatim statement/rule (dedup key empty = never dedup, or non-empty for exact same-block dedup)
    Rule { key: String, first_wins: bool, text: String },
    /// @media / @supports / @container block; adjacent identical @media/@supports without @layer merge cleanly (B6)
    Conditional {
        key: String,
        prelude: String,
        norm_prelude: String,
        mergeable: bool,
        inner: String,
        text: String,
    },
    /// @keyframes rule, kept in-place (last-wins dedup; pruned only when `prune_keyframes` is enabled on Zero-JS pages)
    Keyframes { name: String, has_escape: bool, text: String },
    /// @font-face rule kept in-place (never moved ahead of @import; pruned only if unescaped family unreferenced)
    FontFace { family: String, has_escape: bool, text: String },
}

fn eval_ast_nodes(nodes: &[AstNode], dom: &DomTokens, out: &mut Vec<CssItem>) {
    for node in nodes {
        match node {
            AstNode::Stmt { key, text } => {
                out.push(CssItem::Rule {
                    key: key.clone(),
                    first_wins: true,
                    text: text.clone(),
                });
            }
            AstNode::Raw { text } => {
                out.push(CssItem::Rule {
                    key: String::new(),
                    first_wins: false,
                    text: text.clone(),
                });
            }
            AstNode::Keyframes { name, has_escape, text } => {
                out.push(CssItem::Keyframes {
                    name: name.clone(),
                    has_escape: *has_escape,
                    text: text.clone(),
                });
            }
            AstNode::FontFace { family, has_escape, text } => {
                out.push(CssItem::FontFace {
                    family: family.clone(),
                    has_escape: *has_escape,
                    text: text.clone(),
                });
            }
            AstNode::Layer { prelude, children } => {
                // Never drop an empty @layer name {} or reorder layers (layer order is declared on first sight!)
                let mut inner_items = Vec::new();
                eval_ast_nodes(children, dom, &mut inner_items);
                let rendered_inner = render_items_in_place(&inner_items, None);
                out.push(CssItem::Rule {
                    key: String::new(),
                    first_wins: false,
                    text: format!("{}{{{}}}\n", prelude, rendered_inner),
                });
            }
            AstNode::Conditional { prelude, norm_prelude, mergeable, children } => {
                let mut inner_items = Vec::new();
                eval_ast_nodes(children, dom, &mut inner_items);
                let rendered_inner = render_items_in_place(&inner_items, None);
                if !rendered_inner.trim().is_empty() {
                    let has_layer = find_ascii_ci(rendered_inner.as_bytes(), 0, b"@layer").is_some();
                    let key = if has_layer {
                        String::new()
                    } else {
                        format!("M:{}:{}", prelude, rendered_inner.trim())
                    };
                    let text = format!("{}{{{}}}\n", prelude, rendered_inner);
                    out.push(CssItem::Conditional {
                        key,
                        prelude: prelude.clone(),
                        norm_prelude: if *mergeable && !has_layer { norm_prelude.clone() } else { String::new() },
                        mergeable: *mergeable && !has_layer,
                        inner: rendered_inner,
                        text,
                    });
                }
            }
            AstNode::VerbatimAt { key, text } => {
                out.push(CssItem::Rule {
                    key: key.clone(),
                    first_wins: false,
                    text: text.clone(),
                });
            }
            AstNode::StyleRule { selectors, body, body_trimmed } => {
                let mut kept: Vec<&str> = Vec::new();
                for sel in selectors {
                    if sel.matches(dom) {
                        kept.push(sel.raw.as_str());
                    }
                }
                if !kept.is_empty() {
                    let sel_str = kept.join(",");
                    let full = format!("{}{{{}}}\n", sel_str, body);
                    out.push(CssItem::Rule {
                        key: format!("R:{}:{}", sel_str, body_trimmed),
                        first_wins: false,
                        text: full,
                    });
                }
            }
        }
    }
}

/// Render items strictly in-place using borrowed dedup keys (A3) and merging strictly adjacent
/// identical `@media`/`@supports` blocks without `@layer` (B6).
fn render_items_in_place(items: &[CssItem], refs: Option<&RefIndex>) -> String {
    let mut last_rule_idx: HashMap<&str, usize> = HashMap::with_capacity(items.len());
    let mut last_kf_idx: HashMap<&str, usize> = HashMap::new();
    let mut last_ff_idx: HashMap<&str, usize> = HashMap::new();
    let mut est_cap: usize = 0;

    for (idx, it) in items.iter().enumerate() {
        match it {
            CssItem::Rule { key, first_wins, text } => {
                est_cap += text.len();
                if !key.is_empty() && !*first_wins {
                    last_rule_idx.insert(key.as_str(), idx);
                }
            }
            CssItem::Conditional { key, text, .. } => {
                est_cap += text.len();
                if !key.is_empty() {
                    last_rule_idx.insert(key.as_str(), idx);
                }
            }
            CssItem::Keyframes { text, .. } => {
                est_cap += text.len();
                last_kf_idx.insert(text.as_str(), idx);
            }
            CssItem::FontFace { text, .. } => {
                est_cap += text.len();
                last_ff_idx.insert(text.as_str(), idx);
            }
        }
    }

    let mut seen_first: HashSet<&str> = HashSet::new();
    let mut out = String::with_capacity(est_cap);

    // Pending mergeable @media / @supports run
    let mut pending_prelude: Option<(&str, &str)> = None; // (prelude, norm_prelude)
    let mut pending_inner = String::new();

    let flush_pending = |out: &mut String, pending_prelude: &mut Option<(&str, &str)>, pending_inner: &mut String| {
        if let Some((prelude, _)) = pending_prelude.take() {
            out.push_str(prelude);
            out.push('{');
            out.push_str(pending_inner.as_str());
            out.push_str("}\n");
            pending_inner.clear();
        }
    };

    for (idx, it) in items.iter().enumerate() {
        match it {
            CssItem::Rule { key, first_wins, text } => {
                let emit = if key.is_empty() {
                    true
                } else if *first_wins {
                    seen_first.insert(key.as_str())
                } else {
                    last_rule_idx.get(key.as_str()).copied() == Some(idx)
                };
                if emit {
                    flush_pending(&mut out, &mut pending_prelude, &mut pending_inner);
                    out.push_str(text.as_str());
                }
            }
            CssItem::Conditional { key, prelude, norm_prelude, mergeable, inner, text } => {
                let emit = key.is_empty() || last_rule_idx.get(key.as_str()).copied() == Some(idx);
                if !emit {
                    continue;
                }
                if *mergeable && !norm_prelude.is_empty() {
                    if let Some((_, cur_norm)) = pending_prelude {
                        if cur_norm == norm_prelude.as_str() {
                            pending_inner.push_str(inner.as_str());
                            continue;
                        }
                    }
                    flush_pending(&mut out, &mut pending_prelude, &mut pending_inner);
                    pending_prelude = Some((prelude.as_str(), norm_prelude.as_str()));
                    pending_inner.push_str(inner.as_str());
                } else {
                    flush_pending(&mut out, &mut pending_prelude, &mut pending_inner);
                    out.push_str(text.as_str());
                }
            }
            CssItem::Keyframes { name, has_escape, text } => {
                if last_kf_idx.get(text.as_str()).copied() != Some(idx) {
                    continue;
                }
                if let Some(index) = refs {
                    if index.prune_keyframes && !*has_escape && !name.is_empty() && !index.uses_keyframe(name.as_str()) {
                        continue;
                    }
                }
                flush_pending(&mut out, &mut pending_prelude, &mut pending_inner);
                out.push_str(text.as_str());
            }
            CssItem::FontFace { family, has_escape, text } => {
                if last_ff_idx.get(text.as_str()).copied() != Some(idx) {
                    continue;
                }
                if let Some(index) = refs {
                    if !*has_escape && !family.is_empty() && !index.uses_font(family.as_str()) {
                        continue;
                    }
                }
                flush_pending(&mut out, &mut pending_prelude, &mut pending_inner);
                out.push_str(text.as_str());
            }
        }
    }
    flush_pending(&mut out, &mut pending_prelude, &mut pending_inner);
    out
}

fn build_dom_for_purge(html: &str, keep_classes: &[String], scripts: Option<&Arc<ScriptRefs>>) -> DomTokens {
    let mut dom = extract_dom_tokens(html);
    if let Some(refs) = scripts {
        dom.inline_script = with_unescaped(security::inline_scripts(html).join("\n"));
        dom.scripts = Some(Arc::clone(refs));
    }
    for kc in keep_classes {
        let t = kc.trim().trim_start_matches('.');
        if !t.is_empty() {
            dom.classes.insert(t.to_string());
        }
    }
    dom
}

fn finalize_purged_items(items: &[CssItem], html: &str, prune_keyframes: bool) -> String {
    let mut non_kf_css = String::new();
    for it in items {
        match it {
            CssItem::Rule { text, .. } | CssItem::Conditional { text, .. } => {
                non_kf_css.push_str(text.as_str());
            }
            CssItem::Keyframes { .. } | CssItem::FontFace { .. } => {}
        }
    }
    let refs = RefIndex::build(items, format!("{}\n{}", non_kf_css, html), prune_keyframes);
    render_items_in_place(items, Some(&refs))
}

/// True when `html` contains a non-comment `<link>` tag with a `stylesheet` rel token.
pub fn html_has_external_stylesheet(html: &str) -> bool {
    let b = html.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        if i + 4 <= n && &b[i..i + 4] == b"<!--" {
            if let Some(rel) = find_ascii_ci(b, i + 4, b"-->") {
                i = rel + 3;
                continue;
            }
            break;
        }
        if b[i] == b'<' && i + 5 <= n && b[i + 1..i + 5].eq_ignore_ascii_case(b"link") {
            let after = i + 5;
            if after < n && (is_ascii_ws(b[after]) || b[after] == b'/' || b[after] == b'>') {
                let mut j = after;
                let mut q: u8 = 0;
                while j < n {
                    if q != 0 {
                        if b[j] == q { q = 0; }
                    } else if b[j] == b'"' || b[j] == b'\'' {
                        q = b[j];
                    } else if b[j] == b'>' {
                        break;
                    }
                    j += 1;
                }
                let tag = &html[i..j.min(n)];
                if link_tag_has_stylesheet_rel(tag) {
                    return true;
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn link_tag_has_stylesheet_rel(tag: &str) -> bool {
    let b = tag.as_bytes();
    let n = b.len();
    let mut i = 5usize; // skip `<link`
    while i < n {
        while i < n && (is_ascii_ws(b[i]) || b[i] == b'/') { i += 1; }
        if i >= n || b[i] == b'>' { break; }
        let ns = i;
        while i < n && !is_ascii_ws(b[i]) && b[i] != b'=' && b[i] != b'>' && b[i] != b'/' { i += 1; }
        let name = &tag[ns..i];
        while i < n && is_ascii_ws(b[i]) { i += 1; }
        let mut val = "";
        if i < n && b[i] == b'=' {
            i += 1;
            while i < n && is_ascii_ws(b[i]) { i += 1; }
            if i < n && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < n && b[i] != q { i += 1; }
                val = &tag[vs..i];
                if i < n { i += 1; }
            } else {
                let vs = i;
                while i < n && !is_ascii_ws(b[i]) && b[i] != b'>' { i += 1; }
                val = &tag[vs..i];
            }
        }
        if name.eq_ignore_ascii_case("rel")
            && val.split_ascii_whitespace().any(|tok| tok.eq_ignore_ascii_case("stylesheet"))
        {
            return true;
        }
    }
    false
}

/// Purge multiple pre-parsed CSS chunks against a rendered HTML page without re-parsing CSS (A3, B6).
pub fn purge_parsed_chunks(
    chunks: &[&ParsedCss],
    html: &str,
    keep_classes: &[String],
    scripts: Option<&Arc<ScriptRefs>>,
    prune_keyframes: bool,
    has_external_css: bool,
) -> String {
    if chunks.is_empty() || chunks.iter().all(|c| c.is_empty()) {
        return String::new();
    }
    let dom = build_dom_for_purge(html, keep_classes, scripts);
    let mut items: Vec<CssItem> = Vec::new();
    for chunk in chunks {
        if let Some(raw) = &chunk.fallback_raw {
            // Preserve fallback chunk verbatim in-place AND expose all of its @font-face/@keyframes
            // references to the shared RefIndex across all parsed + fallback chunks.
            items.push(CssItem::Rule {
                key: String::new(),
                first_wins: false,
                text: format!("{}\n", raw),
            });
        } else {
            eval_ast_nodes(&chunk.nodes, &dom, &mut items);
        }
    }
    let has_import = items.iter().any(|it| match it {
        CssItem::Rule { text, .. } | CssItem::Conditional { text, .. } => {
            find_ascii_ci(text.as_bytes(), 0, b"@import").is_some()
        }
        CssItem::Keyframes { .. } | CssItem::FontFace { .. } => false,
    });
    // Strictly prune @keyframes only when requested AND no scripts or external CSS are present
    let do_prune_kf = prune_keyframes
        && dom.scripts.is_none()
        && !has_external_css
        && !has_import
        && !html_has_external_stylesheet(html);
    finalize_purged_items(&items, html, do_prune_kf)
}

/// Purge a single pre-parsed CSS stylesheet against a rendered HTML page (A3, B6).
pub fn purge_parsed_css(
    parsed: &ParsedCss,
    html: &str,
    keep_classes: &[String],
    scripts: Option<&Arc<ScriptRefs>>,
    prune_keyframes: bool,
) -> String {
    purge_parsed_chunks(&[parsed], html, keep_classes, scripts, prune_keyframes, html_has_external_stylesheet(html))
}

/// Tree-shake and cascade-safely deduplicate CSS against a rendered HTML page.
pub fn purge_css(css: &str, html: &str) -> String {
    purge_css_with_keep(css, html, &[])
}

/// Tree-shake CSS while keeping specified dynamic state class tokens (e.g. scroll-driven states).
pub fn purge_css_with_keep(css: &str, html: &str, keep_classes: &[String]) -> String {
    purge_css_with_scripts(css, html, keep_classes, None)
}

/// `purge_css_with_keep` for sites with local scripts: names that a script uses keep their rules.
pub fn purge_css_with_scripts(css: &str, html: &str, keep_classes: &[String], scripts: Option<&Arc<ScriptRefs>>) -> String {
    purge_css_with_scripts_ex(css, html, keep_classes, scripts, false)
}

/// Extended purge supporting opt-in Zero-JS `@keyframes` pruning (B6).
pub fn purge_css_with_scripts_ex(
    css: &str,
    html: &str,
    keep_classes: &[String],
    scripts: Option<&Arc<ScriptRefs>>,
    prune_keyframes: bool,
) -> String {
    if css.trim().is_empty() {
        return String::new();
    }
    let parsed = parse_css(css);
    purge_parsed_css(&parsed, html, keep_classes, scripts, prune_keyframes)
}

/// True when a `unicode-range` descriptor covers basic Latin letters, or the face has none and covers everything.
fn face_covers_latin(block: &str) -> bool {
    let Some(at) = find_ascii_ci(block.as_bytes(), 0, b"unicode-range") else { return true; };
    let rest = block[at + 13..].trim_start().trim_start_matches(':');
    let value = rest.split(|c| c == ';' || c == '}').next().unwrap_or("");
    for part in value.split(',') {
        let p = part.trim();
        let Some(range) = p.strip_prefix("u+").or_else(|| p.strip_prefix("U+")) else { continue; };
        let (first, last) = match range.split_once('-') {
            Some((a, b)) => (a.trim().to_string(), b.trim().to_string()),
            None => (range.replace('?', "0"), range.replace('?', "f")),
        };
        if let (Ok(lo), Ok(hi)) = (u32::from_str_radix(first.as_str(), 16), u32::from_str_radix(last.as_str(), 16)) {
            if lo <= 0x61 && 0x61 <= hi { return true; }
        }
    }
    false
}

/// True when `font-style` is normal or omitted (prefers regular over italic/oblique for auto-preload, B3).
fn face_is_normal_style(block: &str) -> bool {
    let Some(at) = find_ascii_ci(block.as_bytes(), 0, b"font-style") else { return true; };
    let rest = block[at + 10..].trim_start();
    if !rest.starts_with(':') {
        return true;
    }
    let val = rest[1..].split(|c| c == ';' || c == '}').next().unwrap_or("").trim();
    find_ascii_ci(val.as_bytes(), 0, b"italic").is_none()
        && find_ascii_ci(val.as_bytes(), 0, b"oblique").is_none()
}

/// True when `font-weight` is omitted, `normal`, `400`, or a variable range covering `400` (B3).
fn face_covers_weight_400(block: &str) -> bool {
    let Some(at) = find_ascii_ci(block.as_bytes(), 0, b"font-weight") else { return true; };
    let rest = block[at + 11..].trim_start();
    if !rest.starts_with(':') {
        return true;
    }
    let val = rest[1..].split(|c| c == ';' || c == '}').next().unwrap_or("").trim();
    if val.is_empty() || val.eq_ignore_ascii_case("normal") {
        return true;
    }
    let mut nums: Vec<u32> = Vec::new();
    for tok in val.split_whitespace() {
        if tok.eq_ignore_ascii_case("normal") {
            return true;
        }
        if let Ok(n) = tok.parse::<u32>() {
            nums.push(n);
        }
    }
    if nums.len() == 1 {
        nums[0] == 400
    } else if nums.len() >= 2 {
        nums[0] <= 400 && 400 <= nums[1]
    } else {
        true
    }
}

/// Local `.woff2` URLs from `@font-face` rules. Prefers regular-400 Latin faces first (B3),
/// then other Latin faces, and lists non-Latin subsets only when no face covers Latin.
pub fn extract_local_woff2_urls(css: &str) -> Vec<String> {
    let mut latin_regular: Vec<String> = Vec::new();
    let mut latin_other: Vec<String> = Vec::new();
    let mut other_subsets: Vec<String> = Vec::new();
    let bytes = css.as_bytes();
    let mut pos = 0;
    while let Some(start) = find_ascii_ci(bytes, pos, b"@font-face") {
        let Some(open_rel) = css[start..].find('{') else { break; };
        let open_abs = start + open_rel;
        let Some(close_abs) = find_matching_brace(bytes, open_abs) else { break; };
        let block = &css[open_abs + 1..close_abs];
        let is_latin = face_covers_latin(block);
        let is_regular = is_latin && face_is_normal_style(block) && face_covers_weight_400(block);
        let target = if is_regular {
            &mut latin_regular
        } else if is_latin {
            &mut latin_other
        } else {
            &mut other_subsets
        };
        let bbytes = block.as_bytes();
        let mut upos = 0;
        while let Some(urel) = find_ascii_ci(bbytes, upos, b"url(") {
            let ustart = urel + 4;
            if let Some(uend_rel) = block[ustart..].find(')') {
                let raw = block[ustart..ustart + uend_rel]
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if raw.starts_with('/') && !raw.starts_with("//") && ends_with_ci(raw.as_bytes(), b".woff2") {
                    if !target.iter().any(|x| x == raw) {
                        target.push(raw.to_string());
                    }
                }
                upos = ustart + uend_rel + 1;
            } else {
                break;
            }
        }
        pos = close_abs + 1;
    }
    if !latin_regular.is_empty() || !latin_other.is_empty() {
        for u in latin_other {
            if !latin_regular.iter().any(|x| x == &u) {
                latin_regular.push(u);
            }
        }
        latin_regular
    } else {
        other_subsets
    }
}

#[test]
fn test_review_css_purge_prelude_fallback_and_external_css() {
    // UTF-8 + quoted whitespace preserved in normalize_at_prelude
    assert_eq!(
        normalize_at_prelude(r#"@supports  (content:  "a   b")  and  (font-family: "日本語  フォント")"#),
        r#"@supports (content: "a   b") and (font-family: "日本語  フォント")"#
    );

    // Cross-chunk fallback reference collection preserves @font-face & @keyframes referenced by fallback chunk
    let c1 = parse_css("@font-face{font-family:\"Disp\";src:url(/a.woff2)} @keyframes glow{from{opacity:0}to{opacity:1}}");
    let c2 = parse_css(".hero{font-family:\"Disp\";animation:glow 1s; color:red"); // unclosed brace -> fallback_raw
    assert!(c2.fallback_raw.is_some());
    let out = purge_parsed_chunks(&[&c1, &c2], "<div class=\"hero\">hi</div>", &[], None, true, false);
    assert!(out.contains("Disp"), "@font-face dropped despite fallback chunk ref: {}", out);
    assert!(out.contains("@keyframes glow"), "@keyframes dropped despite fallback chunk ref: {}", out);

    // External stylesheet or @import prevents @keyframes pruning
    let c_kf = parse_css("@keyframes extSpin{from{opacity:0}to{opacity:1}} .box{color:red}");
    let out_ext_flag = purge_parsed_chunks(&[&c_kf], "<div class=\"box\"></div>", &[], None, true, true);
    assert!(out_ext_flag.contains("extSpin"), "has_external_css=true must keep @keyframes");
    let out_ext_link = purge_parsed_chunks(
        &[&c_kf],
        "<head><link rel=\"stylesheet\" href=\"/ext.css\"></head><div class=\"box\"></div>",
        &[],
        None,
        true,
        false,
    );
    assert!(out_ext_link.contains("extSpin"), "external <link rel=stylesheet> must keep @keyframes");
    let out_pure_zero_js = purge_parsed_chunks(&[&c_kf], "<div class=\"box\"></div>", &[], None, true, false);
    assert!(!out_pure_zero_js.contains("extSpin"), "unused @keyframes on pure Zero-JS page should prune");
}
