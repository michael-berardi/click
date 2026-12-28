// Sound, cascade-preserving per-page CSS tree-shaker written in Clack.
// - Decodes full HTML entities (including numeric &#34;, &#x22;, etc.) via crate::security.
// - Bounds nested selector recursion (M8) to prevent stack overflow DoS.
// - Preserves CSS cascade order strictly (M9): never strips @media/@supports around
//   @keyframes/@font-face, never moves @font-face before @import/@charset, never drops
//   empty @layer blocks or reorders layers, and keeps last-wins @keyframes semantics.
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
pub struct ScriptRefs {
    text: String,
    binary: String,
    known: Mutex<HashMap<String, bool>>,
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
        let Some(c) = rest.chars().next() else { break; };
        rest = &rest[c.len_utf8()..];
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

impl ScriptRefs {
    pub fn new(text: String, binary: String) -> ScriptRefs {
        ScriptRefs { text: with_unescaped(text), binary, known: Mutex::new(HashMap::new()) }
    }

    fn names(&self, name: &str) -> bool {
        let mut known = self.known.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = known.get(name) { return *hit; }
        // Strings in a .wasm data section can touch each other, so only text has word boundaries
        let hit = contains_ident_token(&self.text, name) || self.binary.contains(name);
        known.insert(name.to_string(), hit);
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
    let mut k = 0;
    while k < lit.len() {
        let a = bytes[pos + k];
        let al = if a >= b'A' && a <= b'Z' { a + 32 } else { a };
        if al != lit[k] {
            return false;
        }
        k += 1;
    }
    true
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
        let tag = html[i + 1..j].to_ascii_lowercase();
        if !tag.is_empty() {
            tags.insert(tag.clone());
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
                    let v = security::decode_html_entities(&html[val_start..val_end]);
                    for tok in v.split_whitespace() {
                        if !tok.is_empty() {
                            classes.insert(tok.to_string());
                        }
                    }
                } else if k.eq_ignore_ascii_case("id") {
                    let v = security::decode_html_entities(&html[val_start..val_end]).trim().to_string();
                    if !v.is_empty() {
                        ids.insert(v);
                    }
                }
            }
        }

        if tag == "style" {
            while j < n {
                if bytes[j] == b'<' && starts_with_ci(bytes, j, b"</style") {
                    break;
                }
                j += 1;
            }
        } else if tag == "script" {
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
            } else if let Some(ch) = s[pos..].chars().next() {
                out.push(ch);
                pos += ch.len_utf8();
            } else {
                break;
            }
        } else if is_ident_char(b) {
            if let Some(ch) = s[pos..].chars().next() {
                out.push(ch);
                pos += ch.len_utf8();
            } else {
                break;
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

/// Sound selector matcher with bounded recursion depth (M8).
fn selector_may_match(raw_sel: &str, dom: &DomTokens, depth: usize) -> bool {
    if depth >= 16 {
        return true;
    }
    let sel = strip_css_comments(raw_sel);
    let trimmed = sel.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('&') {
        return true;
    }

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
                    return true;
                }
                let prefix_lower = trimmed[..i].to_ascii_lowercase();
                if prefix_lower.ends_with(":is") || prefix_lower.ends_with(":where") {
                    let inner = &trimmed[i + 1..j.saturating_sub(1)];
                    let branches = split_selectors(inner);
                    if !branches.is_empty() && !branches.iter().any(|br| selector_may_match(br, dom, depth + 1)) {
                        return false;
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
            if !cls.is_empty() && !dom.may_have_class(&cls) {
                return false;
            }
            i = next;
            continue;
        }
        if b == b'#' {
            let (id, next) = parse_css_ident(trimmed, i + 1);
            if !id.is_empty() && !dom.may_have_id(&id) {
                return false;
            }
            i = next;
            continue;
        }
        i += 1;
    }

    true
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

fn extract_font_family_raw(inner: &str) -> (String, bool) {
    let low_in = inner.to_ascii_lowercase();
    if let Some(fp) = low_in.find("font-family:") {
        let after = inner[fp + 12..].trim_start();
        let end = after.find(';').unwrap_or(after.len());
        let raw = after[..end].trim();
        let has_escape = raw.contains('\\');
        let cleaned = raw.trim_matches('"').trim_matches('\'').to_string();
        return (cleaned, has_escape);
    }
    (String::new(), false)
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
        pos = abs + ident.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    false
}

/// Page text that decides which @font-face rules survive.
/// Built once per page: the text is lowercased once, and names are looked up instead of re-scanned.
struct RefIndex {
    lower: String,
    font_families: HashMap<String, bool>,
}

impl RefIndex {
    fn build(items: &[CssItem], raw: String) -> RefIndex {
        let mut families: HashSet<String> = HashSet::new();
        for it in items {
            match it {
                CssItem::FontFace { family, has_escape, .. } => {
                    if !*has_escape && !family.is_empty() { families.insert(family.to_ascii_lowercase()); }
                }
                CssItem::Keyframes { .. } | CssItem::Rule { .. } => {}
            }
        }

        let lower = if families.is_empty() { String::new() } else { raw.to_ascii_lowercase() };
        let mut font_families: HashMap<String, bool> = HashMap::new();
        for fam in families {
            let used = lower.contains(fam.as_str());
            font_families.insert(fam, used);
        }
        RefIndex { lower, font_families }
    }

    fn uses_font(&self, family: &str) -> bool {
        let key = family.to_ascii_lowercase();
        match self.font_families.get(&key) {
            Some(used) => *used,
            None => self.lower.contains(key.as_str()),
        }
    }
}

/// Kind of item emitted inside a CSS block so cascade order is preserved strictly in-place.
enum CssItem {
    /// Verbatim statement/rule (dedup key empty = never dedup, or non-empty for exact same-block dedup)
    Rule { key: String, first_wins: bool, text: String },
    /// @keyframes rule, always kept in-place (last-wins dedup by exact text)
    Keyframes { text: String },
    /// @font-face rule kept in-place (never moved ahead of @import; pruned only if unescaped family unreferenced)
    FontFace { family: String, has_escape: bool, text: String },
}

fn parse_and_purge_items(css: &str, dom: &DomTokens, depth: usize) -> Result<Vec<CssItem>, ()> {
    if depth > 16 {
        return Ok(vec![CssItem::Rule { key: String::new(), first_wins: false, text: css.to_string() }]);
    }
    let bytes = css.as_bytes();
    let n = bytes.len();
    let mut items: Vec<CssItem> = Vec::new();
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
                // Keep FIRST occurrence of @charset/@import/@layer ordering statements (never reorder!)
                items.push(CssItem::Rule {
                    key: format!("S:{}", stmt),
                    first_wins: true,
                    text: format!("{}\n", stmt),
                });
            }
            i = semi + 1;
            continue;
        }

        let Some(open_b) = found_brace else {
            let rem = css[rule_start..].trim();
            if !rem.is_empty() {
                items.push(CssItem::Rule { key: String::new(), first_wins: false, text: rem.to_string() });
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
                items.push(CssItem::Keyframes {
                    text: format!("{}{{{}}}\n", prelude, inner),
                });
            } else if at_name == "font-face" {
                let (fam, has_esc) = extract_font_family_raw(inner);
                items.push(CssItem::FontFace {
                    family: fam,
                    has_escape: has_esc,
                    text: format!("{}{{{}}}\n", prelude, inner),
                });
            } else if at_name == "layer" {
                // Never drop an empty @layer name {} or reorder layers (layer order is declared on first sight!)
                let inner_items = parse_and_purge_items(inner, dom, depth + 1)?;
                let rendered_inner = render_items_in_place(&inner_items, None);
                let full = format!("{}{{{}}}\n", prelude, rendered_inner);
                items.push(CssItem::Rule {
                    key: String::new(), // Never deduplicate/move @layer blocks so layer precedence order is 100% preserved
                    first_wins: false,
                    text: full,
                });
            } else if matches!(
                at_name.as_str(),
                "media" | "supports" | "container" | "scope" | "document"
            ) {
                let inner_items = parse_and_purge_items(inner, dom, depth + 1)?;
                let rendered_inner = render_items_in_place(&inner_items, None);
                if !rendered_inner.trim().is_empty() {
                    let full = format!("{}{{{}}}\n", prelude, rendered_inner);
                    let key = if rendered_inner.to_ascii_lowercase().contains("@layer") {
                        String::new()
                    } else {
                        format!("M:{}:{}", prelude, rendered_inner.trim())
                    };
                    items.push(CssItem::Rule {
                        key,
                        first_wins: false,
                        text: full,
                    });
                }
            } else {
                // @property, @page, @starting-style, etc.
                let full = format!("{}{{{}}}\n", prelude, inner);
                items.push(CssItem::Rule {
                    key: format!("V:{}:{}", prelude, inner.trim()),
                    first_wins: false,
                    text: full,
                });
            }
        } else {
            let selectors = split_selectors(prelude);
            let mut kept: Vec<&str> = Vec::new();
            for sel in selectors {
                if selector_may_match(sel, dom, 0) {
                    kept.push(sel);
                }
            }
            if !kept.is_empty() {
                let sel_str = kept.join(",");
                let full = format!("{}{{{}}}\n", sel_str, inner);
                items.push(CssItem::Rule {
                    key: format!("R:{}:{}", sel_str, inner.trim()),
                    first_wins: false,
                    text: full,
                });
            }
        }
    }

    Ok(items)
}

/// Render items strictly in-place. When `refs` is Some, prunes
/// unreferenced unescaped @font-face rules in-place. @keyframes always survive (last-wins order).
fn render_items_in_place(items: &[CssItem], refs: Option<&RefIndex>) -> String {
    let mut last_rule_idx: HashMap<String, usize> = HashMap::new();
    let mut last_kf_idx: HashMap<String, usize> = HashMap::new();
    let mut last_ff_idx: HashMap<String, usize> = HashMap::new();

    for (idx, it) in items.iter().enumerate() {
        match it {
            CssItem::Rule { key, first_wins, .. } => {
                if !key.is_empty() && !*first_wins {
                    last_rule_idx.insert(key.clone(), idx);
                }
            }
            CssItem::Keyframes { text, .. } => {
                last_kf_idx.insert(text.clone(), idx);
            }
            CssItem::FontFace { text, .. } => {
                last_ff_idx.insert(text.clone(), idx);
            }
        }
    }

    let mut seen_first: HashSet<String> = HashSet::new();
    let mut out = String::new();
    for (idx, it) in items.iter().enumerate() {
        match it {
            CssItem::Rule { key, first_wins, text } => {
                if key.is_empty() {
                    out.push_str(text.as_str());
                } else if *first_wins {
                    if seen_first.insert(key.clone()) {
                        out.push_str(text.as_str());
                    }
                } else if last_rule_idx.get(key).copied() == Some(idx) {
                    out.push_str(text.as_str());
                }
            }
            CssItem::Keyframes { text } => {
                // Keep last-wins duplicate in-place!
                if last_kf_idx.get(text).copied() != Some(idx) {
                    continue;
                }
                out.push_str(text.as_str());
            }
            CssItem::FontFace { family, has_escape, text } => {
                if last_ff_idx.get(text).copied() != Some(idx) {
                    continue;
                }
                if let Some(index) = refs {
                    if !*has_escape && !family.is_empty() && !index.uses_font(family.as_str()) {
                        continue;
                    }
                }
                out.push_str(text.as_str());
            }
        }
    }
    out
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
    if css.trim().is_empty() {
        return String::new();
    }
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
    let Ok(items) = parse_and_purge_items(css, &dom, 0) else {
        return css.to_string();
    };

    // Build reference corpus from surviving non-keyframe/non-font-face CSS + HTML
    let mut non_kf_css = String::new();
    for it in &items {
        if let CssItem::Rule { text, .. } = it {
            non_kf_css.push_str(text.as_str());
        }
    }
    let refs = RefIndex::build(&items, format!("{}\n{}", non_kf_css, html));

    // Emit everything strictly in-place (preserving @import, @layer, @media, @font-face, and last-wins @keyframes!)
    render_items_in_place(&items, Some(&refs))
}

/// Extract local .woff2 URLs from `@font-face` rules so Click can emit `<link rel="preload" as="font">`.
/// True when a `unicode-range` descriptor covers basic Latin letters, or the face has none and covers everything.
fn face_covers_latin(block: &str) -> bool {
    let lower = block.to_ascii_lowercase();
    let Some(at) = lower.find("unicode-range") else { return true; };
    let rest = lower[at + 13..].trim_start().trim_start_matches(':');
    let value = rest.split(|c| c == ';' || c == '}').next().unwrap_or("");
    for part in value.split(',') {
        let Some(range) = part.trim().strip_prefix("u+") else { continue; };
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

/// Local `.woff2` URLs from `@font-face` rules in CSS order. Subsets without basic Latin (Vietnamese,
/// Cyrillic, ...) are listed only when no face covers Latin.
pub fn extract_local_woff2_urls(css: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut other_subsets: Vec<String> = Vec::new();
    let lower = css.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("@font-face") {
        let start = pos + rel;
        let Some(open_rel) = css[start..].find('{') else { break; };
        let open_abs = start + open_rel;
        let Some(close_abs) = find_matching_brace(css.as_bytes(), open_abs) else { break; };
        let block = &css[open_abs + 1..close_abs];
        let target = if face_covers_latin(block) { &mut out } else { &mut other_subsets };
        let mut upos = 0;
        while let Some(urel) = block[upos..].find("url(") {
            let ustart = upos + urel + 4;
            if let Some(uend_rel) = block[ustart..].find(')') {
                let raw = block[ustart..ustart + uend_rel]
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if raw.starts_with('/') && !raw.starts_with("//") && raw.to_ascii_lowercase().ends_with(".woff2") {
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
    if out.is_empty() { other_subsets } else { out }
}
