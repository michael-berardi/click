// Click .click & .md component/page compiler.
// Astro-like developer ergonomics (frontmatter, <Component />, named <slot />, scoped <style>,
// {#each}, {#if}, native Markdown) compiled in Clack to 100% static, zero-JS, auto-escaped HTML.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use crate::security;
use crate::wasm::BuiltWasm;

#[derive(Clone)]
pub struct ParsedDoc {
    pub frontmatter: HashMap<String, String>,
    pub body: String,
    pub styles: Vec<String>,
    pub scoped_styles: Vec<String>,
}

/// Parse a .click source file into frontmatter key-values, extracted <style> blocks, and HTML body.
pub fn parse_click_doc(source: &str) -> ParsedDoc {
    let mut fm: HashMap<String, String> = HashMap::new();
    let clean = without_marks(source).replace("\r\n", "\n");
    let trimmed = clean.trim_start_matches('\u{feff}');
    let mut rest = trimmed;

    if rest.starts_with("---\n") {
        let after_open = &rest[4..];
        if let Some(end_idx) = find_frontmatter_end(after_open) {
            let fm_block = &after_open[..end_idx];
            parse_frontmatter_lines(fm_block, &mut fm);
            let after_end = &after_open[end_idx..];
            if let Some(nl) = after_end.find('\n') {
                rest = &after_end[nl + 1..];
            } else {
                rest = "";
            }
        }
    }

    let (body, styles, scoped_styles) = extract_styles_ex(rest);
    ParsedDoc {
        frontmatter: fm,
        body,
        styles,
        scoped_styles,
    }
}

/// Parse a .md page (frontmatter + Markdown body rendered safely to HTML).
pub fn parse_markdown_doc(source: &str) -> ParsedDoc {
    let mut fm: HashMap<String, String> = HashMap::new();
    let clean = without_marks(source).replace("\r\n", "\n");
    let trimmed = clean.trim_start_matches('\u{feff}');
    let mut rest = trimmed;

    if rest.starts_with("---\n") {
        let after_open = &rest[4..];
        if let Some(end_idx) = find_frontmatter_end(after_open) {
            let fm_block = &after_open[..end_idx];
            parse_frontmatter_lines(fm_block, &mut fm);
            let after_end = &after_open[end_idx..];
            if let Some(nl) = after_end.find('\n') {
                rest = &after_end[nl + 1..];
            } else {
                rest = "";
            }
        }
    }

    let html_body = render_markdown(rest);
    ParsedDoc {
        frontmatter: fm,
        body: html_body,
        styles: Vec::new(),
        scoped_styles: Vec::new(),
    }
}

fn find_frontmatter_end(s: &str) -> Option<usize> {
    let mut pos: usize = 0;
    for line in s.lines() {
        let t = line.trim();
        if t == "---" {
            return Some(pos);
        }
        pos += line.len() + 1;
        if pos > s.len() {
            pos = s.len();
        }
    }
    None
}

fn parse_frontmatter_lines(block: &str, out: &mut HashMap<String, String>) {
    for raw in block.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        // Support both TOML `key = "val"` and YAML `key: "val"` frontmatter
        let kv = if let Some(pair) = line.split_once('=') {
            // Only treat as '=' if there is no ':' before '=' (YAML URLs like `url: https://...` have ':' first)
            if !pair.0.contains(':') {
                Some(pair)
            } else {
                line.split_once(':')
            }
        } else {
            line.split_once(':')
        };
        let Some((k, v)) = kv else {
            continue;
        };
        let key = k.trim().to_string();
        if key.is_empty() {
            continue;
        }
        let val = unquote_fm(v.trim());
        out.insert(key, val);
    }
}

fn unquote_fm(s: &str) -> String {
    if s.len() >= 2 && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\''))) {
        s[1..s.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\n", "\n")
            .replace("\\\\", "\\")
    } else {
        s.to_string()
    }
}

pub fn extract_tag_attr(open_tag: &str, attr_name: &str) -> Option<String> {
    let lower = open_tag.to_ascii_lowercase();
    let needle = format!("{}=", attr_name.to_ascii_lowercase());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(needle.as_str()) {
        let abs = pos + rel;
        let prev_ok = abs == 0 || open_tag.as_bytes()[abs - 1].is_ascii_whitespace();
        if !prev_ok {
            pos = abs + 1;
            continue;
        }
        let val_start = abs + needle.len();
        let rest = open_tag[val_start..].trim_start();
        if rest.starts_with('"') {
            if let Some(end) = rest[1..].find('"') {
                return Some(rest[1..1 + end].to_string());
            }
        } else if rest.starts_with('\'') {
            if let Some(end) = rest[1..].find('\'') {
                return Some(rest[1..1 + end].to_string());
            }
        } else {
            let end = rest.find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/').unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
        pos = abs + 1;
    }
    None
}

fn has_bool_attr(open_tag: &str, attr_name: &str) -> bool {
    let lower = open_tag.to_ascii_lowercase();
    let target = attr_name.to_ascii_lowercase();
    for tok in lower.trim_start_matches('<').trim_end_matches('>').split_ascii_whitespace().skip(1) {
        if tok == target || tok.starts_with(&format!("{}=", target)) {
            return true;
        }
    }
    false
}

/// Extract all <style ...>...</style> blocks, preserving `media="..."` via `@media` wrapping
/// and distinguishing `<style scoped>` from global styles.
pub fn extract_styles_ex(body: &str) -> (String, Vec<String>, Vec<String>) {
    let mut out = String::with_capacity(body.len());
    let mut styles: Vec<String> = Vec::new();
    let mut scoped: Vec<String> = Vec::new();
    let lower = body.to_ascii_lowercase();
    let mut i: usize = 0;

    while i < body.len() {
        if let Some(rel) = lower[i..].find("<style") {
            let start = i + rel;
            let after = start + 6;
            let next_b = lower.as_bytes().get(after).copied().unwrap_or(b' ');
            if next_b == b'>' || next_b == b' ' || next_b == b'\t' || next_b == b'\n' || next_b == b'\r' {
                out.push_str(&body[i..start]);
                let open_end = match lower[start..].find('>') {
                    Some(p) => start + p + 1,
                    None => {
                        out.push_str(&body[start..]);
                        break;
                    }
                };
                let open_tag = &body[start..open_end];
                if let Some(close_rel) = lower[open_end..].find("</style>") {
                    let close_pos = open_end + close_rel;
                    let raw_css = body[open_end..close_pos].trim().to_string();
                    if !raw_css.is_empty() {
                        let css = if let Some(media) = extract_tag_attr(open_tag, "media") {
                            let m = media.trim();
                            if !m.is_empty() && !m.eq_ignore_ascii_case("all") && !m.contains('{') && !m.contains('}') && !m.contains(';') {
                                format!("@media {}{{{}}}", m, raw_css)
                            } else {
                                raw_css
                            }
                        } else {
                            raw_css
                        };
                        if has_bool_attr(open_tag, "scoped") {
                            scoped.push(css);
                        } else {
                            styles.push(css);
                        }
                    }
                    i = close_pos + 8;
                    continue;
                } else {
                    out.push_str(&body[start..]);
                    break;
                }
            } else {
                out.push_str(&body[i..after]);
                i = after;
                continue;
            }
        } else {
            out.push_str(&body[i..]);
            break;
        }
    }
    (out, styles, scoped)
}

/// Extract all <style ...>...</style> blocks from a template body so they can be deduplicated and hoisted into <head>.
pub fn extract_styles(body: &str) -> (String, Vec<String>) {
    let (out, mut styles, scoped) = extract_styles_ex(body);
    styles.extend(scoped);
    (out, styles)
}

/// Bytes of the first UTF-8 character without scanning the rest of the slice.
fn char_len(s: &str) -> usize {
    match s.as_bytes().first() {
        Some(b) if *b >= 0xF0 => 4,
        Some(b) if *b >= 0xE0 => 3,
        Some(b) if *b >= 0xC0 => 2,
        _ => 1,
    }
}

fn split_css_selectors(prelude: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut brack = 0usize;
    let mut in_str: u8 = 0;
    let bytes = prelude.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str != 0 {
            if b == b'\\' && i + 1 < bytes.len() { let ns = char_len(&prelude[i + 1..]); i += 1 + ns; continue; }
            if b == in_str { in_str = 0; }
        } else if b == b'"' || b == b'\'' {
            in_str = b;
        } else if b == b'(' {
            paren += 1;
        } else if b == b')' {
            if paren > 0 { paren -= 1; }
        } else if b == b'[' {
            brack += 1;
        } else if b == b']' {
            if brack > 0 { brack -= 1; }
        } else if b == b',' && paren == 0 && brack == 0 {
            parts.push(prelude[start..i].trim().to_string());
            start = i + 1;
        }
        i += 1;
    }
    let tail = prelude[start..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn strip_css_comments(css: &str) -> String {
    if !css.contains("/*") {
        return css.to_string();
    }
    let mut out = String::with_capacity(css.len());
    let b = css.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let mut in_str: u8 = 0;
    while i < n {
        let c = b[i];
        if in_str != 0 {
            if c == b'\\' && i + 1 < n {
                out.push('\\');
                let next_step = char_len(&css[i + 1..]);
                out.push_str(&css[i + 1..i + 1 + next_step]);
                i += 1 + next_step;
                continue;
            }
            if c == in_str { in_str = 0; }
            let step = char_len(&css[i..]);
            out.push_str(&css[i..i + step]);
            i += step;
            continue;
        }
        if c == b'"' || c == b'\'' {
            in_str = c;
            out.push(c as char);
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < n && b[i + 1] == b'*' {
            if let Some(end) = css[i + 2..].find("*/") {
                out.push(' ');
                i = i + 2 + end + 2;
                continue;
            } else {
                break;
            }
        }
        let step = char_len(&css[i..]);
        out.push_str(&css[i..i + step]);
        i += step;
    }
    out
}

/// Scope CSS selectors (including inside @media, @supports, @layer, @container, @starting-style) to `[data-ck-<id>]`.
fn scope_css(css_raw: &str, scope_attr: &str) -> String {
    let cleaned = strip_css_comments(css_raw);
    let css = cleaned.as_str();
    let prefix = format!("[{}]", scope_attr);
    let mut out = String::with_capacity(css.len() + 64);
    let bytes = css.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut seg_start = 0usize;
    let mut in_str: u8 = 0;

    while i < n {
        let b = bytes[i];
        if in_str != 0 {
            if b == b'\\' && i + 1 < n { let ns = char_len(&css[i + 1..]); i += 1 + ns; continue; }
            if b == in_str { in_str = 0; }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = b;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            if let Some(end) = css[i + 2..].find("*/") {
                i = i + 2 + end + 2;
                continue;
            } else {
                break;
            }
        }
        if b == b';' {
            out.push_str(&css[seg_start..=i]);
            i += 1;
            seg_start = i;
            continue;
        }
        if b == b'{' {
            let prelude = css[seg_start..i].trim();
            // Find matching closing brace
            let body_start = i + 1;
            let mut j = body_start;
            let mut depth = 1usize;
            let mut bs: u8 = 0;
            while j < n && depth > 0 {
                let c = bytes[j];
                if bs != 0 {
                    if c == b'\\' && j + 1 < n { let ns = char_len(&css[j + 1..]); j += 1 + ns; continue; }
                    if c == bs { bs = 0; }
                } else if c == b'"' || c == b'\'' {
                    bs = c;
                } else if c == b'{' {
                    depth += 1;
                } else if c == b'}' {
                    depth -= 1;
                    if depth == 0 { break; }
                }
                j += 1;
            }
            let body = &css[body_start..j];
            let p_low = prelude.to_ascii_lowercase();
            if p_low.starts_with("@media") || p_low.starts_with("@supports") || p_low.starts_with("@layer") || p_low.starts_with("@container") || p_low.starts_with("@starting-style") {
                out.push_str(prelude);
                out.push('{');
                out.push_str(scope_css(body, scope_attr).as_str());
                out.push('}');
            } else if prelude.starts_with('@') {
                out.push_str(prelude);
                out.push('{');
                out.push_str(body);
                out.push('}');
            } else {
                let mut scoped_parts: Vec<String> = Vec::new();
                for p in split_css_selectors(prelude) {
                    if p.is_empty() { continue; }
                    if p.starts_with(":root") || p.starts_with("html") || p.starts_with("body") {
                        scoped_parts.push(p);
                    } else if let Some(rest) = p.strip_prefix(":host") {
                        scoped_parts.push(format!("{}{}", prefix, rest));
                    } else {
                        scoped_parts.push(format!("{} {}", prefix, p));
                    }
                }
                out.push_str(scoped_parts.join(",").as_str());
                out.push('{');
                out.push_str(body);
                out.push('}');
            }
            i = if j < n { j + 1 } else { n };
            seg_start = i;
            continue;
        }
        i += 1;
    }
    if seg_start < n {
        out.push_str(&css[seg_start..]);
    }
    out
}

#[derive(Clone)]
pub struct RenderContext {
    pub project_dir: String,
    pub src_dir: String,
    pub components: HashMap<String, ParsedDoc>,
    pub layouts: HashMap<String, ParsedDoc>,
    /// Shared zero-clone component & layout maps (preferred over cloning `components`/`layouts` per page).
    pub shared_components: Option<Arc<HashMap<String, ParsedDoc>>>,
    pub shared_layouts: Option<Arc<HashMap<String, ParsedDoc>>>,
    pub collected_styles: Vec<String>,
    /// Digests of `collected_styles`, in the same order.
    pub style_hashes: Vec<String>,
    style_hash_set: HashSet<String>,
    /// Per-page cache of scoped component CSS: tag_name -> (scope_attr, Vec<(hash, scoped_css)>).
    scoped_css_cache: HashMap<String, (String, Vec<(String, String)>)>,
    /// Names in `{name}` that the page itself uses but nothing defines: they render as empty text.
    pub undefined: Vec<String>,
    /// Layouts and components leave optional values out on purpose, so only the page's own text is watched.
    pub watch_undefined: bool,
    pub base_path: String,
    pub trailing_slash: String,
    pub wasm: Arc<Vec<BuiltWasm>>,
    /// Ids given to built-in components on this page, and the number of the last one that Click chose.
    pub ids: HashSet<String>,
    pub id_count: usize,
    /// Mistakes in the use of built-in components; each fails the build.
    pub problems: Vec<String>,
    /// Elements that a `<ClickFilter>` filters.
    pub filter_targets: Vec<String>,
    /// The page needs Click's script for `persist`, or the one for `<ClickWasm>` with these links.
    pub persist: bool,
    pub binder: bool,
    pub head_links: Vec<String>,
    /// Set while a control-flow block inside a tag renders: where that tag stands.
    pub inside: TagScan,
}

impl RenderContext {
    pub fn new(project_dir: &str, src_dir: &str) -> RenderContext {
        RenderContext {
            project_dir: project_dir.to_string(),
            src_dir: src_dir.to_string(),
            components: HashMap::new(),
            layouts: HashMap::new(),
            shared_components: None,
            shared_layouts: None,
            collected_styles: Vec::new(),
            style_hashes: Vec::new(),
            style_hash_set: HashSet::new(),
            scoped_css_cache: HashMap::new(),
            undefined: Vec::new(),
            watch_undefined: true,
            base_path: String::new(),
            trailing_slash: "always".to_string(),
            wasm: Arc::new(Vec::new()),
            ids: HashSet::new(),
            id_count: 0,
            problems: Vec::new(),
            filter_targets: Vec::new(),
            persist: false,
            binder: false,
            head_links: Vec::new(),
            inside: TagScan::default(),
        }
    }

    pub fn has_component(&self, name: &str) -> bool {
        if let Some(ref sc) = self.shared_components {
            if sc.contains_key(name) { return true; }
        }
        self.components.contains_key(name)
    }

    pub fn get_layout(&self, name: &str) -> Option<&ParsedDoc> {
        if let Some(ref sl) = self.shared_layouts {
            if let Some(doc) = sl.get(name) { return Some(doc); }
        }
        self.layouts.get(name)
    }

    pub fn add_style(&mut self, css: &str) {
        let trimmed = css.trim();
        if trimmed.is_empty() {
            return;
        }
        self.add_hashed_style(trimmed, std::crypto::sha256::str(trimmed).as_str());
    }

    /// `add_style` for trimmed, non-empty CSS whose digest is already known.
    pub fn add_hashed_style(&mut self, css: &str, hash: &str) {
        if self.style_hash_set.insert(hash.to_string()) {
            self.style_hashes.push(hash.to_string());
            self.collected_styles.push(css.to_string());
        }
    }
}

/// Zero-copy linked overlay over page JSON scope so `{#each}`, `{#if}`, and `<Component />`
/// never clone the full page JSON tree.
enum Scope<'a> {
    Root(&'a serde_json::Value),
    Each {
        parent: &'a Scope<'a>,
        item_key: &'a str,
        item_val: &'a serde_json::Value,
        idx_key: Option<&'a str>,
        idx_val: serde_json::Value,
    },
    Layer {
        parent: &'a Scope<'a>,
        vars: HashMap<String, serde_json::Value>,
    },
}

impl<'a> Scope<'a> {
    fn get_root<'b>(&'b self, key: &str) -> Option<&'b serde_json::Value> {
        match self {
            Scope::Root(v) => v.as_object().and_then(|o| o.get(key)),
            Scope::Each { parent, item_key, item_val, idx_key, idx_val } => {
                if *item_key == key {
                    Some(*item_val)
                } else if *idx_key == Some(key) {
                    Some(idx_val)
                } else {
                    parent.get_root(key)
                }
            }
            Scope::Layer { parent, vars } => {
                if let Some(v) = vars.get(key) {
                    Some(v)
                } else {
                    parent.get_root(key)
                }
            }
        }
    }

    fn resolve_ref<'b>(&'b self, expr: &str) -> Option<&'b serde_json::Value> {
        let mut parts = expr.trim().split('.').filter(|p| !p.is_empty());
        let first = match parts.next() {
            Some(p) => p,
            None => match self {
                Scope::Root(v) => return Some(*v),
                _ => return None,
            },
        };
        let mut cur = self.get_root(first)?;
        for part in parts {
            if let Some(obj) = cur.as_object() {
                cur = obj.get(part)?;
            } else if let Some(arr) = cur.as_array() {
                let idx = part.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            } else {
                return None;
            }
        }
        Some(cur)
    }

    fn has_root_key(&self, key: &str) -> bool {
        self.get_root(key).is_some()
    }
}

/// Resolve a dot-separated path (e.g. "seo.title" or "item.metrics.0") inside a JSON object scope.
pub fn resolve_path(scope: &serde_json::Value, expr: &str) -> serde_json::Value {
    Scope::Root(scope).resolve_ref(expr).cloned().unwrap_or(serde_json::Value::Null)
}

fn value_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Bool(b) => if *b { "true".to_string() } else { "false".to_string() },
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

/// Text without the control characters that Click uses for sealed values and component markers.
fn without_marks(s: &str) -> String {
    if s.as_bytes().iter().any(|&b| b >= 1 && b <= 5) {
        s.replace(|c: char| ('\u{1}'..='\u{5}').contains(&c), "")
    } else {
        s.to_string()
    }
}

pub fn seal(s: &str) -> String {
    let clean = without_marks(s);
    if !clean.contains('{') && !clean.contains('<') {
        return clean;
    }
    clean.replace('{', "\u{1}").replace('<', "\u{2}")
}

pub fn unseal(s: &str) -> String {
    if !s.contains('\u{1}') && !s.contains('\u{2}') {
        return s.to_string();
    }
    s.replace('\u{1}', "{").replace('\u{2}', "<")
}

fn is_truthy(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        serde_json::Value::String(s) => !s.is_empty() && s != "false" && s != "0",
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
    }
}

/// Find the first `==` or `!=` operator outside single/double quotes (fixes `{#if x != "a==b"}`).
fn split_cond_op(c: &str) -> Option<(&str, bool, &str)> {
    let b = c.as_bytes();
    let mut i = 0usize;
    let mut quote: u8 = 0;
    while i + 1 < b.len() {
        let ch = b[i];
        if quote != 0 {
            if ch == b'\\' && i + 1 < b.len() { i += 2; continue; }
            if ch == quote { quote = 0; }
        } else if ch == b'"' || ch == b'\'' {
            quote = ch;
        } else if ch == b'=' && b[i + 1] == b'=' {
            return Some((&c[..i], true, &c[i + 2..]));
        } else if ch == b'!' && b[i + 1] == b'=' {
            return Some((&c[..i], false, &c[i + 2..]));
        }
        i += 1;
    }
    None
}

fn eval_condition(scope: &Scope, cond: &str) -> bool {
    let c = cond.trim();
    if let Some(inner) = c.strip_prefix('!') {
        return !eval_condition(scope, inner);
    }
    if let Some((lhs, is_eq, rhs)) = split_cond_op(c) {
        let lv = scope.resolve_ref(lhs.trim()).map(value_to_string).unwrap_or_default();
        let rv = unquote_fm(rhs.trim());
        return if is_eq { lv == rv } else { lv != rv };
    }
    scope.resolve_ref(c).map(is_truthy).unwrap_or(false)
}

/// Render a template string with full component expansion, control flow ({#each}, {#if}),
/// built-in zero-JS primitives, named slots, and context-aware auto-escaping.
pub fn render_template(
    ctx: &mut RenderContext,
    template: &str,
    scope: &serde_json::Value,
    slot_html: &str,
    depth: usize,
) -> Result<String, String> {
    let root = Scope::Root(scope);
    render_template_scoped(ctx, template, &root, slot_html, depth)
}

fn render_template_scoped(
    ctx: &mut RenderContext,
    template: &str,
    scope: &Scope,
    slot_html: &str,
    depth: usize,
) -> Result<String, String> {
    if depth > 32 {
        return Err("template recursion depth limit (32) exceeded".to_string());
    }
    let inside = std::mem::take(&mut ctx.inside);
    let after_flow = expand_control_flow(ctx, template, scope, slot_html, depth, inside.clone())?;
    let after_components = expand_components(ctx, after_flow.as_str(), scope, slot_html, depth)?;
    let mut missing: Vec<String> = Vec::new();
    let out = interpolate_expressions(after_components.as_str(), scope, &mut missing, inside)?;
    if ctx.watch_undefined {
        for name in missing { if !ctx.undefined.contains(&name) { ctx.undefined.push(name); } }
    }
    Ok(out)
}

fn expand_control_flow(
    ctx: &mut RenderContext,
    input: &str,
    scope: &Scope,
    slot_html: &str,
    depth: usize,
    mut scan: TagScan,
) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    let mut fed = 0usize;
    let mut i: usize = 0;

    while i < input.len() {
        let rest = &input[i..];
        if rest.starts_with("{#each ") {
            let Some(head_end) = rest.find('}') else {
                return Err("unclosed {#each ...} directive".to_string());
            };
            let header = rest[7..head_end].trim();
            let body_start = i + head_end + 1;
            let (block_end, inner) = find_matching_block(input, body_start, "{#each ", "{/each}")?;
            let Some((list_expr, vars_part)) = header.split_once(" as ") else {
                return Err(format!("invalid {{#each}} syntax: '{}'", header));
            };
            let (item_var, idx_var) = match vars_part.split_once(',') {
                Some((a, b)) => (a.trim(), Some(b.trim())),
                None => (vars_part.trim(), None),
            };
            if let Some(arr) = scope.resolve_ref(list_expr).and_then(|v| v.as_array()) {
                for (idx, item) in arr.iter().enumerate() {
                    let child_scope = Scope::Each {
                        parent: scope,
                        item_key: item_var,
                        item_val: item,
                        idx_key: idx_var,
                        idx_val: serde_json::json!(idx),
                    };
                    if scan.in_tag() || fed < out.len() {
                        scan.feed(&out[fed..]);
                        fed = out.len();
                    }
                    ctx.inside = if scan.in_tag() { scan.clone() } else { TagScan::default() };
                    let rendered = render_template_scoped(ctx, inner.as_str(), &child_scope, slot_html, depth + 1)?;
                    out.push_str(rendered.as_str());
                }
            }
            i = block_end;
            continue;
        }
        if rest.starts_with("{#if ") {
            let Some(head_end) = rest.find('}') else {
                return Err("unclosed {#if ...} directive".to_string());
            };
            let cond = rest[5..head_end].trim();
            let body_start = i + head_end + 1;
            let (block_end, inner) = find_matching_block(input, body_start, "{#if ", "{/if}")?;
            let (then_branch, else_branch) = split_top_level_else(inner.as_str());
            let chosen = if eval_condition(scope, cond) {
                then_branch
            } else {
                else_branch
            };
            if !chosen.is_empty() {
                scan.feed(&out[fed..]);
                fed = out.len();
                ctx.inside = if scan.in_tag() { scan.clone() } else { TagScan::default() };
                let rendered = render_template_scoped(ctx, chosen.as_str(), scope, slot_html, depth + 1)?;
                out.push_str(rendered.as_str());
            }
            i = block_end;
            continue;
        }

        let step = char_len(rest);
        let next_pos = rest[step..].find("{#").map(|p| p + step).unwrap_or(rest.len());
        out.push_str(&rest[..next_pos]);
        i += next_pos;
    }
    Ok(out)
}

fn find_matching_block(input: &str, start: usize, open_tok: &str, close_tok: &str) -> Result<(usize, String), String> {
    let mut pos = start;
    let mut nesting: usize = 1;
    while pos < input.len() {
        let rest = &input[pos..];
        if rest.starts_with(open_tok) {
            nesting += 1;
            pos += open_tok.len();
            continue;
        }
        if rest.starts_with(close_tok) {
            nesting -= 1;
            if nesting == 0 {
                let inner = input[start..pos].to_string();
                return Ok((pos + close_tok.len(), inner));
            }
            pos += close_tok.len();
            continue;
        }
        pos += char_len(rest);
    }
    Err(format!("missing closing {}", close_tok))
}

fn split_top_level_else(inner: &str) -> (String, String) {
    let mut pos: usize = 0;
    let mut nesting: usize = 0;
    while pos < inner.len() {
        let rest = &inner[pos..];
        if rest.starts_with("{#if ") {
            nesting += 1;
            pos += 5;
            continue;
        }
        if rest.starts_with("{/if}") {
            if nesting > 0 {
                nesting -= 1;
            }
            pos += 5;
            continue;
        }
        if nesting == 0 && rest.starts_with("{:else}") {
            return (inner[..pos].to_string(), inner[pos + 7..].to_string());
        }
        pos += char_len(rest);
    }
    (inner.to_string(), String::new())
}

/// Find the depth-balanced closing tag `</TagName>` for nested same-name components.
fn find_balanced_component_close(after_open: &str, tag_name: &str) -> Option<usize> {
    let open_prefix = format!("<{}", tag_name);
    let close_tag = format!("</{}>", tag_name);
    let mut pos = 0usize;
    let mut depth = 1usize;
    while pos < after_open.len() {
        let rest = &after_open[pos..];
        if rest.starts_with(close_tag.as_str()) {
            depth -= 1;
            if depth == 0 {
                return Some(pos);
            }
            pos += close_tag.len();
            continue;
        }
        if rest.starts_with(open_prefix.as_str()) {
            let next_b = rest.as_bytes().get(open_prefix.len()).copied().unwrap_or(0);
            if matches!(next_b, b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
                if let Some((_, _, self_closing, open_len)) = parse_component_open(rest) {
                    if !self_closing {
                        depth += 1;
                    }
                    pos += open_len;
                    continue;
                }
            }
        }
        let step = char_len(rest);
        let next_lt = rest[step..].find('<').map(|p| p + step).unwrap_or(rest.len());
        pos += next_lt;
    }
    None
}

/// Extract named slot elements (e.g. `<div slot="header">...</div>`) from rendered children.
fn extract_named_slots(children_html: &str) -> (String, HashMap<String, String>) {
    let mut named: HashMap<String, String> = HashMap::new();
    if !children_html.contains("slot=") {
        return (children_html.to_string(), named);
    }
    let mut default_out = String::with_capacity(children_html.len());
    let mut pos = 0usize;
    while pos < children_html.len() {
        let rest = &children_html[pos..];
        let Some(lt_rel) = rest.find('<') else {
            default_out.push_str(rest);
            break;
        };
        default_out.push_str(&rest[..lt_rel]);
        let tag_start = pos + lt_rel;
        let tag_rest = &children_html[tag_start..];
        if tag_rest.starts_with("</") || tag_rest.starts_with("<!") {
            let end = tag_rest.find('>').map(|p| p + 1).unwrap_or(tag_rest.len());
            default_out.push_str(&tag_rest[..end]);
            pos = tag_start + end;
            continue;
        }
        let Some(gt_rel) = find_gt_quoted(tag_rest) else {
            default_out.push_str(tag_rest);
            break;
        };
        let open_tag = &tag_rest[..=gt_rel];
        if let Some((slot_at, slot_end, slot_name)) = crate::primitives::attr_span(open_tag, "slot") {
            let ob = open_tag.as_bytes();
            let mut te = 1usize;
            while te < ob.len() && (ob[te].is_ascii_alphanumeric() || ob[te] == b'-' || ob[te] == b'_') {
                te += 1;
            }
            let tag_name = &open_tag[1..te];
            let self_closing = open_tag.ends_with("/>");
            if !tag_name.is_empty() && !self_closing {
                let after = &tag_rest[gt_rel + 1..];
                if let Some(close_rel) = find_balanced_html_close(after, tag_name) {
                    let close_len = tag_name.len() + 3;
                    let elem_html = format!("{}{}{}</{}>", open_tag[..slot_at].trim_end(), &open_tag[slot_end..], &after[..close_rel], tag_name);
                    named.entry(slot_name).or_default().push_str(elem_html.as_str());
                    pos = tag_start + gt_rel + 1 + close_rel + close_len;
                    continue;
                }
            }
        }
        default_out.push_str(open_tag);
        pos = tag_start + gt_rel + 1;
    }
    (default_out, named)
}

pub fn find_gt_quoted(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0usize;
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

pub fn find_balanced_html_close(after: &str, tag_name: &str) -> Option<usize> {
    let b = after.as_bytes();
    let t = tag_name.as_bytes();
    let named = |at: usize| at + t.len() <= b.len() && b[at..at + t.len()].eq_ignore_ascii_case(t);
    let mut pos = 0usize;
    let mut depth = 1usize;
    while pos < b.len() {
        if b[pos] != b'<' { pos += 1; continue; }
        if pos + 1 < b.len() && b[pos + 1] == b'/' && named(pos + 2) && b.get(pos + 2 + t.len()) == Some(&b'>') {
            depth -= 1;
            if depth == 0 { return Some(pos); }
            pos += t.len() + 3;
            continue;
        }
        if named(pos + 1) && matches!(b.get(pos + 1 + t.len()), Some(b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/')) {
            if let Some(gt) = find_gt_quoted(&after[pos..]) {
                if gt > 0 && b[pos + gt - 1] != b'/' { depth += 1; }
                pos += gt + 1;
                continue;
            }
        }
        pos += 1;
    }
    None
}

fn render_user_component(
    ctx: &mut RenderContext,
    tag_name: &str,
    comp: &ParsedDoc,
    props: HashMap<String, serde_json::Value>,
    scope: &Scope,
    rendered_children: &str,
    depth: usize,
) -> Result<String, String> {
    for st in &comp.styles {
        ctx.add_style(st.as_str());
    }
    let scope_attr = if !comp.scoped_styles.is_empty() {
        if let Some((attr, cached)) = ctx.scoped_css_cache.get(tag_name).cloned() {
            for (h, css) in cached {
                ctx.add_hashed_style(css.as_str(), h.as_str());
            }
            Some(attr)
        } else {
            let h = &std::crypto::sha256::str(tag_name)[..8];
            let attr = format!("data-ck-{}", h);
            let mut entries: Vec<(String, String)> = Vec::with_capacity(comp.scoped_styles.len());
            for sst in &comp.scoped_styles {
                let scoped = scope_css(sst.as_str(), attr.as_str());
                let trimmed = scoped.trim().to_string();
                if !trimmed.is_empty() {
                    let digest = std::crypto::sha256::str(trimmed.as_str());
                    ctx.add_hashed_style(trimmed.as_str(), digest.as_str());
                    entries.push((digest, trimmed));
                }
            }
            ctx.scoped_css_cache.insert(tag_name.to_string(), (attr.clone(), entries));
            Some(attr)
        }
    } else {
        None
    };

    let mut vars: HashMap<String, serde_json::Value> = HashMap::with_capacity(comp.frontmatter.len() + props.len());
    for (k, v) in &comp.frontmatter {
        vars.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    for (k, v) in props {
        vars.insert(k, v);
    }
    let comp_scope = Scope::Layer { parent: scope, vars };
    let watching = std::mem::replace(&mut ctx.watch_undefined, false);
    let rendered = render_template_scoped(ctx, comp.body.as_str(), &comp_scope, rendered_children, depth + 1);
    ctx.watch_undefined = watching;
    let rendered = rendered?;
    if let Some(attr) = scope_attr {
        Ok(format!("<div {} style=\"display:contents\">{}</div>", attr, rendered))
    } else {
        Ok(rendered)
    }
}

fn expand_components(
    ctx: &mut RenderContext,
    input: &str,
    scope: &Scope,
    slot_html: &str,
    depth: usize,
) -> Result<String, String> {
    let (default_slot, named_slots) = if input.contains("<slot") {
        extract_named_slots(slot_html)
    } else {
        (String::new(), HashMap::new())
    };
    let mut out = String::with_capacity(input.len());
    let mut i: usize = 0;

    while i < input.len() {
        let rest = &input[i..];
        // Handle `<slot />`, `<slot/>`, `<slot name="x" />`, `<slot>fallback</slot>`, `<slot name="x">fallback</slot>`
        if rest.starts_with("<slot") {
            let nb = rest.as_bytes().get(5).copied().unwrap_or(0);
            if matches!(nb, b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
                if let Some(gt) = find_gt_quoted(rest) {
                    let open_tag = &rest[..=gt];
                    let slot_name = extract_tag_attr(open_tag, "name");
                    let self_closing = open_tag.ends_with("/>");
                    let (fallback, total_len) = if self_closing {
                        (String::new(), gt + 1)
                    } else if let Some(close_rel) = rest[gt + 1..].find("</slot>") {
                        (rest[gt + 1..gt + 1 + close_rel].to_string(), gt + 1 + close_rel + 7)
                    } else {
                        return Err("unclosed <slot> tag".to_string());
                    };
                    let content = match slot_name {
                        Some(name) => named_slots.get(name.as_str()).map(|s| s.as_str()).unwrap_or(""),
                        None => default_slot.as_str(),
                    };
                    if !content.trim().is_empty() {
                        out.push_str(content);
                    } else if !fallback.is_empty() {
                        let rendered_fb = render_template_scoped(ctx, fallback.as_str(), scope, "", depth + 1)?;
                        out.push_str(rendered_fb.as_str());
                    }
                    i += total_len;
                    continue;
                }
            }
        }

        // PascalCase component tag: `<Uppercase...`
        if rest.starts_with('<') && rest.len() > 2 {
            let b1 = rest.as_bytes()[1];
            if b1 >= b'A' && b1 <= b'Z' {
                if let Some((tag_name, attr_str, self_closing, open_len)) = parse_component_open(rest) {
                    let close_tag = format!("</{}>", tag_name);
                    let (children_raw, total_len) = if self_closing {
                        (String::new(), open_len)
                    } else {
                        let after_open = &rest[open_len..];
                        let Some(close_pos) = find_balanced_component_close(after_open, tag_name.as_str()) else {
                            return Err(format!("unclosed component <{}>", tag_name));
                        };
                        (after_open[..close_pos].to_string(), open_len + close_pos + close_tag.len())
                    };

                    let rendered_children = if children_raw.is_empty() {
                        String::new()
                    } else {
                        render_template_scoped(ctx, children_raw.as_str(), scope, slot_html, depth + 1)?
                    };

                    let props = parse_component_props(attr_str.as_str(), scope);

                    // Built-in components. Newer names give way to a site component of the same name.
                    if matches!(tag_name.as_str(), "ClickScrollProgress" | "ClickA11yDialog" | "ClickJsonLd") || !ctx.has_component(&tag_name) {
                        if let Some(html) = crate::primitives::render(ctx, &tag_name, &props, &rendered_children) {
                            out.push_str(html.as_str());
                            i += total_len;
                            continue;
                        }
                    }

                    // Zero-clone lookup from shared_components first
                    let shared_arc = ctx.shared_components.clone();
                    if let Some(comp) = shared_arc.as_ref().and_then(|m| m.get(&tag_name)) {
                        let rendered = render_user_component(ctx, tag_name.as_str(), comp, props, scope, rendered_children.as_str(), depth)?;
                        out.push_str(rendered.as_str());
                        i += total_len;
                        continue;
                    }

                    // Legacy fallback when caller populated `ctx.components` directly
                    if let Some(comp) = ctx.components.get(&tag_name).cloned() {
                        let rendered = render_user_component(ctx, tag_name.as_str(), &comp, props, scope, rendered_children.as_str(), depth)?;
                        out.push_str(rendered.as_str());
                        i += total_len;
                        continue;
                    }

                    // Fail loudly on unknown PascalCase components instead of emitting literal broken tags
                    return Err(format!("unknown component <{}> (not found in src/components/{}.click)", tag_name, tag_name));
                }
            }
        }

        let step = char_len(rest);
        let next_lt = rest[step..].find('<').map(|p| p + step).unwrap_or(rest.len());
        out.push_str(&rest[..next_lt]);
        i += next_lt;
    }
    Ok(out)
}

fn parse_component_open(s: &str) -> Option<(String, String, bool, usize)> {
    let bytes = s.as_bytes();
    let mut pos: usize = 1;
    while pos < bytes.len() {
        let b = bytes[pos];
        if (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z') || (b >= b'0' && b <= b'9') || b == b'_' {
            pos += 1;
        } else {
            break;
        }
    }
    if pos == 1 {
        return None;
    }
    let tag_name = s[1..pos].to_string();
    let attr_start = pos;
    let mut in_quote: u8 = 0;
    let mut brace_depth: usize = 0;
    while pos < bytes.len() {
        let b = bytes[pos];
        if in_quote != 0 {
            if b == in_quote {
                in_quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = b;
        } else if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' && brace_depth > 0 {
            brace_depth -= 1;
        } else if brace_depth == 0 {
            if b == b'/' && pos + 1 < bytes.len() && bytes[pos + 1] == b'>' {
                let attrs = s[attr_start..pos].trim().to_string();
                return Some((tag_name, attrs, true, pos + 2));
            }
            if b == b'>' {
                let attrs = s[attr_start..pos].trim().to_string();
                return Some((tag_name, attrs, false, pos + 1));
            }
        }
        pos += 1;
    }
    None
}

fn parse_component_props(attr_str: &str, scope: &Scope) -> HashMap<String, serde_json::Value> {
    let mut map: HashMap<String, serde_json::Value> = HashMap::new();
    let bytes = attr_str.as_bytes();
    let mut i: usize = 0;
    let n = bytes.len();

    while i < n {
        while i < n && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\n' || bytes[i] == b'\r') {
            i += 1;
        }
        if i >= n { break; }
        let name_start = i;
        while i < n && bytes[i] != b'=' && bytes[i] != b' ' && bytes[i] != b'\t' && bytes[i] != b'\n' {
            i += 1;
        }
        let name = attr_str[name_start..i].trim().to_string();
        if name.is_empty() {
            i += 1;
            continue;
        }
        while i < n && bytes[i] == b' ' { i += 1; }
        if i >= n || bytes[i] != b'=' {
            map.insert(name, serde_json::Value::Bool(true));
            continue;
        }
        i += 1; // skip '='
        while i < n && bytes[i] == b' ' { i += 1; }
        if i >= n { break; }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let val_start = i;
            while i < n && bytes[i] != q { i += 1; }
            let raw = &attr_str[val_start..i];
            if i < n { i += 1; }
            let resolved = interpolate_string_simple(raw, scope);
            map.insert(name, serde_json::Value::String(resolved));
        } else if bytes[i] == b'{' {
            i += 1;
            let expr_start = i;
            let mut depth: usize = 1;
            while i < n && depth > 0 {
                if bytes[i] == b'{' { depth += 1; }
                else if bytes[i] == b'}' { depth -= 1; }
                if depth > 0 { i += 1; }
            }
            let expr = attr_str[expr_start..i].trim();
            if i < n { i += 1; }
            let val = scope.resolve_ref(expr).cloned().unwrap_or(serde_json::Value::Null);
            map.insert(name, val);
        } else {
            let val_start = i;
            while i < n && bytes[i] != b' ' && bytes[i] != b'\t' && bytes[i] != b'\n' { i += 1; }
            map.insert(name, serde_json::Value::String(attr_str[val_start..i].to_string()));
        }
    }
    map
}

fn interpolate_string_simple(s: &str, scope: &Scope) -> String {
    if !s.contains('{') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let expr = after[..close].trim();
            if is_valid_expr_token(expr) {
                if let Some(v) = scope.resolve_ref(expr) {
                    out.push_str(value_to_string(v).as_str());
                }
                rest = &after[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Interpolate `{expr}` (HTML-escaped) and `{@raw expr}` (validated raw HTML).
fn interpolate_expressions(input: &str, scope: &Scope, missing: &mut Vec<String>, mut scan: TagScan) -> Result<String, String> {
    let mut fed = 0usize;
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i: usize = 0;

    while i < n {
        let start = i;
        while i < n && bytes[i] != b'{' && !(bytes[i] == b'<' && i + 7 < n && bytes[i..i + 7].eq_ignore_ascii_case(b"<script")) {
            i += 1;
        }
        if i > start {
            out.push_str(&input[start..i]);
        }
        if i >= n {
            break;
        }
        if bytes[i] == b'<' {
            let b7 = if i + 7 < n { bytes[i + 7] } else { 0 };
            if b7 == b'>' || b7 == b' ' || b7 == b'\t' || b7 == b'\n' || b7 == b'\r' || b7 == b'/' {
                let mut close = i;
                while close + 9 <= n && !(bytes[close] == b'<' && bytes[close..close + 9].eq_ignore_ascii_case(b"</script>")) {
                    close += 1;
                }
                if close + 9 <= n {
                    let close_end = close + 9;
                    out.push_str(&input[i..close_end]);
                    i = close_end;
                    continue;
                }
            }
            out.push('<');
            i += 1;
            continue;
        }
        if i + 1 < n && bytes[i + 1] == b'{' {
            let close = input[i + 2..].find("}}").map(|p| i + 2 + p);
            let end = close.unwrap_or(i + 2);
            out.push_str(seal(&input[i + 1..end]).as_str());
            if close.is_some() { out.push('}'); }
            i = if close.is_some() { end + 2 } else { end };
            continue;
        }
        let mut j = i + 1;
        let limit = if i + 128 < n { i + 128 } else { n };
        while j < limit && bytes[j] != b'}' && bytes[j] != b'\n' && bytes[j] != b';' {
            j += 1;
        }
        if j < limit && bytes[j] == b'}' {
            let inner = input[i + 1..j].trim();
            if let Some(raw_expr) = inner.strip_prefix("@raw ") {
                if let Some(v) = scope.resolve_ref(raw_expr) {
                    let s = value_to_string(v);
                    out.push_str(seal(s.as_str()).as_str());
                }
                i = j + 1;
                continue;
            }
            if is_valid_expr_token(inner) {
                if let Some(v) = scope.resolve_ref(inner) {
                    if !v.is_null() {
                        let s = value_to_string(v);
                        scan.feed(&out[fed..]);
                        fed = out.len();
                        scan.check(inner, s.as_str())?;
                        out.push_str(seal(security::escape_html(s.as_str()).as_str()).as_str());
                    } else if !scope.has_root_key(inner.split('.').next().unwrap_or(inner)) {
                        missing.push(inner.to_string());
                    }
                } else if !scope.has_root_key(inner.split('.').next().unwrap_or(inner)) {
                    missing.push(inner.to_string());
                }
                i = j + 1;
                continue;
            }
        }
        out.push('{');
        i += 1;
    }
    Ok(out)
}

fn is_valid_expr_token(s: &str) -> bool {
    if s.is_empty() || s.contains(' ') || s.contains(':') || s.contains('"') || s.contains('\'') {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Where the output of a template stands in HTML, kept up to date as text is added.
#[derive(Clone, Default)]
pub struct TagScan {
    state: u8,
    quote: u8,
    end: bool,
    tag: String,
    name: String,
    value: Vec<u8>,
}

impl TagScan {
    // 0 text, 1 after `<`, 2 tag name, 3 between attributes, 4 attribute name, 5 after the name, 6 before the value,
    // 7 quoted value, 8 unquoted value, 9 comment or declaration, 10 script or style text
    fn feed(&mut self, text: &str) {
        for &b in text.as_bytes() {
            // A sealed `<` is one from `{@raw}` or a component
            let b = if b == 2 { b'<' } else { b };
            let ws = b.is_ascii_whitespace();
            match self.state {
                0 => if b == b'<' { self.state = 1; self.end = false; self.tag.clear(); },
                1 => if b.is_ascii_alphabetic() { self.state = 2; self.tag.push(b.to_ascii_lowercase() as char); }
                    else if b == b'/' && !self.end { self.end = true; }
                    else if b == b'!' || b == b'?' { self.state = 9; self.value.clear(); }
                    else if b != b'<' { self.state = 0; },
                2 => if b == b'>' { self.close(); } else if ws || b == b'/' { self.state = 3; } else { self.tag.push(b.to_ascii_lowercase() as char); },
                3 => if b == b'>' { self.close(); } else if !ws && b != b'/' { self.name.clear(); self.name.push(b.to_ascii_lowercase() as char); self.state = 4; },
                4 | 5 => if b == b'>' { self.close(); }
                    else if b == b'=' { self.state = 6; self.value.clear(); }
                    else if b == b'/' { self.state = 3; }
                    else if ws { self.state = 5; }
                    else { if self.state == 5 { self.name.clear(); } self.name.push(b.to_ascii_lowercase() as char); self.state = 4; },
                6 => if b == b'>' { self.close(); } else if b == b'"' || b == b'\'' { self.quote = b; self.state = 7; } else if !ws { self.state = 8; },
                7 => if b == self.quote { self.state = 3; } else { self.value.push(b); },
                8 => if b == b'>' { self.close(); } else if ws { self.state = 3; },
                9 => {
                    self.value.push(b);
                    let v = &self.value;
                    if b == b'>' && (!v.starts_with(b"--") || v.ends_with(b"-->") || v.ends_with(b"--!>") || v.len() < 4) { self.state = 0; }
                }
                _ => {
                    if b == b'<' {
                        self.value.clear();
                        self.value.push(b);
                    } else if !self.value.is_empty() {
                        if b == b'>' || ws || b == b'/' {
                            if self.value.len() == self.tag.len() + 2
                                && self.value.starts_with(b"</")
                                && &self.value[2..] == self.tag.as_bytes()
                            {
                                self.end = true;
                                self.state = if b == b'>' { 0 } else { 3 };
                            }
                            self.value.clear();
                        } else if self.value.len() <= self.tag.len() + 2 {
                            self.value.push(b.to_ascii_lowercase());
                        } else {
                            self.value.clear();
                        }
                    }
                }
            }
        }
    }

    fn close(&mut self) {
        self.state = if !self.end && matches!(self.tag.as_str(), "script" | "style" | "textarea" | "title") { 10 } else { 0 };
        self.value.clear();
    }

    fn in_tag(&self) -> bool { (1..=8).contains(&self.state) }

    /// Refuse an expression where escaping alone is not enough: tag names, unquoted values, handlers, srcdoc, style, unsafe URLs.
    fn check(&self, expr: &str, value: &str) -> Result<(), String> {
        if self.state == 1 { return Err(format!("{{{}}} must not be a tag name", expr)); }
        if !self.in_tag() { return Ok(()); }
        if self.state != 7 { return Err(format!("{{{}}} inside a tag must be in a quoted attribute value", expr)); }
        let name = self.name.as_str();
        let local = name.rsplit(':').next().unwrap_or(name);
        if name.starts_with("on") || local.starts_with("on") || local == "srcdoc" || local == "style" {
            return Err(format!("{{{}}} is not allowed in the {} attribute", expr, name));
        }
        let is_url = matches!(local, "href" | "src" | "action" | "formaction" | "data" | "poster" | "srcset" | "ping" | "background");
        let prefix = String::from_utf8_lossy(&self.value);
        let whole = format!("{}{}", prefix, value);
        if is_url && !security::is_safe_url(whole.as_str()) {
            let deferred_expr_prefix = {
                let p = prefix.trim_start();
                if p.starts_with('{') {
                    if let Some(close) = p.find('}') {
                        !p[..close].contains(':') && is_valid_expr_token(p[1..close].trim())
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if !(deferred_expr_prefix && security::is_safe_url(value.trim_start_matches(':'))) {
                return Err(format!("blocked unsafe URL in {}=\"{{{}}}\": '{}'", name, expr, whole));
            }
        }
        Ok(())
    }
}

// ============================================================================
// Safe native Markdown renderer (strictly auto-escaped, URL-validated, zero-JS)
// ============================================================================

fn render_md_inline(text: &str) -> String {
    let mut dummy = 0usize;
    render_md_inline_ex(text, &mut dummy)
}

fn render_md_inline_ex(text: &str, img_count: &mut usize) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i: usize = 0;
    let mut no_more_code = false;
    let mut no_more_bracket = false;
    let mut no_more_bold = false;
    let mut no_more_italic = false;

    while i < n {
        // Inline code `...`
        if chars[i] == '`' && !no_more_code {
            let mut j = i + 1;
            while j < n && chars[j] != '`' { j += 1; }
            if j < n {
                let code: String = chars[i + 1..j].iter().collect();
                out.push_str("<code>");
                out.push_str(security::escape_html(code.as_str()).as_str());
                out.push_str("</code>");
                i = j + 1;
                continue;
            } else {
                no_more_code = true;
            }
        }
        // Image ![alt](url)
        if chars[i] == '!' && i + 1 < n && chars[i + 1] == '[' && !no_more_bracket {
            match parse_md_link(&chars, i + 1) {
                Ok((alt, url, end)) => {
                    if security::is_safe_url(url.as_str()) {
                        *img_count += 1;
                        if *img_count == 1 {
                            out.push_str(&format!(
                                "<img src=\"{}\" alt=\"{}\" decoding=\"async\">",
                                security::escape_html(url.as_str()),
                                security::escape_html(alt.as_str())
                            ));
                        } else {
                            out.push_str(&format!(
                                "<img src=\"{}\" alt=\"{}\" loading=\"lazy\" decoding=\"async\">",
                                security::escape_html(url.as_str()),
                                security::escape_html(alt.as_str())
                            ));
                        }
                    } else {
                        out.push_str(security::escape_html(alt.as_str()).as_str());
                    }
                    i = end;
                    continue;
                }
                Err(no_close) => {
                    if no_close { no_more_bracket = true; }
                }
            }
        }
        // Link [label](url)
        if chars[i] == '[' && !no_more_bracket {
            match parse_md_link(&chars, i) {
                Ok((label, url, end)) => {
                    if security::is_safe_url(url.as_str()) {
                        out.push_str(&format!(
                            "<a href=\"{}\">{}</a>",
                            security::escape_html(url.as_str()),
                            render_md_inline_ex(label.as_str(), img_count)
                        ));
                    } else {
                        out.push_str(security::escape_html(label.as_str()).as_str());
                    }
                    i = end;
                    continue;
                }
                Err(no_close) => {
                    if no_close { no_more_bracket = true; }
                }
            }
        }
        // Bold **...**
        if chars[i] == '*' && i + 1 < n && chars[i + 1] == '*' && !no_more_bold {
            let mut j = i + 2;
            while j + 1 < n && !(chars[j] == '*' && chars[j + 1] == '*') { j += 1; }
            if j + 1 < n {
                let inner: String = chars[i + 2..j].iter().collect();
                out.push_str("<strong>");
                out.push_str(render_md_inline_ex(inner.as_str(), img_count).as_str());
                out.push_str("</strong>");
                i = j + 2;
                continue;
            } else {
                no_more_bold = true;
            }
        }
        // Italic *...*
        if chars[i] == '*' && !no_more_italic {
            let mut j = i + 1;
            while j < n && chars[j] != '*' { j += 1; }
            if j < n && j > i + 1 {
                let inner: String = chars[i + 1..j].iter().collect();
                out.push_str("<em>");
                out.push_str(render_md_inline_ex(inner.as_str(), img_count).as_str());
                out.push_str("</em>");
                i = j + 1;
                continue;
            } else if j >= n {
                no_more_italic = true;
            }
        }
        match chars[i] {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// Returns `Ok((label, url, next_index))` or `Err(no_closing_bracket_or_paren_ahead)`.
fn parse_md_link(chars: &[char], bracket_pos: usize) -> Result<(String, String, usize), bool> {
    let n = chars.len();
    let mut j = bracket_pos + 1;
    while j < n && chars[j] != ']' { j += 1; }
    if j >= n {
        return Err(true);
    }
    if j + 2 >= n || chars[j + 1] != '(' {
        return Err(false);
    }
    let mut k = j + 2;
    while k < n && chars[k] != ')' { k += 1; }
    if k >= n {
        return Err(true);
    }
    let label: String = chars[bracket_pos + 1..j].iter().collect();
    let url: String = chars[j + 2..k].iter().collect();
    Ok((label, url.trim().to_string(), k + 1))
}

pub fn render_markdown(md: &str) -> String {
    let mut out = String::with_capacity(md.len() + 64);
    let mut in_code = false;
    let mut in_ul = false;
    let mut in_ol = false;
    let mut para = String::new();
    let mut img_count = 0usize;

    let flush_para = |p: &mut String, out: &mut String, img_count: &mut usize| {
        let t = p.trim();
        if !t.is_empty() {
            out.push_str("<p>");
            out.push_str(render_md_inline_ex(t, img_count).as_str());
            out.push_str("</p>\n");
        }
        p.clear();
    };
    let close_lists = |ul: &mut bool, ol: &mut bool, out: &mut String| {
        if *ul { out.push_str("</ul>\n"); *ul = false; }
        if *ol { out.push_str("</ol>\n"); *ol = false; }
    };

    for raw in md.lines() {
        let line = raw.trim_end();
        if line.starts_with("```") {
            flush_para(&mut para, &mut out, &mut img_count);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            if !in_code {
                in_code = true;
                let lang = line[3..].trim();
                if !lang.is_empty() && lang.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    out.push_str(&format!("<pre><code class=\"language-{}\">", lang));
                } else {
                    out.push_str("<pre><code>");
                }
            } else {
                in_code = false;
                out.push_str("</code></pre>\n");
            }
            continue;
        }
        if in_code {
            out.push_str(security::escape_html(raw).as_str());
            out.push('\n');
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush_para(&mut para, &mut out, &mut img_count);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            continue;
        }
        if trimmed == "---" || trimmed == "***" || trimmed == "___" {
            flush_para(&mut para, &mut out, &mut img_count);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            out.push_str("<hr>\n");
            continue;
        }
        if trimmed.starts_with('#') {
            let hashes = trimmed.as_bytes().iter().take_while(|&&b| b == b'#').count();
            if hashes >= 1 && hashes <= 6 && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                flush_para(&mut para, &mut out, &mut img_count);
                close_lists(&mut in_ul, &mut in_ol, &mut out);
                let text = trimmed[hashes + 1..].trim();
                out.push_str(&format!("<h{}>{}</h{}>\n", hashes, render_md_inline_ex(text, &mut img_count), hashes));
                continue;
            }
        }
        if let Some(bq) = trimmed.strip_prefix("> ") {
            flush_para(&mut para, &mut out, &mut img_count);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            out.push_str(&format!("<blockquote><p>{}</p></blockquote>\n", render_md_inline_ex(bq, &mut img_count)));
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            flush_para(&mut para, &mut out, &mut img_count);
            if in_ol { out.push_str("</ol>\n"); in_ol = false; }
            if !in_ul { out.push_str("<ul>\n"); in_ul = true; }
            out.push_str(&format!("<li>{}</li>\n", render_md_inline_ex(item, &mut img_count)));
            continue;
        }
        // Ordered list `1. item`
        let digits = trimmed.as_bytes().iter().take_while(|&&b| b.is_ascii_digit()).count();
        if digits > 0 && trimmed[digits..].starts_with(". ") {
            flush_para(&mut para, &mut out, &mut img_count);
            if in_ul { out.push_str("</ul>\n"); in_ul = false; }
            if !in_ol { out.push_str("<ol>\n"); in_ol = true; }
            out.push_str(&format!("<li>{}</li>\n", render_md_inline_ex(&trimmed[digits + 2..], &mut img_count)));
            continue;
        }
        close_lists(&mut in_ul, &mut in_ol, &mut out);
        if !para.is_empty() {
            para.push(' ');
        }
        para.push_str(trimmed);
    }
    if in_code {
        out.push_str("</code></pre>\n");
    }
    flush_para(&mut para, &mut out, &mut img_count);
    close_lists(&mut in_ul, &mut in_ol, &mut out);
    out
}

#[test]
fn test_template_raw_text_elements_and_conditional_colon_in_href() {
    let mut ctx = RenderContext::new(".", "src");
    let scope = serde_json::json!({"x": "ok", "base": "https://example.com", "on": true, "n": "8080", "evil": "javascript:alert(1)"});
    assert!(render_template(&mut ctx, "<textarea>Use <div {x}></textarea>", &scope, "", 0).is_ok());
    assert!(render_template(&mut ctx, "<title>Math <div {x}</title>", &scope, "", 0).is_ok());
    assert!(render_template(&mut ctx, "<style>/* <div {x} */</style>", &scope, "", 0).is_ok());
    let href = render_template(&mut ctx, "<a href=\"{base}{#if on}:{n}/x{/if}\">go</a>", &scope, "", 0).unwrap();
    assert_eq!(href, "<a href=\"https://example.com:8080/x\">go</a>");
    assert!(render_template(&mut ctx, "<a href=\"javascript:{#if on}{n}{/if}\">bad</a>", &scope, "", 0).is_err());
    assert!(render_template(&mut ctx, "<a href=\"data:text/html,{#if on}{n}{/if}\">bad</a>", &scope, "", 0).is_err());
    assert!(render_template(&mut ctx, "<a href=\"vbscript:{#if on}{n}{/if}\">bad</a>", &scope, "", 0).is_err());
    assert!(render_template(&mut ctx, "<a href=\"{base}{#if on}{evil}{/if}\">bad</a>", &scope, "", 0).is_err());
}
