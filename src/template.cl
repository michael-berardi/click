// Click .click & .md component/page compiler.
// Astro-like developer ergonomics (frontmatter, <Component />, named <slot />, scoped <style>,
// {#each}, {#if}, native Markdown) compiled in Clack to 100% static, zero-JS, auto-escaped HTML.

use std::collections::HashMap;
use crate::security;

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
    let clean = source.replace('\u{1}', "").replace('\u{2}', "").replace("\r\n", "\n");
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
    let clean = source.replace('\u{1}', "").replace('\u{2}', "").replace("\r\n", "\n");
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

fn extract_tag_attr(open_tag: &str, attr_name: &str) -> Option<String> {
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
            if b == b'\\' && i + 1 < bytes.len() { let ns = prelude[i + 1..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1); i += 1 + ns; continue; }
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
                let next_step = css[i + 1..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
                out.push_str(&css[i + 1..i + 1 + next_step]);
                i += 1 + next_step;
                continue;
            }
            if c == in_str { in_str = 0; }
            let step = css[i..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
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
        let step = css[i..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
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
            if b == b'\\' && i + 1 < n { let ns = css[i + 1..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1); i += 1 + ns; continue; }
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
                    if c == b'\\' && j + 1 < n { let ns = css[j + 1..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1); j += 1 + ns; continue; }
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
    pub collected_styles: Vec<String>,
    /// Digests of `collected_styles`, in the same order.
    pub style_hashes: Vec<String>,
    /// Names in `{name}` that the page itself uses but nothing defines: they render as empty text.
    pub undefined: Vec<String>,
    /// Layouts and components leave optional values out on purpose, so only the page's own text is watched.
    pub watch_undefined: bool,
}

impl RenderContext {
    pub fn add_style(&mut self, css: &str) {
        let trimmed = css.trim();
        if trimmed.is_empty() {
            return;
        }
        self.add_hashed_style(trimmed, std::crypto::sha256::str(trimmed).as_str());
    }

    /// `add_style` for trimmed, non-empty CSS whose digest is already known.
    pub fn add_hashed_style(&mut self, css: &str, hash: &str) {
        if !self.style_hashes.iter().any(|h| h == hash) {
            self.style_hashes.push(hash.to_string());
            self.collected_styles.push(css.to_string());
        }
    }
}

/// Resolve a dot-separated path (e.g. "seo.title" or "item.metrics.0") inside a JSON object scope.
pub fn resolve_path(scope: &serde_json::Value, expr: &str) -> serde_json::Value {
    let mut cur = scope;
    for part in expr.trim().split('.') {
        if part.is_empty() {
            continue;
        }
        if let Some(obj) = cur.as_object() {
            if let Some(v) = obj.get(part) {
                cur = v;
                continue;
            }
            return serde_json::Value::Null;
        }
        if let Some(arr) = cur.as_array() {
            if let Ok(idx) = part.parse::<usize>() {
                if let Some(v) = arr.get(idx) {
                    cur = v;
                    continue;
                }
            }
            return serde_json::Value::Null;
        }
        return serde_json::Value::Null;
    }
    cur.clone()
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

pub fn seal(s: &str) -> String {
    let clean = if s.contains('\u{1}') || s.contains('\u{2}') {
        s.replace('\u{1}', "").replace('\u{2}', "")
    } else {
        s.to_string()
    };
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

fn eval_condition(scope: &serde_json::Value, cond: &str) -> bool {
    let c = cond.trim();
    if let Some(inner) = c.strip_prefix('!') {
        return !eval_condition(scope, inner);
    }
    if let Some((lhs, rhs)) = c.split_once("==") {
        let lv = value_to_string(&resolve_path(scope, lhs.trim()));
        let rv = unquote_fm(rhs.trim());
        return lv == rv;
    }
    if let Some((lhs, rhs)) = c.split_once("!=") {
        let lv = value_to_string(&resolve_path(scope, lhs.trim()));
        let rv = unquote_fm(rhs.trim());
        return lv != rv;
    }
    is_truthy(&resolve_path(scope, c))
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
    if depth > 32 {
        return Err("template recursion depth limit (32) exceeded".to_string());
    }
    let after_flow = expand_control_flow(ctx, template, scope, slot_html, depth)?;
    let after_components = expand_components(ctx, after_flow.as_str(), scope, slot_html, depth)?;
    let mut missing: Vec<String> = Vec::new();
    let out = interpolate_expressions(after_components.as_str(), scope, &mut missing)?;
    if ctx.watch_undefined {
        for name in missing { if !ctx.undefined.contains(&name) { ctx.undefined.push(name); } }
    }
    Ok(out)
}

fn expand_control_flow(
    ctx: &mut RenderContext,
    input: &str,
    scope: &serde_json::Value,
    slot_html: &str,
    depth: usize,
) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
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
            let list_val = resolve_path(scope, list_expr);
            if let Some(arr) = list_val.as_array() {
                // Reuse a single cloned child scope across iterations (O(N) instead of O(N^2) scope cloning)
                let mut child_scope = scope.clone();
                for (idx, item) in arr.iter().enumerate() {
                    if let Some(obj) = child_scope.as_object_mut() {
                        obj.insert(item_var.to_string(), item.clone());
                        if let Some(iv) = idx_var {
                            obj.insert(iv.to_string(), serde_json::json!(idx));
                        }
                    }
                    let rendered = render_template(ctx, inner.as_str(), &child_scope, slot_html, depth + 1)?;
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
                let rendered = render_template(ctx, chosen.as_str(), scope, slot_html, depth + 1)?;
                out.push_str(rendered.as_str());
            }
            i = block_end;
            continue;
        }

        let step = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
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
        if let Some(ch) = rest.chars().next() {
            pos += ch.len_utf8();
        } else {
            pos += 1;
        }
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
        if let Some(ch) = rest.chars().next() {
            pos += ch.len_utf8();
        } else {
            pos += 1;
        }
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
        let step = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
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
        if let Some(slot_name) = extract_tag_attr(open_tag, "slot") {
            let tag_name: String = open_tag[1..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            let self_closing = open_tag.ends_with("/>");
            if !tag_name.is_empty() && !self_closing {
                let after = &tag_rest[gt_rel + 1..];
                if let Some(close_rel) = find_balanced_html_close(after, tag_name.as_str()) {
                    let close_len = tag_name.len() + 3;
                    let elem_html = format!("{}{}</{}>", strip_slot_attr(open_tag), &after[..close_rel], tag_name);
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

fn find_gt_quoted(s: &str) -> Option<usize> {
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

fn find_balanced_html_close(after: &str, tag_name: &str) -> Option<usize> {
    let lower = after.to_ascii_lowercase();
    let tlow = tag_name.to_ascii_lowercase();
    let open_p = format!("<{}", tlow);
    let close_p = format!("</{}>", tlow);
    let mut pos = 0usize;
    let mut depth = 1usize;
    while pos < lower.len() {
        let rest = &lower[pos..];
        if rest.starts_with(close_p.as_str()) {
            depth -= 1;
            if depth == 0 {
                return Some(pos);
            }
            pos += close_p.len();
            continue;
        }
        if rest.starts_with(open_p.as_str()) {
            let nb = rest.as_bytes().get(open_p.len()).copied().unwrap_or(0);
            if matches!(nb, b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
                if let Some(gt) = find_gt_quoted(&after[pos..]) {
                    if !after[pos..=pos + gt].ends_with("/>") {
                        depth += 1;
                    }
                    pos += gt + 1;
                    continue;
                }
            }
        }
        let step = after[pos..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        let next_lt = after[pos + step..].find('<').map(|p| p + step).unwrap_or(after.len() - pos);
        pos += next_lt;
    }
    None
}

fn strip_slot_attr(open_tag: &str) -> String {
    let lower = open_tag.to_ascii_lowercase();
    if let Some(pos) = lower.find(" slot=") {
        let after = &open_tag[pos + 6..];
        let end_rel = if after.starts_with('"') {
            after[1..].find('"').map(|p| p + 2).unwrap_or(0)
        } else if after.starts_with('\'') {
            after[1..].find('\'').map(|p| p + 2).unwrap_or(0)
        } else {
            after.find(|c: char| c.is_ascii_whitespace() || c == '>').unwrap_or(0)
        };
        if end_rel > 0 {
            return format!("{}{}", &open_tag[..pos], &open_tag[pos + 6 + end_rel..]);
        }
    }
    open_tag.to_string()
}

fn expand_components(
    ctx: &mut RenderContext,
    input: &str,
    scope: &serde_json::Value,
    slot_html: &str,
    depth: usize,
) -> Result<String, String> {
    let (default_slot, named_slots) = extract_named_slots(slot_html);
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
                        Some(name) => named_slots.get(name.as_str()).cloned().unwrap_or_default(),
                        None => default_slot.clone(),
                    };
                    if !content.trim().is_empty() {
                        out.push_str(content.as_str());
                    } else if !fallback.is_empty() {
                        let rendered_fb = render_template(ctx, fallback.as_str(), scope, "", depth + 1)?;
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
                        render_template(ctx, children_raw.as_str(), scope, slot_html, depth + 1)?
                    };

                    let props = parse_component_props(attr_str.as_str(), scope);

                    // Built-in Click Zero-JS Primitives
                    if tag_name == "ClickScrollProgress" {
                        ctx.add_style(SCROLL_PROGRESS_CSS);
                        out.push_str("<div class=\"click-scroll-progress\" aria-hidden=\"true\"></div>");
                        i += total_len;
                        continue;
                    }
                    if tag_name == "ClickA11yDialog" {
                        ctx.add_style(A11Y_DIALOG_CSS);
                        out.push_str(A11Y_DIALOG_HTML);
                        i += total_len;
                        continue;
                    }
                    if tag_name == "ClickJsonLd" {
                        if let Some(data_val) = props.get("data") {
                            let raw_json = data_val.to_string();
                            let safe = security::escape_json_ld(raw_json.as_str());
                            out.push_str("<script type=\"application/ld+json\">");
                            out.push_str(seal(safe.as_str()).as_str());
                            out.push_str("</script>");
                        }
                        i += total_len;
                        continue;
                    }

                    // User component in src/components/<Name>.click
                    if let Some(comp) = ctx.components.get(&tag_name).cloned() {
                        for st in &comp.styles {
                            ctx.add_style(st.as_str());
                        }
                        let scope_attr = if !comp.scoped_styles.is_empty() {
                            let h = &std::crypto::sha256::str(tag_name.as_str())[..8];
                            let attr = format!("data-ck-{}", h);
                            for sst in &comp.scoped_styles {
                                ctx.add_style(scope_css(sst.as_str(), attr.as_str()).as_str());
                            }
                            Some(attr)
                        } else {
                            None
                        };
                        let mut comp_scope = scope.clone();
                        if let Some(obj) = comp_scope.as_object_mut() {
                            for (k, v) in &comp.frontmatter {
                                obj.insert(k.clone(), serde_json::Value::String(v.clone()));
                            }
                            for (k, v) in &props {
                                obj.insert(k.clone(), v.clone());
                            }
                        }
                        let watching = std::mem::replace(&mut ctx.watch_undefined, false);
                        let rendered = render_template(ctx, comp.body.as_str(), &comp_scope, rendered_children.as_str(), depth + 1);
                        ctx.watch_undefined = watching;
                        let rendered = rendered?;
                        if let Some(attr) = scope_attr {
                            out.push_str(&format!("<div {} style=\"display:contents\">{}</div>", attr, rendered));
                        } else {
                            out.push_str(rendered.as_str());
                        }
                        i += total_len;
                        continue;
                    }

                    // Fail loudly on unknown PascalCase components instead of emitting literal broken tags
                    return Err(format!("unknown component <{}> (not found in src/components/{}.click)", tag_name, tag_name));
                }
            }
        }

        let step = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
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
    let mut in_dq = false;
    let mut in_sq = false;
    let mut brace_depth: usize = 0;

    while pos < bytes.len() {
        let b = bytes[pos];
        if b == b'"' && !in_sq && brace_depth == 0 {
            in_dq = !in_dq;
        } else if b == b'\'' && !in_dq && brace_depth == 0 {
            in_sq = !in_sq;
        } else if !in_dq && !in_sq {
            if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' && brace_depth > 0 {
                brace_depth -= 1;
            } else if b == b'>' && brace_depth == 0 {
                let mut attr_end = pos;
                let mut self_closing = false;
                if attr_end > attr_start && bytes[attr_end - 1] == b'/' {
                    self_closing = true;
                    attr_end -= 1;
                }
                let attrs = s[attr_start..attr_end].trim().to_string();
                return Some((tag_name, attrs, self_closing, pos + 1));
            }
        }
        pos += 1;
    }
    None
}

fn parse_component_props(attr_str: &str, scope: &serde_json::Value) -> HashMap<String, serde_json::Value> {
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
            let val = resolve_path(scope, expr);
            map.insert(name, val);
        } else {
            let val_start = i;
            while i < n && bytes[i] != b' ' && bytes[i] != b'\t' && bytes[i] != b'\n' { i += 1; }
            map.insert(name, serde_json::Value::String(attr_str[val_start..i].to_string()));
        }
    }
    map
}

fn interpolate_string_simple(s: &str, scope: &serde_json::Value) -> String {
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
                let v = resolve_path(scope, expr);
                out.push_str(value_to_string(&v).as_str());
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
fn interpolate_expressions(input: &str, scope: &serde_json::Value, missing: &mut Vec<String>) -> Result<String, String> {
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
                let lower_tail = input[i..].to_ascii_lowercase();
                if let Some(close_rel) = lower_tail.find("</script>") {
                    let close_end = i + close_rel + 9;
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
                let v = value_to_string(&resolve_path(scope, raw_expr));
                out.push_str(seal(v.as_str()).as_str());
                i = j + 1;
                continue;
            }
            if is_valid_expr_token(inner) {
                let v = resolve_path(scope, inner);
                if !v.is_null() {
                    let s = value_to_string(&v);
                    check_attr_context(&out, inner, s.as_str())?;
                    out.push_str(seal(security::escape_html(s.as_str()).as_str()).as_str());
                } else if scope.get(inner.split('.').next().unwrap_or(inner)).is_none() {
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
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

/// Refuse an expression where escaping alone is not enough: unquoted values, handlers, srcdoc, style, unsafe URLs.
/// Properly ignores ordinary prose `<` (e.g. `x < y`) by requiring `<[a-zA-Z]` and valid `name_end > lt + 1`.
fn check_attr_context(out: &str, expr: &str, value: &str) -> Result<(), String> {
    let b = out.as_bytes();
    let Some(lt) = out.rfind('<') else { return Ok(()); };
    // Only treat `<` as an HTML start tag if immediately followed by an ASCII letter
    let Some(&first) = b.get(lt + 1) else { return Ok(()); };
    if !first.is_ascii_alphabetic() {
        return Ok(());
    }
    let mut i = lt + 1;
    let mut quote: u8 = 0;
    let mut val_start: usize = 0;
    let mut name_end: usize = 0;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == quote { quote = 0; }
        } else if c == b'"' || c == b'\'' {
            quote = c;
            val_start = i + 1;
        } else if c == b'=' {
            name_end = i;
        } else if c == b'>' {
            return Ok(());
        }
        i += 1;
    }
    if quote == 0 {
        return Err(format!("{{{}}} inside a tag must be in a quoted attribute value", expr));
    }
    if name_end <= lt + 1 || name_end > out.len() {
        return Err(format!("{{{}}} inside a malformed attribute context", expr));
    }
    let head = out[lt + 1..name_end].trim_end().to_ascii_lowercase();
    let name = head.rsplit(|c: char| c.is_ascii_whitespace() || c == '/' || c == '"' || c == '\'').next().unwrap_or("").to_string();
    if name.starts_with("on") || name == "srcdoc" || name == "style" {
        return Err(format!("{{{}}} is not allowed in the {} attribute", expr, name));
    }
    let is_url = matches!(name.as_str(), "href" | "src" | "action" | "formaction" | "xlink:href" | "data" | "poster" | "srcset" | "ping" | "background");
    let whole = format!("{}{}", &out[val_start..], value);
    if is_url && !security::is_safe_url(whole.as_str()) {
        return Err(format!("blocked unsafe URL in {}=\"{{{}}}\": '{}'", name, expr, whole));
    }
    Ok(())
}

// ============================================================================
// Zero-dependency XSS-safe Markdown-to-HTML Renderer (for .md pages & content)
// ============================================================================

fn render_md_inline(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + 16);
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut i = 0usize;

    while i < n {
        // Inline code `...`
        if chars[i] == '`' {
            let mut j = i + 1;
            while j < n && chars[j] != '`' { j += 1; }
            if j < n {
                let code: String = chars[i + 1..j].iter().collect();
                out.push_str("<code>");
                out.push_str(security::escape_html(code.as_str()).as_str());
                out.push_str("</code>");
                i = j + 1;
                continue;
            }
        }
        // Image ![alt](url)
        if chars[i] == '!' && i + 1 < n && chars[i + 1] == '[' {
            if let Some((alt, url, end)) = parse_md_link(&chars, i + 1) {
                if security::is_safe_url(url.as_str()) {
                    out.push_str(&format!(
                        "<img src=\"{}\" alt=\"{}\" loading=\"lazy\" decoding=\"async\">",
                        security::escape_html(url.as_str()),
                        security::escape_html(alt.as_str())
                    ));
                } else {
                    out.push_str(security::escape_html(alt.as_str()).as_str());
                }
                i = end;
                continue;
            }
        }
        // Link [label](url)
        if chars[i] == '[' {
            if let Some((label, url, end)) = parse_md_link(&chars, i) {
                if security::is_safe_url(url.as_str()) {
                    out.push_str(&format!(
                        "<a href=\"{}\">{}</a>",
                        security::escape_html(url.as_str()),
                        render_md_inline(label.as_str())
                    ));
                } else {
                    out.push_str(security::escape_html(label.as_str()).as_str());
                }
                i = end;
                continue;
            }
        }
        // Bold **...**
        if chars[i] == '*' && i + 1 < n && chars[i + 1] == '*' {
            let mut j = i + 2;
            while j + 1 < n && !(chars[j] == '*' && chars[j + 1] == '*') { j += 1; }
            if j + 1 < n {
                let inner: String = chars[i + 2..j].iter().collect();
                out.push_str("<strong>");
                out.push_str(render_md_inline(inner.as_str()).as_str());
                out.push_str("</strong>");
                i = j + 2;
                continue;
            }
        }
        // Italic *...*
        if chars[i] == '*' {
            let mut j = i + 1;
            while j < n && chars[j] != '*' { j += 1; }
            if j < n && j > i + 1 {
                let inner: String = chars[i + 1..j].iter().collect();
                out.push_str("<em>");
                out.push_str(render_md_inline(inner.as_str()).as_str());
                out.push_str("</em>");
                i = j + 1;
                continue;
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

fn parse_md_link(chars: &[char], bracket_pos: usize) -> Option<(String, String, usize)> {
    let n = chars.len();
    let mut j = bracket_pos + 1;
    while j < n && chars[j] != ']' { j += 1; }
    if j + 2 >= n || chars[j + 1] != '(' {
        return None;
    }
    let mut k = j + 2;
    while k < n && chars[k] != ')' { k += 1; }
    if k >= n {
        return None;
    }
    let label: String = chars[bracket_pos + 1..j].iter().collect();
    let url: String = chars[j + 2..k].iter().collect();
    Some((label, url.trim().to_string(), k + 1))
}

pub fn render_markdown(md: &str) -> String {
    let mut out = String::with_capacity(md.len() + 64);
    let mut in_code = false;
    let mut in_ul = false;
    let mut in_ol = false;
    let mut para = String::new();

    let flush_para = |p: &mut String, out: &mut String| {
        let t = p.trim();
        if !t.is_empty() {
            out.push_str("<p>");
            out.push_str(render_md_inline(t).as_str());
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
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            if !in_code {
                in_code = true;
                let lang = line[3..].trim();
                if !lang.is_empty() && lang.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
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
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            continue;
        }
        if trimmed == "---" || trimmed == "***" || trimmed == "___" {
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            out.push_str("<hr>\n");
            continue;
        }
        if trimmed.starts_with('#') {
            let hashes = trimmed.chars().take_while(|&c| c == '#').count();
            if hashes >= 1 && hashes <= 6 && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                flush_para(&mut para, &mut out);
                close_lists(&mut in_ul, &mut in_ol, &mut out);
                let text = trimmed[hashes + 1..].trim();
                out.push_str(&format!("<h{}>{}</h{}>\n", hashes, render_md_inline(text), hashes));
                continue;
            }
        }
        if let Some(bq) = trimmed.strip_prefix("> ") {
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            out.push_str(&format!("<blockquote><p>{}</p></blockquote>\n", render_md_inline(bq)));
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            flush_para(&mut para, &mut out);
            if in_ol { out.push_str("</ol>\n"); in_ol = false; }
            if !in_ul { out.push_str("<ul>\n"); in_ul = true; }
            out.push_str(&format!("<li>{}</li>\n", render_md_inline(item)));
            continue;
        }
        // Ordered list `1. item`
        let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits > 0 && trimmed[digits..].starts_with(". ") {
            flush_para(&mut para, &mut out);
            if in_ul { out.push_str("</ul>\n"); in_ul = false; }
            if !in_ol { out.push_str("<ol>\n"); in_ol = true; }
            out.push_str(&format!("<li>{}</li>\n", render_md_inline(&trimmed[digits + 2..])));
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
    flush_para(&mut para, &mut out);
    close_lists(&mut in_ul, &mut in_ol, &mut out);
    out
}

// Built-in Click Zero-JS CSS Scroll Progress primitive (0 B JavaScript)
const SCROLL_PROGRESS_CSS: &str = "
.click-scroll-progress{position:fixed;top:0;left:0;right:0;height:2px;z-index:100;background:linear-gradient(90deg,#60a5fa,#a78bfa,#38bdf8);transform-origin:0 50%;transform:scaleX(0);pointer-events:none}
@supports (animation-timeline: scroll()){
  .click-scroll-progress{animation:click-scroll-grow linear both;animation-timeline:scroll(root)}
  @keyframes click-scroll-grow{from{transform:scaleX(0)}to{transform:scaleX(1)}}
}
@media (prefers-reduced-motion:reduce){.click-scroll-progress{display:none}}
";

// Built-in Click Zero-JS WCAG 2.1 AA Accessibility Options Dialog (Popover API + pure CSS :has(), 0 B JavaScript!)
// Includes @supports fallback for Safari <17 / Firefox <125 / Chrome <114, 44px touch targets, and Windows High Contrast.
const A11Y_DIALOG_CSS: &str = "
@supports not selector(:popover-open){[popover]{display:none!important}}
.click-a11y-popover{position:fixed;inset:auto 1.25rem 1.25rem auto;margin:0;max-width:22rem;width:calc(100vw - 2.5rem);background:#0c1118;color:#f4f7fb;border:1px solid rgba(255,255,255,.16);border-radius:14px;padding:1.25rem;box-shadow:0 24px 64px rgba(0,0,0,.65);z-index:200}
.click-a11y-popover::backdrop{background:rgba(0,0,0,.55)}
.click-a11y-head{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:.85rem}
.click-a11y-title{font-size:1rem;font-weight:600;margin:0;color:#fff}
.click-a11y-close{background:rgba(255,255,255,.08);color:#fff;border:1px solid rgba(255,255,255,.16);border-radius:8px;padding:.5rem .85rem;min-height:44px;min-width:44px;font-size:.875rem;cursor:pointer}
.click-a11y-close:hover,.click-a11y-close:focus-visible{background:rgba(255,255,255,.18);outline:2px solid #60a5fa;outline-offset:2px}
.click-a11y-list{display:grid;gap:.6rem}
.click-a11y-opt{display:flex;align-items:center;justify-content:space-between;gap:.75rem;padding:.65rem .75rem;min-height:44px;border-radius:10px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);font-size:.9rem;cursor:pointer}
.click-a11y-opt input{width:1.25rem;height:1.25rem;accent-color:#60a5fa}
.click-a11y-foot{margin-top:.85rem;display:flex;align-items:center;justify-content:space-between;gap:.75rem;font-size:.85rem;color:rgba(244,247,251,.72)}
.click-a11y-foot a{color:#93c5fd;text-decoration:underline;min-height:44px;display:inline-flex;align-items:center}
.click-a11y-reset{background:none;border:none;color:#93c5fd;text-decoration:underline;cursor:pointer;font-size:.85rem;padding:.5rem .25rem;min-height:44px}
@media (forced-colors:active){.click-a11y-popover,.click-a11y-opt,.click-a11y-close{border:2px solid CanvasText}.click-a11y-close:focus-visible,.click-a11y-reset:focus-visible{outline:2px solid Highlight}}
@supports selector(:has(*)){
  html:has(#click-a11y-text:checked){font-size:118%}
  html:has(#click-a11y-contrast:checked){filter:contrast(1.22)}
  html:has(#click-a11y-motion:checked) *,html:has(#click-a11y-motion:checked) *::before,html:has(#click-a11y-motion:checked) *::after{animation-duration:.001ms!important;animation-iteration-count:1!important;transition-duration:.001ms!important;scroll-behavior:auto!important}
  html:has(#click-a11y-links:checked) a{text-decoration:underline!important;text-underline-offset:3px!important}
  html:has(#click-a11y-spacing:checked) body{letter-spacing:.035em;word-spacing:.08em;line-height:1.8}
}
";

const A11Y_DIALOG_HTML: &str = "
<div id=\"click-a11y-dialog\" popover class=\"click-a11y-popover\" role=\"dialog\" aria-labelledby=\"click-a11y-heading\">
  <div class=\"click-a11y-head\">
    <h2 id=\"click-a11y-heading\" class=\"click-a11y-title\">Accessibility Options</h2>
    <button type=\"button\" popovertarget=\"click-a11y-dialog\" popovertargetaction=\"hide\" class=\"click-a11y-close\">Close</button>
  </div>
  <form class=\"click-a11y-list\" action=\"#\" method=\"get\">
    <label class=\"click-a11y-opt\"><span>Larger text</span><input type=\"checkbox\" id=\"click-a11y-text\"></label>
    <label class=\"click-a11y-opt\"><span>High contrast</span><input type=\"checkbox\" id=\"click-a11y-contrast\"></label>
    <label class=\"click-a11y-opt\"><span>Reduce motion</span><input type=\"checkbox\" id=\"click-a11y-motion\"></label>
    <label class=\"click-a11y-opt\"><span>Underline all links</span><input type=\"checkbox\" id=\"click-a11y-links\"></label>
    <label class=\"click-a11y-opt\"><span>Readable spacing</span><input type=\"checkbox\" id=\"click-a11y-spacing\"></label>
    <div class=\"click-a11y-foot\">
      <a href=\"/accessibility/\">Accessibility Statement</a>
      <button type=\"reset\" class=\"click-a11y-reset\">Reset defaults</button>
    </div>
  </form>
</div>
";
