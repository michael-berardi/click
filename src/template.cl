// Click .click component & page compiler.
// Astro-like developer ergonomics (frontmatter, <Component />, <slot />, <style>, {#each}, {#if})
// compiled in Clack to 100% static, zero-JS, auto-escaped HTML + hoisted critical CSS.

use std::collections::HashMap;
use crate::security;

#[derive(Clone)]
pub struct ParsedDoc {
    pub frontmatter: HashMap<String, String>,
    pub body: String,
    pub styles: Vec<String>,
}

/// Parse a .click source file into frontmatter key-values, extracted <style> blocks, and HTML body.
pub fn parse_click_doc(source: &str) -> ParsedDoc {
    let mut fm: HashMap<String, String> = HashMap::new();
    let clean = source.replace('\u{1}', "").replace('\u{2}', "").replace("\r\n", "\n");
    let trimmed = clean.trim_start_matches('\u{feff}');
    let mut rest = trimmed;

    if rest.starts_with("---\n") || rest.starts_with("---\r\n") {
        let after_open = if rest.starts_with("---\r\n") { &rest[5..] } else { &rest[4..] };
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

    let (body, styles) = extract_styles(rest);
    ParsedDoc {
        frontmatter: fm,
        body: body,
        styles: styles,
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
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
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

/// Extract all <style ...>...</style> blocks from a template body so they can be deduplicated and hoisted into <head>.
pub fn extract_styles(body: &str) -> (String, Vec<String>) {
    let mut out = String::with_capacity(body.len());
    let mut styles: Vec<String> = Vec::new();
    let lower = body.to_ascii_lowercase();
    let mut i: usize = 0;

    while i < body.len() {
        if let Some(rel) = lower[i..].find("<style") {
            let start = i + rel;
            let after = start + 6;
            let next_b = lower.as_bytes().get(after).copied().unwrap_or(b' ');
            if next_b == b'>' || next_b == b' ' || next_b == b'\t' || next_b == b'\n' {
                out.push_str(&body[i..start]);
                let open_end = match lower[start..].find('>') {
                    Some(p) => start + p + 1,
                    None => {
                        out.push_str(&body[start..]);
                        break;
                    }
                };
                if let Some(close_rel) = lower[open_end..].find("</style>") {
                    let close_pos = open_end + close_rel;
                    let css = body[open_end..close_pos].trim().to_string();
                    if !css.is_empty() {
                        styles.push(css);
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
    (out, styles)
}

#[derive(Clone)]
pub struct RenderContext {
    pub project_dir: String,
    pub src_dir: String,
    pub components: HashMap<String, ParsedDoc>,
    pub layouts: HashMap<String, ParsedDoc>,
    pub collected_styles: Vec<String>,
    pub seen_style_hashes: HashMap<String, bool>,
}

impl RenderContext {
    pub fn add_style(&mut self, css: &str) {
        let trimmed = css.trim();
        if trimmed.is_empty() {
            return;
        }
        let hash = std::crypto::sha256::str(trimmed);
        if !self.seen_style_hashes.contains_key(&hash) {
            self.seen_style_hashes.insert(hash, true);
            self.collected_styles.push(trimmed.to_string());
        }
    }
}

/// Resolve a dot-separated path (e.g. "seo.title" or "item.metrics.0") inside a JSON object scope.
pub fn resolve_path(scope: &serde_json::Value, expr: &str) -> serde_json::Value {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return serde_json::Value::Null;
    }
    // String literal inside expression
    if trimmed.len() >= 2 && ((trimmed.starts_with('"') && trimmed.ends_with('"')) || (trimmed.starts_with('\'') && trimmed.ends_with('\''))) {
        return serde_json::Value::String(trimmed[1..trimmed.len() - 1].to_string());
    }
    if trimmed == "true" {
        return serde_json::Value::Bool(true);
    }
    if trimmed == "false" {
        return serde_json::Value::Bool(false);
    }
    if let Ok(iv) = trimmed.parse::<i64>() {
        return serde_json::json!(iv);
    }
    let mut cur = scope;
    for part in trimmed.split('.') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(arr) = cur.as_array() {
            if let Ok(idx) = p.parse::<usize>() {
                if idx < arr.len() {
                    cur = &arr[idx];
                    continue;
                }
            }
            return serde_json::Value::Null;
        }
        if let Some(obj) = cur.as_object() {
            if let Some(next) = obj.get(p) {
                cur = next;
                continue;
            }
        }
        return serde_json::Value::Null;
    }
    cur.clone()
}

/// Mark finished output so later passes never read data as template source.
fn seal(s: &str) -> String {
    s.replace('\u{1}', "").replace('\u{2}', "").replace('{', "\u{1}").replace('<', "\u{2}")
}

/// Undo `seal` once, on the finished document.
pub fn unseal(s: &str) -> String {
    s.replace('\u{1}', "{").replace('\u{2}', "<")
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

fn is_truthy(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        serde_json::Value::String(s) => !s.is_empty() && s != "false",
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
        let l = value_to_string(&resolve_path(scope, lhs));
        let r = value_to_string(&resolve_path(scope, rhs));
        return l == r;
    }
    if let Some((lhs, rhs)) = c.split_once("!=") {
        let l = value_to_string(&resolve_path(scope, lhs));
        let r = value_to_string(&resolve_path(scope, rhs));
        return l != r;
    }
    is_truthy(&resolve_path(scope, c))
}

/// Render a template string with full component expansion, control flow ({#each}, {#if}),
/// built-in zero-JS primitives, and context-aware auto-escaping.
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
    // 1. Expand control flow blocks ({#each ...}, {#if ...})
    let after_flow = expand_control_flow(ctx, template, scope, slot_html, depth)?;
    // 2. Expand <slot /> and <Component ... /> / <Component>...</Component>
    let after_components = expand_components(ctx, after_flow.as_str(), scope, slot_html, depth)?;
    // 3. Interpolate {expr} (auto-escaped) and {@raw expr}
    interpolate_expressions(after_components.as_str(), scope)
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
            // Parse "<list_expr> as <item_var>" or "<list_expr> as <item_var>, <idx_var>"
            let Some((list_expr, vars_part)) = header.split_once(" as ") else {
                return Err(format!("invalid {{#each}} syntax: '{}'", header));
            };
            let (item_var, idx_var) = match vars_part.split_once(',') {
                Some((a, b)) => (a.trim(), Some(b.trim())),
                None => (vars_part.trim(), None),
            };
            let list_val = resolve_path(scope, list_expr);
            if let Some(arr) = list_val.as_array() {
                for (idx, item) in arr.iter().enumerate() {
                    let mut child_scope = scope.clone();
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

        // Advance UTF-8 safely to next potential directive `{#`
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

fn expand_components(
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
        if rest.starts_with("<slot />") {
            out.push_str(slot_html);
            i += 8;
            continue;
        }
        if rest.starts_with("<slot/>") {
            out.push_str(slot_html);
            i += 7;
            continue;
        }
        // PascalCase component tag: `<Uppercase...`
        if rest.starts_with('<') && rest.len() > 2 {
            let b1 = rest.as_bytes()[1];
            if b1 >= b'A' && b1 <= b'Z' {
                if let Some((tag_name, attr_str, self_closing, open_len)) = parse_component_open(rest) {
                    let (children_raw, total_len) = if self_closing {
                        (String::new(), open_len)
                    } else {
                        let close_tag = format!("</{}>", tag_name);
                        let after_open = &rest[open_len..];
                        let Some(close_pos) = after_open.find(close_tag.as_str()) else {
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
                        let mut comp_scope = scope.clone();
                        if let Some(obj) = comp_scope.as_object_mut() {
                            for (k, v) in &comp.frontmatter {
                                obj.insert(k.clone(), serde_json::Value::String(v.clone()));
                            }
                            for (k, v) in &props {
                                obj.insert(k.clone(), v.clone());
                            }
                        }
                        let rendered = render_template(ctx, comp.body.as_str(), &comp_scope, rendered_children.as_str(), depth + 1)?;
                        out.push_str(rendered.as_str());
                        i += total_len;
                        continue;
                    }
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
    let name = s[1..pos].to_string();
    let mut in_q: u8 = 0;
    let mut brace_depth: usize = 0;
    let attr_start = pos;
    while pos < bytes.len() {
        let b = bytes[pos];
        if in_q != 0 {
            if b == in_q {
                in_q = 0;
            }
        } else if b == b'"' || b == b'\'' {
            in_q = b;
        } else if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' && brace_depth > 0 {
            brace_depth -= 1;
        } else if brace_depth == 0 && b == b'/' && pos + 1 < bytes.len() && bytes[pos + 1] == b'>' {
            return Some((name, s[attr_start..pos].trim().to_string(), true, pos + 2));
        } else if brace_depth == 0 && b == b'>' {
            return Some((name, s[attr_start..pos].trim().to_string(), false, pos + 1));
        }
        pos += 1;
    }
    None
}

fn parse_component_props(attr_str: &str, scope: &serde_json::Value) -> HashMap<String, serde_json::Value> {
    let mut map: HashMap<String, serde_json::Value> = HashMap::new();
    let bytes = attr_str.as_bytes();
    let n = bytes.len();
    let mut i: usize = 0;

    while i < n {
        while i < n && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\n' || bytes[i] == b'\r') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let key_start = i;
        while i < n && bytes[i] != b'=' && bytes[i] != b' ' && bytes[i] != b'\t' && bytes[i] != b'\n' {
            i += 1;
        }
        let key = attr_str[key_start..i].trim().to_string();
        if key.is_empty() {
            break;
        }
        while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i < n && bytes[i] == b'=' {
            i += 1;
            while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            if i < n && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < n && bytes[i] != q {
                    i += 1;
                }
                let val = attr_str[v_start..i].to_string();
                if i < n {
                    i += 1;
                }
                map.insert(key, serde_json::Value::String(fill_prop(val.as_str(), scope)));
            } else if i < n && bytes[i] == b'{' {
                i += 1;
                let v_start = i;
                let mut depth: usize = 1;
                while i < n && depth > 0 {
                    if bytes[i] == b'{' {
                        depth += 1;
                    } else if bytes[i] == b'}' {
                        depth -= 1;
                    }
                    if depth > 0 {
                        i += 1;
                    }
                }
                let expr = attr_str[v_start..i].trim();
                if i < n {
                    i += 1;
                }
                map.insert(key, resolve_path(scope, expr));
            }
        } else {
            map.insert(key, serde_json::Value::Bool(true));
        }
    }
    map
}

/// Fill `{expr}` inside a quoted prop. Not escaped here: the component escapes it where it is printed.
fn fill_prop(val: &str, scope: &serde_json::Value) -> String {
    let mut out = String::new();
    let mut rest = val;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let expr = after[..close].trim();
            if is_valid_expr_token(expr) {
                out.push_str(value_to_string(&resolve_path(scope, expr)).as_str());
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
/// Skips CSS-like `{ ... }` blocks where content contains `:` or `;` or newlines.
fn interpolate_expressions(input: &str, scope: &serde_json::Value) -> Result<String, String> {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i: usize = 0;

    while i < n {
        // Fast scan to next `{` or `<script`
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
            // Copy well-formed `<script ...>...</script>` verbatim so JSON-LD `{...}` never executes as template code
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
            // Not a complete `<script ...>...</script>` tag (`<script-runner>`, `<scripty>`, unclosed): emit `<` and advance
            out.push('<');
            i += 1;
            continue;
        }
        if i + 1 < n && bytes[i + 1] == b'{' {
            // {{text}} prints {text}
            let close = input[i + 2..].find("}}").map(|p| i + 2 + p);
            let end = close.unwrap_or(i + 2);
            out.push_str(seal(&input[i + 1..end]).as_str());
            if close.is_some() { out.push('}'); }
            i = if close.is_some() { end + 2 } else { end };
            continue;
        }
        // Find matching `}` within 128 bytes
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
fn check_attr_context(out: &str, expr: &str, value: &str) -> Result<(), String> {
    let b = out.as_bytes();
    let Some(lt) = out.rfind('<') else { return Ok(()); };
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
const A11Y_DIALOG_CSS: &str = "
.click-a11y-popover{position:fixed;inset:auto 1.25rem 1.25rem auto;margin:0;max-width:22rem;width:calc(100vw - 2.5rem);background:#0c1118;color:#f4f7fb;border:1px solid rgba(255,255,255,.16);border-radius:14px;padding:1.25rem;box-shadow:0 24px 64px rgba(0,0,0,.65);z-index:200}
.click-a11y-popover::backdrop{background:rgba(0,0,0,.55)}
.click-a11y-head{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:.85rem}
.click-a11y-title{font-size:1rem;font-weight:600;margin:0;color:#fff}
.click-a11y-close{background:rgba(255,255,255,.08);color:#fff;border:1px solid rgba(255,255,255,.16);border-radius:8px;padding:.3rem .65rem;font-size:.82rem;cursor:pointer}
.click-a11y-close:hover,.click-a11y-close:focus-visible{background:rgba(255,255,255,.18);outline:2px solid #60a5fa;outline-offset:2px}
.click-a11y-list{display:grid;gap:.6rem}
.click-a11y-opt{display:flex;align-items:center;justify-content:space-between;gap:.75rem;padding:.55rem .7rem;border-radius:10px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);font-size:.88rem;cursor:pointer}
.click-a11y-opt input{width:1.1rem;height:1.1rem;accent-color:#60a5fa}
.click-a11y-foot{margin-top:.85rem;display:flex;align-items:center;justify-content:space-between;font-size:.8rem;color:rgba(244,247,251,.72)}
.click-a11y-foot a{color:#93c5fd;text-decoration:underline}
.click-a11y-reset{background:none;border:none;color:#93c5fd;text-decoration:underline;cursor:pointer;font-size:.8rem;padding:0}
html:has(#click-a11y-text:checked){font-size:118%}
html:has(#click-a11y-contrast:checked){filter:contrast(1.22)}
html:has(#click-a11y-motion:checked) *,html:has(#click-a11y-motion:checked) *::before,html:has(#click-a11y-motion:checked) *::after{animation-duration:.001ms!important;animation-iteration-count:1!important;transition-duration:.001ms!important;scroll-behavior:auto!important}
html:has(#click-a11y-links:checked) a{text-decoration:underline!important;text-underline-offset:3px!important}
html:has(#click-a11y-spacing:checked) body{letter-spacing:.035em;word-spacing:.08em;line-height:1.8}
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
