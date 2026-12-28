// Scroll reveals for ported pages. Sites hide content (`opacity: 0`) until a script marks it visible, and a
// port has no script. This settles that content in its final state and gives it a scroll-driven entrance.

use std::collections::HashMap;
use crate::css_purge::{find_matching_brace, split_selectors, strip_css_comments};
use crate::port::{extract_attr_value, open_tag_at};

/// Classes a script adds when an element scrolls into view. Menu states (`open`, `active`) are not here.
const REVEAL_CLASSES: [&str; 17] = [
    "is-visible", "visible", "in-view", "is-in-view", "inview", "is-inview", "in-viewport", "is-in-viewport", "revealed",
    "is-revealed", "reveal-in", "rv-in", "is-shown", "animate-in", "is-animated", "animated", "has-entered",
];
const REVEAL_ATTRS: [&str; 6] = ["data-visible", "data-in-view", "data-inview", "data-revealed", "data-entered", "data-shown"];
/// Closed interface parts are hidden on purpose.
const CLOSED_UI: [&str; 19] = [
    "modal", "dialog", "menu", "tooltip", "toast", "popover", "dropdown", "drawer", "overlay", "backdrop", "lightbox",
    "snackbar", "accordion", "tabpanel", "tab-panel", "slide", "carousel", "[hidden", ":hover",
];
const REVEAL_PROPS: [&str; 9] = ["opacity", "visibility", "transform", "translate", "scale", "rotate", "filter", "clip-path", "animation-play-state"];

struct Rule {
    context: Vec<String>,
    selector: String,
    decls: Vec<(String, String)>,
}

/// Flatten a stylesheet (nesting included) into one entry per selector.
fn walk(css: &str, parent: &str, context: &[String], depth: usize, out: &mut Vec<Rule>) {
    if depth > 12 { return; }
    let b = css.as_bytes();
    let mut decls: Vec<(String, String)> = Vec::new();
    let mut add = |text: &str| {
        if let Some((k, v)) = text.split_once(':') { decls.push((k.trim().to_ascii_lowercase(), v.trim().to_string())); }
    };
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote = 0u8;
    let mut paren = 0usize;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' { i += 1; } else if c == quote { quote = 0; }
        } else if c == b'\\' { i += 1; }
        else if c == b'"' || c == b'\'' { quote = c; }
        else if c == b'(' { paren += 1; }
        else if c == b')' { paren = paren.saturating_sub(1); }
        else if c == b';' && paren == 0 {
            if !parent.is_empty() { add(&css[start..i]); }
            start = i + 1;
        } else if c == b'{' {
            let Some(close) = find_matching_brace(b, i) else { return; };
            let prelude = css[start..i].trim();
            let body = &css[i + 1..close];
            let lower = prelude.to_ascii_lowercase();
            if lower.starts_with("@media") || lower.starts_with("@supports") || lower.starts_with("@container") {
                let mut inner = context.to_vec();
                inner.push(prelude.to_string());
                walk(body, parent, &inner, depth + 1, out);
            } else if lower.starts_with("@layer") {
                walk(body, parent, context, depth + 1, out);
            } else if !prelude.starts_with('@') {
                for sel in split_selectors(prelude) {
                    let full = if parent.is_empty() { sel.to_string() }
                        else if sel.contains('&') { sel.replace('&', parent) }
                        else { format!("{} {}", parent, sel) };
                    walk(body, &normalize(&full), context, depth + 1, out);
                }
            }
            i = close;
            start = close + 1;
        }
        i += 1;
    }
    if !parent.is_empty() {
        if start < css.len() { add(&css[start..]); }
        if !decls.is_empty() { out.push(Rule { context: context.to_vec(), selector: parent.to_string(), decls }); }
    }
}

/// One spelling per selector: single spaces, none around combinators.
fn normalize(sel: &str) -> String {
    let mut out = sel.split_whitespace().collect::<Vec<&str>>().join(" ");
    for c in [">", "+", "~"] {
        out = out.replace(&format!(" {}", c), c).replace(&format!("{} ", c), c);
    }
    out
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'\\' || b >= 0x80
}

fn is_reveal_attr(body: &str) -> bool {
    let name = body.split('=').next().unwrap_or("").trim().trim_end_matches(|c| matches!(c, '~' | '^' | '$' | '*' | '|'));
    let value = body.split_once('=').map(|(_, v)| v.trim_matches(|c: char| c == '"' || c == '\'' || c == ' ')).unwrap_or("");
    REVEAL_ATTRS.contains(&name) && value != "false"
}

/// `sel` without its reveal state, or None when it names none. `.a.in-view .b` becomes `.a .b`.
fn without_state(sel: &str) -> Option<String> {
    let b = sel.as_bytes();
    let mut out = String::new();
    let mut found = false;
    let mut paren = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'(' { paren += 1; } else if b[i] == b')' { paren = paren.saturating_sub(1); }
        if paren == 0 && b[i] == b'.' {
            let mut e = i + 1;
            while e < b.len() && is_name_byte(b[e]) { e += 1; }
            if REVEAL_CLASSES.contains(&&sel[i + 1..e]) { found = true; } else { out.push_str(&sel[i..e]); }
            i = e;
            continue;
        }
        if paren == 0 && b[i] == b'[' {
            let e = sel[i..].find(']').map(|r| i + r + 1).unwrap_or(b.len());
            if is_reveal_attr(sel[i + 1..e].trim_end_matches(']')) { found = true; } else { out.push_str(&sel[i..e]); }
            i = e;
            continue;
        }
        let ch = sel[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    let rest = normalize(&out).trim_start_matches(|c| matches!(c, ' ' | '>' | '+' | '~')).to_string();
    if found && !rest.is_empty() { Some(rest) } else { None }
}

/// The rule applies only while a script has not revealed the element: `.x:not(.in-view)` or `.rv-pending`.
fn waits_for_script(sel: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = sel[pos..].find(":not(") {
        let s = pos + rel + 5;
        let e = sel[s..].find(')').map(|r| s + r).unwrap_or(sel.len());
        let inner = sel[s..e].trim();
        if inner.strip_prefix('.').map(|c| REVEAL_CLASSES.contains(&c)).unwrap_or(false) { return true; }
        if inner.strip_prefix('[').map(|a| is_reveal_attr(a.trim_end_matches(']'))).unwrap_or(false) { return true; }
        pos = e;
    }
    sel.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).any(|t| t.ends_with("-pending"))
}

fn is_important(value: &str) -> bool { value.to_ascii_lowercase().contains("!important") }

/// Whether `value` of a reveal property keeps an element from its settled look.
fn hides(prop: &str, value: &str) -> bool {
    let v = value.to_ascii_lowercase().replace("!important", "");
    let v = v.trim();
    match prop {
        "opacity" => match v.strip_suffix('%') {
            Some(p) => p.trim().parse::<f64>().map(|x| x < 100.0).unwrap_or(false),
            None => v.parse::<f64>().map(|x| x < 1.0).unwrap_or(false),
        },
        "visibility" => v == "hidden",
        "animation-play-state" => v.contains("paused"),
        _ => v != "none" && v != "initial" && v != "unset",
    }
}

fn settled(prop: &str) -> &'static str {
    match prop { "opacity" => "1", "visibility" => "visible", "animation-play-state" => "running", _ => "none" }
}

fn is_ui(rule: &Rule) -> bool {
    let low = rule.selector.to_ascii_lowercase();
    CLOSED_UI.iter().any(|w| low.contains(w))
        || rule.decls.iter().any(|(k, v)| (k == "pointer-events" && v.starts_with("none")) || (k == "position" && v.starts_with("fixed")))
}

/// Entrance as in the original, but starting visible. A scroll-driven animation makes its element a stacking
/// context for good, which would trap a child's `z-index` under a sibling overlay (hero text under its
/// gradient), so elements with such children stay still.
fn entrance(selector: &str, layered: &str) -> String {
    format!(
        "{}:not(:has({})){{animation:click-reveal-in linear both,click-reveal-rise linear both;animation-composition:replace,add;animation-timeline:view();animation-range:entry 0% entry 24%}}",
        selector, layered
    )
}

/// CSS that settles script-driven reveals of `css`, to be placed after it. `marked` says that the pages use `data-reveal`.
pub fn reveal_css(css: &str, marked: bool) -> String {
    let mut rules: Vec<Rule> = Vec::new();
    walk(&strip_css_comments(css), "", &[], 0, &mut rules);

    let mut shown: Vec<(String, usize)> = Vec::new();
    let mut layered: Vec<String> = vec!["[class*=\"z-\"]".to_string(), "[style*=\"z-index\"]".to_string()];
    for (i, rule) in rules.iter().enumerate() {
        if let Some(base) = without_state(&rule.selector) { shown.push((base, i)); }
        if layered.len() < 80 && rule.decls.iter().any(|(k, v)| k == "z-index" && !v.starts_with("auto")) {
            let last = rule.selector.rsplit(|c| matches!(c, ' ' | '>' | '+' | '~')).next().unwrap_or("");
            if let Some(name) = last.split(|c| c == ':' || c == '[').next().unwrap_or("").rsplit('.').next() {
                let class = format!(".{}", name);
                if last.contains('.') && !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit())
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && !layered.contains(&class) {
                    layered.push(class);
                }
            }
        }
    }
    let mut by_last: HashMap<String, Vec<usize>> = HashMap::new();
    let last_part = |s: &str| -> String { s.rsplit(|c| matches!(c, ' ' | '>' | '+' | '~')).next().unwrap_or("").to_string() };
    for (n, (base, _)) in shown.iter().enumerate() { by_last.entry(last_part(base)).or_default().push(n); }

    let layered = layered.join(",");
    let mut fixed = String::new();
    let mut moving = String::new();
    let mut moved: Vec<String> = Vec::new();
    for rule in &rules {
        if is_ui(rule) || without_state(&rule.selector).is_some() { continue; }
        let hidden: Vec<&(String, String)> = rule.decls.iter().filter(|(k, v)| REVEAL_PROPS.contains(&k.as_str()) && hides(k, v)).collect();
        if hidden.is_empty() { continue; }
        let waiting = waits_for_script(&rule.selector);
        let mut reveals: Vec<&Rule> = Vec::new();
        for n in by_last.get(&last_part(&rule.selector)).cloned().unwrap_or_default() {
            let (base, at) = &shown[n];
            let nested = base.strip_suffix(rule.selector.as_str()).map(|p| p.is_empty() || p.ends_with(|c| matches!(c, ' ' | '>' | '+' | '~'))).unwrap_or(false);
            if nested && !is_ui(&rules[*at]) { reveals.push(&rules[*at]); }
        }
        if reveals.is_empty() && !waiting { continue; }
        let mut body = String::new();
        let mut fades = false;
        for (prop, value) in hidden {
            let end = reveals.iter().rev().find_map(|r| r.decls.iter().rev().find(|(k, _)| k == prop).map(|(_, v)| v.clone()));
            let animated = reveals.iter().any(|r| r.decls.iter().any(|(k, _)| k == "animation" || k == "animation-name"));
            let Some(end) = end.or(if waiting || animated { Some(settled(prop).to_string()) } else { None }) else { continue; };
            if prop == "opacity" { fades = !is_important(value); }
            let important = if is_important(value) && !is_important(&end) { "!important" } else { "" };
            body.push_str(&format!("{}{}:{}{}", if body.is_empty() { "" } else { ";" }, prop, end, important));
        }
        if body.is_empty() { continue; }
        let wrap = |text: String| rule.context.iter().rev().fold(text, |acc, at| format!("{}{{{}}}", at, acc));
        let line = format!("{}\n", wrap(format!("{}{{{}}}", rule.selector, body)));
        if !fixed.contains(&line) { fixed.push_str(&line); }
        let own_motion = rule.decls.iter().any(|(k, _)| k.starts_with("animation"));
        let on_marked = marked && rule.selector.contains("[data-reveal");
        if fades && !own_motion && !on_marked && !rule.selector.contains("::") && !moved.contains(&rule.selector) {
            moved.push(rule.selector.clone());
            moving.push_str(&wrap(entrance(&rule.selector, &layered)));
        }
    }
    // AOS spreads one element's start state over several attribute selectors
    if css.contains("[data-aos") { fixed.push_str("[data-aos]{opacity:1!important;transform:none!important}\n"); }
    if marked { moving.push_str(&entrance("[data-reveal]", &layered)); }
    if !moving.is_empty() {
        fixed.push_str(&format!(
            "@media (prefers-reduced-motion:no-preference){{@supports (animation-timeline:view()){{@keyframes click-reveal-in{{from{{opacity:.6}}}}@keyframes click-reveal-rise{{from{{translate:0 12px}}to{{translate:0 0}}}}{}}}}}\n",
            moving
        ));
    }
    fixed
}

fn set_attr(tag: &str, name: &str, old: &str, new: &str) -> String {
    for q in ['"', '\''] {
        let from = format!("{}={}{}{}", name, q, old, q);
        if tag.contains(&from) {
            let to = if new.is_empty() { String::new() } else { format!("{}={}{}{}", name, q, new, q) };
            return tag.replacen(&from, &to, 1);
        }
    }
    tag.to_string()
}

/// Whether the element opened by the tag ending at `from` contains links or controls.
fn has_controls(html: &str, name: &str, from: usize) -> bool {
    let low = html[from..].to_ascii_lowercase();
    let open = format!("<{}", name);
    let close = format!("</{}", name);
    let mut depth = 1usize;
    let mut end = low.len();
    let mut i = 0usize;
    while let Some(rel) = low[i..].find('<') {
        let at = i + rel;
        if low[at..].starts_with(&close) {
            depth -= 1;
            if depth == 0 { end = at; break; }
        } else if low[at..].starts_with(&open) && low.as_bytes().get(at + open.len()).map(|c| !c.is_ascii_alphanumeric()).unwrap_or(false) {
            depth += 1;
        }
        i = at + 1;
    }
    ["<a ", "<button", "<input", "<select", "<textarea"].iter().any(|t| low[..end].contains(t))
}

/// Show elements whose own markup hides them until a script runs: an inline `opacity:0` start state, or
/// Tailwind's `opacity-0 translate-y-4 transition`. Closed menus, dialogs, and stacked slides stay hidden.
pub fn settle_hidden_markup(html: &str) -> String {
    if !html.contains("opacity") { return html.to_string(); }
    let mut out = String::with_capacity(html.len());
    let mut copied = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = html[pos..].find('<') {
        let at = pos + rel;
        if html[at..].starts_with("<!--") {
            pos = html[at..].find("-->").map(|e| at + e + 3).unwrap_or(html.len());
            continue;
        }
        if !html.as_bytes().get(at + 1).map(|c| c.is_ascii_alphabetic()).unwrap_or(false) { pos = at + 1; continue; }
        let Some(tag) = open_tag_at(html, at) else { break; };
        pos = at + tag.len();
        if !tag.contains("opacity") { continue; }
        let name = tag[1..].split(|c: char| !c.is_ascii_alphanumeric() && c != '-').next().unwrap_or("").to_ascii_lowercase();
        let low = tag.to_ascii_lowercase();
        let class = extract_attr_value(tag, "class");
        let style = extract_attr_value(tag, "style");
        let role = extract_attr_value(tag, "role").to_ascii_lowercase();
        let state = extract_attr_value(tag, "data-state").to_ascii_lowercase();
        let hidden_part = extract_attr_value(tag, "aria-hidden") == "true";
        let words: Vec<&str> = class.split_whitespace().collect();
        let class_low = class.to_ascii_lowercase();
        if matches!(name.as_str(), "dialog" | "style" | "script" | "template") || matches!(role.as_str(), "dialog" | "alertdialog" | "menu" | "listbox" | "tooltip" | "tabpanel")
            || matches!(state.as_str(), "closed" | "inactive") || low.contains("aria-modal") || low.contains(" popover") || low.contains(" inert")
            || low.contains(" hidden") || CLOSED_UI.iter().any(|w| class_low.contains(w)) { continue; }

        let decls: Vec<(String, String)> = style.split(';').filter_map(|d| d.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
        let faded = decls.iter().any(|(k, v)| k == "opacity" && v.trim_end_matches('%').parse::<f64>().map(|x| x == 0.0).unwrap_or(false));
        let shifted = decls.iter().any(|(k, _)| matches!(k.as_str(), "transform" | "translate" | "scale" | "filter"));
        let layered = words.iter().any(|w| matches!(*w, "absolute" | "fixed")) || decls.iter().any(|(k, _)| k == "position");
        let mut fixed = tag.to_string();
        if faded && !decls.iter().any(|(k, v)| (k == "display" && v == "none") || k == "visibility") {
            // A hidden decoration (a scroll prompt) may show; a closed drawer has an id or controls
            let safe = if hidden_part { shifted && extract_attr_value(tag, "id").is_empty() && !has_controls(html, &name, pos) } else { shifted || !layered };
            if safe {
                let kept: Vec<String> = decls.iter()
                    .filter(|(k, v)| !(k == "opacity" || (matches!(k.as_str(), "transform" | "translate" | "scale" | "filter") && !v.contains("50%")) || k == "will-change"))
                    .map(|(k, v)| format!("{}:{}", k, v)).collect();
                fixed = set_attr(&fixed, "style", &style, &kept.join(";"));
            }
        }
        let shift = |w: &str| -> bool {
            let w = w.trim_start_matches('-');
            ["translate-y-", "translate-x-", "scale-", "blur-"].iter().any(|p| w.starts_with(p)) && !w.contains('/')
        };
        if words.contains(&"opacity-0") && !hidden_part && !layered && !words.contains(&"pointer-events-none") && !words.contains(&"invisible")
            && !words.iter().any(|w| w.contains(":opacity-")) && words.iter().any(|w| w.starts_with("transition")) && words.iter().any(|w| shift(w)) {
            let kept: Vec<&str> = words.iter().filter(|w| **w != "opacity-0" && !shift(w)).copied().collect();
            fixed = set_attr(&fixed, "class", &class, &kept.join(" "));
        }
        if fixed != tag {
            out.push_str(&html[copied..at]);
            out.push_str(&fixed);
            copied = pos;
        }
    }
    out.push_str(&html[copied..]);
    out
}
