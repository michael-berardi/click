// Scroll reveals for ported pages. Sites hide content (`opacity: 0`) until a script marks it visible, and a
// port has no script. This settles that content in its final state and gives it a scroll-driven entrance.

use std::collections::HashMap;
use crate::css_purge::{find_matching_brace, split_selectors, strip_css_comments};
use crate::port::{attr_span, extract_attr_value, open_tag_at};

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
/// Names of closed parts that count as whole words, for elements that also turn pointer events off.
const CLOSED_WORDS: [&str; 14] = [
    "tip", "popup", "panel", "sheet", "sidebar", "submenu", "flyout", "notification", "alert", "banner", "consent", "cookie",
    "hint", "search",
];
/// Elements that their own markup marks as closed. Hidden pictures are decoration, and a popover opens without a script.
pub const CLOSED_PART: &str = ":where([hidden],[inert],[role=\"dialog\"],[role=\"alertdialog\"],[aria-modal=\"true\"],[aria-hidden=\"true\"]:not(svg,img,picture,video,canvas)):not([popover])";
const REVEAL_PROPS: [&str; 10] = ["opacity", "visibility", "pointer-events", "transform", "translate", "scale", "rotate", "filter", "clip-path", "animation-play-state"];

struct Rule {
    context: Vec<String>,
    selector: String,
    decls: Vec<(String, String)>,
}

/// Hard budgets protecting `walk` against exponential CSS nesting and `&` expansion DoS bombs.
const MAX_WALK_DEPTH: usize = 32;
const MAX_WALK_RULES: usize = 50_000;
const MAX_WALK_VISITS: usize = 50_000;
const MAX_SELECTOR_LEN: usize = 512;

/// Flatten a stylesheet (nesting included) into one entry per selector.
fn walk(css: &str, parent: &str, context: &[String], depth: usize, visits: &mut usize, out: &mut Vec<Rule>) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_WALK_RULES || *visits >= MAX_WALK_VISITS { return; }
    *visits += 1;
    let b = css.as_bytes();
    let mut decls: Vec<(String, String)> = Vec::new();
    let mut add = |text: &str| {
        if decls.len() < 1024 {
            if let Some((k, v)) = text.split_once(':') { decls.push((k.trim().to_ascii_lowercase(), v.trim().to_string())); }
        }
    };
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote = 0u8;
    let mut paren = 0usize;
    while i < b.len() {
        if out.len() >= MAX_WALK_RULES || *visits >= MAX_WALK_VISITS { return; }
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
                walk(body, parent, &inner, depth + 1, visits, out);
            } else if lower.starts_with("@layer") {
                walk(body, parent, context, depth + 1, visits, out);
            } else if !prelude.starts_with('@') {
                for sel in split_selectors(prelude) {
                    if out.len() >= MAX_WALK_RULES || *visits >= MAX_WALK_VISITS { break; }
                    if parent.len() > MAX_SELECTOR_LEN || sel.len() > MAX_SELECTOR_LEN { continue; }
                    let full = if parent.is_empty() {
                        sel.to_string()
                    } else if sel.contains('&') {
                        let amp_count = sel.matches('&').count();
                        if amp_count.saturating_mul(parent.len()).saturating_add(sel.len()) > MAX_SELECTOR_LEN {
                            continue;
                        }
                        sel.replace('&', parent)
                    } else {
                        if parent.len().saturating_add(1).saturating_add(sel.len()) > MAX_SELECTOR_LEN {
                            continue;
                        }
                        format!("{} {}", parent, sel)
                    };
                    let norm = normalize(&full);
                    if norm.len() > MAX_SELECTOR_LEN { continue; }
                    walk(body, &norm, context, depth + 1, visits, out);
                }
            }
            i = close;
            start = close + 1;
        }
        i += 1;
    }
    if !parent.is_empty() && out.len() < MAX_WALK_RULES {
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
        let sb = sel.as_bytes()[i];
        if sb < 0x80 { out.push(sb as char); i += 1; } else {
            let step = if (sb & 0xE0) == 0xC0 { 2 } else if (sb & 0xF0) == 0xE0 { 3 } else if (sb & 0xF8) == 0xF0 { 4 } else { 1 };
            let end = (i + step).min(sel.len());
            out.push_str(&sel[i..end]);
            i = end;
        }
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
        "pointer-events" => v == "none",
        "animation-play-state" => v.contains("paused"),
        _ => v != "none" && v != "initial" && v != "unset",
    }
}

fn settled(prop: &str) -> &'static str {
    match prop { "opacity" => "1", "visibility" => "visible", "pointer-events" => "auto", "animation-play-state" => "running", _ => "none" }
}

/// Whether `value` leaves nothing to see or use, unlike a partly faded look.
fn is_gone(prop: &str, value: &str) -> bool {
    let v = value.to_ascii_lowercase().replace("!important", "");
    match prop {
        "opacity" => v.trim().trim_end_matches('%').parse::<f64>().map(|x| x <= 0.0).unwrap_or(false),
        "visibility" | "pointer-events" => hides(prop, value),
        _ => false,
    }
}

/// Whether rules with context `inner` apply every time that rules with context `outer` do.
fn covers(inner: &[String], outer: &[String]) -> bool {
    let plain = |s: &String| -> String { s.to_ascii_lowercase().split_whitespace().collect::<Vec<&str>>().join(" ") };
    let have: Vec<String> = outer.iter().map(|s| plain(s)).collect();
    inner.iter().all(|s| have.contains(&plain(s)))
}

fn declares(rule: &Rule, prop: &str, values: &[&str]) -> bool {
    rule.decls.iter().any(|(k, v)| k == prop && values.iter().any(|x| v.to_ascii_lowercase().starts_with(x)))
}

/// `same` holds the rules with the same selector: its position is often set in a rule of its own.
fn is_ui(rule: &Rule, same: &[&Rule]) -> bool {
    let low = rule.selector.to_ascii_lowercase();
    if CLOSED_UI.iter().any(|w| low.contains(w)) { return true; }
    let here: Vec<&&Rule> = same.iter().filter(|r| covers(&r.context, &rule.context)).collect();
    if here.iter().any(|r| declares(r, "position", &["fixed"])) { return true; }
    // Without pointer events it may be a reveal or a closed panel: panels float, or are named so
    here.iter().any(|r| declares(r, "pointer-events", &["none"]))
        && (here.iter().any(|r| declares(r, "position", &["absolute", "sticky"]))
            || low.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| CLOSED_WORDS.contains(&w)))
}

/// `selector`, except where it matches a closed dialog or hidden part that shares the class. With `inside`
/// also not within one, for properties that would undo what the closed part passes on to its content.
/// `:where()` keeps the specificity as it was.
fn unless_closed(selector: &str, inside: bool) -> String {
    let guard = if inside { format!(":not(:where({},{} *))", CLOSED_PART, CLOSED_PART) } else { format!(":not(:where({}))", CLOSED_PART) };
    let single = if selector.ends_with(":before") { 7 } else if selector.ends_with(":after") { 6 } else { 0 };
    let at = selector.find("::").unwrap_or(selector.len() - single);
    format!("{}{}{}", &selector[..at], guard, &selector[at..])
}

/// Start of the last compound of `sel`: `.hero > h1` is split before `h1`.
fn last_compound(sel: &str) -> usize {
    let b = sel.as_bytes();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote = 0u8;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' { i += 2; continue; }
        if quote != 0 { if c == quote { quote = 0; } }
        else if c == b'"' || c == b'\'' { quote = c; }
        else if c == b'(' || c == b'[' { depth += 1; }
        else if c == b')' || c == b']' { depth = depth.saturating_sub(1); }
        else if depth == 0 && matches!(c, b' ' | b'>' | b'+' | b'~') { start = i + 1; }
        i += 1;
    }
    start
}

/// The most telling part of a compound: class, id, attribute, element, or an `:is()` list. None for `*`.
fn layer_key(compound: &str) -> Option<String> {
    let b = compound.as_bytes();
    let mut best: Option<(usize, String)> = None;
    let mut i = 0usize;
    while i < b.len() {
        let start = i;
        let kind = b[i];
        if matches!(kind, b'.' | b'#' | b':') { i += 1; }
        if kind == b'[' {
            i = compound[i..].find(']').map(|e| i + e + 1).unwrap_or(b.len());
        } else {
            while i < b.len() && is_name_byte(b[i]) { i += if b[i] == b'\\' { 2 } else { 1 }; }
            if kind == b':' && i < b.len() && b[i] == b'(' {
                let mut depth = 0usize;
                while i < b.len() {
                    if b[i] == b'(' { depth += 1; } else if b[i] == b')' { depth -= 1; }
                    i += 1;
                    if depth == 0 { break; }
                }
            }
        }
        if i == start { i += 1; continue; }
        let Some(text) = compound.get(start..i) else { break; };
        let name = text.trim_start_matches(|c| c == '.' || c == '#');
        let named = !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) && !name.contains('\\');
        let rank = match kind {
            b'.' if named => 0,
            b'#' if named => 1,
            b'[' => 2,
            b':' if text.starts_with(":is(") || text.starts_with(":where(") => 4,
            b'.' | b'#' | b':' => continue,
            _ if named => 3,
            _ => continue,
        };
        if best.as_ref().map(|(r, _)| rank <= *r).unwrap_or(true) { best = Some((rank, text.to_string())); }
    }
    best.map(|(_, text)| text)
}

/// Entrance as in the original, but starting visible. A scroll-driven animation makes its element a stacking
/// context for good, which would trap a child's `z-index` under a sibling overlay (hero text under its
/// gradient), so elements with such children stay still. `still` names parts whose children are all layered.
fn entrance(selector: &str, layered: &str, still: &[String]) -> String {
    let mut skip = format!(":not(:has({}))", layered);
    if !still.is_empty() {
        let parts: Vec<String> = still.iter().map(|p| format!("{},{} *", p, p)).collect();
        skip.push_str(&format!(":not(:where({}))", parts.join(",")));
    }
    format!(
        "{}{}{{animation:click-reveal-in linear both,click-reveal-rise linear both;animation-composition:replace,add;animation-timeline:view();animation-range:entry 0% entry 24%}}",
        unless_closed(selector, false), skip
    )
}

/// More layered selectors than this would bloat every entrance rule; such a site gets no entrances.
const MAX_LAYERED: usize = 160;

/// AOS spreads one element's start state over several attribute selectors, so all of `[data-aos]` is settled.
/// Each property is settled only under the conditions that hide it: a phone-only start state says nothing
/// about the look on a desktop.
fn aos_css(rules: &[Rule]) -> String {
    let mut found: Vec<(&[String], Vec<&str>)> = Vec::new();
    for rule in rules {
        if !rule.selector[last_compound(&rule.selector)..].contains("[data-aos") || rule.selector.contains(".aos-animate") { continue; }
        for prop in ["opacity", "transform"] {
            if !rule.decls.iter().any(|(k, v)| k == prop && hides(k, v)) { continue; }
            match found.iter().position(|(context, _)| *context == rule.context.as_slice()) {
                Some(at) => if !found[at].1.contains(&prop) { found[at].1.push(prop); },
                None => found.push((rule.context.as_slice(), vec![prop])),
            }
        }
    }
    let mut out = String::new();
    for (context, props) in &found {
        let body: Vec<String> = ["opacity", "transform"].iter()
            .filter(|p| props.contains(*p) && (context.is_empty() || !found.iter().any(|(c, all)| c.is_empty() && all.contains(*p))))
            .map(|p| format!("{}:{}!important", p, settled(p))).collect();
        if body.is_empty() { continue; }
        let text = format!("{}{{{}}}", unless_closed("[data-aos]", false), body.join(";"));
        out.push_str(&context.iter().rev().fold(text, |acc, at| format!("{}{{{}}}", at, acc)));
        out.push('\n');
    }
    out
}

/// CSS that settles script-driven reveals of `css`, to be placed after it. `marked` says that the pages use `data-reveal`.
pub fn reveal_css(css: &str, marked: bool) -> String {
    let mut rules: Vec<Rule> = Vec::new();
    let mut visits: usize = 0;
    walk(&strip_css_comments(css), "", &[], 0, &mut visits, &mut rules);

    let mut shown: Vec<(String, usize)> = Vec::new();
    let mut layered: Vec<String> = vec!["[class*=\"z-\"]".to_string(), "[style*=\"z-index\"]".to_string()];
    let mut still: Vec<String> = Vec::new();
    let mut by_selector: HashMap<String, Vec<&Rule>> = HashMap::new();
    for (i, rule) in rules.iter().enumerate() {
        by_selector.entry(rule.selector.clone()).or_default().push(rule);
        if let Some(base) = without_state(&rule.selector) { shown.push((base, i)); }
        if !rule.decls.iter().any(|(k, v)| k == "z-index" && !v.starts_with("auto")) { continue; }
        let at = last_compound(&rule.selector);
        let key = match layer_key(&rule.selector[at..]) {
            Some(key) => key,
            None => {
                // `.hero > *`: whatever contains or lies inside `.hero` can trap one of its children
                let parent = rule.selector[..at].trim_end_matches(|c| matches!(c, ' ' | '>' | '+' | '~')).to_string();
                let key = if parent.is_empty() { None } else { layer_key(&parent[last_compound(&parent)..]) };
                if key.is_some() && !still.contains(&parent) { still.push(parent); }
                key.unwrap_or("*".to_string())
            }
        };
        if !layered.contains(&key) { layered.push(key); }
    }
    let ui = |rule: &Rule| -> bool { is_ui(rule, by_selector.get(&rule.selector).map(|v| v.as_slice()).unwrap_or(&[])) };
    let mut by_last: HashMap<String, Vec<usize>> = HashMap::new();
    let last_part = |s: &str| -> String { s[last_compound(s)..].to_string() };
    for (n, (base, _)) in shown.iter().enumerate() { by_last.entry(last_part(base)).or_default().push(n); }

    let entrances = layered.len() + still.len() <= MAX_LAYERED;
    let layered = layered.join(",");
    let mut fixed = String::new();
    let mut moving = String::new();
    let mut moved: Vec<String> = Vec::new();
    for rule in &rules {
        if ui(rule) || without_state(&rule.selector).is_some() { continue; }
        let mut hidden: Vec<&(String, String)> = rule.decls.iter().filter(|(k, v)| REVEAL_PROPS.contains(&k.as_str()) && hides(k, v)).collect();
        if hidden.is_empty() { continue; }
        hidden.sort_by_key(|(k, _)| k == "pointer-events");
        let veiled = hidden.iter().any(|(k, _)| k == "opacity" || k == "visibility");
        let waiting = waits_for_script(&rule.selector);
        // A reveal that names an ancestor (`.promo.in-view .item`) speaks for the items in there only
        let mut reveals: Vec<(String, &Rule)> = Vec::new();
        let mut targets: Vec<String> = if waiting { vec![rule.selector.clone()] } else { Vec::new() };
        for n in by_last.get(&last_part(&rule.selector)).cloned().unwrap_or_default() {
            let (base, at) = &shown[n];
            let nested = base.strip_suffix(rule.selector.as_str()).map(|p| p.is_empty() || p.ends_with(|c| matches!(c, ' ' | '>' | '+' | '~'))).unwrap_or(false);
            if !nested || ui(&rules[*at]) { continue; }
            reveals.push((base.clone(), &rules[*at]));
            if !targets.contains(base) { targets.push(base.clone()); }
        }
        let wrap = |text: String, more: &[String]| -> String {
            let text = more.iter().rev().filter(|c| !rule.context.contains(c)).fold(text, |acc, at| format!("{}{{{}}}", at, acc));
            rule.context.iter().rev().fold(text, |acc, at| format!("{}{{{}}}", at, acc))
        };
        for target in &targets {
            let mine: Vec<&Rule> = reveals.iter().filter(|(base, _)| base == target || *base == rule.selector).map(|(_, r)| *r).collect();
            // A reveal inside a narrower `@media` counts there only, and never as a reason to stay hidden
            let (always, sometimes): (Vec<&Rule>, Vec<&Rule>) = mine.into_iter().partition(|r| covers(&r.context, &rule.context));
            let sets = |r: &Rule, prop: &str| r.decls.iter().any(|(k, _)| k == prop || k == "animation" || k == "animation-name");
            let animated = always.iter().any(|r| r.decls.iter().any(|(k, _)| k == "animation" || k == "animation-name"));
            let mut body = String::new();
            let mut fades = false;
            let mut unveiled = false;
            // The fade may be in another rule for the same selector: `.go{opacity:0}.go{pointer-events:none}`
            let shows = waiting || always.iter().chain(sometimes.iter()).any(|r| r.decls.iter().any(|(k, v)|
                k == "animation" || k == "animation-name" || (matches!(k.as_str(), "opacity" | "visibility") && !is_gone(k, v))));
            let mut fade_contexts: Vec<Vec<String>> = Vec::new();
            if shows && !veiled {
                for other in by_selector.get(&rule.selector).cloned().unwrap_or_default() {
                    if !other.decls.iter().any(|(k, v)| matches!(k.as_str(), "opacity" | "visibility") && hides(k, v)) { continue; }
                    if covers(&other.context, &rule.context) { unveiled = true; } else { fade_contexts.push(other.context.clone()); }
                }
            }
            for (prop, value) in &hidden {
                let end = always.iter().rev().find_map(|r| r.decls.iter().rev().find(|(k, _)| k == prop).map(|(_, v)| v.clone()));
                let settles = if prop == "pointer-events" { unveiled } else { waiting || animated || (veiled && sometimes.iter().any(|r| sets(r, prop))) };
                let Some(end) = end.or(if settles { Some(settled(prop).to_string()) } else { None }) else { continue; };
                if prop == "opacity" { fades = !is_important(value); }
                if prop == "opacity" || prop == "visibility" { unveiled = true; }
                let important = if is_important(value) && !is_important(&end) { "!important" } else { "" };
                body.push_str(&format!("{}{}:{}{}", if body.is_empty() { "" } else { ";" }, prop, end, important));
            }
            let passes_on = |body: &str| body.contains("visibility:") || body.contains("pointer-events:");
            let mut lines: Vec<String> = Vec::new();
            if !body.is_empty() { lines.push(wrap(format!("{}{{{}}}", unless_closed(target, passes_on(&body)), body), &[])); }
            // Faded only inside a query of its own: the pointer comes back there
            if let Some((_, value)) = hidden.iter().find(|(k, _)| k == "pointer-events").filter(|_| !body.contains("pointer-events:")) {
                let text = format!("pointer-events:auto{}", if is_important(value) { "!important" } else { "" });
                for context in &fade_contexts { lines.push(wrap(format!("{}{{{}}}", unless_closed(target, true), text), context)); }
            }
            for reveal in &sometimes {
                let mut kept: Vec<String> = Vec::new();
                for (prop, value) in &hidden {
                    let Some((_, end)) = reveal.decls.iter().rev().find(|(k, _)| k == prop) else { continue; };
                    if is_gone(prop, end) { continue; }
                    let important = if is_important(value) && !is_important(end) { "!important" } else { "" };
                    kept.push(format!("{}:{}{}", prop, end, important));
                }
                let text = kept.join(";");
                if !text.is_empty() { lines.push(wrap(format!("{}{{{}}}", unless_closed(target, passes_on(&text)), text), &reveal.context)); }
            }
            for line in lines {
                let line = format!("{}\n", line);
                if !fixed.contains(&line) { fixed.push_str(&line); }
            }
            let own_motion = rule.decls.iter().any(|(k, _)| k.starts_with("animation"));
            let on_marked = marked && target.contains("[data-reveal");
            let pseudo = target.contains("::") || target.ends_with(":before") || target.ends_with(":after");
            if fades && !own_motion && !on_marked && !pseudo && !moved.contains(target) {
                moved.push(target.clone());
                moving.push_str(&wrap(entrance(target, &layered, &still), &[]));
            }
        }
    }
    fixed.push_str(&aos_css(&rules));
    if marked { moving.push_str(&entrance("[data-reveal]", &layered, &still)); }
    if entrances && !moving.is_empty() {
        fixed.push_str(&format!(
            "@media (prefers-reduced-motion:no-preference){{@supports (animation-timeline:view()){{@keyframes click-reveal-in{{from{{opacity:.6}}}}@keyframes click-reveal-rise{{from{{translate:0 12px}}to{{translate:0 0}}}}{}}}}}\n",
            moving
        ));
    }
    fixed
}

/// Give an attribute a new value, or remove it when `new` is empty.
/// Escapes quotes, Click `{` syntax, `</` sequences, and strips control chars to prevent post-sanitization breakout.
fn set_attr(tag: &str, name: &str, new: &str) -> String {
    let Some((start, _value, value_end, end)) = attr_span(tag, name) else { return tag.to_string(); };
    if new.is_empty() { return format!("{}{}", &tag[..start], &tag[end..]); }
    let raw_q = if value_end == end { "\"" } else { &tag[value_end..end] };
    let q = if raw_q == "'" { "'" } else { "\"" };
    let mut safe = String::with_capacity(new.len());
    for ch in new.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            continue;
        }
        if q == "\"" && ch == '"' {
            safe.push_str("&quot;");
        } else if q == "'" && ch == '\'' {
            safe.push_str("&#39;");
        } else if ch == '{' {
            safe.push_str("&#123;");
        } else {
            safe.push(ch);
        }
    }
    let safe = safe.replace("</", "&lt;/");
    format!("{}{}={}{}{}{}", &tag[..start], &tag[start..start + name.len()], q, safe, q, &tag[end..])
}

/// Declarations of a `style` value as written. A `;` inside quotes, `url(data:...)`, or an entity ends none.
/// Property names are lowercased, except custom properties: `--MyVar` and `--myvar` are two names.
fn inline_decls(style: &str) -> Vec<(String, String)> {
    let b = style.as_bytes();
    let mut parts: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut quote = 0u8;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' { i += 2; continue; }
        if c == b'&' {
            let mut e = i + 1;
            while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'#') { e += 1; }
            if e > i + 1 && e < b.len() && b[e] == b';' { i = e + 1; continue; }
        }
        if quote != 0 { if c == quote { quote = 0; } }
        else if c == b'"' || c == b'\'' { quote = c; }
        else if c == b'(' { paren += 1; }
        else if c == b')' { paren = paren.saturating_sub(1); }
        else if c == b';' && paren == 0 { parts.push(&style[start..i]); start = i + 1; }
        i += 1;
    }
    if start < style.len() { parts.push(&style[start..]); }
    parts.iter().filter_map(|d| d.split_once(':')).map(|(k, v)| {
        let k = k.trim();
        (if k.starts_with("--") { k.to_string() } else { k.to_ascii_lowercase() }, v.trim().to_string())
    }).collect()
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
    if !html.to_ascii_lowercase().contains("opacity") { return html.to_string(); }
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
        let low = tag.to_ascii_lowercase();
        if !low.contains("opacity") { continue; }
        let name = tag[1..].split(|c: char| !c.is_ascii_alphanumeric() && c != '-').next().unwrap_or("").to_ascii_lowercase();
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

        let decls = inline_decls(&style);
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
                fixed = set_attr(&fixed, "style", &kept.join(";"));
            }
        }
        let shift = |w: &str| -> bool {
            let w = w.trim_start_matches('-');
            ["translate-y-", "translate-x-", "scale-", "blur-"].iter().any(|p| w.starts_with(p)) && !w.contains('/')
        };
        if words.contains(&"opacity-0") && !hidden_part && !layered && !words.contains(&"pointer-events-none") && !words.contains(&"invisible")
            && !words.iter().any(|w| w.contains(":opacity-")) && words.iter().any(|w| w.starts_with("transition")) && words.iter().any(|w| shift(w)) {
            let kept: Vec<&str> = words.iter().filter(|w| **w != "opacity-0" && !shift(w)).copied().collect();
            fixed = set_attr(&fixed, "class", &kept.join(" "));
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


#[test]
fn test_rt05f_and_rt12_reveal_hardening() {
    // RT-05f: unquoted style with embedded quote(s) must not break out into event handler
    let input = "<div style=opacity:0;transform:scale(0);--a:\"onmouseover=alert(1);--b:\" id=x>hi</div>";
    let settled = settle_hidden_markup(input);
    assert!(!settled.contains("style=\"--a:\"onmouseover"), "quote breakout survived: {}", settled);
    assert!(settled.contains("&quot;onmouseover=alert(1)"), "expected escaped quote: {}", settled);
    let direct = set_attr("<div style=opacity:0;--a:\"onmouseover=alert(1) id=x>", "style", "--a:\"onmouseover=alert(1)");
    assert_eq!(direct, "<div style=\"--a:&quot;onmouseover=alert(1)\" id=x>");

    // RT-12: exponential nesting bomb & `&` expansion bomb must terminate rapidly with bounded output
    let nest_bomb = "a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{a,b,c,d{opacity:0}}}}}}}}}}}}";
    let amp_bomb = ".x{&&&&{&&&&{&&&&{&&&&{&&&&{&&&&{&&&&{&&&&{&&&&{&&&&{&&&&{&&&&{opacity:0}}}}}}}}}}}}}";
    let t0 = std::time::Instant::now();
    let _ = reveal_css(nest_bomb, false);
    let _ = reveal_css(amp_bomb, false);
    assert!(t0.elapsed().as_secs() < 5, "CSS nesting bomb took too long: {:?}", t0.elapsed());
}
