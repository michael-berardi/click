// Click's built-in components: accessible interface parts made of HTML and CSS, without JavaScript.
// Only `persist` and `<ClickWasm>` load a script, one small file each that Click writes itself.
//
// Children render before their parent. A child tag such as `<ClickTab>` therefore leaves a marker that its
// parent replaces, and work that needs the whole page (`<ClickToc>`, counts) leaves one for `finish`.

use std::collections::{HashMap, HashSet};
use crate::security;
use crate::template::{find_balanced_html_close, find_gt_quoted, seal, RenderContext};
use crate::wasm;

const OPEN: char = '\u{3}';
const SEP: char = '\u{4}';
const CLOSE: char = '\u{5}';

/// Restores and saves the choices in every `[data-click-persist]` group. When storage fails, the choices stay as
/// the visitor set them and last for the page: `S` is then undefined, while a missing entry is null.
pub const PERSIST_JS: &str = r#"const G=[...document.querySelectorAll("[data-click-persist]")],S=(g,f)=>{try{return f(localStorage,g.dataset.clickPersist)}catch{}},R=()=>{for(const g of G){const s=S(g,(l,k)=>l.getItem(k));if(s===undefined)continue;const v=s?.split(" ");for(const i of g.querySelectorAll("input"))i.checked=v?v.includes(i.value):i.defaultChecked}};R();addEventListener("pageshow",R);addEventListener("storage",R);for(const g of G){g.addEventListener("change",()=>{S(g,(l,k)=>{l.setItem(k,[...g.querySelectorAll("input:checked")].map(i=>i.value).join(" "));R()})});g.addEventListener("reset",()=>{S(g,(l,k)=>l.removeItem(k));setTimeout(R)})}
"#;

pub fn persist_path() -> String { wasm::hashed_script("click-persist", PERSIST_JS) }

const BASE_CSS: &str = "
.click-btn{display:inline-flex;align-items:center;justify-content:center;gap:.5rem;box-sizing:border-box;min-width:44px;min-height:44px;padding:.5rem 1rem;border:1px solid;border-radius:var(--click-radius,.5rem);background:transparent;color:inherit;font:inherit;cursor:pointer}
.click-btn:hover{text-decoration:underline}
.click-btn:focus-visible{outline:2px solid;outline-offset:2px}
";

const CHIP_CSS: &str = "
.click-chips{display:flex;flex-wrap:wrap;gap:.5rem}
.click-chip{display:inline-flex;align-items:center;gap:.5rem;box-sizing:border-box;min-height:44px;padding:.4rem 1rem;border:1px solid;border-radius:99px;cursor:pointer}
.click-chip input{flex:none;width:1rem;height:1rem;margin:0;accent-color:currentColor}
.click-chip:focus-within{outline:2px solid;outline-offset:2px}
.click-legend{padding:0;margin:0 0 .5rem;font-weight:600}
";

const TABS_CSS: &str = "
.click-tabs{position:relative;display:flex;flex-wrap:wrap}
.click-tab-r{position:absolute;width:1px;height:1px;margin:0;opacity:0;pointer-events:none}
.click-tab-l{display:inline-flex;align-items:center;box-sizing:border-box;min-width:44px;min-height:44px;padding:.5rem 1rem;border-bottom:3px solid transparent;cursor:pointer}
.click-tab-l:hover{text-decoration:underline}
.click-tab-p{display:none;order:1;flex:0 0 100%;box-sizing:border-box;min-width:0;padding:1rem 0;border-top:1px solid var(--click-border,rgba(128,128,128,.5))}
.click-tab-r:checked+.click-tab-l{border-bottom-color:currentColor;font-weight:600}
.click-tab-r:checked+.click-tab-l+.click-tab-p{display:block}
.click-tab-r:focus-visible+.click-tab-l{outline:2px solid;outline-offset:-2px}
@media (forced-colors:active){.click-tab-r:checked+.click-tab-l{background:Highlight;color:HighlightText;forced-color-adjust:none}}
@media print{.click-tab-p{display:block;order:0}.click-tab-l{font-weight:600}}
";

const ITEM_CSS: &str = "
.click-item{border-bottom:1px solid var(--click-border,rgba(128,128,128,.5))}
.click-item-s{display:flex;align-items:center;justify-content:space-between;gap:1rem;min-height:44px;padding:.5rem 0;font-weight:600;cursor:pointer;list-style:none}
.click-item-s::-webkit-details-marker{display:none}
.click-item-s::after{content:\"\";flex:none;width:.5em;height:.5em;margin:0 .35em;border-right:2px solid;border-bottom:2px solid;transform:rotate(45deg)}
.click-item[open]>.click-item-s::after{transform:rotate(225deg)}
.click-item-s:hover{text-decoration:underline}
.click-item-s:focus-visible{outline:2px solid;outline-offset:2px}
.click-item-t{margin:0;font:inherit}
.click-item-b{padding:0 0 1rem}
@media (prefers-reduced-motion:no-preference){.click-item-s::after{transition:transform .2s}
@supports (interpolate-size:allow-keywords){.click-item{interpolate-size:allow-keywords}.click-item::details-content{block-size:0;overflow:clip;transition:block-size .2s,content-visibility .2s allow-discrete}.click-item[open]::details-content{block-size:auto}.click-drop::details-content{overflow:visible}}}
@media print{.click-item::details-content{content-visibility:visible;block-size:auto}}
";

const DROP_CSS: &str = "
.click-drop{position:relative;display:inline-block;border:0}
.click-drop>.click-item-b{position:absolute;z-index:50;box-sizing:border-box;min-width:14rem;max-width:calc(100vw - 2rem);padding:1rem;border:1px solid var(--click-border,rgba(128,128,128,.5));border-radius:var(--click-radius,.5rem);background:var(--click-bg,Canvas);color:var(--click-fg,CanvasText)}
";

// Every popover below starts in the state for browsers without the Popover API (its content is visible in the
// page) and becomes a popover only inside `@supports selector(:popover-open)`.
const DIALOG_CSS: &str = "
.click-dialog-x{display:none}
.click-dialog{display:block;position:static;box-sizing:border-box;width:auto;padding:1.25rem;border:1px solid var(--click-border,rgba(128,128,128,.5));border-radius:var(--click-radius,.5rem);background:var(--click-bg,Canvas);color:var(--click-fg,CanvasText)}
.click-dialog-h{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:1rem}
.click-dialog-t{margin:0;font-size:1.25rem}
@supports selector(:popover-open){
.click-dialog-x{display:inline-flex}
.click-dialog{position:fixed;inset:0;width:min(36rem,calc(100vw - 2rem));height:fit-content;max-height:calc(100vh - 2rem);margin:auto;overflow:auto}
.click-dialog:not(:popover-open):not([open]){display:none}
.click-dialog::backdrop{background:rgba(0,0,0,.55)}
html:has(.click-dialog:modal){overflow:hidden}
}
";

const MENU_CSS: &str = "
.click-menu-o,.click-menu-d{display:none}
.click-menu-d.click-menu-s{display:block;position:static;width:auto;border:0;padding:0;background:transparent;color:inherit}
.click-menu-s .click-menu-x{display:none}
.click-menu-i{flex:none;width:1.1em;height:.8em;box-sizing:border-box;border-top:2px solid;border-bottom:2px solid;background:linear-gradient(currentColor,currentColor) center/100% 2px no-repeat}
.click-menu-n{display:grid;gap:.25rem}
.click-menu-n a{display:flex;align-items:center;min-height:44px;color:inherit}
.click-menu-n a:focus-visible{outline:2px solid;outline-offset:-2px}
@supports selector(:popover-open){
.click-menu-f{display:none}
.click-menu-o{display:inline-flex}
.click-menu-d,.click-menu-d.click-menu-s{position:fixed;inset:0 0 0 auto;box-sizing:border-box;width:min(20rem,85vw);height:100%;max-height:none;margin:0;padding:1rem;overflow:auto;border:0;border-left:1px solid var(--click-border,rgba(128,128,128,.5));background:var(--click-bg,Canvas);color:var(--click-fg,CanvasText)}
.click-menu-d:not(:popover-open){display:none}
.click-menu-d:popover-open{display:block}
.click-menu-d::backdrop{background:rgba(0,0,0,.55)}
.click-menu-d .click-menu-x{display:flex;margin:0 0 1rem auto}
}
@media (prefers-reduced-motion:no-preference){.click-menu-d:popover-open{animation:click-menu-in .2s ease-out}}
@keyframes click-menu-in{from{transform:translateX(100%)}}
";

const TIP_CSS: &str = "
.click-tip{display:none;position:relative;align-items:center;justify-content:center;width:1.5em;height:1.5em;padding:0;border:1px solid;border-radius:50%;background:transparent;color:inherit;font:inherit;font-size:.85em;line-height:1;vertical-align:middle;cursor:pointer}
.click-tip::after{content:\"\";position:absolute;top:50%;left:50%;width:44px;height:44px;transform:translate(-50%,-50%)}
.click-tip:focus-visible{outline:2px solid;outline-offset:2px}
@supports selector(:popover-open){
.click-tip{display:inline-flex}
.click-tip-p{position:fixed;inset:auto 1rem 1rem auto;box-sizing:border-box;width:max-content;max-width:min(20rem,calc(100vw - 2rem));margin:0;padding:.75rem 1rem;border:1px solid var(--click-border,rgba(128,128,128,.5));border-radius:var(--click-radius,.5rem);background:var(--click-bg,Canvas);color:var(--click-fg,CanvasText);font-size:.9rem;font-weight:400;line-height:1.5}
}
@supports (position-area:bottom){.click-tip-p{inset:auto;margin:.5rem;position-area:bottom;position-try-fallbacks:flip-block}}
";

const FILTER_CSS: &str = "
.click-filter{display:none;min-width:0;margin:0 0 1rem;padding:0;border:0}
@supports selector(:has(*)){.click-filter{display:block}}
";

const THEME_CSS: &str = "
.click-theme{display:none;min-width:0;margin:0;padding:0;border:0}
@supports selector(:has(*)){
.click-theme{display:block}
html:has(.click-theme-system:checked){color-scheme:light dark}
html:has(.click-theme-light:checked){color-scheme:light}
html:has(.click-theme-dark:checked){color-scheme:dark}
}
";

const CAROUSEL_CSS: &str = "
.click-carousel{display:flex;flex-wrap:wrap;gap:.5rem;width:100%;contain:inline-size}
.click-carousel-t{flex:0 0 100%;box-sizing:border-box;min-width:0;display:flex;gap:1rem;padding:4px;overflow-x:auto;overscroll-behavior-x:contain;scroll-padding:4px;scroll-snap-type:x mandatory}
.click-carousel-t>*{flex:0 0 min(85%,22rem);box-sizing:border-box;margin:0;scroll-snap-align:start}
.click-carousel-t:focus-visible{outline:2px solid;outline-offset:2px}
@media (prefers-reduced-motion:no-preference){.click-carousel-t{scroll-behavior:smooth}}
@supports selector(::scroll-button(right)){
.click-carousel-t::scroll-button(*){min-width:44px;min-height:44px;border:1px solid;border-radius:var(--click-radius,.5rem);background:transparent;color:inherit;font:inherit;cursor:pointer}
.click-carousel-t::scroll-button(*):focus-visible{outline:2px solid;outline-offset:2px}
.click-carousel-t::scroll-button(*):disabled{opacity:.4;cursor:default}
.click-carousel-t::scroll-button(left){content:\"\u{2190}\";content:\"\u{2190}\" / attr(data-previous)}
.click-carousel-t::scroll-button(right){content:\"\u{2192}\";content:\"\u{2192}\" / attr(data-next)}
}
@media print{.click-carousel-t{flex-wrap:wrap;overflow:visible}}
";

const TOC_CSS: &str = "
.click-toc-t{margin:0 0 .5rem;font-weight:600}
.click-toc ol{margin:0;padding:0;list-style:none}
.click-toc ol ol{padding-left:1rem}
.click-toc a{display:flex;align-items:center;min-height:44px;color:inherit}
.click-toc a:focus-visible{outline:2px solid;outline-offset:-2px}
@media (min-width:64rem){.click-toc-s{position:sticky;top:1rem;max-height:calc(100vh - 2rem);overflow:auto}}
";

const FIELD_CSS: &str = "
.click-field{display:grid;gap:.35rem;margin:0 0 1rem}
.click-field-l{font-weight:600}
.click-field-c:not([type=checkbox]):not([type=radio]){box-sizing:border-box;width:100%;min-height:44px;padding:.5rem .75rem;border:1px solid;border-radius:var(--click-radius,.5rem);font:inherit}
.click-field-c:focus-visible{outline:2px solid;outline-offset:2px}
.click-field-h{font-size:.875em}
.click-field-e{display:none;font-size:.875em;font-weight:600;color:var(--click-error,inherit)}
.click-field .click-field-c.click-field-c:user-invalid{border-width:3px;border-color:var(--click-error,currentColor)}
.click-field-c:user-invalid~.click-field-e{display:block}
.click-field:has(:user-invalid) .click-field-e{display:block}
";

const PROGRESS_CSS: &str = "
.click-scroll-progress{position:fixed;top:0;left:0;right:0;height:2px;z-index:100;background:linear-gradient(90deg,#60a5fa,#a78bfa,#38bdf8);transform-origin:0 50%;transform:scaleX(0);pointer-events:none}
@keyframes click-scroll-grow{from{transform:scaleX(0)}to{transform:scaleX(1)}}
";

const A11Y_CSS: &str = "
@supports not selector(:popover-open){.click-a11y-popover{display:none!important}}
.click-a11y-popover{position:fixed;inset:auto 1.25rem 1.25rem auto;box-sizing:border-box;margin:0;max-width:22rem;width:calc(100vw - 2.5rem);max-height:calc(100vh - 2.5rem);overflow:auto;background:#0c1118;color:#f4f7fb;border:1px solid rgba(255,255,255,.16);border-radius:14px;padding:1.25rem;box-shadow:0 24px 64px rgba(0,0,0,.65);z-index:200}
.click-a11y-popover::backdrop{background:rgba(0,0,0,.55)}
.click-a11y-head{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:.85rem}
.click-a11y-title{font-size:1rem;font-weight:600;margin:0;color:#fff}
.click-a11y-close{background:rgba(255,255,255,.08);color:#fff;border:1px solid rgba(255,255,255,.16);border-radius:8px;padding:.5rem .85rem;min-height:44px;min-width:44px;font-size:.875rem;cursor:pointer}
.click-a11y-close:hover,.click-a11y-close:focus-visible{background:rgba(255,255,255,.18);outline:2px solid #60a5fa;outline-offset:2px}
.click-a11y-list{display:grid;gap:.6rem;margin:0}
.click-a11y-opt{display:flex;align-items:center;justify-content:space-between;gap:.75rem;padding:.65rem .75rem;min-height:44px;box-sizing:border-box;border-radius:10px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);font-size:.9rem;cursor:pointer}
.click-a11y-opt input{flex:none;width:1.25rem;height:1.25rem;accent-color:#60a5fa}
.click-a11y-opt:focus-within{outline:2px solid #60a5fa;outline-offset:2px}
.click-a11y-foot{margin-top:.85rem;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;font-size:.85rem;color:rgba(244,247,251,.72)}
.click-a11y-foot a{color:#93c5fd;text-decoration:underline;min-height:44px;display:inline-flex;align-items:center}
.click-a11y-reset{background:none;border:none;color:#93c5fd;text-decoration:underline;cursor:pointer;font-size:.85rem;padding:.5rem .25rem;min-height:44px}
.click-a11y-reset:focus-visible,.click-a11y-foot a:focus-visible{outline:2px solid #60a5fa;outline-offset:2px}
@media (forced-colors:active){.click-a11y-popover,.click-a11y-opt,.click-a11y-close{border:2px solid CanvasText}.click-a11y-close:focus-visible,.click-a11y-reset:focus-visible,.click-a11y-opt:focus-within{outline:2px solid Highlight}}
@supports selector(:has(*)){
  html:has(#click-a11y-text:checked){font-size:115%}
  html:has(#click-a11y-text-lg:checked){font-size:130%}
  html:has(#click-a11y-contrast:checked){filter:contrast(1.22)}
  html:has(#click-a11y-motion:checked) *,html:has(#click-a11y-motion:checked) *::before,html:has(#click-a11y-motion:checked) *::after{animation-duration:.001ms!important;animation-iteration-count:1!important;transition-duration:.001ms!important;scroll-behavior:auto!important}
  html:has(#click-a11y-links:checked) a{text-decoration:underline!important;text-underline-offset:3px!important}
  html:has(#click-a11y-spacing:checked) body{letter-spacing:.035em;word-spacing:.08em;line-height:1.8}
}
";

/// The attributes of one tag.
struct Props<'a> { tag: &'a str, map: &'a HashMap<String, serde_json::Value> }

impl<'a> Props<'a> {
    fn raw(&self, name: &str) -> Option<String> {
        match self.map.get(name)? {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// Escaped for text and for quoted attributes.
    fn text(&self, name: &str, default: &str) -> String { esc(&self.raw(name).unwrap_or_else(|| default.to_string())) }

    fn flag(&self, name: &str) -> bool { self.raw(name).map(|v| !matches!(v.trim(), "" | "false" | "0")).unwrap_or(false) }

    /// A name that assistive technology reads. Leaving it out is an error, never a guess.
    fn label(&self, ctx: &mut RenderContext, name: &str) -> String {
        let value = self.raw(name).unwrap_or_default();
        if value.trim().is_empty() || value == "true" { ctx.problem(format!("<{}> needs {}=\"...\", the name that people see and screen readers announce", self.tag, name)); }
        esc(value.trim())
    }

    /// `base` plus the site's own `class`.
    fn class(&self, base: &str) -> String {
        match self.raw("class") { Some(c) if !c.trim().is_empty() => format!("{} {}", base, esc(c.trim())), _ => base.to_string() }
    }

    /// The site's `id`, or the next free one on this page.
    fn id(&self, ctx: &mut RenderContext, kind: &str) -> String {
        match self.raw("id") {
            Some(id) => { ctx.claim_id(self.tag, &id); esc(&id) }
            None => ctx.next_id(kind),
        }
    }

    fn storage_key(&self, ctx: &mut RenderContext, default: &str) -> String {
        if !self.flag("persist") { return String::new(); }
        ctx.persist = true;
        let key = self.raw("storage-key").filter(|k| !k.trim().is_empty()).unwrap_or_else(|| default.to_string());
        format!(" data-click-persist=\"{}\"", esc(key.trim()))
    }
}

fn esc(s: &str) -> String { seal(security::escape_html(s).as_str()) }

/// An `id`, option value or target that is safe in HTML and in a CSS selector as written.
fn is_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl RenderContext {
    /// Record a mistake in how a page uses Click's components. Each one fails the build as `primitive-structure`.
    pub fn problem(&mut self, message: String) {
        if !self.problems.contains(&message) { self.problems.push(message); }
    }

    fn next_id(&mut self, kind: &str) -> String {
        loop {
            self.id_count += 1;
            let id = format!("click-{}-{}", kind, self.id_count);
            if self.ids.insert(id.clone()) { return id; }
        }
    }

    fn claim_id(&mut self, tag: &str, id: &str) {
        if !is_name(id) { self.problem(format!("<{}> id=\"{}\" must start with a letter and contain only letters, digits, '-' and '_'", tag, id)); }
        if !self.ids.insert(id.to_string()) { self.problem(format!("<{}> id=\"{}\" is used by another component on this page", tag, id)); }
    }
}

fn marker(kind: char, fields: &[String], body: &str) -> String {
    format!("{}{}{}{}{}{}", OPEN, kind, serde_json::json!(fields), SEP, body, CLOSE)
}

enum Piece { Text(String), Child { kind: char, fields: Vec<String>, body: String } }

/// Split rendered children into markers and the text between them.
fn pieces(html: &str) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find(OPEN) {
        if start > 0 { out.push(Piece::Text(rest[..start].to_string())); }
        let mut depth = 0usize;
        let mut end = rest.len();
        // The marks are single bytes, so there is no need to decode the text between them
        for (at, &c) in rest.as_bytes().iter().enumerate().skip(start) {
            if c == OPEN as u8 { depth += 1; }
            if c == CLOSE as u8 { depth -= 1; if depth == 0 { end = at; break; } }
        }
        let inner = &rest[start + 1..end];
        let kind = inner.as_bytes().first().copied().map(|b| b as char).unwrap_or(' ');
        let (head, body) = inner.split_once(SEP).unwrap_or((inner, ""));
        let fields: Vec<String> = serde_json::from_str(head.get(1..).unwrap_or("")).unwrap_or_default();
        out.push(Piece::Child { kind, fields, body: body.to_string() });
        rest = if end < rest.len() { &rest[end + 1..] } else { "" };
    }
    if !rest.is_empty() { out.push(Piece::Text(rest.to_string())); }
    out
}

fn field(fields: &[String], i: usize) -> &str { fields.get(i).map(|s| s.as_str()).unwrap_or("") }

/// HTML for a built-in component, or None when `tag` is not one. `children` is already rendered.
pub fn render(ctx: &mut RenderContext, tag: &str, map: &HashMap<String, serde_json::Value>, children: &str) -> Option<String> {
    let p = Props { tag, map };
    Some(match tag {
        "ClickScrollProgress" => scroll_progress(ctx, &p),
        "ClickA11yDialog" => a11y_dialog(ctx, &p),
        "ClickJsonLd" => match map.get("data") {
            Some(data) => format!("<script type=\"application/ld+json\">{}</script>", seal(security::escape_json_ld(data.to_string().as_str()).as_str())),
            None => String::new(),
        },
        "ClickTabs" => tabs(ctx, &p, children),
        "ClickTab" => { let label = p.label(ctx, "label"); marker('T', &[label, p.flag("open").to_string()], children) }
        "ClickAccordion" => accordion(ctx, &p, children),
        "ClickItem" => { let title = p.label(ctx, "title"); marker('I', &[title, p.flag("open").to_string()], children) }
        "ClickDisclosure" => {
            ctx.add_style(ITEM_CSS);
            let drop = p.flag("dropdown");
            if drop { ctx.add_style(DROP_CSS); }
            let label = p.label(ctx, "label");
            details(&p.class(if drop { "click-item click-drop" } else { "click-item" }), "", p.flag("open"), &label, children)
        }
        "ClickDialog" => dialog(ctx, &p, children),
        "ClickMenu" => menu(ctx, &p, children),
        "ClickFilter" => filter(ctx, &p),
        "ClickTip" => tip(ctx, &p, children),
        "ClickTheme" => theme(ctx, &p),
        "ClickCarousel" => {
            ctx.add_style(CAROUSEL_CSS);
            let label = p.label(ctx, "label");
            format!("<div class=\"{}\"><div class=\"click-carousel-t\" role=\"region\" aria-label=\"{}\" tabindex=\"0\" data-previous=\"{}\" data-next=\"{}\">{}</div></div>",
                p.class("click-carousel"), label, p.text("previous", "Previous"), p.text("next", "Next"), children)
        }
        "ClickToc" => {
            ctx.add_style(TOC_CSS);
            let label = p.label(ctx, "label");
            let levels = p.raw("levels").unwrap_or_else(|| "2,3".to_string());
            if !levels.split(',').all(|l| matches!(l.trim(), "1" | "2" | "3" | "4" | "5" | "6")) { ctx.problem(format!("<ClickToc> levels=\"{}\" must list heading levels such as 2,3", levels)); }
            let id = p.id(ctx, "toc");
            // In the same column as the text, a sticky list would slide over it
            marker('O', &[label, levels, id, p.class(if p.flag("sticky") { "click-toc click-toc-s" } else { "click-toc" })], "")
        }
        "ClickField" => form_field(ctx, &p, children),
        "ClickWasm" => wasm_form(ctx, &p, children),
        _ => return None,
    })
}

fn details(class: &str, attrs: &str, open: bool, title: &str, body: &str) -> String {
    format!("<details class=\"{}\"{}{}><summary class=\"click-item-s\">{}</summary><div class=\"click-item-b\">{}</div></details>",
        class, attrs, if open { " open" } else { "" }, title, body)
}

fn scroll_progress(ctx: &mut RenderContext, p: &Props) -> String {
    ctx.add_style(PROGRESS_CSS);
    let scope = p.raw("scope").unwrap_or_else(|| "page".to_string());
    if scope == "article" {
        let target = p.raw("target").unwrap_or_else(|| "article".to_string());
        let safe = !target.trim().is_empty() && target.bytes().all(|b| b.is_ascii_alphanumeric() || b" #.-_>".contains(&b));
        if safe {
            // The subject covers the viewport from its first line at the top to its last line at the bottom
            ctx.add_style(&format!("@supports (animation-timeline:view()) and (timeline-scope:--click-read){{body{{timeline-scope:--click-read}}{}{{view-timeline:--click-read block}}.click-scroll-progress{{animation:click-scroll-grow linear both;animation-timeline:--click-read;animation-range:contain}}}}", target.trim()));
        } else {
            ctx.problem(format!("<ClickScrollProgress> target=\"{}\" must be a simple selector such as article or #story", target));
        }
    } else {
        if scope != "page" { ctx.problem(format!("<ClickScrollProgress> scope=\"{}\" must be page or article", scope)); }
        ctx.add_style("@supports (animation-timeline:scroll()){.click-scroll-progress{animation:click-scroll-grow linear both;animation-timeline:scroll(root)}}");
    }
    match p.raw("reduce-motion").as_deref() {
        None | Some("hide") => ctx.add_style("@media (prefers-reduced-motion:reduce){.click-scroll-progress{display:none}}"),
        Some("keep") => {}
        Some(other) => { let other = other.to_string(); ctx.problem(format!("<ClickScrollProgress> reduce-motion=\"{}\" must be hide or keep", other)); }
    }
    "<div class=\"click-scroll-progress\" aria-hidden=\"true\"></div>".to_string()
}

/// A page of this site as a link: with the base path, and the slash that the site uses.
fn site_link(ctx: &RenderContext, page: &str) -> String {
    format!("{}/{}{}", ctx.base_path, page, if ctx.trailing_slash == "never" { "" } else { "/" })
}

fn a11y_dialog(ctx: &mut RenderContext, p: &Props) -> String {
    ctx.add_style(A11Y_CSS);
    ctx.claim_id("ClickA11yDialog", "click-a11y-dialog");
    let persist = p.storage_key(ctx, "click-a11y");
    let mut options = String::new();
    for (key, default) in [("text", "Larger text"), ("text-lg", "Extra large text"), ("contrast", "High contrast"), ("motion", "Reduce motion"), ("links", "Underline all links"), ("spacing", "Readable spacing")] {
        options.push_str(&format!("<label class=\"click-a11y-opt\"><span>{}</span><input type=\"checkbox\" id=\"click-a11y-{}\" value=\"{}\"></label>", p.text(key, default), key, key));
    }
    let href = p.raw("statement-href").unwrap_or_else(|| site_link(ctx, "accessibility"));
    if !security::is_safe_url(&href) { ctx.problem(format!("<ClickA11yDialog> statement-href=\"{}\" is not a safe link", href)); }
    // `method="dialog"` keeps Enter in a checkbox from submitting the form and reloading the page
    format!("<div id=\"click-a11y-dialog\" popover class=\"{}\" role=\"dialog\" aria-labelledby=\"click-a11y-heading\"><div class=\"click-a11y-head\"><h2 id=\"click-a11y-heading\" class=\"click-a11y-title\">{}</h2><button type=\"button\" popovertarget=\"click-a11y-dialog\" popovertargetaction=\"hide\" class=\"click-a11y-close\">{}</button></div><form class=\"click-a11y-list\" method=\"dialog\"{}>{}<div class=\"click-a11y-foot\"><a href=\"{}\">{}</a><button type=\"reset\" class=\"click-a11y-reset\">{}</button></div></form></div>",
        p.class("click-a11y-popover"), p.text("title", "Accessibility Options"), p.text("close", "Close"), persist, options, esc(&href), p.text("statement-label", "Accessibility Statement"), p.text("reset", "Reset defaults"))
}

fn tabs(ctx: &mut RenderContext, p: &Props, children: &str) -> String {
    ctx.add_style(TABS_CSS);
    let label = p.label(ctx, "label");
    let id = p.id(ctx, "tabs");
    let mut found: Vec<(String, bool, String)> = Vec::new();
    for piece in pieces(children) {
        match piece {
            Piece::Child { kind: 'T', fields, body } => found.push((field(&fields, 0).to_string(), field(&fields, 1) == "true", body)),
            Piece::Text(t) if t.trim().is_empty() => {}
            _ => ctx.problem("<ClickTabs> may contain only <ClickTab> tags".to_string()),
        }
    }
    if found.is_empty() { ctx.problem("<ClickTabs> has no <ClickTab>".to_string()); }
    if found.iter().filter(|t| t.1).count() > 1 { ctx.problem("<ClickTabs> has more than one <ClickTab open>".to_string()); }
    let shown = found.iter().position(|t| t.1).unwrap_or(0);
    let mut out = format!("<div class=\"{}\" id=\"{}\" role=\"group\" aria-label=\"{}\">", p.class("click-tabs"), id, label);
    for (i, (title, _, body)) in found.iter().enumerate() {
        // `form=""` keeps the choice out of a form around the tabs
        out.push_str(&format!("<input type=\"radio\" class=\"click-tab-r\" name=\"{id}\" id=\"{id}-{n}\" form=\"\"{checked}><label class=\"click-tab-l\" id=\"{id}-{n}-l\" for=\"{id}-{n}\">{title}</label><div class=\"click-tab-p\" role=\"group\" aria-labelledby=\"{id}-{n}-l\">{body}</div>",
            id = id, n = i + 1, checked = if i == shown { " checked" } else { "" }, title = title, body = body));
    }
    out.push_str("</div>");
    out
}

fn accordion(ctx: &mut RenderContext, p: &Props, children: &str) -> String {
    ctx.add_style(ITEM_CSS);
    let exclusive = p.flag("exclusive");
    let name = if !exclusive { String::new() } else { match p.raw("name") { Some(n) => esc(&n), None => ctx.next_id("accordion") } };
    let level = p.raw("level").unwrap_or_default();
    if !matches!(level.as_str(), "" | "2" | "3" | "4" | "5" | "6") { ctx.problem(format!("<ClickAccordion> level=\"{}\" must be a heading level from 2 to 6", level)); }
    let attrs = if exclusive { format!(" name=\"{}\"", name) } else { String::new() };
    let (mut count, mut open) = (0usize, 0usize);
    let mut out = format!("<div class=\"{}\">", p.class("click-accordion"));
    for piece in pieces(children) {
        match piece {
            Piece::Child { kind: 'I', fields, body } => {
                count += 1;
                let is_open = field(&fields, 1) == "true";
                if is_open { open += 1; }
                let title = if level.is_empty() { field(&fields, 0).to_string() } else { format!("<h{l} class=\"click-item-t\">{t}</h{l}>", l = level, t = field(&fields, 0)) };
                out.push_str(&details("click-item", &attrs, is_open, &title, &body));
            }
            Piece::Text(t) => out.push_str(&t),
            Piece::Child { kind, fields, body } => out.push_str(&marker(kind, &fields, &body)),
        }
    }
    if count == 0 { ctx.problem("<ClickAccordion> has no <ClickItem>".to_string()); }
    if exclusive && open > 1 { ctx.problem("<ClickAccordion exclusive> has more than one <ClickItem open>".to_string()); }
    out.push_str("</div>");
    out
}

fn dialog(ctx: &mut RenderContext, p: &Props, children: &str) -> String {
    ctx.add_style(BASE_CSS);
    ctx.add_style(DIALOG_CSS);
    if p.raw("id").is_none() { ctx.problem("<ClickDialog> needs id=\"...\", which its buttons refer to".to_string()); }
    let id = p.id(ctx, "dialog");
    let title = p.label(ctx, "title");
    let trigger = p.label(ctx, "trigger");
    // Browsers with invoker commands open a modal dialog; others ignore them and open the same element as a popover
    format!("<button type=\"button\" class=\"click-btn click-dialog-x\" command=\"show-modal\" commandfor=\"{id}\" popovertarget=\"{id}\" aria-haspopup=\"dialog\">{trigger}</button><dialog id=\"{id}\" popover closedby=\"any\" class=\"{class}\" aria-labelledby=\"{id}-t\"><div class=\"click-dialog-h\"><h2 class=\"click-dialog-t\" id=\"{id}-t\">{title}</h2><button type=\"button\" class=\"click-btn click-dialog-x\" command=\"close\" commandfor=\"{id}\" popovertarget=\"{id}\" popovertargetaction=\"hide\">{close}</button></div>{children}</dialog>",
        id = id, trigger = trigger, class = p.class("click-dialog"), title = title, close = p.text("close", "Close"), children = children)
}

/// Whether a second copy of the links would repeat ids or form fields.
fn copy_is_safe(html: &str) -> bool {
    !html.contains(OPEN) && security::tokenize_open_tags(html, false).iter().all(|(tag, attrs, _)| {
        !matches!(tag.as_str(), "input" | "select" | "textarea" | "script") && !attrs.iter().any(|(k, _)| k == "id")
    })
}

fn menu(ctx: &mut RenderContext, p: &Props, children: &str) -> String {
    ctx.add_style(BASE_CSS);
    ctx.add_style(ITEM_CSS);
    ctx.add_style(MENU_CSS);
    let label = p.label(ctx, "label");
    let id = p.id(ctx, "menu");
    let fallback = p.raw("fallback").unwrap_or_else(|| "details".to_string());
    if fallback != "details" && fallback != "popover" { ctx.problem(format!("<ClickMenu> fallback=\"{}\" must be details or popover", fallback)); }
    if children.trim().is_empty() { ctx.problem("<ClickMenu> has no links".to_string()); }
    // Without a `<details>` copy, browsers that lack popovers show the links in the page
    let copied = fallback == "details" && copy_is_safe(children);
    let nav = format!("<nav class=\"click-menu-n\" aria-label=\"{}\">{}</nav>", label, children);
    format!("<div class=\"{class}\"><button type=\"button\" class=\"click-btn click-menu-o\" popovertarget=\"{id}\"><span class=\"click-menu-i\" aria-hidden=\"true\"></span>{label}</button><dialog id=\"{id}\" popover class=\"click-menu-d{shown}\" aria-label=\"{label}\"><button type=\"button\" class=\"click-btn click-menu-x\" popovertarget=\"{id}\" popovertargetaction=\"hide\">{close}</button>{nav}</dialog>{copy}</div>",
        class = p.class("click-menu"), id = id, label = label, shown = if copied { "" } else { " click-menu-s" }, close = p.text("close", "Close"), nav = nav,
        copy = if copied { details("click-item click-menu-f", "", false, &label, &nav) } else { String::new() })
}

fn filter(ctx: &mut RenderContext, p: &Props) -> String {
    ctx.add_style(CHIP_CSS);
    ctx.add_style(FILTER_CSS);
    let legend = p.label(ctx, "legend");
    let id = p.id(ctx, "filter");
    let target = p.raw("target").unwrap_or_default().trim().trim_start_matches('#').to_string();
    if !is_name(&target) { ctx.problem(format!("<ClickFilter> target=\"{}\" must be the id of the element that holds the items", target)); return String::new(); }
    let options: Vec<(String, String)> = p.raw("options").unwrap_or_default().split(',').filter(|o| !o.trim().is_empty())
        .map(|o| { let (v, l) = o.split_once(':').unwrap_or((o, o)); (v.trim().to_string(), l.trim().to_string()) }).collect();
    if options.len() < 2 { ctx.problem("<ClickFilter> needs options=\"all:All,value:Label\" with two or more entries".to_string()); }
    let counts: Vec<String> = match p.raw("counts").as_deref() {
        None | Some("false") => Vec::new(),
        Some("true") | Some("auto") => options.iter().map(|(v, _)| marker('N', &[target.clone(), v.clone()], "")).collect(),
        Some(list) => list.split(',').map(|n| esc(n.trim())).collect(),
    };
    if !counts.is_empty() && counts.len() != options.len() { ctx.problem(format!("<ClickFilter> counts has {} numbers for {} options", counts.len(), options.len())); }
    let mut css = String::new();
    let mut out = format!("<fieldset class=\"{}\" id=\"{}\"><legend class=\"click-legend\">{}</legend><div class=\"click-chips\">", p.class("click-filter"), id, legend);
    let mut seen: HashSet<String> = HashSet::new();
    for (i, (value, label)) in options.iter().enumerate() {
        if !is_name(value) || !seen.insert(value.clone()) { ctx.problem(format!("<ClickFilter> option \"{}\" must be unique and contain only letters, digits, '-' and '_'", value)); continue; }
        if value != "all" { css.push_str(&format!("html:has(#{id}-{v}:checked) #{t} [data-filter]:not([data-filter~=\"{v}\"]){{display:none!important}}", id = id, v = value, t = target)); }
        let count = counts.get(i).map(|n| format!(" ({})", n)).unwrap_or_default();
        out.push_str(&format!("<label class=\"click-chip\"><input type=\"radio\" name=\"{id}\" id=\"{id}-{v}\" value=\"{v}\" form=\"\"{checked}><span>{label}{count}</span></label>",
            id = id, v = value, checked = if i == 0 { " checked" } else { "" }, label = esc(label), count = count));
    }
    out.push_str("</div></fieldset>");
    ctx.add_style(&format!("@supports selector(:has(*)){{{}}}", css));
    ctx.filter_targets.push(target);
    out
}

fn tip(ctx: &mut RenderContext, p: &Props, children: &str) -> String {
    ctx.add_style(TIP_CSS);
    let label = p.label(ctx, "label");
    let id = p.id(ctx, "tip");
    if children.trim().is_empty() { ctx.problem("<ClickTip> has no text".to_string()); }
    format!("<button type=\"button\" class=\"click-tip\" aria-label=\"{label}\" popovertarget=\"{id}\" style=\"anchor-name:--{id}\">{icon}</button><span id=\"{id}\" popover class=\"{class}\" role=\"note\" style=\"position-anchor:--{id}\">{children}</span>",
        label = label, id = id, icon = p.text("icon", "?"), class = p.class("click-tip-p"), children = children)
}

fn theme(ctx: &mut RenderContext, p: &Props) -> String {
    ctx.add_style(CHIP_CSS);
    ctx.add_style(THEME_CSS);
    let id = p.id(ctx, "theme");
    let start = p.raw("default").unwrap_or_else(|| "system".to_string());
    if !matches!(start.as_str(), "system" | "light" | "dark") { ctx.problem(format!("<ClickTheme> default=\"{}\" must be system, light or dark", start)); }
    let persist = p.storage_key(ctx, "click-theme");
    let mut out = format!("<fieldset class=\"{}\" id=\"{}\"{}><legend class=\"click-legend\">{}</legend><div class=\"click-chips\">", p.class("click-theme"), id, persist, p.text("label", "Theme"));
    for (value, default) in [("system", "System"), ("light", "Light"), ("dark", "Dark")] {
        out.push_str(&format!("<label class=\"click-chip\"><input type=\"radio\" class=\"click-theme-{v}\" name=\"{id}\" value=\"{v}\" form=\"\"{checked}><span>{label}</span></label>",
            v = value, id = id, checked = if value == start { " checked" } else { "" }, label = p.text(value, default)));
    }
    out.push_str("</div></fieldset>");
    out
}

/// Where the attribute `name` of an opening tag starts and ends, and its value as written. Unlike a text search
/// this never takes words inside another attribute's value, which may come from data, for an attribute.
pub fn attr_span(tag: &str, name: &str) -> Option<(usize, usize, String)> {
    let b = tag.as_bytes();
    let space = |i: usize| i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/');
    let mut i = 1usize;
    while i < b.len() && !space(i) && b[i] != b'>' { i += 1; }
    loop {
        while space(i) { i += 1; }
        if i >= b.len() || b[i] == b'>' { return None; }
        let at = i;
        i += 1;
        while i < b.len() && !space(i) && !matches!(b[i], b'=' | b'>') { i += 1; }
        let name_end = i;
        let mut j = i;
        while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
        let mut value = String::new();
        if j < b.len() && b[j] == b'=' {
            j += 1;
            while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
            let quote = if j < b.len() && matches!(b[j], b'"' | b'\'') { b[j] } else { 0 };
            if quote != 0 { j += 1; }
            let from = j;
            while j < b.len() && (if quote != 0 { b[j] != quote } else { !b[j].is_ascii_whitespace() && b[j] != b'>' }) { j += 1; }
            value = tag[from..j].to_string();
            i = if quote != 0 { std::cmp::min(j + 1, b.len()) } else { j };
        }
        if tag[at..name_end].eq_ignore_ascii_case(name) { return Some((at, i, value)); }
    }
}

/// Value of an attribute, safe to repeat between double quotes.
fn attr_value(tag: &str, name: &str) -> Option<String> { attr_span(tag, name).map(|(_, _, v)| v.replace('"', "&quot;")) }

/// Start of the first form control in `html`, hidden inputs aside, and the length of its tag.
fn first_control(html: &str) -> Option<(usize, usize)> {
    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find('<') {
        let at = pos + rel;
        let hit = ["<input", "<select", "<textarea"].iter().any(|t| lower[at..].strip_prefix(*t).map(|r| r.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/')).unwrap_or(false));
        if hit {
            let len = find_gt_quoted(&html[at..])? + 1;
            let hidden = attr_value(&html[at..at + len], "type").map(|t| t.eq_ignore_ascii_case("hidden")).unwrap_or(false);
            if !hidden { return Some((at, len)); }
        }
        pos = at + 1;
    }
    None
}

/// `tag` with `value` added to the front of the space-separated attribute `name`.
fn add_token(tag: &str, name: &str, value: &str) -> String {
    if let Some((at, end, old)) = attr_span(tag, name) {
        let joined = format!("{} {}", value, old.replace('"', "&quot;"));
        return format!("{}{}=\"{}\"{}", &tag[..at], name, joined.trim_end(), &tag[end..]);
    }
    let name_end = tag.find(|c: char| c.is_whitespace() || c == '>' || c == '/').unwrap_or(tag.len());
    format!("{} {}=\"{}\"{}", &tag[..name_end], name, value, &tag[name_end..])
}

fn form_field(ctx: &mut RenderContext, p: &Props, children: &str) -> String {
    ctx.add_style(FIELD_CSS);
    let label = p.label(ctx, "label");
    let Some((at, len)) = first_control(children) else {
        ctx.problem("<ClickField> needs an <input>, <select> or <textarea> inside".to_string());
        return children.to_string();
    };
    let mut tag = children[at..at + len].to_string();
    let id = match attr_value(&tag, "id") {
        Some(id) if !id.is_empty() => id,
        _ => { let id = ctx.next_id("field"); tag = add_token(&tag, "id", &id); id }
    };
    let (hint, error) = (p.raw("hint").unwrap_or_default(), p.raw("error").unwrap_or_default());
    tag = add_token(&tag, "class", "click-field-c");
    if !hint.is_empty() { tag = add_token(&tag, "aria-describedby", &format!("{}-hint", id)); }
    // A description would be read while the field is still valid; an error message is read only when it is not
    if !error.is_empty() { tag = add_token(&tag, "aria-errormessage", &format!("{}-error", id)); }
    let mut out = format!("<div class=\"{}\"><label class=\"click-field-l\" for=\"{}\">{}</label>{}{}{}", p.class("click-field"), id, label, &children[..at], tag, &children[at + len..]);
    if !hint.is_empty() { out.push_str(&format!("<span class=\"click-field-h\" id=\"{}-hint\">{}</span>", id, esc(&hint))); }
    if !error.is_empty() { out.push_str(&format!("<span class=\"click-field-e\" id=\"{}-error\" role=\"alert\">{}</span>", id, esc(&error))); }
    out.push_str("</div>");
    out
}

fn wasm_form(ctx: &mut RenderContext, p: &Props, children: &str) -> String {
    let name = p.raw("module").unwrap_or_default();
    let Some(module) = ctx.wasm.iter().find(|m| m.name == name).cloned() else {
        ctx.problem(format!("<ClickWasm> module=\"{}\" is not in the [wasm] table of click.toml", name));
        return children.to_string();
    };
    let (call, inputs) = match wasm::bind_call(&module, &p.raw("call").unwrap_or_default()) {
        Ok(bound) => bound,
        Err(e) => { ctx.problem(format!("<ClickWasm> {}", e)); return children.to_string(); }
    };
    let tags = security::tokenize_open_tags(children, false);
    let named = |tag: &str, name: &str| tags.iter().any(|(t, attrs, _)| (tag.is_empty() || t == tag) && t != "meta" && attrs.iter().any(|(k, v)| k == "name" && v == name));
    for input in &inputs { if !named("", input) { ctx.problem(format!("<ClickWasm> has no input with name=\"{}\"", input)); } }
    if !named("output", "result") { ctx.problem("<ClickWasm> needs an <output name=\"result\">".to_string()); }
    let digits = match p.raw("digits") {
        Some(d) if d.parse::<u8>().map(|n| n <= 20).unwrap_or(false) => format!(" data-digits=\"{}\"", d),
        Some(d) => { ctx.problem(format!("<ClickWasm> digits=\"{}\" must be a number from 0 to 20", d)); String::new() }
        None => String::new(),
    };
    let group = p.raw("label").map(|l| format!(" role=\"group\" aria-label=\"{}\"", esc(&l))).unwrap_or_default();
    ctx.binder = true;
    for link in [format!("<link rel=\"modulepreload\" href=\"{}{}\">", ctx.base_path, module.loader), format!("<link rel=\"preload\" as=\"fetch\" crossorigin href=\"{}{}\">", ctx.base_path, module.wasm)] {
        if !ctx.head_links.contains(&link) { ctx.head_links.push(link); }
    }
    format!("<div class=\"{}\"{} data-click-wasm=\"{}{}\" data-call=\"{}\"{}>{}</div>", p.class("click-wasm"), group, ctx.base_path, module.loader, call, digits, children)
}

// ---------------------------------------------------------------------------------------------------------
// The whole page
// ---------------------------------------------------------------------------------------------------------

struct Heading { level: u8, at: usize, open_len: usize, id: Option<String>, text: String }

/// Text of `html` without tags. Entities stay as they are.
fn plain_text(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while let Some(lt) = rest.find('<') {
        out.push_str(&rest[..lt]);
        rest = find_gt_quoted(&rest[lt..]).map(|gt| &rest[lt + gt + 1..]).unwrap_or("");
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// ASCII tag name starting at byte offset `from` without decoding the rest of the string.
fn name_at(html: &str, from: usize) -> String {
    let b = html.as_bytes();
    let mut end = from;
    while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'-') { end += 1; }
    html[from..end].to_string()
}

/// Headings in `<main>` (or the page) that a reader can scroll to: none from menus, popovers or templates.
fn headings(html: &str, levels: &[u8]) -> Vec<Heading> {
    let lower = html.to_ascii_lowercase();
    let mut found: Vec<Heading> = Vec::new();
    let mut pos = lower.find("<main").unwrap_or(0);
    let end = lower.rfind("</main>").filter(|e| *e > pos).unwrap_or(html.len());
    while let Some(rel) = lower[pos..end].find('<') {
        let at = pos + rel;
        if lower[at..].starts_with("<!--") { pos = lower[at..].find("-->").map(|e| at + e + 3).unwrap_or(end).min(end); continue; }
        let name = name_at(&lower, at + 1);
        let Some(gt) = (if name.is_empty() { None } else { find_gt_quoted(&html[at..]) }) else { pos = at + 1; continue; };
        let open = &html[at..at + gt + 1];
        let body = (at + gt + 1).min(end);
        pos = body;
        let popover = attr_span(open, "popover").is_some();
        if popover || matches!(name.as_str(), "nav" | "dialog" | "template" | "script" | "style" | "svg" | "textarea") {
            if !open.ends_with("/>") { if let Some(close) = find_balanced_html_close(&html[body..], &name) { pos = (body + close).min(end); } }
            continue;
        }
        let level = if name.len() == 2 && name.starts_with('h') { name.as_bytes()[1].wrapping_sub(b'0') } else { 0 };
        if !levels.contains(&level) { continue; }
        let Some(close) = lower[body..].find(&format!("</{}", name)) else { continue; };
        let text = plain_text(&html[body..body + close]);
        pos = (body + close).min(end);
        if !text.is_empty() { found.push(Heading { level, at, open_len: gt + 1, id: attr_value(open, "id").filter(|i| !i.is_empty()), text }); }
    }
    found
}

fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in security::decode_html_entities(text).chars() {
        if c.is_alphanumeric() { for l in c.to_lowercase() { out.push(l); } }
        else if !out.is_empty() && !out.ends_with('-') && c != '\'' && c != '\u{2019}' { out.push('-'); }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() { "section".to_string() } else { out }
}

/// Nested list of (level, id, text).
fn toc_list(items: &[(u8, String, String)]) -> String {
    let mut out = String::from("<ol>");
    let mut i = 0usize;
    while i < items.len() {
        let mut next = i + 1;
        while next < items.len() && items[next].0 > items[i].0 { next += 1; }
        out.push_str(&format!("<li><a href=\"#{}\">{}</a>{}</li>", items[i].1, items[i].2, if next > i + 1 { toc_list(&items[i + 1..next]) } else { String::new() }));
        i = next;
    }
    out.push_str("</ol>");
    out
}

/// Content of the element with `id`.
fn element_content<'a>(html: &'a str, id: &str) -> Option<&'a str> {
    let mut pos = 0usize;
    while let Some(rel) = html[pos..].find('<') {
        let at = pos + rel;
        let name = name_at(html, at + 1);
        let Some(gt) = (if name.is_empty() { None } else { find_gt_quoted(&html[at..]) }) else { pos = at + 1; continue; };
        let body = at + gt + 1;
        if attr_value(&html[at..body], "id").as_deref() == Some(id) {
            return Some(&html[body..body + find_balanced_html_close(&html[body..], &name)?]);
        }
        pos = body;
    }
    None
}

fn filter_groups(html: &str) -> Vec<Vec<String>> {
    security::tokenize_open_tags(html, false).iter()
        .filter_map(|(_, attrs, _)| attrs.iter().find(|(k, _)| k == "data-filter").map(|(_, v)| v.split_whitespace().map(|t| t.to_string()).collect()))
        .collect()
}

/// Give headings their ids, fill in the markers that need the whole page and load Click's scripts. This runs
/// before the CSS purge, which would not see the elements otherwise.
pub fn finish(ctx: &mut RenderContext, mut html: String) -> String {
    let mut groups: HashMap<String, Vec<Vec<String>>> = HashMap::new();
    for target in ctx.filter_targets.clone() {
        let items = element_content(&html, &target).map(filter_groups);
        if items.as_ref().map(|i| i.is_empty()).unwrap_or(true) {
            ctx.problem(match items { None => format!("<ClickFilter> target: no element has id=\"{}\"", target), Some(_) => format!("<ClickFilter> target: nothing in #{} has data-filter=\"...\"", target) });
        }
        groups.insert(target, items.unwrap_or_default());
    }

    let mut levels: HashMap<String, Vec<(u8, String, String)>> = HashMap::new();
    let wanted: Vec<String> = pieces_deep(&html).into_iter().filter(|(k, _)| *k == 'O').map(|(_, f)| field(&f, 1).to_string()).collect();
    if !wanted.is_empty() {
        let mut ids = crate::css_purge::extract_dom_tokens(&html).ids;
        // The table of contents itself is not in the page yet, so its id is only known here
        ids.extend(ctx.ids.iter().cloned());
        let numbers = |list: &str| -> Vec<u8> { list.split(',').filter_map(|l| l.trim().parse::<u8>().ok()).collect() };
        let all: Vec<u8> = wanted.iter().flat_map(|w| numbers(w)).collect();
        let mut entries: Vec<(u8, String, String)> = Vec::new();
        let mut out = String::with_capacity(html.len() + 256);
        let mut from = 0usize;
        for h in headings(&html, &all) {
            let id = match h.id {
                Some(id) => id,
                None => {
                    let base = slug(&h.text);
                    let mut id = base.clone();
                    let mut n = 2usize;
                    while !ids.insert(id.clone()) { id = format!("{}-{}", base, n); n += 1; }
                    let id = security::escape_html(&id);
                    out.push_str(&html[from..h.at]);
                    out.push_str(&add_token(&html[h.at..h.at + h.open_len], "id", &id));
                    from = h.at + h.open_len;
                    id
                }
            };
            entries.push((h.level, id, h.text));
        }
        out.push_str(&html[from..]);
        html = out;
        for w in wanted {
            let own = numbers(&w);
            levels.insert(w, entries.iter().filter(|e| own.contains(&e.0)).cloned().collect());
        }
    }

    if html.contains(OPEN) { html = fill(ctx, &html, &groups, &levels); }

    let mut head = String::new();
    if ctx.persist {
        let bp = security::escape_html(&ctx.base_path);
        head.push_str(&format!("<link rel=\"modulepreload\" href=\"{}{}\"><script type=\"module\" blocking=\"render\" src=\"{}{}\"></script>", bp, persist_path(), bp, persist_path()));
    }
    if ctx.binder {
        for link in &ctx.head_links { head.push_str(link); }
        head.push_str(&format!("<script type=\"module\" src=\"{}{}\"></script>", ctx.base_path, wasm::binder_path()));
    }
    if head.is_empty() { return html; }
    match html.find("</head>") {
        Some(pos) => format!("{}{}{}", &html[..pos], head, &html[pos..]),
        None => format!("{}{}", head, html),
    }
}

/// Kind and fields of every marker, also those inside other markers.
fn pieces_deep(html: &str) -> Vec<(char, Vec<String>)> {
    let mut out: Vec<(char, Vec<String>)> = Vec::new();
    for piece in pieces(html) {
        if let Piece::Child { kind, fields, body } = piece {
            out.push((kind, fields));
            out.append(&mut pieces_deep(&body));
        }
    }
    out
}

fn fill(ctx: &mut RenderContext, html: &str, groups: &HashMap<String, Vec<Vec<String>>>, levels: &HashMap<String, Vec<(u8, String, String)>>) -> String {
    let mut out = String::with_capacity(html.len());
    for piece in pieces(html) {
        match piece {
            Piece::Text(t) => out.push_str(&t),
            Piece::Child { kind: 'N', fields, .. } => {
                let value = field(&fields, 1);
                let n = groups.get(field(&fields, 0)).map(|g| g.iter().filter(|tags| value == "all" || tags.iter().any(|t| t == value)).count()).unwrap_or(0);
                out.push_str(&n.to_string());
            }
            Piece::Child { kind: 'O', fields, .. } => {
                let entries = levels.get(field(&fields, 1)).cloned().unwrap_or_default();
                if entries.is_empty() { continue; }
                let id = field(&fields, 2);
                out.push_str(&format!("<nav class=\"{}\" id=\"{}\" aria-labelledby=\"{}-t\"><p class=\"click-toc-t\" id=\"{}-t\">{}</p>{}</nav>", crate::template::unseal(field(&fields, 3)), id, id, id, crate::template::unseal(field(&fields, 0)), toc_list(&entries)));
            }
            Piece::Child { kind, fields, body } => {
                let (tag, parent) = if kind == 'T' { ("ClickTab", "ClickTabs") } else { ("ClickItem", "ClickAccordion") };
                ctx.problem(format!("<{}> \"{}\" has to be directly inside <{}>", tag, crate::template::unseal(field(&fields, 0)), parent));
                out.push_str(&fill(ctx, &body, groups, levels));
            }
        }
    }
    out
}
