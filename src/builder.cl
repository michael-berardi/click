// Click site compiler: atomic staging builds, symlink-escape rejection, parallel page builds,
// public HTML/SVG security auditing, route collision detection, and Brotli-11/Zstd-19/Gzip-9 precompression.

use std::collections::HashMap;
use std::sync::Arc;
use std::thread;
use std::time::Instant;
use crate::config::{load_config_checked, SiteConfig};
use crate::compress;
use crate::css_purge;
use crate::minify;
use crate::security;
use crate::template::{parse_click_doc, render_template, unseal, ParsedDoc, RenderContext};

#[derive(Clone)]
pub struct BuiltPage {
    pub route: String,
    pub out_path: String,
    pub raw_bytes: usize,
    pub br_bytes: usize,
    pub zst_bytes: usize,
    pub gz_bytes: usize,
    pub css_bytes: usize,
    pub js_bytes: usize,
    pub etag: String,
    pub alternates: Vec<(String, String)>,
    pub lastmod: String,
}

#[derive(Clone)]
pub struct BuildReport {
    pub pages: Vec<BuiltPage>,
    pub assets_copied: usize,
    pub duration_ms: u64,
    pub findings: Vec<security::AuditFinding>,
    pub total_raw_html: usize,
    pub total_br_html: usize,
    pub total_js_bytes: usize,
}

fn check_no_symlink_path(path: &str) -> Result<(), String> {
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() {
            return Err(format!("refused symlink path: {}", path));
        }
    }
    Ok(())
}

fn check_rel_ancestors_no_symlink(base: &str, rel: &str) -> Result<(), String> {
    let mut cur = base.to_string();
    for seg in rel.split('/') {
        if seg.is_empty() { continue; }
        cur = format!("{}/{}", cur, seg);
        check_no_symlink_path(cur.as_str())?;
    }
    Ok(())
}

fn collect_files_no_symlinks(dir: &str, out: &mut Vec<String>) -> Result<(), String> {
    check_no_symlink_path(dir)?;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        if let Ok(e) = entry {
            names.push(e.file_name().to_string_lossy().to_string());
        }
    }
    names.sort();
    for name in names {
        if name.starts_with('.') && name != ".well-known" {
            continue;
        }
        let full = format!("{}/{}", dir, name);
        let meta = std::fs::symlink_metadata(full.as_str())
            .map_err(|e| format!("stat {}: {}", full, e))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink in project tree: {}", full));
        }
        if meta.is_dir() {
            collect_files_no_symlinks(full.as_str(), out)?;
        } else if meta.is_file() {
            out.push(full);
        }
    }
    Ok(())
}

fn load_click_dir(dir: &str) -> Result<HashMap<String, ParsedDoc>, String> {
    let mut map: HashMap<String, ParsedDoc> = HashMap::new();
    let mut files: Vec<String> = Vec::new();
    collect_files_no_symlinks(dir, &mut files)?;
    for f in files {
        if !f.ends_with(".click") {
            continue;
        }
        let src = std::fs::read_to_string(f.as_str())
            .map_err(|e| format!("read {}: {}", f, e))?;
        let stem = f.rsplit('/').next().unwrap_or("")
            .strip_suffix(".click").unwrap_or("").to_string();
        if !stem.is_empty() {
            map.insert(stem, parse_click_doc(src.as_str()));
        }
    }
    Ok(map)
}

fn page_file_to_route(pages_dir: &str, file_path: &str, trailing_slash: &str) -> String {
    let rel = file_path.strip_prefix(pages_dir).unwrap_or(file_path)
        .trim_start_matches('/');
    let no_ext = rel.strip_suffix(".click").unwrap_or(rel);
    let never = trailing_slash == "never";
    if no_ext == "index" {
        "/".to_string()
    } else if let Some(prefix) = no_ext.strip_suffix("/index") {
        if never { format!("/{}", prefix) } else { format!("/{}/", prefix) }
    } else if no_ext == "404" {
        "/404.html".to_string()
    } else {
        if never { format!("/{}", no_ext) } else { format!("/{}/", no_ext) }
    }
}

fn route_to_out_file(out_dir: &str, route: &str, trailing_slash: &str) -> String {
    if route == "/" {
        format!("{}/index.html", out_dir)
    } else if route == "/404.html" {
        format!("{}/404.html", out_dir)
    } else if trailing_slash == "never" {
        let clean = route.trim_matches('/');
        format!("{}/{}.html", out_dir, clean)
    } else {
        let clean = route.trim_matches('/');
        format!("{}/{}/index.html", out_dir, clean)
    }
}

fn find_tag_end_quoted(html: &str, start: usize) -> Option<usize> {
    let b = html.as_bytes();
    let mut i = start;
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

fn tag_has_exact_attr(tag: &str, attr_name: &str) -> bool {
    let b = tag.as_bytes();
    let n = b.len();
    let mut i = 1usize;
    while i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
        i += 1;
    }
    while i < n {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'/') { i += 1; }
        if i >= n || b[i] == b'>' { break; }
        let ks = i;
        while i < n && !matches!(b[i], b'=' | b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') { i += 1; }
        let ke = i;
        if tag[ks..ke].eq_ignore_ascii_case(attr_name) {
            return true;
        }
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
        if i < n && b[i] == b'=' {
            i += 1;
            while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
            if i < n && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                while i < n && b[i] != q { i += 1; }
                if i < n { i += 1; }
            } else {
                while i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>') { i += 1; }
            }
        }
    }
    false
}

fn strip_exact_disabled_attr(tag: &str) -> String {
    let b = tag.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    while i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>') {
        out.push(b[i] as char);
        i += 1;
    }
    while i < n {
        let ws_s = i;
        while i < n && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') { i += 1; }
        if i >= n || b[i] == b'>' || b[i] == b'/' {
            out.push_str(&tag[ws_s..]);
            break;
        }
        let ks = i;
        while i < n && !matches!(b[i], b'=' | b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') { i += 1; }
        let ke = i;
        let mut ae = ke;
        let mut j = i;
        while j < n && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') { j += 1; }
        if j < n && b[j] == b'=' {
            j += 1;
            while j < n && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') { j += 1; }
            if j < n && (b[j] == b'"' || b[j] == b'\'') {
                let q = b[j];
                j += 1;
                while j < n && b[j] != q { j += 1; }
                if j < n { j += 1; }
            } else {
                while j < n && !matches!(b[j], b' ' | b'\t' | b'\n' | b'\r' | b'>') { j += 1; }
            }
            ae = j;
        }
        if !tag[ks..ke].eq_ignore_ascii_case("disabled") {
            out.push_str(&tag[ws_s..ae]);
        }
        i = ae;
    }
    out
}

fn enable_submit_and_names_in_form(form_body: &str) -> String {
    let mut out = String::with_capacity(form_body.len() + 32);
    let mut pos = 0usize;
    let b = form_body.as_bytes();
    while pos < b.len() {
        let Some(rel) = form_body[pos..].find('<') else {
            out.push_str(&form_body[pos..]);
            break;
        };
        let s = pos + rel;
        out.push_str(&form_body[pos..s]);
        let Some(gt) = find_tag_end_quoted(form_body, s) else {
            out.push_str(&form_body[s..]);
            break;
        };
        let tag = &form_body[s..gt + 1];
        let tlow = tag.to_ascii_lowercase();
        if tlow.starts_with("<button") && (tlow.contains("type=\"submit\"") || tlow.contains("type='submit'") || tlow.contains("type=submit")) {
            out.push_str(strip_exact_disabled_attr(tag).as_str());
        } else if (tlow.starts_with("<input") || tlow.starts_with("<textarea") || tlow.starts_with("<select"))
            && !tag_has_exact_attr(tag, "name") && tag_has_exact_attr(tag, "id")
        {
            // Derive missing `name` attribute from `id` so native form submission includes the field
            if let Some(ip) = tlow.find(" id=\"") {
                let vs = ip + 5;
                if let Some(ve) = tag[vs..].find('"') {
                    let id_v = &tag[vs..vs + ve];
                    if !id_v.is_empty() && !id_v.contains('"') {
                        let self_close = tag.ends_with("/>");
                        let cut = if self_close { tag.len() - 2 } else { tag.len() - 1 };
                        out.push_str(&tag[..cut]);
                        out.push_str(&format!(" name=\"{}\"", id_v));
                        out.push_str(if self_close { "/>" } else { ">" });
                        pos = gt + 1;
                        continue;
                    }
                }
            }
            out.push_str(tag);
        } else {
            out.push_str(tag);
        }
        pos = gt + 1;
    }
    out
}

fn apply_configured_forms(html: &str, route: &str, cfg: &SiteConfig) -> String {
    let action_opt = cfg.forms.get(route)
        .or_else(|| cfg.forms.get(route.trim_end_matches('/')))
        .or_else(|| cfg.forms.get("default"));
    let Some(action) = action_opt else {
        return html.to_string();
    };
    if action.is_empty() {
        return html.to_string();
    }
    let safe_action = security::escape_html(action.as_str());
    let mut out = String::with_capacity(html.len() + 128);
    let mut pos: usize = 0;
    while pos < html.len() {
        let low_rest = html[pos..].to_ascii_lowercase();
        let Some(rel) = low_rest.find("<form") else {
            out.push_str(&html[pos..]);
            break;
        };
        let s = pos + rel;
        let after = s + 5;
        let ok_b = after >= html.len() || matches!(html.as_bytes()[after], b' ' | b'\t' | b'\n' | b'\r' | b'>');
        if !ok_b {
            out.push_str(&html[pos..after]);
            pos = after;
            continue;
        }
        let Some(gt) = find_tag_end_quoted(html, s) else {
            out.push_str(&html[pos..]);
            break;
        };
        let open_tag = &html[s..gt + 1];
        out.push_str(&html[pos..s]);
        let body_s = gt + 1;
        let close_rel = html[body_s..].to_ascii_lowercase().find("</form>");
        let (body_e, next_pos) = match close_rel {
            Some(r) => (body_s + r, body_s + r + 7),
            None => (html.len(), html.len()),
        };
        let form_body = &html[body_s..body_e];
        let should_rewrite = !tag_has_exact_attr(open_tag, "action")
            && !tag_has_exact_attr(open_tag, "data-click-no-form-rewrite");
        if should_rewrite {
            let mut patched = open_tag[..open_tag.len() - 1].to_string();
            patched.push_str(&format!(" action=\"{}\"", safe_action));
            if !tag_has_exact_attr(open_tag, "method") {
                patched.push_str(" method=\"post\"");
            }
            let has_file = form_body.to_ascii_lowercase().contains("type=\"file\"")
                || form_body.to_ascii_lowercase().contains("type='file'");
            if has_file && !tag_has_exact_attr(open_tag, "enctype") {
                patched.push_str(" enctype=\"multipart/form-data\"");
            }
            patched.push('>');
            out.push_str(patched.as_str());
            out.push_str(enable_submit_and_names_in_form(form_body).as_str());
        } else {
            out.push_str(open_tag);
            out.push_str(form_body);
        }
        if close_rel.is_some() {
            out.push_str("</form>");
        }
        pos = next_pos;
    }
    out
}

fn ensure_parent(path: &str) -> Result<(), String> {
    if let Some((dir, _)) = path.rsplit_once('/') {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {}", dir, e))?;
    }
    Ok(())
}

fn is_compressible_asset(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".html")
        || lower.ends_with(".css")
        || lower.ends_with(".svg")
        || lower.ends_with(".xml")
        || lower.ends_with(".txt")
        || lower.ends_with(".json")
        || lower.ends_with(".webmanifest")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
}

fn copy_and_audit_public_assets(
    public_dir: &str,
    out_dir: &str,
    cfg: &SiteConfig,
    use_br: bool,
    use_zst: bool,
    use_gz: bool,
    cache_dir: &str,
    findings: &mut Vec<security::AuditFinding>,
) -> Result<(usize, usize), String> {
    let mut files: Vec<String> = Vec::new();
    collect_files_no_symlinks(public_dir, &mut files)?;
    let mut count: usize = 0;
    let mut js_bytes: usize = 0;
    for src in files {
        let rel = src.strip_prefix(public_dir).unwrap_or(src.as_str()).trim_start_matches('/');
        let lower = rel.to_ascii_lowercase();
        let bytes = std::fs::read(src.as_str()).map_err(|e| format!("read {}: {}", src, e))?;

        // Track JS assets and audit public HTML/SVG assets
        if lower.ends_with(".js") || lower.ends_with(".mjs") {
            js_bytes += bytes.len();
            if !cfg.allow_unsafe_scripts {
                findings.push(security::AuditFinding {
                    severity: "error".to_string(),
                    rule: "zero-js".to_string(),
                    message: format!("/{}: JavaScript file forbidden in Zero-JS mode", rel),
                });
            }
        } else if lower.ends_with(".html") || lower.ends_with(".htm") || lower.ends_with(".svg") || lower.ends_with(".xml") || lower.ends_with(".xhtml") {
            let text = String::from_utf8_lossy(&bytes);
            let mut af = security::audit_markup_asset(&format!("/{}", rel), text.as_ref(), cfg);
            findings.append(&mut af);
        }

        let dst = format!("{}/{}", out_dir, rel);
        ensure_parent(dst.as_str())?;
        std::fs::write(dst.as_str(), &bytes).map_err(|e| format!("write {}: {}", dst, e))?;
        if cfg.precompress && is_compressible_asset(rel) {
            let _ = compress::precompress_file(dst.as_str(), use_br, use_zst, use_gz, cache_dir);
        }
        count += 1;
    }
    Ok((count, js_bytes))
}

#[derive(Clone)]
struct PageBuildResult {
    page: BuiltPage,
    findings: Vec<security::AuditFinding>,
}

fn compile_single_page(
    project_dir: &str,
    src_dir: &str,
    staging_dir: &str,
    cache_dir: &str,
    cfg: &SiteConfig,
    pf: &str,
    route: &str,
    components: &HashMap<String, ParsedDoc>,
    layouts: &HashMap<String, ParsedDoc>,
    global_css: &str,
    style_map: &HashMap<String, String>,
    use_br: bool,
    use_zst: bool,
    use_gz: bool,
) -> Result<PageBuildResult, String> {
    let source = std::fs::read_to_string(pf)
        .map_err(|e| format!("read {}: {}", pf, e))?;
    let doc = parse_click_doc(source.as_str());

    let mut ctx = RenderContext {
        project_dir: project_dir.to_string(),
        src_dir: src_dir.to_string(),
        components: components.clone(),
        layouts: layouts.clone(),
        collected_styles: Vec::new(),
        seen_style_hashes: HashMap::new(),
    };

    // Cascade order: per-page styles (if declared in frontmatter) OR global CSS -> layout CSS -> page & component CSS
    if let Some(style_list) = doc.frontmatter.get("styles") {
        for raw_name in style_list.split(',') {
            let nm = raw_name.trim();
            if nm.is_empty() {
                continue;
            }
            if nm.contains('/') || nm.contains('\\') || nm.contains("..") {
                return Err(format!("{}: unsafe style name '{}'", pf, nm));
            }
            let Some(css_chunk) = style_map.get(nm) else {
                return Err(format!("{}: style '{}' not found in {}/styles", pf, nm, cfg.src_dir));
            };
            if !css_chunk.trim().is_empty() {
                ctx.add_style(css_chunk.as_str());
            }
        }
    } else if !global_css.trim().is_empty() {
        ctx.add_style(global_css);
    }
    let layout_opt = if let Some(layout_name) = doc.frontmatter.get("layout") {
        let Some(layout_doc) = layouts.get(layout_name).cloned() else {
            return Err(format!("{}: layout '{}' not found in {}/layouts", pf, layout_name, cfg.src_dir));
        };
        for st in &layout_doc.styles {
            ctx.add_style(st.as_str());
        }
        Some(layout_doc)
    } else {
        None
    };

    let mut scope_map = serde_json::Map::new();
    scope_map.insert("site_name".to_string(), serde_json::Value::String(cfg.name.clone()));
    scope_map.insert("site_url".to_string(), serde_json::Value::String(cfg.site_url.clone()));
    scope_map.insert("route".to_string(), serde_json::Value::String(route.to_string()));
    scope_map.insert("canonical".to_string(), serde_json::Value::String(format!("{}{}", cfg.site_url, route)));
    scope_map.insert("lang".to_string(), serde_json::Value::String(cfg.default_lang.clone()));

    if let Some(data_rel) = doc.frontmatter.get("data") {
        if data_rel.starts_with('/') || data_rel.contains("..") {
            return Err(format!("{}: unsafe data path '{}'", pf, data_rel));
        }
        check_rel_ancestors_no_symlink(project_dir, data_rel.as_str())?;
        let data_path = format!("{}/{}", project_dir, data_rel);
        let data_text = std::fs::read_to_string(data_path.as_str())
            .map_err(|e| format!("read data {}: {}", data_path, e))?;
        let data_val: serde_json::Value = serde_json::from_str(data_text.as_str())
            .map_err(|e| format!("parse JSON {}: {}", data_path, e))?;
        if let Some(obj) = data_val.as_object() {
            for (k, v) in obj {
                scope_map.insert(k.clone(), v.clone());
            }
        }
    }
    for (k, v) in &doc.frontmatter {
        scope_map.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    let scope = serde_json::Value::Object(scope_map);

    let page_html = render_template(&mut ctx, doc.body.as_str(), &scope, "", 0)?;
    for st in &doc.styles {
        ctx.add_style(st.as_str());
    }

    let mut final_html = if let Some(layout_doc) = layout_opt {
        render_template(&mut ctx, layout_doc.body.as_str(), &scope, page_html.as_str(), 0)?
    } else {
        page_html
    };
    final_html = unseal(final_html.as_str());
    if let Some(hf) = doc.frontmatter.get("head_file") {
        let nm = hf.trim();
        if !nm.is_empty() {
            if nm.contains('/') || nm.contains('\\') || nm.contains("..") {
                return Err(format!("{}: unsafe head_file '{}'", pf, nm));
            }
            let hpath = format!("{}/head/{}", src_dir, nm);
            check_no_symlink_path(hpath.as_str())?;
            let hsrc = std::fs::read_to_string(hpath.as_str())
                .map_err(|e| format!("read head_file {}: {}", hpath, e))?;
            if let Some(pos) = final_html.find("</head>") {
                final_html = format!("{}{}{}", &final_html[..pos], hsrc, &final_html[pos..]);
            }
        }
    }

    final_html = apply_configured_forms(final_html.as_str(), route, cfg);
    let mut keep_classes: Vec<String> = Vec::new();
    if let Some(kc) = doc.frontmatter.get("css_keep") {
        for tok in kc.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let t = tok.trim();
            if !t.is_empty() {
                keep_classes.push(t.to_string());
            }
        }
    }
    let combined_css_raw = ctx.collected_styles.join("\n");
    let combined_css_purged = if cfg.purge_css {
        css_purge::purge_css_with_keep(combined_css_raw.as_str(), final_html.as_str(), &keep_classes)
    } else {
        combined_css_raw
    };
    let combined_css = if cfg.minify {
        minify::minify_css(combined_css_purged.as_str())
    } else {
        combined_css_purged
    };
    if cfg.preload_fonts && !combined_css.is_empty() {
        let woff2_urls = css_purge::extract_local_woff2_urls(combined_css.as_str());
        let mut preloads = String::new();
        for u in woff2_urls.into_iter().take(1) {
            let safe_font = u.starts_with('/') && !u.starts_with("//") && !u.contains("..")
                && u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'.' || b == b'-' || b == b'_');
            if !safe_font { continue; }
            let esc = security::escape_html(u.as_str());
            let needle = format!("href=\"{}\"", esc);
            if !final_html.contains(needle.as_str()) {
                preloads.push_str(&format!("<link rel=\"preload\" href=\"{}\" as=\"font\" type=\"font/woff2\" crossorigin fetchpriority=\"high\">", esc));
            }
        }
        if !preloads.is_empty() {
            if let Some(pos) = final_html.find("</head>") {
                final_html = format!("{}{}{}", &final_html[..pos], preloads, &final_html[pos..]);
            }
        }
    }
    let css_bytes = combined_css.len();

    if !combined_css.is_empty() {
        let css_tag = if cfg.inline_css {
            format!("<style>{}</style>", escape_style_close(combined_css.as_str()))
        } else {
            let hash = &std::crypto::sha256::str(combined_css.as_str())[..12];
            let css_rel = format!("_click/style.{}.css", hash);
            let css_out = format!("{}/{}", staging_dir, css_rel);
            ensure_parent(css_out.as_str())?;
            std::fs::write(css_out.as_str(), combined_css.as_bytes())
                .map_err(|e| format!("write {}: {}", css_out, e))?;
            if cfg.precompress {
                let _ = compress::precompress_file(css_out.as_str(), use_br, use_zst, use_gz, cache_dir);
            }
            format!("<link rel=\"stylesheet\" href=\"/{}\">", css_rel)
        };
        if let Some(pos) = final_html.find("</head>") {
            final_html = format!("{}{}{}", &final_html[..pos], css_tag, &final_html[pos..]);
        } else {
            final_html = format!("{}{}", css_tag, final_html);
        }
    }

    if cfg.minify {
        final_html = minify::minify_html(final_html.as_str());
    }

    let out_path = route_to_out_file(staging_dir, route, cfg.trailing_slash.as_str());
    ensure_parent(out_path.as_str())?;
    std::fs::write(out_path.as_str(), final_html.as_bytes())
        .map_err(|e| format!("write {}: {}", out_path, e))?;

    let cset = if cfg.precompress {
        compress::precompress_file(out_path.as_str(), use_br, use_zst, use_gz, cache_dir)
    } else {
        compress::CompressedSet {
            raw_bytes: final_html.len(),
            br_bytes: final_html.len(),
            zst_bytes: final_html.len(),
            gz_bytes: final_html.len(),
        }
    };

    let etag = format!("W/\"{}\"", &std::crypto::sha256::str(final_html.as_str())[..16]);
    let findings = security::audit_html(route, final_html.as_str(), cset.br_bytes, cfg);
    let mut alternates: Vec<(String, String)> = Vec::new();
    if let Some(alts) = doc.frontmatter.get("alternates") {
        for part in alts.split('|') {
            if let Some((lang_k, href_v)) = part.split_once('=') {
                let lk = lang_k.trim();
                let hv = href_v.trim();
                if !lk.is_empty() && !hv.is_empty() {
                    alternates.push((lk.to_string(), hv.to_string()));
                }
            }
        }
    }
    let lastmod = doc.frontmatter.get("lastmod").cloned().unwrap_or_default();

    Ok(PageBuildResult {
        page: BuiltPage {
            route: route.to_string(),
            out_path: out_path,
            raw_bytes: cset.raw_bytes,
            br_bytes: cset.br_bytes,
            zst_bytes: cset.zst_bytes,
            gz_bytes: cset.gz_bytes,
            css_bytes: css_bytes,
            js_bytes: 0,
            etag: etag,
            alternates: alternates,
            lastmod: lastmod,
        },
        findings: findings,
    })
}

pub fn build_site(project_dir: &str, fail_on_audit_error: bool) -> Result<BuildReport, String> {
    build_site_opts(project_dir, fail_on_audit_error, true)
}

pub fn build_site_opts(project_dir: &str, fail_on_audit_error: bool, publish_output: bool) -> Result<BuildReport, String> {
    let t0 = Instant::now();
    let cfg: SiteConfig = load_config_checked(project_dir)?;
    let src_dir = format!("{}/{}", project_dir, cfg.src_dir);
    let pages_dir = format!("{}/pages", src_dir);
    let components_dir = format!("{}/components", src_dir);
    let layouts_dir = format!("{}/layouts", src_dir);
    let styles_dir = format!("{}/styles", src_dir);
    let public_dir = format!("{}/{}", project_dir, cfg.public_dir);
    let out_dir = format!("{}/{}", project_dir, cfg.out_dir);
    let cache_dir = format!("{}/.click-cache", project_dir);
    let staging_dir = format!("{}.{}.staging", out_dir, std::process::id());

    let _ = std::fs::remove_dir_all(staging_dir.as_str());
    std::fs::create_dir_all(staging_dir.as_str()).map_err(|e| format!("mkdir {}: {}", staging_dir, e))?;

    if let Err(e) = check_no_symlink_path(src_dir.as_str()) { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    if let Err(e) = check_no_symlink_path(public_dir.as_str()) { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    let components = match load_click_dir(components_dir.as_str()) { Ok(v) => Arc::new(v), Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); } };
    let layouts = match load_click_dir(layouts_dir.as_str()) { Ok(v) => Arc::new(v), Err(e) => { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); } };

    let mut global_style_files: Vec<String> = Vec::new();
    if let Err(e) = collect_files_no_symlinks(styles_dir.as_str(), &mut global_style_files) { let _ = std::fs::remove_dir_all(staging_dir.as_str()); return Err(e); }
    global_style_files.sort();
    let mut global_css = String::new();
    let mut style_map_raw: HashMap<String, String> = HashMap::new();
    let styles_prefix = format!("{}/", styles_dir.trim_end_matches('/'));
    for sf in &global_style_files {
        if sf.ends_with(".css") {
            if let Ok(c) = std::fs::read_to_string(sf.as_str()) {
                let rel_key = sf.strip_prefix(styles_prefix.as_str()).unwrap_or(sf.as_str());
                if !rel_key.contains('/') {
                    style_map_raw.insert(rel_key.to_string(), c.clone());
                }
                global_css.push_str(c.as_str());
                global_css.push('\n');
            }
        }
    }
    let shared_css = Arc::new(global_css);
    let shared_style_map = Arc::new(style_map_raw);
    let shared_cfg = Arc::new(cfg.clone());

    let use_br = cfg.precompress && compress::has_tool("brotli");
    let use_zst = cfg.precompress && compress::has_tool("zstd");
    let use_gz = cfg.precompress && compress::has_tool("gzip");

    let mut all_findings: Vec<security::AuditFinding> = Vec::new();
    let (assets_copied, total_js_bytes) = match copy_and_audit_public_assets(
        public_dir.as_str(),
        staging_dir.as_str(),
        &cfg,
        use_br,
        use_zst,
        use_gz,
        cache_dir.as_str(),
        &mut all_findings,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(e);
        }
    };

    let mut page_files: Vec<String> = Vec::new();
    if let Err(e) = collect_files_no_symlinks(pages_dir.as_str(), &mut page_files) {
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        return Err(e);
    }

    // Detect route collisions up front
    let mut page_jobs: Vec<(String, String)> = Vec::new();
    let mut seen_routes: HashMap<String, String> = HashMap::new();
    for pf in page_files {
        if !pf.ends_with(".click") {
            continue;
        }
        let route = page_file_to_route(pages_dir.as_str(), pf.as_str(), cfg.trailing_slash.as_str());
        if let Some(prev) = seen_routes.get(&route) {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("route collision for '{}': both {} and {}", route, prev, pf));
        }
        seen_routes.insert(route.clone(), pf.clone());
        page_jobs.push((pf, route));
    }

    // Compile pages in parallel when multiple pages exist
    let mut results: Vec<Result<PageBuildResult, String>> = Vec::new();
    if page_jobs.len() <= 2 {
        for (pf, route) in &page_jobs {
            results.push(compile_single_page(
                project_dir, src_dir.as_str(), staging_dir.as_str(), cache_dir.as_str(),
                &cfg, pf.as_str(), route.as_str(), components.as_ref(), layouts.as_ref(),
                shared_css.as_str(), shared_style_map.as_ref(), use_br, use_zst, use_gz,
            ));
        }
    } else {
        // Bounded worker pool (max 8 concurrent workers) prevents FD exhaustion on large multi-hundred-page sites
        let workers = std::cmp::min(8usize, page_jobs.len());
        let mut buckets: Vec<Vec<(String, String)>> = vec![Vec::new(); workers];
        for (i, job) in page_jobs.into_iter().enumerate() {
            buckets[i % workers].push(job);
        }
        let mut handles = Vec::new();
        for bucket in buckets {
            let p_dir = project_dir.to_string();
            let s_dir = src_dir.clone();
            let st_dir = staging_dir.clone();
            let c_dir = cache_dir.clone();
            let cfg_arc = Arc::clone(&shared_cfg);
            let comp_arc = Arc::clone(&components);
            let lay_arc = Arc::clone(&layouts);
            let css_arc = Arc::clone(&shared_css);
            let smap_arc = Arc::clone(&shared_style_map);
            handles.push(thread::spawn(move || {
                let mut local_res: Vec<Result<PageBuildResult, String>> = Vec::with_capacity(bucket.len());
                for (pf, route) in bucket {
                    local_res.push(compile_single_page(
                        p_dir.as_str(), s_dir.as_str(), st_dir.as_str(), c_dir.as_str(),
                        cfg_arc.as_ref(), pf.as_str(), route.as_str(),
                        comp_arc.as_ref(), lay_arc.as_ref(), css_arc.as_str(),
                        smap_arc.as_ref(), use_br, use_zst, use_gz,
                    ));
                }
                local_res
            }));
        }
        for h in handles {
            match h.join() {
                Ok(mut v) => results.append(&mut v),
                Err(_) => results.push(Err("page compiler worker panicked".to_string())),
            }
        }
    }

    let mut built_pages: Vec<BuiltPage> = Vec::new();
    let mut total_raw_html: usize = 0;
    let mut total_br_html: usize = 0;

    for r in results {
        match r {
            Ok(mut res) => {
                total_raw_html += res.page.raw_bytes;
                total_br_html += res.page.br_bytes;
                all_findings.append(&mut res.findings);
                built_pages.push(res.page);
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(staging_dir.as_str());
                return Err(e);
            }
        }
    }
    built_pages.sort_by(|a, b| a.route.cmp(&b.route));

    // Always emit 404.html so static hosts return HTTP 404 instead of SPA-falling back to index.html
    let not_found_out = format!("{}/404.html", staging_dir);
    if std::fs::metadata(not_found_out.as_str()).is_err() {
        let default_404 = format!(
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>404 Not Found — {}</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#070a0f;color:#f4f7fb;font-family:system-ui,-apple-system,sans-serif}}main{{text-align:center;padding:2rem}}a{{color:#38bdf8}}</style></head><body><main id=\"main-content\"><h1>404 — Page Not Found</h1><p><a href=\"/\">Return home</a></p></main></body></html>",
            security::escape_html(cfg.default_lang.as_str()),
            security::escape_html(cfg.name.as_str())
        );
        std::fs::write(not_found_out.as_str(), default_404.as_bytes()).map_err(|e| format!("write 404.html: {}", e))?;
        if cfg.precompress {
            let _ = compress::precompress_file(not_found_out.as_str(), use_br, use_zst, use_gz, cache_dir.as_str());
        }
    }

    if cfg.generate_sitemap {
        let has_alts = built_pages.iter().any(|p| !p.alternates.is_empty());
        let mut sm = if has_alts {
            String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n")
        } else {
            String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
        };
        for p in &built_pages {
            if p.route == "/404.html" {
                continue;
            }
            let loc = if p.route == "/" { format!("{}/", cfg.site_url) } else { format!("{}{}", cfg.site_url, p.route) };
            if p.alternates.is_empty() && p.lastmod.is_empty() {
                sm.push_str(&format!("  <url><loc>{}</loc></url>\n", security::escape_html(loc.as_str())));
            } else {
                sm.push_str(&format!("  <url>\n    <loc>{}</loc>\n", security::escape_html(loc.as_str())));
                if !p.lastmod.is_empty() {
                    sm.push_str(&format!("    <lastmod>{}</lastmod>\n", security::escape_html(p.lastmod.as_str())));
                }
                for (lang_k, href_v) in &p.alternates {
                    sm.push_str(&format!(
                        "    <xhtml:link rel=\"alternate\" hreflang=\"{}\" href=\"{}\"/>\n",
                        security::escape_html(lang_k.as_str()),
                        security::escape_html(href_v.as_str())
                    ));
                }
                sm.push_str("  </url>\n");
            }
        }
        sm.push_str("</urlset>\n");
        let sm_path = format!("{}/sitemap.xml", staging_dir);
        std::fs::write(sm_path.as_str(), sm.as_bytes()).map_err(|e| format!("write sitemap: {}", e))?;
        if cfg.precompress {
            let _ = compress::precompress_file(sm_path.as_str(), use_br, use_zst, use_gz, cache_dir.as_str());
        }
    }

    let robots_path = format!("{}/robots.txt", staging_dir);
    if cfg.generate_robots && std::fs::metadata(robots_path.as_str()).is_err() {
        let robots = format!("User-agent: *\nAllow: /\nSitemap: {}/sitemap.xml\n", cfg.site_url);
        std::fs::write(robots_path.as_str(), robots.as_bytes()).map_err(|e| format!("write robots.txt: {}", e))?;
    }

    if cfg.generate_cf_headers {
        let cf_headers = security::build_cloudflare_headers(&cfg);
        let h_path = format!("{}/_headers", staging_dir);
        std::fs::write(h_path.as_str(), cf_headers.as_bytes()).map_err(|e| format!("write _headers: {}", e))?;
    }

    let mut routes_json: Vec<serde_json::Value> = Vec::new();
    for p in &built_pages {
        routes_json.push(serde_json::json!({
            "route": p.route,
            "raw_bytes": p.raw_bytes,
            "br_bytes": p.br_bytes,
            "zst_bytes": p.zst_bytes,
            "gz_bytes": p.gz_bytes,
            "css_bytes": p.css_bytes,
            "js_bytes": p.js_bytes,
            "etag": p.etag
        }));
    }
    let duration_ms = t0.elapsed().as_millis() as u64;
    let manifest = serde_json::json!({
        "framework": "click",
        "version": crate::update::VERSION,
        "duration_ms": duration_ms,
        "total_js_bytes": total_js_bytes,
        "pages": routes_json
    });
    let manifest_path = format!("{}/click-manifest.json", staging_dir);
    let _ = std::fs::write(manifest_path.as_str(), serde_json::to_string_pretty(&manifest).unwrap_or("{}".to_string()));

    let error_count = all_findings.iter().filter(|f| f.severity == "error").count();
    if fail_on_audit_error && error_count > 0 {
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        let mut msg = format!("build failed security/a11y audit ({} errors):\n", error_count);
        for f in &all_findings {
            if f.severity == "error" {
                msg.push_str(&format!("  [{}] {}\n", f.rule, f.message));
            }
        }
        return Err(msg);
    }

    if !publish_output {
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        return Ok(BuildReport {
            pages: built_pages,
            assets_copied: assets_copied,
            duration_ms: duration_ms,
            findings: all_findings,
            total_raw_html: total_raw_html,
            total_br_html: total_br_html,
            total_js_bytes: total_js_bytes,
        });
    }
    // Guard: refuse to overwrite an existing non-empty out_dir that was not created by Click
    let had_prev = std::fs::symlink_metadata(out_dir.as_str()).is_ok();
    if had_prev {
        let manifest_marker = format!("{}/click-manifest.json", out_dir);
        let is_empty_dir = std::fs::read_dir(out_dir.as_str()).map(|mut rd| rd.next().is_none()).unwrap_or(false);
        if !is_empty_dir && std::fs::metadata(manifest_marker.as_str()).is_err() {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("refused to overwrite non-empty out_dir '{}' without click-manifest.json", out_dir));
        }
    }
    // Atomic swap: move old dist aside, move staging into dist, delete old dist
    let prev_dir = format!("{}.{}.prev", out_dir, std::process::id());
    let _ = std::fs::remove_dir_all(prev_dir.as_str());
    if had_prev {
        if let Err(e) = std::fs::rename(out_dir.as_str(), prev_dir.as_str()) {
            let _ = std::fs::remove_dir_all(staging_dir.as_str());
            return Err(format!("swap out_dir {}: {}", out_dir, e));
        }
    }
    if let Err(e) = std::fs::rename(staging_dir.as_str(), out_dir.as_str()) {
        if had_prev {
            let _ = std::fs::rename(prev_dir.as_str(), out_dir.as_str());
        }
        let _ = std::fs::remove_dir_all(staging_dir.as_str());
        return Err(format!("publish {}: {}", out_dir, e));
    }
    if had_prev {
        let _ = std::fs::remove_dir_all(prev_dir.as_str());
    }

    for bp in &mut built_pages {
        if let Some(rest) = bp.out_path.strip_prefix(staging_dir.as_str()) {
            bp.out_path = format!("{}{}", out_dir, rest);
        }
    }
    Ok(BuildReport {
        pages: built_pages,
        assets_copied: assets_copied,
        duration_ms: duration_ms,
        findings: all_findings,
        total_raw_html: total_raw_html,
        total_br_html: total_br_html,
        total_js_bytes: total_js_bytes,
    })
}


fn escape_style_close(css: &str) -> String {
    let lower = css.to_ascii_lowercase();
    if !lower.contains("</style") {
        return css.to_string();
    }
    let mut out = String::with_capacity(css.len() + 16);
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("</style") {
        let abs = pos + rel;
        out.push_str(&css[pos..abs]);
        out.push_str("<\\/style");
        pos = abs + 7;
    }
    out.push_str(&css[pos..]);
    out
}
