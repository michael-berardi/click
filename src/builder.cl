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

fn page_file_to_route(pages_dir: &str, file_path: &str) -> String {
    let rel = file_path.strip_prefix(pages_dir).unwrap_or(file_path)
        .trim_start_matches('/');
    let no_ext = rel.strip_suffix(".click").unwrap_or(rel);
    if no_ext == "index" {
        "/".to_string()
    } else if let Some(prefix) = no_ext.strip_suffix("/index") {
        format!("/{}/", prefix)
    } else if no_ext == "404" {
        "/404.html".to_string()
    } else {
        format!("/{}/", no_ext)
    }
}

fn route_to_out_file(out_dir: &str, route: &str) -> String {
    if route == "/" {
        format!("{}/index.html", out_dir)
    } else if route == "/404.html" {
        format!("{}/404.html", out_dir)
    } else {
        let clean = route.trim_matches('/');
        format!("{}/{}/index.html", out_dir, clean)
    }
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

    let combined_css_raw = ctx.collected_styles.join("\n");
    let combined_css_purged = if cfg.purge_css {
        css_purge::purge_css(combined_css_raw.as_str(), final_html.as_str())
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

    let out_path = route_to_out_file(staging_dir, route);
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
        let route = page_file_to_route(pages_dir.as_str(), pf.as_str());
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

    if cfg.generate_sitemap {
        let mut sm = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
        for p in &built_pages {
            if p.route == "/404.html" {
                continue;
            }
            sm.push_str(&format!("  <url><loc>{}{}</loc></url>\n", cfg.site_url, p.route));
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
