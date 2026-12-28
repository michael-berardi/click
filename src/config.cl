// Project configuration parser for click.toml with strict safety validation.

use std::collections::HashMap;

#[derive(Clone)]
pub struct SiteConfig {
    pub name: String,
    pub site_url: String,
    pub src_dir: String,
    pub public_dir: String,
    pub out_dir: String,
    pub default_lang: String,
    pub trailing_slash: String,
    pub allow_unsafe_scripts: bool,
    pub inline_css: bool,
    pub purge_css: bool,
    pub preload_fonts: bool,
    pub minify: bool,
    pub precompress: bool,
    pub iw10_budget_bytes: usize,
    pub csp_extra_img: String,
    pub csp_extra_font: String,
    pub csp_extra_style: String,
    pub csp_extra_connect: String,
    pub csp_extra_media: String,
    pub csp_extra_form_action: String,
    pub forms: HashMap<String, String>,
    pub hsts: bool,
    pub hsts_preload: bool,
    pub generate_sitemap: bool,
    pub generate_robots: bool,
    pub generate_cf_headers: bool,
}

impl SiteConfig {
    pub fn defaults() -> SiteConfig {
        SiteConfig {
            name: "click-site".to_string(),
            site_url: "http://127.0.0.1:4321".to_string(),
            src_dir: "src".to_string(),
            public_dir: "public".to_string(),
            out_dir: "dist".to_string(),
            default_lang: "en".to_string(),
            trailing_slash: "always".to_string(),
            allow_unsafe_scripts: false,
            inline_css: true,
            purge_css: true,
            preload_fonts: true,
            minify: true,
            precompress: true,
            iw10_budget_bytes: 14600,
            csp_extra_img: String::new(),
            csp_extra_font: String::new(),
            csp_extra_style: String::new(),
            csp_extra_connect: String::new(),
            csp_extra_media: String::new(),
            csp_extra_form_action: String::new(),
            forms: HashMap::new(),
            hsts: true,
            hsts_preload: false,
            generate_sitemap: true,
            generate_robots: true,
            generate_cf_headers: true,
        }
    }
}

fn unquote(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn strip_inline_comment(s: &str) -> String {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut out = String::new();
    for ch in s.chars() {
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            out.push(ch);
        } else if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            out.push(ch);
        } else if ch == '#' && !in_dq && !in_sq {
            break;
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

pub fn validate_csp_token(label: &str, val: &str) -> Result<(), String> {
    if val.contains(';') || val.contains('\r') || val.contains('\n') || val.contains('\0') {
        return Err(format!("click.toml: {} must not contain ';', CR, LF, or NUL", label));
    }
    Ok(())
}

pub fn validate_rel_dir(label: &str, dir: &str) -> Result<(), String> {
    let d = dir.trim();
    if d.is_empty() || d == "." || d == ".." || d.starts_with('/') || d.contains('\\') || d.contains('\0') {
        return Err(format!("click.toml: {} '{}' must be a safe relative subdirectory", label, dir));
    }
    for seg in d.split('/') {
        if seg == "." || seg == ".." || seg.is_empty() {
            return Err(format!("click.toml: {} '{}' contains unsafe path segment", label, dir));
        }
    }
    Ok(())
}

pub fn load_config_checked(project_dir: &str) -> Result<SiteConfig, String> {
    let mut cfg = SiteConfig::defaults();
    let path = format!("{}/click.toml", project_dir);
    let text = match std::fs::read_to_string(path.as_str()) {
        Ok(t) => t,
        Err(_) => return Ok(cfg),
    };
    let mut section = String::new();
    for (ln, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("click.toml:{}: invalid syntax '{}'", ln + 1, line));
        };
        let key = k.trim();
        let val_str = strip_inline_comment(v);
        let val = unquote(val_str.as_str());
        let full_key = if section.is_empty() {
            key.to_string()
        } else {
            format!("{}.{}", section, key)
        };
        let parse_bool = |s: &str| -> Result<bool, String> {
            if s == "true" { Ok(true) }
            else if s == "false" { Ok(false) }
            else { Err(format!("click.toml:{}: '{}' expects true or false, got '{}'", ln + 1, full_key, s)) }
        };
        match full_key.as_str() {
            "site.name" | "name" => cfg.name = val,
            "site.url" | "site_url" | "url" => cfg.site_url = val.trim_end_matches('/').to_string(),
            "site.lang" | "default_lang" => cfg.default_lang = val,
            "build.src_dir" | "src_dir" => cfg.src_dir = val,
            "build.public_dir" | "public_dir" => cfg.public_dir = val,
            "build.out_dir" | "out_dir" => cfg.out_dir = val,
            "build.inline_css" | "inline_css" => cfg.inline_css = parse_bool(val.as_str())?,
            "build.purge_css" | "purge_css" => cfg.purge_css = parse_bool(val.as_str())?,
            "build.preload_fonts" | "preload_fonts" => cfg.preload_fonts = parse_bool(val.as_str())?,
            "build.minify" | "minify" => cfg.minify = parse_bool(val.as_str())?,
            "build.precompress" | "precompress" => cfg.precompress = parse_bool(val.as_str())?,
            "build.iw10_budget_bytes" => {
                cfg.iw10_budget_bytes = val.parse::<usize>()
                    .map_err(|_| format!("click.toml:{}: invalid integer for iw10_budget_bytes", ln + 1))?;
            }
            "build.sitemap" => cfg.generate_sitemap = parse_bool(val.as_str())?,
            "build.robots" => cfg.generate_robots = parse_bool(val.as_str())?,
            "build.cf_headers" => cfg.generate_cf_headers = parse_bool(val.as_str())?,
            "build.trailing_slash" | "trailing_slash" => {
                if val != "always" && val != "never" {
                    return Err(format!("click.toml:{}: trailing_slash must be 'always' or 'never'", ln + 1));
                }
                cfg.trailing_slash = val;
            }
            "security.zero_js" => cfg.allow_unsafe_scripts = !parse_bool(val.as_str())?,
            "security.allow_unsafe_scripts" => cfg.allow_unsafe_scripts = parse_bool(val.as_str())?,
            "security.hsts" => cfg.hsts = parse_bool(val.as_str())?,
            "security.hsts_preload" => cfg.hsts_preload = parse_bool(val.as_str())?,
            "security.csp_extra_img" => { validate_csp_token("csp_extra_img", val.as_str())?; cfg.csp_extra_img = val; }
            "security.csp_extra_font" => { validate_csp_token("csp_extra_font", val.as_str())?; cfg.csp_extra_font = val; }
            "security.csp_extra_style" => { validate_csp_token("csp_extra_style", val.as_str())?; cfg.csp_extra_style = val; }
            "security.csp_extra_connect" => { validate_csp_token("csp_extra_connect", val.as_str())?; cfg.csp_extra_connect = val; }
            "security.csp_extra_media" => { validate_csp_token("csp_extra_media", val.as_str())?; cfg.csp_extra_media = val; }
            "security.csp_extra_form_action" => { validate_csp_token("csp_extra_form_action", val.as_str())?; cfg.csp_extra_form_action = val; }
            _ if section == "forms" => {
                let vlow = val.trim().to_ascii_lowercase();
                if vlow.starts_with("javascript:") || vlow.starts_with("data:") || vlow.starts_with("vbscript:") || val.contains('\r') || val.contains('\n') || val.contains('"') || val.contains('\'') || val.contains('<') {
                    return Err(format!("click.toml:{}: unsafe form action '{}'", ln + 1, val));
                }
                let clean_k = unquote(key);
                cfg.forms.insert(clean_k, val);
            }
            _ => return Err(format!("click.toml:{}: unknown config key '{}'", ln + 1, full_key)),
        }
    }
    validate_rel_dir("build.src_dir", cfg.src_dir.as_str())?;
    validate_rel_dir("build.public_dir", cfg.public_dir.as_str())?;
    validate_rel_dir("build.out_dir", cfg.out_dir.as_str())?;
    let overlaps = |a: &str, b: &str| -> bool {
        let al = a.trim_matches('/').to_ascii_lowercase();
        let bl = b.trim_matches('/').to_ascii_lowercase();
        al == bl || al.starts_with(&format!("{}/", bl)) || bl.starts_with(&format!("{}/", al))
    };
    if overlaps(cfg.out_dir.as_str(), cfg.src_dir.as_str()) || overlaps(cfg.out_dir.as_str(), cfg.public_dir.as_str()) {
        return Err("click.toml: build.out_dir must not overlap or nest with src_dir or public_dir".to_string());
    }
    Ok(cfg)
}

pub fn load_config(project_dir: &str) -> SiteConfig {
    load_config_checked(project_dir).unwrap_or_else(|_| SiteConfig::defaults())
}
