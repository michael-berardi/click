// `click new <dir>` starter project generator with safe non-destructive creation.

use std::io::Write;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
const O_NOFOLLOW_FLAG: i32 = 0o100000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly", target_os = "linux"))))]
const O_NOFOLLOW_FLAG: i32 = 0;

fn check_no_symlink(path: &str) -> Result<Option<std::fs::Metadata>, String> {
    let norm = path.trim_end_matches('/');
    let check_p = if norm.is_empty() { path } else { norm };
    match std::fs::symlink_metadata(check_p) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!("refused symlink: {}", path)),
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat {}: {}", path, e)),
    }
}

/// Verify `root` and every relative ancestor/leaf in `rel` contain no symlinks or `..` traversal,
/// and that the resolved parent stays strictly inside `root`.
fn ensure_safe_output_path(root: &str, rel: &str) -> Result<String, String> {
    if root.is_empty() || root.contains('\0') || rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(format!("invalid output path: {}/{}", root, rel));
    }
    check_no_symlink(root)?;
    let root_trim = root.trim_end_matches('/');
    let segs: Vec<&str> = rel.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Err(format!("empty relative output path: {}", rel));
    }
    let mut cur = root_trim.to_string();
    for (idx, seg) in segs.iter().enumerate() {
        if *seg == "." || *seg == ".." {
            return Err(format!("path traversal refused: {}", rel));
        }
        cur = format!("{}/{}", cur, seg);
        let is_last = idx + 1 == segs.len();
        if let Some(meta) = check_no_symlink(cur.as_str())? {
            if !is_last && !meta.is_dir() {
                return Err(format!("expected directory, found file: {}", cur));
            }
            if is_last && meta.is_dir() {
                return Err(format!("refused to overwrite directory as file: {}", cur));
            }
        } else if !is_last {
            std::fs::create_dir(cur.as_str()).map_err(|e| format!("mkdir {}: {}", cur, e))?;
            check_no_symlink(cur.as_str())?;
        }
    }
    let canon_root = std::fs::canonicalize(root_trim)
        .map_err(|e| format!("canonicalize {}: {}", root_trim, e))?;
    if let Some((parent, _)) = cur.rsplit_once('/') {
        let canon_parent = std::fs::canonicalize(parent)
            .map_err(|e| format!("canonicalize {}: {}", parent, e))?;
        if canon_parent != canon_root && !canon_parent.starts_with(&canon_root) {
            return Err(format!("refused path escaping target directory '{}': {}", root, rel));
        }
    }
    Ok(cur)
}

fn ensure_safe_subdir(root: &str, rel_dir: &str) -> Result<(), String> {
    if root.is_empty() || root.contains('\0') || rel_dir.contains('\0') || rel_dir.contains('\\') {
        return Err(format!("invalid directory path: {}/{}", root, rel_dir));
    }
    check_no_symlink(root)?;
    let root_trim = root.trim_end_matches('/');
    let mut cur = root_trim.to_string();
    for seg in rel_dir.trim_start_matches('/').split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(format!("path traversal refused: {}", rel_dir));
        }
        cur = format!("{}/{}", cur, seg);
        match check_no_symlink(cur.as_str())? {
            Some(meta) if !meta.is_dir() => return Err(format!("expected directory, found non-directory: {}", cur)),
            Some(_) => {}
            None => {
                std::fs::create_dir(cur.as_str()).map_err(|e| format!("mkdir {}: {}", cur, e))?;
                check_no_symlink(cur.as_str())?;
            }
        }
    }
    let canon_root = std::fs::canonicalize(root_trim)
        .map_err(|e| format!("canonicalize {}: {}", root_trim, e))?;
    let canon_dir = std::fs::canonicalize(cur.as_str())
        .map_err(|e| format!("canonicalize {}: {}", cur, e))?;
    if canon_dir != canon_root && !canon_dir.starts_with(&canon_root) {
        return Err(format!("refused directory escaping target directory '{}': {}", root, rel_dir));
    }
    Ok(())
}

fn write_safe_file(root: &str, rel: &str, content: &str) -> Result<(), String> {
    let dest = ensure_safe_output_path(root, rel)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    let mut f = opts.open(dest.as_str()).map_err(|e| format!("write {}: {}", dest, e))?;
    f.write_all(content.as_bytes()).map_err(|e| format!("write {}: {}", dest, e))?;
    Ok(())
}

pub fn create_project(target_dir: &str) -> Result<(), String> {
    create_project_opts(target_dir, false)
}

pub fn create_project_opts(target_dir: &str, force: bool) -> Result<(), String> {
    if target_dir.trim().is_empty() || target_dir.contains('\0') {
        return Err("refusing empty or invalid target directory".to_string());
    }
    let target_norm = target_dir.trim_end_matches('/');
    let target_check = if target_norm.is_empty() { target_dir } else { target_norm };
    if let Some(meta) = check_no_symlink(target_check)? {
        if !meta.is_dir() {
            return Err(format!("target path '{}' is not a directory", target_dir));
        }
        if !force {
            if let Ok(mut rd) = std::fs::read_dir(target_check) {
                if rd.next().is_some() {
                    return Err(format!(
                        "refusing to overwrite non-empty directory '{}' (pass --force to overwrite)",
                        target_dir
                    ));
                }
            }
        }
    } else {
        std::fs::create_dir_all(target_check).map_err(|e| format!("mkdir {}: {}", target_dir, e))?;
        check_no_symlink(target_check)?;
    }

    for sub in ["src/pages", "src/layouts", "src/components", "src/styles", "public"] {
        ensure_safe_subdir(target_check, sub)?;
    }

    let toml = "[site]
name = \"My Click Site\"
url = \"https://example.com\"
lang = \"en\"

[build]
inline_css = true
minify = true
precompress = true
iw10_budget_bytes = 14600
sitemap = true
robots = true
cf_headers = true

[security]
allow_unsafe_scripts = false
hsts = true
";

    let layout = "---
---
<!doctype html>
<html lang=\"{lang}\">
<head>
  <meta charset=\"utf-8\">
  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
  <title>{title}</title>
  <meta name=\"description\" content=\"{description}\">
  <link rel=\"canonical\" href=\"{canonical}\">
</head>
<body>
  <ClickScrollProgress />
  <a class=\"skip-link\" href=\"#main-content\">Skip to main content</a>
  <header class=\"site-header\">
    <nav class=\"nav\" aria-label=\"Primary\">
      <a class=\"brand\" href=\"/\">{site_name}</a>
      <div class=\"nav-links\">
        <a href=\"/\">Home</a>
        <a href=\"/about/\">About</a>
      </div>
    </nav>
  </header>
  <main id=\"main-content\">
    <slot />
  </main>
  <footer class=\"site-footer\">
    <span>Built with Click (0 B JavaScript)</span>
    <button type=\"button\" popovertarget=\"click-a11y-dialog\" class=\"a11y-btn\">Accessibility Options</button>
    <a href=\"/accessibility/\">Accessibility Statement</a>
  </footer>
  <ClickA11yDialog />
</body>
</html>
<style>
:root{color-scheme:dark;--bg:#07090e;--fg:#f4f7fb;--muted:#9aa5b8;--accent:#60a5fa}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);line-height:1.6}
.skip-link{position:absolute;left:-9999px;top:0;background:#fff;color:#000;padding:.5rem 1rem;z-index:999}
.skip-link:focus{left:1rem;top:1rem}
.site-header{border-bottom:1px solid rgba(255,255,255,.08);padding:1rem 1.5rem}
.nav{max-width:68rem;margin:0 auto;display:flex;justify-content:space-between;align-items:center}
.brand{font-weight:700;color:var(--fg);text-decoration:none}
.nav-links{display:flex;gap:1.5rem}
.nav-links a{color:var(--muted);text-decoration:none;min-height:44px;display:inline-flex;align-items:center}
.nav-links a:hover{color:var(--fg)}
main{max-width:68rem;margin:0 auto;padding:4rem 1.5rem}
.site-footer{max-width:68rem;margin:3rem auto 0;padding:2rem 1.5rem;border-top:1px solid rgba(255,255,255,.08);display:flex;gap:1.5rem;flex-wrap:wrap;align-items:center;font-size:.875rem;color:var(--muted)}
.site-footer a,.a11y-btn{color:var(--muted);background:none;border:none;padding:.65rem .25rem;min-height:44px;display:inline-flex;align-items:center;font:inherit;cursor:pointer;text-decoration:underline}
a:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
</style>
";

    let index_page = "---
layout = \"BaseLayout\"
title = \"Welcome to Click\"
description = \"A zero-JavaScript web site compiled by Click in Clack.\"
---
<section class=\"hero\">
  <h1>Zero JavaScript. Sub-millisecond web.</h1>
  <p>Compiled in Clack to precompressed Brotli-11 wire responses with <code>script-src 'none'</code> security by default.</p>
</section>
<style>
.hero h1{font-size:clamp(2.2rem,5vw,3.6rem);letter-spacing:-.03em;margin:0 0 1rem}
.hero p{color:var(--muted);max-width:40rem;font-size:1.125rem}
</style>
";

    let about_page = "---
layout = \"BaseLayout\"
title = \"About | My Click Site\"
description = \"About this zero-JavaScript Click site.\"
---
<h1>About</h1>
<p>This page ships 0 bytes of JavaScript and fits inside a single TCP round-trip.</p>
";

    let a11y_page = "---
layout = \"BaseLayout\"
title = \"Accessibility Statement | My Click Site\"
description = \"WCAG 2.1 AA accessibility commitment.\"
---
<h1>Accessibility Statement</h1>
<p>This site conforms to WCAG 2.1 Level AA and provides built-in, zero-JavaScript Accessibility Options from the footer.</p>
";

    write_safe_file(target_check, "click.toml", toml)?;
    write_safe_file(target_check, "src/layouts/BaseLayout.click", layout)?;
    write_safe_file(target_check, "src/pages/index.click", index_page)?;
    write_safe_file(target_check, "src/pages/about.click", about_page)?;
    write_safe_file(target_check, "src/pages/accessibility.click", a11y_page)?;
    Ok(())
}


#[test]
fn test_rt11_scaffold_refuses_symlinks() {
    let base = format!("{}/click-rt11-scaf-{}", std::env::temp_dir().to_string_lossy().replace('\\', "/").trim_end_matches('/'), std::process::id());
    let _ = std::fs::remove_dir_all(base.as_str());
    let victim = format!("{}/victim.txt", base);
    let target = format!("{}/proj", base);
    std::fs::create_dir_all(target.as_str()).unwrap();
    std::fs::write(victim.as_str(), "UNTOUCHED").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(victim.as_str(), format!("{}/click.toml", target)).unwrap();
        let res = create_project_opts(target.as_str(), true);
        assert!(res.is_err(), "scaffold --force must refuse symlinked click.toml");
        assert_eq!(std::fs::read_to_string(victim.as_str()).unwrap(), "UNTOUCHED");

        let link_dir = format!("{}/link-proj", base);
        let empty_real = format!("{}/empty-real", base);
        std::fs::create_dir_all(empty_real.as_str()).unwrap();
        std::os::unix::fs::symlink(empty_real.as_str(), link_dir.as_str()).unwrap();
        assert!(create_project(link_dir.as_str()).is_err(), "scaffold must refuse symlinked target_dir");
    }
    let _ = std::fs::remove_dir_all(base.as_str());
}
