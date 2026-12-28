// `click new <dir>` starter project generator with safe non-destructive creation.

pub fn create_project(target_dir: &str) -> Result<(), String> {
    create_project_opts(target_dir, false)
}

pub fn create_project_opts(target_dir: &str, force: bool) -> Result<(), String> {
    if !force {
        if let Ok(rd) = std::fs::read_dir(target_dir) {
            if !rd.is_empty() {
                return Err(format!(
                    "refusing to overwrite non-empty directory '{}' (pass --force to overwrite)",
                    target_dir
                ));
            }
        }
    }
    let dirs = [
        format!("{}/src/pages", target_dir),
        format!("{}/src/layouts", target_dir),
        format!("{}/src/components", target_dir),
        format!("{}/src/styles", target_dir),
        format!("{}/public", target_dir),
    ];
    for d in &dirs {
        std::fs::create_dir_all(d.as_str()).map_err(|e| format!("mkdir {}: {}", d, e))?;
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

    std::fs::write(format!("{}/click.toml", target_dir).as_str(), toml).map_err(|e| format!("write toml: {}", e))?;
    std::fs::write(format!("{}/src/layouts/BaseLayout.click", target_dir).as_str(), layout).map_err(|e| format!("write layout: {}", e))?;
    std::fs::write(format!("{}/src/pages/index.click", target_dir).as_str(), index_page).map_err(|e| format!("write index: {}", e))?;
    std::fs::write(format!("{}/src/pages/about.click", target_dir).as_str(), about_page).map_err(|e| format!("write about: {}", e))?;
    std::fs::write(format!("{}/src/pages/accessibility.click", target_dir).as_str(), a11y_page).map_err(|e| format!("write a11y: {}", e))?;
    Ok(())
}
