// Generic rendered-DOM & interactive state capture engine for `click port`.
// Uses an installed headless browser CLI (`clackium`) to snapshot post-hydration DOM,
// measure exact marquee geometry & velocity, capture live tab/accordion/preset states,
// scrolled header deltas, mobile navigation portals, and decorative <canvas> stages.
// Strictly provider-neutral and site-agnostic; all captured markup is subsequently
// sanitized and security-audited by Click's zero-JS pipeline.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct CapturedTabState {
    pub label: String,
    pub panel_html: String,
    pub figure_html: String,
    pub figure_class: String,
    pub transition: String,
}

#[derive(Clone, Default)]
pub struct CapturedAccordion {
    pub controls_id: String,
    pub panel_html: String,
}

#[derive(Clone, Default)]
pub struct CapturedPreset {
    pub label: String,
    pub output_html: String,
}

#[derive(Clone, Default)]
pub struct RenderedCapture {
    pub ok: bool,
    pub html_class: String,
    pub html_theme: String,
    pub body_html: String,
    pub mq_stride_desktop: f64,
    pub mq_stride_mobile: f64,
    pub mq_speed_px_s: f64,
    pub mq_pause_label: String,
    pub tab_states: Vec<CapturedTabState>,
    pub tab_active_color: String,
    pub tab_active_bg: String,
    pub tab_active_underline: String,
    pub mobile_drawer_html: String,
    pub mobile_drawer_id: String,
    pub mobile_toggle_label: String,
    pub mobile_close_label: String,
    pub scrolled_nav_selector: String,
    pub scrolled_nav_added: Vec<String>,
    pub scrolled_nav_bg: String,
    pub scrolled_nav_backdrop: String,
    pub scrolled_cta_selector: String,
    pub scrolled_cta_bg: String,
    pub scrolled_cta_border: String,
    pub scrolled_cta_shadow: String,
    pub scrolled_cta_color: String,
    pub accordions: Vec<CapturedAccordion>,
    pub scroll_to_buttons: Vec<(String, String)>,
    pub preset_states: Vec<CapturedPreset>,
    pub preset_output_selector: String,
    pub turnstile_min_h: usize,
    pub has_canvas_stage: bool,
    pub canvas_stage_class: String,
    pub copy_buttons: usize,
    pub controlled_inputs: usize,
}

pub fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() { return s.len(); }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() { return s.len(); }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Largest stdout a helper process may return before its result is refused.
const MAX_STDOUT_BYTES: usize = 64 * 1024 * 1024;
/// Largest stderr kept from a helper process; the rest is read and dropped.
const MAX_STDERR_BYTES: usize = 1024 * 1024;

/// Private temporary folder, unique per process and call, removed when it goes out of scope.
pub struct ScratchDir {
    pub path: String,
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path.as_str());
    }
}

fn random_hex_16(attempt: u32) -> String {
    let mut raw = [0u8; 16];
    let mut got_os = false;
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if std::io::Read::read_exact(&mut f, &mut raw).is_ok() {
                got_os = true;
            }
        }
    }
    if !got_os {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seed = format!("{}:{}:{}", std::process::id(), nanos, attempt);
        let h = std::crypto::sha256::str(seed.as_str());
        return h.chars().take(16).collect();
    }
    let mut out = String::with_capacity(32);
    for b in raw.iter().take(8) {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn create_dir_private_atomic(path: &str) -> bool {
    let mut db = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        db.mode(0o700);
    }
    db.create(path).is_ok()
}

/// Strip Windows verbatim extended-length prefixes (`\\?\` / `//?/`) after `canonicalize()`
/// so paths work cleanly in `create_dir`, `file:` URIs, and `node` arguments on Windows.
pub fn strip_windows_verbatim_prefix(path: &str) -> String {
    let norm = path.replace('\\', "/");
    if let Some(rest) = norm.strip_prefix("//?/UNC/").or_else(|| norm.strip_prefix("//?/unc/")) {
        return format!("//{}", rest);
    }
    if let Some(rest) = norm.strip_prefix("//?/") {
        return rest.to_string();
    }
    norm
}

fn ensure_private_base_dir(dir: &str) -> Option<String> {
    let norm = strip_windows_verbatim_prefix(dir);
    let trimmed = norm.trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    // Create missing ancestors one by one, refusing symlinks at the final private directory
    if let Ok(meta) = std::fs::symlink_metadata(trimmed) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    } else {
        if let Some((parent, _)) = trimmed.rsplit_once('/') {
            if !parent.is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if !create_dir_private_atomic(trimmed) {
            if let Ok(meta) = std::fs::symlink_metadata(trimmed) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return None;
                }
            } else {
                return None;
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(trimmed, std::fs::Permissions::from_mode(0o700));
    }
    let canon = strip_windows_verbatim_prefix(std::fs::canonicalize(trimmed).ok()?.to_string_lossy().as_ref());
    let canon = canon.trim_end_matches('/').to_string();
    if canon.is_empty() || canon.starts_with('-') {
        return None;
    }
    #[cfg(unix)]
    if canon.contains(':') {
        return None;
    }
    Some(canon)
}

/// Create a private `0700` temporary folder under user cache (never directly under `/tmp` where
/// `/tmp/node_modules` walk-up or sibling snooping could occur). An existing path (or symlink) is never reused (RT-04, RT-14).
pub fn create_scratch_dir(prefix: &str) -> Option<ScratchDir> {
    let safe_prefix: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let safe_prefix = if safe_prefix.is_empty() { "click-tmp".to_string() } else { safe_prefix };

    let mut base_candidates: Vec<String> = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let t = strip_windows_verbatim_prefix(xdg.trim());
        let t = t.trim_end_matches('/');
        if !t.is_empty() {
            base_candidates.push(format!("{}/click/scratch", t));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let t = strip_windows_verbatim_prefix(home.trim());
        let t = t.trim_end_matches('/');
        if !t.is_empty() {
            base_candidates.push(format!("{}/.cache/click/scratch", t));
        }
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let t = strip_windows_verbatim_prefix(local_app.trim());
        let t = t.trim_end_matches('/');
        if !t.is_empty() {
            base_candidates.push(format!("{}/click/scratch", t));
        }
    }
    if let Ok(canon_tmp) = std::fs::canonicalize(std::env::temp_dir()) {
        let tmp_str = strip_windows_verbatim_prefix(canon_tmp.to_string_lossy().as_ref());
        let tmp_trim = tmp_str.trim_end_matches('/');
        if !tmp_trim.is_empty() && !tmp_trim.starts_with('-') {
            base_candidates.push(format!("{}/click-private-{}", tmp_trim, std::process::id()));
        }
    }

    for base in base_candidates {
        let Some(root) = ensure_private_base_dir(base.as_str()) else { continue; };
        for attempt in 0..16u32 {
            let rnd = random_hex_16(attempt);
            let path = format!("{}/{}-{}-{}", root, safe_prefix, std::process::id(), rnd);
            if create_dir_private_atomic(path.as_str()) {
                return Some(ScratchDir { path });
            }
        }
    }
    None
}

/// Run a child command with a hard wall-clock timeout, bounded output, and deadlock-free draining.
pub fn run_cmd_timeout(cmd: Command, timeout_secs: u64) -> Option<std::process::Output> {
    run_cmd_bounded(cmd, timeout_secs, MAX_STDOUT_BYTES)
}

/// Like `run_cmd_timeout`, but refuses the result once stdout passes `max_stdout` bytes.
pub fn run_cmd_bounded(mut cmd: Command, timeout_secs: u64, max_stdout: usize) -> Option<std::process::Output> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_h = std::thread::spawn(move || {
        let mut buf: Vec<u8> = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let mut chunk = vec![0u8; 65536];
            loop {
                match std::io::Read::read(r, &mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        // Returning closes the pipe, so a runaway child stops instead of filling memory.
                        if buf.len() + n > max_stdout { return (buf, true); }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    Err(_) => break,
                }
            }
        }
        (buf, false)
    });
    let err_h = std::thread::spawn(move || {
        let mut buf: Vec<u8> = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let mut chunk = vec![0u8; 16384];
            loop {
                match std::io::Read::read(r, &mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let room = MAX_STDERR_BYTES.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    Err(_) => break,
                }
            }
        }
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let (stdout, too_large) = match out_h.join() {
        Ok(v) => v,
        Err(_) => (Vec::new(), true),
    };
    let stderr = err_h.join().unwrap_or_default();
    if too_large {
        return None;
    }
    status.map(|st| std::process::Output { status: st, stdout, stderr })
}

pub fn has_clackium() -> bool {
    let mut cmd = Command::new("clackium");
    cmd.arg("--version");
    run_cmd_timeout(cmd, 5).map(|o| o.status.success()).unwrap_or(false)
}

/// True when `node` and a vetted Playwright installation are available for DNS-pinned remote rendering.
pub fn has_playwright() -> bool {
    let dirs = crate::port_shader::node_module_dirs();
    let has_pw_pkg = dirs.iter().any(|d| {
        std::path::Path::new(&format!("{}/playwright/package.json", d)).is_file()
            || std::path::Path::new(&format!("{}/playwright-core/package.json", d)).is_file()
    });
    if !has_pw_pkg {
        return false;
    }
    let mut cmd = Command::new("node");
    cmd.arg("--version");
    run_cmd_timeout(cmd, 5).map(|o| o.status.success()).unwrap_or(false)
}

/// True when a safe renderer is available for `origin`:
/// - Remote (non-loopback) origins strictly require DNS-pinned/route-filtered Playwright (never unpinned `clackium eval`).
/// - Local loopback origins may use Playwright or `clackium`.
pub fn has_renderer_for_origin(origin: &str) -> bool {
    let clean_origin = crate::port::origin_of(origin);
    if clean_origin.is_empty() {
        return false;
    }
    let probe_url = format!("{}/", clean_origin);
    let Ok((_, _, pinned_ip)) = crate::port::check_url_for_browser(probe_url.as_str(), clean_origin.as_str()) else {
        return false;
    };
    if pinned_ip.is_loopback() {
        has_playwright() || has_clackium()
    } else {
        has_playwright()
    }
}

/// Extract marquee speed (px/s) from any referenced same-origin marquee script (DNS-pinned, no proxy, bounded, max 3 fetches) (RT-01, RT-14).
pub fn measure_marquee_speed_from_js(origin: &str, raw_html: &str) -> f64 {
    let clean_origin = crate::port::origin_of(origin);
    if clean_origin.is_empty() {
        return 0.0;
    }
    let Ok((lookup_host, port, pinned_ip)) = crate::port::check_url_for_browser(
        format!("{}/", clean_origin).as_str(),
        clean_origin.as_str(),
    ) else {
        return 0.0;
    };
    let pin_opt = crate::port::curl_resolve_arg(lookup_host.as_str(), port, pinned_ip);

    let low = raw_html.to_ascii_lowercase();
    let mut pos = 0usize;
    let mut tried: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut fetches = 0usize;
    while let Some(rel) = low[pos..].find("marquee") {
        if fetches >= 3 {
            break;
        }
        let abs = pos + rel;
        let lo = floor_char_boundary(raw_html, abs.saturating_sub(120));
        let hi = ceil_char_boundary(raw_html, (abs + 120).min(raw_html.len()));
        let slice = &raw_html[lo..hi];
        if let Some(js_pos) = slice.find(".js") {
            let before = &slice[..js_pos + 3];
            if let Some(slash) = before.rfind(|c: char| c == '"' || c == '\'' || c == '(') {
                let candidate = &before[slash + 1..];
                if candidate.starts_with('/')
                    && !candidate.starts_with("//")
                    && !candidate.contains("..")
                    && !candidate.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20 || c as u32 == 0x7f)
                    && tried.insert(candidate.to_string())
                {
                    fetches += 1;
                    let url = format!("{}{}", clean_origin, candidate);
                    let mut cmd = Command::new("curl");
                    cmd.args([
                        "-q", "--globoff", "-fsS",
                        "--noproxy", "*",
                        "--max-redirs", "0",
                        "--max-filesize", "2097152",
                        "--max-time", "5",
                        "--proto", "=http,https",
                    ]);
                    if let Some(ref pin) = pin_opt {
                        cmd.args(["--resolve", pin.as_str()]);
                    }
                    cmd.args(["--", url.as_str()]);
                    if let Some(out) = run_cmd_bounded(cmd, 8, 2_097_152) {
                        if out.status.success() {
                            let js = String::from_utf8_lossy(&out.stdout);
                            if let Some(sp) = parse_marquee_cruise_speed(js.as_ref()) {
                                return sp;
                            }
                        }
                    }
                }
            }
        }
        pos = ceil_char_boundary(&low, abs + 7);
    }
    0.0
}

fn parse_marquee_cruise_speed(js: &str) -> Option<f64> {
    for key in ["CRUISE_PX_S=", "CRUISE_PX_S = ", "SPEED_PX_S=", "SPEED_PX_S = "] {
        if let Some(p) = js.find(key) {
            let rest = &js[p + key.len()..];
            let num: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
            if let Ok(v) = num.parse::<f64>() {
                if v >= 4.0 && v <= 400.0 {
                    return Some(v);
                }
            }
        }
    }
    if let Some(p) = js.find("+Math.min(") {
        let before = &js[..p];
        let mut digits = String::new();
        for ch in before.chars().rev() {
            if ch.is_ascii_digit() || ch == '.' {
                digits.push(ch);
            } else {
                break;
            }
        }
        let rev: String = digits.chars().rev().collect();
        if let Ok(v) = rev.parse::<f64>() {
            if v >= 4.0 && v <= 400.0 {
                return Some(v);
            }
        }
    }
    None
}

/// Build a realm-hardened probe script that captures untouched intrinsics from a clean same-origin
/// iframe, verifies the post-navigation `location.origin` matches `expected_origin` (blocking redirects to
/// private/metadata/off-origin hosts or non-http(s) schemes), and serializes with clean `JSON.stringify` (RT-02).
fn wrap_probe_with_realm_guard(expected_origin: &str, body_js: &str) -> String {
    let origin_lit = serde_json::to_string(&expected_origin.to_ascii_lowercase()).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(async () => {{
  const __expectedOrigin = {origin};
  let __cleanStringify = JSON.stringify;
  let __cleanURL = URL;
  try {{
    const __ifr = document.createElement("iframe");
    __ifr.setAttribute("aria-hidden", "true");
    __ifr.style.cssText = "display:none!important;width:0;height:0;border:0";
    (document.documentElement || document.body).appendChild(__ifr);
    try {{
      if (__ifr.contentWindow && __ifr.contentWindow.JSON && __ifr.contentWindow.JSON.stringify) {{
        __cleanStringify = __ifr.contentWindow.JSON.stringify;
      }}
      if (__ifr.contentWindow && __ifr.contentWindow.URL) {{
        __cleanURL = __ifr.contentWindow.URL;
      }}
    }} finally {{
      __ifr.remove();
    }}
  }} catch (_) {{}}
  let __finalOrigin = "";
  try {{
    const __u = new __cleanURL(String(window.location.href || ""));
    if (__u.protocol !== "http:" && __u.protocol !== "https:") return "";
    __finalOrigin = String(__u.origin || "").toLowerCase();
  }} catch (_) {{
    return "";
  }}
  if (!__finalOrigin || (__expectedOrigin && __finalOrigin !== __expectedOrigin)) {{
    return "";
  }}
  const __res = await ({body});
  if (!__res || typeof __res !== "object") return "";
  __res.final_origin = __finalOrigin;
  return __cleanStringify(__res);
}})()"#,
        origin = origin_lit,
        body = body_js
    )
}

fn js_lit(s: &str) -> String {
    serde_json::to_string(&s.to_string()).unwrap_or_else(|_| "\"\"".to_string())
}

/// Build a sandboxed Playwright probe script with DNS pinning (`--host-resolver-rules`),
/// off-origin request & redirect blocking (`ctx.route`), and pre-script realm protection (`ctx.addInitScript`).
fn build_playwright_probe_script(
    url: &str,
    expected_origin: &str,
    resolver_rules: &str,
    module_dirs: &[String],
    safe_chrome_bin: &str,
    mobile: bool,
    body_js: &str,
) -> String {
    let mod_json = serde_json::to_string(module_dirs).unwrap_or_else(|_| "[]".to_string());
    let allowed_lit = js_lit(expected_origin.to_ascii_lowercase().as_str());
    let ctx_opts = if mobile {
        "{viewport:{width:390,height:844},deviceScaleFactor:2,isMobile:true,hasTouch:true}"
    } else {
        "{viewport:{width:1440,height:900},deviceScaleFactor:1}"
    };
    format!(
        "const fs=require('fs'),os=require('os'),path=require('path');\n\
const targetUrl = {target_url};\n\
const allowedOrigin = {allowed_origin};\n\
const resolverRules = {resolver_rules};\n\
const moduleDirs = {module_dirs};\n\
const safeChromeBin = {safe_chrome};\n\
const tmpReal = (() => {{ try {{ return fs.realpathSync(os.tmpdir()); }} catch {{ return os.tmpdir(); }} }})();\n\
const inSharedTmp = (p) => {{\n\
  const r = (() => {{ try {{ return fs.realpathSync(p); }} catch {{ return path.resolve(p); }} }})();\n\
  return r === '/tmp' || r.startsWith('/tmp/') || r === '/private/tmp' || r.startsWith('/private/tmp/') || r === '/var/tmp' || r.startsWith('/var/tmp/') || r === tmpReal || r.startsWith(tmpReal + path.sep);\n\
}};\n\
let pw;\n\
for (const d of moduleDirs) {{\n\
  if (!d || !path.isAbsolute(d) || inSharedTmp(d)) continue;\n\
  for (const n of ['playwright', 'playwright-core']) {{\n\
    const cand = path.join(d, n);\n\
    try {{\n\
      const resolved = require.resolve(cand);\n\
      if (inSharedTmp(resolved)) continue;\n\
      pw = require(resolved);\n\
      break;\n\
    }} catch {{}}\n\
  }}\n\
  if (pw) break;\n\
}}\n\
if (!pw) process.exit(2);\n\
(async () => {{\n\
  const launchOpts = {{headless:true,chromiumSandbox:true,args:['--proxy-server=direct://','--host-resolver-rules=' + resolverRules]}};\n\
  if (safeChromeBin && fs.existsSync(safeChromeBin)) launchOpts.executablePath = safeChromeBin;\n\
  const b = await pw.chromium.launch(launchOpts);\n\
  try {{\n\
    const ctx = await b.newContext({ctx_opts});\n\
    await ctx.route('**/*', async (route) => {{\n\
      const req = route.request();\n\
      let u;\n\
      try {{ u = new URL(req.url()); }} catch {{ return route.abort('blockedbyclient'); }}\n\
      const isNav = req.isNavigationRequest();\n\
      if (!isNav && (u.protocol === 'blob:' || (u.protocol === 'data:' && /^data:(image\\/(png|jpeg|webp|avif|gif)|font\\/)/i.test(req.url())))) {{\n\
        return route.continue();\n\
      }}\n\
      if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password || u.origin.toLowerCase() !== allowedOrigin) {{\n\
        return route.abort('blockedbyclient');\n\
      }}\n\
      return route.continue();\n\
    }});\n\
    await ctx.addInitScript(() => {{\n\
      try {{\n\
        const guard = Object.freeze({{\n\
          stringify: JSON.stringify,\n\
          URL: URL,\n\
          hrefDesc: Object.getOwnPropertyDescriptor(Location.prototype, 'href'),\n\
          originDesc: Object.getOwnPropertyDescriptor(Location.prototype, 'origin'),\n\
        }});\n\
        Object.defineProperty(globalThis, '__clickRealmGuard', {{\n\
          value: guard,\n\
          writable: false,\n\
          configurable: false,\n\
          enumerable: false,\n\
        }});\n\
      }} catch (_) {{}}\n\
    }});\n\
    const page = await ctx.newPage();\n\
    try {{\n\
      await page.goto(targetUrl, {{waitUntil:'networkidle',timeout:22000}});\n\
    }} catch (_) {{\n\
      await page.goto(targetUrl, {{waitUntil:'load',timeout:15000}});\n\
    }}\n\
    let finalOrigin = '';\n\
    try {{\n\
      const finalU = new URL(page.url());\n\
      if ((finalU.protocol !== 'http:' && finalU.protocol !== 'https:') || finalU.origin.toLowerCase() !== allowedOrigin) {{\n\
        process.exitCode = 4;\n\
        return;\n\
      }}\n\
      finalOrigin = finalU.origin.toLowerCase();\n\
    }} catch {{\n\
      process.exitCode = 4;\n\
      return;\n\
    }}\n\
    const res = await page.evaluate(async (expectedOrigin) => {{\n\
      const g = globalThis.__clickRealmGuard;\n\
      if (g && g.hrefDesc && g.hrefDesc.get && g.URL) {{\n\
        try {{\n\
          const u = new g.URL(String(g.hrefDesc.get.call(window.location) || ''));\n\
          if ((u.protocol !== 'http:' && u.protocol !== 'https:') || String(u.origin || '').toLowerCase() !== expectedOrigin) {{\n\
            return null;\n\
          }}\n\
        }} catch (_) {{ return null; }}\n\
      }}\n\
      return await ({body_js});\n\
    }}, allowedOrigin);\n\
    if (!res || typeof res !== 'object') {{\n\
      process.exitCode = 3;\n\
      return;\n\
    }}\n\
    res.final_origin = finalOrigin;\n\
    process.stdout.write(JSON.stringify(res));\n\
  }} finally {{\n\
    await b.close();\n\
  }}\n\
}})().catch((e) => {{ console.error(e); process.exit(1); }});\n",
        target_url = js_lit(url),
        allowed_origin = allowed_lit,
        resolver_rules = js_lit(resolver_rules),
        module_dirs = mod_json,
        safe_chrome = js_lit(safe_chrome_bin),
        ctx_opts = ctx_opts,
        body_js = body_js,
    )
}

fn run_playwright_eval(
    url: &str,
    expected_origin: &str,
    lookup_host: &str,
    pinned_ip: std::net::IpAddr,
    mobile: bool,
    body_js: &str,
) -> Option<String> {
    let module_dirs = crate::port_shader::node_module_dirs();
    if module_dirs.is_empty() {
        return None;
    }
    let pinned_ip_rule = match pinned_ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{}]", v6),
    };
    let resolver_rules = format!("MAP {} {}, MAP * ~NOTFOUND", lookup_host, pinned_ip_rule);
    let safe_chrome = crate::port_shader::find_safe_chrome_bin();
    let script = build_playwright_probe_script(
        url,
        expected_origin,
        resolver_rules.as_str(),
        &module_dirs,
        safe_chrome.as_str(),
        mobile,
        body_js,
    );
    let scratch = create_scratch_dir("click-render")?;
    let js_path = strip_windows_verbatim_prefix(&format!("{}/render_probe.js", scratch.path));
    if !crate::port_shader::is_safe_tool_path(js_path.as_str()) {
        return None;
    }
    std::fs::write(js_path.as_str(), script.as_bytes()).ok()?;
    let mut cmd = Command::new("node");
    cmd.env_remove("NODE_PATH")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    cmd.arg("--").arg(js_path.as_str());
    let out = run_cmd_bounded(cmd, 40, 16 * 1024 * 1024)?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn run_clackium_eval(url: &str, expected_origin: &str, mobile: bool, body_js: &str) -> Option<String> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return None;
    }
    let (lookup_host, _port, pinned_ip) = crate::port::check_url_for_browser(url, expected_origin).ok()?;
    // Prefer DNS-pinned, route-filtered Playwright with `addInitScript` realm protection for all targets.
    if let Some(res) = run_playwright_eval(url, expected_origin, lookup_host.as_str(), pinned_ip, mobile, body_js) {
        return Some(res);
    }
    // NEVER invoke unpinned `clackium eval` for remote (non-loopback) URLs (RT-02 SSRF defense).
    if !pinned_ip.is_loopback() {
        return None;
    }
    let wrapped = wrap_probe_with_realm_guard(expected_origin, body_js);
    let mut cmd = Command::new("clackium");
    cmd.env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    cmd.arg("eval").arg(url);
    if mobile {
        cmd.arg("--mobile");
    } else {
        cmd.arg("--wide");
    }
    cmd.arg("--script").arg(wrapped.as_str());
    let out = run_cmd_bounded(cmd, 30, 16 * 1024 * 1024)?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

const DESKTOP_PROBE_JS: &str = r##"
(async () => {
  // 0. Ensure y=0 and wait one frame BEFORE snapshotting true unscrolled nav & link classes!
  window.scrollTo(0, 0);
  window.dispatchEvent(new Event("scroll"));
  await new Promise(r => requestAnimationFrame(() => setTimeout(r, 40)));
  const initNav = document.querySelector("header nav, nav, header");
  const initNavCls = initNav ? new Set(Array.from(initNav.classList)) : new Set();
  const initNavLinks = initNav ? Array.from(initNav.querySelectorAll("a[class]")) : [];
  const initLinkCls = initNavLinks.map(a => a.className);

  // Walk the whole page once, so content that scripts reveal on scroll is captured in its final state
  const steps = Math.min(40, Math.ceil(document.documentElement.scrollHeight / Math.max(1, window.innerHeight)));
  for (let s = 0; s <= steps; s++) {
    window.scrollTo({ top: s * window.innerHeight, behavior: "instant" });
    await new Promise(r => requestAnimationFrame(() => setTimeout(r, 40)));
  }

  // 1. Trigger any visibility-gated islands (e.g. client:visible) cleanly
  const lazyEls = Array.from(document.querySelectorAll("astro-island[client=\"visible\"], [role=\"tablist\"], [role=\"status\"], [data-armed], [data-in]"));
  for (const el of lazyEls) {
    el.scrollIntoView({ behavior: "instant" });
    await new Promise(r => setTimeout(r, 70));
  }
  window.scrollTo(0, 0);

  // Wait briefly only for visibility-gated live regions or settling entrance lists
  for (let i = 0; i < 6; i++) {
    const emptyStatus = Array.from(document.querySelectorAll("astro-island[client=\"visible\"] [role=\"status\"]")).some(el => !el.textContent.trim());
    const pendingList = Array.from(document.querySelectorAll("section ul")).some(ul => ul.hasAttribute("data-armed") && ul.querySelectorAll("li[data-in]").length === 0);
    if (!emptyStatus && !pendingList) break;
    await new Promise(r => setTimeout(r, 120));
  }

  // Drop role="status" on live stats elements that have populated text
  document.querySelectorAll("main [role=\"status\"]").forEach(el => {
    if (el.textContent.trim().length > 0) {
      el.removeAttribute("role");
      el.removeAttribute("aria-live");
      el.removeAttribute("aria-label");
    }
  });

  // 2. Capture tablist states AND exact active-tab visual style (color/bg/underline)
  const tabStates = [];
  let tabActiveColor = "", tabActiveBg = "", tabActiveUnderline = "";
  const tablist = document.querySelector("[role=\"tablist\"]");
  if (tablist) {
    tablist.scrollIntoView({ behavior: "instant" });
    await new Promise(r => setTimeout(r, 120));
    const tabs = Array.from(tablist.querySelectorAll("[role=\"tab\"]"));
    const sec = tablist.closest("section");
    for (let ti = 0; ti < tabs.length; ti++) {
      const tb = tabs[ti];
      tb.click();
      for (let w = 0; w < 12; w++) {
        if (tb.getAttribute("aria-selected") === "true") break;
        await new Promise(r => setTimeout(r, 60));
      }
      await new Promise(r => setTimeout(r, 50));
      if (ti === 0) {
        const tcs = getComputedStyle(tb);
        tabActiveColor = tcs.color || "";
        tabActiveBg = tcs.backgroundColor || "";
        const acs = getComputedStyle(tb, "::after");
        if (acs && acs.backgroundColor && acs.backgroundColor !== "rgba(0, 0, 0, 0)" && acs.backgroundColor !== "transparent") {
          tabActiveUnderline = acs.backgroundColor;
        } else if (tcs.borderBottomColor && tcs.borderBottomWidth && tcs.borderBottomWidth !== "0px") {
          tabActiveUnderline = tcs.borderBottomColor;
        }
      }
      const panel = sec ? sec.querySelector("[role=\"tabpanel\"]") : null;
      const fig = sec ? sec.querySelector("figure") : null;
      let tr = "";
      if (panel) {
        const cs = getComputedStyle(panel);
        if (cs.transitionDuration && cs.transitionDuration !== "0s") {
          tr = cs.transitionDuration + " " + cs.transitionTimingFunction;
        }
      }
      tabStates.push({
        label: (tb.textContent || "").trim(),
        panel_html: panel ? panel.innerHTML : "",
        figure_html: fig ? fig.innerHTML : "",
        figure_class: fig ? (fig.className || "").toString() : "",
        transition: tr
      });
    }
    if (tabs[0]) {
      tabs[0].click();
      await new Promise(r => setTimeout(r, 50));
    }
  }

  // 3. Generic marquee detection (repeating container with aria-hidden duplicate track)
  let mqStrideDesktop = 0;
  let mqPauseLabel = "";
  const ariaTrack = Array.from(document.querySelectorAll("section [aria-hidden=\"true\"]")).find(el => {
    const p = el.parentElement;
    return p && p.children.length >= 2 && p.getBoundingClientRect().width > window.innerWidth * 1.5;
  });
  const track = ariaTrack ? ariaTrack.parentElement : null;
  if (track) {
    const first = track.firstElementChild;
    const firstRep = ariaTrack.firstElementChild || ariaTrack;
    if (first && firstRep) {
      const d = firstRep.getBoundingClientRect().left - first.getBoundingClientRect().left;
      if (d > 40) mqStrideDesktop = +d.toFixed(2);
    }
    const sec = track.closest("section");
    const pbtn = sec ? sec.querySelector("button") : null;
    if (pbtn) mqPauseLabel = pbtn.getAttribute("aria-label") || "";
  }

  // 4. Generic scrolled header class delta & dynamic selectors
  window.scrollTo(0, 0);
  window.dispatchEvent(new Event("scroll"));
  await new Promise(r => setTimeout(r, 60));
  const nav = initNav || document.querySelector("header nav, nav, header");
  const navBeforeCls = initNav ? initNavCls : (nav ? new Set(Array.from(nav.classList)) : new Set());
  const esc = s => (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/[^a-zA-Z0-9_-]/g, c => "\\" + c);
  const navSel = nav && nav.classList.length > 0 ? "." + esc(nav.classList[0]) : (nav ? nav.tagName.toLowerCase() : "");
  const navLinks = initNav ? initNavLinks : (nav ? Array.from(nav.querySelectorAll("a[class]")) : []);
  const beforeLinkCls = initNav ? initLinkCls : navLinks.map(a => a.className);
  window.scrollTo(0, 140);
  window.dispatchEvent(new Event("scroll"));
  await new Promise(r => setTimeout(r, 120));
  const navAdded = [];
  if (nav) {
    for (const c of nav.classList) {
      if (!navBeforeCls.has(c)) navAdded.push(c);
    }
  }
  // Background of the scrolled header, for browsers without scroll-driven animations
  let navBg = "", navBackdrop = "";
  if (nav) {
    const isClear = c => !c || c === "transparent" || /^rgba\(.*,\s*0\)$/.test(c);
    const layers = [getComputedStyle(nav), getComputedStyle(nav, "::before"), getComputedStyle(document.body), getComputedStyle(document.documentElement)];
    const solid = layers.find(s => !isClear(s.backgroundColor));
    if (solid) navBg = solid.backgroundColor;
    for (const s of layers.slice(0, 2)) {
      const f = s.backdropFilter || s.webkitBackdropFilter || "";
      if (f && f !== "none") { navBackdrop = f; break; }
    }
  }
  let ctaSel = "", ctaBg = "", ctaBorder = "", ctaShadow = "", ctaColor = "";
  for (let i = 0; i < navLinks.length; i++) {
    if (navLinks[i].className !== beforeLinkCls[i]) {
      const a = navLinks[i];
      const beforeSet = new Set(beforeLinkCls[i].split(/\s+/).filter(Boolean));
      const afterSet = new Set(a.className.split(/\s+/).filter(Boolean));
      const removed = [...beforeSet].find(c => !afterSet.has(c));
      const added = [...afterSet].find(c => !beforeSet.has(c));
      if (added) navAdded.push(added);
      ctaSel = removed ? (navSel + " a." + esc(removed)) : (navSel + " a[href=\"" + (a.getAttribute("href") || "").replace(/["\\]/g, c => "\\" + c) + "\"]");
      const cs = getComputedStyle(a);
      ctaBg = cs.backgroundImage && cs.backgroundImage !== "none" ? cs.backgroundImage : cs.backgroundColor;
      ctaBorder = cs.borderColor;
      ctaShadow = cs.boxShadow;
      ctaColor = cs.color;
      break;
    }
  }
  window.scrollTo(0, 0);
  window.dispatchEvent(new Event("scroll"));
  for (let w = 0; w < 8; w++) {
    await new Promise(r => setTimeout(r, 50));
    const navClean = !nav || navAdded.every(c => !nav.classList.contains(c));
    const linksClean = navLinks.every((a, idx) => a.className === beforeLinkCls[idx]);
    if (window.scrollY === 0 && navClean && linksClean) break;
    window.scrollTo(0, 0);
    window.dispatchEvent(new Event("scroll"));
  }
  if (nav) {
    for (const c of navAdded) {
      if (!navBeforeCls.has(c)) nav.classList.remove(c);
    }
  }
  for (let i = 0; i < navLinks.length; i++) {
    if (navLinks[i].className !== beforeLinkCls[i]) navLinks[i].className = beforeLinkCls[i];
  }

  // 5. Capture accordion expanded content (button[aria-expanded][aria-controls] inside main)
  const accordions = [];
  const accBtns = Array.from(document.querySelectorAll("main button[aria-expanded][aria-controls]"));
  for (const b of accBtns) {
    const cid = b.getAttribute("aria-controls") || "";
    if (!cid) continue;
    const wasOpen = b.getAttribute("aria-expanded") === "true";
    if (!wasOpen) {
      b.click();
      await new Promise(r => setTimeout(r, 30));
    }
    const panel = document.getElementById(cid);
    if (panel) {
      accordions.push({ controls_id: cid, panel_html: panel.innerHTML });
    }
    if (!wasOpen) {
      b.click();
      await new Promise(r => setTimeout(r, 20));
    }
  }

  // 6. Detect non-submit scroll-to-form buttons in main
  const scrollToButtons = [];
  const forms = Array.from(document.querySelectorAll("main form"));
  if (forms.length > 0) {
    const firstForm = forms[0];
    if (!firstForm.id) firstForm.id = "click-form-0";
    const fTarget = "#" + firstForm.id;
    for (const b of Array.from(document.querySelectorAll("main button"))) {
      if (b.closest("form") || b.hasAttribute("aria-controls") || b.hasAttribute("data-copy") || b.getAttribute("role") === "tab") continue;
      const txt = (b.textContent || "").trim();
      if (!txt) continue;
      const subTxt = firstForm.querySelector("button[type=\"submit\"]")?.textContent?.trim() || "";
      if (subTxt && txt === subTxt) {
        scrollToButtons.push([txt, fTarget]);
      }
    }
  }

  // 7. Capture calculator preset button states
  const presetStates = [];
  let presetOutputSel = "";
  const hasCalcInputs = document.querySelectorAll("main input[type=\"number\"], main input[type=\"range\"]").length >= 2;
  if (hasCalcInputs) {
    const calcBtns = Array.from(document.querySelectorAll("main button")).filter(b => {
      const t = (b.textContent || "").trim();
      return t && !b.hasAttribute("aria-controls") && !b.hasAttribute("data-copy")
        && !/copy|download|csv|reset/i.test(t);
    });
    const outBox = document.querySelector("main dl")?.parentElement
      || document.querySelector("main output")?.parentElement
      || document.querySelector("main [aria-live]")?.closest("div, section, aside");
    if (calcBtns.length >= 2 && outBox) {
      if (!outBox.id) outBox.id = "click-calc-out";
      presetOutputSel = "#" + outBox.id;
      for (const b of calcBtns.slice(0, 5)) {
        b.click();
        await new Promise(r => setTimeout(r, 40));
        presetStates.push({ label: (b.textContent || "").trim(), output_html: outBox.innerHTML });
      }
      calcBtns[0].click();
      await new Promise(r => setTimeout(r, 30));
    }
  }

  // 8. Check verification placeholder height, fixed decorative canvas stages, and unsupported widget counts
  let turnstileMinH = 0;
  const tsEl = document.querySelector("[data-turnstile], .cf-turnstile, iframe[src*=\"turnstile\"]");
  if (tsEl) {
    const h = Math.round(tsEl.getBoundingClientRect().height);
    if (h > 20) turnstileMinH = h;
  }
  const fixedStage = Array.from(document.querySelectorAll("body div[aria-hidden=\"true\"]")).find(d => {
    const cs = getComputedStyle(d);
    return cs.position === "fixed" && (d.querySelector("canvas") || (d.children.length === 0 && cs.inset === "0px"));
  });
  const hasCanvasStage = !!(fixedStage || document.querySelector("body div canvas"));
  const canvasStageClass = fixedStage && fixedStage.classList.length > 0 ? fixedStage.classList[0] : "";
  const copyButtons = document.querySelectorAll("button[data-copy]").length;
  const controlledInputs = hasCalcInputs ? document.querySelectorAll("main input[type=\"number\"], main input[type=\"range\"]").length : 0;

  // Restore y=0 scroll position & unscrolled nav state AFTER all interactive/accordion/preset probes finished!
  window.scrollTo(0, 0);
  window.dispatchEvent(new Event("scroll"));
  await new Promise(r => setTimeout(r, 80));
  if (nav) {
    for (const c of navAdded) {
      if (!navBeforeCls.has(c)) nav.classList.remove(c);
    }
  }
  for (let i = 0; i < navLinks.length; i++) {
    if (navLinks[i].className !== beforeLinkCls[i]) navLinks[i].className = beforeLinkCls[i];
  }

    // CRITICAL (R4): Strip scroll-triggered `data-open` RIGHT BEFORE serializing body HTML (after all scroll probes finished!)
  document.querySelectorAll("[data-open]").forEach(el => {
    if (el.hasAttribute("data-armed") || el.querySelector("li[data-in]")) {
      el.removeAttribute("data-open");
    }
  });

  return ({
    html_class: document.documentElement.className || "",
    html_theme: document.documentElement.getAttribute("data-theme") || "",
    body_html: document.body.innerHTML,
    mq_stride_desktop: mqStrideDesktop,
    mq_pause_label: mqPauseLabel,
    tab_states: tabStates,
    tab_active_color: tabActiveColor,
    tab_active_bg: tabActiveBg,
    tab_active_underline: tabActiveUnderline,
    scrolled_nav_selector: navSel,
    scrolled_nav_added: navAdded,
    scrolled_nav_bg: navBg,
    scrolled_nav_backdrop: navBackdrop,
    scrolled_cta_selector: ctaSel,
    scrolled_cta_bg: ctaBg,
    scrolled_cta_border: ctaBorder,
    scrolled_cta_shadow: ctaShadow,
    scrolled_cta_color: ctaColor,
    accordions: accordions,
    scroll_to_buttons: scrollToButtons,
    preset_states: presetStates,
    preset_output_selector: presetOutputSel,
    turnstile_min_h: turnstileMinH,
    has_canvas_stage: hasCanvasStage,
    canvas_stage_class: canvasStageClass,
    copy_buttons: copyButtons,
    controlled_inputs: controlledInputs
  });
})()
"##;

const MOBILE_PROBE_JS: &str = r##"
(async () => {
  let mqStrideMobile = 0;
  const ariaTrack = Array.from(document.querySelectorAll("section [aria-hidden=\"true\"]")).find(el => {
    const p = el.parentElement;
    return p && p.children.length >= 2 && p.getBoundingClientRect().width > window.innerWidth * 1.5;
  });
  const track = ariaTrack ? ariaTrack.parentElement : null;
  if (track) {
    const first = track.firstElementChild;
    const firstRep = ariaTrack.firstElementChild || ariaTrack;
    if (first && firstRep) {
      const d = firstRep.getBoundingClientRect().left - first.getBoundingClientRect().left;
      if (d > 40) mqStrideMobile = +d.toFixed(2);
    }
  }
  let drawerHtml = "", drawerId = "", toggleLabel = "", closeLabel = "";
  const btn = document.querySelector("header button[aria-controls], nav button[aria-controls], header button[aria-label*=\"menu\" i], nav button[aria-label*=\"menu\" i]");
  if (btn) {
    toggleLabel = btn.getAttribute("aria-label") || "";
    const cid = btn.getAttribute("aria-controls") || "";
    btn.click();
    await new Promise(r => setTimeout(r, 120));
    const drawer = (cid && document.getElementById(cid))
      || document.querySelector("[role=\"dialog\"][aria-modal=\"true\"]:not(#a11y-dialog)");
    if (drawer) {
      drawerId = drawer.id || "click-mnav";
      const cb = drawer.querySelector("button");
      if (cb) {
        closeLabel = cb.getAttribute("aria-label") || (cb.textContent || "").trim();
      }
      drawerHtml = drawer.outerHTML;
    }
  }
  return ({
    mq_stride_mobile: mqStrideMobile,
    mobile_drawer_html: drawerHtml,
    mobile_drawer_id: drawerId,
    mobile_toggle_label: toggleLabel,
    mobile_close_label: closeLabel
  });
})()
"##;

fn sanitize_probe_css_value(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(*c, '{' | '}' | ';' | '<' | '>' | '\\' | '"' | '\'') && (*c as u32) >= 0x20 && (*c as u32) != 0x7f)
        .take(256)
        .collect();
    let low = cleaned.to_ascii_lowercase();
    if low.contains("url(") || low.contains("@import") || low.contains("expression(") || low.contains("javascript:") {
        return String::new();
    }
    cleaned.trim().to_string()
}

fn sanitize_probe_class_token(raw: &str) -> String {
    let tok: String = raw
        .chars()
        .filter(|c| {
            let code = *c as u32;
            code > 0x20 && code != 0x7f && !matches!(*c, ',' | '"' | '\'' | '\\' | '{' | '}' | '<' | '>' | ';')
        })
        .take(128)
        .collect();
    if tok.contains("---") { String::new() } else { tok }
}

pub fn capture_rendered_page(url: &str, origin: &str, raw_html: &str, capture_mobile: bool) -> RenderedCapture {
    let mut cap = RenderedCapture::default();
    let expected_origin = if origin.is_empty() {
        crate::port::origin_of(url)
    } else {
        crate::port::origin_of(origin)
    };
    if expected_origin.is_empty() {
        return cap;
    }
    let Some(desk_json) = run_clackium_eval(url, expected_origin.as_str(), false, DESKTOP_PROBE_JS) else {
        return cap;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(desk_json.as_str()) else {
        return cap;
    };
    let final_origin = v.get("final_origin").and_then(|x| x.as_str()).unwrap_or("");
    if !final_origin.eq_ignore_ascii_case(expected_origin.as_str()) {
        return cap;
    }
    cap.ok = true;
    cap.html_class = v.get("html_class").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.html_theme = v.get("html_theme").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.body_html = v.get("body_html").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.mq_stride_desktop = v.get("mq_stride_desktop").and_then(|x| x.as_f64()).unwrap_or(0.0);
    cap.mq_pause_label = v.get("mq_pause_label").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if cap.mq_stride_desktop > 0.0 {
        let js_speed = measure_marquee_speed_from_js(expected_origin.as_str(), raw_html);
        cap.mq_speed_px_s = if js_speed > 0.0 { js_speed } else { 18.0 };
    }
    if let Some(arr) = v.get("tab_states").and_then(|x| x.as_array()) {
        for item in arr.iter().take(64) {
            cap.tab_states.push(CapturedTabState {
                label: item.get("label").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                panel_html: item.get("panel_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                figure_html: item.get("figure_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                figure_class: item.get("figure_class").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                transition: sanitize_probe_css_value(item.get("transition").and_then(|x| x.as_str()).unwrap_or("")),
            });
        }
    }
    cap.tab_active_color = sanitize_probe_css_value(v.get("tab_active_color").and_then(|x| x.as_str()).unwrap_or(""));
    cap.tab_active_bg = sanitize_probe_css_value(v.get("tab_active_bg").and_then(|x| x.as_str()).unwrap_or(""));
    cap.tab_active_underline = sanitize_probe_css_value(v.get("tab_active_underline").and_then(|x| x.as_str()).unwrap_or(""));
    cap.scrolled_nav_selector = sanitize_probe_css_value(v.get("scrolled_nav_selector").and_then(|x| x.as_str()).unwrap_or(""));
    if let Some(arr) = v.get("scrolled_nav_added").and_then(|x| x.as_array()) {
        for item in arr.iter().take(64) {
            if let Some(raw_tok) = item.as_str() {
                let clean = sanitize_probe_class_token(raw_tok);
                if !clean.is_empty() && !cap.scrolled_nav_added.contains(&clean) {
                    cap.scrolled_nav_added.push(clean);
                }
            }
        }
    }
    cap.scrolled_nav_bg = sanitize_probe_css_value(v.get("scrolled_nav_bg").and_then(|x| x.as_str()).unwrap_or(""));
    cap.scrolled_nav_backdrop = sanitize_probe_css_value(v.get("scrolled_nav_backdrop").and_then(|x| x.as_str()).unwrap_or(""));
    cap.scrolled_cta_selector = sanitize_probe_css_value(v.get("scrolled_cta_selector").and_then(|x| x.as_str()).unwrap_or(""));
    cap.scrolled_cta_bg = sanitize_probe_css_value(v.get("scrolled_cta_bg").and_then(|x| x.as_str()).unwrap_or(""));
    cap.scrolled_cta_border = sanitize_probe_css_value(v.get("scrolled_cta_border").and_then(|x| x.as_str()).unwrap_or(""));
    cap.scrolled_cta_shadow = sanitize_probe_css_value(v.get("scrolled_cta_shadow").and_then(|x| x.as_str()).unwrap_or(""));
    cap.scrolled_cta_color = sanitize_probe_css_value(v.get("scrolled_cta_color").and_then(|x| x.as_str()).unwrap_or(""));
    if let Some(arr) = v.get("accordions").and_then(|x| x.as_array()) {
        for item in arr.iter().take(128) {
            cap.accordions.push(CapturedAccordion {
                controls_id: item.get("controls_id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                panel_html: item.get("panel_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            });
        }
    }
    if let Some(arr) = v.get("scroll_to_buttons").and_then(|x| x.as_array()) {
        for item in arr.iter().take(64) {
            if let Some(pair) = item.as_array() {
                if pair.len() == 2 {
                    let t = pair[0].as_str().unwrap_or("").to_string();
                    let h = pair[1].as_str().unwrap_or("").trim().to_string();
                    if !t.is_empty()
                        && h.starts_with('#')
                        && h.len() > 1
                        && !h.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20 || c as u32 == 0x7f)
                        && crate::security::is_safe_url(h.as_str())
                    {
                        cap.scroll_to_buttons.push((t, h));
                    }
                }
            }
        }
    }
    if let Some(arr) = v.get("preset_states").and_then(|x| x.as_array()) {
        for item in arr.iter().take(64) {
            cap.preset_states.push(CapturedPreset {
                label: item.get("label").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                output_html: item.get("output_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            });
        }
    }
    cap.preset_output_selector = sanitize_probe_css_value(v.get("preset_output_selector").and_then(|x| x.as_str()).unwrap_or(""));
    cap.turnstile_min_h = v.get("turnstile_min_h").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    cap.has_canvas_stage = v.get("has_canvas_stage").and_then(|x| x.as_bool()).unwrap_or(false);
    cap.canvas_stage_class = sanitize_probe_class_token(v.get("canvas_stage_class").and_then(|x| x.as_str()).unwrap_or(""));
    cap.copy_buttons = v.get("copy_buttons").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    cap.controlled_inputs = v.get("controlled_inputs").and_then(|x| x.as_u64()).unwrap_or(0) as usize;

    if capture_mobile {
        if let Some(mob_json) = run_clackium_eval(url, expected_origin.as_str(), true, MOBILE_PROBE_JS) {
            if let Ok(mv) = serde_json::from_str::<serde_json::Value>(mob_json.as_str()) {
                let mob_origin = mv.get("final_origin").and_then(|x| x.as_str()).unwrap_or("");
                if mob_origin.eq_ignore_ascii_case(expected_origin.as_str()) {
                    cap.mq_stride_mobile = mv.get("mq_stride_mobile").and_then(|x| x.as_f64()).unwrap_or(0.0);
                    cap.mobile_drawer_html = mv.get("mobile_drawer_html").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    cap.mobile_drawer_id = mv.get("mobile_drawer_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    cap.mobile_toggle_label = mv.get("mobile_toggle_label").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    cap.mobile_close_label = mv.get("mobile_close_label").and_then(|x| x.as_str()).unwrap_or("").to_string();
                }
            }
        }
    }
    cap
}


#[test]
fn test_rt04_and_rt02_render_hardening() {
    let sc = create_scratch_dir("rt04-test").expect("scratch dir");
    assert!(std::path::Path::new(sc.path.as_str()).is_dir());
    assert!(!sc.path.starts_with('-'));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(sc.path.as_str()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "scratch dir must be 0700, got {:o}", mode);
        assert!(!sc.path.starts_with("/tmp/rt04-test"), "must never create directly under /tmp: {}", sc.path);
    }
    let p = sc.path.clone();
    drop(sc);
    assert!(!std::path::Path::new(p.as_str()).exists());

    // RT-02: capture_rendered_page must reject forbidden metadata / non-http URLs before spawning browser
    let cap = capture_rendered_page("http://169.254.169.254/latest/meta-data/", "http://169.254.169.254", "", false);
    assert!(!cap.ok);
    let cap2 = capture_rendered_page("file:///etc/passwd", "file://", "", false);
    assert!(!cap2.ok);
}

#[test]
fn test_review_render_windows_verbatim_and_playwright_guard() {
    assert_eq!(strip_windows_verbatim_prefix(r"\\?\C:\Users\dev\click"), "C:/Users/dev/click");
    assert_eq!(strip_windows_verbatim_prefix("//?/C:/Users/dev/click"), "C:/Users/dev/click");
    assert_eq!(strip_windows_verbatim_prefix(r"\\?\UNC\srv\share\dir"), "//srv/share/dir");
    assert_eq!(strip_windows_verbatim_prefix("/var/folders/a/b"), "/var/folders/a/b");

    let script = build_playwright_probe_script(
        "https://example.com/",
        "https://example.com",
        "MAP example.com 93.184.216.34, MAP * ~NOTFOUND",
        &["/opt/node_modules".to_string()],
        "",
        false,
        "(() => ({ ok: true }))()",
    );
    assert!(script.contains("--host-resolver-rules="));
    assert!(script.contains("--proxy-server=direct://"));
    assert!(script.contains("chromiumSandbox:true"));
    assert!(script.contains("ctx.route('**/*'"));
    assert!(script.contains("ctx.addInitScript("));
    assert!(script.contains("__clickRealmGuard"));
}
