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

/// Create a new folder under the system temp directory. An existing path (or symlink) is never reused.
pub fn create_scratch_dir(prefix: &str) -> Option<ScratchDir> {
    let base = std::env::temp_dir().to_string_lossy().replace('\\', "/");
    let root = base.trim_end_matches('/').to_string();
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = format!("{}/{}-{}-{}-{}", root, prefix, std::process::id(), nanos, attempt);
        if std::fs::create_dir(path.as_str()).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path.as_str(), std::fs::Permissions::from_mode(0o700));
            }
            return Some(ScratchDir { path });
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

/// Extract marquee speed (px/s) from any referenced same-origin marquee script (NO redirects, size-capped, UTF-8 safe).
pub fn measure_marquee_speed_from_js(origin: &str, raw_html: &str) -> f64 {
    let low = raw_html.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = low[pos..].find("marquee") {
        let abs = pos + rel;
        let lo = floor_char_boundary(raw_html, abs.saturating_sub(120));
        let hi = ceil_char_boundary(raw_html, (abs + 120).min(raw_html.len()));
        let slice = &raw_html[lo..hi];
        if let Some(js_pos) = slice.find(".js") {
            let before = &slice[..js_pos + 3];
            if let Some(slash) = before.rfind(|c: char| c == '"' || c == '\'' || c == '(') {
                let candidate = &before[slash + 1..];
                if candidate.starts_with('/') && !candidate.starts_with("//") && !candidate.contains("..") {
                    let url = format!("{}{}", origin.trim_end_matches('/'), candidate);
                    let mut cmd = Command::new("curl");
                    cmd.args([
                        "-q", "--globoff", "-fsS",
                        "--max-redirs", "0",
                        "--max-filesize", "2097152",
                        "--max-time", "5",
                        "--proto", "=http,https",
                        "--",
                        url.as_str(),
                    ]);
                    if let Some(out) = run_cmd_timeout(cmd, 8) {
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

fn run_clackium_eval(url: &str, mobile: bool, script: &str) -> Option<String> {
    let mut cmd = Command::new("clackium");
    cmd.arg("eval").arg(url);
    if mobile {
        cmd.arg("--mobile");
    } else {
        cmd.arg("--wide");
    }
    cmd.arg("--script").arg(script);
    let out = run_cmd_timeout(cmd, 30)?;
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

  return JSON.stringify({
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
  return JSON.stringify({
    mq_stride_mobile: mqStrideMobile,
    mobile_drawer_html: drawerHtml,
    mobile_drawer_id: drawerId,
    mobile_toggle_label: toggleLabel,
    mobile_close_label: closeLabel
  });
})()
"##;

pub fn capture_rendered_page(url: &str, origin: &str, raw_html: &str, capture_mobile: bool) -> RenderedCapture {
    let mut cap = RenderedCapture::default();
    let Some(desk_json) = run_clackium_eval(url, false, DESKTOP_PROBE_JS) else {
        return cap;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(desk_json.as_str()) else {
        return cap;
    };
    cap.ok = true;
    cap.html_class = v.get("html_class").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.html_theme = v.get("html_theme").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.body_html = v.get("body_html").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.mq_stride_desktop = v.get("mq_stride_desktop").and_then(|x| x.as_f64()).unwrap_or(0.0);
    cap.mq_pause_label = v.get("mq_pause_label").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if cap.mq_stride_desktop > 0.0 {
        let js_speed = measure_marquee_speed_from_js(origin, raw_html);
        cap.mq_speed_px_s = if js_speed > 0.0 { js_speed } else { 18.0 };
    }
    if let Some(arr) = v.get("tab_states").and_then(|x| x.as_array()) {
        for item in arr {
            cap.tab_states.push(CapturedTabState {
                label: item.get("label").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                panel_html: item.get("panel_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                figure_html: item.get("figure_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                figure_class: item.get("figure_class").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                transition: item.get("transition").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            });
        }
    }
    cap.tab_active_color = v.get("tab_active_color").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.tab_active_bg = v.get("tab_active_bg").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.tab_active_underline = v.get("tab_active_underline").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.scrolled_nav_selector = v.get("scrolled_nav_selector").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if let Some(arr) = v.get("scrolled_nav_added").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                cap.scrolled_nav_added.push(s.to_string());
            }
        }
    }
    cap.scrolled_nav_bg = v.get("scrolled_nav_bg").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.scrolled_nav_backdrop = v.get("scrolled_nav_backdrop").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.scrolled_cta_selector = v.get("scrolled_cta_selector").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.scrolled_cta_bg = v.get("scrolled_cta_bg").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.scrolled_cta_border = v.get("scrolled_cta_border").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.scrolled_cta_shadow = v.get("scrolled_cta_shadow").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.scrolled_cta_color = v.get("scrolled_cta_color").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if let Some(arr) = v.get("accordions").and_then(|x| x.as_array()) {
        for item in arr {
            cap.accordions.push(CapturedAccordion {
                controls_id: item.get("controls_id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                panel_html: item.get("panel_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            });
        }
    }
    if let Some(arr) = v.get("scroll_to_buttons").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(pair) = item.as_array() {
                if pair.len() == 2 {
                    let t = pair[0].as_str().unwrap_or("").to_string();
                    let h = pair[1].as_str().unwrap_or("").to_string();
                    if !t.is_empty() && !h.is_empty() {
                        cap.scroll_to_buttons.push((t, h));
                    }
                }
            }
        }
    }
    if let Some(arr) = v.get("preset_states").and_then(|x| x.as_array()) {
        for item in arr {
            cap.preset_states.push(CapturedPreset {
                label: item.get("label").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                output_html: item.get("output_html").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            });
        }
    }
    cap.preset_output_selector = v.get("preset_output_selector").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.turnstile_min_h = v.get("turnstile_min_h").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    cap.has_canvas_stage = v.get("has_canvas_stage").and_then(|x| x.as_bool()).unwrap_or(false);
    cap.canvas_stage_class = v.get("canvas_stage_class").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cap.copy_buttons = v.get("copy_buttons").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    cap.controlled_inputs = v.get("controlled_inputs").and_then(|x| x.as_u64()).unwrap_or(0) as usize;

    if capture_mobile {
        if let Some(mob_json) = run_clackium_eval(url, true, MOBILE_PROBE_JS) {
            if let Ok(mv) = serde_json::from_str::<serde_json::Value>(mob_json.as_str()) {
                cap.mq_stride_mobile = mv.get("mq_stride_mobile").and_then(|x| x.as_f64()).unwrap_or(0.0);
                cap.mobile_drawer_html = mv.get("mobile_drawer_html").and_then(|x| x.as_str()).unwrap_or("").to_string();
                cap.mobile_drawer_id = mv.get("mobile_drawer_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                cap.mobile_toggle_label = mv.get("mobile_toggle_label").and_then(|x| x.as_str()).unwrap_or("").to_string();
                cap.mobile_close_label = mv.get("mobile_close_label").and_then(|x| x.as_str()).unwrap_or("").to_string();
            }
        }
    }
    cap
}
