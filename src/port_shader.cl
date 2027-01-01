// Zero-JS GPU Shader & Canvas Stage Adapter for `click port`.
//
// Generically probes any fixed decorative WebGL/2D `<canvas>` backdrop across scroll
// depths and temporal frames, then compiles it into 100% zero-JavaScript,
// compositor-animated HTML + CSS + SVG + CSS Scroll-Driven Animations (`@property` +
// `animation-timeline: scroll(root)`), preserving:
//   1. Exact scroll-driven multi-stop vertical depth & hue gradients (7 scroll stops x 5 vertical bands)
//   2. Crisp scroll-keyed spatial residual overlays (localized blooms, ridges, silhouettes, floor shapes)
//   3. Dual-layer GPU-composited (`translate3d`) broad-ribbon caustics tinted from captured accent hue
//   4. Signal-gated ambient particles & overhead shadow sweep (strictly derived from captured frames)
//   5. True 30-frame forward crossfade loop (tail-to-head blend, zero reverse ping-pong) for single-scene canvases
//   6. Full `prefers-reduced-motion: reduce` static fallback, symlink rejection, UTF-8 safety, and zero `<canvas>` residue.

use std::io::Write;
use std::process::Command;
use crate::port_render;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
const O_NOFOLLOW_FLAG: i32 = 0o100000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly", target_os = "linux"))))]
const O_NOFOLLOW_FLAG: i32 = 0;

pub(crate) fn is_safe_tool_path(p: &str) -> bool {
    if p.is_empty() || p.starts_with('-') || p.contains('\0') {
        return false;
    }
    if p.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    #[cfg(unix)]
    if !p.starts_with('/') || p.contains(':') {
        return false;
    }
    true
}

#[derive(Clone)]
pub struct ShaderBand {
    pub pct: usize,
    pub stops: [(u8, u8, u8); 5],
    pub accent: (u8, u8, u8),
    pub caustic_energy: f64,
    pub surface_glow: f64,
    pub residual_rel: String,
    pub residual_strength: f64,
}

#[derive(Clone)]
pub struct ShaderStageResult {
    pub html: String,
    pub css: String,
    pub needs_media_csp: bool,
    pub mode: String,
    pub assets_written: Vec<String>,
}

fn clamp_f64(v: f64, lo: f64, hi: f64) -> f64 {
    if v < lo { lo } else if v > hi { hi } else { v }
}

fn clamp_u8(v: f64) -> u8 {
    clamp_f64(v.round(), 0.0, 255.0) as u8
}

/// Fail-closed symlink check across `root` and every relative component of `rel_path`.
pub fn check_no_symlink_ancestors(root: &str, rel_path: &str) -> Result<(), String> {
    let norm_root = root.trim_end_matches('/');
    let check_root = if norm_root.is_empty() { root } else { norm_root };
    if let Ok(meta) = std::fs::symlink_metadata(check_root) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked output root: {}", check_root));
        }
    }
    let mut cur = check_root.to_string();
    for part in rel_path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(format!("refusing path traversal component in {}", rel_path));
        }
        cur.push('/');
        cur.push_str(part);
        if let Ok(meta) = std::fs::symlink_metadata(cur.as_str()) {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked path: {}", cur));
            }
        }
    }
    Ok(())
}

/// Byte-safe ASCII case-insensitive prefix match at raw byte offset `pos` (never slices UTF-8 chars!).
fn eq_ascii_ci_at(hay: &[u8], pos: usize, needle: &[u8]) -> bool {
    if pos + needle.len() > hay.len() {
        return false;
    }
    for k in 0..needle.len() {
        if hay[pos + k].to_ascii_lowercase() != needle[k].to_ascii_lowercase() {
            return false;
        }
    }
    true
}

/// Find the byte offset of `needle` (ASCII case-insensitive) starting at `from` without slicing `&str`.
fn find_ascii_ci_bytes(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from + needle.len() > hay.len() {
        return None;
    }
    let last = hay.len() - needle.len();
    let mut i = from;
    while i <= last {
        if eq_ascii_ci_at(hay, i, needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Skip an HTML comment `<!-- ... -->` if `hay[pos..]` starts with `<!--`, returning the index after `-->`.
fn skip_html_comment(hay: &[u8], pos: usize) -> Option<usize> {
    if pos + 4 <= hay.len() && &hay[pos..pos + 4] == b"<!--" {
        if let Some(end) = find_ascii_ci_bytes(hay, pos + 4, b"-->") {
            return Some(end + 3);
        }
        return Some(hay.len());
    }
    None
}

fn extract_tag_name_bytes(tag: &[u8]) -> Vec<u8> {
    let mut name: Vec<u8> = Vec::new();
    let mut i: usize = 1;
    while i < tag.len() {
        let c = tag[i];
        if c.is_ascii_alphanumeric() || c == b'-' {
            name.push(c.to_ascii_lowercase());
            i += 1;
        } else {
            break;
        }
    }
    name
}

/// Exact whitespace-delimited class token match supporting double-quoted, single-quoted, AND unquoted `class=foo`.
fn tag_has_class_token_bytes(tag: &[u8], token: &[u8]) -> bool {
    if token.is_empty() {
        return false;
    }
    let n = tag.len();
    let mut i: usize = 1;
    // Skip tag name
    while i < n && !tag[i].is_ascii_whitespace() && tag[i] != b'>' && tag[i] != b'/' {
        i += 1;
    }
    while i < n {
        while i < n && (tag[i].is_ascii_whitespace() || tag[i] == b'/') {
            i += 1;
        }
        if i >= n || tag[i] == b'>' {
            break;
        }
        let name_start = i;
        while i < n && !tag[i].is_ascii_whitespace() && tag[i] != b'=' && tag[i] != b'>' && tag[i] != b'/' {
            i += 1;
        }
        let name_end = i;
        while i < n && tag[i].is_ascii_whitespace() {
            i += 1;
        }
        let is_class = (name_end - name_start) == 5 && eq_ascii_ci_at(tag, name_start, b"class");
        if i < n && tag[i] == b'=' {
            i += 1;
            while i < n && tag[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= n { break; }
            let (val_start, val_end) = if tag[i] == b'"' || tag[i] == b'\'' {
                let q = tag[i];
                let vs = i + 1;
                i += 1;
                while i < n && tag[i] != q {
                    i += 1;
                }
                let ve = i;
                if i < n { i += 1; }
                (vs, ve)
            } else {
                let vs = i;
                while i < n && !tag[i].is_ascii_whitespace() && tag[i] != b'>' {
                    i += 1;
                }
                (vs, i)
            };
            if is_class {
                // Split val_start..val_end on ASCII whitespace and compare exact token bytes
                let mut k = val_start;
                while k < val_end {
                    while k < val_end && tag[k].is_ascii_whitespace() { k += 1; }
                    let ts = k;
                    while k < val_end && !tag[k].is_ascii_whitespace() { k += 1; }
                    if k > ts && (k - ts) == token.len() && &tag[ts..k] == token {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Byte-safe matching close-tag finder that skips HTML comments and never slices UTF-8 mid-character.
fn find_matching_close_bytes(hay: &[u8], start: usize, tag_name: &[u8]) -> Option<usize> {
    let n = hay.len();
    let mut i = start;
    let mut depth: usize = 1;
    let mut open_pat: Vec<u8> = Vec::with_capacity(tag_name.len() + 1);
    open_pat.push(b'<');
    open_pat.extend_from_slice(tag_name);
    let mut close_pat: Vec<u8> = Vec::with_capacity(tag_name.len() + 2);
    close_pat.push(b'<');
    close_pat.push(b'/');
    close_pat.extend_from_slice(tag_name);

    while i < n {
        if let Some(after_cmt) = skip_html_comment(hay, i) {
            i = after_cmt;
            continue;
        }
        if hay[i] == b'<' {
            if eq_ascii_ci_at(hay, i, close_pat.as_slice()) {
                let next = hay.get(i + close_pat.len()).copied().unwrap_or(b'>');
                if next == b'>' || next.is_ascii_whitespace() {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
            } else if eq_ascii_ci_at(hay, i, open_pat.as_slice()) {
                let next = hay.get(i + open_pat.len()).copied().unwrap_or(b'>');
                if next == b'>' || next == b'/' || next.is_ascii_whitespace() {
                    // Advance past this opening tag respecting quotes
                    let mut j = i + open_pat.len();
                    let mut q: u8 = 0;
                    while j < n {
                        let c = hay[j];
                        if q != 0 {
                            if c == q { q = 0; }
                        } else if c == b'"' || c == b'\'' {
                            q = c;
                        } else if c == b'>' {
                            break;
                        }
                        j += 1;
                    }
                    let self_closing = j > i && hay[j.saturating_sub(1)] == b'/';
                    if !self_closing {
                        depth += 1;
                    }
                    i = (j + 1).min(n);
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

fn remove_canvas_elements_bytes(inner: &[u8]) -> Vec<u8> {
    let n = inner.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    while i < n {
        if let Some(after_cmt) = skip_html_comment(inner, i) {
            out.extend_from_slice(&inner[i..after_cmt]);
            i = after_cmt;
            continue;
        }
        if eq_ascii_ci_at(inner, i, b"<canvas") {
            let after = inner.get(i + 7).copied().unwrap_or(b'>');
            if after == b'>' || after == b'/' || after.is_ascii_whitespace() {
                if let Some(cl) = find_ascii_ci_bytes(inner, i + 7, b"</canvas>") {
                    i = cl + 9;
                    continue;
                }
                // Fallback: skip opening tag
                let mut j = i + 7;
                while j < n && inner[j] != b'>' { j += 1; }
                i = (j + 1).min(n);
                continue;
            }
        }
        out.push(inner[i]);
        i += 1;
    }
    out
}

/// Atomically locate the stage container matching `stage_cls` (exact whitespace-delimited class
/// token in quoted OR unquoted `class`, ignoring HTML comments), strip any inert `<canvas>` inside
/// it, and inject `stage_html` — stripping `<canvas>` ONLY when the stage container is matched!
/// Returns `(updated_html, replaced)`.
pub fn replace_stage_canvas(html: &str, stage_cls: &str, stage_html: &str) -> (String, bool) {
    if stage_cls.is_empty() {
        return (html.to_string(), false);
    }
    let hay = html.as_bytes();
    let tok = stage_cls.as_bytes();
    let n = hay.len();
    let mut out: Vec<u8> = Vec::with_capacity(n + stage_html.len());
    let mut i: usize = 0;
    let mut replaced = false;

    while i < n {
        if let Some(after_cmt) = skip_html_comment(hay, i) {
            out.extend_from_slice(&hay[i..after_cmt]);
            i = after_cmt;
            continue;
        }
        if !replaced && hay[i] == b'<' && i + 1 < n && hay[i + 1].is_ascii_alphabetic() {
            let tag_start = i;
            let mut j = i + 1;
            let mut q: u8 = 0;
            while j < n {
                let c = hay[j];
                if q != 0 {
                    if c == q { q = 0; }
                } else if c == b'"' || c == b'\'' {
                    q = c;
                } else if c == b'>' {
                    break;
                }
                j += 1;
            }
            if j < n {
                let tag_bytes = &hay[tag_start..=j];
                if tag_has_class_token_bytes(tag_bytes, tok) {
                    let tag_name = extract_tag_name_bytes(tag_bytes);
                    let open_end = j + 1;
                    if let Some(close_start) = find_matching_close_bytes(hay, open_end, tag_name.as_slice()) {
                        let inner_clean = remove_canvas_elements_bytes(&hay[open_end..close_start]);
                        out.extend_from_slice(tag_bytes);
                        if !stage_html.is_empty() {
                            out.extend_from_slice(stage_html.as_bytes());
                        }
                        out.extend_from_slice(inner_clean.as_slice());
                        i = close_start;
                        replaced = true;
                        continue;
                    }
                }
            }
        }
        out.push(hay[i]);
        i += 1;
    }
    let res = String::from_utf8(out).unwrap_or_else(|_| html.to_string());
    (res, replaced)
}

/// Remove any inert `<canvas>` inside the stage container matching `stage_cls`.
pub fn strip_stage_canvas(html: &str, stage_cls: &str) -> String {
    let (res, _) = replace_stage_canvas(html, stage_cls, "");
    res
}

fn decode_png_rgb24(png_path: &str, w: usize, h: usize) -> Option<Vec<u8>> {
    let clean_png = port_render::strip_windows_verbatim_prefix(png_path);
    if !is_safe_tool_path(clean_png.as_str()) {
        return None;
    }
    let in_uri = format!("file:{}", clean_png);
    let mut cmd = Command::new("ffmpeg");
    let scale = format!("scale={}:{}:flags=bilinear", w, h);
    cmd.args([
        "-v", "error",
        "-i", in_uri.as_str(),
        "-vf", scale.as_str(),
        "-f", "rawvideo",
        "-pix_fmt", "rgb24",
        "-",
    ]);
    let out = port_render::run_cmd_timeout(cmd, 15)?;
    if !out.status.success() {
        return None;
    }
    let expected = w * h * 3;
    if out.stdout.len() < expected {
        return None;
    }
    Some(out.stdout[..expected].to_vec())
}

fn encode_raw_to_png(raw: &[u8], pix_fmt: &str, w: usize, h: usize, tmp_raw: &str, out_png: &str) -> bool {
    let clean_raw = port_render::strip_windows_verbatim_prefix(tmp_raw);
    let clean_png = port_render::strip_windows_verbatim_prefix(out_png);
    if !is_safe_tool_path(clean_raw.as_str()) || !is_safe_tool_path(clean_png.as_str()) {
        return false;
    }
    if std::fs::write(clean_raw.as_str(), raw).is_err() {
        return false;
    }
    let in_uri = format!("file:{}", clean_raw);
    let out_uri = format!("file:{}", clean_png);
    let size_arg = format!("{}x{}", w, h);
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-y", "-v", "error",
        "-f", "rawvideo",
        "-pix_fmt", pix_fmt,
        "-s", size_arg.as_str(),
        "-i", in_uri.as_str(),
        "-frames:v", "1",
        out_uri.as_str(),
    ]);
    let ok = port_render::run_cmd_timeout(cmd, 15).map(|o| o.status.success()).unwrap_or(false);
    let _ = std::fs::remove_file(tmp_raw);
    ok && std::path::Path::new(out_png).is_file()
}

fn encode_rgba_to_webp(rgba: &[u8], w: usize, h: usize, tmp_raw: &str, out_webp: &str, quality: usize) -> bool {
    let tmp_png = format!("{}.png", tmp_raw);
    if !encode_raw_to_png(rgba, "rgba", w, h, tmp_raw, tmp_png.as_str()) {
        let _ = std::fs::remove_file(tmp_png.as_str());
        return false;
    }
    let q_arg = format!("{}", quality);
    let mut cw = Command::new("cwebp");
    cw.args(["-quiet", "-q", q_arg.as_str(), "-alpha_q", "92", tmp_png.as_str(), "-o", out_webp]);
    let ok = port_render::run_cmd_timeout(cw, 15).map(|o| o.status.success()).unwrap_or(false);
    let _ = std::fs::remove_file(tmp_png.as_str());
    ok && std::path::Path::new(out_webp).is_file()
}

fn smooth_vertical_rgb(stops: &[(u8, u8, u8); 5], y_norm: f64) -> (f64, f64, f64) {
    let scaled = clamp_f64((y_norm - 0.1) / 0.2, 0.0, 4.0);
    let idx = (scaled.floor() as usize).min(3);
    let t = clamp_f64(scaled - (idx as f64), 0.0, 1.0);
    let a = stops[idx];
    let b = stops[idx + 1];
    (
        (a.0 as f64) + ((b.0 as f64) - (a.0 as f64)) * t,
        (a.1 as f64) + ((b.1 as f64) - (a.1 as f64)) * t,
        (a.2 as f64) + ((b.2 as f64) - (a.2 as f64)) * t,
    )
}

fn extract_accent_from_stops(stops: &[(u8, u8, u8); 5]) -> (u8, u8, u8) {
    let r = ((stops[0].0 as f64) + (stops[1].0 as f64) + (stops[2].0 as f64)) / 3.0;
    let g = ((stops[0].1 as f64) + (stops[1].1 as f64) + (stops[2].1 as f64)) / 3.0;
    let b = ((stops[0].2 as f64) + (stops[1].2 as f64) + (stops[2].2 as f64)) / 3.0;
    let max_c = r.max(g).max(b).max(1.0);
    let scale = 235.0 / max_c;
    (clamp_u8(r * scale), clamp_u8(g * scale), clamp_u8(b * scale))
}

pub struct FrameMetrics {
    pub stops: [(u8, u8, u8); 5],
    pub accent: (u8, u8, u8),
    pub avg_luma: f64,
    pub vignette: f64,
    pub caustic_energy: f64,
    pub hard_edge_ratio: f64,
    pub surface_glow: f64,
    pub grid_residual_rms: f64,
    pub grid_max_delta: f64,
}

pub fn analyze_rgb24_frame(rgb: &[u8], w: usize, h: usize) -> FrameMetrics {
    let mut sum_r = [0.0f64; 5];
    let mut sum_g = [0.0f64; 5];
    let mut sum_b = [0.0f64; 5];
    let mut cnt = [0.0f64; 5];

    let x_lo = (w * 15) / 100;
    let x_hi = (w * 85) / 100;

    let mut corner_sum = 0.0f64;
    let mut corner_cnt = 0.0f64;
    let mut center_sum = 0.0f64;
    let mut center_cnt = 0.0f64;
    let mut total_luma = 0.0f64;
    let mut total_cnt = 0.0f64;

    let mut hf_sum = 0.0f64;
    let mut hf_cnt = 0.0f64;
    let mut hard_edges = 0.0f64;

    for y in 0..h {
        let band = ((y * 5) / h).min(4);
        let row_off = y * w * 3;
        for x in 0..w {
            let p = row_off + x * 3;
            let r = rgb[p] as f64;
            let g = rgb[p + 1] as f64;
            let b = rgb[p + 2] as f64;
            let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            total_luma += lum;
            total_cnt += 1.0;

            if x >= x_lo && x < x_hi {
                sum_r[band] += r;
                sum_g[band] += g;
                sum_b[band] += b;
                cnt[band] += 1.0;
            }
            let in_x_edge = x < w / 10 || x >= (w * 9) / 10;
            let in_y_edge = y < h / 10 || y >= (h * 9) / 10;
            if in_x_edge && in_y_edge {
                corner_sum += lum;
                corner_cnt += 1.0;
            } else if x >= (w * 35) / 100 && x < (w * 65) / 100 && y >= (h * 35) / 100 && y < (h * 65) / 100 {
                center_sum += lum;
                center_cnt += 1.0;
            }
            // High-frequency wave vs hard geometric edge discrimination
            if x + 12 < w && (y % 2 == 0) && (x % 2 == 0) {
                let q = row_off + (x + 12) * 3;
                let dr = (r - (rgb[q] as f64)).abs();
                let dg = (g - (rgb[q + 1] as f64)).abs();
                let db = (b - (rgb[q + 2] as f64)).abs();
                let d12 = (dr + dg + db) / 3.0;
                hf_sum += d12;
                hf_cnt += 1.0;
                // Check sharp 2px step (hard geometric squares/bars have sharp step jumps >= 26)
                let q2 = row_off + (x + 2) * 3;
                let d2 = ((r - (rgb[q2] as f64)).abs() + (g - (rgb[q2 + 1] as f64)).abs() + (b - (rgb[q2 + 2] as f64)).abs()) / 3.0;
                if d2 >= 26.0 {
                    hard_edges += 1.0;
                }
            }
        }
    }

    let mut stops = [(0u8, 0u8, 0u8); 5];
    for i in 0..5 {
        let c = cnt[i].max(1.0);
        stops[i] = (clamp_u8(sum_r[i] / c), clamp_u8(sum_g[i] / c), clamp_u8(sum_b[i] / c));
    }
    let accent = extract_accent_from_stops(&stops);
    let center_l = (center_sum / center_cnt.max(1.0)).max(1.0);
    let corner_l = corner_sum / corner_cnt.max(1.0);
    let vignette = clamp_f64((1.0 - corner_l / center_l) * 0.9, 0.0, 0.42);
    let caustic_energy = hf_sum / hf_cnt.max(1.0);
    let hard_edge_ratio = hard_edges / hf_cnt.max(1.0);

    let top_l = 0.2126 * (stops[0].0 as f64) + 0.7152 * (stops[0].1 as f64) + 0.0722 * (stops[0].2 as f64);
    let mid_l = 0.2126 * (stops[2].0 as f64) + 0.7152 * (stops[2].1 as f64) + 0.0722 * (stops[2].2 as f64);
    let surface_glow = clamp_f64((top_l - mid_l * 0.78) / 28.0, 0.0, 1.0);

    // 16x9 spatial block residual (interior + bottom floor, excluding side vignette corners)
    let gx: usize = 16;
    let gy: usize = 9;
    let bw = (w / gx).max(1);
    let bh = (h / gy).max(1);
    let mut sq_sum = 0.0f64;
    let mut max_d = 0.0f64;
    let mut cells = 0.0f64;

    for cy in 0..gy {
        let y0 = cy * bh;
        let y1 = ((cy + 1) * bh).min(h);
        let yn = ((y0 + y1) as f64) / (2.0 * (h as f64));
        let (gr, gg, gb) = smooth_vertical_rgb(&stops, yn);
        for cx in 0..gx {
            let x0 = cx * bw;
            let x1 = ((cx + 1) * bw).min(w);
            let xn = ((x0 + x1) as f64) / (2.0 * (w as f64));
            let dx = xn - 0.5;
            let dy = yn - 0.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let vig_fac = 1.0 - vignette * clamp_f64((dist - 0.32) / 0.45, 0.0, 1.0);

            let mut br = 0.0f64;
            let mut bg = 0.0f64;
            let mut bb = 0.0f64;
            let mut bc = 0.0f64;
            for y in y0..y1 {
                let row = y * w * 3;
                for x in x0..x1 {
                    let p = row + x * 3;
                    br += rgb[p] as f64;
                    bg += rgb[p + 1] as f64;
                    bb += rgb[p + 2] as f64;
                    bc += 1.0;
                }
            }
            let c = bc.max(1.0);
            let dr = (br / c) - gr * vig_fac;
            let dg = (bg / c) - gg * vig_fac;
            let db = (bb / c) - gb * vig_fac;
            let d = dr.abs().max(dg.abs()).max(db.abs());
            if cx >= 2 && cx + 2 < gx && cy >= 1 {
                sq_sum += d * d;
                if d > max_d { max_d = d; }
                cells += 1.0;
            }
        }
    }

    FrameMetrics {
        stops,
        accent,
        avg_luma: total_luma / total_cnt.max(1.0),
        vignette,
        caustic_energy,
        hard_edge_ratio,
        surface_glow,
        grid_residual_rms: (sq_sum / cells.max(1.0)).sqrt(),
        grid_max_delta: max_d,
    }
}

/// Extract a crisp alpha-masked spatial residual overlay (preserving localized glows, seabed ridges,
/// floor silhouettes, and small resting shapes like a 5-arm starfish along the bottom!) relative to
/// the band's smooth vertical gradient + radial vignette model.
pub fn build_spatial_residual_rgba(rgb: &[u8], w: usize, h: usize, m: &FrameMetrics) -> Vec<u8> {
    // 1. Mild 3x3 denoise (radius=1) preserves crisp floor silhouettes & small resting shapes without smearing
    let mut smooth = vec![0u8; w * h * 3];
    for y in 0..h {
        let y0 = y.saturating_sub(1);
        let y1 = (y + 1).min(h - 1);
        for x in 0..w {
            let x0 = x.saturating_sub(1);
            let x1 = (x + 1).min(w - 1);
            let mut sr: u32 = 0;
            let mut sg: u32 = 0;
            let mut sb: u32 = 0;
            let mut sc: u32 = 0;
            for yy in y0..=y1 {
                let row = yy * w * 3;
                for xx in x0..=x1 {
                    let p = row + xx * 3;
                    sr += rgb[p] as u32;
                    sg += rgb[p + 1] as u32;
                    sb += rgb[p + 2] as u32;
                    sc += 1;
                }
            }
            let c = sc.max(1);
            let dst = (y * w + x) * 3;
            smooth[dst] = (sr / c) as u8;
            smooth[dst + 1] = (sg / c) as u8;
            smooth[dst + 2] = (sb / c) as u8;
        }
    }

    // 2. Encode exact captured RGB with smooth alpha proportional to |pixel - smooth_gradient|.
    //    Keep bottom edge (yn > 0.75) UNFEATHERED so floor silhouettes & resting shapes render crisply!
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        let yn = (y as f64) / (h as f64);
        let (gr, gg, gb) = smooth_vertical_rgb(&m.stops, yn);
        let edge_top = clamp_f64((yn - 0.03) / 0.08, 0.0, 1.0);
        for x in 0..w {
            let xn = (x as f64) / (w as f64);
            let dx = xn - 0.5;
            let dy = yn - 0.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let vig_fac = 1.0 - m.vignette * clamp_f64((dist - 0.32) / 0.45, 0.0, 1.0);

            let p = (y * w + x) * 3;
            let pr = smooth[p] as f64;
            let pg = smooth[p + 1] as f64;
            let pb = smooth[p + 2] as f64;
            let dr = (pr - gr * vig_fac).abs();
            let dg = (pg - gg * vig_fac).abs();
            let db = (pb - gb * vig_fac).abs();
            let mag = dr.max(dg).max(db);

            // Preserve floor zone (bottom 22%) and localized blooms cleanly while zeroing flat areas
            let ft_raw = clamp_f64((yn - 0.68) / 0.16, 0.0, 1.0);
            let ft = ft_raw * ft_raw * (3.0 - 2.0 * ft_raw);
            let thresh = 1.3 + (0.7 - 1.3) * ft;
            let denom = 5.8 + (3.8 - 5.8) * ft;
            let ex_margin = 0.03 + (0.005 - 0.03) * ft;
            let ex_span = 0.07 + (0.03 - 0.07) * ft;
            let edge_x = clamp_f64(((xn.min(1.0 - xn)) - ex_margin) / ex_span, 0.0, 1.0);
            let alpha = clamp_f64((mag - thresh) / denom, 0.0, 0.98) * edge_x * edge_top;
            let q = (y * w + x) * 4;
            rgba[q] = smooth[p];
            rgba[q + 1] = smooth[p + 1];
            rgba[q + 2] = smooth[p + 2];
            rgba[q + 3] = clamp_u8(alpha * 255.0);
        }
    }
    rgba
}

/// Measure temporal motion and specifically detect tiny pinpoint specular highlights (bubbles / motes)
/// vs large solid moving objects (like geometric squares).
pub fn measure_temporal_motion(frames: &[Vec<u8>], w: usize, h: usize) -> (f64, bool) {
    if frames.len() < 2 {
        return (0.0, false);
    }
    let mut delta_sum = 0.0f64;
    let mut delta_cnt = 0.0f64;
    let mut pinpoint_specks: usize = 0;
    let f0 = &frames[0];
    let f1 = &frames[frames.len() - 1];
    let len = f0.len().min(f1.len());
    let mut y: usize = 4;
    while y + 4 < h {
        let mut x: usize = 4;
        while x + 4 < w {
            let p = (y * w + x) * 3;
            if p + 2 < len {
                let d = ((f0[p] as i32 - f1[p] as i32).abs()
                    + (f0[p + 1] as i32 - f1[p + 1] as i32).abs()
                    + (f0[p + 2] as i32 - f1[p + 2] as i32).abs()) as f64 / 3.0;
                delta_sum += d;
                delta_cnt += 1.0;

                // True pinpoint specular: brighter than ALL 4 cardinal neighbors 3px away (excludes large moving boxes!)
                let l_cur = (f0[p] as f64) + (f0[p + 1] as f64) + (f0[p + 2] as f64);
                let l_l = (f0[(y * w + x - 3) * 3] as f64) + (f0[(y * w + x - 3) * 3 + 1] as f64) + (f0[(y * w + x - 3) * 3 + 2] as f64);
                let l_r = (f0[(y * w + x + 3) * 3] as f64) + (f0[(y * w + x + 3) * 3 + 1] as f64) + (f0[(y * w + x + 3) * 3 + 2] as f64);
                let l_u = (f0[((y - 3) * w + x) * 3] as f64) + (f0[((y - 3) * w + x) * 3 + 1] as f64) + (f0[((y - 3) * w + x) * 3 + 2] as f64);
                let l_d = (f0[((y + 3) * w + x) * 3] as f64) + (f0[((y + 3) * w + x) * 3 + 1] as f64) + (f0[((y + 3) * w + x) * 3 + 2] as f64);
                let nb_max = l_l.max(l_r).max(l_u).max(l_d);
                // Specular highlight must be isolated (brighter than all 4 surrounding neighbors) and gently moving
                if d > 1.2 && d < 45.0 && (l_cur - nb_max) > 14.0 {
                    pinpoint_specks += 1;
                }
            }
            x += 4;
        }
        y += 4;
    }
    (delta_sum / delta_cnt.max(1.0), pinpoint_specks >= 3)
}

/// Decide generically whether a captured canvas exhibits smooth organic caustics/wave ribbons
/// (as opposed to flat UI graphics or hard-edged geometric moving boxes).
pub fn detect_organic_caustics(metrics: &[FrameMetrics], temporal_delta: f64) -> bool {
    let max_hf = metrics.iter().map(|m| m.caustic_energy).fold(0.0f64, |a, b| a.max(b));
    let max_hard = metrics.iter().map(|m| m.hard_edge_ratio).fold(0.0f64, |a, b| a.max(b));
    let avg_luma = metrics.iter().map(|m| m.avg_luma).sum::<f64>() / (metrics.len() as f64).max(1.0);
    // Reject hard-edged geometric shapes (high hard_edge_ratio) and ultra-bright flat canvases
    max_hard < 0.008 && avg_luma < 110.0 && (max_hf >= 0.40 && max_hf <= 7.5) && (temporal_delta >= 0.05 || max_hf >= 0.55)
}

/// Verify that measured color change across scroll depths is genuinely scroll-driven
/// (returns close to initial state when scrolled back to y=0), never pure time-based motion.
pub fn is_true_scroll_reactive(scroll_delta: f64, time_baseline: f64, return_delta: f64) -> bool {
    let max_time = time_baseline.max(return_delta);
    scroll_delta >= 2.2 && max_time < scroll_delta * 0.55 && scroll_delta > max_time * 1.8 + 1.4
}

/// Pure, browser-free generator that compiles probed `ShaderBand` measurements into
/// zero-JS, GPU-composited (`translate3d`) HTML + CSS (`@property` + `animation-timeline: scroll(root)`).
/// Every color, tint, caustic scale, and optional ambient layer is derived strictly from the captured bands.
pub fn build_scroll_shader_stage(
    bands: &[ShaderBand],
    vignette: f64,
    has_caustics: bool,
    has_particles: bool,
    has_shadow: bool,
) -> ShaderStageResult {
    let mut html = String::new();
    let mut css = String::new();
    let mut assets: Vec<String> = Vec::new();

    if bands.is_empty() {
        return ShaderStageResult {
            html,
            css,
            needs_media_csp: false,
            mode: "scroll-shader".to_string(),
            assets_written: assets,
        };
    }

    let b0 = &bands[0];
    let max_ca = bands.iter().map(|b| b.caustic_energy).fold(0.01f64, |a, b| a.max(b));
    // Calibrated restrained caustic opacity so broad ribbons match WebGL fine-detail std closely
    let norm_ca = |e: f64, _pct: usize| -> f64 {
        let rel = clamp_f64(e / max_ca, 0.28, 1.0);
        clamp_f64(0.052 + 0.058 * rel, 0.048, 0.115)
    };

    // Derive additive caustic luminance compensation dynamically from the band's OWN accent ratios (zero hardcoded hues!)
    let adj_stop = |c: (u8, u8, u8), ac: (u8, u8, u8), ca_op: f64| -> (u8, u8, u8) {
        if !has_caustics {
            return c;
        }
        let lift = ca_op * 18.0;
        let dr = lift * (ac.0 as f64 / 255.0);
        let dg = lift * (ac.1 as f64 / 255.0);
        let db = lift * (ac.2 as f64 / 255.0);
        (clamp_u8(c.0 as f64 - dr), clamp_u8(c.1 as f64 - dg), clamp_u8(c.2 as f64 - db))
    };

    // 1. Register animatable @property custom properties for smooth scroll interpolation
    let ca0 = norm_ca(b0.caustic_energy, b0.pct);
    for idx in 0..5 {
        let (ar, ag, ab) = adj_stop(b0.stops[idx], b0.accent, ca0);
        css.push_str(&format!(
            "@property --cs-{}{{syntax:'<color>';inherits:true;initial-value:rgb({},{},{})}}\n",
            idx, ar, ag, ab
        ));
    }
    css.push_str(&format!(
        "@property --cs-ac{{syntax:'<color>';inherits:true;initial-value:rgb({},{},{})}}\n",
        b0.accent.0, b0.accent.1, b0.accent.2
    ));
    css.push_str(&format!(
        "@property --cs-ca{{syntax:'<number>';inherits:true;initial-value:{:.3}}}\n",
        ca0
    ));
    css.push_str(&format!(
        "@property --cs-sf{{syntax:'<number>';inherits:true;initial-value:{:.3}}}\n",
        clamp_f64(b0.surface_glow, 0.0, 1.0)
    ));

    // 2. Scroll-driven palette & intensity timeline across all probed scroll stops
    css.push_str("@keyframes click-sh-dive{\n");
    for band in bands {
        let ca_op = norm_ca(band.caustic_energy, band.pct);
        let s0 = adj_stop(band.stops[0], band.accent, ca_op);
        let s1 = adj_stop(band.stops[1], band.accent, ca_op);
        let s2 = adj_stop(band.stops[2], band.accent, ca_op);
        let s3 = adj_stop(band.stops[3], band.accent, ca_op);
        let s4 = adj_stop(band.stops[4], band.accent, ca_op);
        css.push_str(&format!(
            "  {}%{{--cs-0:rgb({},{},{});--cs-1:rgb({},{},{});--cs-2:rgb({},{},{});--cs-3:rgb({},{},{});--cs-4:rgb({},{},{});--cs-ac:rgb({},{},{});--cs-ca:{:.3};--cs-sf:{:.3}}}\n",
            band.pct,
            s0.0, s0.1, s0.2,
            s1.0, s1.1, s1.2,
            s2.0, s2.1, s2.2,
            s3.0, s3.1, s3.2,
            s4.0, s4.1, s4.2,
            band.accent.0, band.accent.1, band.accent.2,
            ca_op,
            clamp_f64(band.surface_glow, 0.0, 1.0),
        ));
    }
    css.push_str("}\n");

    // 3. Base stage container + Layer 1 (exact 5-stop vertical gradient + accent-derived top sheen)
    css.push_str(
        ".click-sh{position:absolute;inset:0;z-index:-1;overflow:hidden;pointer-events:none;contain:strict;isolation:isolate}\n\
         .click-sh-depth{position:absolute;inset:0;background:linear-gradient(180deg,var(--cs-0) 0%,var(--cs-1) 25%,var(--cs-2) 50%,var(--cs-3) 75%,var(--cs-4) 100%)}\n\
         .click-sh-surface{position:absolute;inset:0;background:radial-gradient(ellipse 96% 48% at 50% -6%,color-mix(in srgb,var(--cs-ac) 42%,transparent) 0%,transparent 72%);opacity:calc(var(--cs-sf) * 0.045);mix-blend-mode:screen}\n\
         @supports (animation-timeline:scroll()){\n\
           .click-sh{animation:click-sh-dive linear both;animation-timeline:scroll(root)}\n\
         }\n"
    );

    html.push_str("<div class=\"click-sh\" aria-hidden=\"true\">");
    html.push_str("<div class=\"click-sh-depth\"></div>");
    html.push_str("<div class=\"click-sh-surface\"></div>");

    // 4. Layer 2: Broad-ribbon, GPU-composited (`transform: translate3d`) optical caustics
    //    - 4-5x larger cells (`baseFrequency=0.0028/0.0036`, 1024px tile, soft Gaussian blur) matching flowing ribbons
    //    - Pure neutral grayscale SVG tinted strictly by captured `--cs-ac` (zero hardcoded hues!)
    //    - Vertical mask fades caustics smoothly out toward the upper surface (hero & resurfacing stay serene!)
    //    - Animates strictly via `transform: translate3d(...)` -> 100% GPU compositor, zero repaints!
    //    - `.click-sh-caustic` alone is large enough for any angle. Each layer then narrows to the area its own angle and
    //      travel sweep: viewport box rotated by -14deg (cos .9703, sin .2419) or 22deg (cos .9272, sin .3746), plus one tile.
    //      At 1920x1080 that is 3154x1518 instead of 5888x5888, about 1/7 of the layer memory.
    if has_caustics {
        css.push_str(
            ".click-sh-caustics{position:absolute;inset:0;overflow:hidden;mix-blend-mode:screen;opacity:var(--cs-ca);-webkit-mask-image:linear-gradient(180deg,rgba(0,0,0,0.16) 0%,rgba(0,0,0,0.68) 28%,#000 60%,rgba(0,0,0,0.45) 100%);mask-image:linear-gradient(180deg,rgba(0,0,0,0.16) 0%,rgba(0,0,0,0.68) 28%,#000 60%,rgba(0,0,0,0.45) 100%)}\n\
             .click-sh-caustic-tint{position:absolute;inset:0;background:var(--cs-ac);mix-blend-mode:multiply;opacity:0.88}\n\
             .click-sh-caustic{position:absolute;top:calc(-50vmax - 1024px);left:calc(-50vmax - 1024px);width:calc(200vmax + 2048px);height:calc(200vmax + 2048px);background-repeat:repeat;mix-blend-mode:screen;will-change:transform}\n\
             .click-sh-caustic--a{background-image:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='1024' height='1024'%3E%3Cfilter id='f' x='0' y='0' width='100%25' height='100%25'%3E%3CfeTurbulence type='turbulence' baseFrequency='0.0052' numOctaves='2' seed='7' stitchTiles='stitch'/%3E%3CfeColorMatrix values='-2.2 0 0 0 .84 -2.2 0 0 0 .84 -2.2 0 0 0 .84 0 0 0 0 1'/%3E%3CfeComponentTransfer%3E%3CfeFuncR type='gamma' exponent='2.4'/%3E%3CfeFuncG type='gamma' exponent='2.4'/%3E%3CfeFuncB type='gamma' exponent='2.4'/%3E%3C/feComponentTransfer%3E%3CfeGaussianBlur stdDeviation='0.6'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23f)'/%3E%3C/svg%3E\");background-size:1024px 1024px;width:calc(97.2vw + 24.4vh + 1024px);height:calc(24.4vw + 97.2vh);left:calc(50% - 48.6vw - 12.2vh - 1024px);top:calc(50% - 12.2vw - 48.6vh);transform-origin:calc(100% - 48.6vw - 12.2vh) 50%;animation:click-sh-ca-a 115s linear infinite}\n\
             .click-sh-caustic--b{background-image:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='896' height='896'%3E%3Cfilter id='f' x='0' y='0' width='100%25' height='100%25'%3E%3CfeTurbulence type='turbulence' baseFrequency='0.0068' numOctaves='2' seed='19' stitchTiles='stitch'/%3E%3CfeColorMatrix values='-2.2 0 0 0 .84 -2.2 0 0 0 .84 -2.2 0 0 0 .84 0 0 0 0 1'/%3E%3CfeComponentTransfer%3E%3CfeFuncR type='gamma' exponent='2.4'/%3E%3CfeFuncG type='gamma' exponent='2.4'/%3E%3CfeFuncB type='gamma' exponent='2.4'/%3E%3C/feComponentTransfer%3E%3CfeGaussianBlur stdDeviation='0.5'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23f)'/%3E%3C/svg%3E\");background-size:896px 896px;width:calc(93vw + 37.6vh + 896px);height:calc(37.6vw + 93vh);left:calc(50% - 46.5vw - 18.8vh);top:calc(50% - 18.8vw - 46.5vh);transform-origin:calc(46.5vw + 18.8vh) 50%;opacity:0.54;animation:click-sh-ca-b 86s linear infinite}\n\
             @keyframes click-sh-ca-a{from{transform:rotate(-14deg) translate3d(0,0,0)}to{transform:rotate(-14deg) translate3d(1024px,0,0)}}\n\
             @keyframes click-sh-ca-b{from{transform:rotate(22deg) translate3d(0,0,0)}to{transform:rotate(22deg) translate3d(-896px,0,0)}}\n"
        );
        html.push_str("<div class=\"click-sh-caustics\"><div class=\"click-sh-caustic click-sh-caustic--a\"></div><div class=\"click-sh-caustic click-sh-caustic--b\"></div><div class=\"click-sh-caustic-tint\"></div></div>");
    }

    // 5. Layer 3: Scroll-keyed spatial residual band overlays (localized glows, seabed ridges, resting shapes)
    let mut has_any_band = false;
    for (bi, band) in bands.iter().enumerate() {
        if band.residual_rel.is_empty() {
            continue;
        }
        has_any_band = true;
        assets.push(band.residual_rel.clone());
        let p = band.pct;
        let lo = p.saturating_sub(16);
        let hi = (p + 16).min(100);
        let op = clamp_f64(band.residual_strength, 0.88, 1.00);
        html.push_str(&format!(
            "<img class=\"click-sh-band click-sh-band-{}\" src=\"{}\" alt=\"\" width=\"640\" height=\"360\" loading=\"lazy\" decoding=\"async\" fetchpriority=\"low\"/>",
            bi, band.residual_rel
        ));
        if p == 0 {
            css.push_str(&format!(
                "@keyframes click-sh-b-{}{{0%{{opacity:{:.2}}}{}%{{opacity:0}}100%{{opacity:0}}}}\n",
                bi, op, hi
            ));
        } else if p >= 100 {
            css.push_str(&format!(
                "@keyframes click-sh-b-{}{{0%{{opacity:0}}{}%{{opacity:0}}100%{{opacity:{:.2}}}}}\n",
                bi, lo, op
            ));
        } else {
            css.push_str(&format!(
                "@keyframes click-sh-b-{}{{0%{{opacity:0}}{}%{{opacity:0}}{}%{{opacity:{:.2}}}{}%{{opacity:0}}100%{{opacity:0}}}}\n",
                bi, lo, p, op, hi
            ));
        }
        css.push_str(&format!(
            "@supports (animation-timeline:scroll()){{.click-sh-band-{}{{animation:click-sh-b-{} linear both;animation-timeline:scroll(root)}}}}\n",
            bi, bi
        ));
    }
    if has_any_band {
        css.push_str(".click-sh-band{position:absolute;inset:0;width:100%!important;height:100%!important;max-width:none!important;object-fit:cover!important;opacity:0;pointer-events:none}\n");
    }

    // 6. Layer 4: Signal-gated rising specular particles & ambient motes (tinted by captured `--cs-ac`, zero hardcoded hues!)
    if has_particles {
        css.push_str(
            ".click-sh-bubbles,.click-sh-snow{position:absolute;inset:0;pointer-events:none}\n\
             .click-sh-bubbles i{position:absolute;bottom:-18px;border-radius:50%;border:1px solid color-mix(in srgb,var(--cs-ac) 34%,rgba(255,255,255,0.22));background:radial-gradient(circle at 32% 30%,rgba(255,255,255,0.52) 0%,color-mix(in srgb,var(--cs-ac) 16%,transparent) 38%,transparent 68%);opacity:0;will-change:transform,opacity;animation:click-sh-rise var(--d,46s) linear infinite var(--dl,0s),click-sh-sway var(--sd,6.5s) ease-in-out infinite alternate}\n\
             @keyframes click-sh-rise{0%{opacity:0;transform:translate3d(0,0,0)}8%{opacity:.38}88%{opacity:.26}100%{opacity:0;transform:translate3d(0,-106vh,0)}}\n\
             @keyframes click-sh-sway{from{translate:-5px 0}to{translate:5px 0}}\n\
             .click-sh-snow i{position:absolute;border-radius:50%;background:color-mix(in srgb,var(--cs-ac) 35%,rgba(255,255,255,0.5));opacity:0;will-change:transform,opacity;animation:click-sh-drift var(--d,68s) linear infinite var(--dl,0s)}\n\
             @keyframes click-sh-drift{0%{opacity:0;transform:translate3d(0,0,0)}12%{opacity:.24}88%{opacity:.18}100%{opacity:0;transform:translate3d(14vw,18vh,0)}}\n"
        );
        let bubbles: [(f64, usize, usize, i32, f64); 8] = [
            (7.5,  6, 48, -6,  5.8),
            (16.2, 4, 58, -22, 6.9),
            (28.4, 8, 42, -14, 7.2),
            (41.8, 5, 64, -31, 6.1),
            (58.6, 7, 46, -19, 7.6),
            (72.1, 4, 54, -9,  5.4),
            (84.5, 9, 52, -27, 8.1),
            (93.0, 5, 60, -37, 6.4),
        ];
        html.push_str("<div class=\"click-sh-bubbles\">");
        for (left, sz, dur, delay, sway) in bubbles {
            html.push_str(&format!(
                "<i style=\"left:{:.1}%;width:{}px;height:{}px;--d:{}s;--dl:{}s;--sd:{:.1}s\"></i>",
                left, sz, sz, dur, delay, sway
            ));
        }
        html.push_str("</div>");

        html.push_str("<div class=\"click-sh-snow\">");
        for i in 0..12usize {
            let left = ((i * 61 + 8) % 88) + 4;
            let top = ((i * 37 + 11) % 76) + 8;
            let sz = 1.6 + ((i % 3) as f64) * 0.7;
            let dur = 58 + ((i * 9) % 34);
            let delay = -((i * 11 + 5) as i32);
            html.push_str(&format!(
                "<i style=\"left:{}%;top:{}%;width:{:.1}px;height:{:.1}px;--d:{}s;--dl:{}s\"></i>",
                left, top, sz, sz, dur, delay
            ));
        }
        html.push_str("</div>");
    }

    // 7. Signal-gated ambient overhead shadow sweep (neutral darkening, zero hardcoded hue)
    if has_shadow {
        css.push_str(
            ".click-sh-shadow{position:absolute;top:-12%;left:-50%;width:58vw;height:64vh;border-radius:50%;background:radial-gradient(ellipse at 50% 50%,rgba(0,0,0,0.16) 0%,rgba(0,0,0,0.05) 48%,transparent 74%);filter:blur(32px);opacity:0;will-change:transform,opacity;animation:click-sh-sweep 48s linear infinite}\n\
             @keyframes click-sh-sweep{0%,52%{opacity:0;transform:translate3d(0,0,0)}60%{opacity:.85}86%{opacity:.78}96%,100%{opacity:0;transform:translate3d(210vw,0,0)}}\n"
        );
        html.push_str("<div class=\"click-sh-shadow\"></div>");
    }

    // 8. Neutral radial vignette + TRUE static `prefers-reduced-motion: reduce` fallback (stops ALL animations incl. scroll-driven!)
    let vig_alpha = clamp_f64(vignette, 0.10, 0.42);
    css.push_str(&format!(
        ".click-sh-vig{{position:absolute;inset:0;background:radial-gradient(ellipse 84% 78% at 50% 50%,transparent 42%,rgba(0,0,0,{:.3}) 100%)}}\n\
         @media (max-width:767px){{.click-sh-caustic--b,.click-sh-shadow{{display:none}}}}\n\
         @media (prefers-reduced-motion:reduce){{.click-sh,.click-sh-caustic,.click-sh-band,.click-sh-bubbles i,.click-sh-snow i,.click-sh-shadow{{animation:none!important}}.click-sh-band,.click-sh-bubbles,.click-sh-snow,.click-sh-shadow{{display:none}}}}\n",
        vig_alpha
    ));
    html.push_str("<div class=\"click-sh-vig\"></div>");
    html.push_str("</div>");

    ShaderStageResult {
        html,
        css,
        needs_media_csp: false,
        mode: "scroll-shader".to_string(),
        assets_written: assets,
    }
}

/// Build a true seamless forward crossfade loop (tail-to-head alpha blend, ZERO reverse ping-pong!)
/// from `frames` (each `w*h*3` RGB24 bytes). If `frames.len() >= 12`, blends the final `xfade_n`
/// frames smoothly into the initial `xfade_n` frames so the loop wraps without a cut.
pub fn build_forward_xfade_frames(frames: &[Vec<u8>], xfade_n: usize) -> Vec<Vec<u8>> {
    if frames.len() <= xfade_n * 2 || xfade_n == 0 {
        return frames.to_vec();
    }
    let keep = frames.len() - xfade_n;
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(keep);
    for i in 0..keep {
        if i < xfade_n {
            // Smoothly blend tail frame `keep + i` -> head frame `i` across `0..xfade_n`
            let alpha = ((i + 1) as f64) / ((xfade_n + 1) as f64);
            let head = &frames[i];
            let tail = &frames[keep + i];
            let len = head.len().min(tail.len());
            let mut blended = vec![0u8; len];
            for k in 0..len {
                let v = (tail[k] as f64) * (1.0 - alpha) + (head[k] as f64) * alpha;
                blended[k] = clamp_u8(v);
            }
            out.push(blended);
        } else {
            out.push(frames[i].clone());
        }
    }
    out
}

/// Copy a finished media file to `public/_click/stage-<8 hex of its content>.<ext>` and return its URL.
/// `/_click/*` is cached for a year as immutable, so changed pixels must always get a new name.
fn publish_stage_media(tmp_file: &str, out_dir: &str, ext: &str) -> Option<String> {
    let bytes = std::fs::read(tmp_file).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let hex = std::crypto::sha256::hex(&bytes);
    let name = format!("stage-{}.{}", &hex[..8], ext);
    let rel = format!("public/_click/{}", name);
    if check_no_symlink_ancestors(out_dir, rel.as_str()).is_err() {
        return None;
    }
    let dest = format!("{}/{}", out_dir.trim_end_matches('/'), rel);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    let mut f = opts.open(dest.as_str()).ok()?;
    f.write_all(&bytes).ok()?;
    Some(format!("/_click/{}", name))
}

/// True only for file names this adapter writes (`stage-<8 hex>.webp|png`) or wrote before content hashing.
fn is_generated_stage_media(name: &str) -> bool {
    if matches!(name, "stage-canvas.webp" | "stage-canvas-still.webp") {
        return true;
    }
    let Some(rest) = name.strip_prefix("stage-") else { return false; };
    let Some(stem) = rest.strip_suffix(".webp").or_else(|| rest.strip_suffix(".png")) else { return false; };
    if let Some(pct) = stem.strip_prefix("band-") {
        return !pct.is_empty() && pct.len() <= 3 && pct.bytes().all(|b| b.is_ascii_digit());
    }
    stem.len() == 8 && stem.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Remove stage media of an earlier capture that the new stage no longer uses.
fn prune_stale_stage_media(stage_dir: &str, keep: &[String]) {
    let Ok(entries) = std::fs::read_dir(std::path::Path::new(stage_dir)) else { return; };
    for entry in entries {
        let Ok(ent) = entry else { continue; };
        let name = ent.file_name().to_string_lossy().to_string();
        let url = format!("/_click/{}", name);
        if is_generated_stage_media(name.as_str()) && !keep.contains(&url) {
            let _ = std::fs::remove_file(&format!("{}/{}", stage_dir, name));
        }
    }
}

fn is_under_shared_tmp(canon: &str) -> bool {
    let low = port_render::strip_windows_verbatim_prefix(canon);
    if low == "/tmp" || low.starts_with("/tmp/")
        || low == "/private/tmp" || low.starts_with("/private/tmp/")
        || low == "/var/tmp" || low.starts_with("/var/tmp/")
        || low == "/private/var/tmp" || low.starts_with("/private/var/tmp/")
    {
        return true;
    }
    if let Ok(td) = std::fs::canonicalize(std::env::temp_dir()) {
        let tds = port_render::strip_windows_verbatim_prefix(td.to_string_lossy().as_ref());
        let td_trim = tds.trim_end_matches('/');
        if !td_trim.is_empty() && (low == td_trim || low.starts_with(&format!("{}/", td_trim))) {
            return true;
        }
    }
    false
}

/// Accept a `node_modules` folder only if it exists, is not under `/tmp` or `$TMPDIR`,
/// is not a symlink, and is not world-writable on Unix (RT-04).
fn is_safe_node_module_dir(dir: &str) -> Option<String> {
    if dir.is_empty() || dir.contains('\0') {
        return None;
    }
    let meta = std::fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o002) != 0 {
            return None;
        }
    }
    let canon = port_render::strip_windows_verbatim_prefix(std::fs::canonicalize(dir).ok()?.to_string_lossy().as_ref());
    if is_under_shared_tmp(canon.as_str()) {
        return None;
    }
    Some(canon)
}

/// Folders that may hold a trusted `playwright`: filtered `NODE_PATH` entries plus trusted user/system npm roots.
/// Rejects `/tmp`, `$TMPDIR`, symlinks, and world-writable directories (RT-04).
pub(crate) fn node_module_dirs() -> Vec<String> {
    let mut dirs: Vec<String> = Vec::new();
    let mut raw_candidates: Vec<String> = Vec::new();
    if let Ok(np) = std::env::var("NODE_PATH") {
        for p in std::env::split_paths(np.as_str()) {
            let d = p.to_string_lossy().to_string();
            if !d.is_empty() { raw_candidates.push(d); }
        }
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Ok(home) = std::env::var(var) {
            raw_candidates.push(format!("{}/dev/node_modules", home));
            raw_candidates.push(format!("{}/node_modules", home));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        raw_candidates.push(format!("{}/npm/node_modules", appdata));
    }
    for fixed in ["/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules", "/usr/lib/node_modules"] {
        raw_candidates.push(fixed.to_string());
    }
    for c in raw_candidates {
        if let Some(safe) = is_safe_node_module_dir(c.as_str()) {
            if !dirs.contains(&safe) {
                dirs.push(safe);
            }
        }
    }
    dirs
}

/// Validate a browser binary path (including `CHROME_PATH`): must be an absolute regular executable
/// not inside `/tmp` and not writable by group or others on Unix (RT-04).
fn validate_chrome_binary(path: &str) -> Option<String> {
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    let p = std::path::Path::new(path);
    if !p.is_absolute() {
        return None;
    }
    let canon = std::fs::canonicalize(p).ok()?;
    let canon_str = port_render::strip_windows_verbatim_prefix(canon.to_string_lossy().as_ref());
    if is_under_shared_tmp(canon_str.as_str()) {
        return None;
    }
    let meta = std::fs::metadata(&canon).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if (mode & 0o111) == 0 || (mode & 0o022) != 0 {
            return None;
        }
    }
    Some(canon_str)
}

pub(crate) fn find_safe_chrome_bin() -> String {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(env_bin) = std::env::var("CHROME_PATH") {
        if !env_bin.trim().is_empty() {
            candidates.push(env_bin.trim().to_string());
        }
    }
    for fixed in [
        "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/microsoft-edge",
        "/snap/bin/chromium",
    ] {
        candidates.push(fixed.to_string());
    }
    #[cfg(windows)]
    {
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(r) = std::env::var(var) {
                candidates.push(format!("{}\\Google\\Chrome\\Application\\chrome.exe", r));
                candidates.push(format!("{}\\Chromium\\Application\\chrome.exe", r));
                candidates.push(format!("{}\\Microsoft\\Edge\\Application\\msedge.exe", r));
            }
        }
    }
    for c in candidates {
        if let Some(valid) = validate_chrome_binary(c.as_str()) {
            return valid;
        }
    }
    String::new()
}

/// Quote a string as a JavaScript literal.
fn js_string(s: &str) -> String {
    serde_json::to_string(&s.to_string()).unwrap_or_else(|_| "\"\"".to_string())
}

fn run_stage_probe(js_path: &str, phase: &str, timeout_secs: u64) -> bool {
    let clean_js = port_render::strip_windows_verbatim_prefix(js_path);
    if !is_safe_tool_path(clean_js.as_str()) {
        return false;
    }
    let mut cmd = Command::new("node");
    cmd.env_remove("NODE_PATH")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    cmd.arg("--").arg(clean_js.as_str()).arg(phase);
    port_render::run_cmd_timeout(cmd, timeout_secs).map(|o| o.status.success()).unwrap_or(false)
}

/// Largest mean RGB difference between two frames over the five vertical bands.
fn max_stop_delta(a: &FrameMetrics, b: &FrameMetrics) -> f64 {
    let mut max_d = 0.0f64;
    for s in 0..5 {
        let p = a.stops[s];
        let q = b.stops[s];
        let d = ((p.0 as f64 - q.0 as f64).abs() + (p.1 as f64 - q.1 as f64).abs() + (p.2 as f64 - q.2 as f64).abs()) / 3.0;
        if d > max_d { max_d = d; }
    }
    max_d
}

/// Probe a live decorative WebGL/2D `<canvas>` stage (targeting the exact `stage_cls` when known)
/// across scroll depths and temporal frames, compiling scroll-reactive shaders into a zero-JS
/// GPU-composited shader stage and single-scene canvases into a seamless forward crossfade loop.
pub fn capture_and_adapt_shader_stage(url: &str, out_dir: &str, stage_cls: &str) -> Option<ShaderStageResult> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return None;
    }
    let allowed_origin = crate::port::origin_of(url);
    if allowed_origin.is_empty() {
        return None;
    }
    let (lookup_host, _port, pinned_ip) = crate::port::check_url_for_browser(url, allowed_origin.as_str()).ok()?;
    let pinned_ip_rule = match pinned_ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{}]", v6),
    };
    let resolver_rules = format!("MAP {} {}, MAP * ~NOTFOUND", lookup_host, pinned_ip_rule);

    if check_no_symlink_ancestors(out_dir, "public/_click").is_err() {
        return None;
    }
    let stage_dir = format!("{}/public/_click", out_dir);
    let _ = std::fs::create_dir_all(stage_dir.as_str());
    // Re-check after mkdir in case of race/symlink
    if check_no_symlink_ancestors(out_dir, "public/_click").is_err() {
        return None;
    }
    // Removed again on every return path when `scratch` goes out of scope
    let scratch = port_render::create_scratch_dir("click-shader")?;
    let tmp_dir = scratch.path.clone();
    if !is_safe_tool_path(tmp_dir.as_str()) {
        return None;
    }

    // Offscreen sandboxed Chromium GPU WebGL2 probe targeting the exact detected fixed stage class!
    // Resolves playwright strictly from vetted non-world-writable directories (NEVER bare require from temp dir),
    // pins DNS via --host-resolver-rules, and blocks off-origin/non-http(s) requests & redirects (RT-02, RT-04).
    let module_dirs = serde_json::to_string(&node_module_dirs()).unwrap_or_else(|_| "[]".to_string());
    let safe_chrome = find_safe_chrome_bin();
    let node_script = format!(
        "const fs=require('fs'),os=require('os'),path=require('path');\n\
const outDir = {};\n\
const moduleDirs = {};\n\
const wantedCls = {};\n\
const allowedOrigin = {};\n\
const resolverRules = {};\n\
const safeChromeBin = {};\n\
const phase = process.argv[2] || 'probe';\n\
const tmpReal = (() => {{ try {{ return fs.realpathSync(os.tmpdir()); }} catch {{ return os.tmpdir(); }} }})();\n\
const inSharedTmp = (p) => {{\n\
  const r = (() => {{ try {{ return fs.realpathSync(p); }} catch {{ return path.resolve(p); }} }})();\n\
  return r === '/tmp' || r.startsWith('/tmp/') || r === '/private/tmp' || r.startsWith('/private/tmp/') || r === '/var/tmp' || r.startsWith('/var/tmp/') || r === tmpReal || r.startsWith(tmpReal + path.sep);\n\
}};\n\
let pw;\n\
const pwNames = ['playwright', 'playwright-core'];\n\
for (const d of moduleDirs) {{\n\
  if (!d || !path.isAbsolute(d) || inSharedTmp(d)) continue;\n\
  for (const n of pwNames) {{\n\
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
const angleArg = process.platform === 'darwin' ? '--use-angle=metal' : (process.platform === 'win32' ? '--use-angle=d3d11' : '--use-angle=swiftshader');\n\
(async()=>{{ const launchOpts = {{headless:true,chromiumSandbox:true,args:['--use-gl=angle',angleArg,'--enable-webgl','--ignore-gpu-blocklist','--proxy-server=direct://','--host-resolver-rules=' + resolverRules]}}; if (safeChromeBin && fs.existsSync(safeChromeBin)) launchOpts.executablePath = safeChromeBin;\n\
const b=await pw.chromium.launch(launchOpts);\n\
const ctx=await b.newContext({{viewport:{{width:1280,height:720}},deviceScaleFactor:1,userAgent:'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'}});\n\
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
const page=await ctx.newPage();\n\
const shot = name => page.screenshot({{path:path.join(outDir,name),type:'png'}});\n\
await page.goto({},{{waitUntil:'networkidle',timeout:30000}});\n\
try {{ const finalU = new URL(page.url()); if ((finalU.protocol !== 'http:' && finalU.protocol !== 'https:') || finalU.origin.toLowerCase() !== allowedOrigin) {{ await b.close(); process.exit(4); }} }} catch {{ await b.close(); process.exit(4); }}\n\
await page.waitForTimeout(2400);\n\
const stageInfo = await page.evaluate((cls) => {{\n\
  const qsa = (s) => Array.prototype.slice.call(Document.prototype.querySelectorAll.call(document, s));\n\
  let target = null;\n\
  if (cls) {{\n\
    target = qsa('body *').find(el => el.classList && DOMTokenList.prototype.contains.call(el.classList, cls));\n\
  }}\n\
  if (!target) {{\n\
    target = qsa('body div[aria-hidden=\"true\"]').find(d => {{\n\
      const cs = getComputedStyle(d);\n\
      return cs.position === 'fixed' && Element.prototype.querySelector.call(d, 'canvas');\n\
    }});\n\
  }}\n\
  if (!target || !Element.prototype.querySelector.call(target, 'canvas')) return null;\n\
  Element.prototype.setAttribute.call(target, 'data-click-cap-stage','1');\n\
  const mh = Number(document.documentElement.scrollHeight) - Number(window.innerHeight);\n\
  return {{ maxScroll: Number.isFinite(mh) && mh > 0 ? mh : 0 }};\n\
}}, wantedCls);\n\
if (!stageInfo) {{ await b.close(); process.exit(3); }}\n\
await page.addStyleTag({{content:'body > *:not(:has([data-click-cap-stage])):not([data-click-cap-stage]){{visibility:hidden!important;pointer-events:none!important}} [data-click-cap-stage]{{visibility:visible!important;z-index:99999!important}}'}});\n\
await page.waitForTimeout(350);\n\
await page.evaluate(() => window.scrollTo(0, 0));\n\
if (phase === 'loop') {{\n\
  await page.waitForTimeout(900);\n\
  for (let f=0;f<30;f++) {{\n\
    await shot(`lp_${{String(f).padStart(3,'0')}}.png`);\n\
    await page.waitForTimeout(66);\n\
  }}\n\
  await b.close();\n\
  return;\n\
}}\n\
// Stationary y=0 time-drift baseline (4 samples across 2.85s) so periodic loops never look scroll-reactive\n\
for (let s=0;s<4;s++) {{\n\
  await shot(`s_${{s}}.png`);\n\
  if (s < 3) await page.waitForTimeout(950);\n\
}}\n\
const pcts = [0, 17, 33, 50, 67, 83, 100];\n\
for (let i=0;i<pcts.length;i++) {{\n\
  const y = Math.round((stageInfo.maxScroll * pcts[i]) / 100);\n\
  await page.evaluate((yy) => window.scrollTo(0, yy), y);\n\
  await page.waitForTimeout(950);\n\
  await shot(`b_${{i}}.png`);\n\
}}\n\
const midY = Math.round(stageInfo.maxScroll * 0.40);\n\
await page.evaluate((yy) => window.scrollTo(0, yy), midY);\n\
await page.waitForTimeout(550);\n\
for (let t=0;t<4;t++) {{\n\
  await shot(`t_${{t}}.png`);\n\
  await page.waitForTimeout(260);\n\
}}\n\
// Return to y=0 to measure pure time-drift baseline vs true scroll reactivity\n\
await page.evaluate(() => window.scrollTo(0, 0));\n\
await page.waitForTimeout(900);\n\
await shot('b_check0.png');\n\
await b.close(); }})().catch(e=>{{console.error(e);process.exit(1);}});\n",
        js_string(tmp_dir.as_str()),
        module_dirs,
        js_string(stage_cls),
        js_string(allowed_origin.as_str()),
        js_string(resolver_rules.as_str()),
        js_string(safe_chrome.as_str()),
        js_string(url)
    );

    let js_path = format!("{}/probe.js", tmp_dir);
    std::fs::write(js_path.as_str(), node_script.as_bytes()).ok()?;
    if !run_stage_probe(js_path.as_str(), "probe", 75) {
        return None;
    }

    // Decode all 7 scroll-depth frames at 640x360 in pure Clack
    let w: usize = 640;
    let h: usize = 360;
    let pcts: [usize; 7] = [0, 17, 33, 50, 67, 83, 100];
    let mut band_rgbs: Vec<Vec<u8>> = Vec::new();
    let mut metrics: Vec<FrameMetrics> = Vec::new();
    for i in 0..7usize {
        let rgb = decode_png_rgb24(&format!("{}/b_{}.png", tmp_dir, i), w, h)?;
        metrics.push(analyze_rgb24_frame(&rgb, w, h));
        band_rgbs.push(rgb);
    }

    let mut scroll_delta = 0.0f64;
    for i in 1..metrics.len() {
        scroll_delta = scroll_delta.max(max_stop_delta(&metrics[0], &metrics[i]));
    }

    let mut t_frames: Vec<Vec<u8>> = Vec::new();
    for t in 0..4usize {
        if let Some(buf) = decode_png_rgb24(&format!("{}/t_{}.png", tmp_dir, t), w, h) {
            t_frames.push(buf);
        }
    }

    // Measure round-trip return delta at y=0 so time-animated canvases are NEVER mistaken for scroll-reactive shaders!
    let return_delta = if let Some(chk_rgb) = decode_png_rgb24(&format!("{}/b_check0.png", tmp_dir), w, h) {
        max_stop_delta(&metrics[0], &analyze_rgb24_frame(&chk_rgb, w, h))
    } else {
        scroll_delta
    };
    // Compute maximum stationary time-drift across y=0 baseline samples (`s_0..s_3`) and 40% samples (`t_0..t_3`)
    let mut stat_metrics: Vec<FrameMetrics> = Vec::new();
    for si in 0..4usize {
        if let Some(srgb) = decode_png_rgb24(&format!("{}/s_{}.png", tmp_dir, si), w, h) {
            stat_metrics.push(analyze_rgb24_frame(&srgb, w, h));
        }
    }
    let mut t_metrics: Vec<FrameMetrics> = Vec::new();
    for tf in &t_frames {
        t_metrics.push(analyze_rgb24_frame(tf, w, h));
    }
    let mut time_baseline = 0.0f64;
    for group in [&stat_metrics, &t_metrics] {
        for a_i in 0..group.len() {
            for b_i in (a_i + 1)..group.len() {
                time_baseline = time_baseline.max(max_stop_delta(&group[a_i], &group[b_i]));
            }
        }
    }

    // Emit Scroll-Driven Zero-JS GPU Shader Stage ONLY when genuinely scroll-reactive (exceeds stationary time-drift & returns at y=0!)
    if is_true_scroll_reactive(scroll_delta, time_baseline, return_delta) {
        let (temporal_delta, has_pinpoint_specks) = measure_temporal_motion(&t_frames, w, h);
        let has_caustics = detect_organic_caustics(&metrics, temporal_delta);
        let avg_luma = metrics.iter().map(|m| m.avg_luma).sum::<f64>() / (metrics.len() as f64).max(1.0);
        let avg_vig = metrics.iter().map(|m| m.vignette).sum::<f64>() / (metrics.len() as f64).max(1.0);

        let mut bands: Vec<ShaderBand> = Vec::new();
        for i in 0..7usize {
            let m = &metrics[i];
            let mut residual_rel = String::new();
            let mut residual_strength = 0.0f64;

            if m.grid_residual_rms >= 2.05 && m.grid_max_delta >= 5.5 {
                let rgba = build_spatial_residual_rgba(&band_rgbs[i], w, h, m);
                let tmp_raw = format!("{}/res_{}.rgba", tmp_dir, i);
                let tmp_webp = format!("{}/res_{}.webp", tmp_dir, i);
                if encode_rgba_to_webp(&rgba, w, h, tmp_raw.as_str(), tmp_webp.as_str(), 72) {
                    if let Some(rel) = publish_stage_media(tmp_webp.as_str(), out_dir, "webp") {
                        residual_rel = rel;
                        residual_strength = clamp_f64(0.92 + (m.grid_residual_rms - 2.05) * 0.04, 0.92, 1.00);
                    }
                }
            }

            bands.push(ShaderBand {
                pct: pcts[i],
                stops: m.stops,
                accent: m.accent,
                caustic_energy: m.caustic_energy,
                surface_glow: m.surface_glow,
                residual_rel,
                residual_strength,
            });
        }

        // Gate every ambient effect strictly on detected signal (zero hardcoded ocean effects for non-ocean canvases!)
        let has_particles = has_pinpoint_specks && has_caustics;
        let has_shadow = has_caustics && avg_luma < 85.0 && temporal_delta >= 0.08;
        let stage = build_scroll_shader_stage(&bands, avg_vig, has_caustics, has_particles, has_shadow);
        prune_stale_stage_media(stage_dir.as_str(), &stage.assets_written);
        return Some(stage);
    }

    // Non-scroll-reactive single-scene canvas: build a TRUE seamless forward crossfade loop (ZERO ping-pong reverse!)
    // from 30 dedicated loop frames, else fall back to the temporal sample frames
    let lw: usize = 960;
    let lh: usize = 540;
    let mut loop_rgbs: Vec<Vec<u8>> = Vec::new();
    if run_stage_probe(js_path.as_str(), "loop", 60) {
        for f in 0..30usize {
            if let Some(buf) = decode_png_rgb24(&format!("{}/lp_{:03}.png", tmp_dir, f), lw, lh) {
                loop_rgbs.push(buf);
            }
        }
    }
    let has_loop = loop_rgbs.len() >= 18;
    let (fw, fh) = if has_loop { (lw, lh) } else { (w, h) };
    let blended = if has_loop { build_forward_xfade_frames(&loop_rgbs, 6) } else { t_frames };

    let still_webp = format!("{}/still.webp", tmp_dir);
    let anim_webp = format!("{}/anim.webp", tmp_dir);
    let b0_png = format!("{}/b_0.png", tmp_dir);
    let mut cw = Command::new("cwebp");
    cw.args(["-quiet", "-q", "82", b0_png.as_str(), "-o", still_webp.as_str()]);
    let still_ok = port_render::run_cmd_timeout(cw, 15).map(|o| o.status.success()).unwrap_or(false);

    let mut frame_pngs: Vec<String> = Vec::new();
    for (idx, fr) in blended.iter().enumerate() {
        let tmp_raw = format!("{}/xf_{:03}.rgb", tmp_dir, idx);
        let out_png = format!("{}/xf_{:03}.png", tmp_dir, idx);
        if encode_raw_to_png(fr, "rgb24", fw, fh, tmp_raw.as_str(), out_png.as_str()) {
            frame_pngs.push(out_png);
        }
    }
    if !still_ok || frame_pngs.is_empty() {
        return None;
    }

    let mut iw = Command::new("img2webp");
    let dur_ms = if frame_pngs.len() >= 12 { "67" } else { "140" };
    iw.args(["-loop", "0", "-d", dur_ms, "-lossy", "-q", "76", "-m", "4"]);
    for fp in &frame_pngs {
        iw.arg(fp.as_str());
    }
    iw.args(["-o", anim_webp.as_str()]);
    if !port_render::run_cmd_timeout(iw, 35).map(|o| o.status.success()).unwrap_or(false) {
        return None;
    }

    let still_url = publish_stage_media(still_webp.as_str(), out_dir, "webp")?;
    let anim_url = publish_stage_media(anim_webp.as_str(), out_dir, "webp")?;
    let assets_written = vec![anim_url.clone(), still_url.clone()];
    prune_stale_stage_media(stage_dir.as_str(), &assets_written);

    let html = format!(
        "<picture class=\"click-stage-pic\" aria-hidden=\"true\"><source media=\"(prefers-reduced-motion:reduce)\" srcset=\"{}\"><img class=\"click-stage-video\" src=\"{}\" alt=\"\" width=\"{}\" height=\"{}\" decoding=\"async\" fetchpriority=\"low\"/></picture>",
        still_url, anim_url, fw, fh
    );
    let css = ".click-stage-pic,.click-stage-video{position:absolute;inset:0;width:100%!important;height:100%!important;max-width:none!important;object-fit:cover!important;pointer-events:none;opacity:1}\n".to_string();
    Some(ShaderStageResult {
        html,
        css,
        needs_media_csp: false,
        mode: "forward-loop".to_string(),
        assets_written,
    })
}


#[test]
fn test_rt02_rt04_rt14_shader_hardening() {
    // RT-02: capture_and_adapt_shader_stage must reject metadata, non-http, and userinfo URLs before launching Playwright
    assert!(capture_and_adapt_shader_stage("http://169.254.169.254/latest/meta-data/", "/tmp", "").is_none());
    assert!(capture_and_adapt_shader_stage("file:///etc/passwd", "/tmp", "").is_none());
    assert!(capture_and_adapt_shader_stage("https://user:pass@example.com/", "/tmp", "").is_none());

    // RT-04: /tmp node_modules and /tmp browser binaries must be rejected
    assert!(is_safe_node_module_dir("/tmp").is_none());
    assert!(validate_chrome_binary("/tmp/evil-chrome").is_none());
    assert!(validate_chrome_binary("relative/chrome").is_none());

    // RT-14: tool paths starting with `-` or containing FFmpeg protocol `:` must be rejected
    assert!(!is_safe_tool_path("-e"));
    assert!(!is_safe_tool_path("http://127.0.0.1:8080/x.png"));
    assert!(!is_safe_tool_path("concat:/etc/passwd"));
    #[cfg(unix)]
    assert!(is_safe_tool_path("/var/folders/safe/frame.png"));
}
