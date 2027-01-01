// Seamless Astro & Next.js to Click porter written in Clack.
// Supports:
//   1. Live/SSR snapshot port: `click port https://site.example [out] [--routes /,/work,...]`
//      or `click port <astro-or-next-dir> [out] --from-url https://site.example`
//   2. Prebuilt output port: auto-detects `dist/client`, `dist`, or `out` inside local Astro/Next.js repos,
//      preserving inline/external CSS, fonts, images, media, JSON-LD, head metadata, and each page's
//      own `lang`, `dir`, class, and theme.
//   3. Direct source port: converts `.astro` and Next.js App/Pages Router `.tsx`/`.jsx` templates.
//
// Security invariants:
// - Same-origin manual redirect handling (`curl -q --globoff --max-filesize`, NO `-L`, max 5 hops);
//   rejects cross-origin redirects and private/loopback redirect targets when source is public, and always
//   refuses metadata, link-local, multicast, and disguised (octal/hex/decimal/IPv4-mapped) addresses.
// - Writes only into an empty folder or an existing Click/port output folder (unless `force`), never into
//   a folder that overlaps the source project.
// - Rejects symlinks everywhere (source root, public dir, and all walked files).
// - Sanitizes all TOML, frontmatter, and layout values against newline/control/quote/`{` injection.
// - Escapes every `{` in ported body HTML as `&#123;` so Click's `{expr}` never runs on ported text.
// - Strips executable `<script>`, `<astro-island>`/`<astro-slot>`, `on*` handlers (incl. JSX braced
//   handlers and `/`-delimited `<svg/onload=...>`), and unsafe `javascript:`/`vbscript:`/`data:` URLs.
// - 100% generic & provider-neutral (zero site-specific rules).

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::process::Command;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
const O_NOFOLLOW_FLAG: i32 = 0o100000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k"))))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly", target_os = "linux"))))]
const O_NOFOLLOW_FLAG: i32 = 0;
use crate::port_render::{self, RenderedCapture};
use crate::port_reveal;
use crate::port_shader;
use crate::security;

#[derive(Clone)]
pub struct PortOptions {
    pub from_url: String,
    pub routes_csv: String,
    pub max_pages: usize,
    pub use_sitemap: bool,
    pub use_render: bool,
    pub strict: bool,
    pub capture_canvas: bool,
    pub form_action: String,
    /// Port into a non-empty folder that Click did not create.
    pub force: bool,
}

impl PortOptions {
    pub fn defaults() -> PortOptions {
        PortOptions {
            from_url: String::new(),
            routes_csv: String::new(),
            max_pages: 0, // 0 = every discovered page
            use_sitemap: false,
            use_render: true,
            strict: false,
            capture_canvas: false,
            form_action: String::new(),
            force: false,
        }
    }
}

pub struct PortReport {
    pub framework: String,
    pub mode: String,
    pub pages_ported: usize,
    pub assets_copied: usize,
    pub scripts_stripped: usize,
    pub islands_unwrapped: usize,
    pub zero_js_widgets: usize,
    pub css_bytes: usize,
    pub warnings: Vec<String>,
    /// Behavior that has no zero-JS equivalent in the output: inert buttons, islands kept as static HTML, skipped routes.
    pub gaps: Vec<String>,
    pub out_dir: String,
}

/// File that marks a folder as port output, so an interrupted port can be run again.
const PORT_MARKER: &str = ".click-port-marker";

/// `max_pages == 0` means no limit.
fn page_limit(max_pages: usize) -> usize {
    if max_pages == 0 { usize::MAX } else { max_pages }
}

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

fn check_no_symlink_ancestors(root: &str, rel_from_root: &str) -> Result<Option<std::fs::Metadata>, String> {
    let mut meta = check_no_symlink(root)?;
    let mut cur = root.trim_end_matches('/').to_string();
    for seg in rel_from_root.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." { continue; }
        if seg == ".." {
            return Err(format!("path traversal refused: {}", rel_from_root));
        }
        cur = format!("{}/{}", cur, seg);
        meta = check_no_symlink(cur.as_str())?;
    }
    Ok(meta)
}

/// Ensure `root/rel` has no symlink parent or target, no `..` traversal, and stays strictly inside `root`.
/// Creates missing parent directories step-by-step while verifying no symlink is crossed.
fn ensure_safe_output_path(root: &str, rel: &str) -> Result<String, String> {
    if root.is_empty() || root.contains('\0') || rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(format!("invalid output path: {}/{}", root, rel));
    }
    let root_trim = root.trim_end_matches('/');
    let root_check = if root_trim.is_empty() { root } else { root_trim };
    check_no_symlink(root_check)?;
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
            match std::fs::create_dir(cur.as_str()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("mkdir {}: {}", cur, e)),
            }
            match check_no_symlink(cur.as_str())? {
                Some(meta) if meta.is_dir() => {}
                Some(_) => return Err(format!("expected directory, found file: {}", cur)),
                None => return Err(format!("directory missing after create: {}", cur)),
            }
        }
    }
    let canon_root = std::fs::canonicalize(root_check)
        .map_err(|e| format!("canonicalize {}: {}", root_check, e))?;
    if let Some((parent, _)) = cur.rsplit_once('/') {
        let canon_parent = std::fs::canonicalize(parent)
            .map_err(|e| format!("canonicalize {}: {}", parent, e))?;
        if canon_parent != canon_root && !canon_parent.starts_with(&canon_root) {
            return Err(format!("refused output path escaping '{}': {}", root, rel));
        }
    }
    Ok(cur)
}

/// Safely create a relative directory chain inside `root`, refusing symlinks and `..` escapes.
fn ensure_safe_output_dir(root: &str, rel_dir: &str) -> Result<String, String> {
    if root.is_empty() || root.contains('\0') || rel_dir.is_empty() || rel_dir.contains('\0') || rel_dir.contains('\\') {
        return Err(format!("invalid output directory: {}/{}", root, rel_dir));
    }
    let root_trim = root.trim_end_matches('/');
    let root_check = if root_trim.is_empty() { root } else { root_trim };
    check_no_symlink(root_check)?;
    let segs: Vec<&str> = rel_dir.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Ok(root_check.to_string());
    }
    let mut cur = root_trim.to_string();
    for seg in &segs {
        if *seg == "." || *seg == ".." {
            return Err(format!("path traversal refused: {}", rel_dir));
        }
        cur = format!("{}/{}", cur, seg);
        if let Some(meta) = check_no_symlink(cur.as_str())? {
            if !meta.is_dir() {
                return Err(format!("expected directory, found file: {}", cur));
            }
        } else {
            match std::fs::create_dir(cur.as_str()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("mkdir {}: {}", cur, e)),
            }
            match check_no_symlink(cur.as_str())? {
                Some(meta) if meta.is_dir() => {}
                Some(_) => return Err(format!("expected directory, found file: {}", cur)),
                None => return Err(format!("directory missing after create: {}", cur)),
            }
        }
    }
    let canon_root = std::fs::canonicalize(root_check)
        .map_err(|e| format!("canonicalize {}: {}", root_check, e))?;
    let canon_dir = std::fs::canonicalize(cur.as_str())
        .map_err(|e| format!("canonicalize {}: {}", cur, e))?;
    if canon_dir != canon_root && !canon_dir.starts_with(&canon_root) {
        return Err(format!("refused output directory escaping '{}': {}", root, rel_dir));
    }
    Ok(cur)
}

/// Write `bytes` to `root/rel`, refusing any symlink ancestor/leaf or directory escape (RT-11).
fn write_safe_output(root: &str, rel: &str, bytes: &[u8]) -> Result<(), String> {
    let dest = ensure_safe_output_path(root, rel)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    let mut f = opts.open(dest.as_str()).map_err(|e| format!("write {}: {}", dest, e))?;
    f.write_all(bytes).map_err(|e| format!("write {}: {}", dest, e))?;
    Ok(())
}

/// Reserved Cloudflare/Click control filenames that a remote website must never plant into `public/` or root (RT-07).
fn is_reserved_control_filename(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "_headers"
            | "_redirects"
            | "_routes.json"
            | "_worker.js"
            | "_middleware.js"
            | "_middleware.ts"
            | ".assetsignore"
            | "click.toml"
            | "click-manifest.json"
            | "click-port-report.json"
            | ".click-owned"
            | ".click-port-marker"
            | "aws-deploy-manifest.json"
            | "wrangler.toml"
            | "wrangler.json"
            | "wrangler.jsonc"
    )
}

fn is_safe_asset_path(p: &str) -> bool {
    if !p.starts_with('/') || p.starts_with("//") || p.len() > 260 { return false; }
    if p.contains("..") || p.contains('\\') || p.contains('[') || p.contains(']')
        || p.contains('{') || p.contains('}') || p.contains('?') || p.contains('#')
    {
        return false;
    }
    if p.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if p.contains("//") {
        return false;
    }
    let trimmed = p.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let segs: Vec<&str> = trimmed.split('/').collect();
    for (idx, seg) in segs.iter().enumerate() {
        if !crate::config::is_safe_path_segment(seg) {
            return false;
        }
        if seg.starts_with('.') {
            if !(idx == 0 && seg.eq_ignore_ascii_case(".well-known") && segs.len() >= 2) {
                return false;
            }
        }
        if is_reserved_control_filename(seg) {
            return false;
        }
    }
    true
}

fn strip_query_frag(u: &str) -> &str {
    let mut end = u.len();
    if let Some(q) = u.find('?') { if q < end { end = q; } }
    if let Some(h) = u.find('#') { if h < end { end = h; } }
    &u[..end]
}

fn is_asset_ext(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.ends_with(".webp") || l.ends_with(".avif") || l.ends_with(".png")
        || l.ends_with(".jpg") || l.ends_with(".jpeg") || l.ends_with(".svg")
        || l.ends_with(".ico") || l.ends_with(".woff2") || l.ends_with(".woff")
        || l.ends_with(".gif") || l.ends_with(".webmanifest") || l.ends_with(".csv") || l.ends_with(".pdf")
        || l.ends_with(".ttf") || l.ends_with(".otf") || l.ends_with(".eot") || l.ends_with(".vtt")
        || l.ends_with(".mp4") || l.ends_with(".webm") || l.ends_with(".m4v") || l.ends_with(".mov") || l.ends_with(".ogv")
        || l.ends_with(".mp3") || l.ends_with(".wav") || l.ends_with(".ogg") || l.ends_with(".m4a")
}

fn is_http_url(s: &str) -> bool {
    s.starts_with("https://") || s.starts_with("http://")
}

/// Strictly parse an HTTP(S) origin authority into `(scheme, host_with_brackets, optional_port)`.
/// Rejects userinfo (`@`), whitespace, control chars, trailing bytes after `]`, and invalid ports (RT-10).
fn parse_origin_parts(url: &str) -> Option<(String, String, Option<u16>)> {
    let scheme_idx = url.find("://")?;
    let scheme = url[..scheme_idx].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = &url[scheme_idx + 3..];
    let end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return None;
    }
    for ch in authority.chars() {
        let code = ch as u32;
        if code <= 0x20 || code == 0x7f || matches!(ch, '@' | '\\' | ';' | '"' | '\'' | '<' | '>' | ',') {
            return None;
        }
    }
    let auth_low = authority.to_ascii_lowercase();
    let (host, port_str) = if auth_low.starts_with('[') {
        let close = auth_low.find(']')?;
        let inner = &auth_low[1..close];
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let after = &auth_low[close + 1..];
        let p = if after.is_empty() {
            None
        } else if let Some(ps) = after.strip_prefix(':') {
            Some(ps)
        } else {
            return None;
        };
        (auth_low[..=close].to_string(), p)
    } else {
        if auth_low.contains('[') || auth_low.contains(']') {
            return None;
        }
        if let Some((h, ps)) = auth_low.split_once(':') {
            if ps.contains(':') {
                return None;
            }
            (h.to_string(), Some(ps))
        } else {
            (auth_low, None)
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = match port_str {
        None => None,
        Some(ps) => {
            if ps.is_empty() || ps.len() > 5 || !ps.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = ps.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        }
    };
    Some((scheme, host, port))
}

/// Exact origin (`scheme://host[:port]`, lowercased, with default ports 80/443 normalized to None
/// to match `new URL(...).origin`) — never use `.starts_with()` for origin checks!
pub fn origin_of(url: &str) -> String {
    let Some((scheme, host, port)) = parse_origin_parts(url) else { return String::new(); };
    let norm_port = match (scheme.as_str(), port) {
        ("http", Some(80)) | ("https", Some(443)) => None,
        (_, p) => p,
    };
    match norm_port {
        Some(p) => format!("{}://{}:{}", scheme, host, p),
        None => format!("{}://{}", scheme, host),
    }
}

/// Slice the path/query/fragment portion after `scheme://authority` (safe even when `url` spells out `:80`/`:443`).
fn url_path_after_origin(url: &str) -> &str {
    let Some(pos) = url.find("://") else { return ""; };
    let after = &url[pos + 3..];
    match after.find(|c| c == '/' || c == '?' || c == '#') {
        Some(i) => &after[i..],
        None => "",
    }
}

fn host_of_origin(origin: &str) -> String {
    parse_origin_parts(origin).map(|(_, h, _)| h).unwrap_or_default()
}

/// How far a host may be fetched.
#[derive(Clone, Copy, PartialEq)]
enum HostClass {
    Public,
    /// Loopback, private, or local-only names: allowed only when the operator named that origin as the source.
    Private,
    /// Metadata, link-local, multicast, reserved, or disguised addresses: never fetched.
    Forbidden,
}

/// Read an IPv4 host the way C resolvers do (1 to 4 parts, each decimal, 0octal, or 0xhex).
/// Returns the address and whether it was written as a plain dotted quad.
fn parse_ipv4_loose(host: &str) -> Option<(u32, bool)> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut plain = parts.len() == 4;
    let mut nums: Vec<u64> = Vec::new();
    for p in &parts {
        let (digits, radix) = if let Some(hex) = p.strip_prefix("0x") {
            plain = false;
            (if hex.is_empty() { "0" } else { hex }, 16u32)
        } else if p.len() > 1 && p.starts_with('0') {
            plain = false;
            (&p[1..], 8u32)
        } else {
            (*p, 10u32)
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        nums.push(u64::from_str_radix(digits, radix).ok()?);
    }
    let last = nums.len() - 1;
    let mut addr: u64 = 0;
    for (i, v) in nums.iter().enumerate() {
        if i < last {
            if *v > 255 { return None; }
            addr |= *v << (24 - 8 * (i as u64));
        } else {
            let room = 8 * (4 - last as u64);
            if *v >= (1u64 << room) { return None; }
            addr |= *v;
        }
    }
    Some((addr as u32, plain))
}

fn classify_ipv4(addr: u32) -> HostClass {
    let a = (addr >> 24) as u8;
    let b = ((addr >> 16) & 0xff) as u8;
    let c = ((addr >> 8) & 0xff) as u8;
    // "This network" 0.0.0.0/8, link-local / cloud metadata 169.254.0.0/16, multicast/reserved/broadcast >= 224.0.0.0
    if a == 0 || (a == 169 && b == 254) || a >= 224 {
        return HostClass::Forbidden;
    }
    if addr == 0x6464_64c8 {
        return HostClass::Forbidden; // 100.100.100.200, cloud metadata inside CGNAT
    }
    // IETF protocol 192.0.0.0/24, TEST-NET-1 192.0.2.0/24, 6to4 relay anycast 192.88.99.0/24,
    // benchmarking 198.18.0.0/15, TEST-NET-2 198.51.100.0/24, TEST-NET-3 203.0.113.0/24
    if (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        return HostClass::Forbidden;
    }
    // Loopback 127.0.0.0/8, RFC 1918 private, CGNAT 100.64.0.0/10
    if a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) || (a == 100 && b >= 64 && b <= 127) {
        return HostClass::Private;
    }
    HostClass::Public
}

/// Allowlist-based IPv6 classification: only Global Unicast `2000::/3` minus special/transition/doc/benchmark/Teredo/6to4 is Public.
fn classify_ipv6(seg: &[u16; 8]) -> HostClass {
    let zero_to = |n: usize| -> bool { seg.iter().take(n).all(|s| *s == 0) };
    if zero_to(7) && seg[7] == 1 {
        return HostClass::Private; // ::1
    }
    if seg[0] == 0xfd00 && seg[1] == 0x0ec2 {
        return HostClass::Forbidden; // fd00:ec2::254, cloud metadata
    }
    if seg[0] & 0xfe00 == 0xfc00 {
        return HostClass::Private; // unique local fc00::/7
    }
    // Everything outside Global Unicast 2000::/3 (covers ::, ::a.b.c.d, ::ffff:a.b.c.d, ::ffff:0:a.b.c.d,
    // 64:ff9b::/96, 64:ff9b:1::/48, 100::/64 discard, 5f00::/16 SRv6, fe80::/10 link-local, fec0::/10 site-local, ff00::/8 multicast)
    if (seg[0] & 0xe000) != 0x2000 {
        return HostClass::Forbidden;
    }
    // Teredo 2001:0000::/32
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return HostClass::Forbidden;
    }
    // Benchmarking 2001:0002::/48
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000 {
        return HostClass::Forbidden;
    }
    // ORCHID 2001:0010::/28 and ORCHIDv2 2001:0020::/28
    if seg[0] == 0x2001 && ((seg[1] & 0xfff0) == 0x0010 || (seg[1] & 0xfff0) == 0x0020) {
        return HostClass::Forbidden;
    }
    // Documentation 2001:0db8::/32 and 3fff::/20
    if (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000) {
        return HostClass::Forbidden;
    }
    // 6to4 2002::/16
    if seg[0] == 0x2002 {
        return HostClass::Forbidden;
    }
    HostClass::Public
}

fn is_confusable_non_ascii_host_char(ch: char) -> bool {
    let cp = ch as u32;
    if ch.is_numeric() || ch.is_whitespace() || ch.is_control() || !ch.is_alphabetic() {
        return true;
    }
    matches!(
        cp,
        0x00ad
            | 0x00b7
            | 0x200b..=0x200f
            | 0x2024..=0x202e
            | 0x2060..=0x206f
            | 0x2070..=0x218f
            | 0x2219
            | 0x2460..=0x24ff
            | 0x3002
            | 0xfe52
            | 0xfeff
            | 0xff00..=0xffef
            | 0x1d400..=0x1d7ff
            | 0x1f100..=0x1f1ff
    )
}

fn classify_host(host: &str) -> HostClass {
    let lowered = host.trim().to_ascii_lowercase();
    if let Some(inner) = lowered.strip_prefix('[') {
        let Some(addr) = inner.strip_suffix(']') else { return HostClass::Forbidden; };
        return match addr.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => classify_ipv6(&ip.segments()),
            Err(_) => HostClass::Forbidden, // includes zone ids such as fe80::1%en0
        };
    }
    let h = lowered.trim_end_matches('.');
    if h.is_empty() || h.contains('@') {
        return HostClass::Forbidden;
    }
    for ch in h.chars() {
        let hidden = if ch.is_ascii() {
            !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' || ch == '_')
        } else {
            is_confusable_non_ascii_host_char(ch)
        };
        if hidden { return HostClass::Forbidden; }
    }
    if let Some((addr, plain)) = parse_ipv4_loose(h) {
        return if plain { classify_ipv4(addr) } else { HostClass::Forbidden };
    }
    let tail = h.rsplit('.').next().unwrap_or("");
    if tail.bytes().all(|b| b.is_ascii_digit()) || tail.starts_with("0x") {
        return HostClass::Forbidden;
    }
    if h == "metadata.google.internal" || h == "metadata.goog" {
        return HostClass::Forbidden;
    }
    if h == "localhost" || !h.contains('.') {
        return HostClass::Private;
    }
    for suffix in [".localhost", ".local", ".internal", ".localdomain", ".home.arpa"] {
        if h.ends_with(suffix) { return HostClass::Private; }
    }
    HostClass::Public
}

/// True when `host` is anything but a public host.
pub fn is_private_host(host: &str) -> bool {
    classify_host(host) != HostClass::Public
}

/// True when `host` must never be fetched, even when the operator typed it.
pub fn is_forbidden_host(host: &str) -> bool {
    classify_host(host) == HostClass::Forbidden
}

fn check_fetch_origin(origin: &str) -> Result<(), String> {
    let Some((scheme, host, port_opt)) = parse_origin_parts(origin) else {
        return Err(format!("refused malformed origin '{}'", origin));
    };
    if !host.is_ascii() {
        return Err(format!("refused non-ASCII host '{}' (use ASCII punycode xn--...)", host));
    }
    let cls = classify_host(host.as_str());
    if cls == HostClass::Forbidden {
        return Err(format!("refused unsafe host '{}' (metadata, link-local, multicast, or disguised address)", host));
    }
    let port = port_opt.unwrap_or(if scheme == "https" { 443 } else { 80 });
    if cls == HostClass::Public && !matches!(port, 80 | 443) {
        return Err(format!("refused non-web port {} for remote host '{}' (only ports 80 and 443 are allowed)", port, host));
    }
    Ok(())
}

/// Resolve `origin` via system DNS (`ToSocketAddrs`), verify EVERY returned IP against the full SSRF blocklist,
/// and return `(lookup_host, port, pinned_ip)` so callers can pin `--resolve` to prevent DNS rebinding (RT-01).
pub fn resolve_and_pin_origin(origin: &str, allow_private: bool) -> Result<(String, u16, std::net::IpAddr), String> {
    check_fetch_origin(origin)?;
    let (scheme, host, port_opt) = parse_origin_parts(origin)
        .ok_or_else(|| format!("refused malformed origin '{}'", origin))?;
    let port = port_opt.unwrap_or(if scheme == "https" { 443 } else { 80 });
    let cls = classify_host(host.as_str());
    if cls == HostClass::Forbidden || (!allow_private && cls == HostClass::Private) {
        return Err(format!("refused private/unsafe host '{}'", host));
    }
    let lookup_host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let addrs: Vec<std::net::SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&(lookup_host.as_str(), port))
        .map_err(|e| format!("DNS resolution failed for {}: {}", host, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no DNS records for {}", host));
    }
    for sa in &addrs {
        let ip_cls = match sa.ip() {
            std::net::IpAddr::V4(v4) => classify_ipv4(u32::from(v4)),
            std::net::IpAddr::V6(v6) => classify_ipv6(&v6.segments()),
        };
        if ip_cls == HostClass::Forbidden || (!allow_private && ip_cls == HostClass::Private) {
            return Err(format!("refused resolved unsafe/private address {} for {}", sa.ip(), host));
        }
    }
    Ok((lookup_host, port, addrs[0].ip()))
}

/// Format a `curl --resolve` pin (`host:port:ip`), or `None` for literal IPv6 hosts.
pub fn curl_resolve_arg(lookup_host: &str, port: u16, ip: std::net::IpAddr) -> Option<String> {
    if lookup_host.contains(':') {
        return None;
    }
    let ip_part = match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{}]", v6),
    };
    Some(format!("{}:{}:{}", lookup_host, port, ip_part))
}

/// Validate a URL and resolve/pin its IP before launching any headless browser (`clackium` or Playwright) (RT-02).
pub fn check_url_for_browser(url: &str, expected_origin: &str) -> Result<(String, u16, std::net::IpAddr), String> {
    if !is_http_url(url) {
        return Err(format!("refusing non-HTTP URL for browser: {}", url));
    }
    let url_origin = origin_of(url);
    if url_origin.is_empty() || (!expected_origin.is_empty() && url_origin != expected_origin) {
        return Err(format!("refused off-origin browser URL '{}' (expected '{}')", url_origin, expected_origin));
    }
    let allow_private = classify_host(host_of_origin(url_origin.as_str()).as_str()) == HostClass::Private;
    resolve_and_pin_origin(url_origin.as_str(), allow_private)
}

/// Collapse control characters and whitespace runs so a value fits on one line. Quotes and backslashes stay.
fn collapse_single_line(raw: &str) -> String {
    let spaced: String = raw.chars().map(|ch| if (ch as u32) < 0x20 || ch as u32 == 0x7f { ' ' } else { ch }).collect();
    spaced.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// Sanitize a string for places that cannot escape quotes (M2 & M3): one line, without `"` or `\`.
/// Text that must keep its quotes goes through `escape_quoted_value` or `security::escape_html` instead.
pub fn sanitize_single_line(raw: &str) -> String {
    collapse_single_line(raw.replace('"', " ").replace('\\', " ").as_str())
}

/// Escape text for a double-quoted frontmatter or TOML value, keeping its quotes (`"` becomes `\"`).
/// The reader also turns `\n` into a line break, so a backslash directly before `n`, `r`, or `t` becomes a space.
pub fn escape_quoted_value(raw: &str) -> String {
    let line = collapse_single_line(raw);
    let mut out = String::with_capacity(line.len() + 8);
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            out.push_str("\\\"");
        } else if ch == '\\' {
            if matches!(chars.peek(), Some('n') | Some('r') | Some('t')) {
                out.push(' ');
            } else {
                out.push_str("\\\\");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Drop characters that could end a CSS declaration, block, or `<style>` element, and block CSS exfiltration/script directives (RT-05d).
fn safe_css_fragment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(*c, '{' | '}' | ';' | '<' | '>' | '\\' | '"' | '\'') && (*c as u32) >= 0x20 && (*c as u32) != 0x7f)
        .collect();
    let low = cleaned.to_ascii_lowercase();
    if low.contains("url(")
        || low.contains("@import")
        || low.contains("expression(")
        || low.contains("javascript:")
        || low.contains("vbscript:")
        || low.contains("behavior:")
        || low.contains("-moz-binding")
    {
        return String::new();
    }
    cleaned.trim().to_string()
}

/// Strictly validate one CSS class identifier for `css_keep` frontmatter (RT-03).
fn sanitize_css_keep_token(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let code = ch as u32;
        if code <= 0x20 || code == 0x7f || matches!(ch, ',' | '"' | '\'' | '\\' | '{' | '}' | '<' | '>' | ';') {
            continue;
        }
        out.push(ch);
        if out.len() >= 128 {
            break;
        }
    }
    if out.contains("---") {
        return String::new();
    }
    out
}

/// Escape a structured frontmatter value so it cannot break out of quotes, inject `---`, or contain `{`/`}` (RT-03).
fn sanitize_frontmatter_quoted(raw: &str) -> String {
    escape_quoted_value(raw).replace('{', "").replace('}', "")
}

/// Strictly validate BCP-47 language tag (M2).
pub fn sanitize_lang(raw: &str) -> String {
    let t = raw.trim();
    if !t.is_empty() && t.len() <= 24 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        t.to_string()
    } else {
        "en".to_string()
    }
}

fn sanitize_attr_token_list(raw: &str) -> String {
    let mut out = String::new();
    for tok in raw.split_whitespace() {
        if tok.is_empty() { continue; }
        let safe = tok.replace('"', "").replace('\'', "").replace('<', "").replace('>', "")
            .replace('{', "").replace('}', "").replace('\r', "").replace('\n', "");
        if !safe.is_empty() {
            if !out.is_empty() { out.push(' '); }
            out.push_str(safe.as_str());
        }
    }
    out
}

/// Largest response body accepted from the source site.
const MAX_FETCH_BYTES: usize = 26_214_400;

struct HttpReply {
    status: u16,
    headers: String,
    body_start: usize,
}

/// Find the blank line that ends a header block; returns (end of headers, start of what follows).
fn find_header_end(raw: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < raw.len() {
        if raw[i] == b'\n' {
            if i + 1 < raw.len() && raw[i + 1] == b'\n' {
                return Some((i, i + 2));
            }
            if i + 2 < raw.len() && raw[i + 1] == b'\r' && raw[i + 2] == b'\n' {
                return Some((i, i + 3));
            }
        }
        i += 1;
    }
    None
}

/// Parse `curl -i` output (RFC 9112): skip `1xx` interim replies and a proxy's `CONNECT` reply, and
/// use the last status and header block before the body. A body that itself starts with `HTTP/` is left alone.
fn parse_curl_reply(raw: &[u8]) -> Option<HttpReply> {
    let mut start = 0usize;
    let mut skipped_connect = false;
    for _ in 0..16 {
        if !raw[start..].starts_with(b"HTTP/") {
            return None;
        }
        let (hdr_end, next) = find_header_end(raw, start)?;
        let headers = String::from_utf8_lossy(&raw[start..hdr_end]).to_string();
        let status_line = headers.lines().next().unwrap_or("").to_string();
        let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
        let interim = status >= 100 && status < 200 && status != 101;
        let has_entity_headers = headers.lines().skip(1).any(|line| {
            let Some((k, _)) = line.split_once(':') else { return false; };
            let kl = k.trim().to_ascii_lowercase();
            matches!(kl.as_str(), "content-length" | "transfer-encoding" | "content-type")
        });
        let proxy_connect = !skipped_connect
            && status == 200
            && !has_entity_headers
            && status_line.to_ascii_lowercase().contains("connection established")
            && raw[next..].starts_with(b"HTTP/");
        if interim || proxy_connect {
            if proxy_connect {
                skipped_connect = true;
            }
            start = next;
            continue;
        }
        return Some(HttpReply { status, headers, body_start: next });
    }
    None
}

/// Parse a raw `curl -i` capture into its final status code and body.
pub fn parse_curl_response(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    parse_curl_reply(raw).map(|r| (r.status, raw[r.body_start..].to_vec()))
}

/// Fetch URL with strict same-origin manual redirect handling (M4) and no curl globbing / size cap (M5).
fn fetch_bytes_checked(url: &str, allowed_origin: &str) -> Result<Vec<u8>, String> {
    if !is_http_url(url) {
        return Err(format!("refusing non-HTTP URL: {}", url));
    }
    check_fetch_origin(allowed_origin)?;
    let source_is_public = !is_private_host(host_of_origin(allowed_origin).as_str());
    let mut current = url.to_string();

    for _hop in 0..5 {
        let cur_origin = origin_of(current.as_str());
        if cur_origin != allowed_origin {
            return Err(format!("refused cross-origin request: {} (expected {})", cur_origin, allowed_origin));
        }
        if source_is_public && is_private_host(host_of_origin(cur_origin.as_str()).as_str()) {
            return Err(format!("refused private redirect target: {}", current));
        }
        let (lookup_host, port, pinned_ip) = resolve_and_pin_origin(cur_origin.as_str(), !source_is_public)?;

        let max_size = MAX_FETCH_BYTES.to_string();
        let mut cmd = Command::new("curl");
        cmd.args([
            "-q", "--globoff", "-sS", "-i",
            "--noproxy", "*",
            "--suppress-connect-headers",
            "--max-filesize", max_size.as_str(),
            "--max-time", "25",
            "--proto", "=http,https",
            "-A", "ClickPort/0.5",
        ]);
        if let Some(pin) = curl_resolve_arg(lookup_host.as_str(), port, pinned_ip) {
            cmd.args(["--resolve", pin.as_str()]);
        }
        cmd.args(["--", current.as_str()]);
        // Older curl enforces --max-filesize only when the server sends a length, so the read is bounded too
        let Some(out) = port_render::run_cmd_bounded(cmd, 30, MAX_FETCH_BYTES + 262_144) else {
            return Err(format!("curl could not run, timed out, or returned more than {} bytes for {}", MAX_FETCH_BYTES, current));
        };

        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("HTTP fetch failed for {} (exit {:?}) {}", current, out.status.code(), why));
        }

        let raw = out.stdout;
        let Some(reply) = parse_curl_reply(&raw) else {
            return Err(format!("malformed HTTP response from {}", current));
        };
        let hdr_text = reply.headers;
        let status_code = reply.status;
        let body = raw[reply.body_start..].to_vec();

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let mut loc = String::new();
            for line in hdr_text.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("location") {
                        loc = v.trim().to_string();
                        break;
                    }
                }
            }
            if loc.is_empty() {
                return Err(format!("redirect without Location header from {}", current));
            }
            let next_url = if loc.starts_with('/') && !loc.starts_with("//") {
                format!("{}{}", allowed_origin, loc)
            } else if is_http_url(loc.as_str()) {
                loc
            } else {
                return Err(format!("refused unsafe redirect Location '{}' from {}", loc, current));
            };
            current = next_url;
            continue;
        }

        if status_code < 200 || status_code >= 300 {
            return Err(format!("HTTP {} for {}", status_code, current));
        }
        return Ok(body);
    }

    Err(format!("too many redirects for {}", url))
}

fn fetch_text_checked(url: &str, allowed_origin: &str) -> Result<String, String> {
    let bytes = fetch_bytes_checked(url, allowed_origin)?;
    String::from_utf8(bytes).map_err(|e| format!("UTF-8 decode {}: {}", url, e))
}

fn route_to_page_file(route: &str) -> String {
    let trimmed = route.trim_matches('/');
    if trimmed.is_empty() {
        "index.click".to_string()
    } else {
        format!("{}.click", trimmed)
    }
}

fn detect_framework_from_html(html: &str) -> String {
    if html.contains("astro-island") || html.contains("/_astro/") {
        "Astro".to_string()
    } else if html.contains("__NEXT_DATA__") || html.contains("/_next/") || html.contains("self.__next_f") {
        "Next.js".to_string()
    } else {
        "HTML/SSR".to_string()
    }
}

fn detect_framework_from_dir(dir: &str) -> String {
    let has_safe_file = |rel: &str| -> bool {
        check_no_symlink_ancestors(dir, rel)
            .ok()
            .flatten()
            .map(|m| m.is_file())
            .unwrap_or(false)
    };
    if has_safe_file("astro.config.mjs") || has_safe_file("astro.config.ts") || has_safe_file("astro.config.js") {
        return "Astro".to_string();
    }
    if has_safe_file("next.config.ts") || has_safe_file("next.config.mjs") || has_safe_file("next.config.js") {
        return "Next.js".to_string();
    }
    if has_safe_file("package.json") {
        if let Ok(pkg) = std::fs::read_to_string(&format!("{}/package.json", dir)) {
            if pkg.contains("\"astro\"") { return "Astro".to_string(); }
            if pkg.contains("\"next\"") { return "Next.js".to_string(); }
        }
    }
    "Static".to_string()
}

fn extract_tag_inner(html: &str, open_pat: &str, close_pat: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let Some(s) = lower.find(open_pat) else { return String::new(); };
    let Some(gt) = html[s..].find('>') else { return String::new(); };
    let body_s = s + gt + 1;
    let Some(e) = lower[body_s..].find(close_pat) else { return String::new(); };
    html[body_s..body_s + e].trim().to_string()
}

fn extract_meta_description(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<meta") {
        let start = pos + rel;
        let Some(tag) = open_tag_at(html, start) else { break; };
        if extract_attr_value(tag, "name").eq_ignore_ascii_case("description") {
            return extract_attr_value(tag, "content");
        }
        pos = start + tag.len();
    }
    String::new()
}

/// Value of an attribute in one opening tag. Matches the whole attribute name (`lang` never matches
/// `hreflang`) and reads double-quoted, single-quoted, and unquoted values. Missing or unterminated: "".
pub fn extract_attr_value(tag: &str, attr_name: &str) -> String {
    attr_span(tag, attr_name).map(|(_, s, e, _)| tag[s..e].to_string()).unwrap_or_default()
}

/// Where an attribute with a value sits in `tag`: start of its name, start and end of its value, and its end with quotes.
pub fn attr_span(tag: &str, attr_name: &str) -> Option<(usize, usize, usize, usize)> {
    let b = tag.as_bytes();
    let n = b.len();
    let is_ws = |c: u8| -> bool { matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c) };
    let mut i = 0usize;
    if i < n && b[i] == b'<' {
        while i < n && !is_ws(b[i]) && b[i] != b'>' && b[i] != b'/' { i += 1; }
    }
    while i < n {
        while i < n && (is_ws(b[i]) || b[i] == b'/') { i += 1; }
        if i >= n || b[i] == b'>' { break; }
        let name_s = i;
        i += 1;
        while i < n && !is_ws(b[i]) && b[i] != b'=' && b[i] != b'>' && b[i] != b'/' { i += 1; }
        let name_e = i;
        while i < n && is_ws(b[i]) { i += 1; }
        if i >= n || b[i] != b'=' { continue; }
        i += 1;
        while i < n && is_ws(b[i]) { i += 1; }
        if i >= n { break; }
        let (val_s, val_e) = if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            let s = i + 1;
            i = s;
            while i < n && b[i] != q { i += 1; }
            if i >= n { return None; }
            i += 1;
            (s, i - 1)
        } else {
            let s = i;
            while i < n && !is_ws(b[i]) && b[i] != b'>' { i += 1; }
            (s, i)
        };
        if tag[name_s..name_e].eq_ignore_ascii_case(attr_name) {
            return Some((name_s, val_s, val_e, i));
        }
    }
    None
}

/// Opening tag starting at `start`, up to the first `>` outside quotes.
pub fn open_tag_at(html: &str, start: usize) -> Option<&str> {
    let b = html.as_bytes();
    let mut q: u8 = 0;
    let mut i = start;
    while i < b.len() {
        let c = b[i];
        if q != 0 {
            if c == q { q = 0; }
        } else if c == b'"' || c == b'\'' {
            q = c;
        } else if c == b'>' {
            return Some(&html[start..=i]);
        }
        i += 1;
    }
    None
}

/// What one page sets on `<html>` and `<body>`. Pages with the same values share one layout file.
#[derive(Clone, Default, PartialEq)]
struct PageShell {
    lang: String,
    dir: String,
    html_class: String,
    theme: String,
    body_id: String,
    body_class: String,
    body_dir: String,
    viewport: String,
}

fn sanitize_dir(raw: &str) -> String {
    let d = raw.trim().to_ascii_lowercase();
    if matches!(d.as_str(), "rtl" | "ltr" | "auto") { d } else { String::new() }
}

fn extract_page_shell(html: &str) -> PageShell {
    let mut shell = PageShell::default();
    let lower = html.to_ascii_lowercase();
    if let Some(tag) = lower.find("<html").and_then(|p| open_tag_at(html, p)) {
        let raw_lang = extract_attr_value(tag, "lang");
        if !raw_lang.trim().is_empty() {
            shell.lang = sanitize_lang(raw_lang.as_str());
        }
        shell.dir = sanitize_dir(extract_attr_value(tag, "dir").as_str());
        shell.html_class = sanitize_attr_token_list(extract_attr_value(tag, "class").as_str());
        shell.theme = sanitize_attr_token_list(extract_attr_value(tag, "data-theme").as_str());
    }
    if let Some(tag) = lower.find("<body").and_then(|p| open_tag_at(html, p)) {
        shell.body_id = sanitize_attr_token_list(extract_attr_value(tag, "id").as_str());
        shell.body_class = sanitize_attr_token_list(extract_attr_value(tag, "class").as_str());
        shell.body_dir = sanitize_dir(extract_attr_value(tag, "dir").as_str());
    }
    shell
}

/// Layout files of one port. The first page's shell becomes `BaseLayout`; each different shell gets its own file.
struct LayoutSet {
    entries: Vec<(String, PageShell)>,
    /// Write each page's language into its layout instead of reading it from frontmatter.
    fixed_lang: bool,
}

impl LayoutSet {
    fn new(fixed_lang: bool) -> LayoutSet {
        LayoutSet { entries: Vec::new(), fixed_lang }
    }

    /// Name of the layout for `shell`. A `lang` that comes from frontmatter does not split layouts.
    fn name_for(&mut self, shell: &PageShell) -> String {
        let mut key = shell.clone();
        if !self.fixed_lang { key.lang = String::new(); }
        for (name, known) in &self.entries {
            if *known == key { return name.clone(); }
        }
        let name = if self.entries.is_empty() {
            "BaseLayout".to_string()
        } else {
            let id = [
                key.lang.as_str(), key.dir.as_str(), key.html_class.as_str(), key.theme.as_str(), key.body_id.as_str(),
                key.body_class.as_str(), key.body_dir.as_str(), key.viewport.as_str(),
            ].join("\u{1f}");
            format!("BaseLayout_{}", &std::crypto::sha256::str(id.as_str())[..10])
        };
        self.entries.push((name.clone(), key));
        name
    }

    fn write_all(&mut self, out_dir: &str, icons: &[String]) -> Result<(), String> {
        if self.entries.is_empty() {
            self.entries.push(("BaseLayout".to_string(), PageShell::default()));
        }
        let attr = |name: &str, val: &str| -> String {
            if val.is_empty() { String::new() } else { format!(" {}=\"{}\"", name, security::escape_html(val)) }
        };
        for (name, sh) in &self.entries {
            let viewport = if sh.viewport.is_empty() { "width=device-width, initial-scale=1" } else { sh.viewport.as_str() };
            let src = format!(
                "<!doctype html>\n<html lang=\"{}\"{}{}{}>\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"{}\">\n  <title>{{title}}</title>\n  <meta name=\"description\" content=\"{{description}}\">\n  <link rel=\"canonical\" href=\"{{canonical}}\">\n  {}\n</head>\n<body{}{}{}>\n  <slot />\n</body>\n</html>\n",
                if sh.lang.is_empty() { "{lang}" } else { sh.lang.as_str() },
                attr("dir", sh.dir.as_str()),
                attr("class", sh.html_class.as_str()),
                attr("data-theme", sh.theme.as_str()),
                security::escape_html(viewport).replace('{', "&#123;"),
                icons.join("\n  ").replace('{', "&#123;"),
                attr("id", sh.body_id.as_str()),
                attr("class", sh.body_class.as_str()),
                attr("dir", sh.body_dir.as_str())
            );
            let rel = format!("src/layouts/{}.click", name);
            write_safe_output(out_dir, rel.as_str(), src.as_bytes())?;
        }
        Ok(())
    }
}

/// Resolve a URL path reference (`../f/a.woff2`, `a.png`, `./b.css`) against the folder of `base_path`.
/// Query and fragment stay on the result. A path cannot climb above the site root.
pub fn resolve_url_path(base_path: &str, reference: &str) -> String {
    let path_end = strip_query_frag(reference).len();
    let (rel, tail) = (&reference[..path_end], &reference[path_end..]);
    let mut segs: Vec<&str> = Vec::new();
    if !rel.starts_with('/') {
        let dir = base_path.rfind('/').map(|p| &base_path[..p]).unwrap_or("");
        for s in dir.split('/') {
            if !s.is_empty() { segs.push(s); }
        }
    }
    let rel_segs: Vec<&str> = rel.split('/').collect();
    for (i, s) in rel_segs.iter().enumerate() {
        if *s == ".." {
            segs.pop();
        } else if !s.is_empty() && *s != "." {
            segs.push(s);
        }
        if i + 1 == rel_segs.len() && (s.is_empty() || *s == "." || *s == "..") && !segs.is_empty() {
            segs.push(""); // keep a trailing slash
        }
    }
    format!("/{}{}", segs.join("/"), tail)
}

/// Make one CSS reference root-relative: relative paths resolve against the stylesheet, same-origin URLs lose the origin.
fn localize_css_ref(raw: &str, sheet_path: &str, origin: &str) -> Option<String> {
    if raw.is_empty() || raw.starts_with('#') || raw.starts_with("//") || raw.contains('\\') || raw.contains('{') {
        return None;
    }
    if is_http_url(raw) {
        if !origin.is_empty() && origin_of(raw) == origin {
            let rest = url_path_after_origin(raw);
            return if rest.starts_with('/') { Some(rest.to_string()) } else { None };
        }
        return None;
    }
    // `data:`, `blob:`, and any other scheme stay as they are
    if let Some(colon) = raw.find(':') {
        if !raw[..colon].contains('/') { return None; }
    }
    if raw.starts_with('/') && !raw.contains("/../") && !raw.contains("/./") {
        return None;
    }
    Some(resolve_url_path(sheet_path, raw))
}

/// Rewrite every relative `url(...)` and `@import "..."` of a stylesheet to a root-relative path (H6),
/// because its CSS is moved out of the folder it was written for. Strings and comments are respected.
pub fn rewrite_css_urls(css: &str, sheet_path: &str, origin: &str) -> String {
    let b = css.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(css.len() + 64);
    let mut copied = 0usize;
    let mut i = 0usize;
    let mut import_ready = false;
    while i < n {
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            i = css[i + 2..].find("*/").map(|e| i + 2 + e + 2).unwrap_or(n);
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            let s = i + 1;
            i = s;
            while i < n && b[i] != q { i += if b[i] == b'\\' { 2 } else { 1 }; }
            let e = i.min(n);
            if import_ready && e < n {
                if let Some(fixed) = localize_css_ref(&css[s..e], sheet_path, origin) {
                    out.push_str(&css[copied..s]);
                    out.push_str(fixed.as_str());
                    copied = e;
                }
            }
            import_ready = false;
            i = e + 1;
            continue;
        }
        if b[i] == b'@' && i + 7 <= n && b[i..i + 7].eq_ignore_ascii_case(b"@import") {
            import_ready = true;
            i += 7;
            continue;
        }
        if (b[i] == b'u' || b[i] == b'U') && i + 4 <= n && b[i..i + 4].eq_ignore_ascii_case(b"url(") {
            import_ready = false;
            let mut s = i + 4;
            while s < n && b[s].is_ascii_whitespace() { s += 1; }
            let quoted = s < n && (b[s] == b'"' || b[s] == b'\'');
            let end_byte = if quoted { b[s] } else { b')' };
            if quoted { s += 1; }
            let mut e = s;
            while e < n && b[e] != end_byte { e += if b[e] == b'\\' { 2 } else { 1 }; }
            if e >= n { break; }
            let raw = css[s..e].trim_end();
            if let Some(fixed) = localize_css_ref(raw, sheet_path, origin) {
                out.push_str(&css[copied..s]);
                out.push_str(fixed.as_str());
                copied = s + raw.len();
            }
            i = e + 1;
            continue;
        }
        if !b[i].is_ascii_whitespace() { import_ready = false; }
        i += 1;
    }
    out.push_str(&css[copied..]);
    out
}

/// Add `-webkit-backdrop-filter` before each `backdrop-filter` declaration whose block lacks it (Safari before 18).
pub fn add_webkit_backdrop_filter(css: &str) -> String {
    let needle = "backdrop-filter";
    let b = css.as_bytes();
    let mut out = String::with_capacity(css.len() + 64);
    let mut copied = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = css[pos..].find(needle) {
        let s = pos + rel;
        let after = s + needle.len();
        pos = after;
        // Only a declaration counts: not `-webkit-backdrop-filter`, `@supports (...)`, `transition: ...`, or `--x-...`
        let mut p = s;
        while p > 0 && b[p - 1].is_ascii_whitespace() { p -= 1; }
        if p == 0 || !(b[p - 1] == b'{' || b[p - 1] == b';' || b[p - 1] == b'/') { continue; }
        let mut c = after;
        while c < b.len() && b[c].is_ascii_whitespace() { c += 1; }
        if c >= b.len() || b[c] != b':' { continue; }
        let end = css[c..].find(|ch| ch == ';' || ch == '}').map(|e| c + e).unwrap_or(css.len());
        let block_s = css[..s].rfind(|ch| ch == '{' || ch == '}').map(|x| x + 1).unwrap_or(0);
        let block_e = css[s..].find('}').map(|x| s + x).unwrap_or(css.len());
        if css[block_s..block_e].contains("-webkit-backdrop-filter") { continue; }
        out.push_str(&css[copied..s]);
        out.push_str("-webkit-backdrop-filter");
        out.push_str(&css[after..end]);
        out.push(';');
        copied = s;
        pos = end;
    }
    out.push_str(&css[copied..]);
    out
}

/// Every change a source stylesheet needs before it is written into the Click project.
fn prepare_ported_css(css: &str, sheet_path: &str, origin: &str, rendered: bool) -> String {
    let localized = rewrite_css_urls(css, sheet_path, origin);
    let mut fixed = add_webkit_backdrop_filter(rewrite_a11y_css_for_zero_js(localized.as_str()).as_str());
    if !rendered {
        fixed = resolve_scripting_media_for_zero_js(fixed.as_str());
    }
    fixed
}

/// Clean a `media` attribute for use in `@media`. Empty and `all` need no wrapper and return "".
fn clean_media_query(raw: &str) -> String {
    let m = collapse_single_line(safe_css_fragment(security::decode_html_entities(raw).as_str()).as_str());
    if m.eq_ignore_ascii_case("all") { String::new() } else { m }
}

/// Keep the `media` of a `<style>` or `<link>` by wrapping its CSS in `@media` (H4).
/// `@charset` and `@import` may not sit inside a block, so leading imports move in front and carry the query.
pub fn wrap_css_in_media(css: &str, media: &str) -> String {
    let query = clean_media_query(media);
    if query.is_empty() {
        return css.to_string();
    }
    let mut imports = String::new();
    let mut rest = css.trim_start();
    loop {
        if rest.starts_with("/*") {
            let Some(e) = rest.find("*/") else { break; };
            rest = rest[e + 2..].trim_start();
            continue;
        }
        let head: String = rest.chars().take(8).collect::<String>().to_ascii_lowercase();
        if !head.starts_with("@import") && !head.starts_with("@charset") { break; }
        // End of the statement: the first `;` outside strings and parentheses
        let rb = rest.as_bytes();
        let mut i = 0usize;
        let mut q: u8 = 0;
        let mut depth = 0usize;
        while i < rb.len() {
            let c = rb[i];
            if q != 0 {
                if c == q { q = 0; }
            } else if c == b'"' || c == b'\'' { q = c; }
            else if c == b'(' { depth += 1; }
            else if c == b')' { depth = depth.saturating_sub(1); }
            else if c == b';' && depth == 0 { break; }
            i += 1;
        }
        let stmt = rest[..i.min(rest.len())].trim();
        if head.starts_with("@import") {
            let has_media = !(stmt.ends_with(')') || stmt.ends_with('"') || stmt.ends_with('\''));
            if has_media {
                imports.push_str(&format!("{};\n", stmt));
            } else {
                imports.push_str(&format!("{} {};\n", stmt, query));
            }
        }
        rest = if i < rest.len() { rest[i + 1..].trim_start() } else { "" };
    }
    if rest.trim().is_empty() { imports } else { format!("{}@media {}{{{}}}", imports, query, rest) }
}

fn remove_empty_live_sections(html: &str) -> String {
    let mut s = html.to_string();
    let mut scan = 0usize;
    loop {
        let low = s.to_ascii_lowercase();
        let Some(rel) = low[scan..].find("<section") else { break; };
        let start = scan + rel;
        let Some(gt_rel) = s[start..].find('>') else { break; };
        let body_s = start + gt_rel + 1;
        let Some(end_rel) = low[body_s..].find("</section>") else { break; };
        let end = body_s + end_rel + 10;
        let open_tag = &s[start..body_s];
        let inner = &s[body_s..body_s + end_rel];
        let ol = open_tag.to_ascii_lowercase();
        let is_live = ol.contains("aria-live=") || (ol.contains("aria-label=") && !ol.contains("class="));
        if is_live && !inner.contains("<section") && strip_tags_text(inner).trim().is_empty() && !inner.contains("<img") && !inner.contains("<svg") {
            s = format!("{}{}", &s[..start], &s[end..]);
            scan = start;
            continue;
        }
        scan = body_s;
    }
    s
}

fn strip_challenge_inputs(html: &str) -> String {
    let mut out = html.to_string();
    let mut scan = 0usize;
    while let Some(rel) = out[scan..].find("cf-chl-widget-") {
        let pos = scan + rel;
        if let Some(is_) = out[..pos].rfind("<input") {
            if let Some(gt) = out[is_..].find('>') {
                out = format!("{}{}", &out[..is_], &out[is_ + gt + 1..]);
                scan = is_;
                continue;
            }
        }
        scan = pos + 14;
    }
    out
}

fn strip_tags_text(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in html.chars() {
        if ch == '<' { in_tag = true; }
        else if ch == '>' { in_tag = false; }
        else if !in_tag { out.push(ch); }
    }
    out
}

/// Rewrite site-owned `html[data-a11y-*=...]` rules to pure CSS `html:has(#a11y-...:checked)`
/// so ported sites retain 100% identical spacing, line-height, underline offset, and contrast filter.
pub fn rewrite_a11y_css_for_zero_js(css: &str) -> String {
    let mut out = css.to_string();
    for (pat, rep) in [
        ("html[data-a11y-text=\"lg\"]", "html:has(#a11y-size-lg:checked)"),
        ("html[data-a11y-text='lg']", "html:has(#a11y-size-lg:checked)"),
        ("html[data-a11y-text=lg]", "html:has(#a11y-size-lg:checked)"),
        ("html[data-a11y-text=\"xl\"]", "html:has(#a11y-size-xl:checked)"),
        ("html[data-a11y-text='xl']", "html:has(#a11y-size-xl:checked)"),
        ("html[data-a11y-text=xl]", "html:has(#a11y-size-xl:checked)"),
        ("html[data-a11y-contrast=\"high\"]", "html:has(#a11y-contrast:checked)"),
        ("html[data-a11y-contrast='high']", "html:has(#a11y-contrast:checked)"),
        ("html[data-a11y-contrast=high]", "html:has(#a11y-contrast:checked)"),
        ("html[data-a11y-motion=\"reduce\"]", "html:has(#a11y-motion:checked)"),
        ("html[data-a11y-motion='reduce']", "html:has(#a11y-motion:checked)"),
        ("html[data-a11y-motion=reduce]", "html:has(#a11y-motion:checked)"),
        ("html[data-a11y-links=\"underline\"]", "html:has(#a11y-underline:checked)"),
        ("html[data-a11y-links='underline']", "html:has(#a11y-underline:checked)"),
        ("html[data-a11y-links=underline]", "html:has(#a11y-underline:checked)"),
        ("html[data-a11y-spacing=\"wide\"]", "html:has(#a11y-spacing:checked)"),
        ("html[data-a11y-spacing='wide']", "html:has(#a11y-spacing:checked)"),
        ("html[data-a11y-spacing=wide]", "html:has(#a11y-spacing:checked)"),
    ] {
        out = out.replace(pat, rep);
    }
    out
}

/// When porting without a rendered snapshot, resolve `@media (scripting: enabled|none)` for zero-JS visibility.
fn resolve_scripting_media_for_zero_js(css: &str) -> String {
    css.replace("(scripting:enabled)", "(max-width:0px)")
        .replace("(scripting: enabled)", "(max-width:0px)")
        .replace("(scripting:none)", "(min-width:0px)")
        .replace("(scripting: none)", "(min-width:0px)")
}

/// Detect whether the source site redirects trailing slashes away (`trailing_slash = "never"`).
fn detect_trailing_slash(base_origin: &str, routes: &[String]) -> String {
    let allow_private = classify_host(host_of_origin(base_origin).as_str()) == HostClass::Private;
    let Ok((lookup_host, port, pinned_ip)) = resolve_and_pin_origin(base_origin, allow_private) else {
        return "always".to_string();
    };
    let probe_route = routes.iter()
        .find(|r| r.as_str() != "/" && !r.contains('.'))
        .cloned()
        .unwrap_or_else(|| "/about".to_string());
    let with_slash = format!("{}/{}/", base_origin.trim_end_matches('/'), probe_route.trim_matches('/'));
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q", "--globoff", "-sSI", "--noproxy", "*", "--suppress-connect-headers", "--max-redirs", "0", "--max-time", "5",
        "--proto", "=http,https", "-A", "ClickPort/0.5",
    ]);
    if let Some(pin) = curl_resolve_arg(lookup_host.as_str(), port, pinned_ip) {
        cmd.args(["--resolve", pin.as_str()]);
    }
    cmd.args(["--", with_slash.as_str()]);
    if let Some(out) = port_render::run_cmd_bounded(cmd, 8, 65_536) {
        let hdr = parse_curl_reply(&out.stdout).map(|r| r.headers).unwrap_or_default();
        let first_line = hdr.lines().next().unwrap_or("");
        if first_line.contains(" 301") || first_line.contains(" 308") || first_line.contains(" 302") {
            for line in hdr.lines() {
                let low = line.to_ascii_lowercase();
                if low.starts_with("location:") {
                    let loc = line[9..].trim();
                    let target_no_slash = format!("/{}", probe_route.trim_matches('/'));
                    if loc == target_no_slash || loc == format!("{}{}", base_origin.trim_end_matches('/'), target_no_slash) {
                        return "never".to_string();
                    }
                }
            }
        }
    }
    "always".to_string()
}

/// Validate that a fetched 404 body is a genuine HTTP 404 page and NOT a WAF/challenge block page.
pub fn is_valid_404_response(http_status: u16, body: &str) -> bool {
    if http_status != 404 || body.is_empty() {
        return false;
    }
    let low = body.to_ascii_lowercase();
    if low.contains("cf-error-details")
        || low.contains("cf-footer-ip")
        || low.contains("sorry, you have been blocked")
        || low.contains("attention required! | cloudflare")
        || low.contains("cdn-cgi/challenge-platform")
    {
        return false;
    }
    low.contains("<html") || low.contains("<!doctype")
}

/// Fetch a URL strictly requiring HTTP 404 status and rejecting WAF block/challenge pages.
fn fetch_text_allow_404(url: &str, expected_origin: &str) -> Option<String> {
    if !is_http_url(url) || origin_of(url) != expected_origin {
        return None;
    }
    let allow_private = classify_host(host_of_origin(expected_origin).as_str()) == HostClass::Private;
    let (lookup_host, port, pinned_ip) = resolve_and_pin_origin(expected_origin, allow_private).ok()?;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q", "--globoff", "-sS", "--noproxy", "*", "--max-redirs", "0",
        "--max-filesize", "10485760", "--max-time", "10",
        "-A", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "--proto", "=http,https",
        "-w", "\n__CLICK_STATUS__:%{http_code}",
    ]);
    if let Some(pin) = curl_resolve_arg(lookup_host.as_str(), port, pinned_ip) {
        cmd.args(["--resolve", pin.as_str()]);
    }
    cmd.args(["--", url]);
    let out = port_render::run_cmd_bounded(cmd, 15, 10_485_760 + 4096)?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let marker = "\n__CLICK_STATUS__:";
    let pos = raw.rfind(marker)?;
    let status_str = raw[pos + marker.len()..].trim();
    let status: u16 = status_str.parse().ok()?;
    let body = &raw[..pos];
    if is_valid_404_response(status, body) {
        Some(body.to_string())
    } else {
        None
    }
}

/// `<meta name>` values worth keeping on a static page: search, social, verification, and browser UI hints.
fn is_kept_meta_name(name: &str) -> bool {
    name.starts_with("twitter:") || name.starts_with("apple-mobile-web-app") || name.ends_with("-verification")
        || matches!(
            name,
            "theme-color" | "color-scheme" | "robots" | "googlebot" | "bingbot" | "author" | "keywords"
            | "application-name" | "msvalidate.01" | "p:domain_verify" | "format-detection" | "referrer"
            | "mobile-web-app-capable" | "supported-color-schemes"
        )
}

/// Same-origin path of an asset URL found in the head, or None.
fn head_asset_path(val: &str, origin: &str) -> Option<String> {
    let local = if is_http_url(val) {
        if origin.is_empty() || origin_of(val) != origin { return None; }
        url_path_after_origin(val)
    } else {
        val
    };
    let path = strip_query_frag(local);
    if !path.ends_with('/') && is_safe_asset_path(path) { Some(path.to_string()) } else { None }
}

fn is_safe_social_image_path(path: &str) -> bool {
    if !is_safe_asset_path(path) { return false; }
    let low = path.to_ascii_lowercase();
    !(low.ends_with(".html") || low.ends_with(".htm") || low.ends_with(".js") || low.ends_with(".mjs")
        || low.ends_with(".cjs") || low.ends_with(".svg") || low.ends_with(".xml") || low.ends_with(".json")
        || low.ends_with(".toml") || low.ends_with(".txt") || low.ends_with(".css"))
}

fn is_safe_manifest_path(path: &str) -> bool {
    if !is_safe_asset_path(path) { return false; }
    let low = path.to_ascii_lowercase();
    low.ends_with(".webmanifest") || low.ends_with(".json")
}

fn is_safe_feed_path(path: &str) -> bool {
    if !is_safe_asset_path(path) { return false; }
    let low = path.to_ascii_lowercase();
    low.ends_with(".xml") || low.ends_with(".rss") || low.ends_with(".atom") || low.ends_with(".json")
}

/// Extract per-page head metadata (`og:*`, `twitter:*`, `theme-color`, `color-scheme`, `robots`, `viewport`,
/// site verification, `hreflang` alternates, feeds, `manifest`) and collect the same-origin files it names.
fn extract_page_head_meta(
    html: &str,
    base_origin: &str,
    assets_out: &mut HashSet<String>,
) -> (Vec<String>, Vec<(String, String)>, String) {
    let mut head_tags: Vec<String> = Vec::new();
    let mut alternates: Vec<(String, String)> = Vec::new();
    let mut viewport_content = String::new();
    let lower = html.to_ascii_lowercase();
    let head_end = lower.find("</head>").unwrap_or(html.len());
    let head_html = &html[..head_end];
    let head_low = &lower[..head_end];

    let mut pos = 0usize;
    while let Some(rel) = head_low[pos..].find("<meta") {
        let s = pos + rel;
        let Some(tag) = open_tag_at(head_html, s) else { break; };
        let prop = extract_attr_value(tag, "property");
        let name = extract_attr_value(tag, "name");
        let content = extract_attr_value(tag, "content");
        let prop_l = prop.to_ascii_lowercase();
        let name_l = name.to_ascii_lowercase();
        if name_l == "viewport" && !content.is_empty() {
            viewport_content = collapse_single_line(security::decode_html_entities(content.as_str()).as_str());
        } else if ["og:", "article:", "fb:", "product:", "profile:", "book:", "video:", "music:"].iter().any(|p| prop_l.starts_with(p)) && !content.is_empty() {
            let val = collapse_single_line(security::decode_html_entities(content.as_str()).as_str());
            if matches!(
                prop_l.as_str(),
                "og:image" | "og:image:url" | "og:image:secure_url" | "og:video" | "og:video:url" | "og:video:secure_url" | "og:audio"
            ) {
                if let Some(p) = head_asset_path(val.as_str(), base_origin) {
                    if is_asset_ext(p.as_str()) || (prop_l.starts_with("og:image") && is_safe_social_image_path(p.as_str())) {
                        assets_out.insert(p);
                    }
                }
            }
            head_tags.push(format!(
                "<meta property=\"{}\" content=\"{}\">",
                security::escape_html(prop.as_str()),
                security::escape_html(val.as_str())
            ));
        } else if is_kept_meta_name(name_l.as_str()) && !content.is_empty() {
            let val = collapse_single_line(security::decode_html_entities(content.as_str()).as_str());
            if name_l == "twitter:image" || name_l == "twitter:image:src" {
                if let Some(p) = head_asset_path(val.as_str(), base_origin) {
                    if is_safe_social_image_path(p.as_str()) { assets_out.insert(p); }
                }
            }
            // `theme-color` often comes in pairs, one per color scheme, told apart only by `media`
            let media = clean_media_query(extract_attr_value(tag, "media").as_str());
            let media_attr = if media.is_empty() { String::new() } else { format!(" media=\"{}\"", security::escape_html(media.as_str())) };
            head_tags.push(format!(
                "<meta name=\"{}\" content=\"{}\"{}>",
                security::escape_html(name.as_str()),
                security::escape_html(val.as_str()),
                media_attr
            ));
        }
        pos = s + tag.len();
    }

    pos = 0;
    while let Some(rel) = head_low[pos..].find("<link") {
        let s = pos + rel;
        let Some(tag) = open_tag_at(head_html, s) else { break; };
        let rval = extract_attr_value(tag, "rel").trim().to_ascii_lowercase();
        let href = security::decode_html_entities(extract_attr_value(tag, "href").as_str());
        let type_l = extract_attr_value(tag, "type").trim().to_ascii_lowercase();
        if rval == "alternate" {
            let hl = extract_attr_value(tag, "hreflang");
            let is_feed = matches!(type_l.as_str(), "application/rss+xml" | "application/atom+xml" | "application/feed+json" | "application/json+feed");
            if is_feed && !href.is_empty() && security::is_safe_url(href.as_str()) {
                if let Some(p) = head_asset_path(href.as_str(), base_origin) {
                    if is_safe_feed_path(p.as_str()) { assets_out.insert(p); }
                }
                let title = collapse_single_line(security::decode_html_entities(extract_attr_value(tag, "title").as_str()).as_str());
                let title_attr = if title.is_empty() { String::new() } else { format!(" title=\"{}\"", security::escape_html(title.as_str())) };
                head_tags.push(format!(
                    "<link rel=\"alternate\" type=\"{}\"{} href=\"{}\">",
                    type_l,
                    title_attr,
                    security::escape_html(collapse_single_line(href.as_str()).as_str())
                ));
            } else if !hl.is_empty() && !href.is_empty() && security::is_safe_url(href.as_str()) {
                let clean_hl = sanitize_attr_token_list(hl.as_str()).replace('|', "").replace('=', "");
                let clean_href = sanitize_single_line(href.as_str()).replace('|', "%7C").replace('{', "%7B").replace('}', "%7D");
                if !clean_hl.is_empty() && !clean_href.is_empty() {
                    alternates.push((clean_hl.clone(), clean_href.clone()));
                }
                head_tags.push(format!(
                    "<link rel=\"alternate\" hreflang=\"{}\" href=\"{}\">",
                    security::escape_html(clean_hl.as_str()),
                    security::escape_html(clean_href.as_str())
                ));
            }
        } else if rval == "manifest" && !href.is_empty() && security::is_safe_url(href.as_str()) {
            if let Some(clean_href) = head_asset_path(href.as_str(), base_origin) {
                if is_safe_manifest_path(clean_href.as_str()) {
                    head_tags.push(format!(
                        "<link rel=\"manifest\" href=\"{}\">",
                        security::escape_html(clean_href.as_str())
                    ));
                    assets_out.insert(clean_href);
                }
            }
        }
        pos = s + tag.len();
    }

    (head_tags, alternates, viewport_content)
}

/// Stylesheets, icons, and structured data of one page.
#[derive(Default)]
struct PageResources {
    /// CSS of each `<style>`, already wrapped in its `media`.
    inline_styles: Vec<String>,
    /// Root-relative path (with query) and `media` of each same-origin stylesheet link.
    stylesheets: Vec<(String, String)>,
    icons: Vec<String>,
    json_ld: Vec<String>,
    invalid_json_ld: usize,
}

/// Check a JSON-LD block and write it back so that it can never close its `<script>`. None if it is not JSON.
pub fn sanitize_json_ld(raw: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    if !value.is_object() && !value.is_array() {
        return None;
    }
    let text = serde_json::to_string(&value).ok()?;
    Some(security::escape_json_ld(text.as_str()))
}

fn extract_page_resources(html: &str, base_origin: &str, page_path: &str) -> PageResources {
    let mut res = PageResources::default();

    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<style") {
        let s = pos + rel;
        let Some(open_tag) = open_tag_at(html, s) else { break; };
        let body_s = s + open_tag.len();
        let Some(e_rel) = lower[body_s..].find("</style>") else { break; };
        let css = html[body_s..body_s + e_rel].trim();
        if !css.is_empty() {
            res.inline_styles.push(wrap_css_in_media(css, extract_attr_value(open_tag, "media").as_str()));
        }
        pos = body_s + e_rel + 8;
    }

    pos = 0;
    while let Some(rel) = lower[pos..].find("<link") {
        let s = pos + rel;
        let Some(tag) = open_tag_at(html, s) else { break; };
        pos = s + tag.len();
        let rval = extract_attr_value(tag, "rel").trim().to_ascii_lowercase();
        let raw_href = security::decode_html_entities(extract_attr_value(tag, "href").trim());
        if raw_href.is_empty() { continue; }
        let href = localize_css_ref(raw_href.as_str(), page_path, base_origin).unwrap_or(raw_href);
        if !href.starts_with('/') || !is_safe_asset_path(strip_query_frag(href.as_str())) { continue; }
        let rel_tokens: Vec<&str> = rval.split_whitespace().collect();
        if rel_tokens.contains(&"stylesheet") && !rel_tokens.contains(&"alternate") {
            // `media="print" onload="this.media='all'"` is a loading trick: the sheet is meant for every medium
            let media = if extract_attr_value(tag, "onload").contains("media") { String::new() } else { extract_attr_value(tag, "media") };
            let entry = (href.split('#').next().unwrap_or("").to_string(), media);
            if !res.stylesheets.contains(&entry) { res.stylesheets.push(entry); }
        } else if matches!(rval.as_str(), "icon" | "apple-touch-icon" | "apple-touch-icon-precomposed" | "shortcut icon" | "mask-icon") {
            let mut link = format!("<link rel=\"{}\"", rval);
            for name in ["type", "sizes", "color", "media"] {
                let v = collapse_single_line(security::decode_html_entities(extract_attr_value(tag, name).as_str()).as_str());
                if !v.is_empty() { link.push_str(&format!(" {}=\"{}\"", name, security::escape_html(v.as_str()))); }
            }
            link.push_str(&format!(" href=\"{}\">", security::escape_html(strip_query_frag(href.as_str()))));
            res.icons.push(link);
        }
    }

    pos = 0;
    while let Some(rel) = lower[pos..].find("<script") {
        let s = pos + rel;
        let Some(open_tag) = open_tag_at(html, s) else { break; };
        let body_s = s + open_tag.len();
        let Some(e_rel) = lower[body_s..].find("</script>") else { break; };
        let tval = extract_attr_value(open_tag, "type").trim().to_ascii_lowercase();
        let src_val = extract_attr_value(open_tag, "src");
        if tval == "application/ld+json" && src_val.is_empty() {
            let body = html[body_s..body_s + e_rel].trim();
            if !body.is_empty() {
                match sanitize_json_ld(body) {
                    Some(json) => res.json_ld.push(format!("<script type=\"application/ld+json\">{}</script>", json)),
                    None => res.invalid_json_ld += 1,
                }
            }
        }
        pos = body_s + e_rel + 9;
    }

    res
}

fn collect_asset_paths(html: &str, css: &str, out: &mut HashSet<String>) {
    for attr in ["src=\"", "src='", "href=\"", "href='", "poster=\"", "poster='"] {
        let mut pos = 0;
        let q = attr.as_bytes()[attr.len() - 1] as char;
        while let Some(rel) = html[pos..].find(attr) {
            let s = pos + rel + attr.len();
            if let Some(e) = html[s..].find(q) {
                let raw = strip_query_frag(html[s..s + e].trim());
                if is_safe_asset_path(raw) && is_asset_ext(raw) && !raw.starts_with("/cdn-cgi/") {
                    out.insert(raw.to_string());
                }
                pos = s + e + 1;
            } else { break; }
        }
    }
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("srcset=") {
        let s = pos + rel + 7;
        if s >= html.len() { break; }
        let q = html.as_bytes()[s] as char;
        if q == '"' || q == '\'' {
            if let Some(e) = html[s + 1..].find(q) {
                let val = &html[s + 1..s + 1 + e];
                for part in val.split(',') {
                    if let Some(first) = part.split_whitespace().next() {
                        let raw = strip_query_frag(first.trim());
                        if is_safe_asset_path(raw) && is_asset_ext(raw) {
                            out.insert(raw.to_string());
                        }
                    }
                }
                pos = s + 1 + e + 1;
                continue;
            }
        }
        pos = port_render::ceil_char_boundary(html, s + 1);
    }
    let mut cpos = 0;
    while let Some(rel) = css[cpos..].find("url(") {
        let s = cpos + rel + 4;
        if let Some(e) = css[s..].find(')') {
            let raw = strip_query_frag(css[s..s + e].trim().trim_matches('"').trim_matches('\''));
            if is_safe_asset_path(raw) && is_asset_ext(raw) {
                out.insert(raw.to_string());
            }
            cpos = s + e + 1;
        } else { break; }
    }
}

/// The part of a `<noscript>` a zero-JS page should show: its content without embeds, metadata, tracking
/// pixels, "enable JavaScript" notices, or images the page already has. `outside` is the rest of the page.
fn clean_noscript_inner(inner: &str, outside: &str) -> String {
    let mut s = inner.to_string();
    for (tag, has_close) in [("iframe", true), ("object", true), ("embed", false), ("meta", false), ("link", false), ("base", false)] {
        let open_needle = format!("<{}", tag);
        let close_needle = format!("</{}>", tag);
        while let Some(start) = s.to_ascii_lowercase().find(open_needle.as_str()) {
            let Some(open_len) = open_tag_at(s.as_str(), start).map(|t| t.len()) else {
                s.truncate(start);
                break;
            };
            let mut end = start + open_len;
            if has_close {
                if let Some(c) = s[end..].to_ascii_lowercase().find(close_needle.as_str()) {
                    end += c + close_needle.len();
                }
            }
            s = format!("{}{}", &s[..start], &s[end..]);
        }
    }
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].to_ascii_lowercase().find("<img") {
        let start = pos + rel;
        let Some(tag) = open_tag_at(s.as_str(), start).map(|t| t.to_string()) else { break; };
        let is_pixel = |v: String| -> bool { matches!(v.trim(), "0" | "1" | "0px" | "1px") };
        let src = extract_attr_value(tag.as_str(), "src");
        let tracking = is_pixel(extract_attr_value(tag.as_str(), "width")) || is_pixel(extract_attr_value(tag.as_str(), "height"));
        let duplicate = !src.is_empty() && outside.contains(&format!("src=\"{}\"", src));
        if tracking || duplicate {
            s = format!("{}{}", &s[..start], &s[start + tag.len()..]);
            pos = start;
        } else {
            pos = start + tag.len();
        }
    }
    let low = s.to_ascii_lowercase();
    let has_content = ["<img", "<picture", "<video", "<audio", "<svg", "<a ", "<form"].iter().any(|t| low.contains(t));
    let text = strip_tags_text(s.as_str());
    if !has_content && (text.trim().is_empty() || text.to_ascii_lowercase().contains("javascript")) {
        return String::new();
    }
    s
}

/// Replace every `<noscript>` with its cleaned content (M11): the output runs no scripts, so its fallback is the real content.
fn unwrap_noscript(html: &str) -> String {
    let mut s = html.to_string();
    let mut scan = 0usize;
    loop {
        let lower = s.to_ascii_lowercase();
        let Some(rel) = lower[scan..].find("<noscript") else { break; };
        let start = scan + rel;
        let Some(open_len) = open_tag_at(s.as_str(), start).map(|t| t.len()) else { break; };
        let body_s = start + open_len;
        let Some(end_rel) = lower[body_s..].find("</noscript>") else { break; };
        let end = body_s + end_rel + 11;
        let outside = format!("{}{}", &s[..start], &s[end..]);
        let inner = clean_noscript_inner(&s[body_s..body_s + end_rel], outside.as_str());
        s = format!("{}{}{}", &s[..start], inner, &s[end..]);
        scan = start + inner.len();
    }
    s
}

/// Labels of controls that do nothing without JavaScript: no form to submit, no native popover, dialog, or
/// `<details>` behind them. Hidden copy buttons and disabled controls do not count.
pub fn find_inert_controls(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut found: Vec<String> = Vec::new();
    let mut form_depth = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find('<') {
        let s = pos + rel;
        if lower[s..].starts_with("<!--") {
            pos = lower[s..].find("-->").map(|e| s + e + 3).unwrap_or(lower.len());
            continue;
        }
        let after = |name: &str| -> bool {
            lower[s..].starts_with(name)
                && lower.as_bytes().get(s + name.len()).map(|c| !c.is_ascii_alphanumeric() && *c != b'-').unwrap_or(false)
        };
        if after("<form") {
            form_depth += 1;
        } else if after("</form") {
            form_depth = form_depth.saturating_sub(1);
        } else if after("<button") || after("<input") {
            let is_button = after("<button");
            let Some(tag) = open_tag_at(html, s) else { break; };
            let body_s = s + tag.len();
            pos = body_s;
            let kind = extract_attr_value(tag, "type").to_ascii_lowercase();
            if !is_button && kind != "button" { continue; }
            let names = tag.to_ascii_lowercase();
            if ["popovertarget=", "commandfor=", "data-copy", " disabled", " hidden"].iter().any(|a| names.contains(a)) { continue; }
            let in_form = form_depth > 0 || !extract_attr_value(tag, "form").is_empty();
            if in_form && kind != "button" { continue; }
            let mut label = extract_attr_value(tag, "aria-label");
            if label.trim().is_empty() {
                label = if is_button {
                    lower[body_s..].find("</button>").map(|e| strip_tags_plain(&html[body_s..body_s + e])).unwrap_or_default()
                } else {
                    extract_attr_value(tag, "value")
                };
            }
            let label = collapse_single_line(security::decode_html_entities(label.as_str()).as_str());
            found.push(if label.is_empty() { "(no label)".to_string() } else { label.chars().take(60).collect() });
            continue;
        }
        pos = s + 1;
    }
    found
}

#[inline]
fn is_html_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

/// Find the next `<tag` occurrence where the byte immediately after `tag` is HTML5 whitespace, `/`, or `>`.
fn find_tag_start(lower: &str, needle: &str, from: usize) -> Option<usize> {
    let bytes = lower.as_bytes();
    let mut pos = from;
    while let Some(rel) = lower[pos..].find(needle) {
        let idx = pos + rel;
        let after = idx + needle.len();
        if after >= bytes.len() || is_html_ws(bytes[after]) || bytes[after] == b'>' || bytes[after] == b'/' {
            return Some(idx);
        }
        pos = after;
    }
    None
}

/// Strip all occurrences of `<tag ...>...</tag>` (or self-closing `<tag .../>`, or unclosed `<tag...` to EOF),
/// matching closing tags with arbitrary trailing HTML5 whitespace/attributes (`</script >`, `</style\t>`).
fn strip_element_block(input: &str, tag: &str) -> (String, usize) {
    let open_needle = format!("<{}", tag);
    let close_needle = format!("</{}", tag);
    let mut s = input.to_string();
    let mut removed = 0usize;
    loop {
        let lower = s.to_ascii_lowercase();
        let Some(start) = find_tag_start(lower.as_str(), open_needle.as_str(), 0) else { break; };
        removed += 1;
        let Some(open_tag) = open_tag_at(s.as_str(), start) else {
            s.truncate(start);
            break;
        };
        let body_start = start + open_tag.len();
        let self_closing = open_tag.trim_end_matches('>').trim_end().ends_with('/');
        if self_closing || matches!(tag, "base" | "embed" | "meta") {
            s = format!("{}{}", &s[..start], &s[body_start..]);
            continue;
        }
        let Some(close_start) = find_tag_start(lower.as_str(), close_needle.as_str(), body_start) else {
            s.truncate(start);
            break;
        };
        let close_end = s[close_start..].find('>').map(|r| close_start + r + 1).unwrap_or(s.len());
        s = format!("{}{}", &s[..start], &s[close_end..]);
    }
    (s, removed)
}

/// Remove opening and closing wrapper tags (`<wtag ...>` and `</wtag ...>`) while preserving inner content.
fn unwrap_wrapper_tag(input: &str, wtag: &str) -> (String, usize) {
    let open_needle = format!("<{}", wtag);
    let close_needle = format!("</{}", wtag);
    let mut s = input.to_string();
    let mut count = 0usize;
    loop {
        let lower = s.to_ascii_lowercase();
        let Some(start) = find_tag_start(lower.as_str(), open_needle.as_str(), 0) else { break; };
        let end = open_tag_at(s.as_str(), start).map(|t| start + t.len()).unwrap_or(s.len());
        s = format!("{}{}", &s[..start], &s[end..]);
        count += 1;
    }
    loop {
        let lower = s.to_ascii_lowercase();
        let Some(start) = find_tag_start(lower.as_str(), close_needle.as_str(), 0) else { break; };
        let end = s[start..].find('>').map(|r| start + r + 1).unwrap_or(s.len());
        s = format!("{}{}", &s[..start], &s[end..]);
    }
    (s, count)
}

/// Strip executable `<script>`, `<style>`, dangerous active/SVG elements, unwrap `<noscript>`/`<astro-island>`,
/// strip hydration markers, strip inline `on*` handlers (incl. JSX `{...}`, `/`, and HTML5 whitespace `\x0c`/`\n=`),
/// neutralize unsafe URLs, and escape ALL `{` as `&#123;` (M11, RT-05).
/// Runs to a fixed point (max 8 passes) so tag reconstruction via removed wrappers/comments/styles is impossible.
pub fn sanitize_body_html(body_inner: &str) -> (String, usize, usize) {
    let mut s = body_inner.to_string();
    let mut scripts_stripped: usize = 0;
    let mut islands_unwrapped: usize = 0;

    for _pass in 0..8 {
        let prev = s.clone();

        // 1. Unwrap wrappers and strip hydration comments FIRST so split/nested tags are exposed before stripping (RT-05a)
        s = unwrap_noscript(s.as_str());
        for wtag in ["astro-island", "astro-slot", "astro-static-slot"] {
            let (next_s, cnt) = unwrap_wrapper_tag(s.as_str(), wtag);
            s = next_s;
            if wtag == "astro-island" {
                islands_unwrapped += cnt;
            }
        }
        s = s.replace("<!--astro:end-->", "")
            .replace("<!-- -->", "")
            .replace("<!--$-->", "")
            .replace("<!--/$-->", "")
            .replace(" data-nimg=\"1\"", "");

        // 2. Strip dangerous elements with quote-aware open tags and whitespace-tolerant/unclosed close handling (RT-05b)
        for tag in [
            "script", "style", "object", "embed", "base", "foreignobject",
            "animate", "set", "animatetransform", "animatemotion", "handler",
        ] {
            let (next_s, cnt) = strip_element_block(s.as_str(), tag);
            s = next_s;
            if tag == "script" {
                scripts_stripped += cnt;
            }
        }

        s = remove_empty_live_sections(s.as_str());
        s = strip_challenge_inputs(s.as_str());
        s = s.replace(" data-open=\"\"", "");
        s = strip_unsafe_attrs(s.as_str());

        if s == prev {
            break;
        }
    }

    // M11: Escape EVERY `{` so Click's `{expr}` interpolation NEVER runs on ported content
    s = s.replace('{', "&#123;");

    (s, scripts_stripped, islands_unwrapped)
}

/// Strip `on*` event handler attributes (including JSX `{...}` expressions and `<svg/onload=...>`)
/// and neutralize unsafe `javascript:`/`vbscript:`/`data:text/html` URL attributes.
fn strip_unsafe_attrs(html: &str) -> String {
    let bytes = html.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;

    while i < n {
        if bytes[i] != b'<' {
            let start = i;
            while i < n && bytes[i] != b'<' { i += 1; }
            out.push_str(&html[start..i]);
            continue;
        }
        // Comments pass through cleanly
        if i + 3 < n && bytes[i + 1] == b'!' && bytes[i + 2] == b'-' && bytes[i + 3] == b'-' {
            let start = i;
            i += 4;
            while i + 2 < n && !(bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>') { i += 1; }
            if i + 2 < n {
                i += 3;
                out.push_str(&html[start..i]);
            } else {
                // Unterminated: a browser comments out everything to the end, so close it there and nowhere else
                i = n;
                out.push_str(&html[start..n]);
                out.push_str("-->");
            }
            continue;
        }
        let mut j = i + 1;
        out.push('<');
        // Copy optional leading '/' for closing tag
        if j < n && bytes[j] == b'/' {
            out.push('/');
            j += 1;
        }
        // Copy tag name up to HTML5 whitespace, '/', or '>' (handles `<svg/onload=...>` and `<svg\x0conload=...>`)
        let tname_start = j;
        while j < n && bytes[j] != b'>' && bytes[j] != b'/' && !is_html_ws(bytes[j]) {
            j += 1;
        }
        out.push_str(&html[tname_start..j]);
        while j < n && bytes[j] != b'>' {
            let ws_start = j;
            while j < n && (is_html_ws(bytes[j]) || bytes[j] == b'/') {
                j += 1;
            }
            if j >= n || bytes[j] == b'>' {
                out.push_str(&html[ws_start..j]);
                break;
            }
            let attr_start = j;
            while j < n && bytes[j] != b'=' && bytes[j] != b'>' && bytes[j] != b'/' && !is_html_ws(bytes[j]) {
                j += 1;
            }
            let name = html[attr_start..j].to_ascii_lowercase();
            let is_handler = name.starts_with("on") && name.len() > 2 && name.as_bytes()[2].is_ascii_alphabetic();
            let mut attr_end = j;
            let mut val_slice = "";
            let mut k = j;
            while k < n && is_html_ws(bytes[k]) { k += 1; }
            if k < n && bytes[k] == b'=' {
                k += 1;
                while k < n && is_html_ws(bytes[k]) { k += 1; }
                if k < n && (bytes[k] == b'"' || bytes[k] == b'\'') {
                    let q = bytes[k];
                    k += 1;
                    let vs = k;
                    while k < n && bytes[k] != q { k += 1; }
                    val_slice = &html[vs..k];
                    if k < n { k += 1; }
                } else if k < n && bytes[k] == b'{' && is_handler {
                    // JSX braced `on*` handler being stripped: balance `{...}` across `=>` so the entire handler drops cleanly.
                    // Non-handler attributes NEVER balance past `>` so `<a title={><img src=x onerror=alert(1)>}>` cannot bypass!
                    let mut depth = 1usize;
                    let mut q: u8 = 0;
                    k += 1;
                    let vs = k;
                    while k < n && depth > 0 {
                        let cb = bytes[k];
                        if q != 0 {
                            if cb == b'\\' && k + 1 < n {
                                k = port_render::ceil_char_boundary(html, k + 2);
                                continue;
                            }
                            if cb == q { q = 0; }
                        } else {
                            if cb == b'"' || cb == b'\'' || cb == b'`' { q = cb; }
                            else if cb == b'{' { depth += 1; }
                            else if cb == b'}' { depth -= 1; }
                        }
                        k += 1;
                    }
                    // Without a closing brace the value runs to the end, where the last byte may be part of a character
                    val_slice = if depth == 0 { &html[vs..k - 1] } else { &html[vs..k] };
                } else {
                    let vs = k;
                    while k < n && !is_html_ws(bytes[k]) && bytes[k] != b'>' {
                        k += 1;
                    }
                    val_slice = &html[vs..k];
                }
                attr_end = k;
            }
            let is_srcdoc = name == "srcdoc";
            let is_url_attr = matches!(name.as_str(), "href" | "src" | "action" | "formaction" | "xlink:href" | "poster" | "data");
            let unsafe_srcset = name == "srcset" && !val_slice.is_empty() && val_slice.split(',').any(|cand| {
                let u = cand.trim().split_whitespace().next().unwrap_or("");
                !u.is_empty() && !security::is_safe_url(u)
            });
            let unsafe_style = name == "style" && !val_slice.is_empty() && {
                let dec = security::decode_html_entities(val_slice).to_ascii_lowercase();
                dec.contains("expression(") || dec.contains("javascript:") || dec.contains("vbscript:")
                    || dec.contains("@import") || dec.contains("behavior:") || dec.contains("-moz-binding")
            };
            let unsafe_smil_val = matches!(name.as_str(), "values" | "to" | "from" | "by") && !val_slice.is_empty() && {
                val_slice.split(';').any(|part| {
                    let t = part.trim();
                    !t.is_empty() && !security::is_safe_url(t)
                })
            };
            if is_handler || is_srcdoc || unsafe_srcset || unsafe_style || unsafe_smil_val {
                // Drop unsafe attribute completely
            } else if is_url_attr && !val_slice.is_empty() && !security::is_safe_url(val_slice) {
                if name == "href" {
                    out.push_str(" href=\"#\"");
                }
            } else {
                // Normalize `/` or `\x0c` delimiter between tag and attribute to a clean space
                let sep = &html[ws_start..attr_start];
                if (sep.contains('/') || sep.contains('\x0c')) && !sep.contains(' ') {
                    out.push(' ');
                } else {
                    out.push_str(sep);
                }
                out.push_str(&html[attr_start..attr_end]);
            }
            j = attr_end;
        }
        if j < n && bytes[j] == b'>' {
            out.push('>');
            j += 1;
        }
        i = j;
    }
    out
}

/// Generic Zero-JS Interactive Lowering: converts detected client widgets into pure CSS/HTML primitives.
fn find_enclosing_div_open(html: &str, pos: usize) -> Option<(usize, usize)> {
    // Walk backwards from `pos` using pure ASCII byte comparisons (UTF-8 boundary safe!).
    let bytes = html.as_bytes();
    let mut i = std::cmp::min(pos, bytes.len());
    let mut depth: isize = 0;
    while i > 0 {
        i -= 1;
        if bytes[i] == b'<' {
            if i + 5 <= bytes.len() && bytes[i..i + 5].eq_ignore_ascii_case(b"</div") {
                let next_b = bytes.get(i + 5).copied().unwrap_or(b'>');
                if next_b == b' ' || next_b == b'>' || next_b == b'\t' || next_b == b'\n' || next_b == b'\r' {
                    depth += 1;
                }
            } else if i + 4 <= bytes.len() && bytes[i..i + 4].eq_ignore_ascii_case(b"<div") {
                let next_b = bytes.get(i + 4).copied().unwrap_or(b' ');
                if next_b == b' ' || next_b == b'>' || next_b == b'\t' || next_b == b'\n' || next_b == b'\r' || next_b == b'/' {
                    if depth == 0 {
                        if let Some(gt) = html[i..].find('>') {
                            let end = i + gt + 1;
                            if end <= pos {
                                return Some((i, end));
                            }
                        }
                        return None;
                    }
                    depth -= 1;
                }
            }
        }
    }
    None
}

fn add_class_to_open_tag(open_tag: &str, extra_cls: &str) -> String {
    if let Some(cp) = open_tag.find("class=\"") {
        let s = cp + 7;
        if let Some(e) = open_tag[s..].find('"') {
            let existing = &open_tag[s..s + e];
            if existing.split_whitespace().any(|c| c == extra_cls) {
                return open_tag.to_string();
            }
            return format!("{}{} {}{}", &open_tag[..s], existing, extra_cls, &open_tag[s + e..]);
        }
    }
    if open_tag.ends_with('>') {
        format!("{} class=\"{}\">", &open_tag[..open_tag.len() - 1], extra_cls)
    } else {
        open_tag.to_string()
    }
}

fn extract_inner_between(hay: &str, attr_needle: &str, close_tag: &str) -> String {
    if let Some(p) = hay.find(attr_needle) {
        if let Some(gt) = hay[p..].find('>') {
            let s = p + gt + 1;
            if let Some(e) = hay[s..].find(close_tag) {
                return strip_tags_plain(&hay[s..s + e]);
            }
        }
    }
    String::new()
}

fn strip_tags_plain(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in s.chars() {
        if ch == '<' {
            in_tag = true;
            continue;
        }
        if ch == '>' {
            in_tag = false;
            continue;
        }
        if !in_tag {
            out.push(ch);
        }
    }
    out.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// Escape plain text for safe HTML + Click template output (strips tags, decodes entities once, escapes HTML & `{`).
fn escape_click_text(raw: &str) -> String {
    let plain = strip_tags_plain(raw);
    let decoded = security::decode_html_entities(plain.as_str());
    security::escape_html(decoded.as_str()).replace('{', "&#123;")
}

/// Links of a menu as (href, escaped label). A label inside nested markup counts, and an icon link is named by
/// its `aria-label`, `title`, or image `alt`. The logo link home is left out: the menu has its own.
fn menu_links(html: &str) -> Vec<(String, String)> {
    let low = html.to_ascii_lowercase();
    let mut links: Vec<(String, String)> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = low[pos..].find("<a") {
        let start = pos + rel;
        pos = start + 2;
        if !low.as_bytes().get(pos).map(|c| c.is_ascii_whitespace()).unwrap_or(false) { continue; }
        let Some(tag) = open_tag_at(html, start) else { break; };
        let body = start + tag.len();
        let Some(len) = low[body..].find("</a") else { break; };
        pos = body + len;
        let href = security::decode_html_entities(&extract_attr_value(tag, "href")).trim().to_string();
        if href.is_empty() || href.starts_with('#') && href.len() == 1 || href.starts_with("//") || !security::is_safe_url(&href) { continue; }
        let mut inner = html[body..pos].to_string();
        if href == "/" && inner.contains('<') { continue; }
        let mut alt = String::new();
        // Icons carry no label text, whatever their <title> says
        while let Some(s) = inner.to_ascii_lowercase().find("<svg") {
            let end = inner[s..].to_ascii_lowercase().find("</svg>").map(|e| s + e + 6).unwrap_or(inner.len());
            inner = format!("{} {}", &inner[..s], &inner[end..]);
        }
        if let Some(s) = inner.to_ascii_lowercase().find("<img") { alt = open_tag_at(&inner, s).map(|t| extract_attr_value(t, "alt")).unwrap_or_default(); }
        for block in ["<div", "</div", "<p", "</p", "<br", "<small", "<li"] { inner = inner.replace(block, &format!(" {}", block)); }
        let label = [inner, extract_attr_value(tag, "aria-label"), extract_attr_value(tag, "title"), alt].iter()
            .map(|t| escape_click_text(t)).find(|t| !t.is_empty()).unwrap_or_default();
        if !label.is_empty() { links.push((href, label)); }
    }
    links
}

/// Sanitize an HTML/SVG widget inner fragment against XSS, `{expr}` injection, and wrapper-tag breakout (RT-15).
/// Strips blocked closing tags even with whitespace/attributes before `>` (e.g. `</label >`, `</summary\t>`).
fn sanitize_widget_fragment(raw: &str, blocked_closes: &[&str]) -> String {
    let (mut frag, _, _) = sanitize_body_html(raw);
    for close in blocked_closes {
        let tname = close
            .trim()
            .trim_start_matches("</")
            .trim_end_matches('>')
            .trim()
            .to_ascii_lowercase();
        if tname.is_empty() { continue; }
        let needle = format!("</{}", tname);
        loop {
            let fl = frag.to_ascii_lowercase();
            let Some(p) = find_tag_start(fl.as_str(), needle.as_str(), 0) else { break; };
            let end = frag[p..].find('>').map(|r| p + r + 1).unwrap_or(frag.len());
            frag = format!("{}{}", &frag[..p], &frag[end..]);
        }
    }
    frag
}

fn extract_a11y_toggle_label(dialog_html: &str, key: &str, default_label: &str) -> String {
    let pat = format!("data-a11y-toggle=\"{}\"", key);
    let txt = extract_inner_between(dialog_html, pat.as_str(), "</button>");
    if txt.is_empty() { default_label.to_string() } else { txt }
}

fn extract_a11y_btn_label(dialog_html: &str, attr_pat: &str, default_label: &str) -> String {
    let txt = extract_inner_between(dialog_html, attr_pat, "</button>");
    if txt.is_empty() { default_label.to_string() } else { txt }
}

/// Deprioritize large decorative `loading="eager"` images (width > 96, no explicit fetchpriority)
/// when a page has multiple eager images so preloaded primary webfonts and LCP paint first.
fn hint_secondary_eager_images(html: &str) -> String {
    let html_l = html.to_ascii_lowercase();
    if html_l.matches("loading=\"eager\"").count() < 3 {
        return html.to_string();
    }
    let mut out = String::with_capacity(html.len() + 128);
    let mut pos: usize = 0;
    while let Some(rel) = html_l[pos..].find("<img ") {
        let s = pos + rel;
        out.push_str(&html[pos..s]);
        let Some(gt_rel) = html[s..].find('>') else {
            out.push_str(&html[s..]);
            return out;
        };
        let tag = &html[s..s + gt_rel + 1];
        let tag_l = tag.to_ascii_lowercase();
        let w_val: usize = extract_attr_value(tag, "width").parse().unwrap_or(0);
        if tag_l.contains("loading=\"eager\"") && !tag_l.contains("fetchpriority=") && w_val > 96 {
            out.push_str("<img fetchpriority=\"low\" ");
            out.push_str(&tag[5..]);
        } else {
            out.push_str(tag);
        }
        pos = s + gt_rel + 1;
    }
    out.push_str(&html[pos..]);
    out
}

/// Lower common JS-backed interactive patterns into zero-JS native HTML/CSS equivalents.
/// When a `RenderedCapture` is provided, uses exact captured DOM/geometry/velocity/styles
/// rather than guessing or inventing copy.
pub fn lower_interactive_widgets(html: &str) -> (String, String, usize) {
    let (h, c, n, _keep) = lower_interactive_widgets_ex(html, None, "/", "", "");
    (h, c, n)
}

fn extract_first_style_val(chunk: &str) -> String {
    extract_attr_value(chunk, "style")
}

fn replace_first_style_val(chunk: &str, new_style: &str) -> String {
    if new_style.is_empty() { return chunk.to_string(); }
    if let Some(sp) = chunk.find("style=\"") {
        let vs = sp + 7;
        if let Some(ve) = chunk[vs..].find('"') {
            return format!("{}style=\"{}\"{}", &chunk[..sp], new_style, &chunk[vs + ve + 1..]);
        }
    }
    chunk.to_string()
}

pub fn set_mobile_drawer_current(drawer_html: &str, route: &str) -> String {
    // Generic active-route highlight transfer for cached per-locale mobile drawers:
    // extracts the active row's own inline styles + current-page badge from the captured inner-page drawer,
    // resets the previously active row to the sibling inactive row's styles, and promotes the target route's link.
    let clean_r = if route == "/" { "/" } else { route.trim_end_matches('/') };
    let mut out = drawer_html.to_string();

    // Find an inactive nav row (an <a> with >=2 child <span>s and no aria-current="page") to read inactive styles
    let mut inact_a_style = String::new();
    let mut inact_s1_style = String::new();
    let mut inact_s2_style = String::new();
    {
        let mut scan = 0usize;
        while let Some(ar) = out[scan..].find("<a ") {
            let as_ = scan + ar;
            let Some(ae_r) = out[as_..].find("</a>") else { break; };
            let chunk = &out[as_..as_ + ae_r + 4];
            if !chunk.contains("aria-current=\"page\"") && chunk.matches("<span").count() >= 2 {
                if let Some(gt) = chunk.find('>') {
                    inact_a_style = extract_first_style_val(&chunk[..gt + 1]);
                    let rest = &chunk[gt + 1..];
                    if let Some(p1) = rest.find("<span") {
                        if let Some(g1) = rest[p1..].find('>') {
                            inact_s1_style = extract_first_style_val(&rest[p1..p1 + g1 + 1]);
                            let r2 = &rest[p1 + g1 + 1..];
                            if let Some(p2) = r2.find("<span") {
                                if let Some(g2) = r2[p2..].find('>') {
                                    inact_s2_style = extract_first_style_val(&r2[p2..p2 + g2 + 1]);
                                }
                            }
                        }
                    }
                    break;
                }
            }
            scan = as_ + ae_r + 4;
        }
    }

    // Extract active row's styles + badge from the existing aria-current="page" nav row, then reset it to inactive
    let mut act_a_style = String::new();
    let mut act_s1_style = String::new();
    let mut act_s2_style = String::new();
    let mut badge_html = String::new();
    if let Some(ac_pos) = out.find("aria-current=\"page\"") {
        if let Some(a_s) = out[..ac_pos].rfind("<a ") {
            if let Some(a_e_rel) = out[a_s..].find("</a>") {
                let a_e = a_s + a_e_rel + 4;
                let a_chunk = out[a_s..a_e].to_string();
                if a_chunk.matches("<span").count() >= 2 {
                    if let Some(gt) = a_chunk.find('>') {
                        act_a_style = extract_first_style_val(&a_chunk[..gt + 1]);
                        let mut body = a_chunk[gt + 1..a_chunk.len() - 4].to_string();
                        if let Some(sp_s) = body.rfind("<span") {
                            if let Some(sp_e_rel) = body[sp_s..].find("</span>") {
                                let cand = &body[sp_s..sp_s + sp_e_rel + 7];
                                if cand.to_ascii_lowercase().contains("uppercase") || cand.contains("ml-auto") {
                                    badge_html = cand.to_string();
                                    body = format!("{}{}", &body[..sp_s], &body[sp_s + sp_e_rel + 7..]);
                                }
                            }
                        }
                        if let Some(p1) = body.find("<span") {
                            if let Some(g1) = body[p1..].find('>') {
                                act_s1_style = extract_first_style_val(&body[p1..p1 + g1 + 1]);
                                let s1_new = replace_first_style_val(&body[p1..p1 + g1 + 1], inact_s1_style.as_str());
                                body = format!("{}{}{}", &body[..p1], s1_new, &body[p1 + g1 + 1..]);
                                let after_s1 = p1 + s1_new.len();
                                if let Some(p2_r) = body[after_s1..].find("<span") {
                                    let p2 = after_s1 + p2_r;
                                    if let Some(g2) = body[p2..].find('>') {
                                        act_s2_style = extract_first_style_val(&body[p2..p2 + g2 + 1]);
                                        let s2_new = replace_first_style_val(&body[p2..p2 + g2 + 1], inact_s2_style.as_str());
                                        body = format!("{}{}{}", &body[..p2], s2_new, &body[p2 + g2 + 1..]);
                                    }
                                }
                            }
                        }
                        let open_reset = replace_first_style_val(&a_chunk[..gt + 1], inact_a_style.as_str())
                            .replace(" aria-current=\"page\"", "");
                        out = format!("{}{}{}{}</a>{}", &out[..a_s], open_reset, body, "", &out[a_e..]);
                    }
                }
            }
        }
    }
    out = out.replace(" aria-current=\"page\"", "");

    // Promote the matching route link (preferring exact match inside nav list; or top-level section prefix match e.g. /work/foo -> /work)
    let find_link = |doc: &str, target: &str| -> Option<usize> {
        let needle = format!("href=\"{}\"", target);
        let mut scan = 0usize;
        while let Some(r) = doc[scan..].find(needle.as_str()) {
            let pos = scan + r;
            if let Some(a_s) = doc[..pos].rfind("<a ") {
                if let Some(ae) = doc[a_s..].find("</a>") {
                    if doc[a_s..a_s + ae].matches("<span").count() >= 2 {
                        return Some(a_s);
                    }
                }
            }
            scan = pos + needle.len();
        }
        // Fallback: first exact href match (e.g. home logo link for /, /es, /zh)
        doc.find(needle.as_str()).and_then(|p| doc[..p].rfind("<a "))
    };

    let target_a = find_link(out.as_str(), clean_r).or_else(|| {
        // For nested routes like /work/foo or /es/work/foo, match parent section nav row
        let parts: Vec<&str> = clean_r.trim_start_matches('/').split('/').collect();
        if parts.len() >= 2 {
            let parent = if parts[0].len() == 2 && parts.len() >= 3 {
                format!("/{}/{}", parts[0], parts[1])
            } else {
                format!("/{}", parts[0])
            };
            find_link(out.as_str(), parent.as_str())
        } else {
            None
        }
    });

    if let Some(a_s) = target_a {
        if let Some(a_e_rel) = out[a_s..].find("</a>") {
            let a_e = a_s + a_e_rel + 4;
            let a_chunk = out[a_s..a_e].to_string();
            if let Some(gt) = a_chunk.find('>') {
                let mut open_t = if a_chunk.matches("<span").count() >= 2 && !act_a_style.is_empty() {
                    replace_first_style_val(&a_chunk[..gt + 1], act_a_style.as_str())
                } else {
                    a_chunk[..gt + 1].to_string()
                };
                open_t = format!("{} aria-current=\"page\">", &open_t[..open_t.len() - 1]);
                let mut body = a_chunk[gt + 1..a_chunk.len() - 4].to_string();
                if body.matches("<span").count() >= 2 {
                    if !act_s1_style.is_empty() {
                        if let Some(p1) = body.find("<span") {
                            if let Some(g1) = body[p1..].find('>') {
                                let s1_new = replace_first_style_val(&body[p1..p1 + g1 + 1], act_s1_style.as_str());
                                body = format!("{}{}{}", &body[..p1], s1_new, &body[p1 + g1 + 1..]);
                                let after_s1 = p1 + s1_new.len();
                                if !act_s2_style.is_empty() {
                                    if let Some(p2_r) = body[after_s1..].find("<span") {
                                        let p2 = after_s1 + p2_r;
                                        if let Some(g2) = body[p2..].find('>') {
                                            let s2_new = replace_first_style_val(&body[p2..p2 + g2 + 1], act_s2_style.as_str());
                                            body = format!("{}{}{}", &body[..p2], s2_new, &body[p2 + g2 + 1..]);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !badge_html.is_empty() {
                        body.push_str(badge_html.as_str());
                    }
                }
                out = format!("{}{}{}</a>{}", &out[..a_s], open_t, body, &out[a_e..]);
            }
        }
    }
    out
}

/// Cut the element with this id out of `html`. Returns the rest and the element ("" when there is none).
fn take_element_by_id(html: &str, id: &str) -> (String, String) {
    let none = (html.to_string(), String::new());
    if id.is_empty() || !html.contains(id) { return none; }
    let mut pos = 0usize;
    while let Some(rel) = html[pos..].find('<') {
        let s = pos + rel;
        if html[s..].starts_with("<!--") {
            pos = html[s..].find("-->").map(|e| s + e + 3).unwrap_or(html.len());
            continue;
        }
        pos = s + 1;
        if !html.as_bytes().get(s + 1).map(|c| c.is_ascii_alphabetic()).unwrap_or(false) { continue; }
        let Some(tag) = open_tag_at(html, s) else { return none; };
        pos = s + tag.len();
        if extract_attr_value(tag, "id") != id { continue; }
        let name = tag[1..].split(|c: char| !c.is_ascii_alphanumeric() && c != '-').next().unwrap_or("").to_ascii_lowercase();
        let low = html[pos..].to_ascii_lowercase();
        let (open, close) = (format!("<{}", name), format!("</{}", name));
        let mut depth = 1usize;
        let mut i = 0usize;
        while let Some(r) = low[i..].find('<') {
            let at = i + r;
            let is = |t: &str| low[at..].starts_with(t) && low.as_bytes().get(at + t.len()).map(|c| !c.is_ascii_alphanumeric() && *c != b'-').unwrap_or(false);
            if is(&close) {
                depth -= 1;
                if depth == 0 {
                    let end = low[at..].find('>').map(|g| pos + at + g + 1).unwrap_or(html.len());
                    return (format!("{}{}", &html[..s], &html[end..]), html[s..end].to_string());
                }
            } else if is(&open) { depth += 1; }
            i = at + 1;
        }
        return none;
    }
    none
}

fn inject_popover_on_drawer(drawer_html: &str, drawer_id: &str) -> String {
    // Convert root opening tag of captured mobile drawer to native `popover="auto"` and wire its close button.
    let mut out = drawer_html.to_string();
    if let Some(gt) = out.find('>') {
        let open = &out[..gt];
        let mut new_open = open.to_string();
        if !open.to_ascii_lowercase().contains("id=") {
            new_open.push_str(&format!(" id=\"{}\"", drawer_id));
        }
        if !open.to_ascii_lowercase().contains("popover") {
            new_open.push_str(" popover=\"auto\"");
        }
        new_open = add_class_to_open_tag(&format!("{}>", new_open), "click-mnav-pop");
        out = format!("{}{}", new_open, &out[gt + 1..]);
    }
    // Wire first `<button` inside drawer as native popover hide trigger
    if let Some(bs) = out.find("<button") {
        if let Some(bgt) = out[bs..].find('>') {
            let btag = &out[bs..bs + bgt];
            if !btag.to_ascii_lowercase().contains("popovertarget=") {
                let patched = format!(
                    "{} popovertarget=\"{}\" popovertargetaction=\"hide\">",
                    btag, drawer_id
                );
                out = format!("{}{}{}", &out[..bs], patched, &out[bs + bgt + 1..]);
            }
        }
    }
    out
}

fn lower_accordions_to_details(html: &str, cap: Option<&RenderedCapture>) -> (String, String, usize) {
    let mut out = html.to_string();
    let mut count = 0usize;
    let mut scan = 0usize;
    let mut panel_map: HashMap<String, String> = HashMap::new();
    if let Some(c) = cap {
        for acc in &c.accordions {
            panel_map.insert(acc.controls_id.clone(), acc.panel_html.clone());
        }
    }

    while let Some(b_rel) = out[scan..].find("<button") {
        let btn_s = scan + b_rel;
        let Some(gt_rel) = out[btn_s..].find('>') else { break; };
        let body_s = btn_s + gt_rel + 1;
        let Some(btn_e_rel) = out[body_s..].find("</button>") else { break; };
        let btn_e = body_s + btn_e_rel + 9;
        let open_tag = &out[btn_s..body_s];
        let ctrl = extract_attr_value(open_tag, "aria-controls");
        let exp = extract_attr_value(open_tag, "aria-expanded");
        if ctrl.is_empty() || exp.is_empty() || ctrl.to_ascii_lowercase().contains("menu") || ctrl.to_ascii_lowercase().contains("nav") {
            scan = btn_e;
            continue;
        }
        let id_pat_dq = format!("id=\"{}\"", ctrl);
        let id_pat_sq = format!("id='{}'", ctrl);
        let search_end = port_render::ceil_char_boundary(out.as_str(), (btn_e + 400).min(out.len()));
        let panel_id_rel = out[btn_e..search_end].find(id_pat_dq.as_str())
            .or_else(|| out[btn_e..search_end].find(id_pat_sq.as_str()));
        let Some(pid_rel) = panel_id_rel else {
            scan = btn_e;
            continue;
        };
        let pid_abs = btn_e + pid_rel;
        let Some(div_s) = out[btn_e..pid_abs].rfind('<').map(|x| btn_e + x) else {
            scan = btn_e;
            continue;
        };
        let Some(div_gt) = out[div_s..].find('>') else {
            scan = btn_e;
            continue;
        };
        let div_open = &out[div_s..div_s + div_gt + 1];
        let tag_name: String = div_open[1..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        if tag_name.is_empty() {
            scan = btn_e;
            continue;
        }
        let open_tok = format!("<{}", tag_name);
        let close_tok = format!("</{}>", tag_name);
        let mut depth: i32 = 1;
        let mut cur = div_s + div_gt + 1;
        let mut div_end = 0usize;
        while cur < out.len() && depth > 0 {
            let next_o = out[cur..].find(open_tok.as_str());
            let next_c = out[cur..].find(close_tok.as_str());
            match (next_o, next_c) {
                (Some(o), Some(c)) if o < c => {
                    let after = cur + o + open_tok.len();
                    if after < out.len() && matches!(out.as_bytes()[after], b' ' | b'>' | b'\t' | b'\n') {
                        depth += 1;
                    }
                    cur += o + open_tok.len();
                }
                (_, Some(c)) => {
                    depth -= 1;
                    if depth == 0 {
                        div_end = cur + c + close_tok.len();
                        break;
                    }
                    cur += c + close_tok.len();
                }
                _ => break,
            }
        }
        if div_end == 0 {
            scan = btn_e;
            continue;
        }
        let btn_cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
        let btn_inner = sanitize_widget_fragment(&out[body_s..body_s + btn_e_rel], &["</summary>", "</details>"]);
        let mut clean_div_open = div_open
            .replace(" hidden=\"\"", "")
            .replace(" hidden=\"hidden\"", "")
            .replace(" hidden=''", "")
            .replace(" hidden>", ">")
            .replace(" hidden ", " ");
        if clean_div_open.is_empty() {
            clean_div_open = format!("<div id=\"{}\">", security::escape_html(ctrl.as_str()));
        }
        let panel_inner = if let Some(captured) = panel_map.get(&ctrl) {
            if !captured.trim().is_empty() {
                sanitize_body_html(captured.as_str()).0
            } else {
                out[div_s + div_gt + 1..div_end - close_tok.len()].to_string()
            }
        } else {
            out[div_s + div_gt + 1..div_end - close_tok.len()].to_string()
        };
        let replacement = format!(
            "<details class=\"click-acc\"><summary class=\"{} click-acc-sum\">{}</summary>{}{}{}</details>",
            btn_cls, btn_inner, clean_div_open, panel_inner, close_tok
        );
        out = format!("{}{}{}", &out[..btn_s], replacement, &out[div_end..]);
        scan = btn_s + replacement.len();
        count += 1;
    }

    let css = if count > 0 {
        ".click-acc-sum{list-style:none;cursor:pointer}.click-acc-sum::-webkit-details-marker{display:none}.click-acc[open] > .click-acc-sum svg{transform:rotate(180deg);transition:transform .2s ease}\n".to_string()
    } else {
        String::new()
    };
    (out, css, count)
}

pub fn lower_interactive_widgets_ex_pub(html: &str, cap_opt: Option<&RenderedCapture>, route: &str, canvas_video_html: &str) -> (String, String, usize, Vec<String>) { lower_interactive_widgets_ex(html, cap_opt, route, canvas_video_html, "") }

fn lower_interactive_widgets_ex(
    html: &str,
    cap_opt: Option<&RenderedCapture>,
    route: &str,
    canvas_video_html: &str,
    canvas_stage_css: &str,
) -> (String, String, usize, Vec<String>) {
    let mut out = html.to_string();
    let mut extra_css = String::new();
    let mut count: usize = 0;
    let mut css_keep: Vec<String> = Vec::new();

    // 1. Accessibility Options modal -> Native <button popovertarget="click-a11y"> + <dialog id="click-a11y" popover="auto" class="a11y-dialog">
    // Preserves real <button> semantics, native Escape-to-close, native ::backdrop, and site's own CSS!
    if out.contains("data-a11y-open") {
        let mut dlg_title = "Accessibility Options".to_string();
        let mut close_txt = "Close".to_string();
        let mut sz_lbl = "Text size".to_string();
        let mut sz_n = "Normal".to_string();
        let mut sz_l = "Large".to_string();
        let mut sz_x = "Larger".to_string();
        let mut hc_txt = "High contrast".to_string();
        let mut rm_txt = "Reduce motion".to_string();
        let mut ul_txt = "Underline links".to_string();
        let mut sp_txt = "Readable spacing".to_string();
        let mut rs_txt = "Reset to defaults".to_string();
        let mut stmt_href = "/accessibility".to_string();
        let mut stmt_txt = "Accessibility statement".to_string();

        if let Some(ds) = out.find("<dialog") {
            if let Some(de_rel) = out[ds..].find("</dialog>") {
                let de = ds + de_rel + 9;
                let dlg = &out[ds..de];
                if dlg.contains("a11y") {
                    let t = extract_tag_inner(dlg, "<h2", "</h2>");
                    let t_plain = strip_tags_text(t.as_str());
                    if !t_plain.trim().is_empty() { dlg_title = t_plain.trim().to_string(); }
                    let mut sp_pos = 0usize;
                    while let Some(rel) = dlg[sp_pos..].find("<button") {
                        let s = sp_pos + rel;
                        let Some(gt) = dlg[s..].find('>') else { break; };
                        let b = s + gt + 1;
                        let Some(e_rel) = dlg[b..].find("</button>") else { break; };
                        let tag = &dlg[s..b];
                        let body = dlg[b..b + e_rel].trim();
                        let label_txt = extract_tag_inner(body, "<span", "</span>");
                        let clean_lbl = if !label_txt.is_empty() && !label_txt.contains('<') { label_txt.trim() } else { body };
                        if tag.contains("data-a11y-close") && !clean_lbl.is_empty() && !clean_lbl.contains('<') { close_txt = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-text=\"normal\"") || tag.contains("data-a11y-text-btn=\"normal\"") { sz_n = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-text=\"lg\"") || tag.contains("data-a11y-text-btn=\"lg\"") { sz_l = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-text=\"xl\"") || tag.contains("data-a11y-text-btn=\"xl\"") { sz_x = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-toggle=\"contrast\"") { hc_txt = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-toggle=\"motion\"") { rm_txt = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-toggle=\"links\"") { ul_txt = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-toggle=\"spacing\"") { sp_txt = clean_lbl.to_string(); }
                        else if tag.contains("data-a11y-reset") && !clean_lbl.is_empty() && !clean_lbl.contains('<') { rs_txt = clean_lbl.to_string(); }
                        sp_pos = b + e_rel + 9;
                    }
                    let legend_t = extract_tag_inner(dlg, "<legend", "</legend>");
                    if !legend_t.trim().is_empty() && !legend_t.contains('<') {
                        sz_lbl = legend_t.trim().to_string();
                    } else if let Some(sl_p) = dlg.find("a11y-size-label") {
                        if let Some(gt) = dlg[sl_p..].find('>') {
                            let bs = sl_p + gt + 1;
                            if let Some(pe) = dlg[bs..].find("</") {
                                let pt = strip_tags_text(&dlg[bs..bs + pe]);
                                if !pt.trim().is_empty() { sz_lbl = pt.trim().to_string(); }
                            }
                        }
                    }
                    if let Some(ap) = dlg.find("<a ") {
                        if let Some(agt) = dlg[ap..].find('>') {
                            let atag = &dlg[ap..ap + agt + 1];
                            let h = extract_attr_value(atag, "href");
                            if h.starts_with('/') && !h.starts_with("//") && security::is_safe_url(h.as_str()) {
                                stmt_href = h;
                            }
                            if let Some(ae) = dlg[ap + agt + 1..].find("</a>") {
                                let at = dlg[ap + agt + 1..ap + agt + 1 + ae].trim();
                                if !at.is_empty() && !at.contains('<') { stmt_txt = at.to_string(); }
                            }
                        }
                    }
                    out = format!("{}{}", &out[..ds], &out[de..]);
                }
            }
        }

        // Convert every `data-a11y-open` trigger into a REAL native `<button type="button" popovertarget="click-a11y">`
        let mut a11y_triggers: usize = 0;
        let mut scan = 0usize;
        while let Some(pos_rel) = out[scan..].find("data-a11y-open") {
            let pos = scan + pos_rel;
            let Some(btn_s) = out[..pos].rfind("<button") else {
                scan = pos + 14;
                continue;
            };
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let body_s = btn_s + gt_rel + 1;
            let Some(btn_e_rel) = out[body_s..].find("</button>") else { break; };
            let btn_e = body_s + btn_e_rel + 9;
            let open_tag = &out[btn_s..body_s];
            let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
            let inner = sanitize_widget_fragment(&out[body_s..body_s + btn_e_rel], &["</button>"]);
            let repl = format!(
                "<button type=\"button\" popovertarget=\"click-a11y\" commandfor=\"click-a11y\" command=\"show-modal\" class=\"{}\">{}</button>",
                cls, inner
            );
            out = format!("{}{}{}", &out[..btn_s], repl, &out[btn_e..]);
            scan = btn_s + repl.len();
            a11y_triggers += 1;
        }
        if a11y_triggers > 0 {
            let a11y_modal_html = format!(
                "<dialog id=\"click-a11y\" popover=\"auto\" class=\"a11y-dialog\" aria-labelledby=\"click-a11y-title\">\
<form class=\"a11y-panel\" data-click-no-form-rewrite=\"1\">\
<input type=\"radio\" name=\"click_a11y_sz\" id=\"a11y-size-normal\" class=\"click-sr-only\" checked/>\
<input type=\"radio\" name=\"click_a11y_sz\" id=\"a11y-size-lg\" class=\"click-sr-only\"/>\
<input type=\"radio\" name=\"click_a11y_sz\" id=\"a11y-size-xl\" class=\"click-sr-only\"/>\
<input type=\"checkbox\" id=\"a11y-contrast\" class=\"click-sr-only\"/>\
<input type=\"checkbox\" id=\"a11y-motion\" class=\"click-sr-only\"/>\
<input type=\"checkbox\" id=\"a11y-underline\" class=\"click-sr-only\"/>\
<input type=\"checkbox\" id=\"a11y-spacing\" class=\"click-sr-only\"/>\
<div class=\"a11y-row\"><h2 id=\"click-a11y-title\">{}</h2><button type=\"button\" popovertarget=\"click-a11y\" popovertargetaction=\"hide\" commandfor=\"click-a11y\" command=\"close\" class=\"a11y-btn\">{}</button></div>\
<fieldset><legend>{}</legend><div class=\"a11y-sizes\">\
<label for=\"a11y-size-normal\" class=\"a11y-btn click-a11y-sz-normal\">{}</label>\
<label for=\"a11y-size-lg\" class=\"a11y-btn click-a11y-sz-lg\">{}</label>\
<label for=\"a11y-size-xl\" class=\"a11y-btn click-a11y-sz-xl\">{}</label>\
</div></fieldset>\
<label for=\"a11y-contrast\" class=\"a11y-switch click-a11y-sw-contrast\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label>\
<label for=\"a11y-motion\" class=\"a11y-switch click-a11y-sw-motion\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label>\
<label for=\"a11y-underline\" class=\"a11y-switch click-a11y-sw-underline\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label>\
<label for=\"a11y-spacing\" class=\"a11y-switch click-a11y-sw-spacing\"><span>{}</span><span class=\"a11y-knob\" aria-hidden=\"true\"></span></label>\
<div class=\"a11y-row\"><button type=\"reset\" class=\"a11y-btn\">{}</button><a class=\"a11y-link\" href=\"{}\">{}</a></div>\
</form></dialog>",
                escape_click_text(dlg_title.as_str()),
                escape_click_text(close_txt.as_str()),
                escape_click_text(sz_lbl.as_str()),
                escape_click_text(sz_n.as_str()),
                escape_click_text(sz_l.as_str()),
                escape_click_text(sz_x.as_str()),
                escape_click_text(hc_txt.as_str()),
                escape_click_text(rm_txt.as_str()),
                escape_click_text(ul_txt.as_str()),
                escape_click_text(sp_txt.as_str()),
                escape_click_text(rs_txt.as_str()),
                security::escape_html(stmt_href.as_str()).replace('{', "&#123;"),
                escape_click_text(stmt_txt.as_str())
            );
            out.push_str(a11y_modal_html.as_str());
            extra_css.push_str(A11Y_POPOVER_ZERO_JS_CSS);
            count += a11y_triggers;
        }
    }

    // 2. Generic marquee pause button -> Exact measured stride & velocity (0px jump, exact px/s, localized label)
    {
        let mut scan = 0usize;
        while let Some(b_rel) = out[scan..].find("<button") {
            let btn_s = scan + b_rel;
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let body_s = btn_s + gt_rel + 1;
            let Some(btn_e_rel) = out[body_s..].find("</button>") else { break; };
            let btn_e = body_s + btn_e_rel + 9;
            let open_tag = &out[btn_s..body_s];
            let al_orig = extract_attr_value(open_tag, "aria-label");
            let al = al_orig.to_ascii_lowercase();
            let cls_raw_l = extract_attr_value(open_tag, "class").to_ascii_lowercase();
            let is_mq_pause = (al.contains("pause") && (al.contains("scroll") || al.contains("marquee") || al.contains("list")))
                || al.contains("pausar")
                || al.contains("暂停")
                || cls_raw_l.split_whitespace().any(|c| c.contains("pause"));
            if is_mq_pause {
                let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                let inner = sanitize_widget_fragment(&out[body_s..body_s + btn_e_rel], &["</label>", "</span>"]);
                let play_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"14\" height=\"14\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><polygon points=\"6 3 20 12 6 21 6 3\"></polygon></svg>";
                let effective_lbl = if let Some(c) = cap_opt {
                    if !c.mq_pause_label.is_empty() { c.mq_pause_label.clone() } else if !al_orig.is_empty() { al_orig.clone() } else { "Pause scrolling".to_string() }
                } else if !al_orig.is_empty() {
                    al_orig.clone()
                } else {
                    "Pause scrolling".to_string()
                };
                let safe_lbl = escape_click_text(effective_lbl.as_str());
                let lbl = format!(
                    "<label for=\"click-marquee-pause\" class=\"{} click-mq-btn\" title=\"{}\"><span class=\"click-sr-only\">{}</span><span class=\"click-mq-ico-pause\">{}</span><span class=\"click-mq-ico-play\" aria-hidden=\"true\">{}</span></label>",
                    cls, safe_lbl, safe_lbl, inner, play_svg
                );
                let cb_html = format!("<input type=\"checkbox\" id=\"click-marquee-pause\" class=\"click-sr-only click-mq-ctl\" aria-label=\"{}\"/>", safe_lbl);
                if let Some((row_s, row_e)) = find_enclosing_div_open(out.as_str(), btn_s) {
                    let row_open = add_class_to_open_tag(&out[row_s..row_e], "click-mq-row");
                    let between = out[row_e..btn_s].to_string();
                    let after = out[btn_e..].to_string();
                    out = format!("{}{}{}{}{}{}", &out[..row_s], row_open, cb_html, between, lbl, after);
                } else {
                    out = format!("{}{}{}{}", &out[..btn_s], cb_html, lbl, &out[btn_e..]);
                }
                // Compute exact pixel stride & duration from rendered capture (or repeat count fallback)
                let (d_stride, m_stride, speed) = if let Some(c) = cap_opt {
                    let sp = if c.mq_speed_px_s > 0.0 { c.mq_speed_px_s } else { 18.0 };
                    (c.mq_stride_desktop, c.mq_stride_mobile, sp)
                } else {
                    (0.0, 0.0, 18.0)
                };
                if d_stride > 40.0 {
                    let d_dur = d_stride / speed;
                    extra_css.push_str(&format!(
                        "@keyframes click-mq-scroll{{0%{{transform:translate3d(0,0,0)}}100%{{transform:translate3d(-{:.2}px,0,0)}}}}\n\
.click-mq-row > div > div:first-child,#click-marquee-pause ~ div > div:first-child{{animation:click-mq-scroll {:.2}s linear infinite;will-change:transform}}\n",
                        d_stride, d_dur
                    ));
                    if m_stride > 40.0 && (m_stride - d_stride).abs() > 2.0 {
                        let m_dur = m_stride / speed;
                        extra_css.push_str(&format!(
                            "@media (max-width:767px){{@keyframes click-mq-scroll-m{{0%{{transform:translate3d(0,0,0)}}100%{{transform:translate3d(-{:.2}px,0,0)}}}}.click-mq-row > div > div:first-child,#click-marquee-pause ~ div > div:first-child{{animation-name:click-mq-scroll-m;animation-duration:{:.2}s}}}}\n",
                            m_stride, m_dur
                        ));
                    }
                } else {
                    // Fallback when --no-render: count repeated aria-hidden tracks (3 copies -> -33.3333%, 2 -> -50%)
                    let aria_copies = out.matches("aria-hidden=\"true\"").count().min(3);
                    let pct = if aria_copies >= 2 { "-33.333333%" } else { "-50%" };
                    let dur = if aria_copies >= 2 { "190s" } else { "95s" };
                    extra_css.push_str(&format!(
                        "@keyframes click-mq-scroll{{0%{{transform:translate3d(0,0,0)}}100%{{transform:translate3d({},0,0)}}}}\n\
.click-mq-row > div > div:first-child,#click-marquee-pause ~ div > div:first-child{{animation:click-mq-scroll {} linear infinite;will-change:transform}}\n",
                        pct, dur
                    ));
                }
                // Pause strictly on rail hover/focus-within (NOT pause-button hover), no fake accent color override
                extra_css.push_str(MARQUEE_CONTROLS_ZERO_JS_CSS);
                count += 1;
                break;
            }
            scan = btn_e;
        }
    }

    // 3. Generic ARIA Tablists (`role="tablist"`) -> Pure CSS radio tabs using EXACT captured states (zero invented captions!)
    {
        let mut tab_group_idx: usize = 0;
        let mut search_from: usize = 0;
        while let Some(tl_rel) = out[search_from..].find("role=\"tablist\"") {
            let tl_attr = search_from + tl_rel;
            let Some(tl_open_s) = out[..tl_attr].rfind('<') else { break; };
            let Some(tl_gt) = out[tl_open_s..].find('>') else { break; };
            let tl_body_s = tl_open_s + tl_gt + 1;
            let Some(tl_end_rel) = out[tl_body_s..].find("</div>") else { break; };
            let tl_end = tl_body_s + tl_end_rel + 6;
            let tl_inner = &out[tl_body_s..tl_body_s + tl_end_rel];

            let mut tabs: Vec<(String, String, String)> = Vec::new();
            let mut bpos = 0usize;
            while let Some(br) = tl_inner[bpos..].find("<button") {
                let bs = bpos + br;
                let Some(bgt) = tl_inner[bs..].find('>') else { break; };
                let bb = bs + bgt + 1;
                let Some(be_rel) = tl_inner[bb..].find("</button>") else { break; };
                let btag = &tl_inner[bs..bb];
                let ctrl = extract_attr_value(btag, "aria-controls");
                let bcls = sanitize_attr_token_list(extract_attr_value(btag, "class").as_str());
                let blbl = sanitize_widget_fragment(tl_inner[bb..bb + be_rel].trim(), &["</label>"]);
                if !ctrl.is_empty() {
                    tabs.push((ctrl, bcls, blbl));
                }
                bpos = bb + be_rel + 9;
            }
            if tabs.len() < 2 {
                search_from = tl_end;
                continue;
            }

            let sec_start = out[..tl_open_s].rfind("<section").unwrap_or(tl_open_s);
            let sec_end = out[tl_end..].find("</section>").map(|x| tl_end + x + 10).unwrap_or(out.len());
            if sec_start >= tl_open_s || sec_end <= tl_end {
                search_from = tl_end;
                continue;
            }
            let sec_html = &out[sec_start..sec_end];
            let Some(sec_gt) = sec_html.find('>') else {
                search_from = tl_end;
                continue;
            };
            let gid = format!("click-tg-{}", tab_group_idx);
            let sec_open_new = add_class_to_open_tag(&sec_html[..sec_gt + 1], gid.as_str());

            let mut radios_html = String::new();
            let mut new_tl = String::new();
            let tl_open_tag = out[tl_open_s..tl_body_s].replace("role=\"tablist\"", "role=\"group\"");
            new_tl.push_str(tl_open_tag.as_str());
            for (ti, (_, bcls, blbl)) in tabs.iter().enumerate() {
                let rid = format!("{}-{}", gid, ti);
                let chk = if ti == 0 { " checked" } else { "" };
                radios_html.push_str(&format!(
                    "<input type=\"radio\" name=\"{}\" id=\"{}\" class=\"click-sr-only\"{}/>",
                    gid, rid, chk
                ));
                new_tl.push_str(&format!(
                    "<label for=\"{}\" class=\"{} click-tab-lbl click-tab-lbl-{}\">{}</label>",
                    rid, bcls, ti, blbl
                ));
            }
            new_tl.push_str("</div>");

            let rel_tl_s = tl_open_s - sec_start;
            let rel_tl_e = tl_end - sec_start;
            let mut sec_body = format!(
                "{}{}{}",
                &sec_html[sec_gt + 1..rel_tl_s],
                new_tl,
                &sec_html[rel_tl_e..sec_html.len() - 10]
            );

            // Unhide static tabpanels (display:none controlled by active radio so inactive tabs add 0px height)
            for (ti, (ctrl_id, _, _)) in tabs.iter().enumerate() {
                let id_pat = format!("id=\"{}\"", ctrl_id);
                if let Some(ip) = sec_body.find(id_pat.as_str()) {
                    if let Some(div_s) = sec_body[..ip].rfind('<') {
                        if let Some(div_gt) = sec_body[div_s..].find('>') {
                            let tag = &sec_body[div_s..div_s + div_gt + 1];
                            let mut cleaned = tag
                                .replace(" hidden=\"\"", "")
                                .replace(" hidden=\"hidden\"", "")
                                .replace(" hidden>", ">")
                                .replace(" hidden ", " ");
                            cleaned = add_class_to_open_tag(cleaned.as_str(), &format!("click-tp click-tp-{}", ti));
                            sec_body = format!("{}{}{}", &sec_body[..div_s], cleaned, &sec_body[div_s + div_gt + 1..]);
                        }
                    }
                }
            }

            // Use EXACT captured tab figures & figcaptions when available (ZERO invented copy or site heuristics!)
            let captured_tabs: Option<&Vec<port_render::CapturedTabState>> = cap_opt
                .filter(|c| c.tab_states.len() >= tabs.len())
                .map(|c| &c.tab_states);

            let mut tab_transition = "280ms cubic-bezier(.22,1,.36,1)".to_string();
            if let Some(ctabs) = captured_tabs {
                let safe_tr = safe_css_fragment(ctabs[0].transition.as_str());
                if !safe_tr.is_empty() {
                    tab_transition = safe_tr;
                }
                // Replace the section's <figure> with N exact captured figures (only active one displayed)
                if let Some(fs) = sec_body.find("<figure") {
                    if let Some(fe_rel) = sec_body[fs..].find("</figure>") {
                        let fe = fs + fe_rel + 9;
                        let mut figs_html = String::new();
                        for (ti, ct) in ctabs.iter().take(tabs.len()).enumerate() {
                            if ct.figure_html.trim().is_empty() {
                                continue;
                            }
                            let clean_fig_inner = sanitize_body_html(ct.figure_html.as_str()).0;
                            let fig_cls = sanitize_attr_token_list(ct.figure_class.as_str());
                            figs_html.push_str(&format!(
                                "<figure class=\"{} click-fig click-fig-{}\">{}</figure>",
                                fig_cls, ti, clean_fig_inner
                            ));
                        }
                        if !figs_html.is_empty() {
                            sec_body = format!("{}{}{}", &sec_body[..fs], figs_html, &sec_body[fe..]);
                        }
                    }
                }
            }

            let new_sec = format!("{}{}{}</section>", sec_open_new, radios_html, sec_body);
            out = format!("{}{}{}", &out[..sec_start], new_sec, &out[sec_end..]);

            extra_css.push_str(&format!(
                ".{g} .click-tab-lbl{{cursor:pointer;display:inline-flex;align-items:center;justify-content:center;min-width:44px;text-align:center}}@supports selector(:has(*)){{.{g} .click-tp, .{g} .click-fig{{display:none}}}}@keyframes click-tab-in{{from{{opacity:0}}to{{opacity:1}}}}\n",
                g = gid
            ));
            let (act_col, act_bg, act_ul) = if let Some(c) = cap_opt {
                let sc = safe_css_fragment(c.tab_active_color.as_str());
                let sb = safe_css_fragment(c.tab_active_bg.as_str());
                let su = safe_css_fragment(c.tab_active_underline.as_str());
                (
                    if sc.is_empty() { "var(--text-primary)".to_string() } else { sc },
                    if sb.is_empty() { "transparent".to_string() } else { sb },
                    if su.is_empty() { "var(--accent-primary,currentColor)".to_string() } else { su },
                )
            } else {
                ("var(--text-primary)".to_string(), "transparent".to_string(), "var(--accent-primary,currentColor)".to_string())
            };
            for ti in 0..tabs.len() {
                extra_css.push_str(&format!(
                    ".{g}:has(#{g}-{i}:checked) .click-tab-lbl-{i}{{position:relative;color:{ac};background:{ab};box-shadow:inset 0 -2px 0 {au}}}\n\
.{g}:has(#{g}-{i}:focus-visible) .click-tab-lbl-{i}{{outline:2px solid var(--accent-primary,#35d0ff);outline-offset:2px}}\n\
.{g}:has(#{g}-{i}:checked) .click-tp-{i}{{display:block!important;opacity:1!important;visibility:visible!important;pointer-events:auto!important;animation:click-tab-in {tr}}}\n\
.{g}:has(#{g}-{i}:checked) .click-fig-{i}{{display:block!important;opacity:1!important;visibility:visible!important;pointer-events:auto!important;animation:click-tab-in {tr}}}\n\
@media (forced-colors:active){{.{g}:has(#{g}-{i}:checked) .click-tab-lbl-{i}{{border:2px solid Highlight}}.{g}:has(#{g}-{i}:focus-visible) .click-tab-lbl-{i}{{outline:3px solid CanvasText;outline-offset:2px}}}}\n",
                    g = gid,
                    i = ti,
                    ac = act_col,
                    ab = act_bg,
                    au = act_ul,
                    tr = tab_transition
                ));
            }
            tab_group_idx += 1;
            count += 1;
            search_from = sec_start + new_sec.len();
        }
    }

    // 4. Mobile Navigation Drawer -> Native `<button popovertarget>` + EXACT captured drawer HTML with `popover="auto"`!
    {
        let mut scan = 0usize;
        while let Some(b_rel) = out[scan..].find("<button") {
            let btn_s = scan + b_rel;
            let Some(gt_rel) = out[btn_s..].find('>') else { break; };
            let body_s = btn_s + gt_rel + 1;
            let Some(btn_e_rel) = out[body_s..].find("</button>") else { break; };
            let btn_e = body_s + btn_e_rel + 9;
            let open_tag = &out[btn_s..body_s];
            let ctrl_raw = extract_attr_value(open_tag, "aria-controls");
            let ctrl = sanitize_attr_token_list(ctrl_raw.as_str());
            let al_orig = extract_attr_value(open_tag, "aria-label");
            let al = al_orig.to_ascii_lowercase();
            let is_mob_nav = (!ctrl.is_empty() && (ctrl.to_ascii_lowercase().contains("menu") || ctrl.to_ascii_lowercase().contains("nav")))
                || (al.contains("navigation") && al.contains("menu"))
                || al.contains("menú de navegación")
                || al.contains("导航菜单");
            if is_mob_nav {
                let drawer_id = if !ctrl.is_empty() { ctrl.clone() } else { "click-mnav".to_string() };
                let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                let inner = sanitize_widget_fragment(&out[body_s..body_s + btn_e_rel], &["</button>"]);
                let safe_al = if !al_orig.is_empty() {
                    escape_click_text(al_orig.as_str())
                } else {
                    "Open navigation menu".to_string()
                };
                // Keep REAL `<button type="button" popovertarget="...">` (Enter/Space/Escape native!)
                let trigger_btn = format!(
                    "<button type=\"button\" popovertarget=\"{}\" class=\"{}\" aria-label=\"{}\">{}</button>",
                    drawer_id, cls, safe_al, inner
                );
                let captured_drawer = cap_opt
                    .map(|c| c.mobile_drawer_html.as_str())
                    .unwrap_or("");
                if !captured_drawer.trim().is_empty() {
                    let clean_d = sanitize_body_html(captured_drawer).0;
                    let route_d = set_mobile_drawer_current(clean_d.as_str(), route);
                    let pop_d = inject_popover_on_drawer(route_d.as_str(), drawer_id.as_str());
                    out = format!("{}{}{}", &out[..btn_s], trigger_btn, &out[btn_e..]);
                    let drawer_root = extract_attr_value(open_tag_at(&pop_d, 0).unwrap_or(""), "id");
                    out = take_element_by_id(&out, &drawer_root).0;
                    out.push_str(pop_d.as_str());
                    extra_css.push_str(MOBILE_NAV_POPOVER_CSS);
                } else {
                    // Clean fallback popover drawer when --no-render
                    // The source's own drawer goes: its id would be a duplicate, and `popovertarget` would open it instead
                    out = format!("{}{}{}", &out[..btn_s], trigger_btn, &out[btn_e..]);
                    // The list can also follow the button in the same bar
                    let open = |tag: &str| -> Option<usize> { out[..btn_s].rfind(&format!("<{}", tag)) };
                    let bar_end = ["nav", "header"].iter().filter_map(|tag| {
                        let close = format!("</{}", tag);
                        open(tag).filter(|s| !out[*s..btn_s].contains(&close)).and_then(|_| out[btn_s..].find(&close).map(|e| btn_s + e))
                    }).max().unwrap_or(btn_s);
                    let nav = open("nav").or_else(|| open("header")).map(|s| out[s..bar_end].to_string()).unwrap_or_default();
                    let (rest, own_drawer) = take_element_by_id(&out, &drawer_id);
                    out = rest;
                    let mut links: Vec<(String, String)> = Vec::new();
                    for (href, label) in menu_links(&nav).into_iter().chain(menu_links(&own_drawer)) {
                        if !links.iter().any(|(h, _)| *h == href) { links.push((href, label)); }
                    }
                    let mut list_html = String::new();
                    for (href, txt) in &links {
                        list_html.push_str(&format!(
                            "<a href=\"{}\" class=\"click-mnav-link\">{}</a>",
                            security::escape_html(href.as_str()).replace('{', "&#123;"),
                            txt
                        ));
                    }
                    let pop_d = format!(
                        "<div id=\"{}\" popover=\"auto\" class=\"click-mnav-pop click-mnav-fallback lg:hidden\" role=\"dialog\" aria-label=\"{}\"><div class=\"click-mnav-sheet\"><div class=\"click-mnav-top\"><a href=\"/\" class=\"click-mnav-home\">Home</a><button type=\"button\" popovertarget=\"{}\" popovertargetaction=\"hide\" class=\"click-mnav-x\" aria-label=\"Close\">&times;</button></div><div class=\"click-mnav-list\">{}</div></div></div>",
                        drawer_id, safe_al, drawer_id, list_html
                    );
                    out.push_str(pop_d.as_str());
                    extra_css.push_str(MOBILE_NAV_POPOVER_CSS);
                    extra_css.push_str(MOBILE_NAV_FALLBACK_CSS);
                }
                count += 1;
                break;
            }
            scan = btn_e;
        }
    }

    // 5. Accordions (`button[aria-expanded][aria-controls]`) -> native `<details>/<summary>` (H6)
    {
        let (acc_out, acc_css, acc_n) = lower_accordions_to_details(out.as_str(), cap_opt);
        out = acc_out;
        extra_css.push_str(acc_css.as_str());
        count += acc_n;
    }

    // 6. Scroll-to-form buttons -> native `<a href="#...">` (H6, RT-05e, RT-15)
    if let Some(c) = cap_opt {
        for (btn_txt, target_href) in &c.scroll_to_buttons {
            let trimmed_href = target_href.trim();
            if !trimmed_href.starts_with('#')
                || trimmed_href.len() <= 1
                || trimmed_href.chars().any(|ch| ch.is_whitespace() || (ch as u32) < 0x20 || ch as u32 == 0x7f)
                || !security::is_safe_url(trimmed_href)
            {
                continue;
            }
            let mut scan = 0usize;
            while let Some(b_rel) = out[scan..].find("<button") {
                let bs = scan + b_rel;
                let Some(gt) = out[bs..].find('>') else { break; };
                let body_s = bs + gt + 1;
                let Some(be_rel) = out[body_s..].find("</button>") else { break; };
                let be = body_s + be_rel + 9;
                let open_tag = &out[bs..body_s];
                let inner = &out[body_s..body_s + be_rel];
                let plain = strip_tags_text(inner);
                let is_submit = open_tag.to_ascii_lowercase().contains("type=\"submit\"");
                if !is_submit && plain.trim() == btn_txt.as_str() {
                    let cls = sanitize_attr_token_list(extract_attr_value(open_tag, "class").as_str());
                    let safe_h = security::escape_html(trimmed_href).replace('{', "&#123;");
                    let safe_inner = sanitize_widget_fragment(inner, &["</a>"]);
                    let link = format!("<a href=\"{}\" class=\"{}\">{}</a>", safe_h, cls, safe_inner);
                    out = format!("{}{}{}", &out[..bs], link, &out[be..]);
                    scan = bs + link.len();
                    count += 1;
                    continue;
                }
                scan = be;
            }
        }
    }

    // 7. Scrolled Header -> pure CSS Scroll-Driven Animation using dynamically captured selectors (H5, S5, RT-03)
    if let Some(c) = cap_opt {
        let safe_added: Vec<String> = c.scrolled_nav_added
            .iter()
            .map(|t| sanitize_css_keep_token(t.as_str()))
            .filter(|t| !t.is_empty())
            .collect();
        if !safe_added.is_empty() {
            for cls_tok in &safe_added {
                if !css_keep.contains(cls_tok) {
                    css_keep.push(cls_tok.clone());
                }
            }
            // The probe reads the first <header> or <nav>. Marking that element works whatever its own classes are
            // (`md:flex` or `top-1/2` would need escaping, and a shared utility class would match other elements).
            out = mark_first_header(out.as_str(), "click-scrolled-nav");
            let bg = safe_css_fragment(c.scrolled_nav_bg.as_str());
            let backdrop = safe_css_fragment(c.scrolled_nav_backdrop.as_str());
            let backdrop_css = if backdrop.trim().is_empty() {
                String::new()
            } else {
                format!(";-webkit-backdrop-filter:{b};backdrop-filter:{b}", b = backdrop)
            };
            extra_css.push_str("@supports (animation-timeline:scroll()){@keyframes click-nav-bg{from{opacity:0}to{opacity:1}}.click-scrolled-nav::before{animation:click-nav-bg linear both;animation-timeline:scroll(root);animation-range:20px 21px}}\n");
            // Without scroll timelines the header keeps its scrolled look, so its links stay readable over content
            extra_css.push_str(&format!(
                "@supports not (animation-timeline:scroll()){{.click-scrolled-nav{{background-color:{}!important{}}}.click-scrolled-nav::before{{opacity:1!important}}}}\n",
                if bg.trim().is_empty() { "var(--bg-deck,Canvas)" } else { bg.as_str() },
                backdrop_css
            ));
            if !c.scrolled_cta_bg.is_empty() && !c.scrolled_cta_selector.is_empty() {
                let raw_sel = safe_css_fragment(c.scrolled_cta_selector.as_str());
                let link_part = raw_sel.find(" a.").or_else(|| raw_sel.find(" a[")).map(|p| raw_sel[p + 1..].to_string()).unwrap_or(raw_sel.clone());
                let cta_sel = format!(".click-scrolled-nav {}", link_part);
                let safe_bg = safe_css_fragment(c.scrolled_cta_bg.as_str());
                let safe_col = safe_css_fragment(c.scrolled_cta_color.as_str());
                let safe_sh = safe_css_fragment(c.scrolled_cta_shadow.as_str());
                let safe_bd = safe_css_fragment(c.scrolled_cta_border.as_str());
                let cta_look = format!(
                    "background:{};color:{};box-shadow:{};border-color:{}",
                    safe_bg,
                    if safe_col.is_empty() { "inherit" } else { safe_col.as_str() },
                    if safe_sh.is_empty() { "none" } else { safe_sh.as_str() },
                    if safe_bd.is_empty() { "transparent" } else { safe_bd.as_str() }
                );
                extra_css.push_str(&format!(
                    "@supports (animation-timeline:scroll()){{@keyframes click-nav-cta{{from{{}}to{{{look}}}}}{sel}{{animation:click-nav-cta linear both;animation-timeline:scroll(root);animation-range:20px 21px}}}}\n@supports not (animation-timeline:scroll()){{{sel}{{{look}}}}}\n",
                    look = cta_look,
                    sel = cta_sel
                ));
            }
            count += 1;
        }
    }

    // 8. Calculator Preset Buttons -> pure CSS radio preset switcher (C4)
    if let Some(c) = cap_opt {
        if c.preset_states.len() >= 2 && !c.preset_output_selector.is_empty() {
            let out_id = c.preset_output_selector.trim_start_matches('#');
            let id_pat = format!("id=\"{}\"", out_id);
            if let Some(out_pos) = out.find(id_pat.as_str()) {
                if let Some(main_s) = out[..out_pos].rfind("<main") {
                    if let Some(main_gt) = out[main_s..].find('>') {
                        let mut radios = String::new();
                        for (pi, _) in c.preset_states.iter().enumerate() {
                            let chk = if pi == 0 { " checked" } else { "" };
                            radios.push_str(&format!(
                                "<input type=\"radio\" name=\"click-calc-p\" id=\"click-calc-p-{}\" class=\"click-sr-only\"{}/>",
                                pi, chk
                            ));
                        }
                        out = format!("{}{}{}", &out[..main_s + main_gt + 1], radios, &out[main_s + main_gt + 1..]);
                    }
                }
                // Replace each matching preset button with its radio `<label>`
                for (pi, ps) in c.preset_states.iter().enumerate() {
                    let mut scan = 0usize;
                    while let Some(br) = out[scan..].find("<button") {
                        let bs = scan + br;
                        let Some(gt) = out[bs..].find('>') else { break; };
                        let bb = bs + gt + 1;
                        let Some(be_rel) = out[bb..].find("</button>") else { break; };
                        let be = bb + be_rel + 9;
                        let inner = &out[bb..bb + be_rel];
                        if strip_tags_text(inner).trim() == ps.label.as_str() {
                            let cls = sanitize_attr_token_list(extract_attr_value(&out[bs..bb], "class").as_str());
                            let safe_inner = sanitize_widget_fragment(inner, &["</label>"]);
                            let lbl = format!(
                                "<label for=\"click-calc-p-{}\" class=\"{} click-calc-lbl click-calc-lbl-{}\">{}</label>",
                                pi, cls, pi, safe_inner
                            );
                            out = format!("{}{}{}", &out[..bs], lbl, &out[be..]);
                            break;
                        }
                        scan = be;
                    }
                }
                // Replace output container inner content with N captured preset panels
                if let Some(op2) = out.find(id_pat.as_str()) {
                    if let Some(ds) = out[..op2].rfind('<') {
                        if let Some(dgt) = out[ds..].find('>') {
                            let dopen = &out[ds..ds + dgt + 1];
                            let tname: String = dopen[1..].chars().take_while(|ch| ch.is_ascii_alphanumeric()).collect();
                            let otok = format!("<{}", tname);
                            let ctok = format!("</{}>", tname);
                            let mut depth = 1i32;
                            let mut cur = ds + dgt + 1;
                            let mut dend = 0usize;
                            while cur < out.len() && depth > 0 {
                                let no = out[cur..].find(otok.as_str());
                                let nc = out[cur..].find(ctok.as_str());
                                match (no, nc) {
                                    (Some(o), Some(cc)) if o < cc => {
                                        let a = cur + o + otok.len();
                                        if a < out.len() && matches!(out.as_bytes()[a], b' ' | b'>' | b'\t' | b'\n') { depth += 1; }
                                        cur += o + otok.len();
                                    }
                                    (_, Some(cc)) => {
                                        depth -= 1;
                                        if depth == 0 { dend = cur + cc; break; }
                                        cur += cc + ctok.len();
                                    }
                                    _ => break,
                                }
                            }
                            if dend > ds + dgt + 1 {
                                let mut panels = String::new();
                                for (pi, ps) in c.preset_states.iter().enumerate() {
                                    let clean_o = sanitize_body_html(ps.output_html.as_str()).0;
                                    panels.push_str(&format!("<div class=\"click-calc-out click-calc-out-{}\">{}</div>", pi, clean_o));
                                }
                                out = format!("{}{}{}", &out[..ds + dgt + 1], panels, &out[dend..]);
                                extra_css.push_str(".click-calc-lbl{cursor:pointer}@supports selector(:has(*)){.click-calc-out{display:none}}\n");
                                // Hide dead JS-only clipboard/CSV export buttons inside lowered calculator section (R11)
                                let mut dscan = 0usize;
                                while let Some(br) = out[dscan..].find("<button") {
                                    let bs = dscan + br;
                                    let Some(gt) = out[bs..].find('>') else { break; };
                                    let bb = bs + gt + 1;
                                    let Some(be_r) = out[bb..].find("</button>") else { break; };
                                    let be = bb + be_r + 9;
                                    let btag = &out[bs..bb];
                                    let btxt = strip_tags_text(&out[bb..bb + be_r]).to_ascii_lowercase();
                                    if !btag.contains("popovertarget") && (btxt.contains("copy") || btxt.contains("download csv") || btxt.contains("export csv")) {
                                        out = format!("{}{}", &out[..bs], &out[be..]);
                                        dscan = bs;
                                        continue;
                                    }
                                    dscan = be;
                                }
                                for pi in 0..c.preset_states.len() {
                                    extra_css.push_str(&format!(
                                        "main:has(#click-calc-p-{i}:checked) .click-calc-out-{i}{{display:block}}\nmain:has(#click-calc-p-{i}:checked) .click-calc-lbl-{i}{{border-color:var(--accent-primary);color:var(--text-primary)}}\nmain:has(#click-calc-p-{i}:focus-visible) .click-calc-lbl-{i}{{outline:2px solid var(--accent-primary,#35d0ff);outline-offset:2px}}\n@media (forced-colors:active){{main:has(#click-calc-p-{i}:checked) .click-calc-lbl-{i}{{border:2px solid Highlight}}main:has(#click-calc-p-{i}:focus-visible) .click-calc-lbl-{i}{{outline:3px solid CanvasText;outline-offset:2px}}}}\n",
                                        i = pi
                                    ));
                                }
                                count += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    // 9. Decorative WebGL/2D `<canvas>` stage zero-JS GPU shader adaptation (atomic class-token match + strip)
    if !canvas_video_html.is_empty() {
        let stage_cls = cap_opt.map(|c| c.canvas_stage_class.as_str()).unwrap_or("");
        if !stage_cls.is_empty() {
            let (updated, replaced) = port_shader::replace_stage_canvas(out.as_str(), stage_cls, canvas_video_html);
            if replaced {
                out = updated;
                if !canvas_stage_css.is_empty() {
                    extra_css.push_str(canvas_stage_css);
                    if !canvas_stage_css.ends_with('\n') {
                        extra_css.push('\n');
                    }
                } else {
                    extra_css.push_str(".click-stage-pic,.click-stage-video{position:absolute;inset:0;width:100%!important;height:100%!important;max-width:none!important;object-fit:cover!important;pointer-events:none;opacity:1;z-index:-1}@media (prefers-reduced-motion:reduce){video.click-stage-video{display:none}}\n");
                }
                count += 1;
            }
        }
    }

    // 10. Scroll progress bar (`.scroll-progress`) -> CSS Scroll-Driven Animation (kept active under reduced motion per L3)
    if out.contains("class=\"scroll-progress\"") {
        out = out
            .replace("class=\"scroll-progress\" style=\"transform:scaleX(0)\"", "class=\"scroll-progress\"")
            .replace("class=\"scroll-progress\" style=\"transform: scaleX(0)\"", "class=\"scroll-progress\"");
        extra_css.push_str(SCROLL_PROGRESS_ZERO_JS_CSS);
        count += 1;
    }

    // 11. Content hidden by its own markup until a script runs -> shown (`port_reveal::reveal_css` does the stylesheet part)
    out = port_reveal::settle_hidden_markup(out.as_str());

    // 12. Mobile card fan -> set `data-open` so cards settle flat with visible labels & clickable links on mobile
    // (zero impact on desktop where `[data-open]` rules are scoped to mobile media queries), and drive smooth
    // scroll-linked fan opening via CSS `view()` timeline where supported (C1/B2).
    if out.contains("data-armed") && out.contains("data-in") {
        if let Some(da_pos) = out.find("data-armed=\"\"") {
            out = format!("{}data-armed=\"\" data-open=\"\"{}", &out[..da_pos], &out[da_pos + 13..]);
        } else if let Some(da_pos) = out.find("data-armed>") {
            out = format!("{}data-armed data-open>{}", &out[..da_pos], &out[da_pos + 11..]);
        }
        extra_css.push_str("@media (max-width:767px) and (prefers-reduced-motion:no-preference){@supports (animation-timeline:view()){@keyframes click-card-unfan{from{translate:var(--hand,0 0);rotate:var(--fan,0deg);scale:.88}to{translate:none;rotate:none;scale:1}}@keyframes click-lbl-unfan{from{opacity:0;translate:0 .5rem}to{opacity:1;translate:0 0}}[data-armed][data-open] li[data-in] > a > span:first-child{animation:click-card-unfan linear both;animation-timeline:view();animation-range:entry 0% cover 32%}[data-armed][data-open] li[data-in] > a > span:last-child{animation:click-lbl-unfan linear both;animation-timeline:view();animation-range:entry 12% cover 38%}}}\n");
    }

    // 13. Dead copy buttons (`[data-copy]`) -> hidden per site's own scripting:none contract + user-select:all (M4)
    if out.contains("data-copy") {
        extra_css.push_str("[data-copy]{display:none!important}pre,pre code{user-select:all}\n");
    }

    // 14. Preserve Turnstile/verification placeholder height if captured (M5)
    if let Some(c) = cap_opt {
        if c.turnstile_min_h > 20 {
            extra_css.push_str(&format!("[data-turnstile],.cf-turnstile{{min-height:{}px}}\n", c.turnstile_min_h));
        }
    }

    // 15. Shared rules for generated controls and browsers without the features used above
    if out.contains("click-sr-only") {
        extra_css.push_str(CLICK_SR_ONLY_CSS);
    }
    if out.contains(" popover=") || out.contains(" popover>") {
        extra_css.push_str(POPOVER_FALLBACK_CSS);
    }
    if out.contains("id=\"click-a11y\"") {
        extra_css.push_str(A11Y_FORCED_COLORS_CSS);
    }

    let out = hint_secondary_eager_images(out.as_str());
    (out, extra_css, count, css_keep)
}

/// Add `cls` to the first `<header>` or `<nav>` of the page.
fn mark_first_header(html: &str, cls: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find('<') {
        let s = pos + rel;
        if lower[s..].starts_with("<!--") {
            pos = lower[s..].find("-->").map(|e| s + e + 3).unwrap_or(lower.len());
            continue;
        }
        for name in ["<header", "<nav"] {
            let boundary = lower.as_bytes().get(s + name.len()).map(|c| c.is_ascii_whitespace() || *c == b'>').unwrap_or(false);
            if lower[s..].starts_with(name) && boundary {
                let Some(tag) = open_tag_at(html, s) else { return html.to_string(); };
                return format!("{}{}{}", &html[..s], add_class_to_open_tag(tag, cls), &html[s + tag.len()..]);
            }
        }
        pos = s + 1;
    }
    html.to_string()
}

/// Generated radios and checkboxes stay focusable but invisible, whatever utility classes the site has.
const CLICK_SR_ONLY_CSS: &str = r##"
.click-sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
"##;

/// Browsers without popovers (Safari before 17, Firefox before 125, Chrome before 114) would show them permanently open.
const POPOVER_FALLBACK_CSS: &str = r##"
@supports not selector(:popover-open){[popover]{display:none!important}}
"##;

/// Windows High Contrast drops backgrounds and shadows, so the chosen state needs a border or outline.
const A11Y_FORCED_COLORS_CSS: &str = r##"
@media (forced-colors:active){
#click-a11y .a11y-btn,#click-a11y .a11y-switch{border:1px solid ButtonText}
#a11y-size-normal:checked ~ fieldset .click-a11y-sz-normal,#a11y-size-lg:checked ~ fieldset .click-a11y-sz-lg,#a11y-size-xl:checked ~ fieldset .click-a11y-sz-xl,#a11y-contrast:checked ~ .click-a11y-sw-contrast,#a11y-motion:checked ~ .click-a11y-sw-motion,#a11y-underline:checked ~ .click-a11y-sw-underline,#a11y-spacing:checked ~ .click-a11y-sw-spacing{border:3px solid Highlight}
#a11y-size-normal:focus-visible ~ fieldset .click-a11y-sz-normal,#a11y-size-lg:focus-visible ~ fieldset .click-a11y-sz-lg,#a11y-size-xl:focus-visible ~ fieldset .click-a11y-sz-xl,#a11y-contrast:focus-visible ~ .click-a11y-sw-contrast,#a11y-motion:focus-visible ~ .click-a11y-sw-motion,#a11y-underline:focus-visible ~ .click-a11y-sw-underline,#a11y-spacing:focus-visible ~ .click-a11y-sw-spacing{outline:3px solid CanvasText;outline-offset:2px}
}
"##;

const SCROLL_PROGRESS_ZERO_JS_CSS: &str = r##"
.scroll-progress{transform-origin:left center;transform:scaleX(0)}
@supports (animation-timeline:scroll()){@keyframes click-scroll-progress{from{transform:scaleX(0)}to{transform:scaleX(1)}}.scroll-progress{animation:click-scroll-progress linear both;animation-timeline:scroll(root)}}
"##;

const MOBILE_NAV_POPOVER_CSS: &str = r##"
.click-mnav-pop{border:0;margin:0;padding:0;width:100vw;height:100dvh;max-width:none;max-height:none;inset:0;background:var(--bg-deck,#020a12);color:var(--text-primary,#f8fafc)}
.click-mnav-pop:not(:popover-open){display:none}
.click-mnav-pop::backdrop{background:rgba(0,0,0,.55)}
"##;

const MOBILE_NAV_FALLBACK_CSS: &str = r##"
.click-mnav-sheet{display:flex;flex-direction:column;height:100%;width:100%}
.click-mnav-top{display:flex;align-items:center;justify-content:space-between;padding:max(1rem,env(safe-area-inset-top)) 1.25rem .75rem;border-bottom:1px solid var(--material-border-subtle,rgba(148,163,184,.16))}
.click-mnav-home{font-size:.9375rem;font-weight:600;color:var(--text-primary,#f8fafc);text-decoration:none;min-height:44px;display:inline-flex;align-items:center}
.click-mnav-x{display:inline-flex;align-items:center;justify-content:center;width:3rem;height:3rem;border-radius:999px;border:1px solid var(--material-border,rgba(148,163,184,.28));background:var(--material-panel,rgba(10,20,32,.9));color:var(--text-primary,#f8fafc);font-size:1.5rem;cursor:pointer}
.click-mnav-list{flex:1;overflow-y:auto;padding:1rem 1.25rem;display:flex;flex-direction:column;gap:.25rem;max-width:28rem;width:100%;margin:0 auto}
.click-mnav-link{display:flex;align-items:center;min-height:46px;padding:.5rem 1rem;border-radius:1rem;color:var(--text-secondary,#e2e8f0);font-size:1.125rem;font-weight:600;text-decoration:none}
"##;

const MARQUEE_CONTROLS_ZERO_JS_CSS: &str = r##"
.click-mq-row:has(#click-marquee-pause:focus-visible) .click-mq-btn{outline:2px solid var(--accent-primary,#35d0ff);outline-offset:2px}
.click-mq-row > div:hover > div:first-child,.click-mq-row > div:focus-within > div:first-child,#click-marquee-pause:checked ~ div > div:first-child{animation-play-state:paused}
.click-mq-row:has(#click-marquee-pause:checked) > div > div:first-child{animation-play-state:paused}
.click-mq-btn .click-mq-ico-pause{display:inline-flex;align-items:center;justify-content:center}
.click-mq-btn .click-mq-ico-play{display:none;align-items:center;justify-content:center}
#click-marquee-pause:checked ~ .click-mq-btn .click-mq-ico-pause{display:none}
.click-mq-row:has(#click-marquee-pause:checked) .click-mq-ico-pause{display:none}
#click-marquee-pause:checked ~ .click-mq-btn .click-mq-ico-play{display:inline-flex}
.click-mq-row:has(#click-marquee-pause:checked) .click-mq-ico-play{display:inline-flex}
#click-marquee-pause:focus-visible ~ .click-mq-btn{outline:2px solid var(--accent-primary,#35d0ff);outline-offset:2px}
@media (forced-colors:active){.click-mq-btn{border:1px solid ButtonText}#click-marquee-pause:checked ~ .click-mq-btn{border:3px solid Highlight}#click-marquee-pause:focus-visible ~ .click-mq-btn{outline:3px solid CanvasText;outline-offset:2px}}
@media (prefers-reduced-motion:reduce){.click-mq-row > div > div:first-child,#click-marquee-pause ~ div > div:first-child{animation:none!important}}
"##;

const A11Y_POPOVER_ZERO_JS_CSS: &str = r##"
#click-a11y input:focus-visible + label,#a11y-size-normal:focus-visible ~ fieldset .click-a11y-sz-normal,#a11y-size-lg:focus-visible ~ fieldset .click-a11y-sz-lg,#a11y-size-xl:focus-visible ~ fieldset .click-a11y-sz-xl,#a11y-contrast:focus-visible ~ .click-a11y-sw-contrast,#a11y-motion:focus-visible ~ .click-a11y-sw-motion,#a11y-underline:focus-visible ~ .click-a11y-sw-underline,#a11y-spacing:focus-visible ~ .click-a11y-sw-spacing{outline:2px solid var(--accent-primary,#35d0ff);outline-offset:2px}
#click-a11y:not(:popover-open):not([open]){display:none}
#click-a11y:popover-open,#click-a11y[open]{display:block;position:fixed;inset:0;margin:auto}
#click-a11y .a11y-btn,#click-a11y .a11y-switch{cursor:pointer}
#a11y-size-normal:checked ~ fieldset .click-a11y-sz-normal,#a11y-size-lg:checked ~ fieldset .click-a11y-sz-lg,#a11y-size-xl:checked ~ fieldset .click-a11y-sz-xl{background:var(--accent-primary,#35d0ff);border-color:var(--accent-primary,#35d0ff);color:#00131c;font-weight:600}
#a11y-contrast:checked ~ .click-a11y-sw-contrast .a11y-knob,#a11y-motion:checked ~ .click-a11y-sw-motion .a11y-knob,#a11y-underline:checked ~ .click-a11y-sw-underline .a11y-knob,#a11y-spacing:checked ~ .click-a11y-sw-spacing .a11y-knob{background:var(--accent-primary,#35d0ff);border-color:var(--accent-primary,#35d0ff)}
#a11y-contrast:checked ~ .click-a11y-sw-contrast .a11y-knob:after,#a11y-motion:checked ~ .click-a11y-sw-motion .a11y-knob:after,#a11y-underline:checked ~ .click-a11y-sw-underline .a11y-knob:after,#a11y-spacing:checked ~ .click-a11y-sw-spacing .a11y-knob:after{background:#00131c;transform:translateX(1rem)}
"##;

/// True when a path is a page rather than a file such as `/feed.xml` or `/app.css`.
fn is_page_path(path: &str) -> bool {
    if !is_safe_asset_path(path) || is_asset_ext(path) { return false; }
    if ["/api/", "/_astro/", "/_next/", "/cdn-cgi/"].iter().any(|p| path.starts_with(p)) { return false; }
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    ![
        ".css", ".js", ".mjs", ".map", ".json", ".xml", ".rss", ".atom", ".txt", ".md", ".ics", ".vcf",
        ".zip", ".gz", ".dmg", ".exe", ".pkg", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".wasm",
    ].iter().any(|ext| last.ends_with(ext))
}

/// Pages linked from `html` with same-origin `<a href>`, home first.
fn discover_nav_routes(html: &str, origin: &str) -> Vec<String> {
    let mut routes: Vec<String> = vec!["/".to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert("/".to_string());
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<a") {
        let s = pos + rel;
        pos = s + 2;
        if !lower.as_bytes().get(s + 2).map(|c| c.is_ascii_whitespace()).unwrap_or(false) { continue; }
        let Some(tag) = open_tag_at(html, s) else { break; };
        pos = s + tag.len();
        let href = security::decode_html_entities(extract_attr_value(tag, "href").trim());
        if href.starts_with('?') { continue; }
        let local = localize_css_ref(href.as_str(), "/", origin).unwrap_or(href);
        let path = strip_query_frag(local.as_str());
        if !is_page_path(path) { continue; }
        let norm = if path.len() > 1 { path.trim_end_matches('/').to_string() } else { "/".to_string() };
        if seen.insert(norm.clone()) {
            routes.push(norm);
        }
    }
    routes
}


pub fn parse_sitemap_lastmods(xml: &str, base_origin: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    let lower = xml.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(ur) = lower[pos..].find("<url>").or_else(|| lower[pos..].find("<url ")) {
        let us = pos + ur;
        let Some(ue_r) = lower[us..].find("</url>") else { break; };
        let block = &xml[us..us + ue_r];
        let blow = &lower[us..us + ue_r];
        if let (Some(ls), Some(ms)) = (blow.find("<loc>"), blow.find("<lastmod>")) {
            if let (Some(le), Some(me)) = (blow[ls + 5..].find("</loc>"), blow[ms + 9..].find("</lastmod>")) {
                let loc = block[ls + 5..ls + 5 + le].trim();
                let lm = sanitize_single_line(block[ms + 9..ms + 9 + me].trim());
                if !lm.is_empty() && origin_of(loc) == base_origin {
                    let rest = url_path_after_origin(loc);
                    let route = if rest.is_empty() || rest == "/" { "/".to_string() } else { rest.trim_end_matches('/').to_string() };
                    map.insert(route, lm);
                }
            }
        }
        pos = us + ue_r + 6;
    }
    map
}

pub fn parse_sitemap_locs(xml: &str, base_origin: &str) -> (Vec<String>, Vec<String>) {
    let mut page_routes: Vec<String> = Vec::new();
    let mut child_sitemaps: Vec<String> = Vec::new();
    if base_origin.trim().is_empty() {
        return (page_routes, child_sitemaps);
    }
    let lower = xml.to_ascii_lowercase();
    let is_index = lower.contains("<sitemapindex");
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<loc>") {
        let s = pos + rel + 5;
        let Some(e_rel) = lower[s..].find("</loc>") else { break; };
        let loc = security::decode_html_entities(xml[s..s + e_rel].trim());
        let loc_origin = origin_of(loc.as_str());
        if !loc_origin.is_empty() && loc_origin == base_origin {
            let path_part = strip_query_frag(url_path_after_origin(loc.as_str()));
            if is_index && path_part.to_ascii_lowercase().ends_with(".xml") {
                if is_safe_asset_path(path_part) {
                    child_sitemaps.push(format!("{}{}", base_origin, path_part));
                }
            } else if path_part.is_empty() || path_part == "/" {
                page_routes.push("/".to_string());
            } else if is_page_path(path_part) {
                page_routes.push(path_part.trim_end_matches('/').to_string());
            }
        }
        pos = s + e_rel + 6;
    }
    (page_routes, child_sitemaps)
}

/// Guards against sitemap indexes that generate endless children.
const MAX_CHILD_SITEMAPS: usize = 1024;

fn discover_sitemap_routes(base_origin: &str, max_pages: usize) -> Vec<String> {
    let mut routes: Vec<String> = vec!["/".to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert("/".to_string());
    let mut visited_sm: HashSet<String> = HashSet::new();
    let mut queue: Vec<String> = Vec::new();

    // Try /sitemap.xml first; fall back to /sitemap-index.xml only if /sitemap.xml yields nothing
    let primary_sm = format!("{}/sitemap.xml", base_origin);
    visited_sm.insert(primary_sm.clone());
    let mut found_any_sitemap = false;
    if let Ok(xml) = fetch_text_checked(primary_sm.as_str(), base_origin) {
        let (pages, children) = parse_sitemap_locs(xml.as_str(), base_origin);
        if !pages.is_empty() || !children.is_empty() {
            found_any_sitemap = true;
            for r in pages {
                if routes.len() >= max_pages { break; }
                if seen.insert(r.clone()) { routes.push(r); }
            }
            for c in children {
                if queue.len() < MAX_CHILD_SITEMAPS && visited_sm.insert(c.clone()) {
                    queue.push(c);
                }
            }
        }
    }
    if !found_any_sitemap {
        let idx_sm = format!("{}/sitemap-index.xml", base_origin);
        if visited_sm.insert(idx_sm.clone()) {
            queue.push(idx_sm);
        }
    }

    // Drain ALL queued child sitemaps cleanly up to max_pages (never abort after first child!)
    let mut qi = 0;
    while qi < queue.len() && routes.len() < max_pages {
        let sm_url = queue[qi].clone();
        qi += 1;
        let Ok(xml) = fetch_text_checked(sm_url.as_str(), base_origin) else { continue; };
        let (pages, children) = parse_sitemap_locs(xml.as_str(), base_origin);
        for c in children {
            if queue.len() < MAX_CHILD_SITEMAPS && visited_sm.insert(c.clone()) {
                queue.push(c);
            }
        }
        for r in pages {
            if routes.len() >= max_pages { break; }
            if seen.insert(r.clone()) {
                routes.push(r);
            }
        }
    }
    routes
}

/// Refuse any output folder that Click does not own. Owned: missing, empty (repo metadata aside), or holding
/// `click.toml`, the port marker, or a port report. A `src/` folder proves nothing. `force` skips only this test.
fn check_out_dir_safe(out_dir: &str, force: bool) -> Result<(), String> {
    check_no_symlink(out_dir)?;
    for sub in ["src/pages", "src/layouts", "src/styles", "src/head", "public"] {
        check_no_symlink_ancestors(out_dir, sub)?;
    }
    let p = std::path::Path::new(out_dir);
    if p.exists() {
        if !p.is_dir() {
            return Err(format!("output path '{}' is a file, not a folder", out_dir));
        }
        let is_owned = ["click.toml", PORT_MARKER, "click-port-report.json"]
            .iter()
            .any(|f| std::path::Path::new(&format!("{}/{}", out_dir, f)).is_file());
        let is_empty = std::fs::read_dir(out_dir)
            .map(|mut rd| {
                let mut only_meta = true;
                for ent in rd.by_ref() {
                    if let Ok(e) = ent {
                        let nm = e.file_name().to_string_lossy().to_string();
                        if nm != ".git" && nm != "media-provenance.json" && nm != ".gitignore" {
                            only_meta = false;
                            break;
                        }
                    }
                }
                only_meta
            })
            .unwrap_or(false);
        if !is_empty && !is_owned && !force {
            return Err(format!(
                "refused to write into '{}': it is not empty and holds no click.toml or earlier port output (choose an empty folder, or use force)",
                out_dir
            ));
        }
    }
    Ok(())
}

/// Create the project folders and leave the marker that lets an interrupted port run again.
fn prepare_out_dir(out_dir: &str) -> Result<(), String> {
    let root_trim = out_dir.trim_end_matches('/');
    let root_check = if root_trim.is_empty() { out_dir } else { root_trim };
    if check_no_symlink(root_check)?.is_none() {
        std::fs::create_dir_all(root_check).map_err(|e| format!("mkdir {}: {}", out_dir, e))?;
        check_no_symlink(root_check)?;
    }
    for sub in ["src/pages", "src/layouts", "src/styles", "src/head", "public"] {
        check_no_symlink_ancestors(root_check, sub)?;
        let mut cur = root_trim.to_string();
        for seg in sub.split('/') {
            cur = format!("{}/{}", cur, seg);
            if check_no_symlink(cur.as_str())?.is_none() {
                std::fs::create_dir(cur.as_str()).map_err(|e| format!("mkdir {}: {}", cur, e))?;
                check_no_symlink(cur.as_str())?;
            }
        }
    }
    write_safe_output(
        root_check,
        PORT_MARKER,
        b"Written by click port. This folder may be overwritten by the next port.\n",
    )
}

/// Absolute path with symlinks resolved. Parts that do not exist yet are appended as written.
fn real_path(path: &str) -> String {
    let given = std::path::Path::new(path);
    let mut head = if given.is_absolute() {
        given.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(given)
    };
    let mut missing: Vec<String> = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&head) {
            let mut out = real.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_string();
            for m in missing.iter().rev() {
                if m == ".." {
                    let cut = out.rfind('/').unwrap_or(0);
                    out.truncate(cut);
                } else if m != "." {
                    out.push('/');
                    out.push_str(m.as_str());
                }
            }
            return out;
        }
        let text = head.to_string_lossy().replace('\\', "/");
        let trimmed = text.trim_end_matches('/');
        let Some(cut) = trimmed.rfind('/') else { return trimmed.to_string(); };
        missing.push(trimmed[cut + 1..].to_string());
        let parent = if cut == 0 { "/".to_string() } else { trimmed[..cut].to_string() };
        head = std::path::PathBuf::from(parent.as_str());
    }
}

/// Refuse to port a project onto itself, into one of its folders, or into a folder that contains it.
fn check_no_overlap(source_dir: &str, out_dir: &str) -> Result<(), String> {
    let mut a = real_path(source_dir);
    let mut b = real_path(out_dir);
    // The usual macOS and Windows disks ignore case
    if cfg!(any(target_os = "macos", windows)) {
        a = a.to_lowercase();
        b = b.to_lowercase();
    }
    if a == b || a.starts_with(&format!("{}/", b)) || b.starts_with(&format!("{}/", a)) {
        return Err(format!(
            "refused overlapping folders: source '{}' and output '{}' (choose an output folder beside the source, such as ../my-click-site)",
            source_dir, out_dir
        ));
    }
    Ok(())
}

/// Write one stylesheet once, named by its content, and add it to the page's list.
fn write_css_chunk(
    out_dir: &str,
    prefix: &str,
    css: &str,
    written: &mut HashMap<String, usize>,
    page_chunks: &mut Vec<String>,
) -> Result<String, String> {
    let fname = format!("{}_{}.css", prefix, &std::crypto::sha256::str(css)[..12]);
    if !written.contains_key(&fname) {
        let rel = format!("src/styles/{}", fname);
        write_safe_output(out_dir, rel.as_str(), css.as_bytes())?;
        written.insert(fname.clone(), css.len());
    }
    if !page_chunks.contains(&fname) {
        page_chunks.push(fname.clone());
    }
    Ok(fname)
}

/// Write a page's extra `<head>` tags once, named by content. Returns the `head_file` name, or "" for none.
fn write_head_chunk(out_dir: &str, tags: &[String]) -> Result<String, String> {
    if tags.is_empty() {
        return Ok(String::new());
    }
    let joined = tags.join("\n  ");
    let name = format!("h_{}.html", &std::crypto::sha256::str(joined.as_str())[..12]);
    let rel = format!("src/head/{}", name);
    write_safe_output(out_dir, rel.as_str(), format!("  {}\n", joined).as_bytes())?;
    Ok(name)
}

/// Record what this page lost: controls without a script behind them, and islands kept as static HTML.
fn note_page_gaps(route: &str, body: &str, islands: usize, gaps: &mut Vec<String>) -> usize {
    let inert = find_inert_controls(body);
    if !inert.is_empty() {
        let mut names: Vec<String> = Vec::new();
        for l in &inert {
            if names.len() < 5 && !names.contains(l) { names.push(l.clone()); }
        }
        gaps.push(format!("route '{}': {} button(s) have no zero-JS action: {}", route, inert.len(), names.join(", ")));
    }
    if islands > 0 {
        gaps.push(format!("route '{}': {} Astro island(s) kept as static HTML; client-only behavior is gone", route, islands));
    }
    inert.len()
}

/// Form actions retained by the port. Dialog forms and Click's accessibility panel do not submit.
fn form_actions(html: &str) -> Vec<Option<String>> {
    let mut actions = Vec::new();
    for (tag, attrs, _) in security::tokenize_open_tags(html, false) {
        if tag != "form" || attrs.iter().any(|(k, v)| k == "data-click-no-form-rewrite"
            || (k == "method" && v.trim().eq_ignore_ascii_case("dialog"))) { continue; }
        let action = attrs.iter().find(|(k, _)| k == "action").map(|(_, v)| security::decode_html_entities(v).trim().to_string());
        actions.push(action);
    }
    actions
}

/// `[forms]` fills in a missing action but never replaces an existing one.
fn unmapped(action: Option<&str>, mapped: bool) -> bool {
    match action { Some(v) => v.is_empty() || v == "#", None => !mapped }
}

pub fn count_unmapped_forms(html: &str, mapped: bool) -> usize {
    form_actions(html).iter().filter(|a| unmapped(a.as_deref(), mapped)).count()
}

#[derive(Default)]
struct FormGaps {
    missing: usize,
    blocked: usize,
}

/// The generated policy grants 'self' and the origin of --form-action. Never
/// silently add another origin just because the source HTML submits there.
fn form_origin(url: &str) -> Option<String> {
    let origin = security::csp_origin(url)?;
    let default_port = if origin.starts_with("https:") { ":443" } else { ":80" };
    Some(origin.strip_suffix(default_port).unwrap_or(&origin).to_string())
}

impl FormGaps {
    fn note(&mut self, route: &str, body: &str, site: &str, mapping: &str, gaps: &mut Vec<String>) {
        let site_origin = form_origin(site);
        let mapped_origin = form_origin(&sanitize_single_line(mapping));
        let mut dead = 0;
        for action in form_actions(body) {
            if unmapped(action.as_deref(), !mapping.trim().is_empty()) { dead += 1; continue; }
            let Some(raw) = action else { continue; };
            let mut url = raw.replace('\\', "/").replace(['\n', '\r', '\t'], "");
            if url.starts_with("//") {
                let scheme = if site.starts_with("http:") { "http:" } else { "https:" };
                url = format!("{}{}", scheme, url);
            }
            let lower = url.to_ascii_lowercase();
            if !is_http_url(&lower) { continue; }
            let origin = form_origin(&url);
            if origin.is_some() && (origin == site_origin || origin == mapped_origin) { continue; }
            self.blocked += 1;
            gaps.push(format!("route '{}': external form action to {} blocked by generated CSP form-action; change the action or configure security.csp_extra_form_action", route, origin.as_deref().unwrap_or("an invalid origin")));
        }
        if dead > 0 {
            gaps.push(format!("route '{}': {} form(s) have no action endpoint; submitting them loses the input", route, dead));
            self.missing += dead;
        }
    }

    fn warn(&self, mapped: bool, warnings: &mut Vec<String>) {
        if self.missing > 0 { warnings.push(unmapped_forms_warning(self.missing, mapped)); }
        if self.blocked > 0 {
            warnings.push(format!("{} external form action(s) blocked by generated CSP form-action; see \"gaps\" in click-port-report.json", self.blocked));
        }
    }
}

fn unmapped_forms_warning(count: usize, mapped: bool) -> String {
    if mapped {
        format!("{} form(s) have an empty action that --form-action does not replace; set their action in src/pages", count)
    } else {
        format!("{} form(s) have no action endpoint; pass --form-action URL or configure [forms] in click.toml", count)
    }
}

/// Validate `--form-action` against wildcards, whitespace, control characters, and unsafe schemes (RT-10).
fn validate_form_action_opt(form_action: &str) -> Result<String, String> {
    let trimmed = form_action.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains('*')
        || trimmed.chars().any(|ch| ch.is_whitespace() || (ch as u32) < 0x20 || ch as u32 == 0x7f || matches!(ch, '"' | '\'' | '\\' | '<' | '>' | ';'))
        || !security::is_safe_url(trimmed)
    {
        return Err(format!("refused unsafe --form-action value '{}'", trimmed));
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        return Ok(trimmed.to_string());
    }
    if security::csp_origin(trimmed).is_none() {
        return Err(format!("refused invalid --form-action origin '{}' (expected https://origin/path or /path)", trimmed));
    }
    Ok(trimmed.to_string())
}

/// `click.toml` lines for `--form-action`: the CSP origin when it is another site, then the `[forms]` table.
fn form_action_config(form_action: &str, site_origin: &str) -> String {
    let Ok(action) = validate_form_action_opt(form_action) else { return String::new(); };
    if action.is_empty() { return String::new(); }
    let mut out = String::new();
    if let Some(action_origin) = security::csp_origin(action.as_str()) {
        if !action_origin.is_empty() && action_origin != site_origin {
            out.push_str(&format!("csp_extra_form_action = \"{}\"\n", action_origin));
        }
    }
    out.push_str(&format!("\n[forms]\ndefault = \"{}\"\n", escape_quoted_value(action.as_str())));
    out
}

const SERVER_CODE_EXTS: [&str; 8] = ["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts"];

fn is_server_code_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name.rsplit('.').next().unwrap_or("");
    SERVER_CODE_EXTS.contains(&ext) && !name.contains(".test.") && !name.contains(".spec.") && !name.contains(".d.")
}

/// A checkout URL may exist only in a component or an API redirect, not the rendered page.
fn payment_sources(root: Option<&str>, mapping: &str) -> Result<security::PaymentHints, String> {
    let mut payments = security::PaymentHints::default();
    payments.note(mapping);
    let Some(root) = root else { return Ok(payments); };
    let mut files = Vec::new();
    for dir in ["src", "app", "pages", "components", "functions", "worker", "public"] {
        let path = format!("{}/{}", root, dir);
        if check_no_symlink(&path)?.map(|m| m.is_dir()).unwrap_or(false) {
            collect_files_no_symlinks(&path, &mut files)?;
        }
    }
    for file in files {
        if is_server_code_file(&file) || file.ends_with(".astro") || file.ends_with(".mdx") {
            if let Ok(source) = std::fs::read_to_string(&file) { payments.note(&source); }
        }
    }
    Ok(payments)
}

/// Code files under `root/rel`, as sorted project-relative paths. Symlinks are never followed.
fn list_server_files(root: &str, rel: &str, out: &mut Vec<String>) -> Result<(), String> {
    if check_no_symlink_ancestors(root, rel)?.is_none() { return Ok(()); }
    let mut files = Vec::new();
    collect_files_no_symlinks(&format!("{}/{}", root, rel), &mut files)?;
    files.sort();
    for file in files {
        if is_server_code_file(&file) { out.push(file[root.len() + 1..].to_string()); }
    }
    Ok(())
}

/// Add a gap for each kind of server code in a source project, which a static port leaves behind:
/// Pages Functions, API routes, middleware, and Worker entrypoints. Returns the number of files.
pub fn note_server_code_gaps(root: &str, gaps: &mut Vec<String>) -> Result<usize, String> {
    let root = root.trim_end_matches('/');
    if !check_no_symlink(root)?.map(|m| m.is_dir()).unwrap_or(false) {
        return Err(format!("cannot scan server code: not a project directory: {}", root));
    }
    let mut groups: Vec<(&str, Vec<String>)> = Vec::new();
    let mut functions: Vec<String> = Vec::new();
    list_server_files(root, "functions", &mut functions)?;
    groups.push(("functions/", functions));

    let mut api: Vec<String> = Vec::new();
    for dir in ["src/pages/api", "pages/api"] { list_server_files(root, dir, &mut api)?; }
    let mut app: Vec<String> = Vec::new();
    for dir in ["src/app", "app"] { list_server_files(root, dir, &mut app)?; }
    api.extend(app.into_iter().filter(|f| f.rsplit('/').next().unwrap_or("").starts_with("route.")));
    groups.push(("API routes", api));

    let existing = |stems: &[&str]| -> Result<Vec<String>, String> {
        let mut found: Vec<String> = Vec::new();
        for stem in stems {
            for ext in SERVER_CODE_EXTS {
                let rel = format!("{}.{}", stem, ext);
                if let Some(meta) = check_no_symlink_ancestors(root, &rel)? {
                    if meta.is_file() { found.push(rel); }
                }
            }
        }
        Ok(found)
    };
    groups.push(("middleware", existing(&["src/middleware", "src/middleware/index", "middleware"])?));

    let mut workers = existing(&["_worker", "public/_worker", "worker", "src/worker", "worker/index", "src/worker/index"])?;
    for name in ["wrangler.toml", "wrangler.jsonc", "wrangler.json"] {
        let Some(meta) = check_no_symlink_ancestors(root, name)? else { continue; };
        let path = format!("{}/{}", root, name);
        if !meta.is_file() { return Err(format!("not a regular file: {}", path)); }
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path, e))?;
        for (i, value) in quoted_value_after(text.as_str(), "main").iter().enumerate() {
            let entry = collapse_single_line(value.trim_start_matches("./"));
            // One-line JSON yields every later string on the line too; keep only what looks like code
            if (i == 0 || is_server_code_file(entry.as_str())) && !entry.is_empty() && !workers.contains(&entry) { workers.push(entry); }
        }
    }
    groups.push(("Worker entrypoint", workers));

    let mut total = 0usize;
    for (kind, files) in &groups {
        if files.is_empty() { continue; }
        total += files.len();
        let more = if files.len() > 20 { format!(", and {} more", files.len() - 20) } else { String::new() };
        let shown: Vec<String> = files.iter().take(20).cloned().collect();
        gaps.push(format!("server code not ported ({}): {}{}", kind, shown.join(", "), more));
    }
    Ok(total)
}

fn server_code_warning(count: usize) -> String {
    format!("{} server file(s) were not ported; deploy or rewrite them separately, see \"gaps\" in click-port-report.json", count)
}

/// `--strict` fails when the port lost form handling or server code.
fn check_strict_gaps(strict: bool, forms: &FormGaps, server_files: usize) -> Result<(), String> {
    if strict && forms.blocked > 0 {
        return Err(format!("strict port failed: {} external form action(s) blocked by generated CSP form-action; see \"gaps\" in click-port-report.json", forms.blocked));
    }
    if strict && forms.missing > 0 {
        return Err(format!("strict port failed: {} unmapped form(s) require --form-action or [forms] in click.toml", forms.missing));
    }
    if strict && server_files > 0 {
        return Err(format!("strict port failed: {} server file(s) were not ported; see \"gaps\" in click-port-report.json", server_files));
    }
    Ok(())
}

/// Stylesheets that load another sheet with `@import` still need that file next to them.
fn collect_css_imports(css: &str, out: &mut HashSet<String>) {
    let mut pos = 0usize;
    while let Some(rel) = css[pos..].find("@import") {
        let s = pos + rel + 7;
        pos = s;
        let rest = css[s..].trim_start();
        let rest = rest.strip_prefix("url(").unwrap_or(rest).trim_start();
        let quote = rest.as_bytes().first().copied().map(|b| if b < 0x80 { b as char } else { ' ' }).unwrap_or(' ');
        let raw = if quote == '"' || quote == '\'' {
            rest[1..].split(quote).next().unwrap_or("")
        } else {
            rest.split(|c| c == ')' || c == ';').next().unwrap_or("").trim()
        };
        let path = strip_query_frag(raw);
        if is_safe_asset_path(path) && path.to_ascii_lowercase().ends_with(".css") {
            out.insert(path.to_string());
        }
    }
}

fn push_limited(list: &mut Vec<String>, items: &[String], what: &str) {
    for it in items.iter().take(20) {
        list.push(it.clone());
    }
    if items.len() > 20 {
        list.push(format!("{} more {}", items.len() - 20, what));
    }
}

/// Port a live Astro/Next.js URL (or local repo + `--from-url`) into a complete zero-JS Click project.
pub fn port_from_url(
    url: &str,
    out_dir: &str,
    local_public_dir: Option<&str>,
    routes_csv: &str,
    max_pages: usize,
) -> Result<PortReport, String> {
    port_from_url_opts(url, out_dir, local_public_dir, routes_csv, max_pages, false)
}

pub fn port_from_url_opts(
    url: &str,
    out_dir: &str,
    local_public_dir: Option<&str>,
    routes_csv: &str,
    max_pages: usize,
    use_sitemap: bool,
) -> Result<PortReport, String> {
    let mut opts = PortOptions::defaults();
    opts.routes_csv = routes_csv.to_string();
    opts.max_pages = max_pages;
    opts.use_sitemap = use_sitemap;
    opts.use_render = false;
    port_from_url_with_options(url, out_dir, local_public_dir, &opts)
}

pub fn port_from_url_with_options(
    url: &str,
    out_dir: &str,
    local_public_dir: Option<&str>,
    opts: &PortOptions,
) -> Result<PortReport, String> {
    port_url_pages(url, out_dir, local_public_dir, None, opts)
}

/// `project_dir` is the local source project when there is one, so its server code can be reported.
fn port_url_pages(
    url: &str,
    out_dir: &str,
    local_public_dir: Option<&str>,
    project_dir: Option<&str>,
    opts: &PortOptions,
) -> Result<PortReport, String> {
    let forms_mapped = !opts.form_action.trim().is_empty();
    let routes_csv = opts.routes_csv.as_str();
    let max_pages = page_limit(opts.max_pages);
    let use_sitemap = opts.use_sitemap;
    let _ = validate_form_action_opt(opts.form_action.as_str())?;
    check_out_dir_safe(out_dir, opts.force)?;
    if let Some(lp) = local_public_dir {
        check_no_symlink(lp)?;
        check_no_overlap(lp, out_dir)?;
    }
    let base_origin = origin_of(url);
    if base_origin.is_empty() {
        return Err(format!("invalid URL: {}", url));
    }
    check_fetch_origin(base_origin.as_str())?;
    let mut warnings: Vec<String> = Vec::new();
    let mut gaps: Vec<String> = Vec::new();
    let server_files = match project_dir { Some(root) => note_server_code_gaps(root, &mut gaps)?, None => 0 };
    let mut payments = payment_sources(project_dir, &opts.form_action)?;
    let render_active = opts.use_render && port_render::has_renderer_for_origin(base_origin.as_str());
    if opts.use_render && !render_active {
        let why = "headless renderer (sandboxed Playwright, or local `clackium` for localhost) was not found or did not start";
        if opts.strict {
            return Err(format!("strict port failed: {} (install it, or pass --no-render to accept unrendered HTML)", why));
        }
        warnings.push(format!("{}; pages were ported from raw HTML, so script-rendered content, tab states, and mobile menus may be missing", why));
    }
    let home_html = fetch_text_checked(url, base_origin.as_str())?;
    let framework = detect_framework_from_html(home_html.as_str());

    let mut sitemap_lastmods: HashMap<String, String> = HashMap::new();
    if use_sitemap {
        for sm_p in ["/sitemap.xml", "/sitemap-index.xml", "/sitemap-0.xml"] {
            let sm_u = format!("{}{}", base_origin.trim_end_matches('/'), sm_p);
            if let Ok(xml) = fetch_text_checked(sm_u.as_str(), base_origin.as_str()) {
                for (k, v) in parse_sitemap_lastmods(xml.as_str(), base_origin.as_str()) {
                    sitemap_lastmods.insert(k, v);
                }
            }
        }
    }
    let mut routes: Vec<String> = if !routes_csv.trim().is_empty() {
        routes_csv
            .split(',')
            .map(|r| {
                let t = r.trim();
                if t.is_empty() || t == "/" { "/".to_string() }
                else if t.starts_with('/') { t.trim_end_matches('/').to_string() }
                else { format!("/{}", t.trim_end_matches('/')) }
            })
            .collect()
    } else if use_sitemap {
        // Ask for one more than the cap, so a cut-off list is noticed below
        let sm = discover_sitemap_routes(base_origin.as_str(), max_pages.saturating_add(1));
        if sm.len() > 1 { sm } else { discover_nav_routes(home_html.as_str(), base_origin.as_str()) }
    } else {
        discover_nav_routes(home_html.as_str(), base_origin.as_str())
    };
    if routes_csv.trim().is_empty() && routes.len() > max_pages {
        routes.truncate(max_pages);
        warnings.push(format!("more pages were found than --max-pages {} allows; the rest were not ported (0 means no limit)", max_pages));
    }

    prepare_out_dir(out_dir)?;
    let mut trailing_slash = detect_trailing_slash(base_origin.as_str(), &routes);

    // Parallel fetch all routes using a bounded 8-worker pool (8x faster on 100+ page sites)
    let mut fetched_pages: Vec<(String, Result<String, String>)> = Vec::with_capacity(routes.len());
    let mut remote_routes: Vec<(usize, String)> = Vec::new();
    for (ri, route) in routes.iter().enumerate() {
        if !is_safe_asset_path(route.as_str()) && route != "/" {
            fetched_pages.push((route.clone(), Err(format!("unsafe route '{}'", route))));
        } else if route == "/" {
            fetched_pages.push((route.clone(), Ok(home_html.clone())));
        } else {
            fetched_pages.push((route.clone(), Err("pending".to_string())));
            remote_routes.push((ri, route.clone()));
        }
    }
    if !remote_routes.is_empty() {
        let workers = std::cmp::min(8usize, remote_routes.len());
        let mut buckets: Vec<Vec<(usize, String)>> = vec![Vec::new(); workers];
        for (k, item) in remote_routes.into_iter().enumerate() {
            buckets[k % workers].push(item);
        }
        let mut handles = Vec::new();
        for bucket in buckets {
            let origin_c = base_origin.clone();
            handles.push(std::thread::spawn(move || {
                let mut res: Vec<(usize, Result<String, String>)> = Vec::with_capacity(bucket.len());
                for (ri, r) in bucket {
                    let u = format!("{}{}", origin_c, r);
                    res.push((ri, fetch_text_checked(u.as_str(), origin_c.as_str())));
                }
                res
            }));
        }
        for h in handles {
            match h.join() {
                Ok(items) => {
                    for (ri, r) in items {
                        fetched_pages[ri].1 = r;
                    }
                }
                Err(_) => return Err("port route fetch worker thread panicked".to_string()),
            }
        }
    }

    let mut css_chunks_written: HashMap<String, usize> = HashMap::new();
    let mut all_assets: HashSet<String> = HashSet::new();
    all_assets.insert("/favicon.ico".to_string());
    // Linked stylesheets by path and media, with the name of the file written for each ("" when it could not be read)
    let mut linked_css: HashMap<String, String> = HashMap::new();

    let mut total_scripts: usize = 0;
    let mut total_islands: usize = 0;
    let mut total_widgets: usize = 0;
    let mut pages_ported: usize = 0;

    // Authoritative trailing_slash detection from fetched non-root pages' <link rel="canonical">
    for (rt, hres) in &fetched_pages {
        if rt.as_str() == "/" || rt.contains('.') { continue; }
        if let Ok(h) = hres {
            let low = h.to_ascii_lowercase();
            if let Some(p) = low.find("rel=\"canonical\"").or_else(|| low.find("rel='canonical'")) {
                let ls = h[..p].rfind('<').unwrap_or(p);
                if let Some(gt) = h[ls..].find('>') {
                    let chref = extract_attr_value(&h[ls..ls + gt + 1], "href");
                    if !chref.is_empty() && chref.contains(rt.trim_matches('/')) {
                        trailing_slash = if chref.ends_with('/') { "always".to_string() } else { "never".to_string() };
                        break;
                    }
                }
            }
        }
    }

    // Port the source site's real 404 page (C5)
    let probe_404_url = format!("{}/__click_404_probe_9f3a", base_origin.trim_end_matches('/'));
    if let Some(html_404) = fetch_text_allow_404(probe_404_url.as_str(), base_origin.as_str()) {
        fetched_pages.push(("/404.html".to_string(), Ok(html_404)));
    }

    // Fetch robots.txt, llms.txt, site.webmanifest when present on origin (H7, RT-11)
    for aux in ["/robots.txt", "/llms.txt", "/site.webmanifest"] {
        let aux_url = format!("{}{}", base_origin.trim_end_matches('/'), aux);
        if let Ok(bytes) = fetch_bytes_checked(aux_url.as_str(), base_origin.as_str()) {
            let rel = format!("public{}", aux);
            let _ = write_safe_output(out_dir, rel.as_str(), &bytes);
        }
    }

    // Rendered-DOM & interactive state capture pass via `clackium` (C1, C3, C4, H2, H3, H4, H5, H6, H9, M3, M6)
    let mut rendered_map: HashMap<String, RenderedCapture> = HashMap::new();
    let mut failed_captures: Vec<String> = Vec::new();
    let mut locale_drawer_cache: HashMap<String, RenderedCapture> = HashMap::new();
    if render_active {
        let mut render_jobs: Vec<(String, String, bool)> = Vec::new();
        let mut seen_lang_mobile: HashSet<String> = HashSet::new();
        let mut seen_lang_inner_mobile: HashSet<String> = HashSet::new();
        for (route, html_res) in &fetched_pages {
            let Ok(raw_h) = html_res else { continue; };
            if route == "/404.html" { continue; }
            let mut rlang = "en".to_string();
            if let Some(hs) = raw_h.to_ascii_lowercase().find("<html") {
                if let Some(gt) = raw_h[hs..].find('>') {
                    let rl = extract_attr_value(&raw_h[hs..hs + gt + 1], "lang");
                    if !rl.trim().is_empty() { rlang = sanitize_lang(rl.as_str()); }
                }
            }
            let is_first_for_lang = seen_lang_mobile.insert(rlang.clone());
            // Generic locale-root detection (e.g. /, /es, /zh, /fr, /de) + structural widget markers (S5)
            let is_locale_root = route == "/" || (route.starts_with('/') && route.len() == 3 && route[1..].bytes().all(|b| b.is_ascii_lowercase()));
            let is_first_inner_for_lang = !is_locale_root && route.matches('/').count() <= 2 && seen_lang_inner_mobile.insert(rlang.clone());
            let is_home_like = is_locale_root || raw_h.contains("role=\"tablist\"") || raw_h.contains("role=\"status\"");
            let main_slice = raw_h.find("<main").map(|m| { let tail = &raw_h[m..]; let end = tail.find("</main>").unwrap_or(tail.len()); &tail[..end] }).unwrap_or("");
            let is_interactive = is_first_for_lang
                || is_first_inner_for_lang
                || is_home_like
                || main_slice.contains("<form")
                || (main_slice.contains("<astro-island") && (main_slice.contains("<button") || main_slice.contains("<input")))
                || (main_slice.contains("type=\"number\"") || main_slice.contains("type=number") || main_slice.contains("type=\"range\""))
                || main_slice.contains("aria-expanded=\"false\"");
            if is_interactive {
                let need_mobile = is_first_for_lang || is_first_inner_for_lang || is_home_like;
                render_jobs.push((route.clone(), raw_h.clone(), need_mobile));
            }
        }
        let mut failed_jobs: Vec<(String, String, bool)> = Vec::new();
        if !render_jobs.is_empty() {
            let workers = std::cmp::min(6usize, render_jobs.len());
            let mut buckets: Vec<Vec<(String, String, bool)>> = vec![Vec::new(); workers];
            for (k, job) in render_jobs.into_iter().enumerate() {
                buckets[k % workers].push(job);
            }
            let mut handles = Vec::new();
            for bucket in buckets {
                let origin_c = base_origin.clone();
                handles.push(std::thread::spawn(move || {
                    let mut ok_v: Vec<(String, RenderedCapture)> = Vec::new();
                    let mut fail_v: Vec<(String, String, bool)> = Vec::new();
                    for (rt, raw_h, need_mob) in bucket {
                        let full_u = if rt == "/" {
                            format!("{}/", origin_c.trim_end_matches('/'))
                        } else {
                            format!("{}{}", origin_c.trim_end_matches('/'), rt)
                        };
                        let cap = port_render::capture_rendered_page(full_u.as_str(), origin_c.as_str(), raw_h.as_str(), need_mob);
                        if cap.ok && (!need_mob || !cap.mobile_drawer_html.is_empty()) {
                            ok_v.push((rt, cap));
                        } else {
                            fail_v.push((rt, raw_h, need_mob));
                        }
                    }
                    (ok_v, fail_v)
                }));
            }
            for h in handles {
                match h.join() {
                    Ok((ok_v, mut fail_v)) => {
                        for (rt, cap) in ok_v { rendered_map.insert(rt, cap); }
                        failed_jobs.append(&mut fail_v);
                    }
                    Err(_) => return Err("rendered capture worker thread panicked".to_string()),
                }
            }
            // Retry any failed capture sequentially once (eliminates transient rate-limit/timeout drops like /es, R2)
            let mut still_failed: Vec<String> = Vec::new();
            for (rt, raw_h, need_mob) in failed_jobs {
                std::thread::sleep(std::time::Duration::from_millis(250));
                let full_u = if rt == "/" {
                    format!("{}/", base_origin.trim_end_matches('/'))
                } else {
                    format!("{}{}", base_origin.trim_end_matches('/'), rt)
                };
                let cap = port_render::capture_rendered_page(full_u.as_str(), base_origin.as_str(), raw_h.as_str(), need_mob);
                if cap.ok && (!need_mob || !cap.mobile_drawer_html.is_empty()) {
                    rendered_map.insert(rt, cap);
                } else {
                    if cap.ok { rendered_map.insert(rt.clone(), cap); }
                    still_failed.push(rt);
                }
            }
            for fr in &still_failed {
                warnings.push(format!("rendered capture failed for route '{}'", fr));
                failed_captures.push(fr.clone());
            }
            // Populate per-locale mobile drawer + scrolled header cache for sibling static pages
            for (route, html_res) in &fetched_pages {
                let Ok(raw_h) = html_res else { continue; };
                if let Some(cap) = rendered_map.get(route) {
                    if !cap.mobile_drawer_html.is_empty() {
                        let mut rlang = "en".to_string();
                        if let Some(hs) = raw_h.to_ascii_lowercase().find("<html") {
                            if let Some(gt) = raw_h[hs..].find('>') {
                                let rl = extract_attr_value(&raw_h[hs..hs + gt + 1], "lang");
                                if !rl.trim().is_empty() { rlang = sanitize_lang(rl.as_str()); }
                            }
                        }
                        let has_row_badge = cap.mobile_drawer_html.contains("aria-current=\"page\"") && (cap.mobile_drawer_html.contains("ml-auto") || cap.mobile_drawer_html.to_ascii_lowercase().contains("uppercase"));
                        let replace_it = match locale_drawer_cache.get(&rlang) {
                            None => true,
                            Some(prev) => has_row_badge && !(prev.mobile_drawer_html.contains("aria-current=\"page\"") && prev.mobile_drawer_html.contains("ml-auto")),
                        };
                        if replace_it {
                            locale_drawer_cache.insert(rlang, cap.clone());
                        }
                    }
                }
            }
        }
    }

    // Optional WebGL/decorative <canvas> stage zero-JS GPU shader adaptation (H1)
    let mut canvas_video_html = String::new();
    let mut canvas_stage_css = String::new();
    let mut has_stage_video = false;
    let any_canvas_stage = rendered_map.values().any(|c| c.has_canvas_stage);
    let mut needs_media_csp = false;
    let detected_stage_cls = rendered_map.values().find(|c| !c.canvas_stage_class.is_empty()).map(|c| c.canvas_stage_class.as_str()).unwrap_or("");
    if opts.capture_canvas && any_canvas_stage {
        if let Some(sh) = port_shader::capture_and_adapt_shader_stage(url, out_dir, detected_stage_cls) {
            canvas_video_html = sh.html;
            canvas_stage_css = sh.css;
            needs_media_csp = sh.needs_media_csp;
            has_stage_video = true;
        }
    }

    let mut site_lang = "en".to_string();
    let mut layouts = LayoutSet::new(false);
    let mut site_head_icons: Vec<String> = Vec::new();
    let mut site_name = "Ported Site".to_string();
    let mut total_inert: usize = 0;
    let mut invalid_json_ld: usize = 0;

    // Classes and theme that scripts put on <html> at load (`dark`, `js`), learned from the first captured page.
    // Pages without their own capture get the same change, or they would lose their theme.
    let mut runtime_added: Vec<String> = Vec::new();
    let mut runtime_removed: Vec<String> = Vec::new();
    let mut runtime_theme: Option<(String, String)> = None;
    for (route, html_res) in &fetched_pages {
        let Ok(raw_h) = html_res else { continue; };
        let Some(cap) = rendered_map.get(route) else { continue; };
        let raw_shell = extract_page_shell(raw_h.as_str());
        let live = sanitize_attr_token_list(cap.html_class.as_str());
        runtime_added = live.split_whitespace().filter(|c| !raw_shell.html_class.split_whitespace().any(|r| r == *c)).map(|c| c.to_string()).collect();
        runtime_removed = raw_shell.html_class.split_whitespace().filter(|c| !live.split_whitespace().any(|l| l == *c)).map(|c| c.to_string()).collect();
        runtime_theme = Some((raw_shell.theme.clone(), sanitize_attr_token_list(cap.html_theme.as_str())));
        break;
    }
    let mut forms = FormGaps::default();
    let mut reveal_cache: HashMap<String, String> = HashMap::new();
    let mut total_copy_buttons: usize = 0;
    let mut total_controlled_inputs: usize = 0;

    for (route, html_res) in fetched_pages {
        let html = match html_res {
            Ok(h) => h,
            Err(e) => {
                warnings.push(format!("skip {}: {}", route, e));
                continue;
            }
        };

        payments.note(&html);
        let mut shell = extract_page_shell(html.as_str());
        if pages_ported == 0 && !shell.lang.is_empty() {
            site_lang = shell.lang.clone();
        }
        let page_lang = if shell.lang.is_empty() { site_lang.clone() } else { shell.lang.clone() };
        if let Some(c) = rendered_map.get(&route) {
            if !c.html_class.is_empty() { shell.html_class = sanitize_attr_token_list(c.html_class.as_str()); }
            if !c.html_theme.is_empty() { shell.theme = sanitize_attr_token_list(c.html_theme.as_str()); }
        } else {
            let mut cls: Vec<String> = shell.html_class.split_whitespace().map(|c| c.to_string()).filter(|c| !runtime_removed.contains(c)).collect();
            for c in &runtime_added {
                if !cls.contains(c) { cls.push(c.clone()); }
            }
            shell.html_class = cls.join(" ");
            if let Some((raw_theme, live_theme)) = &runtime_theme {
                if shell.theme == *raw_theme { shell.theme = live_theme.clone(); }
            }
        }
        // A rendered snapshot shows the settled page: never `no-js`, always `motion-ok`
        if render_active {
            let mut cls: Vec<&str> = shell.html_class.split_whitespace().filter(|c| *c != "no-js").collect();
            if !cls.contains(&"motion-ok") { cls.push("motion-ok"); }
            shell.html_class = cls.join(" ");
        }

        let raw_title = security::decode_html_entities(extract_tag_inner(html.as_str(), "<title", "</title>").as_str());
        let title = collapse_single_line(raw_title.as_str());
        if pages_ported == 0 && !title.is_empty() {
            site_name = collapse_single_line(title.split('|').next().unwrap_or(&title));
        }

        let desc = collapse_single_line(security::decode_html_entities(extract_meta_description(html.as_str()).as_str()).as_str());
        // Relative URLs on a page resolve against the address the site serves it from
        let page_path = if route == "/" || route.contains('.') || trailing_slash != "always" { route.clone() } else { format!("{}/", route) };
        let res = extract_page_resources(html.as_str(), base_origin.as_str(), page_path.as_str());
        invalid_json_ld += res.invalid_json_ld;

        let mut page_style_chunks: Vec<String> = Vec::new();
        for st in &res.inline_styles {
            let fixed = prepare_ported_css(st.as_str(), page_path.as_str(), base_origin.as_str(), render_active);
            collect_asset_paths("", fixed.as_str(), &mut all_assets);
            collect_css_imports(fixed.as_str(), &mut all_assets);
            write_css_chunk(out_dir, "c", fixed.as_str(), &mut css_chunks_written, &mut page_style_chunks)?;
        }
        for (sheet_ref, media) in &res.stylesheets {
            let key = format!("{}\n{}", sheet_ref, media);
            if let Some(known) = linked_css.get(&key).cloned() {
                if !known.is_empty() && !page_style_chunks.contains(&known) { page_style_chunks.push(known); }
                continue;
            }
            let css_url = format!("{}{}", base_origin, sheet_ref);
            let fname = match fetch_text_checked(css_url.as_str(), base_origin.as_str()) {
                Ok(css_text) => {
                    let wrapped = wrap_css_in_media(css_text.as_str(), media.as_str());
                    let fixed = prepare_ported_css(wrapped.as_str(), strip_query_frag(sheet_ref.as_str()), base_origin.as_str(), render_active);
                    collect_asset_paths("", fixed.as_str(), &mut all_assets);
                    collect_css_imports(fixed.as_str(), &mut all_assets);
                    if fixed.trim().is_empty() {
                        String::new()
                    } else {
                        write_css_chunk(out_dir, "c", fixed.as_str(), &mut css_chunks_written, &mut page_style_chunks)?
                    }
                }
                Err(e) => {
                    warnings.push(format!("stylesheet {} is missing from the port: {}", sheet_ref, e));
                    String::new()
                }
            };
            linked_css.insert(key, fname);
        }

        let (page_meta_tags, page_alternates, vp) = extract_page_head_meta(html.as_str(), base_origin.as_str(), &mut all_assets);
        shell.viewport = vp;
        collect_asset_paths(html.as_str(), "", &mut all_assets);

        // Prefer rendered settled DOM when captured, AND ALWAYS fill missing mobile drawer / scrolled nav / canvas class from locale cache (R5)!
        let mut merged_cap_holder: Option<RenderedCapture> = None;
        let locale_fb = locale_drawer_cache.get(&page_lang).or_else(|| locale_drawer_cache.get("en"));
        let page_cap_opt: Option<&RenderedCapture> = if let Some(c) = rendered_map.get(&route) {

            total_copy_buttons += c.copy_buttons;
            total_controlled_inputs += c.controlled_inputs;
            let mut merged = c.clone();
            if let Some(lc) = locale_fb {
                if merged.mobile_drawer_html.is_empty() {
                    merged.mobile_drawer_html = lc.mobile_drawer_html.clone();
                    merged.mobile_drawer_id = lc.mobile_drawer_id.clone();
                }
                if merged.scrolled_nav_added.is_empty() {
                    merged.scrolled_nav_selector = lc.scrolled_nav_selector.clone();
                    merged.scrolled_nav_added = lc.scrolled_nav_added.clone();
                    merged.scrolled_cta_selector = lc.scrolled_cta_selector.clone();
                    merged.scrolled_cta_bg = lc.scrolled_cta_bg.clone();
                    merged.scrolled_cta_border = lc.scrolled_cta_border.clone();
                    merged.scrolled_cta_shadow = lc.scrolled_cta_shadow.clone();
                    merged.scrolled_cta_color = lc.scrolled_cta_color.clone();
                }
                if merged.canvas_stage_class.is_empty() {
                    merged.canvas_stage_class = lc.canvas_stage_class.clone();
                }
            }
            // Localize assets referenced inside captured mobile drawer, tab figures, and calculator presets!
            collect_asset_paths(merged.mobile_drawer_html.as_str(), "", &mut all_assets);
            for ts in &merged.tab_states {
                collect_asset_paths(ts.figure_html.as_str(), "", &mut all_assets);
            }
            for ps in &merged.preset_states {
                collect_asset_paths(ps.output_html.as_str(), "", &mut all_assets);
            }
            merged_cap_holder = Some(merged);
            merged_cap_holder.as_ref()
        } else if let Some(lc) = locale_fb {
            let mut slim = RenderedCapture::default();
            slim.mobile_drawer_html = lc.mobile_drawer_html.clone();
            slim.mobile_drawer_id = lc.mobile_drawer_id.clone();
            slim.scrolled_nav_selector = lc.scrolled_nav_selector.clone();
            slim.scrolled_nav_added = lc.scrolled_nav_added.clone();
            slim.scrolled_cta_selector = lc.scrolled_cta_selector.clone();
            slim.scrolled_cta_bg = lc.scrolled_cta_bg.clone();
            slim.scrolled_cta_border = lc.scrolled_cta_border.clone();
            slim.scrolled_cta_shadow = lc.scrolled_cta_shadow.clone();
            slim.scrolled_cta_color = lc.scrolled_cta_color.clone();
            slim.canvas_stage_class = lc.canvas_stage_class.clone();
            collect_asset_paths(slim.mobile_drawer_html.as_str(), "", &mut all_assets);
            merged_cap_holder = Some(slim);
            merged_cap_holder.as_ref()
        } else {
            None
        };

        let body_inner = if let Some(c) = rendered_map.get(&route) {
            if !c.body_html.is_empty() {
                payments.note(&c.body_html);
                collect_asset_paths(c.body_html.as_str(), "", &mut all_assets);
                c.body_html.clone()
            } else {
                extract_tag_inner(html.as_str(), "<body", "</body>")
            }
        } else {
            extract_tag_inner(html.as_str(), "<body", "</body>")
        };
        let (clean_body, sc, isl) = sanitize_body_html(body_inner.as_str());
        total_scripts += sc;
        total_islands += isl;

        let stage_cls_chk = page_cap_opt.map(|c| c.canvas_stage_class.as_str()).unwrap_or("");
        let page_canvas_video = if has_stage_video && !stage_cls_chk.is_empty() && clean_body.contains(stage_cls_chk) {
            canvas_video_html.as_str()
        } else {
            ""
        };
        let page_canvas_css = if !page_canvas_video.is_empty() { canvas_stage_css.as_str() } else { "" };
        let (lowered_body, mut widget_css, wcount, css_keep) = lower_interactive_widgets_ex(
            clean_body.as_str(),
            page_cap_opt,
            route.as_str(),
            page_canvas_video,
            page_canvas_css,
        );
        total_widgets += wcount;
        total_inert += note_page_gaps(route.as_str(), lowered_body.as_str(), isl, &mut gaps);
        forms.note(&route, &lowered_body, &base_origin, &opts.form_action, &mut gaps);
        let marked = lowered_body.contains("data-reveal");
        let reveal_key = format!("{}\n{}", marked, page_style_chunks.join(","));
        if !reveal_cache.contains_key(&reveal_key) {
            let mut site_css = String::new();
            for chunk in &page_style_chunks {
                let path = format!("{}/src/styles/{}", out_dir, chunk);
                site_css.push_str(&std::fs::read_to_string(path.as_str()).map_err(|e| format!("read {}: {}", path, e))?);
                site_css.push('\n');
            }
            reveal_cache.insert(reveal_key.clone(), port_reveal::reveal_css(&site_css, marked));
        }
        if let Some(reveal) = reveal_cache.get(&reveal_key) { widget_css.push_str(reveal); }
        if !widget_css.is_empty() {
            write_css_chunk(out_dir, "w", widget_css.as_str(), &mut css_chunks_written, &mut page_style_chunks)?;
        }

        let page_json_ld = res.json_ld.iter().map(|j| format!("{}\n", j)).collect::<Vec<String>>().join("");
        for icon in &res.icons {
            if !site_head_icons.contains(icon) { site_head_icons.push(icon.clone()); }
        }
        let head_file_name = write_head_chunk(out_dir, &page_meta_tags)?;
        let layout_name = layouts.name_for(&shell);

        let page_rel_file = if route == "/404.html" {
            "404.click".to_string()
        } else {
            route_to_page_file(route.as_str())
        };
        let page_rel = format!("src/pages/{}", page_rel_file);
        let mut page_src = String::new();
        page_src.push_str("---\n");
        page_src.push_str(&format!("layout = \"{}\"\n", sanitize_frontmatter_quoted(layout_name.as_str())));
        page_src.push_str(&format!("lang = \"{}\"\n", sanitize_lang(page_lang.as_str())));
        page_src.push_str(&format!("title = \"{}\"\n", escape_quoted_value(title.as_str())));
        page_src.push_str(&format!("description = \"{}\"\n", escape_quoted_value(desc.as_str())));
        if lowered_body.contains("click-marquee-pause") && page_cap_opt.map(|c| c.mq_stride_desktop <= 40.0).unwrap_or(true) {
            warnings.push(format!("route '{}': marquee fell back to unmeasured loop estimate (run with --render for exact px/s)", route));
        }
        if !page_style_chunks.is_empty() {
            page_src.push_str(&format!("styles = \"{}\"\n", sanitize_frontmatter_quoted(&page_style_chunks.join(","))));
        }
        if !head_file_name.is_empty() {
            page_src.push_str(&format!("head_file = \"{}\"\n", sanitize_frontmatter_quoted(head_file_name.as_str())));
        }
        let clean_css_keep: Vec<String> = css_keep
            .iter()
            .map(|t| sanitize_css_keep_token(t.as_str()))
            .filter(|t| !t.is_empty())
            .collect();
        if !clean_css_keep.is_empty() {
            page_src.push_str(&format!("css_keep = \"{}\"\n", sanitize_frontmatter_quoted(&clean_css_keep.join(","))));
        }
        if let Some(lm) = sitemap_lastmods.get(&route) {
            if !lm.is_empty() {
                page_src.push_str(&format!("lastmod = \"{}\"\n", sanitize_frontmatter_quoted(lm.as_str())));
            }
        }
        if !page_alternates.is_empty() {
            let alt_str: Vec<String> = page_alternates.iter().map(|(l, h)| format!("{}={}", l, h)).collect();
            page_src.push_str(&format!("alternates = \"{}\"\n", sanitize_frontmatter_quoted(&alt_str.join("|"))));
        }
        page_src.push_str("---\n");
        if !page_json_ld.is_empty() {
            page_src.push_str(page_json_ld.as_str());
        }
        page_src.push_str(lowered_body.as_str());
        page_src.push('\n');
        write_safe_output(out_dir, page_rel.as_str(), page_src.as_bytes())?;
        pages_ported += 1;
    }

    let css_bytes: usize = css_chunks_written.values().sum();

    // Copy local assets first, then parallel-fetch remaining remote assets (8 workers)
    let mut assets_copied: usize = 0;
    let mut remote_assets: Vec<String> = Vec::new();
    for asset_rel in &all_assets {
        if !is_safe_asset_path(asset_rel.as_str()) {
            continue;
        }
        let rel_out = format!("public{}", asset_rel);
        let mut copied = false;
        if let Some(lp) = local_public_dir {
            if check_no_symlink_ancestors(lp, asset_rel.as_str()).is_ok() {
                let cand = format!("{}{}", lp.trim_end_matches('/'), asset_rel);
                if let Ok(meta) = std::fs::symlink_metadata(cand.as_str()) {
                    if meta.is_file() && !meta.file_type().is_symlink() {
                        if let Ok(bytes) = std::fs::read(cand.as_str()) {
                            if write_safe_output(out_dir, rel_out.as_str(), &bytes).is_ok() {
                                copied = true;
                            }
                        }
                    }
                }
            }
        }
        if copied {
            assets_copied += 1;
        } else {
            remote_assets.push(asset_rel.clone());
        }
    }
    if !remote_assets.is_empty() {
        // Pre-create unique parent directories sequentially before spawning parallel workers
        let mut precreated_parents: HashSet<String> = HashSet::new();
        for asset_rel in &remote_assets {
            if !is_safe_asset_path(asset_rel.as_str()) {
                continue;
            }
            let rel_out = format!("public{}", asset_rel);
            if let Some((parent_rel, _)) = rel_out.rsplit_once('/') {
                if !parent_rel.is_empty() && precreated_parents.insert(parent_rel.to_string()) {
                    let _ = ensure_safe_output_dir(out_dir, parent_rel);
                }
            }
        }
        let workers = std::cmp::min(8usize, remote_assets.len());
        let mut buckets: Vec<Vec<String>> = vec![Vec::new(); workers];
        for (k, a) in remote_assets.into_iter().enumerate() {
            buckets[k % workers].push(a);
        }
        let mut handles = Vec::new();
        for bucket in buckets {
            let origin_c = base_origin.clone();
            let out_c = out_dir.to_string();
            handles.push(std::thread::spawn(move || {
                let mut cnt: usize = 0;
                let mut failed: Vec<String> = Vec::new();
                for asset_rel in bucket {
                    if !is_safe_asset_path(asset_rel.as_str()) {
                        continue;
                    }
                    let asset_url = format!("{}{}", origin_c, asset_rel);
                    let rel_out = format!("public{}", asset_rel);
                    let saved = fetch_bytes_checked(asset_url.as_str(), origin_c.as_str())
                        .and_then(|bytes| write_safe_output(out_c.as_str(), rel_out.as_str(), &bytes));
                    match saved {
                        Ok(_) => cnt += 1,
                        // /favicon.ico is always tried, whether or not the site has one
                        Err(e) => if asset_rel != "/favicon.ico" { failed.push(format!("asset {} is missing from the port: {}", asset_rel, e)); },
                    }
                }
                (cnt, failed)
            }));
        }
        let mut failed_assets: Vec<String> = Vec::new();
        for h in handles {
            match h.join() {
                Ok((c, mut failed)) => {
                    assets_copied += c;
                    failed_assets.append(&mut failed);
                }
                Err(_) => return Err("port asset fetch worker thread panicked".to_string()),
            }
        }
        failed_assets.sort();
        push_limited(&mut warnings, &failed_assets, "asset(s) could not be fetched");
    }

    layouts.write_all(out_dir, &site_head_icons)?;

    let mut cfg_src = format!(
        "name = \"{}\"\nsite_url = \"{}\"\ndefault_lang = \"{}\"\n\n[build]\ninline_css = true\npurge_css = true\npreload_fonts = true\nminify = true\nprecompress = true\ntrailing_slash = \"{}\"\n\n[security]\nzero_js = true\nhsts = true\nhsts_preload = false\n",
        escape_quoted_value(site_name.as_str()),
        sanitize_single_line(base_origin.as_str()),
        site_lang,
        trailing_slash
    );
    if needs_media_csp {
        cfg_src.push_str("csp_extra_media = \"'self'\"\n");
    }
    cfg_src.push_str(form_action_config(opts.form_action.as_str(), base_origin.as_str()).as_str());
    write_safe_output(out_dir, "click.toml", cfg_src.as_bytes())?;

    forms.warn(forms_mapped, &mut warnings);
    if let Some(message) = payments.advisory(&crate::config::SiteConfig::defaults()) { warnings.push(message); }
    if server_files > 0 {
        warnings.push(server_code_warning(server_files));
    }
    if any_canvas_stage && !has_stage_video {
        if opts.capture_canvas {
            warnings.push("decorative <canvas> stage capture failed (verify Playwright, Chromium, ffmpeg, and cwebp are available)".to_string());
        } else {
            warnings.push("decorative <canvas> stage detected (re-run with --capture-canvas to adapt it into a zero-JS shader stage)".to_string());
        }
    }
    if total_controlled_inputs > 0 {
        warnings.push(format!("{} free-input calculator field(s) detected (preset states lowered to zero-JS CSS radios; live free-input requires a server route)", total_controlled_inputs));
    }
    if total_copy_buttons > 0 {
        warnings.push(format!("{} clipboard copy button(s) hidden in zero-JS mode (snippets enabled with user-select:all)", total_copy_buttons));
    }
    if total_inert > 0 {
        warnings.push(format!("{} button(s) have no zero-JS action; see \"gaps\" in click-port-report.json", total_inert));
    }
    if invalid_json_ld > 0 {
        warnings.push(format!("{} JSON-LD block(s) dropped: not valid JSON on the source site", invalid_json_ld));
    }
    let report_json = serde_json::json!({
        "framework": framework,
        "rendered_capture": render_active,
        "rendered_pages": rendered_map.len(),
        "failed_captures": failed_captures,
        "pages_ported": pages_ported,
        "trailing_slash": trailing_slash,
        "has_stage_video": has_stage_video,
        "unmapped_forms": forms.missing,
        "blocked_form_actions": forms.blocked,
        "payment_origins": payments.origins,
        "server_files": server_files,
        "controlled_inputs": total_controlled_inputs,
        "copy_buttons": total_copy_buttons,
        "warnings": warnings,
        "gaps": gaps,
    });
    if let Ok(pretty) = serde_json::to_string_pretty(&report_json) {
        write_safe_output(out_dir, "click-port-report.json", pretty.as_bytes())?;
    }
    if opts.strict && !failed_captures.is_empty() {
        return Err(format!("strict port failed: rendered capture failed for {:?}", failed_captures));
    }
    check_strict_gaps(opts.strict, &forms, server_files)?;

    Ok(PortReport {
        framework,
        mode: "full-fidelity-snapshot".to_string(),
        pages_ported,
        assets_copied,
        scripts_stripped: total_scripts,
        islands_unwrapped: total_islands,
        zero_js_widgets: total_widgets,
        css_bytes,
        warnings,
        gaps,
        out_dir: out_dir.to_string(),
    })
}

fn collect_files_no_symlinks(dir: &str, out: &mut Vec<String>) -> Result<(), String> {
    check_no_symlink(dir)?;
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read directory {}: {}", dir, e))?;
    for entry in entries {
        let ent = entry.map_err(|e| format!("read entry in {}: {}", dir, e))?;
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name == "node_modules" { continue; }
        let full = format!("{}/{}", dir.trim_end_matches('/'), name);
        let meta = std::fs::symlink_metadata(full.as_str())
            .map_err(|e| format!("stat {}: {}", full, e))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink in source tree: {}", full));
        }
        if meta.is_dir() {
            collect_files_no_symlinks(full.as_str(), out)?;
        } else if meta.is_file() {
            out.push(full);
        }
    }
    Ok(())
}

/// Strip wrapper component tags like `<Layout ...>` / `</Layout>` in direct-source mode (M12).
fn strip_wrapper_tags(input: &str) -> String {
    let mut s = input.to_string();
    for tag in ["Layout", "BaseLayout", "Fragment"] {
        let open_p = format!("<{}", tag);
        let close_p = format!("</{}>", tag);
        loop {
            let Some(start) = s.find(open_p.as_str()) else { break; };
            let after_name = start + open_p.len();
            if after_name < s.len() {
                let nb = s.as_bytes()[after_name];
                if nb != b'>' && nb != b' ' && nb != b'\t' && nb != b'\n' && nb != b'/' {
                    break;
                }
            }
            let Some(gt_rel) = s[start..].find('>') else { break; };
            s = format!("{}{}", &s[..start], &s[start + gt_rel + 1..]);
        }
        s = s.replace(close_p.as_str(), "");
    }
    s
}

/// Convert Next.js App Router path relative to `app/` into a clean route, dropping `(group)` folders (M12).
fn next_app_rel_to_route(rel: &str) -> String {
    let dir_part = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut segs: Vec<&str> = Vec::new();
    for seg in dir_part.split('/') {
        if seg.is_empty() { continue; }
        // Drop Next.js route groups like `(marketing)`
        if seg.starts_with('(') && seg.ends_with(')') {
            continue;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn convert_source_markup_to_click(raw: &str, is_astro: bool) -> (String, String, String, usize, bool) {
    let mut title = String::new();
    let mut desc = String::new();
    let mut scripts_stripped: usize = 0;

    let mut body = if is_astro {
        let trimmed = raw.trim_start();
        if trimmed.starts_with("---") {
            if let Some(end_rel) = trimmed[3..].find("\n---") {
                let fm = &trimmed[3..3 + end_rel];
                for line in fm.lines() {
                    let t = line.trim();
                    if t.contains("title") && t.contains('"') && title.is_empty() {
                        if let Some(q1) = t.find('"') {
                            if let Some(q2) = t[q1 + 1..].find('"') {
                                title = t[q1 + 1..q1 + 1 + q2].to_string();
                            }
                        }
                    }
                    if t.contains("description") && t.contains('"') && desc.is_empty() {
                        if let Some(q1) = t.find('"') {
                            if let Some(q2) = t[q1 + 1..].find('"') {
                                desc = t[q1 + 1..q1 + 1 + q2].to_string();
                            }
                        }
                    }
                }
                trimmed[3 + end_rel + 4..].trim().to_string()
            } else {
                raw.to_string()
            }
        } else {
            raw.to_string()
        }
    } else {
        let mut extracted = raw.to_string();
        if let Some(rpos) = raw.find("return (") {
            let start = rpos + 8;
            if let Some(end) = raw[start..].rfind(");") {
                extracted = raw[start..start + end].trim().to_string();
            }
        } else if let Some(rpos) = raw.find("return <") {
            let start = rpos + 7;
            if let Some(end) = raw[start..].rfind(';') {
                extracted = raw[start..start + end].trim().to_string();
            }
        }
        extracted
    };

    let has_dynamic_jsx = body.contains(".map(") || body.contains("useState(") || body.contains("useEffect(")
        || body.contains(" && ") || has_jsx_expr_or_component(body.as_str());

    body = strip_wrapper_tags(body.as_str());
    body = body
        .replace("className=", "class=")
        .replace("htmlFor=", "for=")
        .replace("<Link ", "<a ")
        .replace("</Link>", "</a>")
        .replace("<Image ", "<img ")
        .replace("{/*", "<!--")
        .replace("*/}", "-->");

    let (clean, sc, _) = sanitize_body_html(body.as_str());
    scripts_stripped += sc;

    (clean, collapse_single_line(title.as_str()), collapse_single_line(desc.as_str()), scripts_stripped, has_dynamic_jsx)
}

/// First quoted value after `key` on a line that is not a comment.
fn quoted_value_after(text: &str, key: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('#') || t.starts_with('*') { continue; }
        let mut pos = 0usize;
        while let Some(rel) = t[pos..].find(key) {
            let s = pos + rel;
            let after = s + key.len();
            pos = after;
            let whole_word = s == 0 || !matches!(t.as_bytes()[s - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.');
            let rest = t[after..].trim_start_matches(|c| c == '"' || c == '\'' || c == ' ');
            if !whole_word || !(rest.starts_with(':') || rest.starts_with('=')) { continue; }
            // Up to the end of the line: `routes = ["a.com/*", "b.com/*"]` holds several values
            let mut chunk = &rest[1..];
            while let Some(q_at) = chunk.find(|c| c == '"' || c == '\'' || c == '`') {
                let q = chunk.as_bytes()[q_at] as char;
                let Some(len) = chunk[q_at + 1..].find(q) else { break; };
                found.push(chunk[q_at + 1..q_at + 1 + len].to_string());
                chunk = &chunk[q_at + 2 + len..];
            }
            break;
        }
    }
    found
}

fn canonical_href(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<link") {
        let s = pos + rel;
        let Some(tag) = open_tag_at(html, s) else { break; };
        if extract_attr_value(tag, "rel").eq_ignore_ascii_case("canonical") {
            return security::decode_html_entities(extract_attr_value(tag, "href").trim());
        }
        pos = s + tag.len();
    }
    String::new()
}

/// Public origin a URL belongs to, or "" for local previews and invalid values.
fn public_origin(url: &str) -> String {
    let origin = origin_of(url.trim());
    if origin.is_empty() || is_private_host(host_of_origin(origin.as_str()).as_str()) { String::new() } else { origin }
}

/// Find the site's own address: a built page's canonical link, then `site` in the Astro config, then a
/// Cloudflare route. Returns "" when the project does not say.
fn detect_local_site_url(src: &str, html_files: &[(String, String)]) -> String {
    for (_, path) in html_files.iter().take(20) {
        let Ok(html) = std::fs::read_to_string(path.as_str()) else { continue; };
        let origin = public_origin(canonical_href(html.as_str()).as_str());
        if !origin.is_empty() { return origin; }
    }
    for ext in ["mjs", "ts", "js", "mts", "cjs"] {
        let rel = format!("astro.config.{}", ext);
        if !check_no_symlink_ancestors(src, rel.as_str()).ok().flatten().map(|m| m.is_file()).unwrap_or(false) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&format!("{}/{}", src, rel)) else { continue; };
        for v in quoted_value_after(text.as_str(), "site") {
            let origin = public_origin(v.as_str());
            if !origin.is_empty() { return origin; }
        }
    }
    for name in ["wrangler.toml", "wrangler.jsonc", "wrangler.json"] {
        if !check_no_symlink_ancestors(src, name).ok().flatten().map(|m| m.is_file()).unwrap_or(false) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&format!("{}/{}", src, name)) else { continue; };
        for key in ["pattern", "route", "routes"] {
            for v in quoted_value_after(text.as_str(), key) {
                let bare = v.trim_start_matches("https://").trim_start_matches("http://");
                let host = bare.split('/').next().unwrap_or("");
                if host.contains('.') && !host.contains('*') {
                    let origin = public_origin(&format!("https://{}", host));
                    if !origin.is_empty() { return origin; }
                }
            }
        }
    }
    String::new()
}

/// Copy one file of a build folder into `public/` unless it is already there.
fn copy_build_file(build_root: &str, rel: &str, out_dir: &str) -> Result<bool, String> {
    if !is_safe_asset_path(rel) {
        return Ok(false);
    }
    let out_rel = format!("public{}", rel);
    if check_no_symlink_ancestors(out_dir, out_rel.as_str())?.is_some()
        || check_no_symlink_ancestors(build_root, rel).is_err()
    {
        return Ok(false);
    }
    let from = format!("{}{}", build_root, rel);
    if !std::path::Path::new(from.as_str()).is_file() {
        return Ok(false);
    }
    let bytes = std::fs::read(from.as_str()).map_err(|e| format!("read {}: {}", from, e))?;
    write_safe_output(out_dir, out_rel.as_str(), &bytes)?;
    Ok(true)
}

/// Port a local Astro or Next.js project directory directly from source (or prebuilt `dist/`/`out/` if present).
pub fn port_local_project(
    source_dir: &str,
    out_dir: &str,
    from_url: &str,
    routes_csv: &str,
    max_pages: usize,
) -> Result<PortReport, String> {
    let mut opts = PortOptions::defaults();
    opts.from_url = from_url.to_string();
    opts.routes_csv = routes_csv.to_string();
    opts.max_pages = max_pages;
    opts.use_render = false;
    port_local_project_with_options(source_dir, out_dir, &opts)
}

/// Like `port_local_project`, with every option. With `from_url` set, pages come from that URL and files from `public/`.
pub fn port_local_project_with_options(source_dir: &str, out_dir: &str, opts: &PortOptions) -> Result<PortReport, String> {
    let src = source_dir.trim_end_matches('/');
    check_no_symlink(src)?;
    check_no_overlap(source_dir, out_dir)?;

    let pub_dir = format!("{}/public", src);
    check_no_symlink(pub_dir.as_str())?;
    let lp_opt = if std::path::Path::new(pub_dir.as_str()).is_dir() { Some(pub_dir.as_str()) } else { None };

    if !opts.from_url.trim().is_empty() {
        return port_url_pages(opts.from_url.trim(), out_dir, lp_opt, Some(src), opts);
    }

    let _ = validate_form_action_opt(opts.form_action.as_str())?;
    let max_pages = page_limit(opts.max_pages);
    check_out_dir_safe(out_dir, opts.force)?;
    let mut gaps: Vec<String> = Vec::new();
    let server_files = note_server_code_gaps(src, &mut gaps)?;
    let mut payments = payment_sources(Some(src), &opts.form_action)?;
    let framework = detect_framework_from_dir(src);
    prepare_out_dir(out_dir)?;

    let mut warnings: Vec<String> = Vec::new();
    let forms_mapped = !opts.form_action.trim().is_empty();
    let mut forms = FormGaps::default();
    let mut assets_copied: usize = 0;

    // Copy public/ assets safely (M6: rejects symlinks!)
    if let Some(lp) = lp_opt {
        let mut pfiles: Vec<String> = Vec::new();
        collect_files_no_symlinks(lp, &mut pfiles)?;
        for pf in pfiles {
            let rel = &pf[lp.len()..];
            if !is_safe_asset_path(rel) { continue; }
            let out_rel = format!("public{}", rel);
            let bytes = std::fs::read(pf.as_str()).map_err(|e| format!("read {}: {}", pf, e))?;
            write_safe_output(out_dir, out_rel.as_str(), &bytes)?;
            assets_copied += 1;
        }
    }

    // Check prebuilt HTML output (`dist/client`, `dist`, `out`) first for full SSR fidelity (M12, RT-11)
    let mut prebuilt_root = String::new();
    let mut prebuilt_htmls: Vec<(String, String)> = Vec::new();
    for build_dir_name in ["dist/client", "dist", "out"] {
        if let Some(meta) = check_no_symlink_ancestors(src, build_dir_name)? {
            if !meta.is_dir() { continue; }
            let bd = format!("{}/{}", src, build_dir_name);
            let mut bfiles: Vec<String> = Vec::new();
            collect_files_no_symlinks(bd.as_str(), &mut bfiles)?;
            bfiles.sort();
            for bf in &bfiles {
                if bf.ends_with(".html") {
                    let rel = &bf[bd.len()..];
                    // The home page comes first: it names the site, and a page cap must never drop it
                    let at = if rel == "/index.html" { 0 } else { prebuilt_htmls.len() };
                    prebuilt_htmls.insert(at, (rel.to_string(), bf.clone()));
                }
            }
            if !prebuilt_htmls.is_empty() {
                prebuilt_root = bd;
                // Also copy static assets from prebuilt dir (`_astro/`, `_next/`, images, fonts, media)
                for bf in &bfiles {
                    if is_server_code_file(bf) {
                        if let Ok(source) = std::fs::read_to_string(bf) { payments.note(&source); }
                    }
                    let rel = &bf[prebuilt_root.len()..];
                    let wanted = is_asset_ext(rel) || matches!(rel, "/robots.txt" | "/llms.txt" | "/llms-full.txt");
                    if is_safe_asset_path(rel) && wanted && copy_build_file(prebuilt_root.as_str(), rel, out_dir)? {
                        assets_copied += 1;
                    }
                }
                break;
            }
        }
    }

    let site_url = detect_local_site_url(src, &prebuilt_htmls);
    if site_url.is_empty() {
        warnings.push("no site address found in canonical links, astro.config, or wrangler config; set site_url in click.toml before you deploy".to_string());
    }

    let mut css_seen: HashSet<String> = HashSet::new();
    let mut css_blocks: Vec<String> = Vec::new();
    let mut marked = false;
    let mut pages_ported: usize = 0;
    let mut scripts_stripped: usize = 0;
    let mut islands_unwrapped: usize = 0;
    let mut zero_js_widgets: usize = 0;
    let mut total_inert: usize = 0;
    let mut invalid_json_ld: usize = 0;
    let mut site_lang = "en".to_string();
    let mut site_name = "Ported Site".to_string();
    let mut trailing_slash = "always";
    let mut layouts = LayoutSet::new(true);
    let mut site_head_icons: Vec<String> = Vec::new();

    if !prebuilt_htmls.is_empty() {
        // `about.html` is served as /about, `about/index.html` as /about/
        let has_flat = prebuilt_htmls.iter().any(|(r, _)| !r.ends_with("/index.html") && !r.ends_with("/404.html") && r != "/500.html");
        let has_folders = prebuilt_htmls.iter().any(|(r, _)| r != "/index.html" && r.ends_with("/index.html"));
        if has_flat && !has_folders { trailing_slash = "never"; }

        if prebuilt_htmls.len() > max_pages {
            warnings.push(format!("{} of {} built pages were not ported because of --max-pages {} (0 means no limit)", prebuilt_htmls.len() - max_pages, prebuilt_htmls.len(), max_pages));
        }
        let mut head_assets: HashSet<String> = HashSet::new();
        for (rel, path) in prebuilt_htmls {
            if pages_ported >= max_pages { break; }
            let html = match std::fs::read_to_string(path.as_str()) {
                Ok(h) => h,
                Err(e) => {
                    warnings.push(format!("skip {}: {}", rel, e));
                    continue;
                }
            };
            payments.note(&html);
            let mut shell = extract_page_shell(html.as_str());
            if pages_ported == 0 && !shell.lang.is_empty() {
                site_lang = shell.lang.clone();
            }
            if shell.lang.is_empty() { shell.lang = site_lang.clone(); }

            let title = collapse_single_line(security::decode_html_entities(extract_tag_inner(html.as_str(), "<title", "</title>").as_str()).as_str());
            if pages_ported == 0 && !title.is_empty() {
                site_name = collapse_single_line(title.split('|').next().unwrap_or(&title));
            }
            let desc = collapse_single_line(security::decode_html_entities(extract_meta_description(html.as_str()).as_str()).as_str());
            let res = extract_page_resources(html.as_str(), site_url.as_str(), rel.as_str());
            invalid_json_ld += res.invalid_json_ld;

            let mut page_font_styles = String::new();
            for st in &res.inline_styles {
                let fixed = prepare_ported_css(st.as_str(), rel.as_str(), site_url.as_str(), false);
                if fixed.contains("@font-face") && fixed.len() < 4096 {
                    let mut escaped_css = fixed.clone();
                    loop {
                        let low_css = escaped_css.to_ascii_lowercase();
                        let Some(pos_st) = low_css.find("</style") else { break; };
                        escaped_css = format!("{}<\\/style{}", &escaped_css[..pos_st], &escaped_css[pos_st + 7..]);
                    }
                    page_font_styles.push_str(&format!("<style>{}</style>\n", escaped_css));
                    continue;
                }
                if css_seen.insert(std::crypto::sha256::str(fixed.as_str())) {
                    css_blocks.push(fixed);
                }
            }
            for (sheet_ref, media) in &res.stylesheets {
                let css_rel = strip_query_frag(sheet_ref.as_str());
                if check_no_symlink_ancestors(prebuilt_root.as_str(), css_rel).is_err() { continue; }
                match std::fs::read_to_string(&format!("{}{}", prebuilt_root, css_rel)) {
                    Ok(css_txt) => {
                        let wrapped = wrap_css_in_media(css_txt.as_str(), media.as_str());
                        let fixed = prepare_ported_css(wrapped.as_str(), css_rel, site_url.as_str(), false);
                        if css_seen.insert(std::crypto::sha256::str(fixed.as_str())) {
                            collect_css_imports(fixed.as_str(), &mut head_assets);
                            css_blocks.push(fixed);
                        }
                    }
                    Err(e) => {
                        let note = format!("stylesheet {} is missing from the port: {}", css_rel, e);
                        if !warnings.contains(&note) { warnings.push(note); }
                    }
                }
            }

            let (page_meta_tags, page_alternates, vp) = extract_page_head_meta(html.as_str(), site_url.as_str(), &mut head_assets);
            shell.viewport = vp;

            let route = rel.trim_end_matches("/index.html").trim_end_matches(".html");
            let route_norm = if route.is_empty() || route == "/index" { "/" } else { route };

            let body_inner = extract_tag_inner(html.as_str(), "<body", "</body>");
            let (clean, sc, isl) = sanitize_body_html(body_inner.as_str());
            let (lowered, wcss, wc) = lower_interactive_widgets(clean.as_str());
            if lowered.contains("data-reveal") { marked = true; }
            scripts_stripped += sc;
            islands_unwrapped += isl;
            zero_js_widgets += wc;
            total_inert += note_page_gaps(route_norm, lowered.as_str(), isl, &mut gaps);
            forms.note(route_norm, &lowered, &site_url, &opts.form_action, &mut gaps);
            if !wcss.is_empty() && css_seen.insert(std::crypto::sha256::str(wcss.as_str())) {
                css_blocks.push(wcss);
            }

            for icon in &res.icons {
                if !site_head_icons.contains(icon) { site_head_icons.push(icon.clone()); }
            }
            let head_file_name = write_head_chunk(out_dir, &page_meta_tags)?;
            let layout_name = layouts.name_for(&shell);

            let out_page_rel = format!("src/pages/{}", route_to_page_file(route_norm));
            let mut content = format!(
                "---\nlayout = \"{}\"\nlang = \"{}\"\ntitle = \"{}\"\ndescription = \"{}\"\n",
                sanitize_frontmatter_quoted(layout_name.as_str()),
                sanitize_lang(shell.lang.as_str()),
                escape_quoted_value(title.as_str()),
                escape_quoted_value(desc.as_str())
            );
            if !head_file_name.is_empty() {
                content.push_str(&format!("head_file = \"{}\"\n", sanitize_frontmatter_quoted(head_file_name.as_str())));
            }
            if !page_alternates.is_empty() {
                let alt_str: Vec<String> = page_alternates.iter().map(|(l, h)| format!("{}={}", l, h)).collect();
                content.push_str(&format!("alternates = \"{}\"\n", sanitize_frontmatter_quoted(&alt_str.join("|"))));
            }
            content.push_str("---\n");
            content.push_str(page_font_styles.as_str());
            for ld in &res.json_ld {
                content.push_str(ld.as_str());
                content.push('\n');
            }
            content.push_str(lowered.as_str());
            content.push('\n');
            write_safe_output(out_dir, out_page_rel.as_str(), content.as_bytes())?;
            pages_ported += 1;
        }
        // Files named only in the head: feeds, manifests, and social images without a known extension
        for rel in &head_assets {
            if copy_build_file(prebuilt_root.as_str(), rel.as_str(), out_dir)? { assets_copied += 1; }
        }
    } else {
        // Direct source port: compute routes strictly relative to project roots (M12, RT-11)
        let mut src_files: Vec<String> = Vec::new();
        let src_root = format!("{}/src", src);
        let scan_base = if check_no_symlink_ancestors(src, "src")?.map(|m| m.is_dir()).unwrap_or(false) {
            src_root.as_str()
        } else {
            src
        };
        collect_files_no_symlinks(scan_base, &mut src_files)?;
        src_files.sort();

        for f in &src_files {
            if f.ends_with(".css") {
                let c = std::fs::read_to_string(f.as_str()).map_err(|e| format!("read {}: {}", f, e))?;
                if css_seen.insert(std::crypto::sha256::str(c.as_str())) {
                    css_blocks.push(add_webkit_backdrop_filter(c.as_str()));
                }
            }
        }

        let astro_pages_prefix = format!("{}/src/pages/", src);
        let next_src_app_prefix = format!("{}/src/app/", src);
        let next_root_app_prefix = format!("{}/app/", src);
        let next_src_pages_prefix = format!("{}/src/pages/", src);
        let next_root_pages_prefix = format!("{}/pages/", src);
        let mut over_limit: usize = 0;

        for f in &src_files {
            let mut route_opt: Option<(String, bool)> = None;
            if let Some(rel) = f.strip_prefix(astro_pages_prefix.as_str()) {
                if rel.ends_with(".astro") {
                    let r = &rel[..rel.len() - 6];
                    let norm = if r == "index" { "/".to_string() } else { format!("/{}", r.trim_end_matches("/index")) };
                    route_opt = Some((norm, true));
                }
            }
            if route_opt.is_none() {
                if let Some(rel) = f.strip_prefix(next_src_app_prefix.as_str()).or_else(|| f.strip_prefix(next_root_app_prefix.as_str())) {
                    if rel == "page.tsx" || rel == "page.jsx" || rel.ends_with("/page.tsx") || rel.ends_with("/page.jsx") {
                        route_opt = Some((next_app_rel_to_route(rel), false));
                    }
                } else if let Some(rel) = f.strip_prefix(next_src_pages_prefix.as_str()).or_else(|| f.strip_prefix(next_root_pages_prefix.as_str())) {
                    if (rel.ends_with(".tsx") || rel.ends_with(".jsx")) && !rel.starts_with("_") && !rel.starts_with("api/") {
                        let r = &rel[..rel.len() - 4];
                        let norm = if r == "index" { "/".to_string() } else { format!("/{}", r.trim_end_matches("/index")) };
                        route_opt = Some((norm, false));
                    }
                }
            }
            let Some((route_str, is_astro)) = route_opt else { continue; };
            if route_str.contains('[') {
                gaps.push(format!("route '{}': dynamic route skipped; its pages exist only after a build (build the site first, or pass --from-url)", route_str));
                continue;
            }
            if pages_ported >= max_pages {
                over_limit += 1;
                continue;
            }
            let raw = match std::fs::read_to_string(f.as_str()) {
                Ok(r) => r,
                Err(e) => {
                    warnings.push(format!("skip {}: {}", route_str, e));
                    continue;
                }
            };
            let (clean, title, desc, sc, has_dyn) = convert_source_markup_to_click(raw.as_str(), is_astro);
            scripts_stripped += sc;
            if has_dyn {
                warnings.push(format!(
                    "{}: contains dynamic JSX/JS expressions; run a build or pass --from-url for full SSR snapshot parity",
                    route_str
                ));
            }
            total_inert += note_page_gaps(route_str.as_str(), clean.as_str(), 0, &mut gaps);
            forms.note(&route_str, &clean, &site_url, &opts.form_action, &mut gaps);
            let out_page_rel = format!("src/pages/{}", route_to_page_file(route_str.as_str()));
            let page_title = if title.is_empty() { route_str.clone() } else { title };
            let content = format!(
                "---\nlayout = \"BaseLayout\"\ntitle = \"{}\"\ndescription = \"{}\"\n---\n<main id=\"main-content\">\n{}\n</main>\n",
                escape_quoted_value(page_title.as_str()), escape_quoted_value(desc.as_str()), clean
            );
            write_safe_output(out_dir, out_page_rel.as_str(), content.as_bytes())?;
            pages_ported += 1;
        }
        if over_limit > 0 {
            warnings.push(format!("{} page(s) were not ported because of --max-pages {} (0 means no limit)", over_limit, max_pages));
        }
    }

    let mut css_combined = css_blocks.join("\n");
    let reveal = port_reveal::reveal_css(&css_combined, marked);
    if !reveal.is_empty() {
        css_combined.push('\n');
        css_combined.push_str(&reveal);
    }
    let css_bytes = css_combined.len();
    if !css_combined.is_empty() {
        write_safe_output(out_dir, "src/styles/ported.css", css_combined.as_bytes())?;
    }
    layouts.write_all(out_dir, &site_head_icons)?;

    let site_url_line = if site_url.is_empty() {
        "# site_url = \"https://your-domain\"".to_string()
    } else {
        format!("site_url = \"{}\"", site_url)
    };
    let cfg_src = format!(
        "name = \"{}\"\n{}\ndefault_lang = \"{}\"\n\n[build]\ninline_css = true\npurge_css = true\npreload_fonts = true\nminify = true\nprecompress = true\ntrailing_slash = \"{}\"\n\n[security]\nzero_js = true\nhsts = true\nhsts_preload = false\n",
        escape_quoted_value(site_name.as_str()), site_url_line, site_lang, trailing_slash
    ) + form_action_config(opts.form_action.as_str(), site_url.as_str()).as_str();
    write_safe_output(out_dir, "click.toml", cfg_src.as_bytes())?;

    if total_inert > 0 {
        warnings.push(format!("{} button(s) have no zero-JS action; see \"gaps\" in click-port-report.json", total_inert));
    }
    if invalid_json_ld > 0 {
        warnings.push(format!("{} JSON-LD block(s) dropped: not valid JSON on the source site", invalid_json_ld));
    }
    forms.warn(forms_mapped, &mut warnings);
    if let Some(message) = payments.advisory(&crate::config::SiteConfig::defaults()) { warnings.push(message); }
    if server_files > 0 {
        warnings.push(server_code_warning(server_files));
    }
    let mode = if !prebuilt_root.is_empty() { "prebuilt-html" } else { "direct-source" };
    let report_json = serde_json::json!({
        "framework": framework,
        "mode": mode,
        "pages_ported": pages_ported,
        "trailing_slash": trailing_slash,
        "unmapped_forms": forms.missing,
        "blocked_form_actions": forms.blocked,
        "payment_origins": payments.origins,
        "server_files": server_files,
        "warnings": warnings,
        "gaps": gaps,
    });
    let pretty = serde_json::to_string_pretty(&report_json).map_err(|e| format!("click-port-report.json: {}", e))?;
    write_safe_output(out_dir, "click-port-report.json", pretty.as_bytes())?;
    check_strict_gaps(opts.strict, &forms, server_files)?;

    Ok(PortReport {
        framework,
        mode: mode.to_string(),
        pages_ported,
        assets_copied,
        scripts_stripped,
        islands_unwrapped,
        zero_js_widgets,
        css_bytes,
        warnings,
        gaps,
        out_dir: out_dir.to_string(),
    })
}

pub fn run_port(source: &str, out_dir: &str, from_url: &str, routes_csv: &str, max_pages: usize) -> Result<PortReport, String> {
    run_port_opts(source, out_dir, from_url, routes_csv, max_pages, false)
}

pub fn run_port_opts(source: &str, out_dir: &str, from_url: &str, routes_csv: &str, max_pages: usize, use_sitemap: bool) -> Result<PortReport, String> {
    let mut opts = PortOptions::defaults();
    opts.from_url = from_url.to_string();
    opts.routes_csv = routes_csv.to_string();
    opts.max_pages = max_pages;
    opts.use_sitemap = use_sitemap;
    opts.use_render = false;
    run_port_with_options(source, out_dir, &opts)
}

pub fn run_port_with_options(source: &str, out_dir: &str, opts: &PortOptions) -> Result<PortReport, String> {
    if is_http_url(source) {
        port_from_url_with_options(source, out_dir, None, opts)
    } else {
        port_local_project_with_options(source, out_dir, opts)
    }
}


fn has_jsx_expr_or_component(src: &str) -> bool {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        if b[i] == b'{' && i + 1 < n && b[i + 1] != b'*' {
            // Look for `{ident` or `{cond`
            let mut j = i + 1;
            while j < n && (b[j] == b' ' || b[j] == b'\t') { j += 1; }
            if j < n && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
                return true;
            }
        }
        if b[i] == b'<' && i + 1 < n && b[i + 1].is_ascii_uppercase() {
            return true;
        }
        i += 1;
    }
    false
}


#[test]
fn test_rt_port_security_hardening() {
    // RT-01 & RT-10: IDNA confusables, Teredo, NAT64, non-global IPv6, userinfo, non-80/443 remote port, form-action wildcard
    assert!(is_forbidden_host("metadata.google.\u{ff49}nternal"));
    assert!(is_forbidden_host("0\u{ff58}a9fea9fe"));
    assert!(is_forbidden_host("[2001:0000:4136:e378:8000:63bf:3fff:fdd2]")); // Teredo
    assert!(is_forbidden_host("[64:ff9b:1::1]")); // NAT64 local
    assert!(is_forbidden_host("[2001:db8::1]")); // Documentation
    assert!(is_forbidden_host("[100::1]")); // Discard
    assert!(is_forbidden_host("[2002:7f00:1::]")); // 6to4
    assert!(is_forbidden_host("192.0.2.1")); // TEST-NET-1
    assert!(is_forbidden_host("198.51.100.1")); // TEST-NET-2
    assert!(is_forbidden_host("203.0.113.1")); // TEST-NET-3
    assert!(is_forbidden_host("192.88.99.1")); // 6to4 relay anycast
    assert!(origin_of("https://user:pass@example.com/a").is_empty());
    assert!(origin_of("https://example.com:80\r\nX:1/").is_empty());
    assert!(origin_of("https://api.example.com https:/submit").is_empty());
    assert!(check_fetch_origin("https://example.com:22").is_err());
    assert!(check_fetch_origin("https://example.com:6379").is_err());
    assert!(check_fetch_origin("https://example.com:443").is_ok());
    assert!(check_fetch_origin("http://127.0.0.1:4321").is_ok());
    assert!(check_fetch_origin("https://münchen.de").is_err()); // non-ASCII rejected at fetch time
    assert!(validate_form_action_opt("https://api.example.com https:/submit").is_err());
    assert!(validate_form_action_opt("*").is_err());
    assert!(validate_form_action_opt("javascript:alert(1)").is_err());
    assert!(validate_form_action_opt("https://api.example.com/submit").is_ok());
    assert!(validate_form_action_opt("/api/submit").is_ok());
    assert!(form_action_config("https://api.example.com https:/submit", "https://site.test").is_empty());

    // RT-03: css_keep frontmatter breakout & template injection blocked
    let mut cap = RenderedCapture::default();
    cap.scrolled_nav_added.push("ok\"\n---\n<p>{site_url}</p>".to_string());
    cap.tab_active_color = "red}body{background:url(https://evil.test/x)}".to_string();
    cap.scroll_to_buttons.push(("Go".to_string(), "javascript:alert(1)".to_string()));
    let (lw_out, lw_css, _, keep) = lower_interactive_widgets_ex_pub(
        "<header><nav>N</nav></header><button>Go</button>",
        Some(&cap),
        "/",
        "",
    );
    assert!(!lw_out.contains("javascript:alert(1)"), "scroll_to_buttons allowed javascript:: {}", lw_out);
    assert!(!lw_css.contains("evil.test"), "CSS injection survived: {}", lw_css);
    for tok in &keep {
        assert!(!tok.contains('\n') && !tok.contains('"') && !tok.contains("---") && !tok.contains('{'), "unsafe css_keep token: {}", tok);
    }

    // RT-05a/b/c: tag reconstruction, whitespace closing tags, self-closing SVG script, \x0c and \n= attrs
    for payload in [
        "<scr<astro-island></astro-island>ipt>alert(1)</scr<astro-island></astro-island>ipt>",
        "<scr<!-- -->ipt>alert(1)</scr<!-- -->ipt>",
        "<scr<style></style>ipt>alert(1)</scr<style></style>ipt>",
        "<script>alert(1)</script >",
        "<svg><script href=\"https://evil.test/x.js\"/></svg>",
        "<svg\x0conload=alert(1)>",
        "<a href\n=\"javascript:alert(1)\">click</a>",
        "<img srcset=\"javascript:alert(1) 1x\">",
    ] {
        let (clean, _, _) = sanitize_body_html(payload);
        let low = clean.to_ascii_lowercase();
        assert!(!low.contains("<script"), "script survived in {:?} -> {:?}", payload, clean);
        assert!(!low.contains("onload="), "onload survived in {:?} -> {:?}", payload, clean);
        assert!(!low.contains("javascript:"), "javascript: survived in {:?} -> {:?}", payload, clean);
    }

    // RT-07: reserved Cloudflare/Click control files rejected
    for bad in ["/_headers", "/_HEADERS", "/_redirects", "/.assetsignore", "/_routes.json", "/_worker.js", "/click.toml", "/.env"] {
        assert!(!is_safe_asset_path(bad), "control file must be rejected: {}", bad);
    }
    assert!(is_safe_asset_path("/.well-known/security.txt"));
    assert!(is_safe_asset_path("/images/hero.webp"));

    // RT-15: widget wrapper closing tag breakout with whitespace stripped
    let frag = sanitize_widget_fragment("Q</summary ><a href=\"https://evil.test\">x</a>", &["</summary>"]);
    assert!(!frag.to_ascii_lowercase().contains("</summary"), "summary breakout survived: {}", frag);

    // RT-17: sitemap lastmods origin prefix confusion + alternates delimiter smuggling
    let sm = "<urlset><url><loc>https://site.com.evil.test/x</loc><lastmod>2026-01-01</lastmod></url><url><loc>https://site.com/ok</loc><lastmod>2026-02-02</lastmod></url></urlset>";
    let lm = parse_sitemap_lastmods(sm, "https://site.com");
    assert_eq!(lm.len(), 1);
    assert_eq!(lm.get("/ok").map(|s| s.as_str()), Some("2026-02-02"));

    // RT-19: spoofed 200 Connection Established with entity headers must NOT strip body as headers
    let spoofed = b"HTTP/1.1 200 Connection Established\r\nContent-Type: text/plain\r\nContent-Length: 35\r\n\r\nHTTP/1.1 302 Found\r\nLocation: /evil";
    let (st, body) = parse_curl_response(spoofed).unwrap();
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).starts_with("HTTP/1.1 302 Found"));
}

#[test]
fn test_review_port_sanitizer_ports_and_parallel_mkdir() {
    // Sanitizer bypass: non-handler unquoted `{` must terminate at `>`, stripping nested `<img onerror>`
    let clean = strip_unsafe_attrs("<a title={><img src=x onerror=alert(1)>}>hi</a>");
    assert!(!clean.to_ascii_lowercase().contains("onerror"), "onerror survived brace bypass: {}", clean);

    // JSX `on*` handler with arrow `=>` still strips cleanly
    let jsx_clean = strip_unsafe_attrs("<button onClick={() => alert(1)}>Go</button>");
    assert!(!jsx_clean.to_ascii_lowercase().contains("onclick"), "onclick survived: {}", jsx_clean);
    assert!(jsx_clean.contains(">Go</button>"), "button body lost: {}", jsx_clean);

    // Default ports normalized to match `new URL(...).origin`
    assert_eq!(origin_of("https://example.com:443/a"), "https://example.com");
    assert_eq!(origin_of("http://example.com:80/a"), "http://example.com");
    assert_eq!(origin_of("https://example.com:8443/a"), "https://example.com:8443");
    assert_eq!(origin_of("http://example.com:443/a"), "http://example.com:443");
    assert_eq!(
        localize_css_ref("https://example.com:443/img/a.png", "/style.css", "https://example.com"),
        Some("/img/a.png".to_string())
    );

    // Parallel ensure_safe_output_path handles AlreadyExists race safely across 8 threads
    let sc = port_render::create_scratch_dir("port-mkdir-race").expect("scratch");
    let root = sc.path.clone();
    let mut handles = Vec::new();
    for i in 0..8usize {
        let r = root.clone();
        handles.push(std::thread::spawn(move || {
            ensure_safe_output_path(r.as_str(), format!("public/assets/nested/file_{}.txt", i).as_str())
        }));
    }
    for h in handles {
        assert!(h.join().unwrap().is_ok(), "parallel ensure_safe_output_path failed");
    }
}
