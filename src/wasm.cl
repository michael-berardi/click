// Clack-to-WebAssembly for `click build`: compiles the modules of the `[wasm]` table, names the results by
// content, and describes their functions so `<ClickWasm>` calls are checked at build time.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use crate::config::{SiteConfig, WasmModule};

pub const TOOL: &str = "clack";
const TARGET: &str = "wasm32-unknown-unknown";
/// Compiled files kept in `.click-cache/wasm/` (three per module version).
pub const CACHE_ENTRIES: usize = 192;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Runs every `<ClickWasm>` on a page: reads the named inputs, calls the export and writes text only.
pub const BINDER_JS: &str = r#"for(const r of document.querySelectorAll("[data-click-wasm]")){const[f,...a]=r.dataset.call.split(" "),o=r.querySelector('output[name="result"]'),d=r.dataset.digits;let m,c=0;const u=async()=>{const n=++c;let v="";try{const x=a.map(p=>{const[k,t]=p.split(":"),e=r.querySelector(`[name="${k}"]:not([type=radio]:not(:checked))`);if(!e.validity.valid||t!="s"&&!e.value.trim())throw 0;return t=="b"?e.checked:t=="s"?e.value:t=="i"?BigInt(e.value):e.type=="checkbox"?+e.checked:+e.value});v=(await(m??=import(r.dataset.clickWasm).then(l=>l.load())))[f](...x);v=typeof v=="number"&&v-v!==0?"":d?v.toLocaleString(document.documentElement.lang||[],{minimumFractionDigits:d,maximumFractionDigits:d}):v}catch(e){v="";if(e)m=null}if(n==c)o.textContent=v};r.addEventListener("input",u);u()}
"#;

#[derive(Clone, Debug, PartialEq)]
pub struct WasmFn {
    pub name: String,
    /// TypeScript types of the parameters, as Clack's loader declares them.
    pub params: Vec<String>,
    pub ret: String,
}

#[derive(Clone)]
pub struct BuiltWasm {
    pub name: String,
    /// Output paths without the base path, such as `/_click/calc.3f2a9c1d04be.mjs`.
    pub loader: String,
    pub wasm: String,
    pub alias: Option<String>,
    pub functions: Vec<WasmFn>,
    /// The module imports functions that the page has to provide, so nothing can load it on its own.
    pub needs_host: bool,
}

/// What the compiler made for one module.
struct Compiled {
    wasm: Vec<u8>,
    loader: String,
    types: String,
}

struct ScratchDir { path: String }
impl Drop for ScratchDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(self.path.as_str()); }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn random_hex(n_bytes: usize) -> String {
    let take = n_bytes.min(32);
    #[cfg(unix)]
    {
        if let Ok(mut f) = File::open("/dev/urandom") {
            let mut buf = [0u8; 32];
            if f.read_exact(&mut buf[..take]).is_ok() {
                return hex_encode(&buf[..take]);
            }
        }
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("click-wasm-tmp:{}:{}:{}", std::process::id(), seq, ns);
    let h = std::crypto::sha256::str(&seed);
    h[..(take * 2).min(h.len())].to_string()
}

fn refuse_symlink(path: &str) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink path: {}", path));
        }
    }
    Ok(())
}

/// `/_click/<stem>.<hash>.mjs` for a script whose text is `js`.
pub fn hashed_script(stem: &str, js: &str) -> String {
    format!("/_click/{}.{}.mjs", stem, &std::crypto::sha256::str(js)[..12])
}

pub fn binder_path() -> String { hashed_script("click-wasm", BINDER_JS) }

fn is_clack_source(name: &str) -> bool {
    [".cl", ".clack", ".rt"].iter().any(|ext| name.ends_with(*ext))
}

/// Clack files go to `out`. Links to Clack files or to folders that could hold modules go to `links`.
fn collect_sources(dir: &str, deep: bool, out: &mut Vec<String>, links: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return; };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') { continue; }
        let path = format!("{}/{}", dir, name);
        let Ok(meta) = std::fs::symlink_metadata(path.as_str()) else { continue; };
        if name == "node_modules" { continue; }
        if meta.file_type().is_symlink() {
            let folder = std::fs::metadata(path.as_str()).map(|m| m.is_dir()).unwrap_or(false);
            let module = folder && (deep || ["mod.cl", "mod.clack", "mod.rt"].iter().any(|f| std::fs::metadata(format!("{}/{}", path, f)).is_ok()));
            if module || is_clack_source(&name) || name == "clack.toml" || name == "clack.lock" { links.push(path); }
        } else if meta.is_dir() {
            if deep { collect_sources(path.as_str(), deep, out, links); }
        } else if is_clack_source(&name) || name == "clack.toml" || name == "clack.lock" {
            out.push(path);
        }
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
    i
}

/// Parse a Rust/Clack string literal (`"..."` or `r#"..."#`) starting at `i`, returning `(value, next_index)`.
/// If `src[i..]` begins a Rust/Clack character literal (`'x'`, `'"'`, `'\\'`, `'\x22'`, `'\u{22}'`),
/// return the byte index immediately after its closing `'`. Lifetimes like `'a` return `None`.
fn skip_char_literal(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    let n = b.len();
    if i >= n || b[i] != b'\'' { return None; }
    let j = i + 1;
    if j >= n { return None; }
    if b[j] == b'\\' {
        let k = j + 1;
        if k >= n { return None; }
        if b[k] == b'x' {
            if k + 3 < n && b[k + 1].is_ascii_hexdigit() && b[k + 2].is_ascii_hexdigit() && b[k + 3] == b'\'' {
                return Some(k + 4);
            }
            return None;
        }
        if b[k] == b'u' && k + 1 < n && b[k + 1] == b'{' {
            let mut m = k + 2;
            while m < n && (b[m].is_ascii_hexdigit() || b[m] == b'_') { m += 1; }
            if m > k + 2 && m + 1 < n && b[m] == b'}' && b[m + 1] == b'\'' {
                return Some(m + 2);
            }
            return None;
        }
        if k + 1 < n && b[k + 1] == b'\'' {
            return Some(k + 2);
        }
        return None;
    }
    if b[j] == b'\'' || b[j] == b'\n' || b[j] == b'\r' { return None; }
    let step = if b[j] < 0x80 { 1 } else if (b[j] & 0xE0) == 0xC0 { 2 } else if (b[j] & 0xF0) == 0xE0 { 3 } else if (b[j] & 0xF8) == 0xF0 { 4 } else { 1 };
    let end = (j + step).min(n);
    if end < n && b[end] == b'\'' {
        Some(end + 1)
    } else {
        None
    }
}

fn parse_string_literal(src: &str, i: usize) -> Option<(String, usize)> {
    let b = src.as_bytes();
    let n = b.len();
    if i >= n { return None; }
    if b[i] == b'"' {
        let mut j = i + 1;
        let mut chunk_start = j;
        let mut out = String::new();
        while j < n {
            if b[j] == b'\\' {
                out.push_str(&src[chunk_start..j]);
                j += 1;
                if j >= n { return None; }
                match b[j] {
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    other if other < 0x80 => out.push(other as char),
                    _ => return None,
                }
                j += 1;
                chunk_start = j;
            } else if b[j] == b'"' {
                out.push_str(&src[chunk_start..j]);
                return Some((out, j + 1));
            } else {
                j += 1;
            }
        }
        return None;
    }
    if b[i] == b'r' {
        let mut j = i + 1;
        let mut hashes = 0usize;
        while j < n && b[j] == b'#' { hashes += 1; j += 1; }
        if j >= n || b[j] != b'"' { return None; }
        j += 1;
        let start = j;
        while j < n {
            if b[j] == b'"' {
                let mut h = 0usize;
                while h < hashes && j + 1 + h < n && b[j + 1 + h] == b'#' { h += 1; }
                if h == hashes {
                    return Some((src[start..j].to_string(), j + 1 + hashes));
                }
            }
            j += 1;
        }
        return None;
    }
    None
}

/// Strip `//` and nested `/* ... */` comments from Clack/Rust source while keeping string literals intact.
fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' { i += 1; }
            continue;
        }
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if b[i] == b'\n' { out.push(b'\n'); }
                    i += 1;
                }
            }
            out.push(b' ');
            continue;
        }
        if b[i] == b'\'' {
            if let Some(next) = skip_char_literal(src, i) {
                out.extend_from_slice(&b[i..next]);
                i = next;
                continue;
            }
        }
        if b[i] == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n { i += 2; continue; }
                if b[i] == b'"' { i += 1; break; }
                i += 1;
            }
            out.extend_from_slice(&b[start..i]);
            continue;
        }
        if b[i] == b'r' && (i == 0 || !is_ident_byte(b[i - 1]) || (b[i - 1] == b'b' && (i == 1 || !is_ident_byte(b[i - 2])))) {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < n && b[j] == b'#' { hashes += 1; j += 1; }
            if j < n && b[j] == b'"' {
                let start = i;
                j += 1;
                while j < n {
                    if b[j] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && j + 1 + h < n && b[j + 1 + h] == b'#' { h += 1; }
                        if h == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                out.extend_from_slice(&b[start..j]);
                i = j;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Extract `include_str!`/`include_bytes!` paths, `#[path = "..."]` attributes, and external `mod foo;` names.
/// Returns Err if an `include_str!`/`include_bytes!` or `#[path = ...]` uses a non-literal path expression.
fn scan_clack_deps(src: &str, file_label: &str) -> Result<(Vec<String>, Vec<String>, Vec<String>), String> {
    let clean = strip_comments(src);
    let b = clean.as_bytes();
    let n = b.len();
    let mut includes: Vec<String> = Vec::new();
    let mut attr_paths: Vec<String> = Vec::new();
    let mut mods: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < n {
        // Skip character and string literals so quotes/macro names inside literals are not misparsed
        if b[i] == b'\'' {
            if let Some(next) = skip_char_literal(&clean, i) {
                i = next;
                continue;
            }
        }
        if b[i] == b'"' {
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n { i += 2; continue; }
                if b[i] == b'"' { i += 1; break; }
                i += 1;
            }
            continue;
        }
        if b[i] == b'r' && (i == 0 || !is_ident_byte(b[i - 1]) || (b[i - 1] == b'b' && (i == 1 || !is_ident_byte(b[i - 2])))) {
            if let Some((_, next)) = parse_string_literal(&clean, i) {
                i = next;
                continue;
            }
        }
        // Check `#[path = "..."]`
        if b[i] == b'#' && i + 1 < n && b[i + 1] == b'[' {
            let mut j = skip_ws(b, i + 2);
            if b[j..].starts_with(b"path") && (j + 4 >= n || !is_ident_byte(b[j + 4])) {
                j = skip_ws(b, j + 4);
                if j < n && b[j] == b'=' {
                    j = skip_ws(b, j + 1);
                    let Some((val, next)) = parse_string_literal(&clean, j) else {
                        return Err(format!("{}: #[path = ...] must use a literal path inside the project", file_label));
                    };
                    attr_paths.push(val);
                    i = next;
                    continue;
                }
            }
            i += 2;
            continue;
        }
        // Check identifiers: `include_str!`, `include_bytes!`, `mod`
        if is_ident_byte(b[i]) && !b[i].is_ascii_digit() {
            let start = i;
            while i < n && is_ident_byte(b[i]) { i += 1; }
            let word = &clean[start..i];
            if word == "include_str" || word == "include_bytes" {
                let mut j = skip_ws(b, i);
                if j < n && b[j] == b'!' {
                    j = skip_ws(b, j + 1);
                    if j < n && matches!(b[j], b'(' | b'[' | b'{') {
                        let close = match b[j] { b'(' => b')', b'[' => b']', _ => b'}' };
                        let arg_start = skip_ws(b, j + 1);
                        let Some((val, after_lit)) = parse_string_literal(&clean, arg_start) else {
                            return Err(format!("{}: {}! must use a literal path inside the project", file_label, word));
                        };
                        let after_ws = skip_ws(b, after_lit);
                        let after_comma = if after_ws < n && b[after_ws] == b',' { skip_ws(b, after_ws + 1) } else { after_ws };
                        if after_comma >= n || b[after_comma] != close {
                            return Err(format!("{}: {}! must use a single literal path inside the project", file_label, word));
                        }
                        includes.push(val);
                        i = after_comma + 1;
                        continue;
                    }
                }
            } else if word == "mod" {
                let j = skip_ws(b, i);
                if j < n && is_ident_byte(b[j]) && !b[j].is_ascii_digit() {
                    let mut k = j;
                    while k < n && is_ident_byte(b[k]) { k += 1; }
                    let mod_name = &clean[j..k];
                    let after = skip_ws(b, k);
                    if after < n && b[after] == b';' {
                        mods.push(mod_name.to_string());
                        i = after + 1;
                        continue;
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    Ok((includes, attr_paths, mods))
}

/// Resolve `raw_dep` relative to `parent_rel` (project-relative directory) strictly inside `project_dir`,
/// refusing absolute paths, `..` traversal, backslashes, and symlinks anywhere along the path.
fn resolve_dep_in_project(
    project_dir: &str,
    canon_root: &Path,
    parent_rel: &str,
    raw_dep: &str,
    context: &str,
) -> Result<String, String> {
    if raw_dep.is_empty() || raw_dep.contains('\0') || raw_dep.contains('\\') {
        return Err(format!("{}: unsafe dependency path '{}'", context, raw_dep));
    }
    if raw_dep.starts_with('/') || (raw_dep.len() >= 2 && raw_dep.as_bytes()[1] == b':') {
        return Err(format!("{}: absolute dependency path '{}' is outside project directory", context, raw_dep));
    }
    let mut parts: Vec<&str> = Vec::new();
    if !parent_rel.is_empty() {
        for seg in parent_rel.split('/') {
            if !seg.is_empty() && seg != "." { parts.push(seg); }
        }
    }
    if !parts.is_empty() {
        crate::builder::check_rel_ancestors_no_symlink(project_dir, &parts.join("/"))
            .map_err(|e| format!("{}: dependency '{}': {}", context, raw_dep, e))?;
    }
    for seg in raw_dep.split('/') {
        if seg.is_empty() || seg == "." { continue; }
        if seg == ".." {
            if parts.is_empty() {
                return Err(format!("{}: dependency '{}' escapes project directory", context, raw_dep));
            }
            // Verify intermediate directory before popping so `symlink_dir/../file` cannot bypass symlink checks
            crate::builder::check_rel_ancestors_no_symlink(project_dir, &parts.join("/"))
                .map_err(|e| format!("{}: dependency '{}': {}", context, raw_dep, e))?;
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("{}: empty dependency path '{}'", context, raw_dep));
    }
    let rel_from_project = parts.join("/");
    crate::builder::check_rel_ancestors_no_symlink(project_dir, &rel_from_project)
        .map_err(|e| format!("{}: dependency '{}': {}", context, raw_dep, e))?;
    let full = format!("{}/{}", project_dir.trim_end_matches('/'), rel_from_project);
    let meta = std::fs::symlink_metadata(&full)
        .map_err(|e| format!("{}: dependency '{}' not found: {}", context, raw_dep, e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{}: dependency '{}' must be a regular file inside the project", context, raw_dep));
    }
    let canon = std::fs::canonicalize(&full)
        .map_err(|e| format!("{}: canonicalize '{}': {}", context, raw_dep, e))?;
    if !canon.starts_with(canon_root) {
        return Err(format!("{}: dependency '{}' resolves outside project directory", context, raw_dep));
    }
    Ok(full)
}

fn rel_parent_of(project_dir: &str, file_path: &str) -> String {
    let base = project_dir.trim_end_matches('/');
    let rel = file_path.strip_prefix(base).unwrap_or(file_path).trim_start_matches('/');
    match rel.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

fn file_stem_of(file_path: &str) -> String {
    let name = file_path.rsplit('/').next().unwrap_or(file_path);
    name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name).to_string()
}

/// Discover and validate all Clack sources, transitive local `mod`/`#[path]` files, and
/// `include_str!`/`include_bytes!` data dependencies for a WASM module.
fn module_dep_files(project_dir: &str, src: &str, label: &str) -> Result<Vec<String>, String> {
    let canon_root = std::fs::canonicalize(project_dir)
        .map_err(|e| format!("{}: canonicalize project root: {}", label, e))?;
    let mut visited_src: HashSet<String> = HashSet::new();
    let mut all_deps: HashSet<String> = HashSet::new();
    let mut queue: Vec<String> = Vec::new();

    let (initial, links) = sources_and_links(project_dir, src);
    if let Some(link) = links.first() {
        return Err(format!("{}: refused symlink path: {}", label, link));
    }
    let entry_path = format!("{}/{}", project_dir.trim_end_matches('/'), src.trim_start_matches('/'));
    if visited_src.insert(entry_path.clone()) {
        queue.push(entry_path.clone());
    }
    all_deps.insert(entry_path);
    for f in initial {
        all_deps.insert(f.clone());
        if is_clack_source(&f) && visited_src.insert(f.clone()) {
            queue.push(f);
        }
    }

    while let Some(cur_file) = queue.pop() {
        let content = std::fs::read_to_string(&cur_file)
            .map_err(|e| format!("{}: read {}: {}", label, cur_file, e))?;
        let parent_rel = rel_parent_of(project_dir, &cur_file);
        let stem = file_stem_of(&cur_file);
        let (includes, attr_paths, mods) = scan_clack_deps(&content, label)?;

        for inc in includes {
            let resolved = resolve_dep_in_project(project_dir, &canon_root, &parent_rel, &inc, label)?;
            all_deps.insert(resolved);
        }
        for ap in attr_paths {
            let resolved = resolve_dep_in_project(project_dir, &canon_root, &parent_rel, &ap, label)?;
            all_deps.insert(resolved.clone());
            if is_clack_source(&resolved) && visited_src.insert(resolved.clone()) {
                queue.push(resolved);
            }
        }
        for mod_name in mods {
            let mut candidates: Vec<String> = Vec::new();
            for ext in ["cl", "clack", "rt"] {
                candidates.push(format!("{}.{}", mod_name, ext));
                candidates.push(format!("{}/mod.{}", mod_name, ext));
                if stem != "mod" && stem != "lib" && stem != "main" {
                    candidates.push(format!("{}/{}.{}", stem, mod_name, ext));
                }
            }
            for cand in candidates {
                let rel = if parent_rel.is_empty() { cand.clone() } else { format!("{}/{}", parent_rel, cand) };
                let probe = format!("{}/{}", project_dir.trim_end_matches('/'), rel);
                if std::fs::symlink_metadata(&probe).is_ok() {
                    let resolved = resolve_dep_in_project(project_dir, &canon_root, &parent_rel, &cand, label)?;
                    all_deps.insert(resolved.clone());
                    if visited_src.insert(resolved.clone()) {
                        queue.push(resolved);
                    }
                    break;
                }
            }
        }
    }

    let mut out: Vec<String> = all_deps.into_iter().collect();
    out.sort();
    Ok(out)
}

/// The module source and the Clack files beside and below it (plus local include deps), sorted.
/// In the project root only its own folder counts, so the output folder never does.
pub fn source_files(project_dir: &str, src: &str) -> Vec<String> {
    if let Ok(deps) = module_dep_files(project_dir, src, src) {
        return deps;
    }
    sources_and_links(project_dir, src).0
}

fn sources_and_links(project_dir: &str, src: &str) -> (Vec<String>, Vec<String>) {
    let (dir, deep) = match src.rsplit_once('/') {
        Some((d, _)) => (format!("{}/{}", project_dir, d), true),
        None => (project_dir.to_string(), false),
    };
    let (mut files, mut links): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    collect_sources(dir.as_str(), deep, &mut files, &mut links);
    files.sort();
    links.sort();
    (files, links)
}

fn describe(m: &WasmModule) -> String { format!("[wasm] {} ({})", m.name, m.src) }

fn tool_version(tool: &str, modules: &[WasmModule]) -> Result<String, String> {
    let out = Command::new(tool).arg("--version").stderr(Stdio::null()).output().map_err(|e| format!(
        "wasm-toolchain: cannot run '{}' ({}), which compiles {}. Install Clack and put it on PATH, or remove the [wasm] table from click.toml",
        tool, e, modules.iter().map(describe).collect::<Vec<String>>().join(", ")))?;
    if !out.status.success() { return Err(format!("wasm-toolchain: '{} --version' failed", tool)); }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn flags() -> Vec<&'static str> {
    vec!["--target", TARGET, "--crate-type", "cdylib", "--release", "--opt-size", "--strip"]
}

fn cache_key(project_dir: &str, version: &str, m: &WasmModule, deps: &[String]) -> Result<String, String> {
    let mut acc = format!("{}\n{}\n{}\n{}\n", version, flags().join(" "), m.name, m.src);
    for f in deps {
        let bytes = std::fs::read(f.as_str()).map_err(|e| format!("read {}: {}", f, e))?;
        acc.push_str(&format!("{}:{}\n", f.strip_prefix(project_dir).unwrap_or(f), std::crypto::sha256::hex(&bytes)));
    }
    Ok(std::crypto::sha256::str(&acc)[..32].to_string())
}

fn read_compiled(stem: &str) -> Option<Compiled> {
    let wasm_path = format!("{}.wasm", stem);
    let mjs_path = format!("{}.mjs", stem);
    let dts_path = format!("{}.d.mts", stem);
    if refuse_symlink(&wasm_path).is_err() || refuse_symlink(&mjs_path).is_err() || refuse_symlink(&dts_path).is_err() {
        return None;
    }
    let wasm = std::fs::read(wasm_path).ok()?;
    let loader = std::fs::read_to_string(mjs_path).ok()?;
    let types = std::fs::read_to_string(dts_path).ok()?;
    if !wasm.starts_with(b"\0asm") || !loader.contains("export async function load") || !types.contains("export interface Module") { return None; }
    Some(Compiled { wasm, loader, types })
}

fn store(path: &str, bytes: &[u8]) {
    if refuse_symlink(path).is_err() { return; }
    let tmp = format!("{}.{}.tmp", path, random_hex(16));
    if refuse_symlink(&tmp).is_err() { return; }
    let wrote = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp.as_str())
        .and_then(|mut f| f.write_all(bytes).and_then(|_| f.flush()));
    if wrote.is_err() || std::fs::rename(tmp.as_str(), path).is_err() {
        let _ = std::fs::remove_file(tmp.as_str());
    }
}

/// Scratch folders of builds that were killed.
fn remove_stale_scratch(cache: &str) {
    let Ok(rd) = std::fs::read_dir(cache) else { return; };
    for entry in rd.flatten() {
        if !entry.file_name().to_string_lossy().starts_with("tmp-") { continue; }
        let age = entry.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok()).map(|d| d.as_secs()).unwrap_or(0);
        if age > 3600 { let _ = std::fs::remove_dir_all(entry.path()); }
    }
}

fn compile(tool: &str, project_dir: &str, cache: &str, key: &str, m: &WasmModule) -> Result<Compiled, String> {
    let stem = format!("{}/{}", cache, key);
    if let Some(hit) = read_compiled(&stem) { return Ok(hit); }
    let scratch = ScratchDir { path: format!("{}/tmp-{}", cache, random_hex(16)) };
    std::fs::create_dir(scratch.path.as_str()).map_err(|e| format!("mkdir {}: {}", scratch.path, e))?;
    let made = format!("{}/{}", scratch.path, m.name);
    let out = Command::new(tool).arg("build").args(flags())
        .arg("--emit-loader").arg(format!("{}.mjs", made)).arg("-o").arg(format!("{}.wasm", made))
        .arg(format!("{}/{}", project_dir, m.src)).output()
        .map_err(|e| format!("wasm-toolchain: cannot run '{}': {}", tool, e))?;
    if !out.status.success() {
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let low = text.to_ascii_lowercase();
        if !low.contains("error[") && (low.contains("wasm-ld") || low.contains("clang")) {
            return Err(format!("wasm-toolchain: {}: Clack found no WebAssembly compiler or linker; `clack doctor` names what is missing\n{}", describe(m), text.trim()));
        }
        return Err(format!("wasm-compile: {}:\n{}", describe(m), text.trim()));
    }
    let Some(fresh) = read_compiled(&made) else {
        return Err(format!("wasm-compile: {}: '{}' wrote no usable module and loader", describe(m), tool));
    };
    store(&format!("{}.wasm", stem), &fresh.wasm);
    store(&format!("{}.d.mts", stem), fresh.types.as_bytes());
    store(&format!("{}.mjs", stem), fresh.loader.as_bytes());
    Ok(fresh)
}

fn interface_body<'a>(types: &'a str, name: &str) -> &'a str {
    let head = format!("export interface {} {{", name);
    let Some(at) = types.find(head.as_str()) else { return ""; };
    let rest = &types[at + head.len()..];
    &rest[..rest.find("\n}").unwrap_or(rest.len())]
}

/// Functions of the `Module` interface in Clack's type declarations.
pub fn parse_functions(types: &str) -> Vec<WasmFn> {
    let mut found: Vec<WasmFn> = Vec::new();
    for line in interface_body(types, "Module").lines() {
        let line = line.trim();
        if line.starts_with("/*") || line.starts_with("*") || line.starts_with("readonly") { continue; }
        let Some((name, rest)) = line.split_once('(') else { continue; };
        let Some((params, ret)) = rest.rsplit_once("): ") else { continue; };
        let params = if params.is_empty() { Vec::new() } else {
            params.split(", ").map(|p| p.split_once(": ").map(|(_, t)| t).unwrap_or("").to_string()).collect()
        };
        found.push(WasmFn { name: name.to_string(), params, ret: ret.trim_end_matches(';').to_string() });
    }
    found
}

/// `mode = "numeric"` hands the raw exports to the page, so everything has to be a number that needs no conversion.
fn numeric_problem(c: &Compiled, functions: &[WasmFn], needs_host: bool) -> Option<String> {
    if needs_host { return Some("it imports functions from the page".to_string()); }
    for f in functions {
        if let Some(t) = f.params.iter().find(|t| t.as_str() != "number") { return Some(format!("{}() takes {}", f.name, t)); }
        if f.ret != "number" && f.ret != "void" { return Some(format!("{}() returns {}", f.name, f.ret)); }
        let head = format!("\n    {}(", f.name);
        if let Some(at) = c.loader.find(head.as_str()) {
            let body = &c.loader[at..];
            // Clack corrects the sign of unsigned results in its loader; raw exports would show them negative
            if body[..body.find("\n    },").unwrap_or(body.len())].contains(">>> 0") { return Some(format!("{}() returns an unsigned integer", f.name)); }
        }
    }
    None
}

fn numeric_loader(wasm_file: &str) -> String {
    format!("export const load=async()=>{{const{{instance:{{exports:e}}}}=await WebAssembly.instantiateStreaming(fetch(new URL(\"./{}\",import.meta.url)));e._initialize?.();return e}}\n", wasm_file)
}

fn write_new(staging: &str, url: &str, bytes: &[u8], m: &WasmModule) -> Result<(), String> {
    let dir = format!("{}/_click", staging);
    refuse_symlink(&dir)?;
    let path = format!("{}{}", staging, url);
    if std::fs::symlink_metadata(path.as_str()).is_ok() { return Err(format!("{}: the public folder already has {}; rename one of them", describe(m), url)); }
    std::fs::create_dir_all(dir.as_str()).map_err(|e| format!("mkdir {}: {}", dir, e))?;
    refuse_symlink(&dir)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path.as_str())
        .map_err(|e| format!("create {}: {}", path, e))?;
    f.write_all(bytes).and_then(|_| f.flush()).map_err(|e| format!("write {}: {}", path, e))
}

/// Compile every module of `[wasm]` into `staging/_click/`. `tool` is the Clack executable.
pub fn build_modules(tool: &str, project_dir: &str, cache_dir: &str, staging: &str, cfg: &SiteConfig) -> Result<Vec<BuiltWasm>, String> {
    let mut built: Vec<BuiltWasm> = Vec::new();
    if cfg.wasm_modules.is_empty() { return Ok(built); }
    let mut all_deps: Vec<Vec<String>> = Vec::with_capacity(cfg.wasm_modules.len());
    for m in &cfg.wasm_modules {
        crate::builder::check_rel_ancestors_no_symlink(project_dir, &m.src)?;
        if !std::path::Path::new(&format!("{}/{}", project_dir, m.src)).is_file() { return Err(format!("{}: the source file does not exist", describe(m))); }
        // Validate transitive local `mod`, `#[path]`, and `include_str!`/`include_bytes!` dependencies strictly inside project_dir.
        let deps = module_dep_files(project_dir, &m.src, &describe(m))?;
        all_deps.push(deps);
    }
    let version = tool_version(tool, &cfg.wasm_modules)?;
    let cache = format!("{}/wasm", cache_dir);
    refuse_symlink(cache_dir)?;
    refuse_symlink(&cache)?;
    std::fs::create_dir_all(cache.as_str()).map_err(|e| format!("mkdir {}: {}", cache, e))?;
    remove_stale_scratch(&cache);
    for (m, deps) in cfg.wasm_modules.iter().zip(all_deps.iter()) {
        let key = cache_key(project_dir, &version, m, deps)?;
        let made = compile(tool, project_dir, &cache, &key, m)?;
        let functions = parse_functions(&made.types);
        let needs_host = !interface_body(&made.types, "Host").trim().is_empty();
        let wasm_file = format!("{}.{}.wasm", m.name, &std::crypto::sha256::hex(&made.wasm)[..12]);
        let loader = if m.mode == "numeric" {
            if let Some(why) = numeric_problem(&made, &functions, needs_host) {
                return Err(format!("wasm-numeric: {}: {}. mode = \"numeric\" takes f64, f32 and i32 only; use mode = \"full\"", describe(m), why));
            }
            numeric_loader(&wasm_file)
        } else {
            let own = format!("new URL(\"./{}.wasm\", import.meta.url)", m.name);
            let count = made.loader.matches(own.as_str()).count();
            if count != 1 { return Err(format!("wasm-compile: {}: expected the module address once in Clack's loader, found it {} times ({})", describe(m), count, version)); }
            made.loader.replace(own.as_str(), &format!("new URL(\"./{}\", import.meta.url)", wasm_file))
        };
        let wasm = format!("/_click/{}", wasm_file);
        let loader_url = hashed_script(&m.name, &loader);
        write_new(staging, &wasm, &made.wasm, m)?;
        write_new(staging, &loader_url, loader.as_bytes(), m)?;
        let alias = if m.alias { Some(format!("/_click/{}.mjs", m.name)) } else { None };
        if let Some(url) = &alias { write_new(staging, url, loader.as_bytes(), m)?; }
        built.push(BuiltWasm { name: m.name.clone(), loader: loader_url, wasm, alias, functions, needs_host });
    }
    Ok(built)
}

/// The kind of value the binder reads for a parameter type: "" number, `i` whole number, `b` checkbox, `s` text.
fn input_kind(ty: &str) -> Option<&'static str> {
    match ty {
        "number" => Some(""),
        "number | bigint" => Some(":i"),
        "boolean" => Some(":b"),
        "string" => Some(":s"),
        _ => None,
    }
}

/// `monthly(principal, rate)` checked against the compiled module, as the binder's `data-call` and the input names.
pub fn bind_call(module: &BuiltWasm, call: &str) -> Result<(String, Vec<String>), String> {
    let bad = || format!("call=\"{}\" must look like name(input, input)", call);
    let ident = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    let (name, rest) = call.trim().split_once('(').ok_or_else(bad)?;
    let args = rest.trim_end().strip_suffix(')').ok_or_else(bad)?;
    let name = name.trim();
    let inputs: Vec<String> = if args.trim().is_empty() { Vec::new() } else { args.split(',').map(|a| a.trim().to_string()).collect() };
    if !ident(name) || inputs.iter().any(|a| !ident(a)) { return Err(bad()); }
    if module.needs_host { return Err(format!("module \"{}\" imports functions from the page, which <ClickWasm> cannot provide", module.name)); }
    let Some(f) = module.functions.iter().find(|f| f.name == name) else {
        let names: Vec<String> = module.functions.iter().map(|f| f.name.clone()).collect();
        return Err(format!("module \"{}\" exports no {}(); it has {}", module.name, name, names.join(", ")));
    };
    if f.params.len() != inputs.len() { return Err(format!("{}() takes {} values, the call has {}", name, f.params.len(), inputs.len())); }
    if !matches!(f.ret.as_str(), "number" | "bigint" | "boolean" | "string") { return Err(format!("{}() returns {}, which is no text or number", name, f.ret)); }
    let mut data = name.to_string();
    for (input, ty) in inputs.iter().zip(f.params.iter()) {
        let Some(kind) = input_kind(ty) else { return Err(format!("{}() takes {}, which no input can hold", name, ty)); };
        data.push_str(&format!(" {}{}", input, kind));
    }
    Ok((data, inputs))
}

#[test]
fn test_wasm_scanner_char_literals_utf8_and_relative_dotdot() {
    let src = "const Q: char = '\"';\nconst B: char = '\\\\';\nfn f<'a>(s: &'a str) -> &'a str { let _ = include_str!(\"../data/café.txt\"); s }\n";
    let (incs, _, _) = scan_clack_deps(src, "mod.cl").unwrap();
    assert_eq!(incs, vec!["../data/café.txt".to_string()]);

    let base = std::env::temp_dir().join(format!("click-wasm-dep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("wasm/sub")).unwrap();
    std::fs::create_dir_all(base.join("data")).unwrap();
    std::fs::write(base.join("data/café.txt"), "ok").unwrap();
    let canon = std::fs::canonicalize(&base).unwrap();
    let base_s = base.to_string_lossy().to_string();
    assert!(resolve_dep_in_project(&base_s, &canon, "wasm/sub", "../../data/café.txt", "test").is_ok());
    assert!(resolve_dep_in_project(&base_s, &canon, "wasm/sub", "../../../etc/passwd", "test").is_err());
    let _ = std::fs::remove_dir_all(&base);
}
