// Clack-to-WebAssembly for `click build`: compiles the modules of the `[wasm]` table, names the results by
// content, and describes their functions so `<ClickWasm>` calls are checked at build time.

use std::process::{Command, Stdio};
use crate::config::{SiteConfig, WasmModule};

pub const TOOL: &str = "clack";
const TARGET: &str = "wasm32-unknown-unknown";
/// Compiled files kept in `.click-cache/wasm/` (three per module version).
pub const CACHE_ENTRIES: usize = 192;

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

/// The module source and the Clack files beside and below it, sorted. In the project root only its own folder
/// counts, so the output folder never does.
pub fn source_files(project_dir: &str, src: &str) -> Vec<String> { sources_and_links(project_dir, src).0 }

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
    vec!["--target", TARGET, "--crate-type", "cdylib", "--release", "--opt-size"]
}

fn cache_key(project_dir: &str, version: &str, m: &WasmModule) -> Result<String, String> {
    let mut acc = format!("{}\n{}\n{}\n{}\n", version, flags().join(" "), m.name, m.src);
    for f in source_files(project_dir, &m.src) {
        let bytes = std::fs::read(f.as_str()).map_err(|e| format!("read {}: {}", f, e))?;
        acc.push_str(&format!("{}:{}\n", f.strip_prefix(project_dir).unwrap_or(&f), std::crypto::sha256::hex(&bytes)));
    }
    Ok(std::crypto::sha256::str(&acc)[..32].to_string())
}

fn read_compiled(stem: &str) -> Option<Compiled> {
    let wasm = std::fs::read(format!("{}.wasm", stem)).ok()?;
    let loader = std::fs::read_to_string(format!("{}.mjs", stem)).ok()?;
    let types = std::fs::read_to_string(format!("{}.d.mts", stem)).ok()?;
    if !wasm.starts_with(b"\0asm") || !loader.contains("export async function load") || !types.contains("export interface Module") { return None; }
    Some(Compiled { wasm, loader, types })
}

fn store(path: &str, bytes: &[u8]) {
    let tmp = format!("{}.{}.tmp", path, std::process::id());
    if std::fs::write(tmp.as_str(), bytes).is_err() || std::fs::rename(tmp.as_str(), path).is_err() {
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
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let scratch = ScratchDir { path: format!("{}/tmp-{}-{}", cache, std::process::id(), nonce) };
    std::fs::create_dir_all(scratch.path.as_str()).map_err(|e| format!("mkdir {}: {}", scratch.path, e))?;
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
    let path = format!("{}{}", staging, url);
    if std::fs::symlink_metadata(path.as_str()).is_ok() { return Err(format!("{}: the public folder already has {}; rename one of them", describe(m), url)); }
    std::fs::create_dir_all(format!("{}/_click", staging)).map_err(|e| format!("mkdir {}/_click: {}", staging, e))?;
    std::fs::write(path.as_str(), bytes).map_err(|e| format!("write {}: {}", path, e))
}

/// Compile every module of `[wasm]` into `staging/_click/`. `tool` is the Clack executable.
pub fn build_modules(tool: &str, project_dir: &str, cache_dir: &str, staging: &str, cfg: &SiteConfig) -> Result<Vec<BuiltWasm>, String> {
    let mut built: Vec<BuiltWasm> = Vec::new();
    if cfg.wasm_modules.is_empty() { return Ok(built); }
    for m in &cfg.wasm_modules {
        crate::builder::check_rel_ancestors_no_symlink(project_dir, &m.src)?;
        if !std::path::Path::new(&format!("{}/{}", project_dir, m.src)).is_file() { return Err(format!("{}: the source file does not exist", describe(m))); }
        // The compiler would follow a link out of the project through `mod name;`
        if let Some(link) = sources_and_links(project_dir, &m.src).1.first() { return Err(format!("{}: refused symlink path: {}", describe(m), link)); }
    }
    let version = tool_version(tool, &cfg.wasm_modules)?;
    let cache = format!("{}/wasm", cache_dir);
    std::fs::create_dir_all(cache.as_str()).map_err(|e| format!("mkdir {}: {}", cache, e))?;
    remove_stale_scratch(&cache);
    for m in &cfg.wasm_modules {
        let key = cache_key(project_dir, &version, m)?;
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
