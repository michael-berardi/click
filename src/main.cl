// Click: Zero-JavaScript, Clack-native web framework compiled to precompressed wire responses.

mod bench;
mod builder;
mod compress;
mod config;
mod css_purge;
mod focusout;
mod guards;
mod minify;
mod port;
mod port_render;
mod port_reveal;
mod port_shader;
mod primitives;
mod scaffold;
mod security;
mod server;
mod template;
mod update;
mod wasm;

fn print_help() {
    println!("click {} — Zero-JavaScript, Clack-native web framework", update::VERSION);
    println!("");
    println!("Usage:");
    println!("  click new <dir> [--force]                      Scaffold a zero-JS Click site");
    println!("  click port <src-dir|url> [out] [opts]          Port an Astro or Next.js site to Zero-JS Click");
    println!("  click build [dir] [--strict] [--target T]      Compile pages, inline CSS, precompress (all|cloudflare|aws|local)");
    println!("  click serve [dir] [--host H] [--port P] [opts] Serve pre-baked HTTP wire responses from RAM");
    println!("  click dev   [dir] [--host H] [--port P] [opts] Build, serve, and live-rebuild on file change");
    println!("  click check [dir] [--strict] [--target T]      Audit security, zero-JS, WCAG 2.1 AA, and IW10 (--strict fails on warnings)");
    println!("  click bench <url> [-n REQS] [-c CONC]          Benchmark p50/p95/p99 latency and throughput");
    println!("  click update [--check|--skip|--auto on|off|status|--rollback]");
    println!("  click --version                                Print version");
}

struct ParsedCli {
    positionals: Vec<String>,
    bools: std::collections::HashSet<String>,
    values: std::collections::HashMap<String, Vec<String>>,
}

impl ParsedCli {
    fn has(&self, flag: &str) -> bool {
        self.bools.contains(flag)
    }

    fn last(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).and_then(|v| v.last()).map(|s| s.as_str())
    }

    fn all_csv(&self, flag: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Some(vals) = self.values.get(flag) {
            for raw in vals {
                for item in raw.split(',') {
                    let t = item.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
            }
        }
        out
    }

    fn usize_checked(&self, flag: &str, default: usize, min: usize, max: usize) -> Result<usize, String> {
        let Some(val) = self.last(flag) else {
            return Ok(default);
        };
        let parsed = val
            .parse::<usize>()
            .map_err(|_| format!("invalid integer '{}' for {}", val, flag))?;
        if parsed < min || parsed > max {
            return Err(format!("value {} for {} out of range ({}..={})", parsed, flag, min, max));
        }
        Ok(parsed)
    }
}

fn parse_cli_args(args: &[String], bool_flags: &[&str], value_flags: &[&str]) -> Result<ParsedCli, String> {
    let mut parsed = ParsedCli {
        positionals: Vec::new(),
        bools: std::collections::HashSet::new(),
        values: std::collections::HashMap::new(),
    };
    let mut i: usize = 0;
    let mut only_pos = false;
    while i < args.len() {
        let a = args[i].as_str();
        if only_pos {
            parsed.positionals.push(a.to_string());
            i += 1;
            continue;
        }
        if a == "--" {
            only_pos = true;
            i += 1;
            continue;
        }
        if a.starts_with("--") {
            if let Some((flag, val)) = a.split_once('=') {
                if value_flags.iter().any(|f| *f == flag) {
                    if val.is_empty() {
                        return Err(format!("missing value for {}", flag));
                    }
                    parsed.values.entry(flag.to_string()).or_default().push(val.to_string());
                    i += 1;
                    continue;
                }
                if bool_flags.iter().any(|f| *f == flag) {
                    return Err(format!("flag {} does not take a value", flag));
                }
                return Err(format!("unknown flag '{}'", flag));
            }
            if bool_flags.iter().any(|f| *f == a) {
                parsed.bools.insert(a.to_string());
                i += 1;
                continue;
            }
            if value_flags.iter().any(|f| *f == a) {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for {}", a));
                };
                parsed.values.entry(a.to_string()).or_default().push(val.clone());
                i += 2;
                continue;
            }
            return Err(format!("unknown flag '{}'", a));
        }
        if a.starts_with('-') && a.len() > 1 {
            if bool_flags.iter().any(|f| *f == a) {
                parsed.bools.insert(a.to_string());
                i += 1;
                continue;
            }
            if value_flags.iter().any(|f| *f == a) {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for {}", a));
                };
                parsed.values.entry(a.to_string()).or_default().push(val.clone());
                i += 2;
                continue;
            }
            return Err(format!("unknown flag '{}'", a));
        }
        parsed.positionals.push(a.to_string());
        i += 1;
    }
    Ok(parsed)
}

fn parse_target(args: &[String]) -> Result<String, String> {
    let cli = parse_cli_args(args, &["--strict"], &["--target"])?;
    validate_target_opt(cli.last("--target"))
}

fn validate_target_opt(raw: Option<&str>) -> Result<String, String> {
    let Some(value) = raw else { return Ok(String::new()); };
    let low = value.to_ascii_lowercase();
    if value.is_empty() || value.starts_with('-') {
        return Err("missing value for --target (all, cloudflare, aws, local)".to_string());
    }
    if !matches!(low.as_str(), "all" | "cloudflare" | "aws" | "local") {
        return Err(format!("unknown --target '{}'; use one of: all, cloudflare, aws, local", value));
    }
    Ok(low)
}

fn has_ctl_bytes(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn fmt_codec(bytes: usize, ok: bool) -> String {
    if ok {
        format!("{:5} B", bytes)
    } else {
        "    n/a".to_string()
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() < 2 {
        print_help();
        return;
    }
    let cmd = raw_args[1].as_str();
    let rest: Vec<String> = raw_args[2..].to_vec();

    let code = match cmd {
        "-h" | "--help" | "help" => {
            print_help();
            0
        }
        "-V" | "--version" | "version" => {
            println!("click {}", update::VERSION);
            0
        }
        "update" => update::run_update_cli(&rest),
        "port" => {
            let parsed = parse_cli_args(
                &rest,
                &["--sitemap", "--no-render", "--render", "--strict", "--capture-canvas", "--force"],
                &["--from-url", "--routes", "--form-action", "--max-pages"],
            );
            match parsed {
                Err(e) => {
                    eprintln!("click port: {}", e);
                    2
                }
                Ok(cli) => {
                    if cli.positionals.is_empty() {
                        eprintln!("click port: provide an Astro/Next.js project directory or live URL");
                        eprintln!("  example: click port ./my-astro-site ./my-click-site");
                        eprintln!("  example: click port https://example.com ./my-click-site --sitemap");
                        2
                    } else if cli.positionals.len() > 2 {
                        eprintln!("click port: unexpected extra positional argument '{}'", cli.positionals[2]);
                        2
                    } else {
                        let source = cli.positionals[0].as_str();
                        let out_dir = if cli.positionals.len() >= 2 { cli.positionals[1].as_str() } else { "click-ported" };
                        let from_url = cli.last("--from-url").unwrap_or("").to_string();
                        let routes_csv = cli.last("--routes").unwrap_or("").to_string();
                        let form_action = cli.last("--form-action").unwrap_or("").to_string();
                        let use_render = !cli.has("--no-render") || cli.has("--render");
                        match cli.usize_checked("--max-pages", 0, 0, 100_000) {
                            Err(e) => {
                                eprintln!("click port: {}", e);
                                2
                            }
                            Ok(max_pages) => {
                                let opts = port::PortOptions {
                                    from_url,
                                    routes_csv,
                                    max_pages,
                                    use_sitemap: cli.has("--sitemap"),
                                    use_render,
                                    strict: cli.has("--strict"),
                                    capture_canvas: cli.has("--capture-canvas"),
                                    form_action,
                                    force: cli.has("--force"),
                                };
                                match port::run_port_with_options(source, out_dir, &opts) {
                                    Ok(rep) => {
                                        println!("click port complete ({}, mode: {}) -> {}", rep.framework, rep.mode, rep.out_dir);
                                        println!("  pages ported     : {}", rep.pages_ported);
                                        println!("  assets localized : {}", rep.assets_copied);
                                        println!("  scripts stripped : {} (client JS -> 0 B)", rep.scripts_stripped);
                                        println!("  islands unwrapped: {}", rep.islands_unwrapped);
                                        println!("  zero-JS widgets  : {}", rep.zero_js_widgets);
                                        println!("  raw CSS captured : {} B (auto tree-shaken per page on `click build`)", rep.css_bytes);
                                        for w in &rep.warnings { eprintln!("  [warn] {}", w); }
                                        for g in &rep.gaps { eprintln!("  [gap]  {}", g); }
                                        println!("Next: click build {} && click serve {}", rep.out_dir, rep.out_dir);
                                        0
                                    }
                                    Err(e) => {
                                        eprintln!("click port: {}", e);
                                        1
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "new" => {
            match parse_cli_args(&rest, &["--force"], &[]) {
                Err(e) => {
                    eprintln!("click new: {}", e);
                    2
                }
                Ok(cli) => {
                    if cli.positionals.len() > 1 {
                        eprintln!("click new: unexpected extra argument '{}'", cli.positionals[1]);
                        2
                    } else {
                        let target = cli.positionals.first().map(|s| s.as_str()).unwrap_or("my-click-site");
                        let force = cli.has("--force");
                        match scaffold::create_project_opts(target, force) {
                            Ok(_) => {
                                println!("Created zero-JS Click project in {}", target);
                                println!("Next: click dev {}", target);
                                0
                            }
                            Err(e) => {
                                eprintln!("click new: {}", e);
                                1
                            }
                        }
                    }
                }
            }
        }
        "build" => {
            match parse_cli_args(&rest, &["--strict"], &["--target"]) {
                Err(e) => {
                    eprintln!("click build: {}", e);
                    2
                }
                Ok(cli) => {
                    if cli.positionals.len() > 1 {
                        eprintln!("click build: unexpected extra argument '{}'", cli.positionals[1]);
                        2
                    } else {
                        let dir = cli.positionals.first().map(|s| s.as_str()).unwrap_or(".");
                        let strict = cli.has("--strict");
                        match validate_target_opt(cli.last("--target")) {
                            Err(e) => {
                                eprintln!("click build: {}", e);
                                2
                            }
                            Ok(target) => {
                                let bopts = builder::BuildOptions {
                                    fail_on_audit_error: true,
                                    fail_on_warning: strict,
                                    publish_output: true,
                                    fast_compress: false,
                                    deploy_target_override: target,
                                };
                                match builder::build_site_ex(dir, &bopts) {
                                    Ok(rep) => {
                                        println!(
                                            "click build: {} pages, {} assets in {} ms ({})",
                                            rep.pages.len(),
                                            rep.assets_copied,
                                            rep.duration_ms,
                                            rep.script_summary()
                                        );
                                        for p in &rep.pages {
                                            println!(
                                                "  {:24} raw={:6} B  br={}  zst={}  gz={}  transfer={}",
                                                p.route,
                                                p.raw_bytes,
                                                fmt_codec(p.br_bytes, p.br_ok),
                                                fmt_codec(p.zst_bytes, p.zst_ok),
                                                fmt_codec(p.gz_bytes, p.gz_ok),
                                                p.transfer.as_ref().map(|t| format!("{} B ({})", t.bytes, t.codec)).unwrap_or("not measured".to_string())
                                            );
                                        }
                                        for f in &rep.findings {
                                            eprintln!("  [{}] {}: {}", f.severity, f.rule, f.message);
                                        }
                                        0
                                    }
                                    Err(e) => {
                                        eprintln!("click build: {}", e);
                                        1
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "check" => {
            match parse_cli_args(&rest, &["--strict"], &["--target"]) {
                Err(e) => {
                    eprintln!("click check: {}", e);
                    2
                }
                Ok(cli) => {
                    if cli.positionals.len() > 1 {
                        eprintln!("click check: unexpected extra argument '{}'", cli.positionals[1]);
                        2
                    } else {
                        let dir = cli.positionals.first().map(|s| s.as_str()).unwrap_or(".");
                        let strict = cli.has("--strict");
                        match validate_target_opt(cli.last("--target")) {
                            Err(e) => {
                                eprintln!("click check: {}", e);
                                2
                            }
                            Ok(target) => {
                                let copts = builder::BuildOptions {
                                    fail_on_audit_error: false,
                                    fail_on_warning: false,
                                    publish_output: false,
                                    fast_compress: false,
                                    deploy_target_override: target,
                                };
                                match builder::build_site_ex(dir, &copts) {
                                    Ok(rep) => {
                                        let errs = rep.findings.iter().filter(|f| f.severity == "error").count();
                                        let warns = rep.findings.iter().filter(|f| f.severity == "warn").count();
                                        for f in &rep.findings {
                                            println!("[{}] {}: {}", f.severity, f.rule, f.message);
                                        }
                                        println!(
                                            "click check: {} pages audited — {} errors, {} warnings ({})",
                                            rep.pages.len(), errs, warns, rep.script_summary()
                                        );
                                        if errs > 0 || (strict && warns > 0) { 1 } else { 0 }
                                    }
                                    Err(e) => {
                                        eprintln!("click check: {}", e);
                                        1
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "serve" | "preview" | "dev" => {
            match parse_cli_args(
                &rest,
                &["--behind-tls"],
                &["--host", "--port", "--max-conns", "--max-conns-per-ip", "--trusted-proxy"],
            ) {
                Err(e) => {
                    eprintln!("click {}: {}", cmd, e);
                    2
                }
                Ok(cli) => {
                    if cli.positionals.len() > 1 {
                        eprintln!("click {}: unexpected extra argument '{}'", cmd, cli.positionals[1]);
                        2
                    } else {
                        let dir = cli.positionals.first().map(|s| s.as_str()).unwrap_or(".");
                        let host = cli.last("--host").unwrap_or("127.0.0.1");
                        let dev_watch = cmd == "dev";
                        let behind_tls = cli.has("--behind-tls");
                        let trusted_proxies = cli.all_csv("--trusted-proxy");
                        match (
                            cli.usize_checked("--port", 4321, 1, 65535),
                            cli.usize_checked("--max-conns", 512, 1, 4096),
                            cli.usize_checked("--max-conns-per-ip", 128, 0, 4096),
                        ) {
                            (Ok(port), Ok(max_conns), Ok(max_conns_per_ip)) => {
                                let sopts = server::ServerOptions {
                                    max_conns,
                                    max_conns_per_ip,
                                    trusted_proxies,
                                    behind_tls,
                                    dev_watch,
                                };
                                match server::serve_opts(dir, host, port as u16, &sopts) {
                                    Ok(_) => 0,
                                    Err(e) => {
                                        eprintln!("click {}: {}", cmd, e);
                                        1
                                    }
                                }
                            }
                            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                                eprintln!("click {}: {}", cmd, e);
                                2
                            }
                        }
                    }
                }
            }
        }
        "bench" => {
            match parse_cli_args(&rest, &[], &["-n", "-c", "-e", "--requests", "--concurrency", "--encoding"]) {
                Err(e) => {
                    eprintln!("click bench: {}", e);
                    2
                }
                Ok(cli) => {
                    if cli.positionals.len() > 1 {
                        eprintln!("click bench: unexpected extra argument '{}'", cli.positionals[1]);
                        2
                    } else {
                        let url = cli.positionals.first().map(|s| s.as_str()).unwrap_or("http://127.0.0.1:4321/");
                        let enc = cli.last("-e").or_else(|| cli.last("--encoding")).unwrap_or("br, gzip");
                        if has_ctl_bytes(url) || url.bytes().any(|b| b.is_ascii_whitespace()) {
                            eprintln!("click bench: url must not contain control characters or whitespace");
                            2
                        } else if has_ctl_bytes(enc) {
                            eprintln!("click bench: accept-encoding must not contain control characters");
                            2
                        } else {
                            let reqs_res = if cli.last("--requests").is_some() {
                                cli.usize_checked("--requests", 2000, 1, 10_000_000)
                            } else {
                                cli.usize_checked("-n", 2000, 1, 10_000_000)
                            };
                            let conc_res = if cli.last("--concurrency").is_some() {
                                cli.usize_checked("--concurrency", 16, 1, 4096)
                            } else {
                                cli.usize_checked("-c", 16, 1, 4096)
                            };
                            match (reqs_res, conc_res) {
                                (Ok(reqs), Ok(conc)) => {
                                    match bench::run_bench(url, reqs, conc, enc) {
                                        Ok(_) => 0,
                                        Err(e) => {
                                            eprintln!("click bench: {}", e);
                                            1
                                        }
                                    }
                                }
                                (Err(e), _) | (_, Err(e)) => {
                                    eprintln!("click bench: {}", e);
                                    2
                                }
                            }
                        }
                    }
                }
            }
        }
        _ => {
            eprintln!("click: unknown command {}", cmd);
            print_help();
            2
        }
    };

    if cmd != "update" && cmd != "serve" && cmd != "dev" {
        update::maybe_print_notice();
    }
    if code != 0 {
        std::process::exit(code);
    }
}

#[test]
fn test_security_xss_and_urls() {
    assert_eq!(security::escape_html("<script>alert(\"x\")</script>"), "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
    assert!(!security::is_safe_url("javascript:alert(1)"));
    assert!(!security::is_safe_url("  JaVa\tScRiPt:alert(1)"));
    assert!(!security::is_safe_url("data:text/html,<script>alert(1)</script>"));
    assert!(security::is_safe_url("https://example.com/path"));
    assert!(security::is_safe_url("/services/web-design/"));
    assert!(security::is_safe_url("mailto:hello@example.com"));
}

#[test]
fn test_path_traversal_blocked() {
    assert!(security::normalize_request_path("/../etc/passwd").is_none());
    assert!(security::normalize_request_path("/%2e%2e/secret").is_none());
    assert!(security::normalize_request_path("/foo\\bar").is_none());
    assert!(security::normalize_request_path("/foo%00bar").is_none());
    assert_eq!(security::normalize_request_path("/work/?ref=1").unwrap(), "/work/");
}

#[test]
fn test_zero_js_csp_and_csrf() {
    let cfg = config::SiteConfig::defaults();
    let csp = security::build_csp(&cfg);
    assert!(csp.contains("default-src 'none'"));
    assert!(!csp.contains("script-src"));
    assert!(security::verify_csrf_origin("example.com", "https://example.com", "same-origin").is_ok());
    assert!(security::verify_csrf_origin("example.com", "https://evil.test", "cross-site").is_err());
}

#[test]
fn test_minifiers() {
    let css = "/* comment */\n.hero { color: #fff; margin: 0 auto; }\n";
    assert_eq!(minify::minify_css(css), ".hero{color:#fff;margin:0 auto}");
    let html = "<!doctype html>\n<!-- note -->\n<html lang=\"en\">\n  <body>\n    <h1>Hi</h1>\n  </body>\n</html>";
    assert_eq!(minify::minify_html(html), "<!doctype html><html lang=\"en\"><body><h1>Hi</h1></body></html>");
}


#[test]
fn test_audit_tokenizer_blocks_evasions() {
    let cfg = config::SiteConfig::defaults();
    let spoof = "<!doctype html><html lang=\"en\"><head><title>T</title><meta name=\"description\" content=\"D\"></head><body><main><script data-x=\"application/ld+json\">alert(1)</script></main></body></html>";
    let f1 = security::audit_html("/", spoof, 100, &cfg);
    assert!(f1.iter().any(|f| f.rule == "zero-js"), "spoofed script must fail");

    let ent = "<!doctype html><html lang=\"en\"><head><title>T</title><meta name=\"description\" content=\"D\"></head><body><main><a href=\"java&#115;cript:alert(1)\">x</a></main></body></html>";
    let f2 = security::audit_html("/", ent, 100, &cfg);
    assert!(f2.iter().any(|f| f.rule == "safe-urls"), "entity-encoded javascript: must fail");

    let ptr = "<!doctype html><html lang=\"en\"><head><title>T</title><meta name=\"description\" content=\"D\"></head><body><main><img alt=\"a\" width=\"1\" height=\"1\" onpointerdown=\"alert(1)\"></main></body></html>";
    let f3 = security::audit_html("/", ptr, 100, &cfg);
    assert!(f3.iter().any(|f| f.rule == "no-inline-handlers"), "onpointerdown must fail");

    let srcdoc = "<!doctype html><html lang=\"en\"><head><title>T</title><meta name=\"description\" content=\"D\"></head><body><main><iframe srcdoc=\"<script>alert(1)</script>\"></iframe></main></body></html>";
    let f4 = security::audit_html("/", srcdoc, 100, &cfg);
    assert!(f4.iter().any(|f| f.rule == "no-srcdoc"), "srcdoc must fail");
}

#[test]
fn test_csrf_fail_closed_and_csp_on_all_responses() {
    assert!(security::verify_csrf_origin("example.com", "", "").is_err(), "missing Origin+Sec-Fetch-Site must fail closed");
    let cfg = config::SiteConfig::defaults();
    let svg_headers = security::build_security_headers_http(&cfg, false, true);
    assert!(svg_headers.contains("Content-Security-Policy: default-src 'none'"), "non-HTML assets like SVG must receive CSP");
}

#[test]
fn test_template_injection_sealed_and_utf8_safe() {
    let mut ctx = template::RenderContext::new(".", "src");
    let scope = serde_json::json!({
        "evil": "{@raw raw_xss}",
        "raw_xss": "<img onpointerdown=alert(1)>",
        "title": "Café",
        "count": 3
    });
    let out = template::render_template(&mut ctx, "<p>éééééééx{title}</p><p>{evil}</p>{#if count == 3}<span>ok</span>{/if}", &scope, "", 0).unwrap();
    let final_out = template::unseal(out.as_str());
    assert!(final_out.contains("éééééééxCafé"));
    assert!(final_out.contains("{@raw raw_xss}"), "data must never execute as template code");
    assert!(!final_out.contains("onpointerdown"));
    assert!(final_out.contains("<span>ok</span>"));
}

#[test]
fn test_minifier_preserves_inline_spacing() {
    let html = "<p><b>Hello</b>\n<i>World</i></p>";
    let min = minify::minify_html(html);
    assert!(min.contains("<b>Hello</b> <i>World</i>"), "inline newline between phrasing tags must remain a space, got: {}", min);
}


#[test]
fn test_opus_signoff_blockers_fixed() {
    // 1. Semicolon-optional & zero-padded entities blocked
    assert!(!security::is_safe_url("&#106avascript:alert(1)"));
    assert!(!security::is_safe_url("&#000000000000000106;avascript:alert(1)"));

    // 2. Abrupt comment <!--><script> and nameless = attribute cannot hide XSS
    let cfg = config::SiteConfig::defaults();
    let abrupt = "<!--><script>alert(1)</script>-->";
    assert!(security::audit_markup_asset("/a.html", abrupt, &cfg).iter().any(|f| f.rule == "zero-js"));
    let eq_trick = "<a =\"><img src=x onerror=alert(1)>\">x</a>";
    assert!(security::audit_markup_asset("/b.html", eq_trick, &cfg).iter().any(|f| f.rule == "no-inline-handlers"));

    // 3. UTF-8 multi-byte characters immediately after tags/directives do not panic
    let mut ctx = template::RenderContext::new(".", "src");
    let scope = serde_json::json!({ "show": true });
    let r = template::render_template(&mut ctx, "Élan {#if show}ok{/if}é — end", &scope, "", 0).unwrap();
    assert!(template::unseal(r.as_str()).contains("Élan oké — end"));
}


#[test]
fn test_html5_and_svg_xml_parser_evasions_blocked() {
    let cfg = config::SiteConfig::defaults();
    let cases = [
        ("/c1.html", "<!-- x --!><script>alert(1)</script><!-- -->"),
        ("/c2.html", "<title><style></title><script>alert(1)</script>"),
        ("/c3.html", "<textarea><!--</textarea><script>alert(1)</script>"),
        ("/c4.html", "</x a=\"<style>\"><script>alert(1)</script>"),
        ("/c5.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"><style><script>alert(1)</script></style></svg>"),
        ("/c6.svg", "<svg xmlns:s=\"http://www.w3.org/2000/svg\"><s:script>alert(1)</s:script></svg>"),
        ("/c7.html", "</x \"><script>alert(1)</script>"),
        ("/c8.html", "<!x \"><script>alert(1)</script>"),
        ("/c9.html", "<?x '><script>alert(1)</script>"),
        ("/c10.html", "<3 a=\"><script>alert(1)</script>"),
        ("/c11.html", "<iframe><!--</iframe><script>alert(1)</script>"),
        ("/c12.html", "<svg><style><script>alert(1)</script></style></svg>"),
        ("/c13.svg", "<?x '?><svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"),
        ("/c14.html", "<svg><p><style><!--</style><script>alert(1)</script>"),
        ("/c15.html", "<svg><foreignObject><style><!--</style><script>alert(1)</script></foreignObject></svg>"),
        ("/c16.html", "<svg><![CDATA[><!--]]></svg><script>alert(1)</script>"),
        ("/c17.html", "<svg a=/><style><script>alert(1)</script></style></svg>"),
        ("/c18.html", "<noscript><!--</noscript><script>alert(1)</script>"),
        ("/c19.svg", "<svg xmlns:_=\"http://www.w3.org/2000/svg\"><_:script>alert(1)</_:script></svg>"),
        ("/c20.html", "<noscript><!-- <script type=\"application/ld+json\" id=\"</noscript><script>alert(1)</script>\"></script> --></noscript>"),
        ("/c21.svg", "<!DOCTYPE svg [<!ENTITY x \"&#60;script xmlns='http://www.w3.org/2000/svg'>alert(1)&#60;/script>\">]><svg xmlns=\"http://www.w3.org/2000/svg\">&x;</svg>"),
        ("/c22.svg", "<!DOCTYPE svg [<!ATTLIST svg onload CDATA \"alert(1)\">]><svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
    ];
    for (route, doc) in &cases {
        let f = security::audit_markup_asset(route, doc, &cfg);
        assert!(f.iter().any(|x| x.rule == "zero-js"), "must catch script in {}: {}", route, doc);
    }
}


#[test]
fn test_css_purge_tailwind_and_keyframes() {
    let html = "<html lang=\"en\"><body><div class=\"lg:grid-cols-[1fr_1fr_1.3fr] text-[var(--text-primary)] used-btn\" id=\"hero\">Hi</div></body></html>";
    let css = r#"
@font-face { font-family: Inter; src: url("/_astro/fonts/inter.woff2") format("woff2"); }
@font-face { font-family: UnusedMono; src: url("/_astro/fonts/unused.woff2") format("woff2"); }
:root { --text-primary: #ffffff; }
@keyframes used-anim { from { opacity: 0; } to { opacity: 1; } }
@keyframes dead-anim { from { transform: scale(0); } to { transform: scale(1); } }
.used-btn { font-family: Inter; animation: used-anim 1s linear; color: red; }
.unused-dashboard-card { display: grid; }
#dead-modal { display: none; }
#hero { min-height: 100vh; }
@media (min-width: 1024px) {
  .lg\:grid-cols-\[1fr_1fr_1\.3fr\] { grid-template-columns: 1fr 1fr 1.3fr; }
  .lg\:hidden-dead { display: none; }
}
.text-\[var\(--text-primary\)\] { color: var(--text-primary); }
"#;
    let purged = css_purge::purge_css(css, html);
    assert!(purged.contains("inter.woff2"));
    assert!(!purged.contains("unused.woff2"));
    assert!(purged.contains(":root"));
    assert!(purged.contains(".used-btn"));
    assert!(purged.contains("used-anim"));
    assert!(purged.contains("#hero"));
    assert!(purged.contains("lg\\:grid-cols-\\[1fr_1fr_1\\.3fr\\]"));
    assert!(purged.contains("text-\\[var\\(--text-primary\\)\\]"));
    assert!(!purged.contains(".unused-dashboard-card"));
    assert!(!purged.contains("#dead-modal"));
    assert!(purged.contains("@keyframes dead-anim"), "@keyframes are never stripped");
    assert!(!purged.contains("lg\\:hidden-dead"));

    let fonts = css_purge::extract_local_woff2_urls(purged.as_str());
    assert_eq!(fonts.len(), 1);
    assert_eq!(fonts[0], "/_astro/fonts/inter.woff2");
}

#[test]
fn test_minify_css_tailwind_escapes_and_empty_vars() {
    let css = ".sm\\:grid-cols-2 { --tw-ring-inset: ; width: calc(100% - 5.5rem); } .after\\:content-\\[\\'·\\'\\]::after { content: '·'; }";
    let min = minify::minify_css(css);
    assert!(min.contains(".sm\\:grid-cols-2{"));
    assert!(min.contains("--tw-ring-inset: ;"));
    assert!(min.contains("calc(100% - 5.5rem)"));
    assert!(min.contains("content:'·'"));
}

#[test]
fn test_port_local_astro_and_nextjs_zero_js() {
    let base = "/tmp/click-test-port-suite";
    let _ = std::fs::remove_dir_all(base);
    let astro_src = format!("{}/astro-in", base);
    let astro_out = format!("{}/astro-out", base);
    std::fs::create_dir_all(&format!("{}/src/pages", astro_src)).unwrap();
    std::fs::create_dir_all(&format!("{}/src/styles", astro_src)).unwrap();
    std::fs::write(&format!("{}/astro.config.mjs", astro_src), "export default {};\n").unwrap();
    std::fs::write(&format!("{}/src/styles/app.css", astro_src), ".hero{color:#fff}.dead{display:none}").unwrap();
    std::fs::write(
        &format!("{}/src/pages/index.astro", astro_src),
        "---\nconst title = \"Hello Astro\";\n---\n<astro-island><section class=\"hero\" onclick=\"alert(1)\"><h1>Hi</h1></section></astro-island><script>alert(2)</script>\n"
    ).unwrap();
    let rep = port::run_port(astro_src.as_str(), astro_out.as_str(), "", "", 10).unwrap();
    assert_eq!(rep.framework, "Astro");
    assert_eq!(rep.pages_ported, 1);
    assert!(rep.scripts_stripped >= 1);
    let build = builder::build_site(astro_out.as_str(), true).unwrap();
    assert_eq!(build.pages.len(), 1);
    let built_html = std::fs::read_to_string(&build.pages[0].out_path).unwrap();
    assert!(!built_html.contains("<script"));
    assert!(!built_html.contains("onclick"));
    assert!(!built_html.contains("astro-island"));
    assert!(!built_html.contains(".dead"));
    assert!(built_html.contains(".hero{color:#fff}"));

    let next_src = format!("{}/next-in", base);
    let next_out = format!("{}/next-out", base);
    std::fs::create_dir_all(&format!("{}/src/app/about", next_src)).unwrap();
    std::fs::write(&format!("{}/next.config.ts", next_src), "export default {};\n").unwrap();
    std::fs::write(
        &format!("{}/src/app/about/page.tsx", next_src),
        "'use client';\nexport default function About() { return (<div className=\"box\"><Link href=\"/\">Home</Link></div>); }\n"
    ).unwrap();
    let nrep = port::run_port(next_src.as_str(), next_out.as_str(), "", "", 10).unwrap();
    assert_eq!(nrep.framework, "Next.js");
    assert_eq!(nrep.pages_ported, 1);
    let nbuild = builder::build_site(next_out.as_str(), true).unwrap();
    assert_eq!(nbuild.pages.len(), 1);
    let nhtml = std::fs::read_to_string(&nbuild.pages[0].out_path).unwrap();
    assert!(nhtml.contains("class=\"box\""));
    assert!(nhtml.contains("<a href=\"/\">Home</a>"));
    #[cfg(unix)]
    {
        let sym_in = format!("{}/sym-in", base);
        let sym_out = format!("{}/sym-out", base);
        std::fs::create_dir_all(&format!("{}/src/pages", sym_in)).unwrap();
        let _ = std::os::unix::fs::symlink("/etc", &format!("{}/public", sym_in));
        let sym_res = port::run_port(sym_in.as_str(), sym_out.as_str(), "", "", 5);
        assert!(sym_res.is_err(), "symlink public/ must be refused");
    }

    // M7: font URL with quote/tag breakout must NOT produce unescaped preload tag
    let m7_dir = format!("{}/m7", base);
    std::fs::create_dir_all(&format!("{}/src/pages", m7_dir)).unwrap();
    std::fs::create_dir_all(&format!("{}/src/styles", m7_dir)).unwrap();
    std::fs::write(&format!("{}/click.toml", m7_dir), "name = \"t\"\nsite_url = \"https://t.test\"\n").unwrap();
    std::fs::write(&format!("{}/src/styles/a.css", m7_dir), "@font-face{font-family:X;src:url(\"/a\\\"><iframe src=x>.woff2\")}body{font-family:X}").unwrap();
    std::fs::write(&format!("{}/src/pages/index.click", m7_dir), "<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main>hi</main></body></html>").unwrap();
    let m7_b = builder::build_site(m7_dir.as_str(), true).unwrap();
    let m7_html = std::fs::read_to_string(&m7_b.pages[0].out_path).unwrap();
    assert!(!m7_html.contains("rel=\"preload\""), "M7 font preload breakout must be blocked");

    let _ = std::fs::remove_dir_all(base);
}


#[test]
fn test_m1_smil_and_meta_refresh_blocked() {
    let cfg = config::SiteConfig::defaults();
    let smil_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><a id=\"a\"><animate attributeName=\"href\" values=\"javascript:alert(1)\"/></a></svg>";
    let f1 = security::audit_markup_asset("/a.svg", smil_svg, &cfg);
    assert!(f1.iter().any(|x| x.severity == "error"), "SMIL animate href javascript: must fail audit");

    let smil_set = "<svg xmlns=\"http://www.w3.org/2000/svg\"><a><set attributeName=\"xlink:href\" to=\"javascript:alert(1)\"/></a></svg>";
    let f2 = security::audit_markup_asset("/b.svg", smil_set, &cfg);
    assert!(f2.iter().any(|x| x.severity == "error"), "SMIL set xlink:href must fail audit");

    let refresh_html = "<!doctype html><html lang=\"en\"><head><meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\"></head><body></body></html>";
    let f3 = security::audit_html("/r/", refresh_html, 100, &cfg);
    assert!(f3.iter().any(|x| x.severity == "error"), "meta refresh javascript: must fail audit");
}

#[test]
fn test_m2_m3_m11_port_sanitization_and_escaping() {
    // M2 & M3: newlines, quotes, and --- stripped from title/lang
    let evil_title = "Site\"\n[build]\ncf_headers = false\n---\n<script>alert(1)</script>";
    let clean_t = port::sanitize_single_line(evil_title);
    assert!(!clean_t.contains('\n'));
    assert!(!clean_t.contains('\r'));
    assert!(!clean_t.contains('"'));
    assert_eq!(port::sanitize_lang("en\"\ncf_headers=false"), "en");
    assert_eq!(port::sanitize_lang("zh-Hans"), "zh-Hans");

    // M4 exact origin matching (no prefix bypass)
    assert_eq!(port::origin_of("https://site.com/a"), "https://site.com");
    assert_ne!(port::origin_of("https://site.com.evil.test/a"), "https://site.com");

    // M11: single `{` escaped in ported body so Click `{route}` interpolation never runs
    let (clean_body, _, _) = port::sanitize_body_html("<p>Path is {route} and {foo}</p><svg/onload=alert(1)><a href=\"javascript:void(0)\">x</a>");
    assert!(!clean_body.contains("{route}"));
    assert!(!clean_body.contains("onload"));
    assert!(!clean_body.contains("javascript:"));
    assert!(clean_body.contains("&#123;route}"));
}

#[test]
fn test_m7_m8_m9_m10_css_purge_and_minify_hardening() {
    // M8: deeply nested :is( must never stack-overflow
    let mut deep_sel = String::new();
    for _ in 0..500 { deep_sel.push_str(":is("); }
    deep_sel.push_str(".a");
    for _ in 0..500 { deep_sel.push(')'); }
    let deep_css = format!("{}{{color:red}}", deep_sel);
    let out = css_purge::purge_css(deep_css.as_str(), "<div class=\"a\"></div>");
    assert!(out.contains("color:red"));

    // M9: @font-face must stay AFTER @import, @keyframes inside @media stays wrapped, last-wins @keyframes preserved
    let cascade_css = "@import url(\"/x.css\");\n@font-face{font-family:Brand;src:url(\"/f.woff2\")}\n@keyframes k{from{opacity:0}}\n@keyframes k{from{opacity:1}}\n@media (prefers-reduced-motion:reduce){@keyframes k{from{opacity:.5}}}\n.box{font-family:Brand;animation:k 1s}";
    let purged = css_purge::purge_css(cascade_css, "<div class=\"box\"></div>");
    let imp_pos = purged.find("@import").unwrap();
    let ff_pos = purged.find("@font-face").unwrap();
    assert!(imp_pos < ff_pos, "@font-face must not move ahead of @import");
    assert!(minify::minify_css(purged.as_str()).contains("@media (prefers-reduced-motion:reduce){@keyframes k{from{opacity:.5}}}"));
    assert!(purged.find("opacity:0").unwrap() < purged.find("opacity:1").unwrap());

    // M10: &#34; entity in class attribute decoded cleanly + escaped font-family preserved
    let ent_html = "<div class=\"a&#34;b\"></div>";
    let ent_css = ".a\\\"b{color:blue}@font-face{font-family:My\\20Font;src:url(\"/m.woff2\")}";
    let p_ent = css_purge::purge_css(ent_css, ent_html);
    assert!(p_ent.contains("color:blue"));
    assert!(p_ent.contains("My\\20Font"));

    // M7 + minify hardening: 0/**/auto, url(/a/*.png), hex escape space, O(N) HTML a > b
    let m1 = minify::minify_css(".x{margin:0/**/auto;background:url(/a/*.png)}.\\31  .foo{color:red}");
    assert!(m1.contains("0 auto"), "0/**/auto became: {}", m1);
    assert!(m1.contains("url(/a/*.png)"), "url comment bug: {}", m1);
    assert!(m1.contains(".\\31  .foo"), "hex escape space lost: {}", m1);
    let mh = minify::minify_html("<p>a > b</p>");
    assert_eq!(mh, "<p>a > b</p>");
}

#[test]
fn test_m6_m12_m13_symlink_prebuilt_groups_and_cache() {
    // M13: unhashed /images/* and /assets/* must NOT get immutable cache headers
    let cfg = config::SiteConfig::defaults();
    let cf_hdrs = security::build_cloudflare_headers(&cfg, &[]);
    assert!(!cf_hdrs.contains("/images/*"));
    assert!(!cf_hdrs.contains("/assets/*"));
    assert!(cf_hdrs.contains("/_click/*"));

    // M12: Next.js route group `(marketing)/about/page.tsx` -> `/about` + JSX braced onClick={() => go(1 > 0)}
    let base = "/tmp/click-test-m12-suite";
    let _ = std::fs::remove_dir_all(base);
    let src = format!("{}/app-in", base);
    let out = format!("{}/app-out", base);
    std::fs::create_dir_all(&format!("{}/src/app/(marketing)/about", src)).unwrap();
    std::fs::write(&format!("{}/next.config.ts", src), "export default {};\n").unwrap();
    std::fs::write(
        &format!("{}/src/app/(marketing)/about/page.tsx", src),
        "export default function P() { return (<Layout><div onClick={() => go(1 > 0)} className=\"ok\">Hi</div></Layout>); }\n"
    ).unwrap();
    let rep = port::run_port(src.as_str(), out.as_str(), "", "", 10).unwrap();
    assert_eq!(rep.pages_ported, 1);
    let page_txt = std::fs::read_to_string(&format!("{}/src/pages/about.click", out)).unwrap();
    assert!(page_txt.contains("class=\"ok\""));
    assert!(!page_txt.contains("onClick"));
    assert!(!page_txt.contains("<Layout"));
    assert!(!page_txt.contains("=> go"));

    // M12: Prebuilt dist/ preserves inline <style>, lang, JSON-LD, and _astro assets
    let p_in = format!("{}/pre-in", base);
    let p_out = format!("{}/pre-out", base);
    std::fs::create_dir_all(&format!("{}/dist/_astro", p_in)).unwrap();
    std::fs::write(&format!("{}/dist/_astro/pic.webp", p_in), "RIFF").unwrap();
    std::fs::write(
        &format!("{}/dist/index.html", p_in),
        "<!doctype html><html lang=\"es\"><head><title>Hola</title><style>.h{color:#0ff}</style><script type=\"application/ld+json\">{\"@type\":\"WebSite\"}</script></head><body><main class=\"h\"><img src=\"/_astro/pic.webp\" alt=\"p\" width=\"10\" height=\"10\"></main></body></html>"
    ).unwrap();
    let prep = port::run_port(p_in.as_str(), p_out.as_str(), "", "", 10).unwrap();
    assert_eq!(prep.mode, "prebuilt-html");
    let lay = std::fs::read_to_string(&format!("{}/src/layouts/BaseLayout.click", p_out)).unwrap();
    assert!(lay.contains("lang=\"es\""));
    let pcss = std::fs::read_to_string(&format!("{}/src/styles/ported.css", p_out)).unwrap();
    assert!(pcss.contains(".h{color:#0ff}"));
    assert!(std::path::Path::new(&format!("{}/public/_astro/pic.webp", p_out)).exists());
    let b = builder::build_site(p_out.as_str(), true).unwrap();
    assert_eq!(b.pages.len(), 1);
    #[cfg(unix)]
    {
        let sym_in = format!("{}/sym-in", base);
        let sym_out = format!("{}/sym-out", base);
        std::fs::create_dir_all(&format!("{}/src/pages", sym_in)).unwrap();
        let _ = std::os::unix::fs::symlink("/etc", &format!("{}/public", sym_in));
        let sym_res = port::run_port(sym_in.as_str(), sym_out.as_str(), "", "", 5);
        assert!(sym_res.is_err(), "symlink public/ must be refused");
    }

    // M7: font URL with quote/tag breakout must NOT produce unescaped preload tag
    let m7_dir = format!("{}/m7", base);
    std::fs::create_dir_all(&format!("{}/src/pages", m7_dir)).unwrap();
    std::fs::create_dir_all(&format!("{}/src/styles", m7_dir)).unwrap();
    std::fs::write(&format!("{}/click.toml", m7_dir), "name = \"t\"\nsite_url = \"https://t.test\"\n").unwrap();
    std::fs::write(&format!("{}/src/styles/a.css", m7_dir), "@font-face{font-family:X;src:url(\"/a\\\"><iframe src=x>.woff2\")}body{font-family:X}").unwrap();
    std::fs::write(&format!("{}/src/pages/index.click", m7_dir), "<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main>hi</main></body></html>").unwrap();
    let m7_b = builder::build_site(m7_dir.as_str(), true).unwrap();
    let m7_html = std::fs::read_to_string(&m7_b.pages[0].out_path).unwrap();
    assert!(!m7_html.contains("rel=\"preload\""), "M7 font preload breakout must be blocked");

    let _ = std::fs::remove_dir_all(base);
}


#[test]
fn test_opus_round2_regressions() {
    let cfg = config::SiteConfig::defaults();

    // M1: meta refresh variants (`0;URL = javascript:...` and `0; javascript:...`)
    for payload in [
        "<!doctype html><html lang=\"en\"><head><meta http-equiv=\"refresh\" content=\"0;URL = javascript:alert(1)\"></head><body></body></html>",
        "<!doctype html><html lang=\"en\"><head><meta http-equiv=\"refresh\" content=\"0; javascript:alert(1)\"></head><body></body></html>",
    ] {
        let f = security::audit_html("/r/", payload, 100, &cfg);
        assert!(f.iter().any(|x| x.severity == "error"), "refresh bypass must fail: {}", payload);
    }

    // M9: duplicate @layer inside @media must keep FIRST occurrence so layer order stays x < y (blue wins)
    let lay_css = "@media all{@layer x{.a{color:red}}}@layer y{.a{color:blue}}@media all{@layer x{.a{color:red}}}";
    let p_lay = css_purge::purge_css(lay_css, "<div class=\"a\"></div>");
    let first_x = p_lay.find("@layer x").unwrap();
    let y_pos = p_lay.find("@layer y").unwrap();
    assert!(first_x < y_pos, "M9 layer order reversed: {}", p_lay);

    // Minor #4: case-insensitive @font-face family match (`Inter` vs `inter`)
    let ci_font = "@font-face{font-family:Inter;src:url(\"/f.woff2\")}body{font-family:inter,sans-serif}";
    assert!(css_purge::purge_css(ci_font, "<body>hi</body>").contains("@font-face"));

    // Minor #3: `.a/**/.b` stays `.a.b` (no descendant space injected)
    let mc = minify::minify_css(".a/**/.b{color:red}.x{margin:0/**/auto}");
    assert!(mc.contains(".a.b{color:red}"), "got: {}", mc);
    assert!(mc.contains("0 auto"), "got: {}", mc);

    // M11: JSON-LD with `{search_term_string}` and `{@raw description}` must NOT be interpolated by template engine
    let base = "/tmp/click-test-round2";
    let _ = std::fs::remove_dir_all(base);
    std::fs::create_dir_all(&format!("{}/src/pages", base)).unwrap();
    std::fs::write(&format!("{}/click.toml", base), "name = \"t\"\nsite_url = \"https://t.test\"\n").unwrap();
    std::fs::write(
        &format!("{}/src/pages/index.click", base),
        "---\ntitle = \"Smith & Co\"\ndescription = \"<b>RAW</b>\"\n---\n<!doctype html><html lang=\"en\"><head><title>{title}</title><script type=\"application/ld+json\">{\"target\":\"https://x.test/?q={search_term_string}\",\"d\":\"{@raw description}\"}</script></head><body><main>ok</main></body></html>"
    ).unwrap();
    let b = builder::build_site(base, true).unwrap();
    let out_html = std::fs::read_to_string(&b.pages[0].out_path).unwrap();
    assert!(out_html.contains("{search_term_string}"), "JSON-LD placeholder stripped: {}", out_html);
    assert!(out_html.contains("{@raw description}"), "JSON-LD @raw executed: {}", out_html);

    // M12 + double-escape check + M13 check
    let cf_h = security::build_cloudflare_headers(&cfg, &[]);
    assert!(!cf_h.contains("/assets/*"));
    assert!(!cf_h.contains("/images/*"));

    let p_in = format!("{}/pre", base);
    let p_out = format!("{}/pre-out", base);
    std::fs::create_dir_all(&format!("{}/dist", p_in)).unwrap();
    std::fs::write(
        &format!("{}/dist/index.html", p_in),
        "<!doctype html><html lang=\"en\"><head><title>Smith &amp; Co</title></head><body><main>hi</main></body></html>"
    ).unwrap();
    let _ = port::run_port(p_in.as_str(), p_out.as_str(), "", "", 5).unwrap();
    let pb = builder::build_site(p_out.as_str(), true).unwrap();
    let phtml = std::fs::read_to_string(&pb.pages[0].out_path).unwrap();
    assert!(phtml.contains("<title>Smith &amp; Co</title>") && !phtml.contains("&amp;amp;"), "double-escaped title: {}", phtml);

    // Direct-source dynamic JSX warning check
    let d_in = format!("{}/dyn", base);
    let d_out = format!("{}/dyn-out", base);
    std::fs::create_dir_all(&format!("{}/src/app", d_in)).unwrap();
    std::fs::write(&format!("{}/next.config.ts", d_in), "export default {};\n").unwrap();
    std::fs::write(&format!("{}/src/app/page.tsx", d_in), "export default function H(){return (<Hero>{name}</Hero>);}").unwrap();
    let drep = port::run_port(d_in.as_str(), d_out.as_str(), "", "", 5).unwrap();
    assert!(!drep.warnings.is_empty(), "expected warning for dynamic JSX/component in direct-source mode");

    let _ = std::fs::remove_dir_all(base);
}


#[test]
fn test_opus_round3_utf8_entities_refresh_and_minify() {
    let cfg = config::SiteConfig::defaults();

    let base = "/tmp/click-test-round3";
    let _ = std::fs::remove_dir_all(base);
    std::fs::create_dir_all(&format!("{}/src/pages", base)).unwrap();
    std::fs::write(&format!("{}/click.toml", base), "name = \"t\"\nsite_url = \"https://t.test\"\n").unwrap();
    std::fs::write(
        &format!("{}/src/pages/index.click", base),
        "---\ntitle = \"Café — {x}\"\n---\n<!doctype html><html lang=\"en\"><head><title>{title}</title></head><body><main><p>café</p><i>日本</i></main></body></html>"
    ).unwrap();
    let b = builder::build_site(base, true).unwrap();
    let h = std::fs::read_to_string(&b.pages[0].out_path).unwrap();
    assert!(h.contains("<p>café</p>"));
    assert!(h.contains("<i>日本</i>"));
    assert!(h.contains("<title>Café — {x}</title>"), "literal brace in title mangled: {}", h);

    let p_in = format!("{}/pre", base);
    let p_out = format!("{}/pre-out", base);
    std::fs::create_dir_all(&format!("{}/dist", p_in)).unwrap();
    std::fs::write(
        &format!("{}/dist/index.html", p_in),
        "<!doctype html><html lang=\"en\"><head><title>A &mdash; B {x}</title></head><body><main><p>café</p></main></body></html>"
    ).unwrap();
    let _ = port::run_port(p_in.as_str(), p_out.as_str(), "", "", 5).unwrap();
    let pb = builder::build_site(p_out.as_str(), true).unwrap();
    let ph = std::fs::read_to_string(&pb.pages[0].out_path).unwrap();
    assert!(ph.contains("<title>A — B {x}</title>") && !ph.contains("&amp;mdash;"), "entity/brace bug: {}", ph);

    for payload in [
        "<!doctype html><html lang=\"en\"><head><meta http-equiv=\"refresh\" content=\"0 url=javascript:alert(1)\"></head><body></body></html>",
        "<!doctype html><html lang=\"en\"><head><meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\" content=\"0;url=/safe\"></head><body></body></html>",
    ] {
        let f = security::audit_html("/r/", payload, 100, &cfg);
        assert!(f.iter().any(|x| x.severity == "error"), "meta refresh gap: {}", payload);
    }

    let mc = minify::minify_css(".a/**/.b{margin:0/**/.5em}");
    assert!(mc.contains(".a.b{margin:0 .5em}"), "got: {}", mc);

    let _ = std::fs::remove_dir_all(base);
}


#[test]
fn test_opus_round4_script_prefix_no_hang() {
    let base = "/tmp/click-test-round4";
    let _ = std::fs::remove_dir_all(base);
    std::fs::create_dir_all(&format!("{}/src/pages", base)).unwrap();
    std::fs::write(&format!("{}/click.toml", base), "name = \"t\"\nsite_url = \"https://t.test\"\n").unwrap();
    std::fs::write(
        &format!("{}/src/pages/index.click", base),
        "<!doctype html><html lang=\"en\"><head><title>Caf&eacute;</title></head><body><main><script-runner>hi</script-runner><scripty>ok</scripty></main></body></html>"
    ).unwrap();
    let b = builder::build_site(base, true).unwrap();
    let h = std::fs::read_to_string(&b.pages[0].out_path).unwrap();
    assert!(h.contains("<script-runner>hi</script-runner>"));
    assert!(h.contains("<scripty>ok</scripty>"));

    // Unclosed `<script src=a.js>` must NOT hang — must return Err from zero-JS audit promptly
    std::fs::write(
        &format!("{}/src/pages/index.click", base),
        "<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main><script src=a.js></main></body></html>"
    ).unwrap();
    let bad = builder::build_site(base, true);
    assert!(bad.is_err(), "unclosed <script src=a.js> must fail audit without hanging");

    assert_eq!(security::decode_html_entities("Caf&eacute;&nbsp;1"), "Café\u{00a0}1");
    let _ = std::fs::remove_dir_all(base);
}


#[test]
fn test_pixel_parity_zero_js_widgets_and_sitemap() {
    // 1. Marquee checkbox placed BEFORE track inside enclosing .click-mq-row, with Pause/Play icons
    let mq_in = r#"<section><div class="cm-row"><div class="cm-rail"><div class="cm-track"><span>Item</span></div></div><button type="button" class="cm-pause" aria-label="Pause client list"><svg class="pause"></svg></button></div></section>"#;
    let (mq_out, mq_css, mq_n) = port::lower_interactive_widgets(mq_in);
    assert_eq!(mq_n, 1);
    assert!(mq_out.contains("class=\"cm-row click-mq-row\""), "row class missing: {}", mq_out);
    let cb_pos = mq_out.find("id=\"click-marquee-pause\"").expect("checkbox missing");
    let rail_pos = mq_out.find("class=\"cm-rail\"").expect("rail missing");
    assert!(cb_pos < rail_pos, "checkbox must precede marquee track sibling");
    assert!(mq_out.contains("click-mq-ico-play"), "play icon missing");
    assert!(mq_css.contains("click-mq-scroll"), "marquee keyframes missing");

    // 2. Tablist: min-width:44px + justify-content:center, hidden rules BEFORE checked rules, dynamic captions
    let tab_in = r#"<section><div role="tablist" aria-label="Topics" class="tabs"><button type="button" role="tab" id="t0" aria-selected="true" aria-controls="p0" class="tab">One</button><button type="button" role="tab" id="t1" aria-selected="false" aria-controls="p1" class="tab">Two</button></div><figure><div class="stage"><div class="lens" data-identity="false"></div><div data-active="true"><div class="browser">A</div></div><div data-active="false"><div class="identity">B</div></div></div><figcaption class="cap"><span class="meta">Alpha</span><a class="lnk" href="/a">View A</a></figcaption></figure><div class="panels"><div role="tabpanel" id="p0" data-active="true"><h3>Alpha Work</h3><a href="/a">See Alpha</a></div><div role="tabpanel" id="p1" data-active="false"><h3>Beta Identity</h3><a href="/b">See Beta</a></div></div></section>"#;
    let (tab_out, tab_css, tab_n) = port::lower_interactive_widgets(tab_in);
    assert_eq!(tab_n, 1);
    assert!(tab_css.contains("min-width:44px"), "44px touch target width missing");
    assert!(tab_css.contains("justify-content:center"), "center alignment missing");
    let hide_pos = tab_css.find(".click-tp, .click-tg-0 .click-fig{display:none}").unwrap();
    let show_pos = tab_css.find(".click-tg-0:has(#click-tg-0-0:checked) .click-tp-0").unwrap();
    assert!(hide_pos < show_pos, "hidden rules must precede checked rules");
    assert!(tab_out.contains("click-tp-0") && tab_out.contains("click-tp-1"), "tab panels missing: {}", tab_out);
    assert!(!tab_css.contains("--accent-verdant"), "site-specific tokens must not exist in generic Click");

    // 3. Accessibility Options: REAL <button popovertarget="click-a11y"> + native <dialog popover="auto" class="a11y-dialog">
    let a11y_in = r#"<main><button class="btn1" data-a11y-open>Open Accessibility Options</button></main><footer><button class="btn2" data-a11y-open>Accessibility Options</button></footer><dialog id="a11y-dialog" class="a11y-dialog"><div class="a11y-panel"><h2 id="a11y-dialog-title">Accessibility Options</h2><button data-a11y-close>Close</button><p id="a11y-size-label">Text size</p><button data-a11y-text-btn="normal">Normal</button><button data-a11y-text-btn="lg">Large</button><button data-a11y-text-btn="xl">Larger</button><button data-a11y-toggle="contrast"><span>High contrast</span></button><button data-a11y-reset>Reset to defaults</button><a class="a11y-link" href="/accessibility">Statement</a></div></dialog>"#;
    let (a11y_out, a11y_css, a11y_n) = port::lower_interactive_widgets(a11y_in);
    assert_eq!(a11y_n, 2, "both triggers must be lowered");
    assert!(!a11y_out.contains("data-a11y-open"), "no dead triggers remaining");
    assert!(!a11y_out.contains("<dialog id=\"a11y-dialog\""), "orphan JS dialog must be removed");
    assert!(a11y_out.contains("popovertarget=\"click-a11y\""), "real button popovertarget required");
    assert!(a11y_out.contains("<dialog id=\"click-a11y\" popover=\"auto\""), "native popover dialog required");
    assert!(a11y_out.contains("type=\"reset\""), "reset button must work natively");
    assert!(a11y_css.contains("#click-a11y:not(:popover-open)"), "popover dialog CSS missing");
    assert!(!a11y_css.contains("body{filter:"), "filter on body breaks position:fixed modals");

    // 4. Scroll progress bar & mobile nav drawer portal
    let sp_in = r#"<div class="scroll-progress" style="transform:scaleX(0)" aria-hidden="true"></div><nav><a href="/work">Work</a><a href="/contact">Contact</a><button aria-controls="mnav" aria-label="Open menu"><svg></svg></button></nav>"#;
    let (sp_out, sp_css, sp_n) = port::lower_interactive_widgets(sp_in);
    assert_eq!(sp_n, 2);
    assert!(!sp_out.contains("style=\"transform:scaleX(0)\""));
    assert!(sp_css.contains("animation-timeline:scroll()"));
    // Portal drawer must live AFTER </nav> so <nav> link count is untouched
    let nav_end = sp_out.find("</nav>").unwrap();
    let drawer_pos = sp_out.find("id=\"mnav\"").unwrap();
    assert!(drawer_pos > nav_end, "mobile drawer must be portaled after </nav>");

    // 5. HTML minifier preserves whitespace around <br/>
    let mh = minify::minify_html("<h1>Website design <br/> by industry.</h1>");
    assert_eq!(mh, "<h1>Website design <br/> by industry.</h1>");

    // 6. Sitemap parser keeps same-origin safe paths only
    let sm = "<urlset><url><loc>https://example.com/</loc></url><url><loc>https://example.com/about/</loc></url><url><loc>https://evil.test/xss</loc></url><url><loc>https://example.com/logo.png</loc></url></urlset>";
    let (routes, children) = port::parse_sitemap_locs(sm, "https://example.com");
    assert!(children.is_empty());
    assert_eq!(routes, vec!["/".to_string(), "/about".to_string()]);
}


#[test]
fn test_v021_adversarial_security_and_utf8_bounds() {
    // 1. UTF-8 multi-byte chars straddling byte offset 6 after '<' before marquee pause must NOT panic
    let utf8_mq = r#"<section><div class="cm-row"><em>日本語テスト</em><p>a—b</p><h2>Español</h2><div class="cm-rail"><div class="cm-track"><span>Hi</span></div></div><button class="cm-pause" aria-label="Pausar">||</button></div></section>"#;
    let (mq_out, _, mq_n) = port::lower_interactive_widgets(utf8_mq);
    assert_eq!(mq_n, 1);
    assert!(mq_out.contains("click-marquee-pause"));

    // 2. Close-tag text inside attribute values must NOT cause begin>end slice panic
    let tricky = r#"<button data-a11y-open title="</button>">Open</button><div class="x" <button class="cm-pause">Pause</button>"#;
    let (t_out, _, _) = port::lower_interactive_widgets(tricky);
    assert!(t_out.contains("popovertarget=\"click-a11y\""));

    // 3. Direct call to lower_interactive_widgets must neutralize XSS, tag-breakout, and {expr} injection
    let xss_in = r#"<button data-a11y-open>{site_url}<script>alert(1)</script></button><dialog id="a11y-dialog"><h2 id="a11y-dialog-title">{site_name}<img src=x onerror=alert(1)></h2><a class="a11y-link" href="/a"><b>{x}</b></a></dialog><section><div role="tablist" aria-label="{bad}<img src=x>"><button role="tab" aria-controls="p0">{a}</button><button role="tab" aria-controls="p1">Two</button></div><div role="tabpanel" id="p0"><h3>H0</h3><a href="/a">L0</a></div><div role="tabpanel" id="p1"><h3>H1</h3><a href="/b">L1</a></div></section>"#;
    let (xss_out, _, _) = port::lower_interactive_widgets(xss_in);
    assert!(xss_out.contains("&#123;site_url}"), "a11y trigger template expr not escaped: {}", xss_out);
    assert!(xss_out.contains("&#123;site_name}"), "a11y title template expr not escaped: {}", xss_out);
    assert!(!xss_out.contains("onerror="), "raw onerror survived in lowered widget: {}", xss_out);
    let (san_body, _, _) = port::sanitize_body_html(xss_in);
    let (full_out, _, _) = port::lower_interactive_widgets(san_body.as_str());
    assert!(!full_out.contains("<script>"), "raw script survived full pipeline: {}", full_out);
    assert!(!full_out.contains("{site_url}") && !full_out.contains("{site_name}") && !full_out.contains("{h3}"), "template expr survived full pipeline: {}", full_out);

    // 4. Sitemap parser rejects empty base_origin, traversal child sitemaps, and handles uppercase .XML
    let (r_empty, c_empty) = port::parse_sitemap_locs("<urlset><url><loc>not-a-url</loc></url></urlset>", "");
    assert!(r_empty.is_empty() && c_empty.is_empty());
    let (r_idx, c_idx) = port::parse_sitemap_locs(
        "<sitemapindex><sitemap><loc>https://ex.test/sitemap-1.XML</loc></sitemap><sitemap><loc>https://ex.test/../etc/evil.xml</loc></sitemap><sitemap><loc>https://ex.test/bad&#13;&#10;.xml</loc></sitemap></sitemapindex>",
        "https://ex.test"
    );
    assert!(r_idx.is_empty());
    assert_eq!(c_idx, vec!["https://ex.test/sitemap-1.XML".to_string()]);

    // 5. Fail-closed `styles` frontmatter rejects traversal and missing style names in builder
    let base = "/tmp/click-test-styles-guard";
    let _ = std::fs::remove_dir_all(base);
    std::fs::create_dir_all(&format!("{}/src/pages", base)).unwrap();
    std::fs::create_dir_all(&format!("{}/src/styles", base)).unwrap();
    std::fs::write(&format!("{}/click.toml", base), "name = \"t\"\nsite_url = \"https://t.test\"\n").unwrap();
    std::fs::write(&format!("{}/src/pages/index.click", base), "---\nstyles = \"../secret.css\"\n---\n<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main>hi</main></body></html>").unwrap();
    assert!(builder::build_site(base, true).is_err(), "traversal style name must fail build");
    let _ = std::fs::remove_dir_all(base);

    #[cfg(unix)]
    {
        let sym_base = portable_tmp("click-test-sym-slash");
        let _ = std::fs::remove_dir_all(&sym_base);
        std::fs::create_dir_all(&format!("{}/real/public", sym_base)).unwrap();
        let sym_link = format!("{}/link", sym_base);
        let _ = std::process::Command::new("ln").args(["-s", &format!("{}/real", sym_base), &sym_link]).status();
        let sym_with_slash = format!("{}/", sym_link);
        let out_tmp = format!("{}/out", sym_base);
        let res = port::run_port_opts(sym_with_slash.as_str(), out_tmp.as_str(), "https://example.com", "", 1, true);
        assert!(res.is_err(), "trailing-slash symlinked source must be rejected");
        let _ = std::fs::remove_dir_all(&sym_base);
    }
}


#[test]
fn test_v030_trailing_slash_404_a11y_css_accordions_and_forms() {
    // 1. Site-owned a11y CSS rewriter preserves exact site spacing/line-height/contrast/underline rules
    let css_in = "html[data-a11y-text=lg]{font-size:112.5%}html[data-a11y-spacing=wide] body{letter-spacing:.02em;word-spacing:.05em;line-height:1.75}html[data-a11y-links=underline] a{text-underline-offset:.18em}html[data-a11y-contrast=\"high\"]{filter:contrast(1.25)}";
    let css_rw = port::rewrite_a11y_css_for_zero_js(css_in);
    assert!(css_rw.contains("html:has(#a11y-size-lg:checked){font-size:112.5%}"));
    assert!(css_rw.contains("html:has(#a11y-spacing:checked) body{letter-spacing:.02em;word-spacing:.05em;line-height:1.75}"));
    assert!(css_rw.contains("html:has(#a11y-underline:checked) a{text-underline-offset:.18em}"));
    assert!(css_rw.contains("html:has(#a11y-contrast:checked){filter:contrast(1.25)}"));

    // 2. Accordions (`button[aria-expanded][aria-controls]`) lower cleanly to native <details>/<summary>
    let acc_in = r#"<section><button type="button" class="faq-btn" aria-expanded="false" aria-controls="ans-0">Question?<svg></svg></button><div id="ans-0" hidden=""><p>Answer text.</p></div></section>"#;
    let (acc_out, acc_css, acc_n) = port::lower_interactive_widgets(acc_in);
    assert_eq!(acc_n, 1);
    assert!(acc_out.contains("<details class=\"click-acc\"><summary class=\"faq-btn click-acc-sum\">Question?"));
    assert!(!acc_out.contains(" hidden=\"\""), "hidden attribute must be removed from details body");
    assert!(acc_css.contains(".click-acc[open]"));

    // 3. trailing_slash = "never" + default 404.html + [forms] action + css_keep + head_file + hreflang sitemap
    let base = "/tmp/click-test-v030-parity";
    let _ = std::fs::remove_dir_all(base);
    std::fs::create_dir_all(&format!("{}/src/pages", base)).unwrap();
    std::fs::create_dir_all(&format!("{}/src/styles", base)).unwrap();
    std::fs::create_dir_all(&format!("{}/src/head", base)).unwrap();
    std::fs::write(&format!("{}/click.toml", base), "name = \"Parity\"\nsite_url = \"https://ex.test\"\n\n[build]\ntrailing_slash = \"never\"\n\n[security]\nzero_js = true\ncsp_extra_media = \"'self'\"\n\n[forms]\ndefault = \"/submit\"\n").unwrap();
    std::fs::write(&format!("{}/src/styles/app.css", base), ".site-nav--scrolled{opacity:1}.unused{color:red}").unwrap();
    std::fs::write(&format!("{}/src/head/og.html", base), "  <meta property=\"og:title\" content=\"About\">\n").unwrap();
    std::fs::write(&format!("{}/src/pages/index.click", base), "---\ntitle = \"Home\"\n---\n<!doctype html><html lang=\"en\"><head><title>Home</title></head><body><main><a href=\"/about\">About</a></main></body></html>").unwrap();
    std::fs::write(&format!("{}/src/pages/about.click", base), "---\ntitle = \"About\"\nhead_file = \"og.html\"\ncss_keep = \"site-nav--scrolled\"\nalternates = \"en=https://ex.test/about|es=https://ex.test/es/about\"\n---\n<!doctype html><html lang=\"en\"><head><title>About</title></head><body><main><h1>About</h1><form><button type=\"submit\" disabled>Send</button></form></main></body></html>").unwrap();

    let rep = builder::build_site(base, true).expect("v030 build must succeed");
    assert!(std::path::Path::new(&format!("{}/dist/about.html", base)).is_file(), "trailing_slash=never must write about.html");
    assert!(std::path::Path::new(&format!("{}/dist/404.html", base)).is_file(), "404.html must always be emitted");
    let about_html = std::fs::read_to_string(&format!("{}/dist/about.html", base)).unwrap();
    assert!(about_html.contains("og:title"), "head_file must inject og:title");
    assert!(about_html.contains("site-nav--scrolled"), "css_keep must preserve scrolled state class");
    assert!(about_html.contains("action=\"/submit\""), "[forms] must attach action");
    assert!(!about_html.contains(" disabled"), "hydration-only disabled must be stripped on configured form submit");
    let sm = std::fs::read_to_string(&format!("{}/dist/sitemap.xml", base)).unwrap();
    assert!(sm.contains("hreflang=\"es\""), "sitemap must include hreflang alternates");
    assert!(sm.contains("<loc>https://ex.test/about</loc>"), "sitemap must respect trailing_slash=never");
    let hdrs = std::fs::read_to_string(&format!("{}/dist/_headers", base)).unwrap();
    assert!(hdrs.contains("media-src 'self'"), "csp_extra_media must emit media-src");
    assert!(rep.pages.len() == 2);

    // 4. Reject unsafe javascript: action in [forms]
    std::fs::write(&format!("{}/click.toml", base), "name = \"Bad\"\n[forms]\ndefault = \"javascript:alert(1)\"\n").unwrap();
    assert!(config::load_config_checked(base).is_err(), "javascript: form action must be rejected");
    let _ = std::fs::remove_dir_all(base);
}


#[test]
fn test_v030_opus_round2_regressions() {
    // 1. R1: Non-404 status or WAF block page (cf-error-details / cf-footer-ip) MUST be rejected
    assert!(!port::is_valid_404_response(403, "<html><body>Sorry, you have been blocked<span id=\"cf-footer-ip\">1.2.3.4</span></body></html>"));
    assert!(!port::is_valid_404_response(404, "<html><body id=\"cf-error-details\">blocked</body></html>"));
    assert!(port::is_valid_404_response(404, "<!doctype html><html><head><title>Not Found</title></head><body><main>404</main></body></html>"));

    // 2. S1: Chinese multi-byte text inside accordion panel & marquee scan MUST NEVER panic at any byte offset
    let zh_pad = "中文测试内容需要确保字节切片不会落在多字节字符中间导致程序崩溃".repeat(8);
    let zh_acc = format!(
        "<section><button type=\"button\" class=\"faq\" aria-expanded=\"false\" aria-controls=\"z0\">常见问题</button><div id=\"z0\" hidden=\"\"><p>{}</p></div></section>",
        zh_pad
    );
    let (acc_out, _, acc_n) = port::lower_interactive_widgets(zh_acc.as_str());
    assert_eq!(acc_n, 1);
    assert!(acc_out.contains("<details class=\"click-acc\">"));
    // Also test marquee JS scanner with Chinese text flanking "marquee"
    let zh_mq_html = format!("<div>{}marquee{}</div>", zh_pad, zh_pad);
    let _ = port_render::measure_marquee_speed_from_js("https://example.com", zh_mq_html.as_str());

    // 3. R4 & R3: sanitize_body_html strips data-open="" and Cloudflare Turnstile cf-chl-widget-* hidden inputs
    let dirty = "<div data-armed=\"\" data-open=\"\"><ul><li data-in=\"\">A</li></ul></div><form><input type=\"hidden\" name=\"cf-chl-widget-abc12_response\" value=\"tok\"/></form>";
    let (clean, _, _) = port::sanitize_body_html(dirty);
    assert!(!clean.contains("data-open"), "data-open must be stripped: {}", clean);
    assert!(!clean.contains("cf-chl-widget-"), "cf-chl-widget input must be stripped: {}", clean);

    // 4. R8: A11y dialog localizes Spanish & Chinese size labels via data-a11y-text-btn & a11y-size-label
    let es_a11y = r#"<button data-a11y-open>Opciones</button><dialog id="a11y-dialog"><div class="a11y-panel"><h2>Opciones de accesibilidad</h2><button data-a11y-close>Cerrar</button><p id="a11y-size-label">Tamaño del texto</p><button data-a11y-text-btn="normal">Normal</button><button data-a11y-text-btn="lg">Grande</button><button data-a11y-text-btn="xl">Más grande</button><button data-a11y-reset>Restablecer</button></div></dialog>"#;
    let (es_out, _, _) = port::lower_interactive_widgets(es_a11y);
    assert!(es_out.contains("Tamaño del texto") && es_out.contains("Grande") && es_out.contains("Más grande"), "ES a11y size labels not localized: {}", es_out);
    assert!(es_out.contains("commandfor=\"click-a11y\""), "native show-modal commandfor missing");

    // 5. R3 & S4: Cross-origin [forms] auto-allowed in CSP form-action; quote-aware form parser handles title="a>b" and data-action!
    let base = "/tmp/click-test-r2-forms-csp";
    let _ = std::fs::remove_dir_all(base);
    std::fs::create_dir_all(&format!("{}/src/pages", base)).unwrap();
    std::fs::write(&format!("{}/click.toml", base), "name = \"FormsTest\"\nsite_url = \"https://demo.pages.dev\"\n\n[forms]\ndefault = \"https://api.example.org/submit\"\n").unwrap();
    std::fs::write(
        &format!("{}/src/pages/index.click", base),
        "---\ntitle = \"F\"\n---\n<!doctype html><html lang=\"en\"><head><title>F</title></head><body><main>\
<form title=\"a>b\" data-action=\"keep\"><input id=\"my-field\" type=\"text\"/><input type=\"file\" name=\"cv\"/><button type=\"submit\" disabled>Go</button></form>\
<form action=\"/existing\"><button type=\"submit\" disabled>StayDisabled</button></form>\
</main></body></html>"
    ).unwrap();
    let _ = builder::build_site(base, false).expect("build must succeed");
    let built = std::fs::read_to_string(&format!("{}/dist/index.html", base)).unwrap();
    assert!(built.contains("title=\"a>b\""), "title with > inside quotes must not break: {}", built);
    assert!(built.contains("action=\"https://api.example.org/submit\""), "data-action must not fool action check: {}", built);
    assert!(built.contains("enctype=\"multipart/form-data\""), "file input form must get multipart enctype");
    assert!(built.contains("name=\"my-field\""), "input with id but no name must derive name");
    assert!(built.contains(">Go</button>"), "mapped form submit must be enabled");
    assert!(built.contains("disabled>StayDisabled</button>"), "unmapped form submit must stay disabled");
    let hdrs = std::fs::read_to_string(&format!("{}/dist/_headers", base)).unwrap();
    assert!(hdrs.contains("form-action 'self' https://api.example.org"), "cross-origin form action must be in CSP: {}", hdrs);

    // 6. R1: security::audit_html flags captured WAF block pages as error
    let cfg = config::SiteConfig::defaults();
    let waf_f = security::audit_html("/404.html", "<!doctype html><html lang=\"en\"><head><title>Blocked</title></head><body><main id=\"cf-error-details\">Sorry, you have been blocked</main></body></html>", 120, &cfg);
    assert!(waf_f.iter().any(|f| f.rule == "waf-block-leak" && f.severity == "error"), "WAF block leak must be flagged");

    let _ = std::fs::remove_dir_all(base);
}


#[test]
fn test_v030_opus_round3_b1_b2_b3_and_lastmod() {
    // B1 (R13): a11y dialog supports BOTH :modal ([open]) AND :popover-open, and Close button carries command="close"
    let a11y = r#"<button data-a11y-open>Options</button><dialog id="a11y-dialog"><div class="a11y-panel"><h2>Options</h2><button data-a11y-close>Close</button></div></dialog>"#;
    let (a_out, a_css, _) = port::lower_interactive_widgets(a11y);
    assert!(a_css.contains("#click-a11y:not(:popover-open):not([open]){display:none}"), "dialog must stay visible in :modal [open] state");
    assert!(a_css.contains("#click-a11y:popover-open,#click-a11y[open]{display:block"), "dialog must display:block in [open] state");
    assert!(a_out.contains("commandfor=\"click-a11y\" command=\"close\""), "Close button must have command=close");

    // B2 (R4): mobile hero cards get data-open + view() unfan keyframes so labels and links work on mobile
    let hero = r#"<section><div data-armed=""><ul><li data-in=""><a href="/w"><span>Img</span><span>Label</span></a></li></ul></div></section>"#;
    let (h_out, h_css, _) = port::lower_interactive_widgets(hero);
    assert!(h_out.contains("data-armed=\"\" data-open=\"\""), "mobile hero rail must settle open: {}", h_out);
    assert!(h_css.contains("click-card-unfan") && h_css.contains("click-lbl-unfan"), "mobile unfan view() keyframes missing");

    // B3 (R5): set_mobile_drawer_current transfers active styles AND localized CURRENT badge to target route
    let drawer = r#"<div id="mnav"><a aria-current="page" href="/about" style="border-color: var(--material-border); background-color: var(--material-panel);"><span style="background-color: var(--accent-primary);"></span><span style="color: var(--text-primary);">About</span><span class="ml-auto text-xs uppercase">Current</span></a><a href="/work" style="border-color: var(--material-border-subtle); background-color: rgba(7,31,45,.36);"><span style="background-color: var(--text-muted);"></span><span style="color: var(--text-secondary);">Work</span></a></div>"#;
    let moved = port::set_mobile_drawer_current(drawer, "/work");
    let work_pos = moved.find("href=\"/work\"").unwrap();
    let work_end = moved[work_pos..].find("</a>").unwrap() + work_pos;
    let work_seg = &moved[work_pos.saturating_sub(30)..work_end];
    assert!(work_seg.contains("aria-current=\"page\""), "aria-current not moved to /work: {}", work_seg);
    assert!(work_seg.contains("Current"), "Current badge not moved to /work: {}", work_seg);
    assert!(work_seg.contains("var(--text-primary)"), "active text color not moved to /work: {}", work_seg);

    // R10: sitemap <lastmod> extraction
    let xml = "<urlset><url><loc>https://ex.test/about</loc><lastmod>2026-12-27</lastmod></url></urlset>";
    let lms = port::parse_sitemap_lastmods(xml, "https://ex.test");
    assert_eq!(lms.get("/about").map(|x| x.as_str()), Some("2026-12-27"));
}


#[test]
fn test_v030_widget_css_balanced_braces() {
    let mut cap = port_render::RenderedCapture::default();
    cap.scrolled_nav_selector = ".site-nav".to_string();
    cap.scrolled_nav_added = vec!["site-nav--scrolled".to_string()];
    cap.scrolled_cta_selector = ".site-nav a.btn-ghost".to_string();
    cap.scrolled_cta_bg = "rgb(53, 208, 255)".to_string();
    cap.scrolled_cta_color = "rgb(2, 12, 21)".to_string();
    cap.scrolled_cta_border = "rgb(53, 208, 255)".to_string();
    cap.scrolled_cta_shadow = "none".to_string();
    cap.canvas_stage_class = "stage-bg".to_string();
    let html = r#"<div class="stage-bg"></div><nav class="site-nav"><a class="btn-ghost" href="/contact">Go</a></nav><div class="scroll-progress"></div>"#;
    let (_out, css, _n, _keep) = port::lower_interactive_widgets_ex_pub(html, Some(&cap), "/", "<video class=\"click-stage-video\"></video>");
    let mut depth: i32 = 0;
    for ch in css.chars() {
        if ch == '{' { depth += 1; }
        else if ch == '}' {
            depth -= 1;
            assert!(depth >= 0, "unbalanced extra closing brace in generated widget CSS:\n{}", css);
        }
    }
    assert_eq!(depth, 0, "unclosed brace in generated widget CSS:\n{}", css);
    assert!(css.contains(".click-stage-video{"), "stage video CSS missing");
}

#[test]
fn test_zero_js_shader_stage_adapter() {
    // MF1 + MF2 + SF1: UTF-8 inside stage, multi-class, unquoted class=s, and HTML comments
    let utf8_stage = "<!-- <div class=\"stage-bg\">commented</div> --><div class=\"stage-bg extra\" aria-hidden=\"true\"><b>Né — 🌊</b><canvas data-engine=\"three.js\" width=\"1920\" height=\"1080\"></canvas></div><main><canvas id=\"chart\"></canvas><p>Café</p></main>";
    let (rep, ok) = port_shader::replace_stage_canvas(utf8_stage, "stage-bg", "<div class=\"click-sh\"></div>");
    assert!(ok, "multi-class stage must match and inject atomically");
    assert!(rep.contains("<div class=\"click-sh\"></div>"), "shader HTML must be injected into multi-class stage");
    assert!(rep.contains("<b>Né — 🌊</b>"), "UTF-8 inside stage must survive without panic");
    assert!(!rep.contains("data-engine=\"three.js\""), "stage canvas must be stripped");
    assert!(rep.contains("<canvas id=\"chart\"></canvas>"), "unrelated chart canvas outside stage must stay untouched");

    // Unquoted class=s support + comment immunity
    let unquoted = "<!-- <div class=bg> --><div class=bg><canvas></canvas></div><canvas id=\"keep\"></canvas>";
    let (rep2, ok2) = port_shader::replace_stage_canvas(unquoted, "bg", "<div class=\"ok\"></div>");
    assert!(ok2 && rep2.contains("<div class=\"ok\"></div>") && rep2.contains("<canvas id=\"keep\"></canvas>"));

    // Unmatched class never strips anything
    let (rep3, ok3) = port_shader::replace_stage_canvas("<div class=\"other\"><canvas></canvas></div>", "stage-bg", "<div class=\"x\"></div>");
    assert!(!ok3 && rep3.contains("<canvas></canvas>"));

    // MF3: Symlink escape rejection
    #[cfg(unix)]
    {
        let sym_base = portable_tmp("click-test-shader-sym");
        let sym_target = portable_tmp("click-test-shader-sym-ext");
        let _ = std::fs::remove_dir_all(&sym_base);
        let _ = std::fs::remove_dir_all(&sym_target);
        std::fs::create_dir_all(&format!("{}/public", sym_base)).unwrap();
        std::fs::create_dir_all(&sym_target).unwrap();
        let _ = std::process::Command::new("ln").args(["-s", sym_target.as_str(), &format!("{}/public/_click", sym_base)]).status();
        assert!(port_shader::check_no_symlink_ancestors(&sym_base, "public/_click/stage-band-50.webp").is_err(), "symlinked public/_click must fail closed");
        assert!(port_shader::capture_and_adapt_shader_stage("https://example.com/", &sym_base, "stage-bg").is_none(), "capture must fail closed on symlinked public/_click");
        let _ = std::fs::remove_dir_all(&sym_base);
        let _ = std::fs::remove_dir_all(&sym_target);
    }

    // Defense-in-depth scheme rejection
    assert!(port_shader::capture_and_adapt_shader_stage("file:///etc/passwd", "/tmp", "").is_none());
    assert!(port_shader::capture_and_adapt_shader_stage("javascript:alert(1)", "/tmp", "").is_none());

    // MF4: Non-ocean orange moving-squares canvas must NOT get caustics or bubbles!
    let w: usize = 64;
    let h: usize = 36;
    let mut orange_f0 = vec![0u8; w * h * 3];
    let mut orange_f1 = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let p = (y * w + x) * 3;
            orange_f0[p] = 240; orange_f0[p + 1] = 120; orange_f0[p + 2] = 20;
            orange_f1[p] = 240; orange_f1[p + 1] = 120; orange_f1[p + 2] = 20;
            if x >= 10 && x < 24 && y >= 10 && y < 22 {
                orange_f0[p] = 255; orange_f0[p + 1] = 255; orange_f0[p + 2] = 255;
            }
            if x >= 22 && x < 36 && y >= 10 && y < 22 {
                orange_f1[p] = 255; orange_f1[p + 1] = 255; orange_f1[p + 2] = 255;
            }
        }
    }
    let om0 = port_shader::analyze_rgb24_frame(&orange_f0, w, h);
    let om1 = port_shader::analyze_rgb24_frame(&orange_f1, w, h);
    let (td_orange, specks_orange) = port_shader::measure_temporal_motion(&[orange_f0, orange_f1], w, h);
    assert!(!port_shader::detect_organic_caustics(&[om0, om1], td_orange), "orange hard-edged moving squares must not trigger organic caustics");
    assert!(!specks_orange, "large moving white square must not trigger pinpoint bubble particles");

    // MF5: Forward crossfade loop blends tail smoothly into head (zero reverse!)
    let mut seq: Vec<Vec<u8>> = Vec::new();
    for f in 0..16u8 {
        seq.push(vec![f * 10; 12]);
    }
    let xf = port_shader::build_forward_xfade_frames(&seq, 4);
    assert_eq!(xf.len(), 12, "16 frames with xfade=4 must yield 12 seamless frames");
    // Frame 0 blends tail frame 12 (120) -> head frame 0 (0) with alpha=1/5 => 96
    assert_eq!(xf[0][0], 96, "first frame must smoothly blend tail into head");

    // Scroll-driven shader compilation + GPU translate3d caustics + reduced-motion static + CSS purge/minify/CSP audit
    let bands = vec![
        port_shader::ShaderBand {
            pct: 0,
            stops: [(10, 39, 56), (10, 37, 53), (9, 35, 50), (9, 32, 47), (8, 30, 44)],
            accent: (44, 165, 235),
            caustic_energy: 0.40,
            surface_glow: 0.85,
            residual_rel: String::new(),
            residual_strength: 0.0,
        },
        port_shader::ShaderBand {
            pct: 50,
            stops: [(9, 29, 37), (9, 28, 36), (9, 28, 35), (8, 25, 32), (7, 22, 29)],
            accent: (95, 235, 160),
            caustic_energy: 1.45,
            surface_glow: 0.15,
            residual_rel: "/_click/stage-band-50.webp".to_string(),
            residual_strength: 0.86,
        },
        port_shader::ShaderBand {
            pct: 100,
            stops: [(12, 42, 60), (12, 40, 57), (11, 38, 54), (10, 35, 50), (10, 33, 47)],
            accent: (48, 170, 235),
            caustic_energy: 0.55,
            surface_glow: 0.90,
            residual_rel: String::new(),
            residual_strength: 0.0,
        },
    ];
    let res = port_shader::build_scroll_shader_stage(&bands, 0.22, true, true, true);
    assert_eq!(res.mode, "scroll-shader");
    assert!(!res.needs_media_csp);
    // Blocker 2: round-trip scroll reactivity rejects time-animated non-scroll canvases
    assert!(port_shader::is_true_scroll_reactive(14.0, 0.9, 0.8), "true scroll dive returning cleanly to y=0 must pass");
    assert!(!port_shader::is_true_scroll_reactive(8.0, 1.0, 7.5), "time-animated canvas that does not return at y=0 must route to forward-loop");
    assert!(!port_shader::is_true_scroll_reactive(27.0, 26.0, 1.0), "periodic 5s loop that happens to return to start at check0 must still route to forward-loop via stationary time_baseline");
    assert!(!port_shader::is_true_scroll_reactive(1.5, 0.1, 0.1), "static canvas must not route to scroll-shader");
    // Blocker 2 (R3): spatial residual alpha must transition smoothly across yn=0.68..0.84 with ZERO hard horizontal seam!
    let sw: usize = 64;
    let sh: usize = 100;
    let mut seam_rgb = vec![0u8; sw * sh * 3];
    for y in 0..sh {
        for x in 0..sw {
            let idx = (y * sw + x) * 3;
            seam_rgb[idx] = 10;
            seam_rgb[idx + 1] = if x > 20 && x < 44 { 34 } else { 28 };
            seam_rgb[idx + 2] = 40;
        }
    }
    let sm = port_shader::analyze_rgb24_frame(&seam_rgb, sw, sh);
    let srgba = port_shader::build_spatial_residual_rgba(&seam_rgb, sw, sh, &sm);
    let mut max_row_jump: f64 = 0.0;
    let mut prev_mean: f64 = 0.0;
    for y in 65..88 {
        let mut rsum: f64 = 0.0;
        for x in 0..sw { rsum += srgba[(y * sw + x) * 4 + 3] as f64; }
        let cur_mean = rsum / (sw as f64);
        if y > 65 {
            let jump = (cur_mean - prev_mean).abs();
            if jump > max_row_jump { max_row_jump = jump; }
        }
        prev_mean = cur_mean;
    }
    assert!(max_row_jump < 12.0, "horizontal seam detected across floor blend zone: max_row_jump={}", max_row_jump);

    // Blocker 4: caustic plane sizing covers any viewport (incl. 375px mobile) + 1024px travel without seam
    assert!(res.css.contains("width:calc(200vmax + 2048px)"), "caustic plane must be sized for seamless mobile + desktop loop");
    assert!(res.css.contains("translate3d(1024px,0,0)"), "caustics must animate via GPU compositor translate3d");
    assert!(!res.css.contains("background-position:"), "caustics must not repaint background-position");
    assert!(res.css.contains("@media (prefers-reduced-motion:reduce){.click-sh,.click-sh-caustic,.click-sh-band"), "reduced motion must stop scroll-driven stage & band animations too");
    assert!(res.html.contains("click-sh-band-1"));

    let full_html = format!("<!doctype html><html lang=\"en\"><head><title>T</title><meta name=\"description\" content=\"D\"><style>{}</style></head><body><div class=\"stage-bg\">{}</div><main><h1>Hi</h1></main></body></html>", res.css, res.html);
    let purged = css_purge::purge_css(res.css.as_str(), full_html.as_str());
    assert!(purged.contains("@property --cs-0") && purged.contains("click-sh-dive") && purged.contains("click-sh-ca-a") && purged.contains("click-sh-b-1"));
    let min_css = minify::minify_css(purged.as_str());
    assert!(min_css.contains("data:image/svg+xml") && min_css.contains("@property --cs-0"));
    let findings = security::audit_html("/", full_html.as_str(), 1000, &config::SiteConfig::defaults());
    assert!(findings.is_empty(), "shader stage must pass strict zero-JS audit: {:?}", findings);
}

fn portable_tmp(name: &str) -> String {
    let base = std::env::temp_dir().to_string_lossy().replace('\\', "/");
    format!("{}/{}-{}", base.trim_end_matches('/'), name, std::process::id())
}

#[test]
fn test_v050_port_hardening_ssrf_css_utf8() {
    let p = css_purge::purge_css("@keyframes é{from{opacity:0}}@keyframes éé{from{opacity:.1}}@keyframes a\\62 {from{opacity:.2}}.x{animation:éé 1s}", "<p class=\"x\">ééé</p>");
    assert!(p.contains("@keyframes éé{"), "{}", p);
    assert!(p.contains("@keyframes é{") && p.contains("@keyframes a\\62{"), "@keyframes are never stripped: {}", p);
    let ff = css_purge::purge_css("@font-face{font-family:\"My Font\";src:url(/a.woff2)}@font-face{font-family:Dead;src:url(/b.woff2)}.x{font-family:'my font'}", "<p class=\"x\">a</p>");
    assert!(ff.contains("/a.woff2") && !ff.contains("/b.woff2"), "{}", ff);

    for h in ["[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "0177.0.0.1", "0x7f000001", "2130706433", "127.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "[fe80::1]", "[ff02::1]", "metadata.google.internal", "[64:ff9b::7f00:1]", "%31.2.3.4", "255.255.255.255"] {
        assert!(port::is_private_host(h), "private {}", h);
        assert!(port::is_forbidden_host(h), "forbidden {}", h);
    }
    for h in ["example.com", "8.8.8.8", "172.32.0.1", "100.128.0.1", "[2606:4700::1111]", "münchen.de"] {
        assert!(!port::is_private_host(h), "public {}", h);
    }

    // 1xx interim + proxy CONNECT framing
    let two = b"HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/2 103 Early\r\nlink: </a>\r\n\r\nHTTP/2 200\r\nct: x\r\n\r\nHTTP/1.1 500 fake\r\n\r\nbody";
    let (st, body) = port::parse_curl_response(two).unwrap();
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).starts_with("HTTP/1.1 500 fake"));

    // Relative CSS URL rewriting & webkit backdrop-filter & print media wrapping
    let css = "@import 'base.css';.a{background:url(../img/a.png?v=1#f)}.b{src:url(\"./f.woff2\")}.c{background:url(data:image/png;base64,AA)}";
    let r = port::rewrite_css_urls(css, "/_astro/css/s.css", "https://ex.test");
    assert!(r.contains("url(/_astro/img/a.png?v=1#f)") && r.contains("url(\"/_astro/css/f.woff2\")"));
    assert_eq!(port::wrap_css_in_media(".a{b:c}", "print"), "@media print{.a{b:c}}");
    assert!(port::add_webkit_backdrop_filter(".a{backdrop-filter:blur(2px)}").contains("-webkit-backdrop-filter:blur(2px)"));
    assert!(port::sanitize_json_ld("{bad").is_none());
    assert!(port::sanitize_json_ld("{\"a\":\"</script>\"}").unwrap().contains("\\u003c/script"));

    // Malformed multi-byte HTML never panics
    for bad in ["<!-- é", "<a onclick={'\\é", "<img srcset=é>", "<a x=\"é", "<noscript>é", "<é"] {
        let (a, _, _) = port::sanitize_body_html(bad);
        let _ = port::lower_interactive_widgets(a.as_str());
        let _ = port::find_inert_controls(bad);
    }
    let (ns, _, _) = port::sanitize_body_html("<noscript><img src=\"/a.png\" alt=\"A\" onerror=x()><p>Call us</p></noscript>");
    assert_eq!(ns, "<img src=\"/a.png\" alt=\"A\"><p>Call us</p>");
}

#[test]
fn test_v050_local_port_22_pages_rtl_and_dir_guards() {
    let b = portable_tmp("click-v050-local");
    let _ = std::fs::remove_dir_all(&b);
    let wr = |p: &str, s: &str| {
        if let Some((d, _)) = p.rsplit_once('/') { std::fs::create_dir_all(d).unwrap(); }
        std::fs::write(p, s).unwrap();
    };
    let src = format!("{}/site", b);
    wr(&format!("{}/astro.config.mjs", src), "export default { site: 'https://conf.test/' };\n");
    let mk_page = |lang: &str, dir: &str, body: &str| format!(
        "<!doctype html><html lang=\"{}\"{}><head><title>He said \"go\"</title><meta name=\"description\" content=\"A &quot;b&quot;\"><meta property=\"og:title\" content=\"OG\"><link rel=\"stylesheet\" href=\"/_astro/css/s.css\"><style media=\"print\">.p{{display:none}}</style></head><body>{}</body></html>",
        lang, dir, body
    );
    wr(&format!("{}/dist/index.html", src), &mk_page("en", "", "<main><video poster=\"/v/p.jpg\" src=\"/v/a.mp4\"></video><button>Play</button></main>"));
    wr(&format!("{}/dist/ar.html", src), &mk_page("ar", " dir=\"rtl\"", "<main>مرحبا</main>"));
    for i in 0..20 {
        wr(&format!("{}/dist/p{}.html", src, i), &mk_page("en", "", "<main>p</main>"));
    }
    wr(&format!("{}/dist/_astro/css/s.css", src), "@font-face{font-family:F;src:url(../f/f.ttf)}.x{font-family:F;backdrop-filter:blur(2px)}");
    for f in ["_astro/f/f.ttf", "v/p.jpg", "v/a.mp4"] {
        wr(&format!("{}/dist/{}", src, f), "ok");
    }

    // Refuse non-empty foreign directory without --force (P0.2)
    let foreign = format!("{}/foreign", b);
    wr(&format!("{}/src/app.rs", foreign), "x");
    assert!(port::run_port(&src, &foreign, "", "", 0).is_err());

    // Unlimited local port ports all 22 pages (B5), extracts site_url, preserves RTL & media
    let out = format!("{}/out", b);
    let r = port::run_port(&src, &out, "", "", 0).unwrap();
    assert_eq!(r.pages_ported, 22);
    let toml = std::fs::read_to_string(format!("{}/click.toml", out)).unwrap();
    assert!(toml.contains("https://conf.test"), "toml={}", toml);
    assert!(toml.contains("hsts_preload = false") || !toml.contains("hsts_preload = true"));

    let bl = builder::build_site(&out, true).unwrap();
    assert_eq!(bl.pages.len(), 22);
    let ar_html = std::fs::read_to_string(format!("{}/dist/ar.html", out))
        .or_else(|_| std::fs::read_to_string(format!("{}/dist/ar/index.html", out)))
        .unwrap();
    assert!(ar_html.contains("dir=\"rtl\"") && ar_html.contains("lang=\"ar\""), "ar={}", ar_html);
    let _ = std::fs::remove_dir_all(&b);
}

#[test]
fn test_v050_adversarial_security_vs_nextjs_and_astro() {
    let cfg = config::SiteConfig::defaults();

    // 1. JSON-LD validation rejects non-JSON and </script> breakouts (P1.15)
    let bad_ld = "<!doctype html><html lang=\"en\"><head><title>T</title><script type=\"application/ld+json\">not json</script></head><body><main><h1>Hi</h1></main></body></html>";
    let f_ld = security::audit_html("/", bad_ld, 100, &cfg);
    assert!(f_ld.iter().any(|f| f.severity == "error"), "non-JSON ld+json must fail");

    // 2. Dangerous elements blocked: <base>, <object>, <embed>, <iframe srcdoc>, SVG <foreignObject>, <meta set-cookie>
    for payload in [
        "<base href=\"https://evil.test/\">",
        "<object data=\"https://evil.test/x.swf\"></object>",
        "<embed src=\"https://evil.test/x\">",
        "<iframe srcdoc=\"<script>alert(1)</script>\"></iframe>",
        "<svg><foreignObject><body onload=alert(1)></foreignObject></svg>",
        "<meta http-equiv=\"set-cookie\" content=\"a=b\">",
        "<form><button formaction=\"javascript:alert(1)\">Go</button></form>",
    ] {
        let html = format!("<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main><h1>H</h1>{}</main></body></html>", payload);
        let findings = security::audit_html("/", html.as_str(), 100, &cfg);
        assert!(findings.iter().any(|f| f.severity == "error"), "payload must fail audit: {}", payload);
    }

    // 3. Trojan-Source bidi & NUL byte rejection
    let bidi = "<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main><h1>Hi\u{202E}</h1></main></body></html>";
    assert!(security::audit_html("/", bidi, 100, &cfg).iter().any(|f| f.severity == "error"));

    // 4. Windows/POSIX portable path traversal & reserved device names blocked (P1.9)
    for bad_path in ["/..\\etc/passwd", "/%252e%252e/secret", "/C:/windows/win.ini", "/NUL", "/CON.html", "/a/PRN/b"] {
        assert!(security::normalize_request_path(bad_path).is_none(), "must reject path: {}", bad_path);
    }

    // 5. Turnstile CSP mode allows ONLY challenges.cloudflare.com (never unsafe-inline/unsafe-eval) (B3)
    let mut tcfg = config::SiteConfig::defaults();
    tcfg.turnstile = true;
    let csp = security::build_csp_ex(&tcfg, true);
    assert!(csp.contains("https://challenges.cloudflare.com"), "csp={}", csp);
    assert!(csp.contains("media-src 'self'"), "csp={}", csp);
    assert!(csp.contains("script-src https://challenges.cloudflare.com;") && !csp.contains("unsafe-eval"), "csp={}", csp);

    // 6. Cloudflare _headers uses `! Cache-Control` override so immutable caching works cleanly (H10)
    let cfh = security::build_cloudflare_headers(&tcfg, &[]);
    assert!(cfh.contains("! Cache-Control"), "cfh={}", cfh);

    // 7. Entity decoding preserves uppercase &Eacute; and decodes &euro; (L9)
    assert_eq!(security::decode_html_entities("&Eacute; &euro;"), "É €");
}

#[test]
fn test_v050_pure_clack_gzip_markdown_slots_scoped_css_and_targets() {
    // 1. Pure-Clack RFC 1952 Gzip compresses real HTML cleanly with valid magic header & deterministic output
    let sample = "<!doctype html><html><body><h1>Hello Click!</h1><p>Zero-JS web framework in Clack. ".repeat(25);
    let gz1 = compress::native_gzip_compress(sample.as_bytes());
    let gz2 = compress::native_gzip_compress(sample.as_bytes());
    assert_eq!(gz1, gz2, "gzip must be deterministic");
    assert!(gz1.len() < sample.len() / 2, "gzip ratio too weak: {} vs {}", gz1.len(), sample.len());
    assert_eq!(&gz1[0..3], &[0x1f, 0x8b, 0x08]);

    // 2. Platform asset naming supports macOS, Linux, AND Windows
    assert_eq!(update::platform_asset_name_for("windows", "x86_64").unwrap(), "click-windows-x86_64.exe");
    assert_eq!(update::platform_asset_name_for("linux", "aarch64").unwrap(), "click-linux-arm64");
    assert_eq!(update::platform_asset_name_for("macos", "x86_64").unwrap(), "click-macos-x86_64");
    assert_eq!(update::platform_asset_name_for("macos", "aarch64").unwrap(), "click-macos-arm64");

    // 3. Scaffold refuses non-empty directory without --force (P0.1), succeeds with --force
    let dir = portable_tmp("click-v050-features");
    let _ = std::fs::remove_dir_all(&dir);
    scaffold::create_project(&dir).unwrap();
    assert!(scaffold::create_project(&dir).is_err());

    // 4. Add nested component with scoped CSS, named slot, fallback slot, prose `x < y`, and a .md page!
    std::fs::write(
        format!("{}/src/components/Box.click", dir),
        "<div class=\"box\"><div class=\"hd\"><slot name=\"head\">Default Head</slot></div><div class=\"bd\"><slot /></div></div><style scoped>.box{border:1px solid #fff}</style>",
    ).unwrap();
    std::fs::write(
        format!("{}/src/pages/blog.md", dir),
        "---\nlayout = \"BaseLayout\"\ntitle = \"Blog Post\"\ndescription = \"Markdown page\"\n---\n# Hello Markdown\n\nCheck `x < y` and **bold** and [safe](https://example.com) and [xss](javascript:alert(1)).\n",
    ).unwrap();
    std::fs::write(
        format!("{}/src/pages/nested.click", dir),
        "---\nlayout = \"BaseLayout\"\ntitle = \"Nested\"\ndescription = \"Nested components\"\n---\n<p>Math: 1 < 2 and {title}</p><Box><span slot=\"head\">Top</span><Box>Inner</Box></Box>",
    ).unwrap();

    // Test Cloudflare deploy target (no .br/.gz sidecars, no public click-manifest.json)
    let mut bopts = builder::BuildOptions::defaults();
    bopts.deploy_target_override = "cloudflare".to_string();
    let rep_cf = builder::build_site_ex(&dir, &bopts).unwrap();
    assert_eq!(rep_cf.pages.len(), 5);
    assert!(!std::path::Path::new(&format!("{}/dist/index.html.gz", dir)).exists());
    assert!(!std::path::Path::new(&format!("{}/dist/click-manifest.json", dir)).exists());

    // Check rendered Markdown, nested components, scoped CSS, and prose `<`
    let blog_html = std::fs::read_to_string(format!("{}/dist/blog/index.html", dir)).unwrap();
    assert!(blog_html.contains("<h1>Hello Markdown</h1>") && !blog_html.contains("javascript:"));
    let nested_html = std::fs::read_to_string(format!("{}/dist/nested/index.html", dir)).unwrap();
    assert!(nested_html.contains("Top") && nested_html.contains("Default Head") && nested_html.contains("Inner") && nested_html.contains("data-ck-"));

    // Test AWS deploy target (emits aws-deploy-manifest.json + sidecars)
    bopts.deploy_target_override = "aws".to_string();
    let _ = builder::build_site_ex(&dir, &bopts).unwrap();
    assert!(std::path::Path::new(&format!("{}/dist/aws-deploy-manifest.json", dir)).exists());
    assert!(std::path::Path::new(&format!("{}/dist/index.html.gz", dir)).exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v050_live_http_rfc9112_smuggling_range_head_304_healthz_and_gzip() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    // Build a real site and verify pure-Clack Gzip decompresses identically
    let dir = portable_tmp("click-v050-http");
    let _ = std::fs::remove_dir_all(&dir);
    scaffold::create_project(&dir).unwrap();
    // Add a media-like binary asset for Range 206 testing
    std::fs::write(format!("{}/public/clip.mp4", dir), b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ").unwrap();
    builder::build_site(&dir, true).unwrap();

    // Find a free ephemeral port
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir_bg = dir.clone();
    std::thread::spawn(move || {
        let mut opts = server::ServerOptions::defaults();
        opts.behind_tls = true;
        let _ = server::serve_opts(dir_bg.as_str(), "127.0.0.1", port, &opts);
    });
    // Wait briefly for listener
    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect(format!("127.0.0.1:{}", port)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(ready, "server failed to bind");

    let send_raw = |req: &str| -> String {
        let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).to_string()
    };

    // 1. /healthz returns 200 ok + Date header + HSTS (behind_tls)
    let hz = send_raw(&format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", port));
    assert!(hz.starts_with("HTTP/1.1 200 OK\r\n"), "hz={}", hz);
    assert!(hz.contains("Date: ") && hz.contains("\r\n\r\nok\n"), "hz={}", hz);

    // 2. HTTP Request Smuggling (Transfer-Encoding + Content-Length) rejected with 400 BEFORE method dispatch!
    let smuggle = send_raw(&format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\n0\r\n\r\n", port));
    assert!(smuggle.starts_with("HTTP/1.1 400 "), "smuggle={}", smuggle);

    // 3. Invalid Host port rejected with 400 (P1.1)
    let bad_host = send_raw("GET / HTTP/1.1\r\nHost: example.com:notaport\r\nConnection: close\r\n\r\n");
    assert!(bad_host.starts_with("HTTP/1.1 400 "), "bad_host={}", bad_host);

    // 4. Oversized headers (>8192 bytes) rejected with 431 (P1.7)
    let big = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Pad: {}\r\n\r\n", port, "a".repeat(9000));
    let r431 = send_raw(&big);
    assert!(r431.starts_with("HTTP/1.1 431 "), "r431={}", r431);

    // 5. Absolute-form URI supported (P1.3)
    let abs = send_raw(&format!("GET http://127.0.0.1:{}/about/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", port, port));
    assert!(abs.starts_with("HTTP/1.1 200 OK\r\n"), "abs={}", abs);

    // 6. Content negotiation respects q-values (gzip;q=1, br;q=0.1 -> gzip wins!) (P1.5)
    let qneg = send_raw(&format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept-Encoding: gzip;q=1, br;q=0.1\r\nConnection: close\r\n\r\n", port));
    assert!(qneg.contains("Content-Encoding: gzip\r\n"), "qneg={}", &qneg[..qneg.len().min(600)]);

    // 7. HEAD matches selected encoding Content-Length and sends zero body; conditional 304 omits Content-Length: 0 (P1.4)
    let head = send_raw(&format!("HEAD / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", port));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("Content-Encoding: gzip\r\n"), "head={}", head);
    let etag_line = head.lines().find(|l| l.starts_with("ETag: ")).unwrap();
    let etag = etag_line.trim_start_matches("ETag: ").trim();
    let r304 = send_raw(&format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nIf-None-Match: {}\r\nConnection: close\r\n\r\n", port, etag));
    assert!(r304.starts_with("HTTP/1.1 304 Not Modified\r\n"), "r304={}", r304);
    assert!(!r304.contains("Content-Length: 0"), "304 must not emit Content-Length: 0: {}", r304);

    // 8. HTTP Range 206 Partial Content for iOS Safari media (M1)
    let rng = send_raw(&format!("GET /clip.mp4 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n", port));
    assert!(rng.starts_with("HTTP/1.1 206 Partial Content\r\n"), "rng={}", rng);
    assert!(rng.contains("Content-Range: bytes 0-9/36\r\n") && rng.ends_with("\r\n\r\n0123456789"), "rng={}", rng);

    // 9. Out-of-bounds Range returns 416
    let rng416 = send_raw(&format!("GET /clip.mp4 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nRange: bytes=500-600\r\nConnection: close\r\n\r\n", port));
    assert!(rng416.starts_with("HTTP/1.1 416 "), "rng416={}", rng416);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v050_round2_tri_model_review_regressions() {
    let dir = portable_tmp("click-v050-r2");
    let _ = std::fs::remove_dir_all(&dir);
    scaffold::create_project(&dir).unwrap();

    // 1. JSON data containing U+0002 / U+0001 must NEVER bypass HTML escaping via unseal()!
    std::fs::write(
        format!("{}/evil.json", dir),
        r#"{"e": "\u0002meta http-equiv=refresh content=0;url=https://evil.test/>", "k": "\u0001title}"}"#,
    ).unwrap();
    std::fs::write(
        format!("{}/src/pages/json-xss.click", dir),
        "---\nlayout = \"BaseLayout\"\ntitle = \"JSON Test\"\ndescription = \"JSON U+0002 test\"\ndata = \"evil.json\"\n---\n<p>{e} | {k}</p>",
    ).unwrap();

    // 2. Markdown code containing {title} and {#each ...} must stay literal, never evaluated as template syntax!
    std::fs::write(
        format!("{}/src/pages/md-code.md", dir),
        "---\nlayout = \"BaseLayout\"\ntitle = \"SECRET_TITLE\"\ndescription = \"MD literal\"\n---\nUse `{title}` and `{#each items as x}` safely.\n",
    ).unwrap();

    // 3. Scoped CSS must descend into @media and not corrupt :is(a, b) selectors!
    std::fs::write(
        format!("{}/src/components/Resp.click", dir),
        "<div class=\"r\"><a href=\"/\">Go</a></div><style scoped>@media (min-width:600px){.r :is(a, span){color:red}}</style>",
    ).unwrap();
    std::fs::write(
        format!("{}/src/pages/resp.click", dir),
        "---\nlayout = \"BaseLayout\"\ntitle = \"Resp\"\ndescription = \"Scoped media\"\n---\n<Resp />",
    ).unwrap();

    // 4. Unrelated pre-existing dist/ containing _headers must NOT be overwritten on cloudflare target!
    std::fs::create_dir_all(format!("{}/dist", dir)).unwrap();
    std::fs::write(format!("{}/dist/_headers", dir), "/*\n  X-Foreign: 1\n").unwrap();
    let mut bopts = builder::BuildOptions::defaults();
    bopts.deploy_target_override = "cloudflare".to_string();
    assert!(builder::build_site_ex(&dir, &bopts).is_err(), "must refuse unrelated dist/ containing only _headers");
    let _ = std::fs::remove_dir_all(format!("{}/dist", dir));

    // Now build cleanly and verify all 3 security/template regressions
    let rep = builder::build_site_ex(&dir, &bopts).unwrap();
    assert!(rep.pages.len() >= 6);
    // Subsequent cloudflare rebuild MUST succeed because owned-out.txt was written after publish!
    assert!(builder::build_site_ex(&dir, &bopts).is_ok());

    let jhtml = std::fs::read_to_string(format!("{}/dist/json-xss/index.html", dir)).unwrap();
    assert!(!jhtml.contains("<meta http-equiv=refresh"), "U+0002 bypass detected: {}", jhtml);

    let mhtml = std::fs::read_to_string(format!("{}/dist/md-code/index.html", dir)).unwrap();
    assert!(mhtml.contains("<code>{title}</code>"), "MD literal broken: {}", mhtml);
    assert!(!mhtml.contains("<code>SECRET_TITLE</code>"), "MD interpolated template expr: {}", mhtml);

    let rhtml = std::fs::read_to_string(format!("{}/dist/resp/index.html", dir)).unwrap();
    assert!(rhtml.contains("@media") && rhtml.contains("[data-ck-") && rhtml.contains(":is(a,span)"), "scoped media broken: {}", rhtml);

    // 5. AWS manifest respects security.hsts = false!
    let toml = std::fs::read_to_string(format!("{}/click.toml", dir)).unwrap().replace("hsts = true", "hsts = false");
    std::fs::write(format!("{}/click.toml", dir), toml).unwrap();
    bopts.deploy_target_override = "aws".to_string();
    builder::build_site_ex(&dir, &bopts).unwrap();
    let aws_json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/dist/aws-deploy-manifest.json", dir)).unwrap()).unwrap();
    assert!(aws_json["security_headers"]["Strict-Transport-Security"].is_null(), "AWS manifest leaked HSTS when hsts=false");

    // 6. .xhtml DTD ATTLIST must be rejected by XML audit
    let cfg = config::SiteConfig::defaults();
    let xhtml_findings = security::audit_markup_asset("/bad.xhtml", "<!DOCTYPE html [<!ATTLIST a onload CDATA #IMPLIED>]><html xmlns=\"http://www.w3.org/1999/xhtml\"/>", &cfg);
    assert!(xhtml_findings.iter().any(|f| f.severity == "error"), "xhtml DTD must fail audit");

    // 7. Pure-Clack Gzip round-trip decompression check via external gzip -dc on Unix
    #[cfg(unix)]
    {
        let payload = "<!doctype html><html><body>Roundtrip check: café 日本語 12345 ".repeat(40);
        let gz = compress::native_gzip_compress(payload.as_bytes());
        let gz_file = format!("{}/rt.gz", dir);
        std::fs::write(&gz_file, &gz).unwrap();
        if let Ok(out) = std::process::Command::new("gzip").args(["-dc", "--", gz_file.as_str()]).output() {
            assert!(out.status.success(), "gzip -dc rejected pure-Clack gzip stream");
            assert_eq!(out.stdout, payload.as_bytes(), "decompressed bytes mismatch");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v050_round3_scoped_comments_base_path_and_ownership() {
    let dir = portable_tmp("click-v050-r3");
    let _ = std::fs::remove_dir_all(&dir);
    scaffold::create_project(&dir).unwrap();

    // 1. Component scoped CSS with comment BEFORE @media and apostrophe INSIDE comment
    std::fs::write(
        format!("{}/src/components/Comm.click", dir),
        "<div class=\"k\"><span class=\"m\">hi</span><span class=\"after\">ok</span></div><style scoped>/* phones */ @media (min-width:600px){.m{color:green}} .k{/* it's */color:red;content:\"\\é\"} .after{color:blue}</style>",
    ).unwrap();
    // 2. Layout & page with `<style scoped>` must NOT drop styles!
    let lay = std::fs::read_to_string(format!("{}/src/layouts/BaseLayout.click", dir)).unwrap();
    std::fs::write(
        format!("{}/src/layouts/BaseLayout.click", dir),
        format!("{}\n<style scoped>.lay-marker{{opacity:.99}}</style>", lay),
    ).unwrap();
    std::fs::write(
        format!("{}/src/pages/comm.click", dir),
        "---\nlayout = \"BaseLayout\"\ntitle = \"Comm\"\ndescription = \"Comments & scoped\"\n---\n<div class=\"lay-marker pg-marker\"><Comm /></div><style scoped>.pg-marker{padding:2px}</style>",
    ).unwrap();
    // 3. Configure base_path = "/docs" + inline_css = false
    let toml = std::fs::read_to_string(format!("{}/click.toml", dir)).unwrap()
        .replace("inline_css = true", "inline_css = false")
        .replace("lang = \"en\"", "lang = \"en\"\nbase_path = \"/docs\"");
    std::fs::write(format!("{}/click.toml", dir), toml).unwrap();

    let mut bopts = builder::BuildOptions::defaults();
    bopts.deploy_target_override = "cloudflare".to_string();
    builder::build_site_ex(&dir, &bopts).unwrap();

    // Verify scoped CSS comments didn't corrupt @media or .after, and layout/page scoped styles survived!
    let chtml = std::fs::read_to_string(format!("{}/dist/comm/index.html", dir)).unwrap();
    let link_start = chtml.find("href=\"/docs/_click/style.").expect("base_path CSS link missing");
    let css_rel = &chtml[link_start + 12..]; // skip `href="/docs/`
    let css_file = &css_rel[..css_rel.find('"').unwrap()];
    let css_body = std::fs::read_to_string(format!("{}/dist/{}", dir, css_file)).unwrap();
    assert!(!css_body.contains("] @media"), "comment broke @media scoping: {}", css_body);
    assert!(css_body.contains("@media") && css_body.contains(".lay-marker") && css_body.contains(".pg-marker"), "scoped styles missing: {}", css_body);
    assert!(css_body.contains(".after{color:blue}") && css_body.matches('[').count() >= 3, "apostrophe comment broke later scoping: {}", css_body);

    // 4. RouteTable serves base_path prefixed page AND stylesheet!
    let rt = server::load_route_table(&dir).unwrap();
    assert!(rt.routes.contains_key("/docs/"), "missing /docs/ route");
    assert!(rt.routes.contains_key(&format!("/docs/{}", css_file)), "missing /docs/ stylesheet route");

    // 5. Recreated unrelated directory at dist/ (without .click-owned) is REFUSED even after a previous successful build!
    let _ = std::fs::remove_dir_all(format!("{}/dist", dir));
    std::fs::create_dir_all(format!("{}/dist", dir)).unwrap();
    std::fs::write(format!("{}/dist/foreign.txt", dir), "keep me").unwrap();
    assert!(builder::build_site_ex(&dir, &bopts).is_err(), "must refuse recreated foreign dist/");
    assert!(std::path::Path::new(&format!("{}/dist/foreign.txt", dir)).exists());

    // 6. prune_cache preserves non-codec and .tmp files while capping .gz codec blobs
    let pcache = format!("{}/pcache", dir);
    std::fs::create_dir_all(&pcache).unwrap();
    std::fs::write(format!("{}/keep.json", pcache), "{}").unwrap();
    std::fs::write(format!("{}/active.tmp", pcache), "in-flight").unwrap();
    for idx in 0..5 {
        std::fs::write(format!("{}/b{}.gz", pcache, idx), b"\x1f\x8b\x08dummy").unwrap();
    }
    compress::prune_cache(&pcache, 2);
    assert!(std::path::Path::new(&format!("{}/keep.json", pcache)).exists());
    assert!(std::path::Path::new(&format!("{}/active.tmp", pcache)).exists());
    let gz_left = std::fs::read_dir(&pcache).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".gz")).count();
    assert_eq!(gz_left, 2, "expected 2 gz blobs left, got {}", gz_left);

    let _ = std::fs::remove_dir_all(&dir);
}

fn put(path: &str, text: &str) {
    if let Some((dir, _)) = path.rsplit_once('/') { std::fs::create_dir_all(dir).unwrap(); }
    std::fs::write(path, text).unwrap();
}

fn fresh_dir(name: &str) -> String {
    let dir = portable_tmp(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn csp_directive(csp: &str, name: &str) -> String {
    csp.split("; ").find(|d| d.starts_with(&format!("{} ", name))).unwrap_or("").to_string()
}

fn config_of(dir: &str, toml: &str) -> Result<config::SiteConfig, String> {
    put(&format!("{}/click.toml", dir), toml);
    config::load_config_checked(dir)
}

fn page_with(head: &str, body: &str) -> String {
    format!("<!doctype html><html lang=\"en\"><head><title>T</title><meta name=\"description\" content=\"d\">{}</head><body><main><h1>H</h1>{}</main></body></html>", head, body)
}

const TEST_VALID_ICO: &[u8] = &[0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0x30, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00];
const TEST_VALID_PNG: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52];
const TEST_VALID_WEBP: &[u8] = b"RIFF\x10\x00\x00\x00WEBPVP8 ";
const TEST_VALID_JPEG: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'];

fn put_valid_favicon(dir: &str) {
    let p = format!("{}/public/favicon.ico", dir);
    if let Some(parent) = std::path::Path::new(&p).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&p, TEST_VALID_ICO).unwrap();
}

fn has_rule(findings: &[security::AuditFinding], rule: &str) -> bool {
    findings.iter().any(|f| f.rule == rule)
}

#[test]
fn test_v060_g1_turnstile_csp_is_additive() {
    let ts = "https://challenges.cloudflare.com";
    let mut cfg = config::SiteConfig::defaults();
    cfg.turnstile = true;
    let csp = security::build_csp(&cfg);
    assert_eq!(csp_directive(&csp, "script-src"), format!("script-src {}", ts));
    assert_eq!(csp_directive(&csp, "frame-src"), format!("frame-src {}", ts));
    assert_eq!(csp_directive(&csp, "connect-src"), format!("connect-src 'self' {}", ts));

    // Extras are honoured and repeats collapse
    cfg.csp_extra_script = format!("{} https://js.pay.test", ts);
    cfg.csp_extra_frame = format!("https://js.pay.test {}/ https://hooks.pay.test", ts);
    cfg.csp_extra_connect = "'self' https://api.pay.test".to_string();
    let csp = security::build_csp(&cfg);
    assert_eq!(csp_directive(&csp, "script-src"), format!("script-src {} https://js.pay.test", ts));
    assert_eq!(csp_directive(&csp, "frame-src"), format!("frame-src {} https://js.pay.test https://hooks.pay.test", ts));
    assert_eq!(csp_directive(&csp, "connect-src"), format!("connect-src 'self' {} https://api.pay.test", ts));

    // The auditor agrees with the policy
    for (src, blocked) in [("https://js.pay.test/v3", false), ("https://challenges.cloudflare.com/x", false), ("https://evil.test/", true)] {
        let html = page_with("", &format!("<iframe title=\"t\" src=\"{}\"></iframe>", src));
        assert_eq!(has_rule(&security::audit_html("/", &html, 0, &cfg), "csp-frame-src"), blocked, "{}", src);
    }

    // zero_js = false keeps the site's own scripts next to Turnstile
    cfg.allow_unsafe_scripts = true;
    let csp = security::build_csp(&cfg);
    assert_eq!(csp_directive(&csp, "script-src"), format!("script-src 'self' {} https://js.pay.test", ts));
    let own = page_with("", "<script src=\"/app.js\"></script>");
    assert!(!has_rule(&security::audit_html("/", &own, 0, &cfg), "zero-js"));
    assert!(!csp_directive(&csp, "script-src").contains("unsafe-"));

    // Turnstile off: unchanged policy
    let plain = security::build_csp(&config::SiteConfig::defaults());
    assert_eq!(csp_directive(&plain, "connect-src"), "connect-src 'self'");
    assert!(csp_directive(&plain, "frame-src").is_empty() && csp_directive(&plain, "script-src").is_empty());
}

#[test]
fn test_v060_g2_wasm_opt_in_and_whole_token_script_sources() {
    let dir = fresh_dir("click-v060-g2");
    let sec = |line: &str| config_of(&dir, &format!("[security]\n{}\n", line));

    // Forbidden or unsupported tokens fail by name in every mode, instead of being dropped
    for token in ["'unsafe-inline'", "'UNSAFE-EVAL'", "unsafe-eval", "*", "https://*.x.test", "https://x.test/app.js", "https://x.test//", "https://x.test///", "'sha256-AAAA'", "'nonce-a'", "'strict-dynamic'", "data:"] {
        for mode in ["", "wasm = true\n", "zero_js = false\n"] {
            let err = sec(&format!("{}csp_extra_script = \"{}\"", mode, token)).err().unwrap_or_default();
            assert!(err.contains("csp_extra_script") && err.contains(token), "mode {:?} token {}: {}", mode, token, err);
        }
    }
    for token in ["'self'", "'wasm-unsafe-eval'"] {
        assert!(sec(&format!("csp_extra_script = \"{}\"", token)).err().unwrap_or_default().contains("security.wasm = true"));
        assert!(sec(&format!("wasm = true\ncsp_extra_script = \"{}\"", token)).is_ok());
    }
    // A host that merely contains a keyword is an ordinary origin
    assert!(sec("csp_extra_script = \"https://unsafe-eval.x.test/\"").is_ok());
    let js_mode = sec("zero_js = false\ncsp_extra_script = \"'wasm-unsafe-eval'\"").unwrap();
    assert_eq!(csp_directive(&security::build_csp(&js_mode), "script-src"), "script-src 'self' 'wasm-unsafe-eval'");

    let cfg = sec("wasm = true\nwasm_scripts = [\"/app/main.js\"]\ncsp_extra_script = \"https://js.x.test\"").unwrap();
    assert_eq!(csp_directive(&security::build_csp(&cfg), "script-src"), "script-src 'self' 'wasm-unsafe-eval' https://js.x.test");

    let strict = config::SiteConfig::defaults();
    let ok = page_with("", "<script type=\"module\" src=\"/app/main.js?v=1\"></script>");
    assert!(!has_rule(&security::audit_html("/", &ok, 0, &cfg), "zero-js"));
    assert!(has_rule(&security::audit_html("/", &ok, 0, &strict), "zero-js"));
    for bad in [
        "<script type=\"module\">run()</script>",
        "<script type=\"module\" src=\"/app/main.js\">run()</script>",
        "<script src=\"/app/main.js\"></script>",
        "<script type=\"module\" src=\"/app/unlisted.mjs\"></script>",
        "<script type=\"module\" src=\"/_click/loader.js\"></script>",
        "<script type=\"module\" src=\"//evil.test/a.js\"></script>",
        "<script type=\"module\" src=\"/&#9;/evil.test/a.js\"></script>",
        "<script type=\"module\" src=\"/\\evil.test/a.js\"></script>",
        "<script type=\"module\" src=\"https://evil.test/a.js\"></script>",
        "<script type=\"module\" src=\"/app/main.js\" src=\"/b.js\"></script>",
        "<script type=\"text/javascript\" type=\"module\" src=\"/app/main.js\"></script>",
    ] {
        assert!(has_rule(&security::audit_html("/", &page_with("", bad), 0, &cfg), "zero-js"), "{}", bad);
    }

    // End to end: the loader and module build only with the opt-in
    let site = format!("{}/site", dir);
    put(&format!("{}/src/pages/index.click", site), &ok);
    put(&format!("{}/public/app/main.js", site), "export {};");
    put(&format!("{}/public/app/main.wasm", site), "\0asm");
    put(&format!("{}/click.toml", site), "[security]\nwasm = false\n");
    assert!(builder::build_site(&site, true).is_err());
    put(&format!("{}/click.toml", site), "[security]\nwasm = true\n");
    assert!(builder::build_site(&site, true).err().unwrap_or_default().contains("/app/main.js"));
    put(&format!("{}/click.toml", site), "[security]\nwasm = true\nwasm_scripts = ['/app/main.js']\n");
    let rep = builder::build_site(&site, true).unwrap();
    assert_eq!(rep.total_js_bytes, 10);
    assert!(std::path::Path::new(&format!("{}/dist/app/main.wasm", site)).is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v060_wasm_exact_paths_strict_and_script_reporting() {
    let dir = fresh_dir("click-v060-wasm");
    let config = |value: &str| config_of(&dir, &format!("site_url = \"https://site.test\"\n[build]\nprecompress = false\n[security]\nwasm = true\nwasm_scripts = {}\n", value));
    for bad in ["true", "'/app/main.js'", "[\"//x.test/code.js\"]", "['https://x.test/a.mjs']", "['/a.js?b']", "['/a.txt']", "['/../app/code.js']", "['a.mjs']", "['/app/*.js']", "['/a/%2f.js']"] {
        assert!(config(bad).err().unwrap_or_default().contains("security.wasm_scripts"), "{}", bad);
    }
    put_valid_favicon(&dir);
    let page = |src: &str| put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", &format!("<script type=\"module\" src=\"{}\"></script>", src)));
    let mut strict = builder::BuildOptions::defaults();
    strict.fail_on_warning = true;
    config("[]").unwrap();
    page("/_click/start.js?v=1");
    put(&format!("{}/public/_click/start.js", dir), "export {};");
    put(&format!("{}/public/_click/lib.mjs", dir), "export {};");
    builder::build_site_ex(&dir, &strict).unwrap();
    let cfg = config("[\"/app/client.mjs\", \"/app/ui.mjs\"]").unwrap();
    for src in ["/_click/start.js", "/app/ui.mjs.js", "/app/UI.mjs", "/app/client.js"] {
        page(src);
        assert!(builder::build_site_ex(&dir, &strict).err().unwrap_or_default().contains("<script>"), "{}", src);
    }
    page("/app/client.mjs");
    assert!(builder::build_site_ex(&dir, &strict).err().unwrap_or_default().contains("/_click/start.js"));
    std::fs::remove_dir_all(format!("{}/public/_click", dir)).unwrap();
    put(&format!("{}/public/app/client.mjs", dir), "export {};");
    put(&format!("{}/public/app/ui.mjs", dir), "export {};");
    let rep = builder::build_site_ex(&dir, &strict).unwrap();
    assert_eq!(rep.total_js_bytes, 20);
    assert!(rep.findings.is_empty() && rep.script_summary().contains("WASM/module opt-in") && rep.script_summary().contains("20 B"));
    assert_eq!((rep.pages[0].js_bytes, rep.pages[0].wasm_bytes), (Some(10), Some(0)));
    assert_eq!(server::load_route_table(&dir).unwrap().script_mode, rep.script_mode);
    let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/dist/click-manifest.json", dir)).unwrap()).unwrap();
    assert_eq!(manifest["script_mode"].as_str(), Some(rep.script_mode));
    assert_eq!(manifest["pages"][0]["js_bytes"].as_u64(), Some(10));
    for file in ["app/unlisted.js", "app/unlisted.mjs"] {
        let path = format!("{}/public/{}", dir, file);
        put(&path, "export {};");
        assert!(builder::build_site_ex(&dir, &strict).err().unwrap_or_default().contains(file));
        std::fs::remove_file(path).unwrap();
    }
    assert!(has_rule(&security::audit_html("/", &page_with("", "<script type=\"module\">run()</script>"), 0, &cfg), "zero-js"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v060_g5_custom_headers_merge_by_path_and_name() {
    let site = fresh_dir("click-v060-g5");
    put(&format!("{}/src/pages/index.click", site), &page_with("", ""));
    put(&format!("{}/click.toml", site), "[build]\nprecompress = false\n");
    put(&format!("{}/public/_headers", site), "X-Orphan: 1\n# framing\n/*\n  x-frame-options: SAMEORIGIN\n  Content-Security-Policy: default-src 'self'\n  X-Site: a\n\n/embed/*\n  X-Frame-Options: ALLOWALL\n  Link: </a>; rel=preload\n  Link: </b>; rel=preload\n\n/_click/*\n  Cache-Control: no-store\n\n/bare/*\n  ! Referrer-Policy\n\n/*\n  X-Late: b\n");
    let rep = builder::build_site(&site, true).unwrap();
    let out = std::fs::read_to_string(format!("{}/dist/_headers", site)).unwrap();
    let rule = |path: &str| -> Vec<String> {
        out.lines().skip_while(|l| *l != path).skip(1).take_while(|l| l.starts_with("  ")).map(|l| l.trim().to_string()).collect()
    };
    let count = |lines: &[String], name: &str| lines.iter().filter(|l| l.to_ascii_lowercase().starts_with(&format!("{}:", name))).count();

    assert_eq!(out.lines().filter(|l| *l == "/*").count(), 1, "{}", out);
    assert_eq!(out.matches("Generated by Click").count(), 1, "{}", out);
    let all = rule("/*");
    for name in ["x-frame-options", "content-security-policy", "x-content-type-options", "x-site", "x-late", "cache-control"] {
        assert_eq!(count(&all, name), 1, "{} in {}", name, out);
    }
    assert!(all.contains(&"x-frame-options: SAMEORIGIN".to_string()) && all.contains(&"Content-Security-Policy: default-src 'self'".to_string()));
    // A narrower rule resets the inherited value; headers Click does not manage are left alone
    assert_eq!(rule("/embed/*"), vec!["! X-Frame-Options", "X-Frame-Options: ALLOWALL", "Link: </a>; rel=preload", "Link: </b>; rel=preload"]);
    assert_eq!(rule("/_click/*"), vec!["! Cache-Control", "Cache-Control: no-store"]);
    assert_eq!(rule("/_astro/*"), vec!["! Cache-Control", "Cache-Control: public, max-age=31536000, immutable"]);
    assert_eq!(rule("/bare/*"), vec!["! Referrer-Policy"]);
    assert!(!out.contains("X-Orphan") && has_rule(&rep.findings, "headers-syntax") && has_rule(&rep.findings, "headers-override"));
    let mut opts = builder::BuildOptions::defaults();
    opts.fail_on_warning = true;
    for directive in ["! content-SECURITY-policy", "Content-Security-Policy: default-src 'none'"] {
        put(&format!("{}/public/_headers", site), &format!("/*\n  {}\n", directive));
        let err = builder::build_site_ex(&site, &opts).err().unwrap_or_default();
        assert!(err.contains("[WARN] [headers-override]") && err.contains("Content-Security-Policy"), "{}", err);
    }
    let custom = "/*\n  X-Frame-Options: first\n  x-FRAME-options: last\n  content-security-policy: first\n  Link: a\n  Content-Security-Policy: last\n  Link: b\n/path\n  ! Referrer-Policy\n  REFERRER-policy: first\n  Referrer-Policy: last\n  X-Frame-Options: first\n  ! x-frame-options\n";
    let (merged, _) = security::cloudflare_headers_file(&config::SiteConfig::defaults(), &[], Some(custom));
    assert!(!merged.contains("first") && merged.contains("x-FRAME-options: last") && merged.contains("Content-Security-Policy: last"), "{}", merged);
    assert_eq!(merged.matches("Link: ").count(), 2);
    assert_eq!(merged.matches("! Referrer-Policy").count(), 1);
    assert!(merged.contains("Referrer-Policy: last") && merged.contains("! x-frame-options"));
    let _ = std::fs::remove_dir_all(&site);
}

#[test]
fn test_v060_g7_font_preload_prefers_latin_or_list() {
    let site = fresh_dir("click-v060-g7");
    let face = |file: &str, range: &str| format!("@font-face{{font-family:F;src:url(/f/{}.woff2) format('woff2');{}}}", file, range);
    let viet = face("viet", "unicode-range:U+0102-0103,U+0110-0111,U+1EA0-1EF9,U+20AB");
    let cyr = face("cyr", "unicode-range:U+0301,U+0400-045F,U+4??");
    let latin = face("latin", "unicode-range: U+0000-00FF, U+0131");
    let first = |css: String| css_purge::extract_local_woff2_urls(&css).first().cloned().unwrap_or_default();
    assert_eq!(first(format!("{}{}{}", viet, cyr, latin)), "/f/latin.woff2");
    assert_eq!(first(format!("{}{}", viet, face("all", ""))), "/f/all.woff2");
    assert_eq!(first(format!("{}{}", viet, face("wild", "unicode-range:u+0??"))), "/f/wild.woff2");
    assert_eq!(first(format!("{}{}", cyr, viet)), "/f/cyr.woff2");

    let css = format!("body{{font-family:F}}{}{}", viet, latin);
    put(&format!("{}/src/styles/site.css", site), &css);
    put(&format!("{}/src/pages/index.click", site), &page_with("", ""));
    for f in ["viet", "latin", "extra"] { put(&format!("{}/public/f/{}.woff2", site, f), "font"); }
    let build = |value: &str| -> Result<Vec<String>, String> {
        put(&format!("{}/click.toml", site), &format!("[build]\nprecompress = false\npreload_fonts = {}\n", value));
        builder::build_site(&site, true)?;
        let html = std::fs::read_to_string(format!("{}/dist/index.html", site)).unwrap();
        Ok(html.split("<link rel=\"preload\" href=\"").skip(1).map(|p| p.split('"').next().unwrap_or("").to_string()).collect())
    };
    assert_eq!(build("true").unwrap(), vec!["/f/latin.woff2"]);
    assert_eq!(build("[\"/f/extra.woff2\", '/f/latin.woff2'] # both").unwrap(), vec!["/f/extra.woff2", "/f/latin.woff2"]);
    assert!(build("false").unwrap().is_empty());
    assert!(build("[]").unwrap().is_empty());
    put(&format!("{}/click.toml", site), "base_path = '/docs/'\n[build]\nprecompress = false\npreload_fonts = ['/f/extra.woff2', '/docs/f/latin.woff2', '/docs/f/extra.woff2']\n");
    builder::build_site(&site, true).unwrap();
    let mounted = std::fs::read_to_string(format!("{}/dist/index.html", site)).unwrap();
    assert_eq!(mounted.matches("href=\"/docs/f/extra.woff2\"").count(), 1);
    assert_eq!(mounted.matches("href=\"/docs/f/latin.woff2\"").count(), 1);
    assert_eq!(mounted.matches("rel=\"preload\"").count(), 2);
    assert!(build("[\"/f/gone.woff2\"]").unwrap_err().contains("/f/gone.woff2"));
    for bad in ["maybe", "[\"https://x.test/a.woff2\"]", "[\"//x.test/a.woff2\"]", "[\"/a.css\"]", "[\"/../a.woff2\"]", "["] {
        assert!(build(bad).unwrap_err().contains("preload_fonts"), "{}", bad);
    }
    let _ = std::fs::remove_dir_all(&site);
}

#[test]
fn test_v060_g8_g9_g18_sitemap_nested_404_and_assetsignore() {
    let site = fresh_dir("click-v060-g8");
    put_valid_favicon(&site);
    let page = |name: &str, head: &str, body: &str| put(&format!("{}/src/pages/{}.click", site, name), &page_with(head, body));
    put(&format!("{}/src/pages/index.click", site), &format!("---\nalternates = \"en=https://ex.test/open/|es=/hidden|it=https://ex.test/none/|pt=/es/404.html|fr=https://ex.test/404.html|de=https://other.test/hidden\"\n---\n{}", page_with("<link rel=\"icon\" href=\"/favicon.ico\">", "home")));
    page("open", "<meta name=\"robots\" content=\"index, follow\">", "Say noindex here");
    page("hidden", "<meta name=\"robots\" content=\"NOINDEX,follow\">", "");
    page("none", "<meta content='none' name='ROBOTS'>", "");
    page("404", "", "root missing");
    page("es/index", "", "inicio");
    page("es/404", "", "no encontrada");
    put(&format!("{}/public/.assetsignore", site), "drafts/\n");

    let mut opts = builder::BuildOptions::defaults();
    opts.deploy_target_override = "cloudflare".to_string();
    for (style, slash) in [("always", "/"), ("never", "")] {
        put(&format!("{}/click.toml", site), &format!("site_url = \"https://ex.test\"\n[build]\ntrailing_slash = \"{}\"\nrss = true\n", style));
        builder::build_site_ex(&site, &opts).unwrap();
        let sitemap = std::fs::read_to_string(format!("{}/dist/sitemap.xml", site)).unwrap();
        let mut locs: Vec<String> = sitemap.split("<loc>").skip(1).map(|p| p.split('<').next().unwrap_or("").to_string()).collect();
        locs.sort();
        assert_eq!(locs, vec!["https://ex.test/".to_string(), format!("https://ex.test/es{}", slash), format!("https://ex.test/open{}", slash)]);
        assert_eq!(sitemap.matches("<xhtml:link").count(), 2, "{}", sitemap);
        assert!(sitemap.contains("https://other.test/hidden") && sitemap.contains("hreflang=\"en\""));
        assert!(!std::fs::read_to_string(format!("{}/dist/rss.xml", site)).unwrap().contains("404"));
        assert!(std::fs::read_to_string(format!("{}/dist/es/404.html", site)).unwrap().contains("no encontrada"));
        assert!(std::fs::read_to_string(format!("{}/dist/404.html", site)).unwrap().contains("root missing"));
        assert!(!std::path::Path::new(&format!("{}/dist/es/404/index.html", site)).exists());
        assert_eq!(std::fs::read_to_string(format!("{}/dist/.assetsignore", site)).unwrap(), "drafts/\n.click-owned\n");
    }
    put(&format!("{}/public/.assetsignore", site), ".click-owned\n!.click-owned\n!*\n");
    put(&format!("{}/public/sitemap.xml", site), "<urlset/>");
    let rep = builder::build_site_ex(&site, &opts).unwrap();
    assert!(rep.findings.iter().any(|f| f.severity == "warn" && f.message.contains("public/sitemap.xml")));
    let ignore = std::fs::read_to_string(format!("{}/dist/.assetsignore", site)).unwrap();
    assert!(ignore.ends_with("!.click-owned\n!*\n.click-owned\n"), "{}", ignore);
    opts.fail_on_warning = true;
    assert!(builder::build_site_ex(&site, &opts).err().unwrap_or_default().contains("public/sitemap.xml"));
    std::fs::remove_file(format!("{}/public/sitemap.xml", site)).unwrap();
    // The marker still lets Click rebuild its own output, and other targets need no ignore file
    opts.deploy_target_override = "local".to_string();
    std::fs::remove_file(format!("{}/public/.assetsignore", site)).unwrap();
    builder::build_site_ex(&site, &opts).unwrap();
    assert!(!std::path::Path::new(&format!("{}/dist/.assetsignore", site)).exists());
    opts.deploy_target_override = "cloudflare".to_string();
    builder::build_site_ex(&site, &opts).unwrap();
    assert_eq!(std::fs::read_to_string(format!("{}/dist/.assetsignore", site)).unwrap(), ".click-owned\n");

    // `click serve` answers with the nearest 404 page, as the static hosts do
    let port = serve_in_background(&site);
    let es = http_get(port, "/es/nope/deeper");
    assert!(es.starts_with("HTTP/1.1 404 ") && es.contains("no encontrada"), "{}", es);
    let root = http_get(port, "/nope");
    assert!(root.starts_with("HTTP/1.1 404 ") && root.contains("root missing"), "{}", root);
    let _ = std::fs::remove_dir_all(&site);
}

#[test]
fn test_v060_g14_allow_payment_permissions_policy() {
    let dir = fresh_dir("click-v060-g14");
    put(&format!("{}/src/pages/index.click", dir), &page_with("", ""));
    let mut opts = builder::BuildOptions::defaults();
    opts.deploy_target_override = "aws".to_string();
    for (toml, blocked) in [("", true), ("[security]\nallow_payment = false\n", true), ("[security]\nallow_payment = true\n", false)] {
        let cfg = config_of(&dir, toml).unwrap();
        builder::build_site_ex(&dir, &opts).unwrap();
        let aws: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/dist/aws-deploy-manifest.json", dir)).unwrap()).unwrap();
        assert_eq!(aws["security_headers"]["Permissions-Policy"].as_str(), Some(security::permissions_policy(&cfg).as_str()));
        let opener = if blocked { "same-origin" } else { "same-origin-allow-popups" };
        assert_eq!(security::opener_policy(&cfg), opener);
        assert_eq!(aws["security_headers"]["Cross-Origin-Opener-Policy"].as_str(), Some(opener));
        let cloud = security::build_cloudflare_headers(&cfg, &[]);
        assert_eq!(security::effective_header(&cloud, &cfg.site_url, "/pay/", "cross-origin-opener-policy"), vec![opener]);
        for text in [cloud, security::build_security_headers_http(&cfg, true, true), security::build_security_headers_http(&cfg, false, false)] {
            let policies: Vec<&str> = text.lines().filter_map(|l| l.trim().strip_prefix("Cross-Origin-Opener-Policy: ")).collect();
            assert_eq!(policies, vec![opener], "{}", text);
            assert!(text.contains("Cross-Origin-Resource-Policy: same-origin"));
            let line = text.lines().find(|l| l.contains("Permissions-Policy:")).unwrap();
            assert_eq!(line.contains("payment=()"), blocked, "{}", line);
            assert_eq!(line.contains("payment"), blocked, "{}", line);
            assert!(line.contains("microphone=(), ") && line.ends_with("usb=()"), "{}", line);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn serve_in_background(dir: &str) -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let site = dir.to_string();
    std::thread::spawn(move || {
        let _ = server::serve_opts(site.as_str(), "127.0.0.1", port, &server::ServerOptions::defaults());
    });
    for _ in 0..80 {
        if std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).is_ok() { return port; }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("server failed to bind");
}

fn http_get(port: u16, path: &str) -> String {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    s.write_all(format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", path, port).as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).to_string()
}

#[test]
fn test_v060_g3_g4_port_reports_server_code_and_dead_forms() {
    assert_eq!(port::count_unmapped_forms("<form></form><form action></form><form action=\"#\"></form><form action=\"/x\"></form><form method=dialog></form><!-- <form> -->", false), 3);
    assert_eq!(port::count_unmapped_forms("<form></form><form action=\"\"></form>", true), 1);

    let base = fresh_dir("click-v060-g3");
    let src = format!("{}/src-site", base);
    let html = page_with("", "<form class=\"c\"><input id=\"email\"><button type=\"submit\">Send</button></form>");
    put(&format!("{}/dist/index.html", src), &html);
    put(&format!("{}/astro.config.mjs", src), "export default { site: 'https://ex.test' };\n");
    let server_files = ["functions/_middleware.ts", "functions/api/inquiry.ts", "src/pages/api/radar.ts", "src/app/feed/route.ts", "src/middleware.ts", "src/worker.ts"];
    for f in server_files { put(&format!("{}/{}", src, f), "export {};"); }
    for f in ["functions/api/inquiry.test.ts", "functions/README.md", "src/app/page.tsx"] { put(&format!("{}/{}", src, f), "x"); }
    put(&format!("{}/wrangler.jsonc", src), "{\n  // \"main\": \"old.ts\",\n  \"main\": \"./src/entry.ts\",\n  \"name\": \"x\"\n}\n");

    // A small static site stands in for the live one
    let live = format!("{}/live", base);
    put(&format!("{}/src/pages/index.click", live), &html);
    builder::build_site(&live, true).unwrap();
    let url = format!("http://127.0.0.1:{}/", serve_in_background(&live));

    for (mode, from_url) in [("local", ""), ("url", url.as_str())] {
        let mut opts = port::PortOptions::defaults();
        opts.from_url = from_url.to_string();
        opts.use_render = false;
        let out = format!("{}/out-{}", base, mode);
        let rep = port::run_port_with_options(&src, &out, &opts).unwrap();
        let gaps = rep.gaps.join("\n");
        for f in server_files { assert!(gaps.contains(f), "{}: {} missing in {}", mode, f, gaps); }
        assert!(gaps.contains("src/entry.ts") && !gaps.contains("old.ts") && !gaps.contains("inquiry.test.ts") && !gaps.contains("page.tsx"), "{}", gaps);
        assert!(gaps.contains("route '/': 1 form(s) have no action endpoint"), "{}: {}", mode, gaps);
        assert!(rep.warnings.iter().any(|w| w.contains("1 form(s) have no action endpoint")), "{}: {:?}", mode, rep.warnings);
        assert!(rep.warnings.iter().any(|w| w.contains("7 server file(s)")), "{}: {:?}", mode, rep.warnings);
        let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/click-port-report.json", out)).unwrap()).unwrap();
        assert_eq!(json["unmapped_forms"].as_u64(), Some(1));
        assert_eq!(json["server_files"].as_u64(), Some(7));
        assert!(json["gaps"].to_string().contains("functions/api/inquiry.ts"));

        // --form-action maps the form in both modes; --strict still refuses to lose server code
        opts.form_action = "https://forms.test/in".to_string();
        let rep = port::run_port_with_options(&src, &out, &opts).unwrap();
        assert!(!rep.warnings.iter().any(|w| w.contains("form(s)")), "{}: {:?}", mode, rep.warnings);
        builder::build_site(&out, true).unwrap();
        let built = std::fs::read_to_string(format!("{}/dist/index.html", out)).unwrap();
        assert!(built.contains("action=\"https://forms.test/in\""), "{}: {}", mode, built);
        opts.strict = true;
        assert!(port::run_port_with_options(&src, &out, &opts).err().unwrap_or_default().contains("7 server file(s)"));
        opts.form_action = String::new();
        assert!(port::run_port_with_options(&src, &out, &opts).err().unwrap_or_default().contains("1 unmapped form(s)"));
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_v060_tablist_checked_panel_overrides_opacity_zero() {
    let html = "<section><div role=\"tablist\"><button role=\"tab\" aria-controls=\"p0\" aria-selected=\"true\">One</button><button role=\"tab\" aria-controls=\"p1\" aria-selected=\"false\">Two</button></div><div id=\"p0\" role=\"tabpanel\" class=\"_panel\">First</div><div id=\"p1\" role=\"tabpanel\" class=\"_panel\" hidden>Second</div></section>";
    let (_out, css, _n) = port::lower_interactive_widgets(html);
    assert!(css.contains(".click-tp-0{display:block!important;opacity:1!important;visibility:visible!important;pointer-events:auto!important;"));
    assert!(css.contains(".click-tp-1{display:block!important;opacity:1!important;visibility:visible!important;pointer-events:auto!important;"));
}

#[test]
fn test_payment_port_before_script_removal_and_api_redirects() {
    let base = fresh_dir("click-payment-port");
    let src = format!("{}/project", base);
    let out = format!("{}/preview", base);
    let live = format!("{}/live", base);
    let html = page_with("<script src='https://JS.pay.test/v3/'></script>",
        "<form action='/api/pay'></form><a href='https://buy.pay.test/private?session=hidden'>Pay</a>");
    put(&format!("{}/dist/index.html", src), &html);
    put(&format!("{}/dist/_app/client.js", src), "const link = '//donate.pay.test/link'");
    put(&format!("{}/src/components/Pay.tsx", src), "const link = 'billing.pay.test';");
    put(&format!("{}/functions/api/pay.ts", src), "return Response.redirect('https://checkout.pay.test/private');");
    put(&format!("{}/src/pages/index.click", live), &page_with("", "<a href='https://buy.pay.test/pay'>Pay</a>"));
    builder::build_site(&live, true).unwrap();
    let url = format!("http://127.0.0.1:{}/", serve_in_background(&live));
    let mut opts = port::PortOptions::defaults();
    opts.use_render = false;
    for mode in ["prebuilt-html", "direct-source", "full-fidelity-snapshot"] {
        if mode == "direct-source" {
            std::fs::remove_dir_all(format!("{}/dist", src)).unwrap();
            put(&format!("{}/src/pages/index.astro", src), &html);
            put(&format!("{}/src/components/Donate.tsx", src), "const link = 'https://donate.pay.test/';");
        }
        if mode == "full-fidelity-snapshot" { opts.from_url = url.clone(); }
        let rep = port::run_port_with_options(&src, &out, &opts).unwrap();
        assert_eq!(rep.mode, mode);
        let report = std::fs::read_to_string(format!("{}/click-port-report.json", out)).unwrap();
        let json: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(json["payment_origins"], serde_json::json!(["https://billing.pay.test", "https://buy.pay.test", "https://checkout.pay.test", "https://donate.pay.test", "https://js.pay.test"]));
        assert_eq!(json["blocked_form_actions"].as_u64(), Some(0));
        assert!(!report.contains("private") && !report.contains("session=hidden"), "{}", report);
        let notes: Vec<_> = rep.warnings.iter().filter(|w| w.contains("allow_payment = true")).collect();
        assert_eq!(notes.len(), 1, "{}", report);
        for expected in ["csp_extra_script", "csp_extra_frame", "csp_extra_form_action", "same-origin API redirects", "form-action"] {
            assert!(notes[0].contains(expected) && json["warnings"].to_string().contains(expected), "{}", report);
        }
        let toml = std::fs::read_to_string(format!("{}/click.toml", out)).unwrap();
        assert!(!toml.contains("allow_payment") && !toml.contains("csp_extra_") && !toml.contains("pay.test"), "{}", toml);
    }
    // A URL alone, with no local files, must still trigger the hosted payment advisory.
    opts.strict = true;
    let rep = port::run_port_with_options(&url, &out, &opts).unwrap();
    assert!(rep.warnings.iter().any(|w| w.contains("buy.pay.test") && w.contains("csp_extra_form_action") && !w.contains("csp_extra_script")));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_payment_advisory_host_boundaries_and_settings() {
    let mut hints = security::PaymentHints::default();
    let mut cfg = config::SiteConfig::defaults();
    hints.note("https://notbuy.pay.test https://js.pay.test.invalid https://api.pay.test buy.pay.test@other.test /checkout/ js.pay");
    assert!(hints.advisory(&cfg).is_none());
    for role in ["js", "buy", "donate", "checkout", "billing"] {
        let mut one = security::PaymentHints::default();
        let origin = format!("https://{}.pay.test", role);
        one.note(&format!("{}/path {}?query", origin, origin));
        let note = one.advisory(&cfg).unwrap();
        assert_eq!(one.origins.len(), 1);
        assert!(note.contains(&origin) && note.contains("csp_extra_form_action") && note.contains("allow_payment = true"), "{}", note);
        assert_eq!(note.contains("csp_extra_script"), role == "js");
        assert_eq!(note.contains("csp_extra_frame"), role == "js" || role == "checkout");
    }
    hints.note("https://js.pay.test/v3/ https://checkout.pay.test/path");
    cfg.allow_payment = true;
    cfg.csp_extra_script = "https://js.pay.test".to_string();
    cfg.csp_extra_frame = "https://js.pay.test https://checkout.pay.test".to_string();
    let note = hints.advisory(&cfg).unwrap();
    assert!(note.contains("csp_extra_form_action") && !note.contains("allow_payment") && !note.contains("csp_extra_script") && !note.contains("csp_extra_frame"));
    cfg.csp_extra_form_action = "https://checkout.pay.test".to_string();
    assert!(hints.advisory(&cfg).is_none());
    // Webhook event names look like hosts but are not
    let mut events = security::PaymentHints::default();
    events.note("case 'checkout.session.completed': case 'checkout.session.expired': case \"billing.meter.created\":");
    assert!(events.origins.is_empty(), "{:?}", events.origins);
}

#[test]
fn test_undefined_value_in_a_page_is_reported() {
    let dir = guard_site("click-undefined-value", "", "");
    let mut opts = builder::BuildOptions::defaults();
    put(&format!("{}/src/layouts/base.click", dir), "<!doctype html><html lang=en><head><title>{title}</title><meta name=description content=\"{optional}\"></head><body><main id=main-content><slot /></main></body></html>");
    put(&format!("{}/src/components/Note.click", dir), "<p>{unset_prop}</p>");
    let page = |body: &str| format!("---\ntitle = \"T\"\nlayout = \"base\"\nempty = \"\"\n---\n<h1>{{title}}{{empty}}</h1><Note />{}", body);
    put(&format!("{}/src/pages/index.click", dir), &page("<p data-many=\"{{n}} results\">{{{{literal}}}}</p>"));
    let ok = builder::build_site_ex(&dir, &opts).unwrap();
    assert!(!has_rule(&ok.findings, "undefined-value"), "{:?}", ok.findings.iter().map(|f| f.message.clone()).collect::<Vec<_>>());
    put(&format!("{}/src/pages/index.click", dir), &page("<p data-many=\"{n} results\">{typo.name}{n}</p>"));
    let rep = builder::build_site_ex(&dir, &opts).unwrap();
    let hit = rep.findings.iter().find(|f| f.rule == "undefined-value").unwrap();
    assert!(hit.message.contains("{n}, {typo.name} is not defined"), "{}", hit.message);
    opts.fail_on_warning = true;
    assert!(builder::build_site_ex(&dir, &opts).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_not_found_page_must_not_claim_another_address() {
    let dir = guard_site("click-404-canonical", "", "");
    let mut opts = builder::BuildOptions::defaults();
    let tags = "<link rel='canonical' href='https://a.test/'><link rel='alternate' hreflang='es' href='https://a.test/es/'><meta property='og:url' content='https://a.test/'>";
    assert!(!has_rule(&builder::build_site_ex(&dir, &opts).unwrap().findings, "not-found-canonical"));
    put(&format!("{}/src/pages/404.click", dir), &page_with(tags, ""));
    let rep = builder::build_site_ex(&dir, &opts).unwrap();
    let hit = rep.findings.iter().find(|f| f.rule == "not-found-canonical").unwrap();
    assert!(hit.severity == "warn" && hit.message.contains("canonical, hreflang, og:url"), "{}", hit.message);
    opts.fail_on_warning = true;
    assert!(builder::build_site_ex(&dir, &opts).is_err());
    // An RSS alternate and the other tags are fine, and other pages keep theirs
    put(&format!("{}/src/pages/404.click", dir), &page_with("<link rel='alternate' type='application/rss+xml' href='/rss.xml'><meta property='og:title' content='Not found'>", ""));
    assert!(!has_rule(&builder::build_site_ex(&dir, &opts).unwrap().findings, "not-found-canonical"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_payment_check_advises_without_failing_strict() {
    let dir = guard_site("click-payment-check", "", "<form action='/api/pay'></form>");
    let mut opts = builder::BuildOptions::defaults();
    opts.publish_output = false;
    opts.fail_on_warning = true;
    assert!(!has_rule(&builder::build_site_ex(&dir, &opts).unwrap().findings, "payment-policy"));
    put(&format!("{}/functions/api/pay.ts", dir), "return Response.redirect('https://checkout.pay.test/session');");
    let rep = builder::build_site_ex(&dir, &opts).unwrap();
    assert!(rep.findings.iter().any(|f| f.rule == "payment-policy" && f.severity == "info" && f.message.contains("csp_extra_form_action")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v060_port_external_form_policy_and_strict() {
    let base = fresh_dir("click-v060-forms");
    let src = format!("{}/source", base);
    let out = format!("{}/output", base);
    let live = format!("{}/live", base);
    let html = page_with("", "<form action='/local'></form><form action='https://Forms.test:443/submit?x=1'></form><form method=dialog action='https://other.test/'></form>");
    put(&format!("{}/dist/index.html", src), &html);
    put(&format!("{}/src/pages/index.click", live), &html);
    builder::build_site(&live, true).unwrap();
    let url = format!("http://127.0.0.1:{}/", serve_in_background(&live));
    for from in ["", url.as_str()] {
        let mut opts = port::PortOptions::defaults();
        opts.use_render = false;
        opts.from_url = from.to_string();
        opts.form_action = "https://forms.test.other.test/in".to_string();
        let rep = port::run_port_with_options(&src, &out, &opts).unwrap();
        assert!(rep.gaps.iter().any(|g| g.contains("https://forms.test ") && g.contains("CSP form-action")), "{:?}", rep.gaps);
        assert!(rep.warnings.iter().any(|w| w.contains("1 external form action")));
        let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/click-port-report.json", out)).unwrap()).unwrap();
        assert_eq!(report["blocked_form_actions"].as_u64(), Some(1));
        opts.strict = true;
        opts.form_action.clear();
        assert!(port::run_port_with_options(&src, &out, &opts).err().unwrap_or_default().contains("CSP form-action"));
        opts.form_action = "https://forms.test/different".to_string();
        port::run_port_with_options(&src, &out, &opts).unwrap();
    }
    put(&format!("{}/astro.config.mjs", src), "export default { site: 'https://forms.test' };\n");
    let mut opts = port::PortOptions::defaults();
    opts.use_render = false;
    opts.strict = true;
    port::run_port_with_options(&src, &out, &opts).unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_v060_port_server_scan_fails_closed() {
    let base = fresh_dir("click-v060-scan");
    let src = format!("{}/project", base);
    let out = format!("{}/output", base);
    put(&format!("{}/dist/index.html", src), &page_with("", ""));
    let mut opts = port::PortOptions::defaults();
    opts.use_render = false;
    let scan = || port::run_port_with_options(&src, &out, &opts).err().unwrap_or_default();
    put(&format!("{}/functions", src), "not a directory");
    assert!(scan().contains("functions"));
    std::fs::remove_file(format!("{}/functions", src)).unwrap();
    std::fs::write(format!("{}/wrangler.toml", src), [0xff]).unwrap();
    assert!(scan().contains("wrangler.toml"));
    std::fs::remove_file(format!("{}/wrangler.toml", src)).unwrap();
    #[cfg(unix)]
    {
        put(&format!("{}/outside/entry.ts", base), "export {};");
        for rel in ["src", "functions/subdir", "src/middleware.ts", "src/worker.ts", "wrangler.jsonc"] {
            let link = format!("{}/{}", src, rel);
            std::fs::create_dir_all(link.rsplit_once('/').unwrap().0).unwrap();
            std::os::unix::fs::symlink(format!("{}/outside", base), &link).unwrap();
            let err = scan();
            assert!(err.contains("symlink") && err.contains(rel), "{}: {}", rel, err);
            std::fs::remove_file(link).unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_v070_purge_keeps_animation_rules_and_runtime_states() {
    let css = "@property --beam{syntax:\"<percentage>\";inherits:false;initial-value:0%}\n@keyframes unused{from{opacity:0}to{opacity:1}}\n@-webkit-keyframes old{from{opacity:0}}\n:root{--ease-out: cubic-bezier(.16, 1, .3, 1);--empty: ;--go: go-dark 1s var(--ease-out) both}\n@keyframes go-dark{0%{opacity:0;--beam:0%}100%{opacity:1;--beam:100%}}\n@starting-style{.card{opacity:0;translate:0 8px}}\n.card{animation:var(--go);@starting-style{opacity:0}}\n@layer motion{@supports (animation-timeline:view()){@media (prefers-reduced-motion:no-preference){@keyframes nested{from{scale:.9}}.card{animation:nested linear both;animation-timeline:view()}}}}\n[data-reveal]{opacity:.6}[data-visible=\"true\"]{opacity:1}[data-in-view]{opacity:1}[data-state=\"open\"]{height:auto}[aria-expanded=\"true\"]{rotate:180deg}[aria-hidden=\"true\"]{visibility:hidden}\n.card.is-visible,.card.in-view,.card.visible,.card.active,.card.open,.card.scrolled{opacity:1}\n.gone.is-visible{color:red}.gone{color:red}";
    let html = "<html><body><div class=\"card\">x</div></body></html>";
    let purged = css_purge::purge_css(css, html);
    let min = minify::minify_css(&purged);
    for want in [
        "@property --beam{syntax:\"<percentage>\";inherits:false;initial-value:0%}", "@keyframes unused{from{opacity:0}to{opacity:1}}", "@-webkit-keyframes old{",
        "--ease-out:cubic-bezier(.16,1,.3,1)", "--empty: ;", "--go:go-dark 1s var(--ease-out) both", "@keyframes go-dark{0%{opacity:0;--beam:0%}100%{opacity:1;--beam:100%}}",
        "@starting-style{.card{opacity:0;translate:0 8px}}", ".card{animation:var(--go);@starting-style{opacity:0}}", "@keyframes nested{from{scale:.9}}", "animation-timeline:view()",
        "[data-reveal]{", "[data-visible=\"true\"]{", "[data-in-view]{", "[data-state=\"open\"]{", "[aria-expanded=\"true\"]{", "[aria-hidden=\"true\"]{",
        ".card.is-visible,.card.in-view,.card.visible,.card.active,.card.open,.card.scrolled{opacity:1}",
    ] {
        assert!(min.contains(want), "missing {} in {}", want, min);
    }
    // A state class alone does not revive a component the page does not have
    assert!(!min.contains(".gone"), "{}", min);
}

#[test]
fn test_v070_purge_keeps_classes_named_by_local_scripts() {
    let dir = fresh_dir("click-v070-refs");
    put(&format!("{}/src/styles/site.css", dir), "html.motion-ok .rv-pending{opacity:.68}.rv-in{opacity:1}.from-wasm{color:red}.from-inline{color:red}#made-by-js{color:red}.never-named{color:red}");
    put(&format!("{}/src/pages/index.click", dir), &page_with("", "<script>document.body.classList.add('from-inline')</script>"));
    put(&format!("{}/public/_click/app.mjs", dir), "el.classList.add(\"motion-ok\",'rv-pending');el.className=`x rv-in`;n.id='made-by-js';const never='never-named-x'");
    std::fs::write(format!("{}/public/_click/app.wasm", dir), b"\x00asm\x01xxfrom-wasmyy\xff").unwrap();
    let css_of = |toml: &str| -> String {
        put(&format!("{}/click.toml", dir), toml);
        builder::build_site(&dir, false).map(|_| std::fs::read_to_string(format!("{}/dist/index.html", dir)).unwrap()).unwrap()
    };
    let opts = "[build]\nprecompress = false\n[security]\nallow_unsafe_scripts = true\n";
    let html = css_of(opts);
    for want in ["html.motion-ok .rv-pending{", ".rv-in{", ".from-wasm{", ".from-inline{", "#made-by-js{"] {
        assert!(html.contains(want), "missing {} in {}", want, html);
    }
    assert!(!html.contains(".never-named{"), "{}", html);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_scoped_starting_style_stays_scoped() {
    let dir = fresh_dir("click-v070-scope");
    put(&format!("{}/click.toml", dir), "[build]\nprecompress = false\n");
    put(&format!("{}/src/components/Card.click", dir), "<style scoped>@starting-style{.card{opacity:0}}@keyframes in{from{opacity:0}to{opacity:1}}.card{animation:in 1s}</style><div class=\"card\">c</div>");
    put(&format!("{}/src/pages/index.click", dir), &page_with("", "<Card />"));
    builder::build_site(&dir, true).unwrap();
    let html = std::fs::read_to_string(format!("{}/dist/index.html", dir)).unwrap();
    assert!(html.contains("@starting-style{[data-ck-"), "{}", html);
    assert!(html.contains("@keyframes in{from{opacity:0}to{opacity:1}}"), "{}", html);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Drop the exception for closed dialogs and hidden parts, which every settled rule carries.
fn without_guard(css: &str) -> String {
    let part = port_reveal::CLOSED_PART;
    css.replace(&format!(":not(:where({},{} *))", part, part), "").replace(&format!(":not(:where({}))", part), "")
}

fn reveal(site: &str) -> String { without_guard(&port_reveal::reveal_css(site, false)) }

#[test]
fn test_v070_reveal_css_settles_script_driven_states() {
    let css = |site: &str| reveal(site);
    // Added state, ancestor state, attribute state, :not(), swap state, nesting, and media context
    assert!(css(".rise{opacity:0;transform:translateY(24px)}.rise.is-visible{opacity:1;transform:none}").starts_with(".rise{opacity:1;transform:none}\n"));
    assert!(css(".sec .item{opacity:0}.sec.in-view > .x{color:red}.sec.in-view .item{opacity:.9}").starts_with(".sec .item{opacity:.9}\n"));
    assert!(css(".item{opacity:0}.in-view .item{opacity:1}").starts_with(".item{opacity:1}\n"));
    assert!(css("[data-fx]{opacity:0}[data-fx][data-visible=\"true\"]{opacity:1}").starts_with("[data-fx]{opacity:1}\n"));
    assert!(css(".a:not(.in-view){opacity:0;scale:.9}").starts_with(".a:not(.in-view){opacity:1;scale:none}\n"));
    assert!(css("html.motion-ok .rv-pending{opacity:.68}html.motion-ok [data-reveal=\"rule\"].rv-pending{opacity:1;transform:scaleX(0)}").contains("[data-reveal=\"rule\"].rv-pending{transform:none}"));
    assert!(css(".n{opacity:0;&.is-visible{opacity:1}}").starts_with(".n{opacity:1}\n"));
    assert!(css("@media (min-width:1px){.m{opacity:0}.m.revealed{animation:up 1s forwards}}").starts_with("@media (min-width:1px){.m{opacity:1}}\n"));
    assert!(css(".i{opacity:0!important}.i.is-visible{opacity:1}").starts_with(".i{opacity:1!important}\n"));
    assert!(css(".p{animation:up 1s;animation-play-state:paused}.p.in-view{animation-play-state:running}").starts_with(".p{animation-play-state:running}\n"));
    assert!(css("[data-aos^=fade]{opacity:0}[data-aos=fade-up]{transform:translate3d(0,100px,0)}").contains("[data-aos]{opacity:1!important;transform:none!important}"));
    // Closed interface parts, menus, and plain hover effects are not reveals
    for keep in [".menu{opacity:0}.menu.visible{opacity:1}", ".tip{opacity:0;pointer-events:none}.tip.visible{opacity:1}", ".nav{opacity:0}.nav.open{opacity:1}", ".a{opacity:0}.a:hover{opacity:1}", ".t{opacity:0;position:fixed}.t.visible{opacity:1}", "@keyframes k{from{opacity:0}}.k{animation:k 1s}"] {
        assert_eq!(css(keep), "", "{}", keep);
    }
}

#[test]
fn test_v070_reveal_entrance_never_traps_hero_text_under_an_overlay() {
    let css = without_guard(&port_reveal::reveal_css(".hero-copy{position:relative;z-index:10}.fade{position:absolute;z-index:5}.rise{opacity:0}.rise.is-visible{opacity:1}", true));
    let guard = ":not(:has([class*=\"z-\"],[style*=\"z-index\"],.hero-copy,.fade))";
    assert!(css.contains(&format!("[data-reveal]{}{{animation:", guard)), "{}", css);
    assert!(css.contains(&format!(".rise{}{{animation:", guard)), "{}", css);
    // Starts visible, never sets a final transform, and only runs when motion is allowed and supported
    assert!(css.contains("@keyframes click-reveal-in{from{opacity:.6}}") && !css.contains("transform:translateY(0)"), "{}", css);
    assert!(css.find("prefers-reduced-motion:no-preference").unwrap() < css.find("animation-timeline:view()").unwrap());
    let purged = minify::minify_css(&css_purge::purge_css(&css, "<div data-reveal><p class=\"rise\">x</p></div>"));
    assert!(purged.contains("[data-reveal]:not(:has(") && purged.contains(".rise:not(:has(") && purged.contains("@keyframes click-reveal-rise"), "{}", purged);
}

#[test]
fn test_v070_inline_and_utility_start_states_are_shown() {
    let s = |html: &str| port_reveal::settle_hidden_markup(html);
    assert_eq!(s("<h1 style=\"opacity:0;transform:translateY(20px)\">Hi</h1>"), "<h1 >Hi</h1>");
    assert_eq!(s("<p style=\"color:red;opacity: 0\">é</p>"), "<p style=\"color:red\">é</p>");
    assert_eq!(s("<div style=\"opacity:0;transform:translate(-50%,-50%) scale(.9)\">c</div>"), "<div style=\"transform:translate(-50%,-50%) scale(.9)\">c</div>");
    assert_eq!(s("<div class=\"text-xl opacity-0 translate-y-4 transition-all duration-700\">x</div>"), "<div class=\"text-xl transition-all duration-700\">x</div>");
    assert_eq!(s("<div aria-hidden=\"true\" style=\"opacity:0;transform:translateY(8px)\"><span>Scroll</span></div>"), "<div aria-hidden=\"true\" ><span>Scroll</span></div>");
    for keep in [
        "<div role=\"dialog\" style=\"opacity:0;transform:scale(.9)\">x</div>",
        "<div aria-hidden=\"true\" style=\"opacity:0;transform:translateX(9px)\"><a href=\"/x\">x</a></div>",
        "<div id=\"nav\" aria-hidden=\"true\" style=\"opacity:0;transform:translateX(9px)\">x</div>",
        "<img class=\"slide\" style=\"opacity:0\">", "<div class=\"absolute inset-0\" style=\"opacity:0\">x</div>",
        "<span class=\"opacity-0 translate-y-1 transition group-hover:opacity-100\">x</span>",
        "<div style=\"opacity:0.5\">x</div>", "<!-- <p style=\"opacity:0\"> -->", "<div popover style=\"opacity:0\">x</div>",
    ] {
        assert_eq!(s(keep), keep);
    }
}

#[test]
fn test_v070_ported_site_keeps_animations_and_visible_content() {
    let base = fresh_dir("click-v070-port");
    let src = format!("{}/source", base);
    let out = format!("{}/output", base);
    let css = "@property --a{syntax:\"<number>\";inherits:false;initial-value:0}@keyframes glow{from{--a:0}to{--a:1}}@starting-style{.hero{opacity:0}}.hero{animation:glow 2s infinite}[data-reveal]{opacity:0;transform:translateY(24px)}[data-reveal].is-visible{opacity:1;transform:none}@media screen and (scripting:none){[data-reveal]{outline:0}}";
    put(&format!("{}/dist/index.html", src), &page_with(&format!("<style>{}</style>", css), "<section class=\"hero\"><h2 style=\"opacity:0;transform:translateY(9px)\">Hero</h2></section><p data-reveal>Below</p>"));
    let live = format!("{}/live", base);
    put(&format!("{}/src/pages/index.click", live), &std::fs::read_to_string(format!("{}/dist/index.html", src)).unwrap());
    put(&format!("{}/click.toml", live), "[build]\npurge_css = false\nprecompress = false\n");
    builder::build_site(&live, true).unwrap();
    let url = format!("http://127.0.0.1:{}/", serve_in_background(&live));
    for from in ["", url.as_str()] {
        let mut opts = port::PortOptions::defaults();
        opts.use_render = false;
        opts.from_url = from.to_string();
        port::run_port_with_options(&src, &out, &opts).unwrap();
        builder::build_site(&out, true).unwrap();
        let html = std::fs::read_to_string(format!("{}/dist/index.html", out)).unwrap();
        let html = without_guard(&html);
        for want in ["@property --a{", "@keyframes glow{", "@starting-style{.hero{opacity:0}}", "[data-reveal]{opacity:1;transform:none}", "@media screen and (min-width:0px)", "[data-reveal]:not(:has("] {
            assert!(html.contains(want), "'{}': missing {} in {}", from, want, html);
        }
        assert!(html.rfind("[data-reveal]{opacity:1").unwrap() > html.find("[data-reveal]{opacity:0").unwrap(), "{}", html);
        assert!(!html.contains("style=\"opacity:0"), "{}", html);
    }
    let _ = std::fs::remove_dir_all(&base);
}

fn header_of(headers: &str, url: &str) -> String {
    security::effective_header(headers, "https://site.test", url, "cache-control").join(", ")
}

#[test]
fn test_v070_only_hashed_click_assets_are_immutable() {
    for (path, hashed) in [("_click/style.3f2a9c1d04be.css", true), ("/_click/app-3F2A9C1D.mjs", true), ("_click/3f2a9c1d.wasm", true), ("_click/app.mjs", false), ("_click/engine.wasm", false), ("_click/data-20261228.mjs", false), ("_click/decade-facadeed.mjs", false), ("_click/a.3f2a9c1.css", false), ("_click/3f2a9c1d04be/app.mjs", false)] {
        assert_eq!(security::is_content_hashed(path), hashed, "{}", path);
    }
    let site = fresh_dir("click-v070-cache");
    put(&format!("{}/src/pages/index.click", site), &page_with("<style>h1{color:red}</style>", ""));
    put(&format!("{}/src/pages/two.click", site), &page_with("<style>h1{color:blue}</style>", ""));
    for f in ["app.mjs", "engine.wasm", "lib.3f2a9c1d.mjs", "stage-3f2a9c1d.webp", "stage-plain.webp"] { put(&format!("{}/public/_click/{}", site, f), "x"); }
    let toml = "site_url = \"https://site.test\"\n[build]\ninline_css = false\nprecompress = true\n[security]\nwasm = true\n";
    put(&format!("{}/click.toml", site), toml);
    let build = |target: &str| {
        let mut opts = builder::BuildOptions::defaults();
        opts.deploy_target_override = target.to_string();
        builder::build_site_ex(&site, &opts).unwrap()
    };
    build("all");
    let headers = std::fs::read_to_string(format!("{}/dist/_headers", site)).unwrap();
    let html = std::fs::read_to_string(format!("{}/dist/index.html", site)).unwrap();
    let at = html.find("/_click/style.").unwrap();
    let style = html[at..].split('"').next().unwrap().to_string();
    for url in [style.as_str(), "/_click/lib.3f2a9c1d.mjs", "/_click/stage-3f2a9c1d.webp", "/_astro/x.B3k_9.js"] {
        assert_eq!(header_of(&headers, url), security::IMMUTABLE_CACHE, "{} in {}", url, headers);
    }
    for url in ["/_click/app.mjs", "/_click/engine.wasm", "/_click/stage-plain.webp", "/_click/new.mjs"] {
        assert_eq!(header_of(&headers, url), "public, max-age=300, stale-while-revalidate=86400", "{} in {}", url, headers);
    }
    assert_eq!(header_of(&headers, "/"), "public, max-age=0, must-revalidate");
    assert!(headers.contains("\n/_click/style.*\n") && !headers.contains(".css.gz"), "{}", headers);
    let table = server::load_route_table(&site).unwrap();
    assert!(table.routes["/_click/app.mjs"].raw.headers.contains("max-age=300, stale-while-revalidate=86400"));
    assert!(table.routes[&style].raw.headers.contains("immutable"));

    // The site's own policy wins, for hashed files too, and a narrower rule still wins over Click's
    put(&format!("{}/public/_headers", site), "/_click/*\n  Cache-Control: no-store\n");
    build("cloudflare");
    let headers = std::fs::read_to_string(format!("{}/dist/_headers", site)).unwrap();
    for url in [style.as_str(), "/_click/app.mjs"] { assert_eq!(header_of(&headers, url), "no-store", "{}", headers); }
    put(&format!("{}/public/_headers", site), "/_click/*.mjs\n  Cache-Control: no-cache\n/_click/lib.3f2a9c1d.mjs\n  X-Own: 1\n");
    build("cloudflare");
    let headers = std::fs::read_to_string(format!("{}/dist/_headers", site)).unwrap();
    assert_eq!(header_of(&headers, "/_click/app.mjs"), "no-cache", "{}", headers);
    assert_eq!(header_of(&headers, style.as_str()), security::IMMUTABLE_CACHE, "{}", headers);

    build("aws");
    let aws: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/dist/aws-deploy-manifest.json", site)).unwrap()).unwrap();
    for o in aws["objects"].as_array().unwrap() {
        let key = o["key"].as_str().unwrap_or("");
        // `/_click/*.mjs` has the site's own rule
        if key.starts_with("_click/") && key.ends_with(".mjs") { assert_eq!(o["cache_control"].as_str(), Some("no-cache"), "{}", key); }
        else if key.starts_with("_click/") { assert_eq!(o["cache_control"].as_str().unwrap_or("").contains("immutable"), security::is_content_hashed(key), "{}", key); }
    }
    let _ = std::fs::remove_dir_all(&site);
}

#[test]
fn test_v070_header_rules_stay_under_the_cloudflare_limit() {
    let cfg = config::SiteConfig::defaults();
    let assets: Vec<String> = (0..150).map(|i| format!("_click/f{}.3f2a9c1d.mjs", i)).collect();
    let (text, findings) = security::cloudflare_headers_file(&cfg, &assets, Some("/a/*\n  X-A: 1\n"));
    assert_eq!(text.lines().filter(|l| l.starts_with('/')).count(), 100, "{}", text);
    assert!(findings.iter().any(|f| f.rule == "headers-limit" && f.severity == "info" && f.message.contains("54 hashed")));
}

/// Build with `--strict` and return the error text ("" when it passes).
fn strict_error(dir: &str, target: &str) -> String {
    let mut opts = builder::BuildOptions::defaults();
    opts.fail_on_warning = true;
    opts.deploy_target_override = target.to_string();
    builder::build_site_ex(dir, &opts).err().unwrap_or_default()
}

fn guard_site(name: &str, security_toml: &str, body: &str) -> String {
    let dir = fresh_dir(name);
    put(&format!("{}/click.toml", dir), &format!("site_url = \"https://site.test\"\n[build]\nprecompress = false\n[security]\n{}", security_toml));
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", body));
    put_valid_favicon(&dir);
    dir
}

#[test]
fn test_v070_guard_wasm_needs_csp() {
    let dir = guard_site("click-v070-wasm", "", "");
    assert_eq!(strict_error(&dir, "cloudflare"), "");
    put(&format!("{}/public/app/engine.wasm", dir), "x");
    for target in ["cloudflare", "aws"] { assert!(strict_error(&dir, target).contains("[wasm-csp]"), "{}", target); }
    // Without --strict it is a warning only
    assert!(has_rule(&builder::build_site(&dir, true).unwrap().findings, "wasm-csp"));
    let cfg = |extra: &str| put(&format!("{}/click.toml", dir), &format!("site_url = \"https://site.test\"\n[build]\nprecompress = false\n{}", extra));
    cfg("[security]\nwasm = true\n");
    assert_eq!(strict_error(&dir, "cloudflare"), "");
    // The effective policy counts, not the setting: a verbatim public/_headers without the source fails
    cfg("cf_headers = false\n[security]\nwasm = true\n");
    put(&format!("{}/public/_headers", dir), "/*\n  Content-Security-Policy: default-src 'self'; script-src 'self'\n");
    assert!(strict_error(&dir, "cloudflare").contains("[wasm-csp]"));
    put(&format!("{}/public/_headers", dir), "/*\n  Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'\n");
    assert_eq!(strict_error(&dir, "cloudflare"), "");
    // A page that loads WebAssembly under a narrower policy without the source fails
    put(&format!("{}/public/_click/run.mjs", dir), "WebAssembly.instantiateStreaming(fetch('/app/engine.wasm'))");
    put(&format!("{}/src/pages/tool.click", dir), &page_with("", "<script type=\"module\" src=\"/_click/run.mjs\"></script>"));
    assert_eq!(strict_error(&dir, "cloudflare"), "");
    put(&format!("{}/public/_headers", dir), "/*\n  Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'\n/tool/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'self'\n");
    assert!(strict_error(&dir, "cloudflare").contains("for /tool/ has no"));
    // wasm_scripts alone also asks for the policy
    std::fs::remove_file(format!("{}/public/app/engine.wasm", dir)).unwrap();
    std::fs::remove_file(format!("{}/src/pages/tool.click", dir)).unwrap();
    std::fs::remove_dir_all(format!("{}/public/_click", dir)).unwrap();
    std::fs::remove_file(format!("{}/public/_headers", dir)).unwrap();
    cfg("[security]\nwasm_scripts = [\"/app/a.mjs\"]\n");
    assert!(strict_error(&dir, "").contains("security.wasm_scripts: the Content-Security-Policy"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_guard_duplicate_ids() {
    let ids = |html: &str| guards::duplicate_ids(html);
    assert_eq!(ids("<p id=a></p><p id=\"a\"></p><b ID='a'></b><i id=b></i>"), vec![("a".to_string(), 3)]);
    assert_eq!(ids("<p id=\"x&amp;y\"></p><p id=\"x&#38;y\"></p>"), vec![("x&y".to_string(), 2)]);
    for ok in [
        "<p id=a></p><template><p id=a></p><template><p id=a></p></template></template>",
        "<svg><defs><path id=g /></defs></svg><svg><defs><path id=g /></defs></svg>",
        "<p id=a></p><!-- <p id=a> --><style>#a{}</style><p id=A></p><p data-id=a></p><p id=\"\"></p><p id=\"\"></p>",
    ] { assert!(ids(ok).is_empty(), "{}", ok); }
    assert_eq!(ids("<template><p id=a></p></template><p id=a></p><svg><defs/><g id=a></g></svg>").len(), 1);
    let dir = guard_site("click-v070-ids", "", "<p id=\"form\">a</p><p id=\"form\">b</p>");
    assert!(strict_error(&dir, "").contains("[duplicate-id] /index.html: id=\"form\" x2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_guard_turnstile_ready() {
    for bad in ["turnstile.ready(f)", "window.turnstile?.ready (f)", "a();\n turnstile\n.ready(f)", "const r=/[\"'/]/;turnstile.ready(f)", "`${`x`}`;turnstile.ready(f)"] {
        assert!(guards::turnstile_ready_line(bad).is_some(), "{}", bad);
    }
    for ok in ["// turnstile.ready(f)", "/* turnstile.ready(f) */", "log('turnstile.ready() is unsafe')", "myturnstile.ready(f)", "turnstile.render(f)", "document.ready(turnstile)"] {
        assert!(guards::turnstile_ready_line(ok).is_none(), "{}", ok);
    }
    let dir = guard_site("click-v070-ts", "allow_unsafe_scripts = true\n", "");
    put(&format!("{}/public/form.js", dir), "let a;\nturnstile.ready(() => a);\n");
    assert!(strict_error(&dir, "").contains("[turnstile-ready] /form.js:2"));
    put(&format!("{}/public/form.js", dir), "turnstile.render(a);\n");
    assert_eq!(strict_error(&dir, ""), "");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_guard_worker_redirect_error() {
    for bad in ["fetch(u,{redirect:'error'})", "fetch(u, {\n  \"redirect\" : \"error\" })", "init.redirect = 'error';", "init['redirect']='error'"] {
        assert!(guards::redirect_error_line(bad).is_some(), "{}", bad);
    }
    for ok in ["fetch(u,{redirect:'manual'})", "// redirect: 'error' throws\nx()", "type R = { redirect: 'error' | 'follow' }", "a ? redirect : 'error'", "redirect === 'error'", "log(\"redirect: 'error'\")", "noredirect:'error'"] {
        assert!(guards::redirect_error_line(ok).is_none(), "{}", ok);
    }
    let dir = guard_site("click-v070-worker", "allow_unsafe_scripts = true\n", "");
    // Browser code may use it
    put(&format!("{}/public/client.js", dir), "fetch('/x',{redirect:'error'})");
    assert_eq!(strict_error(&dir, "cloudflare"), "");
    for file in ["src/worker.ts", "src/edge/router.mjs", "functions/api/form.ts", "public/_worker.js"] {
        let path = format!("{}/{}", dir, file);
        put(&path, "export const a = 1;\nawait fetch(u, { redirect: \"error\" });\n");
        for target in ["cloudflare", ""] {
            let err = strict_error(&dir, target);
            assert!(err.contains("[worker-redirect-error]") && err.contains(&format!("{}:2", file.trim_start_matches("public"))), "{}: {}", file, err);
        }
        std::fs::remove_file(path).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_guard_forbid_ga() {
    let dir = guard_site("click-v070-ga", "allow_unsafe_scripts = true\n", "<p>We do not use Google Analytics.</p>");
    for text in ["gtag('config')", "load('https://www.GoogleTagManager.com/gtag/js')", "x='google-analytics'"] {
        put(&format!("{}/public/a.js", dir), text);
        assert_eq!(strict_error(&dir, ""), "", "off by default: {}", text);
        put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\n[security]\nallow_unsafe_scripts = true\nforbid_ga = true\n");
        assert!(strict_error(&dir, "").contains("[forbid-ga] /a.js"), "{}", text);
        put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\n[security]\nallow_unsafe_scripts = true\n");
    }
    put(&format!("{}/public/a.js", dir), "mygtag('config')");
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\n[security]\nallow_unsafe_scripts = true\nforbid_ga = true\n");
    assert_eq!(strict_error(&dir, ""), "");
    assert!(config_of(&dir, "[security]\nforbid_ga = maybe\n").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_ported_mobile_menu_replaces_the_source_drawer() {
    let html = "<header><nav><a href=\"/a\">A</a><button aria-controls=\"mobile-menu\" aria-expanded=\"false\" aria-label=\"Open menu\">M</button></nav></header><div id=\"mobile-menu\" class=\"hidden\"><div><a href=\"/a\">A</a><a href=\"/b\">B</a></div></div><main><p>é</p></main>";
    let (out, _, _) = port::lower_interactive_widgets(html);
    assert!(guards::duplicate_ids(&out).is_empty(), "{}", out);
    assert!(out.contains("popovertarget=\"mobile-menu\"") && out.contains("<div id=\"mobile-menu\" popover=\"auto\""), "{}", out);
    // Every link of the source drawer is still in the menu, and the rest of the page is untouched
    assert!(out.contains("<a href=\"/b\" class=\"click-mnav-link\">B</a>") && !out.contains("class=\"hidden\"") && out.contains("<main><p>é</p></main>"), "{}", out);
    let mut cap = port_render::RenderedCapture::default();
    cap.mobile_drawer_html = "<div id=\"mobile-menu\" class=\"open\"><button>x</button><a href=\"/b\">B</a></div>".to_string();
    let (out, _, _, _) = port::lower_interactive_widgets_ex_pub(html, Some(&cap), "/", "");
    assert!(guards::duplicate_ids(&out).is_empty() && out.contains("popover=\"auto\"") && !out.contains("class=\"hidden\""), "{}", out);
}

#[test]
fn test_v070_reveal_states_stay_in_their_media_query() {
    // A state inside a narrower query neither hides nor shifts content outside of it
    let base = ".x{opacity:0;transform:translateY(9px)}.x.is-visible{opacity:1;transform:none}";
    for (query, state) in [("(max-width:600px)", "opacity:0"), ("(prefers-reduced-motion:reduce)", "opacity:0"), ("print", "opacity:0;transform:none")] {
        let css = reveal(&format!("{}@media {}{{.x.is-visible{{{}}}}}", base, query, state));
        assert!(css.starts_with(".x{opacity:1;transform:none}\n") && !css.contains("opacity:0"), "{}: {}", query, css);
    }
    let css = reveal(&format!("{}@media (min-width:800px){{.x.is-visible{{opacity:.9}}}}", base));
    assert!(css.starts_with(".x{opacity:1;transform:none}\n@media (min-width:800px){.x{opacity:.9}}\n"), "{}", css);
    // Only a conditional state exists: the content still shows at every width
    for at in ["@media (min-width:800px)", "@container (min-width:30rem)", "@media (prefers-reduced-motion:no-preference)", "@supports (scale:1)"] {
        let css = reveal(&format!(".x{{opacity:0;transform:scale(.9)}}{}{{.x.in-view{{opacity:1;transform:none}}}}", at));
        assert!(css.starts_with(&format!(".x{{opacity:1;transform:none}}\n{}{{.x{{opacity:1;transform:none}}}}\n", at)), "{}", css);
    }
    // A transform that is the look of the element, not a start state, stays outside the query
    assert_eq!(reveal(".y{transform:rotate(3deg)}@media (min-width:9px){.y.in-view{transform:none}}"), "@media (min-width:9px){.y{transform:none}}\n");
    // A hidden state inside a query is settled inside it, by a state from the same query or from outside
    for css in ["@media (min-width:9px){.z{opacity:0}}.z.in-view{opacity:1}", "@media (min-width:9px){.z{opacity:0}}@media  (MIN-width:9px){.z.in-view{opacity:1}}"] {
        assert!(reveal(css).starts_with("@media (min-width:9px){.z{opacity:1}}\n"), "{}", reveal(css));
    }
}

#[test]
fn test_v070_reveal_entrance_sees_layered_elements_and_ids() {
    let fade = ".rise{opacity:0}.rise.in-view{opacity:1}";
    for (rule, want) in [
        (".hero h1{position:relative;z-index:2}", "h1"), ("#hero-title{z-index:2}", "#hero-title"), (".hero > button:hover{z-index:2}", "button"),
        ("h2.title{z-index:2}", ".title"), (".hero h2#lead{z-index:2}", "#lead"), ("[data-copy=\"a b\"]{z-index:2}", "[data-copy=\"a b\"]"),
        (".hero :is(h1, h2){z-index:2}", ":is(h1, h2)"), ("@media (min-width:9px){.hero h3{z-index:2}}", "h3"), (".hero{h4{z-index:2}}", "h4"),
    ] {
        let css = reveal(&format!("{}{}", rule, fade));
        assert!(css.contains(&format!(".rise:not(:has([class*=\"z-\"],[style*=\"z-index\"],{})){{animation:", want)), "{}: {}", rule, css);
    }
    let css = reveal(&format!(".hero > *{{z-index:2}}{}", fade));
    assert!(css.contains(",.hero)):not(:where(.hero,.hero *)){animation:"), "{}", css);
    assert!(reveal(&format!("*{{z-index:2}}{}", fade)).contains(",*)){animation:"));
    assert!(!reveal(&format!(".a{{z-index:auto}}{}", fade)).contains(",.a"));
    // Too many layered selectors to list: no entrance rather than an incomplete list
    let many: String = (0..200).map(|i| format!("#l{}{{z-index:1}}", i)).collect::<Vec<String>>().join("");
    assert_eq!(reveal(&format!("{}{}", many, fade)), ".rise{opacity:1}\n");
}

#[test]
fn test_v070_reveals_restore_pointer_events_but_open_no_closed_ui() {
    for state in ["opacity:1;pointer-events:auto", "opacity:1"] {
        let css = reveal(&format!(".rise{{pointer-events:none;opacity:0}}.rise.is-visible{{{}}}", state));
        assert!(css.starts_with(".rise{opacity:1;pointer-events:auto}\n"), "{}", css);
    }
    assert!(reveal(".rise{opacity:0}.rise{pointer-events:none}.rise.in-view{opacity:1;pointer-events:all}").contains(".rise{pointer-events:all}\n"));
    assert!(reveal(".a:not(.in-view){visibility:hidden;pointer-events:none}").starts_with(".a:not(.in-view){visibility:visible;pointer-events:auto}\n"));
    for keep in [
        ".search-box{opacity:0;pointer-events:none}.search-box.visible{opacity:1;pointer-events:auto}",
        ".box{position:absolute}.box{opacity:0;pointer-events:none}.box.visible{opacity:1;pointer-events:auto}",
        ".box{position:fixed}.box{opacity:0}.box.visible{opacity:1}",
    ] { assert_eq!(reveal(keep), "", "{}", keep); }
    // Fixed on phones only: still a reveal on wider screens
    assert!(reveal(".b{opacity:0}@media (max-width:9px){.b{position:fixed}}.b.in-view{opacity:1}").starts_with(".b{opacity:1}\n"));

    // A closed part that shares the class is left out, in the settled rule and in the entrance
    let raw = port_reveal::reveal_css(".fade{opacity:0}.fade.visible{opacity:1}[data-aos]{opacity:0}", true);
    for line in raw.split("}").filter(|l| l.contains(".fade") || l.contains("[data-reveal]") || l.contains("[data-aos]")) {
        for part in ["[hidden]", "[aria-hidden=\"true\"]", "[role=\"dialog\"]", "[inert]"] { assert!(line.contains(part), "{} in {}", part, line); }
    }
    // Visibility and pointer events also reach through a closed parent
    let guard = |css: &str| css.contains("canvas)):not([popover]) *))");
    assert!(guard(&port_reveal::reveal_css(".f{visibility:hidden}.f.in-view{visibility:visible}", false)));
    assert!(guard(&port_reveal::reveal_css(".f{opacity:0;pointer-events:none}.f.in-view{opacity:1}", false)));
    assert!(port_reveal::reveal_css(".f::before{opacity:0}.f.in-view::before{opacity:1}", false).contains(":not([popover])))::before{opacity:1}"));
    // An ancestor in the reveal limits it to that ancestor
    assert!(reveal(".fade{opacity:0}.promo.in-view .fade{opacity:1}").starts_with(".promo .fade{opacity:1}\n"));
    assert_eq!(reveal(".fade{opacity:0}#dialog.visible .fade{opacity:1}"), "");
    // The guard survives purge and minify
    let html = "<p class=\"fade\">x</p>";
    let built = minify::minify_css(&css_purge::purge_css(&port_reveal::reveal_css(".fade{visibility:hidden}.fade.visible{visibility:visible}", false), html));
    assert!(built.starts_with(".fade:not(:where(") && built.contains(":not([popover]) *)){visibility:visible}"), "{}", built);
}

#[test]
fn test_v070_inline_settlement_keeps_custom_properties() {
    let s = |html: &str| port_reveal::settle_hidden_markup(html);
    assert_eq!(s("<p style=\"--MyVar:Foo;OPACITY:0;Color:red\">x</p>"), "<p style=\"--MyVar:Foo;color:red\">x</p>");
    assert_eq!(s("<p style = \"opacity:0;color:red\">x</p>"), "<p style=\"color:red\">x</p>");
    assert_eq!(s("<p style\n=\n'opacity:0;color:red'>x</p>"), "<p style='color:red'>x</p>");
    assert_eq!(s("<p style=opacity:0;color:red>x</p>"), "<p style=\"color:red\">x</p>");
    assert_eq!(s("<p class = \"a opacity-0 translate-y-4 transition\">x</p>"), "<p class=\"a transition\">x</p>");
    assert_eq!(s("<p data-style=\"opacity:0\" style=\"opacity:0\">x</p>"), "<p data-style=\"opacity:0\" >x</p>");
    assert_eq!(s("<p style=\"opacity:0;background:url(data:image/png;base64,AA==);--f:&quot;A&quot;\">x</p>"), "<p style=\"background:url(data:image/png;base64,AA==);--f:&quot;A&quot;\">x</p>");
}

#[test]
fn test_v070_mobile_menu_keeps_desktop_and_drawer_links() {
    let page = |nav: &str, drawer: &str| -> String {
        let html = format!("<header><nav>{}<button aria-controls=\"mobile-menu\" aria-label=\"Open menu\">M</button></nav></header><div id=\"mobile-menu\">{}</div><main>x</main>", nav, drawer);
        let out = port::lower_interactive_widgets(&html).0;
        let at = out.find("<div class=\"click-mnav-list\">").unwrap();
        out[at + 29..].split("</div>").next().unwrap_or("").replace(" class=\"click-mnav-link\"", "")
    };
    // The desktop list is longer, and the drawer has a link of its own
    assert_eq!(page("<a href=\"/a\">A</a><a href=\"/b\">B</a><a href=\"/c\">C</a>", "<a href=\"/a\">A</a><a href=\"/book\">Book</a>"),
        "<a href=\"/a\">A</a><a href=\"/b\">B</a><a href=\"/c\">C</a><a href=\"/book\">Book</a>");
    // Nested labels, icon links, a `>` in an attribute, and links that leave the site
    assert_eq!(page("<a href=\"/\"><img src=\"/l.svg\" alt=\"Logo\"></a><a\n href=\"/s\"><span>Our <b>work</b></span><svg><title>icon</title></svg></a>", "<a data-x=\"a>b\" href=\"/s\">Dup</a><a href=\"tel:+1555\" aria-label=\"Call us\"><svg></svg></a><a href=\"https://x.test/?a=1&amp;b=2\"><span>Shop</span></a><a href=\"#faq\">FAQ</a><a href=\"javascript:x()\">Bad</a><a href=\"#\">Top</a>"),
        "<a href=\"/s\">Our work</a><a href=\"tel:+1555\">Call us</a><a href=\"https://x.test/?a=1&amp;b=2\">Shop</a><a href=\"#faq\">FAQ</a>");
    // The desktop list may come after the button
    let out = port::lower_interactive_widgets("<header><button aria-controls=\"mobile-menu\">M</button><nav><a href=\"/late\">Late</a></nav></header><div id=\"mobile-menu\"><a href=\"/d\">D</a></div>").0;
    assert!(out.contains("<a href=\"/late\" class=\"click-mnav-link\">Late</a><a href=\"/d\" class=\"click-mnav-link\">D</a>"), "{}", out);
}

#[test]
fn test_v070_wasm_guard_reads_the_policy_of_the_target() {
    let dir = guard_site("click-v070-aws-csp", "", "");
    put(&format!("{}/public/app/engine.wasm", dir), "x");
    // The permissive policy is in a file that S3 and CloudFront never read
    put(&format!("{}/public/_headers", dir), "/*\n  Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'\n");
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\ncf_headers = false\n");
    assert_eq!(strict_error(&dir, "cloudflare"), "");
    let err = strict_error(&dir, "aws");
    assert!(err.contains("[wasm-csp]") && err.contains("AWS manifest"), "{}", err);
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\ncf_headers = false\n[security]\nwasm = true\n");
    put(&format!("{}/public/_headers", dir), "/*\n  Content-Security-Policy: script-src 'self'\n");
    assert_eq!(strict_error(&dir, "aws"), "");
    assert!(strict_error(&dir, "cloudflare").contains("[wasm-csp]"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_wasm_guard_resolves_relative_scripts() {
    let dir = guard_site("click-v070-rel", "allow_unsafe_scripts = true\n", "");
    put(&format!("{}/public/engine.wasm", dir), "x");
    put(&format!("{}/public/run.mjs", dir), "WebAssembly.instantiateStreaming(fetch('/engine.wasm'))");
    put(&format!("{}/public/plain.js", dir), "1");
    put(&format!("{}/public/open.html", dir), &page_with("", "<script src=\"/plain.js\"></script>"));
    // /open may compile WebAssembly, the page that needs it may not
    put(&format!("{}/public/_headers", dir), "/open\n  Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'\n");
    for (file, src) in [("docs/tool.html", "../run.mjs"), ("docs/a/index.html", "../../run.mjs?v=1"), ("tool.html", "./run.mjs"), ("tool.html", "run.mjs"), ("docs/tool.html", "/docs/../run.mjs"), ("docs/tool.html", "https://site.test/run.mjs")] {
        let path = format!("{}/public/{}", dir, file);
        put(&path, &page_with("", &format!("<script type=\"module\" src=\"{}\"></script>", src)));
        let err = strict_error(&dir, "cloudflare");
        let url = file.trim_end_matches("index.html").trim_end_matches(".html");
        assert!(err.contains(&format!("Content-Security-Policy for /{} has no", url)), "{} from {}: {}", src, file, err);
        std::fs::remove_file(path).unwrap();
    }
    // The same name in another folder, on another origin, or in a template is not that script
    for (file, body) in [("docs/tool.html", "<script src=\"./run.mjs\"></script>"), ("tool.html", "<script src=\"https://x.test/run.mjs\"></script>"), ("tool.html", "<template><script src=\"/run.mjs\"></script></template>")] {
        let path = format!("{}/public/{}", dir, file);
        put(&path, &page_with("", body));
        assert!(!strict_error(&dir, "cloudflare").contains("[wasm-csp]"), "{}", body);
        std::fs::remove_file(path).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_site_cache_rules_win_everywhere() {
    let mut cfg = config::SiteConfig::defaults();
    cfg.site_url = "https://site.test".to_string();
    let hashed = "_click/lib.3f2a9c1d.mjs".to_string();
    let assets = vec![hashed.clone(), "_click/app.mjs".to_string()];
    let urls = ["/_click/lib.3f2a9c1d.mjs", "/_click/app.mjs", "/_astro/x.js", "/"];
    let default = [security::IMMUTABLE_CACHE, security::REVALIDATE_CACHE, security::IMMUTABLE_CACHE, "public, max-age=0, must-revalidate"];
    // Site rules, then the policy of each URL above; "=" is Click's default and "" is no header
    for (custom, want) in [
        ("/x\n  X-A: 1\n", ["=", "=", "=", "="]),
        ("/*\n  Cache-Control: no-store\n", ["no-store", "no-store", "no-store", "no-store"]),
        ("/*\n  ! Cache-Control\n", ["", "", "", ""]),
        ("/*\n  Cache-Control: no-store\n/_click/app.mjs\n  Cache-Control: no-cache\n", ["no-store", "no-cache", "no-store", "no-store"]),
        ("/_click/app.mjs\n  Cache-Control: no-cache\n/*\n  Cache-Control: no-store\n", ["no-store", "no-cache", "no-store", "no-store"]),
        ("/_click/*.mjs\n  Cache-Control: a\n/_click/*\n  Cache-Control: b\n", ["b", "b", "=", "="]),
        ("/_click/*\n  Cache-Control: b\n/_click/*.mjs\n  Cache-Control: a\n", ["a", "a", "=", "="]),
        ("/_click/*.mjs\n  Cache-Control: a\n/_click/lib.3f2a9c1d.mjs\n  X-Own: 1\n", ["a", "a", "=", "="]),
        ("/_*\n  Cache-Control: a\n", ["a", "a", "a", "="]),
        ("https://site.test/*\n  Cache-Control: a\n", ["a", "a", "a", "a"]),
        ("/_click/:file\n  Cache-Control: a\n", ["a", "a", "=", "="]),
    ] {
        let (text, findings) = security::cloudflare_headers_file(&cfg, &assets, Some(custom));
        let rules = security::SiteCacheRules::new(custom, &cfg);
        for i in 0..urls.len() {
            let expected = if want[i] == "=" { default[i] } else { want[i] };
            assert_eq!(header_of(&text, urls[i]), expected, "{} with {}\n{}", urls[i], custom, text);
            assert_eq!(rules.get(urls[i]).unwrap_or("=".to_string()), want[i], "{} with {}", urls[i], custom);
        }
        assert!(findings.iter().all(|f| f.rule == "headers-shadow-immutable"));
        let paths: Vec<&str> = text.lines().filter(|l| l.starts_with('/') || l.starts_with("http")).collect();
        assert!(paths.iter().all(|p| paths.iter().filter(|q| q == &p).count() == 1), "{}", text);
    }
    // Sharing a path with Click's rule does not move a site rule ahead of an earlier one
    let (text, _) = security::cloudflare_headers_file(&cfg, &assets, Some("/_*\n  X-Frame-Options: ONE\n/_click/*\n  X-Frame-Options: TWO\n"));
    assert_eq!(security::effective_header(&text, &cfg.site_url, "/_click/app.mjs", "x-frame-options"), vec!["TWO"], "{}", text);

    // `click serve` and the AWS manifest follow the same rules
    let dir = guard_site("click-v070-own-cache", "wasm = true\n", "");
    put(&format!("{}/public/{}", dir, hashed), "x");
    put(&format!("{}/public/img/a.webp", dir), "x");
    put(&format!("{}/public/bare.txt", dir), "x");
    put(&format!("{}/src/pages/about.click", dir), &page_with("", ""));
    put(&format!("{}/public/_headers", dir), "/_click/*\n  Cache-Control: no-store\n/about/\n  Cache-Control: private\n/bare.txt\n  ! Cache-Control\n");
    let mut opts = builder::BuildOptions::defaults();
    opts.deploy_target_override = "aws".to_string();
    builder::build_site_ex(&dir, &opts).unwrap();
    let aws: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/dist/aws-deploy-manifest.json", dir)).unwrap()).unwrap();
    let object = |key: &str| -> serde_json::Value { aws["objects"].as_array().unwrap().iter().find(|o| o["key"].as_str() == Some(key)).unwrap()["cache_control"].clone() };
    assert_eq!(object(&hashed).as_str(), Some("no-store"));
    assert_eq!(object("about/index.html").as_str(), Some("private"));
    assert!(object("bare.txt").is_null());
    assert_eq!(object("img/a.webp").as_str(), Some("public, max-age=0, must-revalidate"));
    let table = server::load_route_table(&dir).unwrap();
    let served = |url: &str| table.routes[url].raw.headers.clone();
    assert!(served("/_click/lib.3f2a9c1d.mjs").contains("Cache-Control: no-store\r\n") && served("/about").contains("Cache-Control: private\r\n"));
    assert!(!served("/bare.txt").contains("Cache-Control") && served("/img/a.webp").contains("max-age=86400"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_header_limit_counts_site_and_click_rules() {
    let cfg = config::SiteConfig::defaults();
    let assets: Vec<String> = (0..150).map(|i| format!("_click/f{}.3f2a9c1d.mjs", i)).collect();
    let site = |n: usize, global: bool| -> String {
        let own: String = (0..n).map(|i| format!("/p{}\n  X-A: {}\n", i, i)).collect::<Vec<String>>().join("");
        if global { format!("/*\n  X-B: 1\n{}", own) } else { own }
    };
    // Site rules (with or without its own /*), rules in the file, and whether it is an error
    for (n, global, total, error) in [(0, false, 100, false), (50, false, 100, false), (97, false, 100, false), (98, false, 100, false), (99, false, 100, false), (99, true, 100, false), (100, false, 100, true), (100, true, 100, true), (180, false, 100, true)] {
        let (text, findings) = security::cloudflare_headers_file(&cfg, &assets, Some(&site(n, global)));
        assert_eq!(text.lines().filter(|l| l.starts_with('/')).count(), total, "{} {}", n, global);
        assert_eq!(findings.iter().any(|f| f.rule == "headers-limit" && f.severity == "error"), error, "{} {}", n, global);
        assert!(text.contains("\n/*\n  Content-Security-Policy: "));
        if !error { for i in 0..n { assert!(text.contains(&format!("\n/p{}\n", i)), "site rule {} of {} is gone", i, n); } }
    }
    let dir = guard_site("click-v070-limit", "", "");
    put(&format!("{}/public/_headers", dir), &site(101, false));
    let err = builder::build_site(&dir, true).err().unwrap_or_default();
    assert!(err.contains("[ERROR] [headers-limit] public/_headers has 101 rules"), "{}", err);
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\ncf_headers = false\n");
    assert!(strict_error(&dir, "cloudflare").contains("[headers-limit]"));
    assert_eq!(strict_error(&dir, "aws"), "");
    put(&format!("{}/public/_headers", dir), &site(100, false));
    assert_eq!(strict_error(&dir, "cloudflare"), "");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_cache_rules_include_the_base_path() {
    let dir = guard_site("click-v070-base", "wasm = true\n", "");
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\nbase_path = \"/subsite\"\n[build]\nprecompress = false\n[security]\nwasm = true\n");
    put(&format!("{}/public/_click/app.mjs", dir), "x");
    put(&format!("{}/public/_click/lib.3f2a9c1d.mjs", dir), "x");
    let build = || -> String { builder::build_site(&dir, true).unwrap(); std::fs::read_to_string(format!("{}/dist/_headers", dir)).unwrap() };
    let headers = build();
    assert_eq!(header_of(&headers, "/subsite/_click/app.mjs"), security::REVALIDATE_CACHE, "{}", headers);
    assert_eq!(header_of(&headers, "/subsite/_click/lib.3f2a9c1d.mjs"), security::IMMUTABLE_CACHE, "{}", headers);
    assert!(headers.contains("\n/subsite/_click/*\n") && !headers.contains("\n/_click/"), "{}", headers);
    put(&format!("{}/public/_headers", dir), "/subsite/_click/*\n  Cache-Control: no-store\n");
    assert_eq!(header_of(&build(), "/subsite/_click/lib.3f2a9c1d.mjs"), "no-store");
    assert!(server::load_route_table(&dir).unwrap().routes["/subsite/_click/app.mjs"].raw.headers.contains("no-store"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_purge_keeps_runtime_and_escaped_names() {
    for state in ["rv-in", "reveal-in", "has-entered", "is-in-viewport"] {
        let css = format!(".a.{}{{color:red}}", state);
        assert!(css_purge::purge_css(&css, "<p class=\"a\">x</p>").contains(&css), "{}", state);
    }
    for (script, rule) in [
        ("el.className='w-1\\/2'", ".w-1\\/2{color:red}"), ("c('is\\x2dopen2')", ".is-open2{color:red}"), ("c(\"caf\\u00e9\")", ".café{color:red}"),
        ("c('\\u{63}ard')", ".card{color:red}"), ("c('\\nlate')", ".late{color:red}"), ("q('.md\\\\:flex')", ".md\\:flex{color:red}"), ("c('lo\\\nng')", ".long{color:red}"),
    ] {
        let refs = std::sync::Arc::new(css_purge::ScriptRefs::new(script.to_string(), String::new()));
        assert!(css_purge::purge_css_with_scripts(rule, "<p>x</p>", &[], Some(&refs)).contains(rule), "{}", script);
        let none = std::sync::Arc::new(css_purge::ScriptRefs::new("x".to_string(), String::new()));
        let html = format!("<p>x</p><script>{}</script>", script);
        assert!(css_purge::purge_css_with_scripts(rule, &html, &[], Some(&none)).contains(rule), "inline {}", script);
        assert!(!css_purge::purge_css_with_scripts(rule, "<p>x</p>", &[], Some(&none)).contains(rule), "{}", rule);
    }
}

#[test]
fn test_v070_guards_read_code_not_types_or_templates() {
    for bad in ["fetch(u, { redirect: `error` })", "init[`redirect`] = `error`", "type A = { redirect: 'error' };\nfetch(u, { redirect: 'error' })", "interface A { a: 1 }\nfetch(u,{redirect:'error'})", "const type = 1; fetch(u,{redirect:'error'})", "type A = string\nfetch(u,{redirect:'error'})", "const o = { redirect: 'error' as const };", "x({ redirect: 'error' });", "`${fetch(u,{redirect:`error`})}`"] {
        assert!(guards::redirect_error_line(bad).is_some(), "{}", bad);
    }
    assert_eq!(guards::redirect_error_line("export interface A {\n redirect: 'error';\n}\nx({ redirect: 'error' })"), Some(4));
    for ok in ["interface A { redirect: 'error' }", "export interface A<T> extends B<T> {\n  a: { b: 1 };\n  redirect: 'error'\n}", "type A = { redirect: 'error' }", "export type A<T = {}> =\n  | { redirect: 'error' }\n  | { redirect: 'manual' };", "declare const o: { redirect: 'error' };", "declare module 'x' { interface A { redirect: 'error' } }", "class A { redirect: 'error'; }", "fetch<{ redirect: 'error' }>(u)", "log(`redirect: \"error\"`)", "x({ redirect: `error${1}` })"] {
        assert!(guards::redirect_error_line(ok).is_none(), "{}", ok);
    }
    for bad in ["turnstile[\"ready\"](f)", "window.turnstile?.['ready']?.(f)", "window[\"turnstile\"].ready(f)", "turnstile [ `ready` ] (f)"] {
        assert!(guards::turnstile_ready_line(bad).is_some(), "{}", bad);
    }
    for ok in ["turnstile[\"render\"](f)", "log(\"turnstile\").ready(f)", "turnstile.readyState(f)", "turnstile['ready']"] {
        assert!(guards::turnstile_ready_line(ok).is_none(), "{}", ok);
    }
    let dir = guard_site("click-v070-inert", "allow_unsafe_scripts = true\nforbid_ga = true\n", "");
    let page = format!("{}/public/p.html", dir);
    let script = "<script>turnstile.ready(f)</script>";
    for ok in [format!("<template><div>{}</div></template>", script), format!("<template><template></template>{}</template>", script), format!("<!-- {} -->", script), "<textarea><script>turnstile.ready(f)</script></textarea>".to_string()] {
        put(&page, &page_with("", &ok));
        assert!(!strict_error(&dir, "").contains("[turnstile-ready]"), "{}", ok);
    }
    for bad in [format!("<template></template>{}", script), format!("<script>'<template>'</script>{}", script), format!("<div><template shadowrootmode=\"open\">{}</template></div>", script)] {
        put(&page, &page_with("", &bad));
        assert!(strict_error(&dir, "").contains("[turnstile-ready]"), "{}", bad);
    }
    put(&page, &page_with("", "<p>We removed gtag (the Google tag).</p>"));
    assert_eq!(strict_error(&dir, ""), "");
    for bad in ["<script>gtag ('config')</script>", "<script>window.gtag\n?.('config')</script>"] {
        put(&page, &page_with("", bad));
        assert!(strict_error(&dir, "").contains("[forbid-ga] /p.html"), "{}", bad);
    }
    std::fs::remove_file(&page).unwrap();
    put(&format!("{}/public/a.js", dir), "// gtag (old)\ngtag\t('config')");
    assert!(strict_error(&dir, "").contains("[forbid-ga] /a.js"));
    std::fs::remove_file(format!("{}/public/a.js", dir)).unwrap();
    for file in ["_worker.js", "_worker.ts", "_worker.js/index.js"] {
        let path = format!("{}/{}", dir, file);
        put(&path, "fetch(u, { redirect: `error` })");
        assert!(strict_error(&dir, "").contains(&format!("[worker-redirect-error] {}:1", file)), "{}", file);
        std::fs::remove_file(&path).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_target_flag_is_validated() {
    let parse = |args: &[&str]| parse_target(&args.iter().map(|a| a.to_string()).collect::<Vec<String>>());
    assert_eq!(parse(&["site", "--strict"]).unwrap(), "");
    for args in [&["--target", "aws"][..], &["--target=aws"][..], &["site", "--target", "AWS", "--strict"][..], &["--target=all", "--target=aws"][..]] { assert_eq!(parse(args).unwrap(), "aws"); }
    for args in [&["--target"][..], &["--target="][..], &["--target", ""][..], &["--target", "--strict"][..], &["site", "--target"][..]] {
        assert!(parse(args).unwrap_err().contains("missing value for --target"));
    }
    for args in [&["--target", "azure"][..], &["--target=azure"][..], &["--target=aws", "--target=azure"][..]] { assert!(parse(args).unwrap_err().contains("unknown --target 'azure'")); }
}

#[test]
fn test_v070_aos_settlement_stays_in_its_media_query() {
    // The desktop look is the author's: a start state for tiny screens is settled there only
    let desktop = "[data-aos]{opacity:1}.card{opacity:.5;transform:rotate(3deg)}";
    let css = reveal(&format!("{}@media (max-width:1px){{[data-aos=fade-up]{{opacity:0;transform:translateY(9px)}}}}", desktop));
    assert_eq!(css, "@media (max-width:1px){[data-aos]{opacity:1!important;transform:none!important}}\n");
    // Nested conditions are all kept, and each property keeps its own
    assert_eq!(reveal("@supports (scale:1){@media screen{[data-aos]{opacity:0}}}"), "@supports (scale:1){@media screen{[data-aos]{opacity:1!important}}}\n");
    assert_eq!(reveal("[data-aos^=fade]{opacity:0}@media (max-width:1px){[data-aos^=fade]{opacity:0;transform:scale(.9)}}"),
        "[data-aos]{opacity:1!important}\n@media (max-width:1px){[data-aos]{transform:none!important}}\n");
    // Slides are start states too; end states, timing, and children are not
    assert_eq!(reveal("[data-aos=slide-up]{transform:translate3d(0,100%,0)}"), "[data-aos]{transform:none!important}\n");
    for none in ["[data-aos].aos-animate{transform:translateZ(0)}", "[data-aos-delay=\"50\"]{transition-delay:50ms}", "[data-aos] .x{transform:rotate(3deg)}",
        "@media (prefers-reduced-motion:reduce){[data-aos]{opacity:1!important;transform:none!important}}"] { assert_eq!(reveal(none), "", "{}", none); }
}

#[test]
fn test_v070_split_reveal_rules_restore_pointer_events() {
    for css in [
        ".go{opacity:0}.go{pointer-events:none}.go.in-view{opacity:1}", ".go{pointer-events:none}.go{opacity:0}.go.in-view{opacity:1}",
        ".go{visibility:hidden}.go{pointer-events:none}.go.in-view{visibility:visible}", ".go{opacity:0}.go{pointer-events:none}.go.in-view{animation:up 1s}",
        ".go{opacity:0}.go{pointer-events:none}@media (min-width:9px){.go.in-view{opacity:1}}",
    ] { assert!(reveal(css).contains(".go{pointer-events:auto}\n"), "{}: {}", css, reveal(css)); }
    assert!(reveal(".go{opacity:0}.go{pointer-events:none!important}.go.in-view{opacity:1}").contains(".go{pointer-events:auto!important}\n"));
    assert!(reveal(".a:not(.in-view){opacity:0}.a:not(.in-view){pointer-events:none}").contains(".a:not(.in-view){pointer-events:auto}\n"));
    // Either half inside a query: the pointer comes back in that query only
    for css in [".go{opacity:0}@media (min-width:9px){.go{pointer-events:none}}.go.in-view{opacity:1}", ".go{pointer-events:none}@media (min-width:9px){.go{opacity:0}}.go.in-view{opacity:1}"] {
        let out = reveal(css);
        assert!(out.contains("@media (min-width:9px){.go{pointer-events:auto}}\n") && !out.contains("\n.go{pointer-events") && !out.starts_with(".go{pointer-events"), "{}: {}", css, out);
    }
    // Decoration that never faded, and closed panels, keep theirs
    for css in [".go{pointer-events:none}.go.in-view{opacity:1}", ".go{opacity:0}.go{pointer-events:none}.go.in-view{color:red}", ".go{position:absolute}.go{opacity:0}.go{pointer-events:none}.go.in-view{opacity:1}"] {
        assert!(!reveal(css).contains("pointer-events"), "{}: {}", css, reveal(css));
    }
}

#[test]
fn test_v070_header_limit_counts_repeated_paths_when_not_merged() {
    let file = |unique: usize, repeats: usize| -> String {
        (0..unique + repeats).map(|i| format!("/p{}\n  X-A: {}\n", i % unique, i)).collect::<Vec<String>>().join("# note https://a.test/\n")
    };
    let found = security::header_rules_finding(&file(100, 1), false).unwrap();
    assert!(found.severity == "error" && found.message.contains("has 101 rules"), "{}", found.message);
    assert!(security::header_rules_finding(&file(99, 1), false).is_none());
    // The merge joins repeated paths, so only distinct ones count there
    assert!(security::header_rules_finding(&file(99, 9), true).is_none());
    assert!(security::header_rules_finding(&file(100, 0), true).is_some());

    let dir = guard_site("click-v070-raw-limit", "", "");
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\ncf_headers = false\n");
    put(&format!("{}/public/_headers", dir), &file(100, 1));
    let err = strict_error(&dir, "cloudflare");
    assert!(err.contains("[headers-limit]") && err.contains("has 101 rules"), "{}", err);
    put(&format!("{}/public/_headers", dir), &file(99, 1));
    assert!(!strict_error(&dir, "cloudflare").contains("[headers-limit]"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v070_purge_keeps_animate_in() {
    let css = css_purge::purge_css(".card.animate-in{opacity:1}.gone.animate-in{opacity:1}", "<p class=\"card\">x</p>");
    assert!(css.contains(".card.animate-in{opacity:1}") && !css.contains(".gone"), "{}", css);
}

#[test]
fn test_v070_redirect_guard_ignores_type_annotations() {
    for ok in [
        "function run(options: { redirect: 'error' }) { return 1; }", "function run(a: string, options?: { redirect: 'error' }) {}", "const f = (o: { redirect: 'error' }) => 1",
        "function run({ redirect }: { redirect: 'error' }) {}", "function run(...o: { redirect: 'error' }[]) {}", "class A { constructor(private readonly o: { redirect: 'error' }) {} }",
        "function run(o: { init: { redirect: 'error' } }) {}", "function run(o: A & { redirect: 'error' }) {}", "function run(o: { redirect: 'error' } | null) {}",
        "function run(): { redirect: 'error' } { return x; }", "const f = (): { redirect: 'error' } => x", "let o: { redirect: 'error' }", "const o: { redirect: 'error' } = x",
        "class A { o: { redirect: 'error' }; }", "const o = x as { redirect: 'error' }", "function run<T extends { redirect: 'error' }, U>(o: T) {}",
    ] { assert!(guards::redirect_error_line(ok).is_none(), "{}", ok); }
    for bad in [
        "function run(o: RequestInit = { redirect: 'error' }) {}", "const o: RequestInit = { redirect: 'error' }", "fetch(u, { redirect: 'error' } as RequestInit)",
        "fetch(u, a ? b : { redirect: 'error' })", "fetch(u, a ? b() : { redirect: 'error' })", "fetch(u, a ? { b } : { redirect: 'error' })", "const o = a ? b : { redirect: 'error' };",
        "call({ init: { redirect: 'error' } })", "call({ a, init: { redirect: 'error' } })", "const o = { init: { redirect: 'error' } };", "fetch(u, a && { redirect: 'error' })", "fetch(u, a || { redirect: 'error' })",
        "function run(o: { a: 1 }) { return fetch(u, { redirect: 'error' }); }", "switch (a) { case b: { fetch(u, { redirect: 'error' }); } }",
    ] { assert!(guards::redirect_error_line(bad).is_some(), "{}", bad); }
    assert_eq!(guards::redirect_error_line("function run(o: { redirect: 'error' }) {\n  return fetch(u, { redirect: 'error' });\n}"), Some(2));
}

#[test]
fn test_builds_leave_no_staging_or_prev_dirs() {
    let dir = portable_tmp("click-build-debris");
    let _ = std::fs::remove_dir_all(&dir);
    let put = |p: &str, s: &str| {
        let at = format!("{}/{}", dir, p);
        std::fs::create_dir_all(at.rsplit_once('/').unwrap().0).unwrap();
        std::fs::write(&at, s).unwrap();
    };
    let has = |p: &str| std::path::Path::new(&format!("{}/{}", dir, p)).exists();
    let left = || std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".staging") || n.ends_with(".prev")).collect::<Vec<String>>();
    put("src/pages/index.click", "<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main><h1>Hi</h1></main></body></html>");
    put("public/a.bin", "asset");

    // A write that fails halfway takes the staging folder with it
    put("public/sitemap.xml/x.txt", "a folder where the build writes a file");
    let err = builder::build_site(&dir, false).err().unwrap();
    assert!(err.contains("sitemap"), "{}", err);
    assert!(left().is_empty(), "{:?}", left());
    std::fs::remove_dir_all(format!("{}/public/sitemap.xml", dir)).unwrap();

    // While nothing is published, the previous output of a killed build may be the only copy
    put("dist.4000000.7.prev/index.html", "old");
    builder::build_site(&dir, false).unwrap();
    assert!(has("dist/a.bin") && has("dist.4000000.7.prev"));

    // The next build removes what dead builds left, and nothing else
    let mine = format!("dist.{}.8.staging", std::process::id());
    put(&format!("{}/a.bin", mine), "a build under way");
    put("dist.4000000.9.staging/a.bin", "dead");
    put("dist.notes.staging/a.bin", "not ours");
    builder::build_site(&dir, false).unwrap();
    assert!(!has("dist.4000000.7.prev") && has(&mine) && has("dist.notes.staging"), "{:?}", left());
    assert!(has("dist.4000000.9.staging") == (std::env::consts::OS == "windows"), "{:?}", left());
    let _ = std::fs::remove_dir_all(&dir);
}

fn build_for(dir: &str, target: &str) -> builder::BuildReport {
    let mut opts = builder::BuildOptions::defaults();
    opts.deploy_target_override = target.to_string();
    builder::build_site_ex(dir, &opts).unwrap()
}

/// `n` bytes of text that compresses badly, the same on every run.
fn noise(n: usize) -> String {
    let mut x: u64 = 88172645463325252;
    let mut out = String::with_capacity(n);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((b'a' + (x % 26) as u8) as char);
    }
    out
}

#[test]
fn test_v073_budget_is_measured_without_sidecars() {
    let site = |name: &str, budget: usize| -> String {
        let dir = guard_site(name, "", &format!("<p>{}</p>", noise(6000)));
        put(&format!("{}/click.toml", dir), &format!("site_url = \"https://site.test\"\n[build]\nprecompress = true\niw10_budget_bytes = {}\n", budget));
        dir
    };
    let dir = site("click-v073-budget", 14600);
    let rep = build_for(&dir, "cloudflare");
    let size = rep.pages[0].transfer.clone().unwrap();
    assert!(size.bytes > 1000 && size.bytes < rep.pages[0].raw_bytes, "{}", size.bytes);
    assert!(!has_rule(&rep.findings, "perf-iw10") && !has_rule(&rep.findings, "perf-iw10-skipped"));
    for ext in ["br", "zst", "gz"] { assert!(!std::path::Path::new(&format!("{}/dist/index.html.{}", dir, ext)).exists()); }
    // Sizes that no sidecar backs are null in the manifest, not the raw length
    let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/.click-cache/last-manifest.json", dir)).unwrap()).unwrap();
    assert!(manifest["pages"][0]["br_bytes"].is_null() && manifest["pages"][0]["gz_bytes"].is_null());
    assert_eq!(manifest["pages"][0]["transfer_bytes"].as_u64(), Some(size.bytes as u64));

    // One byte decides, and a build with sidecars agrees
    let exact = {
        let d = site("click-v073-budget-low", 10);
        let n = build_for(&d, "local").pages[0].transfer.clone().unwrap();
        assert!(has_rule(&build_for(&d, "cloudflare").findings, "perf-iw10"));
        let _ = std::fs::remove_dir_all(&d);
        n.bytes
    };
    for (budget, over) in [(exact - 1, true), (exact, false)] {
        let d = site("click-v073-budget-edge", budget);
        // The second round reads the measurement from the cache
        for round in 0..2 {
            for target in ["cloudflare", "local"] {
                let rep = build_for(&d, target);
                assert_eq!(has_rule(&rep.findings, "perf-iw10"), over, "{} {} {}", budget, target, round);
                assert!(!over || rep.pages[0].transfer.clone().unwrap().bytes == exact, "{} {}", target, round);
            }
        }
        // `click check` reports what `click build` does
        let mut check = builder::BuildOptions::defaults();
        check.publish_output = false;
        check.fail_on_audit_error = false;
        check.deploy_target_override = "cloudflare".to_string();
        let checked = builder::build_site_ex(&d, &check).unwrap();
        let built = build_for(&d, "cloudflare");
        let list = |r: &builder::BuildReport| -> String { r.findings.iter().map(|f| format!("{} {} {}\n", f.severity, f.rule, f.message)).collect::<Vec<String>>().join("") };
        assert_eq!(list(&checked), list(&built));
        assert_eq!(checked.pages[0].transfer.clone().unwrap().bytes, built.pages[0].transfer.clone().unwrap().bytes);
        assert_eq!(strict_error(&d, "cloudflare").contains("[perf-iw10]"), over);
        let _ = std::fs::remove_dir_all(&d);
    }

    // Repeats further apart than Gzip's 32 KiB window: far above the budget with Gzip, within it with Brotli
    if compress::has_tool("brotli") {
        let block = format!("<p>{}</p>", noise(40_000));
        let d = guard_site("click-v073-budget-repeat", "", &block.repeat(3));
        put(&format!("{}/click.toml", d), "site_url = \"https://site.test\"\n[build]\nprecompress = true\niw10_budget_bytes = 30000\n");
        let cloudflare = build_for(&d, "cloudflare");
        let html = std::fs::read(format!("{}/dist/index.html", d)).unwrap();
        let gzip = compress::measure_transfer(&format!("{}/dist/index.html", d), &html, 30_000, false, true, "", false).unwrap();
        assert!(gzip.codec == "gzip" && gzip.bytes > 45_000, "{}", gzip.bytes);
        let local = build_for(&d, "local");
        for rep in [&cloudflare, &local] {
            let size = rep.pages[0].transfer.clone().unwrap();
            assert!(size.codec == "br" && size.bytes <= 30_000, "{} {}", size.codec, size.bytes);
            assert!(!has_rule(&rep.findings, "perf-iw10"));
        }
        assert_eq!(cloudflare.pages[0].transfer.clone().unwrap().bytes, local.pages[0].transfer.clone().unwrap().bytes);
        assert_eq!(strict_error(&d, "cloudflare"), "");
        let _ = std::fs::remove_dir_all(&d);
    }

    // No tools at all: the built-in Gzip measures. No measurement at all: a note, not silence
    let raw = noise(6000);
    let alone = compress::measure_transfer("", raw.as_bytes(), 10, false, false, "", false).unwrap();
    assert!(alone.codec == "gzip" && alone.bytes < raw.len());
    let skipped = security::audit_html("/", &page_with("", ""), 0, &config::SiteConfig::defaults());
    assert!(skipped.iter().any(|f| f.rule == "perf-iw10-skipped" && f.severity == "info") && !has_rule(&skipped, "perf-iw10"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v073_shared_stylesheet_is_finished_once_and_stays_per_page_correct() {
    for inline in [true, false] {
        let dir = fresh_dir("click-v073-css");
        put(&format!("{}/click.toml", dir), &format!("site_url = \"https://site.test\"\n[site]\nbase_path = \"/sub\"\n[build]\npurge_css = false\nprecompress = false\ninline_css = {}\n", inline));
        put(&format!("{}/src/styles/a.css", dir), "@font-face { font-family: F; src: url(/fonts/f.woff2) format(\"woff2\"); }\n.a { color: red; content: \"</style>\"; }\n");
        put(&format!("{}/src/styles/b.css", dir), ".b { color: blue; }\n");
        put(&format!("{}/public/fonts/f.woff2", dir), "x");
        for i in 0..6 { put(&format!("{}/src/pages/p{}.click", dir, i), &page_with("", "")); }
        put(&format!("{}/src/pages/own.click", dir), &page_with("<style>.own { color: green; }</style>", ""));
        put(&format!("{}/src/pages/ab.click", dir), &format!("---\nstyles = \"a.css, b.css\"\n---\n{}", page_with("", "")));
        put(&format!("{}/src/pages/ba.click", dir), &format!("---\nstyles = \"b.css, a.css\"\n---\n{}", page_with("", "")));
        put(&format!("{}/src/pages/b.click", dir), &format!("---\nstyles = \"b.css\"\n---\n{}", page_with("", "")));
        build_for(&dir, "cloudflare");
        // The stylesheet each page ends up with, inline or through its link
        let css = |page: &str| -> String {
            let html = std::fs::read_to_string(format!("{}/dist/{}/index.html", dir, page)).unwrap();
            if inline { return html.split_once("<style>").unwrap().1.split_once("</style>").unwrap().0.to_string(); }
            let href = html.split_once("href=\"/sub/_click/").unwrap().1.split_once('"').unwrap().0.to_string();
            let text = std::fs::read_to_string(format!("{}/dist/_click/{}", dir, href)).unwrap();
            assert_eq!(href, format!("style.{}.css", &std::crypto::sha256::str(text.as_str())[..12]));
            text
        };
        let (a, b) = (css("p0"), css("b"));
        for i in 1..6 { assert_eq!(css(&format!("p{}", i)), a); }
        assert!(a.contains(".a{") && a.contains(".b{") && !a.contains(".own"), "{}", a);
        assert!(b.contains(".b{") && !b.contains(".a{"), "{}", b);
        assert!(css("own").contains(".a{") && css("own").contains(".own{"));
        let (ab, ba) = (css("ab"), css("ba"));
        assert!(ab.find(".a{") < ab.find(".b{") && ba.find(".b{") < ba.find(".a{"), "{} / {}", ab, ba);
        // The font of the shared sheet is preloaded on each page that has it, and only there
        for (page, font) in [("p0", true), ("p5", true), ("own", true), ("b", false)] {
            let html = std::fs::read_to_string(format!("{}/dist/{}/index.html", dir, page)).unwrap();
            assert_eq!(html.contains("rel=\"preload\" href=\"/fonts/f.woff2\""), font, "{} {}", page, html);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn embed_policy(headers: &str, url: &str) -> String {
    security::effective_header(headers, "https://site.test", url, "cross-origin-resource-policy").join(", ")
}

#[test]
fn test_v073_share_images_can_be_embedded() {
    let mut cfg = config::SiteConfig::defaults();
    cfg.site_url = "https://site.test".to_string();
    let v = |list: &[&str]| -> Vec<String> { list.iter().map(|s| s.to_string()).collect() };
    let rules = |files: &[&str], refs: &[&str]| -> Vec<String> { security::share_image_rules(&v(files), &v(refs), &cfg) };
    assert!(rules(&["index.html", "images/a.png", "ogre/x.png"], &[]).is_empty(), "nothing to share");
    assert_eq!(rules(&["og/a.png", "og/en/b.jpg", "images/og/c.webp", "og.png"], &[]), v(&["/images/og/*", "/og.png", "/og/*"]));
    assert_eq!(rules(&["og-a.png", "og-b.png", "og.jpg", "og-notes.txt"], &[]), v(&["/og*.png", "/og.jpg"]));
    // A folder or family that also holds something else is not opened as a whole
    assert_eq!(rules(&["og/a.png", "og/index.html"], &[]), v(&["/og/a.png"]));
    assert_eq!(rules(&["og-a.png", "og-b.png", "ogre/x.png"], &[]), v(&["/og-a.png", "/og-b.png"]));
    // A compressed file is a sidecar only next to its original; an archive of its own keeps the folder closed
    assert_eq!(rules(&["og/a.png", "og/a.png.br", "og/a.png.gz", "og/a.png.zst"], &[]), v(&["/og/*"]));
    for archive in ["og/data.gz", "og/data.br", "og/data.zst"] {
        let files = v(&["og/a.png", "og/b.png", archive]);
        let share = security::share_image_rules(&files, &[], &cfg);
        assert_eq!(share, v(&["/og/a.png", "/og/b.png"]), "{}", archive);
        let (text, _) = security::cloudflare_headers_with_share(&cfg, &files, &share, None);
        assert_eq!(embed_policy(&text, &format!("/{}", archive)), "same-origin", "{}", text);
        assert_eq!(embed_policy(&text, "/og/a.png"), "cross-origin", "{}", text);
    }
    // Large families are grouped without a scan of all files for each image
    let mut family: Vec<String> = (0..20_000).map(|i| format!("og-{}.png", i)).collect();
    assert_eq!(security::share_image_rules(&family, &[], &cfg), v(&["/og*.png"]));
    family.push("ogre/x.png".to_string());
    assert_eq!(security::share_image_rules(&family, &[], &cfg).len(), 20_000);
    // og:image: only files of this site that exist, whatever the query, entities or escapes
    assert_eq!(rules(&["images/a.png", "images/b.png"], &["https://site.test/images/a.png?v=1#x", "https://other.test/images/b.png", "//site.test/images/b.png", "/images/gone.png", "images/b.png"]), v(&["/images/a.png"]));
    assert_eq!(rules(&["cards/a.png", "cards/b.png"], &["/cards/a.png", "/cards/%62.png"]), v(&["/cards/*"]));
    assert_eq!(rules(&["images/my card.png", "images/x.png"], &["/images/my%20card.png"]), Vec::<String>::new());
    let html = "<meta property=\"og:image\" content=\"https://site.test/a.png?x=1&amp;y=2\"><meta content='/b.png' name=og:image:secure_url><meta property=\"og:image:alt\" content=\"/c.png\"><!-- <meta property=\"og:image\" content=\"/d.png\"> -->";
    assert_eq!(security::share_image_refs(html), v(&["https://site.test/a.png?x=1&y=2", "/b.png"]));

    // The site's own policy wins, whether wider, equal or narrower
    let share = v(&["/og/*"]);
    for (custom, a, b) in [
        ("", "cross-origin", "cross-origin"),
        ("/og/*\n  X-A: 1\n", "cross-origin", "cross-origin"),
        ("/*\n  Cross-Origin-Resource-Policy: same-site\n", "same-site", "same-site"),
        ("/*\n  ! Cross-Origin-Resource-Policy\n", "", ""),
        ("/og/*\n  Cross-Origin-Resource-Policy: same-origin\n", "same-origin", "same-origin"),
        ("/og/a.png\n  Cross-Origin-Resource-Policy: same-origin\n", "same-origin", "cross-origin"),
        ("/o*\n  X-Frame-Options: ONE\n/og/*\n  X-Frame-Options: TWO\n", "cross-origin", "cross-origin"),
    ] {
        let (text, _) = security::cloudflare_headers_with_share(&cfg, &[], &share, Some(custom));
        assert_eq!(embed_policy(&text, "/og/a.png"), a, "{}\n{}", custom, text);
        assert_eq!(embed_policy(&text, "/og/b.png"), b, "{}\n{}", custom, text);
        assert_eq!(embed_policy(&text, "/"), if a == b && custom.starts_with("/*") { a } else { "same-origin" }, "{}\n{}", custom, text);
        if custom.contains("TWO") { assert_eq!(security::effective_header(&text, "", "/og/a.png", "x-frame-options"), vec!["TWO"], "{}", text); }
    }

    // Never above 100 rules, and neither kind of rule starves the other
    let many: Vec<String> = (0..300).map(|i| format!("/s/{}.png", i)).collect();
    let hashed: Vec<String> = (0..300).map(|i| format!("_click/f{}.3f2a9c1d.mjs", i)).collect();
    for custom in ["".to_string(), (0..40).map(|i| format!("/x{}\n  X-A: 1\n", i)).collect::<Vec<String>>().join("")] {
        let (text, findings) = security::cloudflare_headers_with_share(&cfg, &hashed, &many, Some(&custom));
        assert_eq!(text.lines().filter(|l| l.starts_with('/')).count(), 100);
        assert!(text.lines().filter(|l| l.starts_with("/s/")).count() >= 25 && text.lines().filter(|l| l.starts_with("/_click/f")).count() >= 25, "{}", text);
        assert_eq!(findings.iter().filter(|f| f.rule == "headers-limit" && f.severity == "info").count(), 2);
    }

    // Through a real build, with a base path, a page's og:image and a static page
    let dir = fresh_dir("click-v073-share");
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[site]\nbase_path = \"/sub\"\n[build]\nprecompress = false\n");
    put(&format!("{}/src/pages/index.click", dir), &page_with("<meta property=\"og:image\" content=\"https://site.test/sub/images/hero.jpg\">", ""));
    put(&format!("{}/public/static.html", dir), &page_with("<meta property=\"og:image\" content=\"/sub/images/static.png\">", ""));
    for f in ["og/a.png", "images/hero.jpg", "images/static.png", "images/private.png"] { put(&format!("{}/public/{}", dir, f), "x"); }
    build_for(&dir, "cloudflare");
    let text = std::fs::read_to_string(format!("{}/dist/_headers", dir)).unwrap();
    for (url, want) in [("/sub/og/a.png", "cross-origin"), ("/sub/images/hero.jpg", "cross-origin"), ("/sub/images/static.png", "cross-origin"), ("/sub/images/private.png", "same-origin"), ("/sub/", "same-origin")] {
        assert_eq!(embed_policy(&text, url), want, "{}\n{}", url, text);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v073_warns_when_a_site_rule_hides_an_immutable_file() {
    let cfg = config::SiteConfig::defaults();
    let assets = vec!["_click/style.3f2a9c1d04be.css".to_string(), "_click/lib.3f2a9c1d.mjs".to_string(), "_click/app.mjs".to_string()];
    for (custom, count) in [
        ("/_click/*\n  Cache-Control: no-cache\n", 2),
        ("/_click/*\n  ! Cache-Control\n", 2),
        ("/_click/:file\n  Cache-Control: no-cache\n", 2),
        ("/_click/*.mjs\n  Cache-Control: no-cache\n/_click/lib.3f2a9c1d.mjs\n  X-Own: 1\n", 1),
        // Not hidden, or plainly meant
        ("", 0),
        ("/_click/*\n  X-A: 1\n", 0),
        ("/_click/app.mjs\n  Cache-Control: no-cache\n", 0),
        ("/_click/lib.3f2a9c1d.mjs\n  Cache-Control: no-cache\n", 0),
        ("/_click/*\n  Cache-Control: public, max-age=31536000, immutable\n", 0),
        ("/*\n  Cache-Control: no-store\n", 0),
    ] {
        let (text, findings) = security::cloudflare_headers_file(&cfg, &assets, Some(custom));
        let hit = findings.iter().find(|f| f.rule == "headers-shadow-immutable");
        let hidden = ["/_click/style.3f2a9c1d04be.css", "/_click/lib.3f2a9c1d.mjs"].iter().filter(|u| !header_of(&text, u).contains("immutable")).count();
        assert_eq!(hit.map(|f| f.message.contains(&format!("{} hashed file(s)", count))).unwrap_or(count == 0), true, "{} {:?}\n{}", custom, findings, text);
        if count > 0 { assert!(hit.unwrap().severity == "warn" && hidden == count, "{}\n{}", custom, text); }
    }
    let dir = guard_site("click-v073-shadow", "", "");
    put(&format!("{}/public/_click/lib.3f2a9c1d.css", dir), "a{}");
    put(&format!("{}/public/_headers", dir), "/_click/*\n  Cache-Control: no-cache\n");
    assert!(strict_error(&dir, "cloudflare").contains("[headers-shadow-immutable]"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v073_asset_size_limits() {
    let mib = 1024u64 * 1024;
    for (bytes, cloudflare, all) in [(10 * mib - 1, "", ""), (10 * mib, "info", "info"), (15 * mib - 1, "info", "info"), (15 * mib, "warn", "warn"), (26_214_400, "warn", "warn"), (26_214_401, "error", "warn")] {
        for (target, want) in [("cloudflare", cloudflare), ("all", all), ("aws", ""), ("local", "")] {
            let got = guards::asset_size_finding("a.mp4", bytes, target).map(|f| f.severity).unwrap_or_default();
            assert_eq!(got, want, "{} {}", target, bytes);
        }
    }
    for (ignore, rel, want) in [
        ("*.mp4", "v/a.mp4", true), ("/a.mp4", "v/a.mp4", false), ("v/", "v/a.mp4", true), ("v/", "v", false), ("raw", "x/raw/a.mp4", true),
        ("v/*.mp4", "v/x/a.mp4", false), ("v/**", "v/x/a.mp4", true), ("**/x/a.mp4", "v/x/a.mp4", true), ("*.mp4\n!a.mp4", "v/a.mp4", false), ("# *.mp4\n\n", "a.mp4", false), ("a.mp?", "a.mp4", true),
        // Not evaluated, so never a reason to leave a file out; a plain line after them still is
        ("*.mp4\n!b.mp4", "a.mp4", false), ("*.mp4\n!A.MP4", "a.mp4", false), ("!a.mp4\n*.mp4", "a.mp4", true), ("*.mp4\n!v/\n/v/a.mp4", "v/a.mp4", true),
        ("[ab].mp4", "a.mp4", false), ("[!b].mp4", "a.mp4", false), ("*.mp4\n![b].mp4", "a.mp4", false), ("[ab].mp4\n*.mp4", "a.mp4", true),
        ("\\*.mp4", "a.mp4", false), ("/v**.mp4", "v/x/a.mp4", false), (" *.mp4", "a.mp4", false),
    ] { assert_eq!(guards::assets_ignored(ignore, rel), want, "{} {}", ignore, rel); }

    let dir = guard_site("click-v073-size", "", "");
    put(&format!("{}/public/big.bin", dir), &"x".repeat(26_214_401));
    let mut opts = builder::BuildOptions::defaults();
    opts.deploy_target_override = "cloudflare".to_string();
    let err = builder::build_site_ex(&dir, &opts).err().unwrap();
    assert!(err.contains("[ERROR] [asset-size] /big.bin: 26214401 B"), "{}", err);
    assert!(!std::path::Path::new(&format!("{}/dist", dir)).exists());
    // `click check` sees it too, and a file that is not uploaded does not count
    opts.publish_output = false;
    opts.fail_on_audit_error = false;
    assert!(builder::build_site_ex(&dir, &opts).unwrap().findings.iter().any(|f| f.rule == "asset-size" && f.severity == "error"));
    // Only Workers reads .assetsignore: without a Workers config the file is still uploaded
    put(&format!("{}/public/.assetsignore", dir), "*.bin\n");
    let size_error = || -> String {
        builder::build_site_ex(&dir, &opts).unwrap().findings.iter().find(|f| f.rule == "asset-size" && f.severity == "error").map(|f| f.message.clone()).unwrap_or_default()
    };
    assert!(size_error().contains("only Workers reads that file"));
    for (name, text, workers) in [
        ("wrangler.toml", "name = \"x\"\npages_build_output_dir = \"dist\"\n", false),
        ("wrangler.toml", "pages_build_output_dir = \"dist\"\n[assets]\ndirectory = \"dist\"\n", false),
        ("wrangler.toml", "name = \"x\"\n# main = \"a.ts\"\n[vars]\nmain = \"x\"\n", false),
        ("wrangler.toml", "name = \"x\"\n[assets] # files\ndirectory = \"dist\"\n", true),
        ("wrangler.toml", "assets = { directory = \"dist\" }\n", true),
        ("wrangler.toml", "main = \"src/worker.ts\"\n", true),
        ("wrangler.jsonc", "{ \"pages_build_output_dir\": \"./dist\" }", false),
        ("wrangler.jsonc", "{\n  // \"assets\": {},\n  /* \"main\": \"a.ts\" */ \"name\": \"x\"\n}", false),
        ("wrangler.jsonc", "{ \"vars\": { \"assets\": {}, \"main\": \"x\" } }", false),
        ("wrangler.jsonc", "{ \"assets\": ", false),
        ("wrangler.jsonc", "{\n  \"$schema\": \"https://x.test/a.json\", // note\n  \"assets\": { \"directory\": \"./dist\", },\n}\n", true),
        ("wrangler.json", "{ \"main\": \"src/worker.ts\" }", true),
    ] {
        let path = format!("{}/{}", dir, name);
        put(&path, text);
        assert_eq!(guards::is_workers_project(&dir), workers, "{} {}", name, text);
        assert_eq!(size_error().is_empty(), workers, "{} {}", name, text);
        std::fs::remove_file(&path).unwrap();
    }
    // On Workers, lines that Click does not evaluate leave the finding in place and say so
    put(&format!("{}/wrangler.toml", dir), "[assets]\ndirectory = \"dist\"\n");
    for (ignore, reported) in [("*.bin\n!keep.bin\n", true), ("[a-c]ig.bin\n", true), ("*.bin\n![b]ig.bin\n", true), ("*.bin\n!keep.bin\n/big.bin\n", false), ("*.bin\n", false)] {
        put(&format!("{}/public/.assetsignore", dir), ignore);
        assert_eq!(size_error().contains("does not count on .assetsignore lines"), reported, "{}", ignore);
        assert_eq!(size_error().is_empty(), !reported, "{}", ignore);
    }
    assert!(!has_rule(&build_for(&dir, "cloudflare").findings, "asset-size"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v073_hashed_families_need_every_member_hashed() {
    let cfg = config::SiteConfig::defaults();
    let assets: Vec<String> = ["app.3f2a9c1d.mjs", "app.4f2a9c1d.mjs", "app.5f2a9c1d.mjs.br", "app.mjs", "lib.3f2a9c1d.mjs", "lib.4f2a9c1d.mjs", "lib.txt", "one-3f2a9c1d.css", "a b.3f2a9c1d.css", "3f2a9c1d.wasm"]
        .iter().map(|f| format!("_click/{}", f)).collect();
    let text = security::build_cloudflare_headers(&cfg, &assets);
    let paths: Vec<&str> = text.lines().filter(|l| l.starts_with('/')).collect();
    assert_eq!(paths, vec!["/*", "/_click/*", "/_astro/*", "/_click/3f2a9c1d.wasm", "/_click/app.3f2a9c1d.mjs", "/_click/app.4f2a9c1d.mjs", "/_click/lib.3f2a9c1d.mjs", "/_click/lib.4f2a9c1d.mjs", "/_click/one-3f2a9c1d.css"]);
}

#[test]
fn test_stylesheet_goes_before_the_first_head_script() {
    let at = |html: &str| -> String { html[builder::stylesheet_position(html)..].chars().take(14).collect() };
    assert_eq!(at("<head><title>A</title><script src=\"/a.js\"></script></head>"), "<script src=\"/");
    assert_eq!(at("<head><script type=\"application/ld+json\">{}</script><SCRIPT src=\"/a.js\"></SCRIPT></head>"), "<SCRIPT src=\"/");
    // Data blocks, comments and body scripts do not count.
    assert_eq!(at("<head><!-- <script> --><script type=\"application/ld+json\">{}</script></head><body><script></script>"), "</head><body><");
    // Styles after the script keep winning or losing as the author wrote them.
    assert_eq!(at("<head><script src=\"/a.js\"></script><style>p{color:red}</style></head>"), "</head>");
    assert_eq!(at("<head><script></script><link rel=\"stylesheet\" href=\"/b.css\"></head>"), "</head>");
    assert_eq!(builder::stylesheet_position("<p>no head</p>"), 0);
}

#[test]
fn test_external_stylesheet_is_gated_until_it_arrives() {
    let release = "@layer click-gate{html{animation:revert-layer}body{display:revert-layer}}";
    let script = "<script type=\"module\" src=\"/app.mjs\"></script>";
    for (minify, css) in [(true, "a { color: red; transition: color 1s; }\n"), (false, "a { color: red; transition: color 1s; }\n"), (true, "@charset \"utf-8\";\na { color: red; }\n"), (true, "@import \"/more.css\";\na { color: red; }\n")] {
        for inline in [false, true] {
            let dir = fresh_dir("click-style-gate");
            put(&format!("{}/click.toml", dir), &format!("site_url = \"https://site.test\"\n[build]\nprecompress = false\nminify = {}\ninline_css = {}\n[security]\nzero_js = false\nallow_unsafe_scripts = true\n", minify, inline));
            put(&format!("{}/public/app.mjs", dir), "document.body.offsetWidth;");
            put(&format!("{}/public/more.css", dir), "b { color: red; }");
            put(&format!("{}/src/styles/a.css", dir), css);
            put(&format!("{}/src/pages/index.click", dir), &page_with(script, "<a href=\"/\">Home</a>"));
            build_for(&dir, "cloudflare");
            let html = std::fs::read_to_string(format!("{}/dist/index.html", dir)).unwrap();
            if inline {
                assert!(!html.contains("click-gate"), "{}", html);
            } else {
                // The gate, then the link, then the script that may read layout
                let gate = html.find("<style>@layer click-gate{").expect("gate");
                let link = html.find("</style><link rel=\"stylesheet\" href=\"/_click/style.").expect("link right after the gate");
                assert!(gate < link && link < html.find("<script").unwrap(), "{}", html);
                assert!(html.contains("0%{--click-gate:none}to{--click-gate:block}"), "{}", html);
                let name = html.split_once("/_click/").unwrap().1.split_once('"').unwrap().0.to_string();
                let text = std::fs::read_to_string(format!("{}/dist/_click/{}", dir, name)).unwrap();
                assert_eq!(text.matches(release).count(), 1, "{}", text);
                if css.starts_with("@import") { assert!(text.starts_with("@import") && text.ends_with(release), "{}", text); }
                else if css.starts_with("@charset") { assert!(text.starts_with(&format!("@charset \"utf-8\";{}", release)), "{}", text); }
                else { assert!(text.starts_with(release), "{}", text); }
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Site with one page: `body` inside `<main>`, `toml` after the site address.
fn primitive_site(name: &str, toml: &str, body: &str) -> String {
    let dir = fresh_dir(name);
    put(&format!("{}/click.toml", dir), &format!("site_url = \"https://site.test\"\n{}\n[build]\nprecompress = false\n", toml));
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", body));
    put_valid_favicon(&dir);
    dir
}

/// HTML of the home page after a build that has to pass `--strict`.
fn strict_html(dir: &str) -> String {
    assert_eq!(strict_error(dir, "cloudflare"), "");
    std::fs::read_to_string(format!("{}/dist/index.html", dir)).unwrap()
}

/// The markup without the inlined stylesheet, whose selectors repeat many of the names.
fn markup(html: &str) -> String {
    let (Some(a), Some(b)) = (html.find("<style>"), html.find("</style>")) else { return html.to_string(); };
    format!("{}{}", &html[..a], &html[b + 8..])
}

const EVERY_PRIMITIVE: &str = "<ClickScrollProgress /><ClickTheme /><ClickMenu label=\"Menu\"><a href=\"/\">Home</a></ClickMenu><ClickToc label=\"Contents\" /><h2>Part one</h2><ClickTabs label=\"Plans\"><ClickTab label=\"A\"><p>First</p></ClickTab><ClickTab label=\"B\" open><p>Second</p></ClickTab></ClickTabs><ClickAccordion exclusive><ClickItem title=\"Q\" open>Answer</ClickItem><ClickItem title=\"R\">More</ClickItem></ClickAccordion><ClickDialog id=\"terms\" title=\"Terms\" trigger=\"Read\"><p>Body</p></ClickDialog><ClickDisclosure label=\"Details\">Text</ClickDisclosure><ClickFilter legend=\"Show\" options=\"all:All,web:Web\" target=\"work\" counts /><ul id=\"work\"><li data-filter=\"web\">W</li><li data-filter=\"print\">P</li></ul><ClickTip label=\"What is it?\">Text</ClickTip><ClickCarousel label=\"Cards\"><div>1</div></ClickCarousel><ClickField label=\"Mail\" hint=\"Hint\" error=\"Wrong\"><input type=\"email\" name=\"mail\"></ClickField><ClickA11yDialog />";

#[test]
fn test_v080_every_primitive_ships_without_javascript() {
    let dir = primitive_site("click-v080-all", "", EVERY_PRIMITIVE);
    let html = strict_html(&dir);
    assert!(!html.contains("<script") && !html.contains("data-click-persist"), "{}", html);
    assert!(!html.contains(|c: char| ('\u{1}'..='\u{5}').contains(&c)));
    let headers = std::fs::read_to_string(format!("{}/dist/_headers", dir)).unwrap();
    assert!(!headers.contains("script-src"), "{}", headers);
    assert!(!std::path::Path::new(&format!("{}/dist/_click", dir)).exists());
    let m = markup(&html);
    // Tabs: labels, panels and radios without the `tab` role, whose arrow keys need a script
    assert!(m.contains("role=\"group\" aria-label=\"Plans\"") && !m.contains("role=\"tab\""), "{}", m);
    assert_eq!(m.matches("class=\"click-tab-r\"").count(), 2);
    let second = m.split("class=\"click-tab-r\"").nth(2).unwrap().split('>').next().unwrap().to_string();
    assert!(second.contains(" checked"), "{}", second);
    let names: Vec<String> = m.split("<details").skip(1).filter(|d| d.starts_with(" class=\"click-item\" name=")).map(|d| d.split("name=\"").nth(1).unwrap().split('"').next().unwrap().to_string()).collect();
    assert!(names.len() == 2 && names[0] == names[1], "{:?}", names);
    assert!(m.contains("command=\"show-modal\" commandfor=\"terms\" popovertarget=\"terms\"") && m.contains("<dialog id=\"terms\" popover"), "{}", m);
    // The links stay reachable without popovers, through a second copy
    assert!(m.contains("<details class=\"click-item click-menu-f\"") && m.matches("<a href=\"/\">Home</a>").count() == 2, "{}", m);
    assert!(m.contains("All (2)") && m.contains("Web (1)"), "{}", m);
    assert!(m.contains("<h2 id=\"part-one\">Part one</h2>") && m.contains("<a href=\"#part-one\">Part one</a>"), "{}", m);
    assert!(m.contains("aria-describedby=\"") && m.contains("aria-errormessage=\"") && m.contains("role=\"alert\">Wrong"), "{}", m);
    for css in [".click-tab-r:checked+.click-tab-l+.click-tab-p{display:block}", "@media print", "@supports selector(:popover-open)", "forced-colors:active", "prefers-reduced-motion", ".click-toc a", ":focus-visible", "min-height:44px", ".click-field-c:user-invalid~.click-field-e"] {
        assert!(html.contains(css), "{} missing", css);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_primitives_nest_loop_and_escape() {
    let dir = primitive_site("click-v080-nest", "", "");
    put(&format!("{}/src/data.json", dir), "{\"items\":[{\"t\":\"<b>&\\\"{x}\",\"b\":\"One\"},{\"t\":\"Two\",\"b\":\"<img src=x>\"}]}");
    put(&format!("{}/src/components/Faq.click", dir), "<ClickAccordion><slot /></ClickAccordion>");
    let page = page_with("<link rel=\"icon\" href=\"/favicon.ico\">", "<ClickTabs label=\"{title}\"><ClickTab label=\"Outer\"><ClickTabs label=\"Inner\"><ClickTab label=\"I1\">x</ClickTab><ClickTab label=\"I2\">y</ClickTab></ClickTabs></ClickTab>{#each items as it}<ClickTab label={it.t}>{it.b}</ClickTab>{/each}</ClickTabs><Faq>{#each items as it}<ClickItem title={it.t}>{it.b}</ClickItem>{/each}</Faq>");
    put(&format!("{}/src/pages/index.click", dir), &format!("---\ntitle = \"A\"\ndata = \"src/data.json\"\n---\n{}", page));
    let m = markup(&strict_html(&dir));
    assert_eq!(m.matches("class=\"click-tabs\"").count(), 2, "{}", m);
    assert_eq!(m.matches("class=\"click-tab-r\"").count(), 5);
    assert_eq!(m.matches("<details").count(), 2);
    assert!(m.matches("&lt;b&gt;&amp;&quot;{x}").count() == 2 && !m.contains("<b>") && !m.contains("<img"), "{}", m);
    // A site component with the name of a newer built-in one keeps working
    put(&format!("{}/src/components/ClickMenu.click", dir), "<p>own menu</p>");
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", "<ClickMenu />"));
    assert!(strict_html(&dir).contains("own menu"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_guard_primitive_structure() {
    let dir = primitive_site("click-v080-structure", "", "");
    for (body, message) in [
        ("<ClickTab label=\"A\">x</ClickTab>", "<ClickTab> \"A\" has to be directly inside <ClickTabs>"),
        ("<ClickItem title=\"A\">x</ClickItem>", "directly inside <ClickAccordion>"),
        ("<ClickTabs label=\"T\"><ClickItem title=\"A\">x</ClickItem></ClickTabs>", "may contain only <ClickTab>"),
        ("<ClickTabs label=\"T\"><p>stray</p><ClickTab label=\"A\">x</ClickTab></ClickTabs>", "may contain only <ClickTab>"),
        ("<ClickTabs><ClickTab label=\"A\">x</ClickTab></ClickTabs>", "<ClickTabs> needs label="),
        ("<ClickTabs label=\"T\"></ClickTabs>", "has no <ClickTab>"),
        ("<ClickCarousel><p>x</p></ClickCarousel>", "<ClickCarousel> needs label="),
        ("<ClickDialog title=\"T\" trigger=\"O\">x</ClickDialog>", "<ClickDialog> needs id="),
        ("<ClickDialog id=\"a\" title=\"T\" trigger=\"O\">x</ClickDialog><ClickTabs id=\"a\" label=\"T\"><ClickTab label=\"A\">x</ClickTab></ClickTabs>", "id=\"a\" is used by another component"),
        ("<ClickA11yDialog /><ClickA11yDialog />", "id=\"click-a11y-dialog\" is used by another"),
        ("<ClickFilter legend=\"L\" options=\"all:All,a:A\" target=\"none\" />", "no element has id=\"none\""),
        ("<ClickFilter legend=\"L\" options=\"all:All,a b:A\" target=\"w\" /><ul id=\"w\"><li data-filter=\"a\">x</li></ul>", "option \"a b\" must be unique"),
        ("<ClickField label=\"L\"><p>x</p></ClickField>", "needs an <input>"),
        ("<ClickScrollProgress scope=\"article\" target=\"a{}\" />", "must be a simple selector"),
        ("<ClickWasm module=\"nope\" call=\"f(a)\"><output name=\"result\"></output></ClickWasm>", "is not in the [wasm] table"),
    ] {
        put(&format!("{}/src/pages/index.click", dir), &page_with("", body));
        let error = builder::build_site(&dir, true).err().unwrap_or_default();
        assert!(error.contains("[primitive-structure]") && error.contains(message), "{} gave: {}", body, error);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_a11y_dialog_options_persist_and_policy() {
    let body = "<ClickA11yDialog title=\"Barrierefreiheit\" close=\"Schließen\" text=\"Größer\" text-lg=\"Sehr groß\" reset=\"Zurück\" statement-label=\"Erklärung\" />";
    let dir = primitive_site("click-v080-a11y", "base_path = \"/app\"\ntrailing_slash = \"never\"", body);
    let html = strict_html(&dir);
    for part in ["Barrierefreiheit</h2>", ">Schließen</button>", "<span>Größer</span>", "<span>Sehr groß</span>", ">Zurück</button>", "<a href=\"/app/accessibility\">Erklärung</a>", "method=\"dialog\"", "{font-size:115%}", "{font-size:130%}"] {
        assert!(html.contains(part), "{} missing in {}", part, html);
    }
    assert!(!html.contains("<script") && !html.contains("action=\"#\""));
    for off in ["persist=\"false\"", "persist={nothing}"] {
        put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", &format!("<ClickA11yDialog {} />", off)));
        assert!(!strict_html(&dir).contains("<script"), "{}", off);
    }
    for on in ["persist", "persist=\"true\" storage-key=\"own\""] {
        put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", &format!("<ClickTheme {} /><ClickA11yDialog {} />", on, on)));
        let html = strict_html(&dir);
        let src = format!("src=\"/app{}\"", primitives::persist_path());
        assert_eq!(html.matches(src.as_str()).count(), 1, "{}", html);
        assert!(html.contains(if on == "persist" { "data-click-persist=\"click-a11y\"" } else { "data-click-persist=\"own\"" }));
    }
    let headers = std::fs::read_to_string(format!("{}/dist/_headers", dir)).unwrap();
    assert!(headers.contains("script-src 'self';") && !headers.contains("wasm-unsafe-eval"), "{}", headers);
    assert_eq!(header_of(&headers, &format!("/app{}", primitives::persist_path())), security::IMMUTABLE_CACHE, "{}", headers);
    let table = server::load_route_table(&dir).unwrap();
    assert!(table.security_http.contains("script-src 'self';") && table.routes.contains_key(&primitives::persist_path()), "{}", table.security_http);
    assert!(compress::native_gzip_compress(primitives::PERSIST_JS.as_bytes()).len() <= 700);
    // The policy now allows same-origin scripts, but the audit still refuses every other one
    put(&format!("{}/src/pages/two.click", dir), &page_with("", "<script type=\"module\" src=\"/app/_click/other.mjs\"></script>"));
    assert!(strict_error(&dir, "").contains("[zero-js]"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_scroll_progress_scopes() {
    let dir = primitive_site("click-v080-scroll", "", "<ClickScrollProgress />");
    let html = strict_html(&dir);
    assert!(html.contains("animation-timeline:scroll(root)") && html.contains("(prefers-reduced-motion:reduce){.click-scroll-progress{display:none}}"), "{}", html);
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", "<ClickScrollProgress scope=\"article\" target=\"#story\" reduce-motion=\"keep\" /><div id=\"story\">x</div>"));
    let html = strict_html(&dir);
    assert!(html.contains("#story{view-timeline:--click-read block}") && !html.contains("scroll(root)") && !html.contains("prefers-reduced-motion"), "{}", html);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_toc_reads_the_finished_page() {
    let dir = primitive_site("click-v080-toc", "", "");
    put(&format!("{}/src/layouts/L.click", dir), "<!doctype html><html lang=\"en\"><head><title>T</title><meta name=\"description\" content=\"d\"><link rel=\"icon\" href=\"/favicon.ico\"></head><body><ClickToc label=\"Contents\" levels=\"2,3\" /><main><slot /><nav><h2>Hidden</h2></nav></main><h2>Outside</h2></body></html>");
    put(&format!("{}/src/pages/index.click", dir), "---\nlayout = \"L\"\n---\n<h1>T</h1><h2>A &amp; <em>B</em></h2><h3 id=\"own\">Sub</h3><h2>A &amp; B</h2><h4>Deep</h4>");
    let m = markup(&strict_html(&dir));
    assert!(m.contains("<ol><li><a href=\"#a-b\">A &amp; B</a><ol><li><a href=\"#own\">Sub</a></li></ol></li><li><a href=\"#a-b-2\">A &amp; B</a></li></ol>"), "{}", m);
    assert!(m.contains("<h2 id=\"a-b\">A &amp; <em>B</em></h2>") && m.contains("<h2>Hidden</h2>") && m.contains("<h4>Deep</h4>"), "{}", m);
    // Only a list in a column of its own may follow the reader; elsewhere it would cover the text
    assert!(m.contains("class=\"click-toc\""), "{}", m);
    put(&format!("{}/src/pages/two.click", dir), &page_with("", "<ClickToc label=\"C\" sticky /><h2>One</h2>"));
    strict_html(&dir);
    let two = std::fs::read_to_string(format!("{}/dist/two/index.html", dir)).unwrap();
    assert!(two.contains("class=\"click-toc click-toc-s\"") && two.contains(".click-toc-s{position:sticky"), "{}", two);
    std::fs::remove_file(format!("{}/src/pages/two.click", dir).as_str()).unwrap();
    // A layout may offer a table of contents to pages without headings
    put(&format!("{}/src/pages/index.click", dir), "---\nlayout = \"L\"\n---\n<h1>T</h1>");
    assert!(!markup(&strict_html(&dir)).contains("Contents"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_values_from_data_never_become_attributes() {
    let dir = primitive_site("click-v080-attrs", "", "");
    put(&format!("{}/src/data.json", dir), "{\"v\":\"x id=no class=foo aria-describedby=bar title=hit y\"}");
    let page = page_with("<link rel=\"icon\" href=\"/favicon.ico\">", "<ClickToc id=\"contents\" label=\"Contents\" /><h2 title=\"{v}\">Contents</h2><h2 id=\"\">Next</h2><ClickField label=\"L\" hint=\"H\"><input-mask></input-mask><input\n\tclass='own \"q\"' placeholder=\"{v}\"></ClickField>");
    put(&format!("{}/src/pages/index.click", dir), &format!("---\ntitle = \"A\"\ndata = \"src/data.json\"\n---\n{}", page));
    let m = markup(&strict_html(&dir));
    let input = m.split("<input").nth(2).unwrap().split('>').next().unwrap().to_string();
    assert!(input.contains("placeholder=\"x id=no class=foo aria-describedby=bar title=hit y\"") && input.contains("class=\"click-field-c own &quot;q&quot;\"") && input.contains("id=\"click-field-"), "{}", m);
    assert!(m.contains("<h2 id=\"contents-2\" title=\"x id=no") && m.contains("<a href=\"#contents-2\">") && m.contains("<h2 id=\"next\">Next</h2>") && !m.contains("for=\"no\""), "{}", m);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_persist_keeps_choices_without_storage() {
    let js = primitives::PERSIST_JS;
    // Reading failed: leave the inputs alone. Saving failed: do not restore over the new choice.
    assert!(js.contains("if(s===undefined)continue;") && js.contains(".join(\" \"));R()})})"), "{}", js);
    for js in [js, wasm::BINDER_JS] { for bad in ["innerHTML", "eval(", "Function(", "document.write"] { assert!(!js.contains(bad), "{}", bad); } }
}

#[test]
fn test_v080_wasm_refuses_symlinked_sources() {
    let dir = primitive_site("click-v080-wasm-links", "[wasm]\ncalc = \"src/client/calc.cl\"", "<p>x</p>");
    let outside = fresh_dir("click-v080-wasm-outside");
    put(&format!("{}/calc.cl", outside), CALC_CL);
    put(&format!("{}/util/mod.cl", outside), "pub fn one() -> i64 { 1 }\n");
    std::fs::create_dir_all(format!("{}/src/client", dir)).unwrap();
    for (target, link) in [("calc.cl", "calc.cl"), ("calc.cl", "extra.cl"), ("util", "util")] {
        let at = format!("{}/src/client/{}", dir, link);
        if link != "calc.cl" { put(&format!("{}/src/client/calc.cl", dir), CALC_CL); }
        std::os::unix::fs::symlink(&format!("{}/{}", outside, target), &at).unwrap();
        let error = builder::build_site(&dir, true).err().unwrap_or_default();
        assert!(error.contains("refused symlink path") && error.contains(link), "{} gave: {}", link, error);
        std::fs::remove_file(at.as_str()).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn test_v080_hashes_of_digits_are_hashes_and_dates_are_not() {
    for (path, hashed) in [("_click/a.123456789012.mjs", true), ("_click/a.98765432.wasm", true), ("_click/a.abcdefabcdef.mjs", true), ("_click/a.20261228.mjs", false), ("_click/a-202612281530.mjs", false), ("_click/a-28122026.mjs", false), ("_click/a-12282026.mjs", false), ("_click/a.facadeed.mjs", false), ("_click/calc.mjs", false)] {
        assert_eq!(security::is_content_hashed(path), hashed, "{}", path);
    }
}

#[test]
fn test_v080_wasm_table_is_validated() {
    let dir = fresh_dir("click-v080-wasm-toml");
    let cfg = config_of(&dir, "[wasm]\ncalc = \"src/client/calc.cl\"\ntiny = { src = \"src/client/tiny.clack\", mode = \"numeric\", alias = false } # small\n").unwrap();
    assert_eq!(cfg.wasm_modules, vec![
        config::WasmModule { name: "calc".to_string(), src: "src/client/calc.cl".to_string(), mode: "full".to_string(), alias: true },
        config::WasmModule { name: "tiny".to_string(), src: "src/client/tiny.clack".to_string(), mode: "numeric".to_string(), alias: false },
    ]);
    for (line, message) in [
        ("calc = \"../calc.cl\"", "unsafe or non-portable"), ("calc = \"/etc/calc.cl\"", "safe relative"), ("calc = \"src/calc.js\"", "must be a .cl"),
        ("Calc = \"src/calc.cl\"", "lowercase"), ("click-wasm = \"src/calc.cl\"", "reserved"), ("calc = { mode = \"full\" }", "src is missing"),
        ("calc = { src = \"a.cl\", mode = \"fast\" }", "mode must be"), ("calc = { src = \"a.cl\", speed = 1 }", "unknown key 'speed'"), ("calc = { src = \"a.cl\"", "must close"),
    ] {
        let error = config_of(&dir, &format!("[wasm]\n{}\n", line)).err().unwrap_or_default();
        assert!(error.contains(message) && error.contains("click.toml:2"), "{} gave: {}", line, error);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

const CALC_CL: &str = "#[no_mangle]\npub extern \"C\" fn area(w: f64, h: f64) -> f64 { w * h }\n";
const CALC_BODY: &str = "<ClickWasm module=\"calc\" call=\"area(w, h)\" digits=\"2\"><input name=\"w\" value=\"2\" aria-label=\"W\"><input name=\"h\" value=\"3\" aria-label=\"H\"><output name=\"result\"></output></ClickWasm>";

fn click_files(dir: &str) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(format!("{}/dist/_click", dir).as_str()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    files.sort();
    files
}

fn cached_modules(dir: &str) -> usize {
    std::fs::read_dir(format!("{}/.click-cache/wasm", dir).as_str()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".wasm")).count()
}

#[test]
fn test_v080_wasm_modules_compile_bind_and_cache() {
    let dir = primitive_site("click-v080-wasm", "[wasm]\ncalc = { src = \"src/client/calc.cl\", mode = \"numeric\" }", CALC_BODY);
    put(&format!("{}/src/client/calc.cl", dir), CALC_CL);
    let html = strict_html(&dir);
    let files = click_files(&dir);
    let find = |start: &str, end: &str| files.iter().find(|f| f.starts_with(start) && f.ends_with(end) && security::is_content_hashed(f)).cloned().unwrap_or_default();
    let (loader, module, binder) = (find("calc.", ".mjs"), find("calc.", ".wasm"), find("click-wasm.", ".mjs"));
    assert!(files.len() == 4 && files.contains(&"calc.mjs".to_string()), "{:?}", files);
    assert!(html.contains(&format!("data-click-wasm=\"/_click/{}\" data-call=\"area w h\" data-digits=\"2\"", loader)) && html.contains(&format!("<script type=\"module\" src=\"/_click/{}\"></script>", binder)), "{}", html);
    let js = std::fs::read_to_string(format!("{}/dist/_click/{}", dir, loader)).unwrap();
    assert!(js.len() < 300 && js.contains(&format!("./{}", module)) && js.contains("instantiateStreaming"), "{}", js);
    assert_eq!(js, std::fs::read_to_string(format!("{}/dist/_click/calc.mjs", dir)).unwrap());
    assert!(std::fs::read(format!("{}/dist/_click/{}", dir, module)).unwrap().starts_with(b"\0asm"));
    assert!(wasm::BINDER_JS.contains(".textContent=") && !wasm::BINDER_JS.contains("innerHTML"));
    let headers = std::fs::read_to_string(format!("{}/dist/_headers", dir)).unwrap();
    assert!(headers.contains("script-src 'self' 'wasm-unsafe-eval';"), "{}", headers);
    for (file, cache) in [(loader.as_str(), security::IMMUTABLE_CACHE), (module.as_str(), security::IMMUTABLE_CACHE), ("calc.mjs", security::REVALIDATE_CACHE)] {
        assert_eq!(header_of(&headers, &format!("/_click/{}", file)), cache, "{}", file);
    }
    assert!(server::load_route_table(&dir).unwrap().security_https.contains("'wasm-unsafe-eval'"));
    let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/.click-cache/last-manifest.json", dir)).unwrap()).unwrap();
    assert_eq!(manifest["pages"][0]["js_bytes"].as_u64(), Some((js.len() + wasm::BINDER_JS.len()) as u64));
    assert_eq!(manifest["pages"][0]["wasm_bytes"].as_u64(), Some(std::fs::metadata(format!("{}/dist/_click/{}", dir, module).as_str()).unwrap().len()));

    // The cache answers for unchanged sources; a sibling file is part of the source
    assert_eq!(cached_modules(&dir), 1);
    strict_html(&dir);
    assert_eq!((cached_modules(&dir), click_files(&dir)), (1, files.clone()));
    put(&format!("{}/src/client/extra.cl", dir), "pub fn unused() -> i64 { 1 }\n");
    strict_html(&dir);
    assert_eq!(cached_modules(&dir), 2);
    let scratch = std::fs::read_dir(format!("{}/.click-cache/wasm", dir).as_str()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains("tmp")).count();
    assert_eq!(scratch, 0);

    // Full mode keeps Clack's own loader and may leave out the plain name
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\n[wasm]\ncalc = { src = \"src/client/calc.cl\", alias = false }\n");
    strict_html(&dir);
    let files = click_files(&dir);
    assert!(files.len() == 3 && !files.contains(&"calc.mjs".to_string()), "{:?}", files);
    let loader = files.iter().find(|f| f.starts_with("calc.") && f.ends_with(".mjs")).cloned().unwrap();
    let js = std::fs::read_to_string(format!("{}/dist/_click/{}", dir, loader)).unwrap();
    assert!(js.contains(&format!("new URL(\"./{}\", import.meta.url)", files.iter().find(|f| f.ends_with(".wasm")).unwrap())) && !js.contains("./calc.wasm"), "{}", js);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_wasm_errors_name_their_cause() {
    let dir = primitive_site("click-v080-wasm-errors", "[wasm]\ncalc = { src = \"src/client/calc.cl\", mode = \"numeric\" }", CALC_BODY);
    let error = || builder::build_site(&dir, true).err().unwrap_or_default();
    assert!(error().contains("[wasm] calc (src/client/calc.cl): the source file does not exist"));
    put(&format!("{}/src/client/calc.cl", dir), CALC_CL);
    let cfg = config::load_config_checked(&dir).unwrap();
    let staging = format!("{}/staging", dir);
    let missing = wasm::build_modules("clack-that-is-not-installed", &dir, &format!("{}/.click-cache", dir), &staging, &cfg).err().unwrap_or_default();
    assert!(missing.contains("wasm-toolchain: cannot run 'clack-that-is-not-installed'") && missing.contains("calc (src/client/calc.cl)"), "{}", missing);
    for (body, message) in [
        (CALC_BODY.replace("area(w, h)", "area(w)"), "area() takes 2 values, the call has 1"),
        (CALC_BODY.replace("area(w, h)", "size(w, h)"), "exports no size(); it has area"),
        (CALC_BODY.replace("area(w, h)", "area(w, depth)"), "no input with name=\"depth\""),
        (CALC_BODY.replace("area(w, h)", "area(w, h"), "must look like name(input, input)"),
        (CALC_BODY.replace("name=\"result\"", "name=\"other\""), "needs an <output name=\"result\">"),
    ] {
        put(&format!("{}/src/pages/index.click", dir), &page_with("", &body));
        assert!(error().contains(message), "{} gave: {}", body, error());
    }
    put(&format!("{}/src/pages/index.click", dir), &page_with("", CALC_BODY));
    for (source, message) in [
        ("#[no_mangle]\npub extern \"C\" fn area(w: f64, h: f64) -> f64 { nothing }\n", "wasm-compile: [wasm] calc"),
        ("#[no_mangle]\npub extern \"C\" fn area(w: &str, h: f64) -> f64 { h }\n", "area() takes string"),
        ("#[no_mangle]\npub extern \"C\" fn area(w: i64, h: f64) -> f64 { h }\n", "area() takes number | bigint"),
        ("#[no_mangle]\npub extern \"C\" fn area(w: f64, h: f64) -> u32 { 4000000000 }\n", "area() returns an unsigned integer"),
    ] {
        put(&format!("{}/src/client/calc.cl", dir), source);
        assert!(error().contains(message), "{} gave: {}", source, error());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_wasm_table_keeps_script_sites_working_and_reports_unused_modules() {
    let dir = primitive_site("click-v080-wasm-js", "[wasm]\ncalc = \"src/client/calc.cl\"\n[security]\nallow_unsafe_scripts = true", "<script>document.title='x'</script>");
    put(&format!("{}/src/client/calc.cl", dir), CALC_CL);
    // An inline script would be an error under `security.wasm = true`; the table must not turn that on
    let report = builder::build_site(&dir, true).unwrap();
    assert!(has_rule(&report.findings, "wasm-unused"));
    assert!(strict_error(&dir, "").contains("[wasm] calc (src/client/calc.cl) is compiled, but no page or script loads"));
    put(&format!("{}/public/app.mjs", dir), "import { load } from '/_click/calc.mjs'; load();");
    put(&format!("{}/src/pages/index.click", dir), &page_with("", "<script type=\"module\" src=\"/app.mjs\"></script>"));
    let report = builder::build_site(&dir, true).unwrap();
    assert!(!has_rule(&report.findings, "wasm-unused"));
    assert!(report.pages[0].js_bytes.unwrap() > 4000 && report.pages[0].wasm_bytes.unwrap() > 1000);
    put(&format!("{}/public/_click/calc.mjs", dir), "export {};");
    assert!(builder::build_site(&dir, true).err().unwrap_or_default().contains("the public folder already has /_click/calc.mjs"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v080_guards_js_budget_replaceable_and_duplicates() {
    let dir = primitive_site("click-v080-guards", "[security]\nallow_unsafe_scripts = true", "<script src=\"/a.js\"></script>");
    let toml = |budget: &str| put(&format!("{}/click.toml", dir), &format!("site_url = \"https://site.test\"\n[build]\nprecompress = false\n{}\n[security]\nallow_unsafe_scripts = true\n", budget));
    put(&format!("{}/public/a.js", dir), "import './b.js';");
    put(&format!("{}/public/b.js", dir), &"x();".repeat(100));
    toml("js_budget_bytes = 416");
    let report = builder::build_site(&dir, true).unwrap();
    assert_eq!((report.pages[0].js_bytes, has_rule(&report.findings, "js-budget")), (Some(416), false));
    toml("js_budget_bytes = 415");
    assert!(strict_error(&dir, "").contains("[js-budget] /: 416 B"));
    assert!(config_of(&fresh_dir("click-v080-budget-toml"), "[build]\njs_budget_bytes = \"many\"\n").is_err());
    toml("");
    put(&format!("{}/public/a.js", dir), "document.querySelector('.menu-toggle').addEventListener('click',e=>e.target.setAttribute('aria-expanded','true'))");
    let report = builder::build_site(&dir, true).unwrap();
    let hint = report.findings.iter().find(|f| f.rule == "js-replaceable").unwrap();
    assert!(hint.severity == "info" && hint.message.contains("/a.js") && hint.message.contains("<ClickMenu>"), "{}", hint.message);
    assert_eq!(strict_error(&dir, ""), "");
    assert!(guards::replaceable_parts("b.addEventListener('click',()=>panel.classList.toggle('faq-open'))")[0].contains("ClickAccordion"));
    assert!(guards::replaceable_parts("t.onclick=()=>t.setAttribute('aria-selected',true);q('[role=tab]')")[0].contains("ClickTabs"));
    assert!(guards::replaceable_parts("a11yBtn.addEventListener('click',()=>root.dataset.contrast='high')")[0].contains("ClickA11yDialog"));
    assert!(guards::replaceable_parts("form.addEventListener('submit',send)").is_empty());

    put(&format!("{}/public/a.js", dir), "class E extends Error{constructor(){this.name='ZodError'}}");
    // Notes only: a site that ships these libraries on purpose still passes `--strict`
    let duplicate = || -> String {
        assert_eq!(strict_error(&dir, ""), "");
        let found = builder::build_site(&dir, true).unwrap().findings;
        let Some(f) = found.iter().find(|f| f.rule == "js-duplicate-lib") else { return String::new(); };
        format!("{} {}", f.severity, f.message)
    };
    assert!(duplicate().starts_with("info /a.js: contains zod"), "{}", duplicate());
    let mut shared = String::new();
    for i in 0..60 { shared.push_str(&format!("const v{}=[{}];", i, format!("{},", i).repeat(100))); }
    put(&format!("{}/public/a.js", dir), &format!("one();{}", shared));
    assert_eq!(duplicate(), "");
    put(&format!("{}/public/b.js", dir), &format!("two();{}", shared));
    assert!(duplicate().starts_with("info /a.js and /b.js contain the same"), "{}", duplicate());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v081_guard_webkit_focusout_close() {
    let hit = |js: &str| focusout::unguarded_close_line(js).is_some();
    for bad in [
        // As written
        "const close = () => menu.removeAttribute('open');\nel.addEventListener('focusout', (e) => {\n  if (!el.contains(e.relatedTarget)) close();\n});",
        "function toggle(open) { b.setAttribute(\"aria-expanded\", String(open)); }\nel.addEventListener(\"focusout\", function (event) { if (!el.contains(event.relatedTarget)) { toggle(false); } });",
        "el.addEventListener('focusout', (e) => { const next = e.relatedTarget; if (!next || !el.contains(next)) closeMenu(); })",
        "el.addEventListener('focusout', (e) => { const next = e.relatedTarget\n if (next && el.contains(next)) return\n closeMenu()\n})",
        "el.addEventListener('focusout', ({ relatedTarget }) => { if (!el.contains(relatedTarget)) panel.hidden = true; })",
        "el.addEventListener('focusout', ({ relatedTarget: to }) => { const inside = el.contains(to); if (!inside) panel.classList.remove('is-open'); })",
        "el.addEventListener('focusout', (e) => { if (menu.open && !menu.contains(e.relatedTarget)) menu.open = false; })",
        "el.addEventListener('focusout', (e) => { if (!(e.relatedTarget instanceof Node) || !el.contains(e.relatedTarget)) close(); })",
        "el.addEventListener('focusout', (e) => { if (e.relatedTarget === null || !el.contains(e.relatedTarget)) close(); })",
        "el.onfocusout = (e) => { if (!el.contains(e.relatedTarget)) close(); };",
        "function onOut(e) { if (!el.contains(e.relatedTarget)) close(); }\nel.addEventListener('focusout', onOut);",
        "$(el).on('focusout', '.menu', function (e) { if (!this.contains(e.relatedTarget)) hideMenu(); })",
        "class M { onOut = (e) => { if (!this.el.contains(e.relatedTarget)) this.close(); }; go() { this.el.addEventListener('focusout', this.onOut); } }",
        // Minified
        "function k(e){b.setAttribute(\"aria-expanded\",String(e))}x.addEventListener(\"focusout\",e=>{x.contains(e.relatedTarget)||k(!1)});",
        "let f=()=>t.removeAttribute(\"open\");e.addEventListener(\"focusout\",p=>{let g=p.relatedTarget;(!g||!e.contains(g))&&f()});",
        "x.onfocusout=e=>{x.contains(e.relatedTarget)||(m.hidden=!0)};",
        "x.addEventListener(`focusout`,e=>{!x.contains(e.relatedTarget)&&m.classList.remove(`open`)})",
        "function k(e){b.setAttribute(`aria-expanded`,String(e))}x.addEventListener(`focusout`,e=>{x.contains(e.relatedTarget)||k(!1)});",
        // React, compiled
        "function M(){let[d,g]=useState(!1);return j(\"div\",{className:\"a\",onBlur:n=>{n.currentTarget.contains(n.relatedTarget)||g(!1)},children:d})}",
        "function M(){const [open, setOpen] = useState(false);return j('div',{onBlur:(e)=>{ if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false); }})}",
        "function M(){let[a,r]=u(!1),o=(0,c.useCallback)(e=>{e.currentTarget.contains(e.relatedTarget)||r(!1)},[]);return j(\"div\",{onBlur:o})}",
        "function M({onClose:t}){return j(\"div\",{onBlur:e=>{e.currentTarget.contains(e.relatedTarget)||t()}})}",
    ] { assert!(hit(bad), "{}", bad); }
    for ok in [
        "el.addEventListener('focusout', (e) => { if (e.relatedTarget && !el.contains(e.relatedTarget)) close(); })",
        "el.addEventListener('focusout', (e) => { const next = e.relatedTarget; if (next && !el.contains(next)) close(); })",
        "el.addEventListener('focusout', (e) => { if (!e.relatedTarget) return; if (!el.contains(e.relatedTarget)) close(); })",
        "el.addEventListener('focusout', (e) => { const next = e.relatedTarget\n if (!next) return\n if (!el.contains(next)) close()\n})",
        "el.addEventListener('focusout', (e) => { if (e.relatedTarget === null) return; if (!el.contains(e.relatedTarget)) close(); })",
        "el.addEventListener('focusout', (e) => { if (e.relatedTarget instanceof Node && !el.contains(e.relatedTarget)) close(); })",
        "el.addEventListener('focusout', (e) => { if (menu.open && e.relatedTarget && !menu.contains(e.relatedTarget)) menu.open = false; })",
        "el.addEventListener('focusout', (e) => { held = el.contains(e.relatedTarget); })",
        "el.addEventListener('focusout', (e) => { if (!el.contains(e.relatedTarget)) { paused = false; resume(); } })",
        "el.addEventListener('focusout', (e) => { if (!el.contains(e.relatedTarget)) setTimeout(close, 150); })",
        "el.addEventListener('focusout', () => { setTimeout(() => { if (!el.contains(document.activeElement)) close(); }, 0); })",
        "el.addEventListener('pointerout', (e) => { if (!el.contains(e.relatedTarget)) close(); }); el.addEventListener('focusout', () => save());",
        "// el.addEventListener('focusout', (e) => { if (!el.contains(e.relatedTarget)) close(); })",
        "function s(){c.removeAttribute(\"data-previewing\")}d.addEventListener(\"focusout\",e=>{let t=e.relatedTarget;t&&c.contains(t)||s()})",
        "e?.addEventListener(\"focusout\",n=>{n.relatedTarget&&!e.contains(n.relatedTarget)&&t(!1)})",
        "x.addEventListener(\"focusout\",r=>{(!(r.relatedTarget instanceof Node)||!x.contains(r.relatedTarget))&&setTimeout(n,150)})",
        "a.addEventListener(\"focusout\",l=>{y=a.contains(l.relatedTarget)})",
        "x.addEventListener(\"focusout\",e=>{!e.relatedTarget||x.contains(e.relatedTarget)||k(!1)})",
        "function M(){let[d,g]=useState(!1);return j(\"div\",{onBlur:n=>{n.relatedTarget&&!n.currentTarget.contains(n.relatedTarget)&&g(!1)}})}",
        "function M(){let[d,g]=useState(!1);return j(\"div\",{onBlur:()=>g(!1),onPointerOut:n=>{n.currentTarget.contains(n.relatedTarget)||g(!1)}})}",
        "",
        "focusout relatedTarget .contains ((({[",
    ] { assert!(!hit(ok), "{}", ok); }
    let dir = guard_site("click-v081-focusout", "allow_unsafe_scripts = true\n", "");
    put(&format!("{}/public/menu.js", dir), "const close = () => m.removeAttribute('open');\n\nel.addEventListener('focusout', (e) => {\n  if (!el.contains(e.relatedTarget)) close();\n});\n");
    let error = strict_error(&dir, "");
    assert!(error.contains("[webkit-focusout-close] /menu.js:4") && error.contains("if (e.relatedTarget && !el.contains(e.relatedTarget)) close()") && error.contains("pointerdown"), "{}", error);
    assert!(builder::build_site(&dir, true).unwrap().findings.iter().any(|f| f.rule == "webkit-focusout-close" && f.severity == "warn"));
    put(&format!("{}/public/menu.js", dir), "el.addEventListener('focusout', (e) => { if (e.relatedTarget && !el.contains(e.relatedTarget)) close(); });\n");
    assert_eq!(strict_error(&dir, ""), "");
    put(&format!("{}/public/p.html", dir), &page_with("", "<script>x.addEventListener('focusout',e=>{x.contains(e.relatedTarget)||close()})</script>"));
    assert!(strict_error(&dir, "").contains("[webkit-focusout-close] /p.html inline script"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v090_cli_strict_parsing_and_crlf_defense() {
    let args = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    assert!(parse_cli_args(&args(&["./site", "--strcit"]), &["--strict"], &["--target"]).is_err());
    let s = parse_cli_args(&args(&["--host", "--behind-tls"]), &["--behind-tls"], &["--host"]).unwrap();
    assert!(!s.has("--behind-tls"));
    assert_eq!(s.last("--host"), Some("--behind-tls"));
    let p = parse_cli_args(&args(&["--from-url=https://example.com", "./src", "./out"]), &["--sitemap"], &["--from-url"]).unwrap();
    assert_eq!(p.last("--from-url"), Some("https://example.com"));
    assert_eq!(p.positionals, vec!["./src".to_string(), "./out".to_string()]);
    let n = parse_cli_args(&args(&["--", "-weird-dir"]), &["--force"], &[]).unwrap();
    assert_eq!(n.positionals, vec!["-weird-dir".to_string()]);
    assert!(bench::run_bench("http://127.0.0.1:1/", 1, 1, "gzip\r\nX-Evil: 1").is_err());
    assert!(bench::run_bench("http://127.0.0.1:1/\r\nX-Evil: 1", 1, 1, "gzip").is_err());
}

#[test]
fn test_v090_security_hardening_html_svg_template_guards() {
    let cfg = config::SiteConfig::defaults();
    for (route, payload) in [
        ("/svg1", "<svg><style></style><img src=x onerror=alert(1)></svg>"),
        ("/svg2", "<svg><title><img src=x onerror=alert(1)></title></svg>"),
        ("/noscript", "<noscript><style></noscript><img src=x onerror=alert(1)></style>"),
        ("/frameset", "<frameset><title><frame src=\"javascript:alert(1)\"></title></frameset>"),
        ("/xlink", "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:x=\"http://www.w3.org/1999/xlink\"><a x:href=\"javascript:alert(1)\"><text>x</text></a></svg>"),
        ("/iso2022", "<svg xmlns=\"http://www.w3.org/2000/svg\"><g id=\"\x1b$B\"/></svg>"),
    ] {
        let f = security::audit_html(route, payload, payload.len(), &cfg);
        assert!(f.iter().any(|x| x.severity == "error"), "expected error for {}: {:?}", route, f);
    }
    let xslt_svg = "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/evil.xsl\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>";
    assert!(security::audit_markup_asset("/a.svg", xslt_svg, &cfg).iter().any(|x| x.severity == "error"));
    let evil_xsl = "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:element name=\"script\">alert(1)</xsl:element></xsl:stylesheet>";
    assert!(security::audit_xsl_asset("/evil.xsl", evil_xsl, &cfg).iter().any(|x| x.severity == "error"));
    let mut ctx = template::RenderContext::new(".", "src");
    let scope = serde_json::json!({"css": "position:fixed", "cls": "a style=x", "tag": "form"});
    assert!(template::render_template(&mut ctx, "<p {#if css}style=\"{css}\"{/if}>x</p>", &scope, "", 0).is_err());
    assert!(template::render_template(&mut ctx, "<p {#if cls}class={cls}{/if}>x</p>", &scope, "", 0).is_err());
    assert!(template::render_template(&mut ctx, "<{tag}>x</form>", &scope, "", 0).is_err());
    let deep = format!("x.addEventListener('focusout',e=>{{if(!m.contains(e.relatedTarget)) {}{} }})", "(".repeat(12000), ")".repeat(12000));
    let _ = focusout::unguarded_close_line(&deep);
    let t0 = std::time::Instant::now();
    let evil_re = "/[".repeat(50_000);
    let _ = guards::js_code(&evil_re);
    assert!(t0.elapsed().as_millis() < 2000, "js_code too slow: {:?}", t0.elapsed());
    let t1 = std::time::Instant::now();
    assert!(!guards::assets_ignored("/*/*/*/*/*/*/*/*x", "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/y"));
    assert!(t1.elapsed().as_millis() < 200, "glob_matches too slow: {:?}", t1.elapsed());
    let dir = guard_site("click-v090-forbid-ga", "forbid_ga = true\nallow_unsafe_scripts = true\n", "");
    put(&format!("{}/public/a.js", dir), "const u = 'https://www.google\\u002danalytics.com/g/collect';\n");
    assert!(strict_error(&dir, "").contains("forbid-ga"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(config::validate_csp_token("test", "https://a.example; script-src *").is_err());
    assert!(config::validate_form_action_sources("*").is_err());
    assert!(config::validate_form_action_sources("https:").is_err());
}

#[test]
fn test_v090_cwv_early_hints_minifier_and_server_hardening() {
    let dir = portable_tmp("click-v090-cwv");
    let _ = std::fs::remove_dir_all(&dir);
    let put = |p: &str, s: &str| {
        let at = format!("{}/{}", dir, p);
        std::fs::create_dir_all(at.rsplit_once('/').unwrap().0).unwrap();
        std::fs::write(&at, s).unwrap();
    };
    put("click.toml", "name = \"CWV\"\nsite_url = \"https://cwv.example\"\n[build]\ninline_css = false\n");
    put("src/styles/site.css", "body { color: #ffffff; margin: 0.5rem; }\n@keyframes unusedAnim { from { opacity: 0; } to { opacity: 1; } }\n");
    put("src/pages/index.click", "<!doctype html><html lang=\"en\"><head><title>Home</title></head><body><main><h1>Home</h1><p class=\"  a   b  \">Hi</p><input disabled=\"disabled\"></main></body></html>");
    put("public/_worker.js", "export default { fetch() { return new Response('secret'); } }");
    put("public/_routes.json", "{\"version\":1}");
    let rep = builder::build_site(&dir, false).unwrap();
    assert!(rep.pages.len() == 1);
    let html = std::fs::read_to_string(format!("{}/dist/index.html", dir)).unwrap();
    assert!(html.contains("class=\"a b\""), "{}", html);
    assert!(html.contains("<input disabled>"), "{}", html);
    assert!(!html.contains("click-sg"), "zero-JS page should omit STYLE_GATE: {}", html);
    let headers = std::fs::read_to_string(format!("{}/dist/_headers", dir)).unwrap();
    assert!(headers.contains("Link: </_click/style.") && headers.contains("rel=preload; as=style"), "{}", headers);
    let md = template::parse_markdown_doc("# Title\n\n![Hero](/hero.jpg)\n\n![Second](/two.jpg)\n");
    assert!(md.body.contains("src=\"/hero.jpg\"") && !md.body.split("/hero.jpg").next().unwrap_or("").contains("loading=\"lazy\""), "{}", md.body);
    assert!(md.body.contains("loading=\"lazy\"") && md.body.contains("decoding=\"async\""), "{}", md.body);
    let port = serve_in_background(&dir);
    assert!(http_get(port, "/_worker.js").starts_with("HTTP/1.1 404"));
    assert!(http_get(port, "/_routes.json").starts_with("HTTP/1.1 404"));
    assert!(http_get(port, "/_headers").starts_with("HTTP/1.1 404"));
    assert!(http_get(port, "/").starts_with("HTTP/1.1 200"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v090_styled_xml_feed_and_xsl_audit() {
    let dir = portable_tmp("click-v090-styled-xml");
    let _ = std::fs::remove_dir_all(&dir);
    let put = |p: &str, s: &str| {
        let at = format!("{}/{}", dir, p);
        std::fs::create_dir_all(at.rsplit_once('/').unwrap().0).unwrap();
        std::fs::write(&at, s).unwrap();
    };
    put("src/pages/index.click", "<!doctype html><html lang=\"en\"><head><title>T</title></head><body><main><h1>Hi</h1></main></body></html>");
    put("public/feed.xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<?xml-stylesheet type=\"text/css\" href=\"/feed.css\"?>\n<rss version=\"2.0\"><channel><title>Feed</title></channel></rss>");
    put("public/feed.css", "rss { display: block; font-family: sans-serif; }");
    put("public/feed.rss", "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/css\" href=\"/feed.css\"?><rss version=\"2.0\"><channel><title>RSS</title></channel></rss>");
    put("public/feed.atom", "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/css\" href=\"/feed.css\"?><feed xmlns=\"http://www.w3.org/2005/Atom\"><title>Atom</title></feed>");
    // Pure CSS-styled XML/RSS/Atom feeds must build cleanly
    let rep = builder::build_site(&dir, false).unwrap();
    assert!(!rep.findings.iter().any(|f| f.severity == "error"), "{:?}", rep.findings);
    // Any XSL/XSLT stylesheet or XSLT PI must fail closed
    put("public/feed_xsl.xml", "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/feed.xsl\"?><rss/>");
    assert!(builder::build_site(&dir, true).is_err());
    let _ = std::fs::remove_file(format!("{}/public/feed_xsl.xml", dir));
    // Malicious XSL emitting <script> must fail the build
    put("public/evil.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:element name=\"script\">alert(1)</xsl:element></xsl:stylesheet>");
    assert!(builder::build_site(&dir, true).is_err());
    let _ = std::fs::remove_file(format!("{}/public/evil.xsl", dir));
    // Case 1: Simplified XSLT root (<html xsl:version="1.0">) in .xml must fail
    put("public/simplified.xml", "<?xml version=\"1.0\"?><html xsl:version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:element name=\"script\">alert(1)</xsl:element></html>");
    assert!(builder::build_site(&dir, true).is_err());
    let _ = std::fs::remove_file(format!("{}/public/simplified.xml", dir));
    // Case 2: Entity-encoded XSLT namespace with arbitrary prefix in .xml must fail
    put("public/ent.xml", "<?xml version=\"1.0\"?><p:stylesheet xmlns:p=\"http://www.w3.org/1999/XSL/Transfor&#109;\"><p:element name=\"script\">alert(1)</p:element></p:stylesheet>");
    assert!(builder::build_site(&dir, true).is_err());
    let _ = std::fs::remove_file(format!("{}/public/ent.xml", dir));
    // Case 3: <?xml-stylesheet?> pointing to unaudited extension (/s.rss) must fail
    put("public/badref.xml", "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/s.rss\"?><rss/>");
    assert!(builder::build_site(&dir, true).is_err());
    let _ = std::fs::remove_file(format!("{}/public/badref.xml", dir));
    // All 8 additional XSLT evasions must fail:
    for (fname, content) in [
        ("dup_href.xml", "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/s.rss\" HREF=\"/feed.xsl\"?><rss/>"),
        ("css_as_xsl.xml", "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/s.css\"?><rss/>"),
        ("inc_rss.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:include href=\"/s.rss\"/></xsl:stylesheet>"),
        ("doc_fn.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><xsl:copy-of select=\"document('/p.rss')\"/></xsl:template></xsl:stylesheet>"),
        ("style_esc.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><style>&lt;/style&gt;&lt;script&gt;alert(1)&lt;/script&gt;</style></xsl:template></xsl:stylesheet>"),
        ("pi_elem.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><xsl:processing-instruction name=\"x\">&gt;&lt;script&gt;alert(1)&lt;/script&gt;</xsl:processing-instruction></xsl:template></xsl:stylesheet>"),
        ("attr_concat.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><a><xsl:attribute name=\"href\"><xsl:value-of select=\"concat('java','script:alert(1)')\"/></xsl:attribute>x</a></xsl:template></xsl:stylesheet>"),
        ("avt_href.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><a href=\"{r/link}\">x</a></xsl:template></xsl:stylesheet>"),
        ("case_elem.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><xsl:element NAME=\"p\" name=\"script\">alert(1)</xsl:element></xsl:template></xsl:stylesheet>"),
        ("case_attr.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><p><xsl:attribute NAME=\"title\" name=\"onclick\">alert(1)</xsl:attribute></p></xsl:template></xsl:stylesheet>"),
        ("case_inc.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:include HREF=\"/feed.xsl\" href=\"/s.rss\"/></xsl:stylesheet>"),
        ("pi_comment.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><?x <!-- ?><a><xsl:attribute name=\"href\">javascript:alert(1)</xsl:attribute>x</a><!-- --></xsl:template></xsl:stylesheet>"),
        ("underscore_prefix.xsl", "<?xml version=\"1.0\"?><_x:stylesheet version=\"1.0\" xmlns:_x=\"http://www.w3.org/1999/XSL/Transform\"><_x:template match=\"/\"><_x:element name=\"script\">alert(1)</_x:element></_x:template></_x:stylesheet>"),
        ("xml_style_esc.xml", "<?xml version=\"1.0\"?><feed><style>&lt;/style&gt;&lt;script&gt;alert(1)&lt;/script&gt;</style></feed>"),
        ("copy_of.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><xsl:copy-of select=\"//style\"/></xsl:template></xsl:stylesheet>"),
        ("copy_elem.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"style\"><xsl:copy>&lt;/style&gt;&lt;img src=\"x\" onerror=\"alert(1)\"&gt;</xsl:copy></xsl:template></xsl:stylesheet>"),
        ("comment_elem.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><xsl:comment>&gt;&lt;img src=\"x\" onerror=\"alert(1)\"&gt;</xsl:comment></xsl:template></xsl:stylesheet>"),
        ("ns_alias.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:namespace-alias stylesheet-prefix=\"a\" result-prefix=\"xsl\"/></xsl:stylesheet>"),
        ("out_text.xsl", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:output method=\"text\"/></xsl:stylesheet>"),
        ("comment_pi.xml", "<?xml version=\"1.0\"?><!--<?xml-stylesheet type=\"text/css\" href=\"/a.css\" x='--><?xml-stylesheet type=\"text/xsl\" href=\"/s.rss\" y=\"' z='\"'?><rss/>"),
        ("evil.rss", "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/evil.atom\"?><rss/>"),
        ("evil.atom", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><script>alert(1)</script></xsl:template></xsl:stylesheet>"),
        ("evil.customxml", "<?xml version=\"1.0\"?><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><script>alert(1)</script></xsl:template></xsl:stylesheet>"),
        ("ent.customxml", "<?xml version=\"1.0\"?><p:stylesheet version=\"1.0\" xmlns:p=\"http://www.w3.org/1999/X&#83;L/Transform\"><p:template match=\"/\"><p:element name=\"script\">alert(1)</p:element></p:template></p:stylesheet>"),
    ] {
        let p = format!("public/{}", fname);
        put(&p, content);
        assert!(builder::build_site(&dir, true).is_err(), "expected failure for {}", fname);
        let _ = std::fs::remove_file(format!("{}/{}", dir, p));
    }
    // UTF-16 BOM unknown extension must fail closed
    let utf16_path = format!("{}/public/u16.customxml", dir);
    let mut u16_bytes: Vec<u8> = vec![0xFF, 0xFE];
    for b in b"<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/a.xsl\"?><r/>" {
        u16_bytes.push(*b);
        u16_bytes.push(0);
    }
    std::fs::write(&utf16_path, &u16_bytes).unwrap();
    assert!(builder::build_site(&dir, true).is_err(), "expected UTF-16 unknown ext to fail");
    let _ = std::fs::remove_file(&utf16_path);
    // >2 MiB XML-like unknown extension with XSL PI must fail closed (no size-limit bypass)
    let big_path = format!("{}/public/big.customxml", dir);
    let mut big = String::with_capacity(2_200_000);
    big.push_str("<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"/a.xsl\"?><r>");
    for _ in 0..210_000 { big.push_str("0123456789"); }
    big.push_str("</r>");
    std::fs::write(&big_path, &big).unwrap();
    assert!(builder::build_site(&dir, true).is_err(), "expected >2MiB XML unknown ext to fail");
    let _ = std::fs::remove_file(&big_path);
    // Leading whitespace past 64 bytes (64 spaces, 200 newlines, BOM+61 spaces) must still fail closed
    for (fname, prefix) in [
        ("sp64.customxml", " ".repeat(64)),
        ("nl200.customxml", "\n".repeat(200)),
        ("bom61.customxml", format!("\u{FEFF}{}", " ".repeat(61))),
    ] {
        let wp = format!("{}/public/{}", dir, fname);
        let payload = format!("{}<p:stylesheet version=\"1.0\" xmlns:p=\"http://www.w3.org/1999/X&#83;L/Transform\"><p:template match=\"/\"><p:element name=\"script\">alert(1)</p:element></p:template></p:stylesheet>", prefix);
        std::fs::write(&wp, &payload).unwrap();
        assert!(builder::build_site(&dir, true).is_err(), "expected whitespace-prefixed {} to fail", fname);
        let _ = std::fs::remove_file(&wp);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v091_cloudflare_worker_efficiency_guard() {
    let dir = format!("{}/click-cf-eff-{}", std::env::temp_dir().to_string_lossy(), std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rels = vec![
        "index.html".to_string(),
        "_click/style.123456789abc.css".to_string(),
        "_click/app.123456789abc.mjs".to_string(),
    ];

    // 1. run_worker_first: true warns
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"main\": \"./src/worker.mjs\", \"assets\": { \"directory\": \"./dist\", \"run_worker_first\": true } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.iter().any(|x| x.rule == "cf-worker-first"), "expected warning for run_worker_first: true");

    // 2. run_worker_first: ["/*"] without !/_click/* warns
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"main\": \"./src/worker.mjs\", \"assets\": { \"directory\": \"./dist\", \"run_worker_first\": [\"/*\"] } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.iter().any(|x| x.rule == "cf-worker-first"), "expected warning for uncovered _click under /*");

    // 3. run_worker_first: ["/*", "!/_click/*"] passes cleanly
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"main\": \"./src/worker.mjs\", \"assets\": { \"directory\": \"./dist\", \"run_worker_first\": [\"/*\", \"!/_click/*\"] } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.is_empty(), "expected clean pass with !/_click/*, got {:?}", f);

    // 4. Positive static pattern warns
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"main\": \"./src/worker.mjs\", \"assets\": { \"directory\": \"./dist\", \"run_worker_first\": [\"/\", \"/api/*\", \"/_click/*\"] } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.iter().any(|x| x.rule == "cf-worker-first"), "expected warning for positive /_click/*");

    // 5. Dynamic/HTML-only list passes cleanly
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"main\": \"./src/worker.mjs\", \"assets\": { \"directory\": \"./dist\", \"run_worker_first\": [\"/\", \"/about/*\", \"/api/*\"] } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.is_empty(), "expected clean pass for HTML/API-only list, got {:?}", f);

    // 6. Pages project is skipped cleanly
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"pages_build_output_dir\": \"./dist\", \"assets\": { \"run_worker_first\": true } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.is_empty(), "expected Pages config to be skipped");

    // 7. Exact single-file path like /favicon.ico does NOT warn (used for intentional redirect handling)
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"main\": \"./src/worker.mjs\", \"assets\": { \"directory\": \"./dist\", \"run_worker_first\": [\"/\", \"/favicon.ico\", \"/api/*\"] } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.is_empty(), "expected exact /favicon.ico to pass cleanly, got {:?}", f);

    // 8. Negation cancelling a wildcard static pattern passes cleanly
    std::fs::write(format!("{}/wrangler.jsonc", dir), "{ \"main\": \"./src/worker.mjs\", \"assets\": { \"directory\": \"./dist\", \"run_worker_first\": [\"/\", \"/_click/*\", \"!/_click/*\"] } }").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.is_empty(), "expected negated /_click/* to pass cleanly, got {:?}", f);

    // 9. TOML run_worker_first = true and TOML array
    let _ = std::fs::remove_file(format!("{}/wrangler.jsonc", dir));
    std::fs::write(format!("{}/wrangler.toml", dir), "main = \"./src/worker.mjs\"\n[assets]\ndirectory = \"./dist\"\nrun_worker_first = true\n").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.iter().any(|x| x.rule == "cf-worker-first"), "expected warning for TOML run_worker_first = true");

    std::fs::write(format!("{}/wrangler.toml", dir), "main = \"./src/worker.mjs\"\n[assets]\ndirectory = \"./dist\"\nrun_worker_first = [\n  \"/*\",\n  \"!/_click/*\"\n]\n").unwrap();
    let f = guards::cloudflare_worker_efficiency(&dir, &rels);
    assert!(f.is_empty(), "expected TOML array with !/_click/* to pass cleanly, got {:?}", f);

    // 10. Static media-only folder with .wasm gets SWR header rule
    let cfg = config::SiteConfig::defaults();
    let hdr = security::build_cloudflare_headers(&cfg, &["/wasm-bin/kernel.wasm".to_string()]);
    assert!(hdr.contains("/wasm-bin/*\n  ! Cache-Control\n  Cache-Control: public, max-age=300, stale-while-revalidate=86400"), "expected SWR cache rule for media-only .wasm dir:\n{}", hdr);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v092_favicon_integrity_guard() {
    let valid_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"><rect width=\"16\" height=\"16\"/></svg>";

    // 0. Empty pages list produces zero findings
    let empty_dir = fresh_dir("click-fav-empty");
    let cfg_def = config::SiteConfig::defaults();
    let f_empty = guards::favicon_integrity(&empty_dir, &empty_dir, &cfg_def, &[]).unwrap();
    assert!(f_empty.is_empty(), "empty staging must produce no favicon findings: {:?}", f_empty);
    let _ = std::fs::remove_dir_all(&empty_dir);

    // 1. Clean valid favicon set passes `click build --strict` with zero favicon findings
    let dir = fresh_dir("click-fav-clean");
    put(&format!("{}/click.toml", dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\n");
    std::fs::create_dir_all(format!("{}/public", dir)).unwrap();
    std::fs::write(format!("{}/public/favicon.ico", dir), TEST_VALID_ICO).unwrap();
    std::fs::write(format!("{}/public/favicon.svg", dir), valid_svg).unwrap();
    std::fs::write(format!("{}/public/apple-touch-icon.png", dir), TEST_VALID_PNG).unwrap();
    let clean_head = "<link rel=\"icon\" href=\"/favicon.ico?v=1\" sizes=\"any\"><link rel=\"icon\" href=\"/favicon.svg\" type=\"image/svg+xml\"><link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png?v=1\"><link rel=\"icon\" href=\"https://cdn.example.test/icon.png\">";
    put(&format!("{}/src/pages/index.click", dir), &page_with(clean_head, "<p>Home</p>"));
    assert_eq!(strict_error(&dir, "cloudflare"), "");

    // Direct guard check: data: URI icon is ignored by favicon-link-broken, while non-PNG data: on apple-touch-icon fails format check
    let data_pages = vec![(
        "index.html".to_string(),
        page_with("<link rel=\"icon\" href=\"data:image/svg+xml,<svg/>\"><link rel=\"apple-touch-icon\" href=\"data:image/png;base64,iVBORw0KGgo=\">", ""),
    )];
    let f_data_ok = guards::favicon_integrity(&dir, &format!("{}/dist", dir), &cfg_def, &data_pages).unwrap();
    assert!(f_data_ok.is_empty(), "valid data: icon + PNG data: apple-touch-icon must pass: {:?}", f_data_ok);
    let data_bad_apple = vec![(
        "index.html".to_string(),
        page_with("<link rel=\"icon\" href=\"data:image/svg+xml,<svg/>\"><link rel=\"apple-touch-icon\" href=\"data:image/webp;base64,UklGRg==\">", ""),
    )];
    let f_data_bad = guards::favicon_integrity(&dir, &format!("{}/dist", dir), &cfg_def, &data_bad_apple).unwrap();
    assert!(f_data_bad.iter().any(|f| f.rule == "favicon-apple-touch-format" && f.severity == "error"), "non-PNG data: apple-touch-icon must fail: {:?}", f_data_bad);

    // 2. favicon-ico-missing (Warn, fails --strict)
    std::fs::remove_file(format!("{}/public/favicon.ico", dir)).unwrap();
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.svg\" type=\"image/svg+xml\"><link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png\">", "<p>Home</p>"));
    let rep = builder::build_site(&dir, true).unwrap();
    let miss = rep.findings.iter().find(|f| f.rule == "favicon-ico-missing").expect("expected favicon-ico-missing");
    assert_eq!(miss.severity, "warn");
    assert!(strict_error(&dir, "cloudflare").contains("[favicon-ico-missing]"));

    // 3. favicon-ico-invalid (Error — catches PNG, SVG, HTML, and empty files renamed to .ico)
    for (label, bad_bytes) in [
        ("png", TEST_VALID_PNG),
        ("svg", valid_svg.as_bytes()),
        ("html", b"<!doctype html><html><body>404</body></html>" as &[u8]),
        ("empty", b"" as &[u8]),
    ] {
        std::fs::write(format!("{}/public/favicon.ico", dir), bad_bytes).unwrap();
        let mut opts = builder::BuildOptions::defaults();
        opts.fail_on_audit_error = false;
        opts.publish_output = false;
        let rep = builder::build_site_ex(&dir, &opts).unwrap();
        let hit = rep.findings.iter().find(|f| f.rule == "favicon-ico-invalid").expect(&format!("expected favicon-ico-invalid for {}", label));
        assert_eq!(hit.severity, "error", "{}", label);
        assert!(builder::build_site(&dir, true).is_err(), "favicon-ico-invalid ({}) must fail non-strict build", label);
    }
    std::fs::write(format!("{}/public/favicon.ico", dir), TEST_VALID_ICO).unwrap();

    // 4. favicon-link-missing (Warn, fails --strict; inert <template> link does not count; shortcut icon satisfies)
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"canonical\" href=\"https://site.test/\">", "<template><link rel=\"icon\" href=\"/favicon.ico\"></template>"));
    let rep = builder::build_site(&dir, true).unwrap();
    let hit = rep.findings.iter().find(|f| f.rule == "favicon-link-missing").expect("expected favicon-link-missing");
    assert_eq!(hit.severity, "warn");
    assert!(strict_error(&dir, "cloudflare").contains("[favicon-link-missing]"));

    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"shortcut icon\" href=\"/favicon.ico\">", "<p>ok</p>"));
    assert_eq!(strict_error(&dir, "cloudflare"), "");

    // Locale-root homepage (en/index.html without root index.html) is also checked
    let locale_dir = fresh_dir("click-fav-locale");
    put(&format!("{}/click.toml", locale_dir), "site_url = \"https://site.test\"\n[build]\nprecompress = false\n");
    put_valid_favicon(&locale_dir);
    put(&format!("{}/src/pages/en/index.click", locale_dir), &page_with("", "<p>Hello</p>"));
    let rep = builder::build_site(&locale_dir, true).unwrap();
    assert!(rep.findings.iter().any(|f| f.rule == "favicon-link-missing" && f.severity == "warn" && f.message.contains("/en/index.html")));
    put(&format!("{}/src/pages/en/index.click", locale_dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\">", "<p>Hello</p>"));
    assert_eq!(strict_error(&locale_dir, "cloudflare"), "");
    let _ = std::fs::remove_dir_all(&locale_dir);

    // 5. favicon-apple-touch-format (Error — .webp, .svg, .ico, or .png with non-PNG magic bytes)
    std::fs::write(format!("{}/public/apple-touch-icon.webp", dir), TEST_VALID_WEBP).unwrap();
    let mut check_opts = builder::BuildOptions::defaults();
    check_opts.fail_on_audit_error = false;
    check_opts.publish_output = false;

    for (label, head, expect_broken) in [
        ("webp-ext", "<link rel=\"icon\" href=\"/favicon.ico\"><link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.webp\">", false),
        ("svg-ext", "<link rel=\"icon\" href=\"/favicon.ico\"><link rel=\"apple-touch-icon\" href=\"/favicon.svg\">", false),
        ("ico-ext", "<link rel=\"icon\" href=\"/favicon.ico\"><link rel=\"apple-touch-icon\" href=\"/favicon.ico\">", false),
        ("precomposed-webp", "<link rel=\"icon\" href=\"/favicon.ico\"><link rel=\"apple-touch-icon-precomposed\" href=\"/apple-touch-icon.webp\">", false),
    ] {
        put(&format!("{}/src/pages/index.click", dir), &page_with(head, "<p>Home</p>"));
        let rep = builder::build_site_ex(&dir, &check_opts).unwrap();
        assert!(rep.findings.iter().any(|f| f.rule == "favicon-apple-touch-format" && f.severity == "error"), "expected apple-touch-format error for {}: {:?}", label, rep.findings);
        assert_eq!(has_rule(&rep.findings, "favicon-link-broken"), expect_broken, "unexpected broken finding for {}: {:?}", label, rep.findings);
    }

    // .png extension whose bytes are actually WebP fails apple-touch-format AND link-broken
    std::fs::write(format!("{}/public/apple-touch-icon.png", dir), TEST_VALID_WEBP).unwrap();
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\"><link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png\">", "<p>Home</p>"));
    let rep = builder::build_site_ex(&dir, &check_opts).unwrap();
    assert!(rep.findings.iter().any(|f| f.rule == "favicon-apple-touch-format" && f.severity == "error"), "WebP disguised as apple-touch-icon.png must fail: {:?}", rep.findings);
    assert!(rep.findings.iter().any(|f| f.rule == "favicon-link-broken" && f.severity == "error"), "WebP disguised as .png must fail magic check: {:?}", rep.findings);
    std::fs::write(format!("{}/public/apple-touch-icon.png", dir), TEST_VALID_PNG).unwrap();

    // 6. favicon-link-broken (Error — missing static file or mismatched magic bytes; ignores data:/http(s):/extensionless)
    // 6a. Missing static file (with query string stripped)
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/does-not-exist.png?v=9\">", "<p>Home</p>"));
    let rep = builder::build_site_ex(&dir, &check_opts).unwrap();
    assert!(rep.findings.iter().any(|f| f.rule == "favicon-link-broken" && f.severity == "error" && f.message.contains("/does-not-exist.png")), "{:?}", rep.findings);

    // 6b. Missing apple-touch-icon.png produces favicon-link-broken (not format error)
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/favicon.ico\"><link rel=\"apple-touch-icon\" href=\"/missing-apple.png\">", "<p>Home</p>"));
    let rep = builder::build_site_ex(&dir, &check_opts).unwrap();
    assert!(rep.findings.iter().any(|f| f.rule == "favicon-link-broken" && f.severity == "error"));
    assert!(!has_rule(&rep.findings, "favicon-apple-touch-format"), "{:?}", rep.findings);

    // 6c. Mismatched magic bytes across .png, .svg, .webp, .jpg
    std::fs::write(format!("{}/public/bad.png", dir), valid_svg).unwrap();
    std::fs::write(format!("{}/public/bad.svg", dir), "<!doctype html><html><body>not svg</body></html>").unwrap();
    std::fs::write(format!("{}/public/bad.webp", dir), TEST_VALID_PNG).unwrap();
    std::fs::write(format!("{}/public/bad.jpg", dir), TEST_VALID_PNG).unwrap();
    std::fs::write(format!("{}/public/good.jpg", dir), TEST_VALID_JPEG).unwrap();

    for bad_href in ["/bad.png", "/bad.svg", "/bad.webp", "/bad.jpg"] {
        put(&format!("{}/src/pages/index.click", dir), &page_with(&format!("<link rel=\"icon\" href=\"{}\">", bad_href), "<p>Home</p>"));
        let rep = builder::build_site_ex(&dir, &check_opts).unwrap();
        assert!(rep.findings.iter().any(|f| f.rule == "favicon-link-broken" && f.severity == "error"), "expected magic mismatch for {}: {:?}", bad_href, rep.findings);
    }

    let _ = std::fs::remove_file(format!("{}/public/bad.svg", dir));
    // Valid JPEG and extensionless route pass cleanly
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/good.jpg\"><link rel=\"icon\" href=\"/api/dynamic-icon\">", "<p>Home</p>"));
    assert_eq!(strict_error(&dir, "cloudflare"), "");

    // Multi-page deduplication: shared broken link across 3 pages emits one grouped finding
    put(&format!("{}/src/pages/index.click", dir), &page_with("<link rel=\"icon\" href=\"/missing-shared.png\">", "<p>Home</p>"));
    put(&format!("{}/src/pages/about.click", dir), &page_with("<link rel=\"icon\" href=\"/missing-shared.png\">", "<p>About</p>"));
    put(&format!("{}/src/pages/contact.click", dir), &page_with("<link rel=\"icon\" href=\"/missing-shared.png\">", "<p>Contact</p>"));
    let rep = builder::build_site_ex(&dir, &check_opts).unwrap();
    let broken: Vec<&security::AuditFinding> = rep.findings.iter().filter(|f| f.rule == "favicon-link-broken").collect();
    assert_eq!(broken.len(), 1, "expected 1 grouped finding, got {:?}", broken);
    assert!(broken[0].message.contains("/index.html (and 2 more pages)"), "{}", broken[0].message);


    // Hybrid/SSR site with custom public_dir (.click/assets) + static public/favicon.ico + synthetic shell.html:
    let hybrid = format!("{}/hybrid", dir);
    let hybrid_staging = format!("{}/staging", hybrid);
    std::fs::create_dir_all(format!("{}/public", hybrid)).unwrap();
    std::fs::create_dir_all(&hybrid_staging).unwrap();
    std::fs::write(format!("{}/public/favicon.ico", hybrid), &[0x00u8, 0x00, 0x01, 0x00, 0x01, 0x00]).unwrap();
    let mut hcfg = cfg_def.clone();
    hcfg.public_dir = ".click/assets".to_string();
    let shell_pages = vec![("shell.html".to_string(), "<!doctype html><html><head><title>Shell</title></head><body></body></html>".to_string())];
    let hf = guards::favicon_integrity(&hybrid, &hybrid_staging, &hcfg, &shell_pages).unwrap();
    assert!(hf.is_empty(), "expected hybrid shell.html + public/favicon.ico to pass, got {:?}", hf);

    // Hybrid/SSR site with invalid public/favicon.ico still fails closed even on shell.html:
    std::fs::write(format!("{}/public/favicon.ico", hybrid), b"<svg></svg>").unwrap();
    let hf_bad = guards::favicon_integrity(&hybrid, &hybrid_staging, &hcfg, &shell_pages).unwrap();
    assert!(hf_bad.iter().any(|x| x.rule == "favicon-ico-invalid"), "expected favicon-ico-invalid on hybrid public/, got {:?}", hf_bad);
    let _ = std::fs::remove_dir_all(&dir);
}
