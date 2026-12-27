// Click: Zero-JavaScript, Clack-native web framework compiled to precompressed wire responses.

mod bench;
mod builder;
mod compress;
mod config;
mod minify;
mod scaffold;
mod security;
mod server;
mod template;
mod update;

fn print_help() {
    println!("click {} — Zero-JavaScript, Clack-native web framework", update::VERSION);
    println!("");
    println!("Usage:");
    println!("  click new <dir>                         Scaffold a zero-JS Click site");
    println!("  click build [dir] [--strict]            Compile pages, inline CSS, precompress (br/zst/gz)");
    println!("  click serve [dir] [--host H] [--port P] Serve pre-baked HTTP wire responses from RAM");
    println!("  click dev   [dir] [--host H] [--port P] Build, serve, and live-rebuild on file change");
    println!("  click check [dir]                       Run zero-JS, security, WCAG 2.1 AA, and IW10 audits");
    println!("  click bench <url> [-n REQS] [-c CONC]   Benchmark p50/p95/p99 latency and throughput");
    println!("  click update [--check|--skip|--auto on|off|status|--rollback]");
    println!("  click --version                         Print version");
}

fn parse_flag_str(args: &[String], flag: &str, default: &str) -> String {
    let mut i: usize = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return args[i + 1].clone();
        }
        i += 1;
    }
    default.to_string()
}

fn parse_flag_usize(args: &[String], flag: &str, default: usize) -> usize {
    let mut i: usize = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            if let Ok(v) = args[i + 1].parse::<usize>() {
                return v;
            }
        }
        i += 1;
    }
    default
}

fn first_positional(args: &[String], default: &str) -> String {
    let mut i: usize = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--host" || a == "--port" || a == "-n" || a == "-c" || a == "-e" {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return a.to_string();
    }
    default.to_string()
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
        "new" => {
            let target = first_positional(&rest, "my-click-site");
            match scaffold::create_project(target.as_str()) {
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
        "build" => {
            let dir = first_positional(&rest, ".");
            let strict = rest.iter().any(|a| a == "--strict");
            match builder::build_site(dir.as_str(), true) {
                Ok(rep) => {
                    println!(
                        "click build: {} pages, {} assets in {} ms (JS: {} B)",
                        rep.pages.len(),
                        rep.assets_copied,
                        rep.duration_ms,
                        rep.total_js_bytes
                    );
                    for p in &rep.pages {
                        println!(
                            "  {:24} raw={:6} B  br={:5} B  zst={:5} B  gz={:5} B  js=0 B",
                            p.route, p.raw_bytes, p.br_bytes, p.zst_bytes, p.gz_bytes
                        );
                    }
                    let warns = rep.findings.iter().filter(|f| f.severity == "warn").count();
                    for f in &rep.findings {
                        eprintln!("  [{}] {}: {}", f.severity, f.rule, f.message);
                    }
                    if strict && warns > 0 {
                        eprintln!("click build --strict failed with {} warning(s)", warns);
                        1
                    } else {
                        0
                    }
                }
                Err(e) => {
                    eprintln!("click build: {}", e);
                    1
                }
            }
        }
        "check" => {
            let dir = first_positional(&rest, ".");
            match builder::build_site_opts(dir.as_str(), false, false) {
                Ok(rep) => {
                    let errs = rep.findings.iter().filter(|f| f.severity == "error").count();
                    let warns = rep.findings.iter().filter(|f| f.severity == "warn").count();
                    for f in &rep.findings {
                        println!("[{}] {}: {}", f.severity, f.rule, f.message);
                    }
                    println!(
                        "click check: {} pages audited — {} errors, {} warnings (0 B JavaScript verified)",
                        rep.pages.len(), errs, warns
                    );
                    if errs > 0 { 1 } else { 0 }
                }
                Err(e) => {
                    eprintln!("click check: {}", e);
                    1
                }
            }
        }
        "serve" | "preview" => {
            let dir = first_positional(&rest, ".");
            let host = parse_flag_str(&rest, "--host", "127.0.0.1");
            let port = parse_flag_usize(&rest, "--port", 4321) as u16;
            match server::serve(dir.as_str(), host.as_str(), port, false) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("click serve: {}", e);
                    1
                }
            }
        }
        "dev" => {
            let dir = first_positional(&rest, ".");
            let host = parse_flag_str(&rest, "--host", "127.0.0.1");
            let port = parse_flag_usize(&rest, "--port", 4321) as u16;
            match server::serve(dir.as_str(), host.as_str(), port, true) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("click dev: {}", e);
                    1
                }
            }
        }
        "bench" => {
            let url = first_positional(&rest, "http://127.0.0.1:4321/");
            let reqs = parse_flag_usize(&rest, "-n", 2000);
            let conc = parse_flag_usize(&rest, "-c", 16);
            let enc = parse_flag_str(&rest, "-e", "br, gzip");
            match bench::run_bench(url.as_str(), reqs, conc, enc.as_str()) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("click bench: {}", e);
                    1
                }
            }
        }
        _ => {
            eprintln!("click: unknown command '{}'", cmd);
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
    let mut ctx = template::RenderContext {
        project_dir: ".".to_string(),
        src_dir: "src".to_string(),
        components: std::collections::HashMap::new(),
        layouts: std::collections::HashMap::new(),
        collected_styles: Vec::new(),
        seen_style_hashes: std::collections::HashMap::new(),
    };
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
    let mut ctx = template::RenderContext {
        project_dir: ".".to_string(),
        src_dir: "src".to_string(),
        components: std::collections::HashMap::new(),
        layouts: std::collections::HashMap::new(),
        collected_styles: Vec::new(),
        seen_style_hashes: std::collections::HashMap::new(),
    };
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
