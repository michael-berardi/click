// Strict O(N) HTML and CSS minifiers written in Clack.
// Operates directly on byte arrays (UTF-8 multi-byte sequences have high bit >= 0x80 and pass through untouched).

fn is_hex_byte(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

/// Minify CSS in strict O(N) time: strips /* comments */ (without fusing adjacent tokens like `0/**/auto`),
/// preserves unquoted `url(...)`, strings, CSS backslash/hex escapes (`\31  .foo`, `\:` `\[` `\]`),
/// UTF-8, custom properties (including `--var: ;`), and `calc()` operators.
pub fn minify_css(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    let mut in_str: u8 = 0;
    let mut in_url = false;
    let mut pending_space = false;

    while i < n {
        let b = bytes[i];
        if in_str != 0 {
            out.push(b);
            if b == b'\\' && i + 1 < n {
                i += 1;
                out.push(bytes[i]);
            } else if b == in_str {
                in_str = 0;
            }
            i += 1;
            continue;
        }
        if in_url {
            if b == b')' {
                in_url = false;
                out.push(b);
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_str = b;
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < n {
                i += 2;
            }
            // Comments separate adjacent ident/number/percent tokens (`0/**/auto` -> `0 auto`), never `.a/**/.b` -> `.a .b`
            if let Some(&prev) = out.last() {
                if i < n {
                    let next = bytes[i];
                    let prev_tok = prev.is_ascii_alphanumeric() || prev == b'%' || prev == b'_' || prev == b'-' || prev == b')';
                    let next_tok = next.is_ascii_alphanumeric() || next == b'_' || next == b'-' || next == b'(' || (next == b'.' && i + 1 < n && bytes[i + 1].is_ascii_digit());
                    if prev_tok && next_tok {
                        pending_space = true;
                    }
                }
            }
            continue;
        }
        // Detect unquoted `url(` so `url(/a/*.png)` is never misread as a CSS comment
        if (b == b'u' || b == b'U') && i + 3 < n && starts_with_ci(bytes, i, b"url(") {
            if pending_space && needs_space_before_bytes(&out, b) {
                out.push(b' ');
            }
            pending_space = false;
            out.push(bytes[i]);
            out.push(bytes[i + 1]);
            out.push(bytes[i + 2]);
            out.push(bytes[i + 3]);
            i += 4;
            in_url = true;
            continue;
        }
        // Preserve CSS backslash & hex escapes outside strings (including trailing space after hex escape `\31 `)
        if b == b'\\' && i + 1 < n {
            if pending_space && needs_space_before_bytes(&out, b) {
                out.push(b' ');
            }
            pending_space = false;
            out.push(b);
            i += 1;
            if is_hex_byte(bytes[i]) {
                let mut hcnt = 0;
                while i < n && hcnt < 6 && is_hex_byte(bytes[i]) {
                    out.push(bytes[i]);
                    i += 1;
                    hcnt += 1;
                }
                // One whitespace byte terminates a CSS hex escape; emit it verbatim so subsequent space stays descendant combinator
                if i < n && is_ws(bytes[i]) {
                    out.push(b' ');
                    i += 1;
                }
            } else {
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            if pending_space && needs_space_before_bytes(&out, b) {
                out.push(b' ');
            }
            pending_space = false;
            in_str = b;
            out.push(b);
            i += 1;
            continue;
        }
        if is_ws(b) {
            pending_space = true;
            i += 1;
            continue;
        }
        if b == b'{' || b == b'}' || b == b';' || b == b',' || b == b'>' || b == b'~' {
            if b == b';' && pending_space && out.last().copied() == Some(b':') {
                out.push(b' ');
            }
            if b == b'}' && out.last().copied() == Some(b';') {
                out.pop();
            }
            pending_space = false;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b':' {
            let last = out.last().copied().unwrap_or(0);
            if pending_space && last != b'{' && last != b';' && last != b'}' && last != b',' && last != b'(' && last != b':' {
                out.push(b' ');
            }
            pending_space = false;
            out.push(b':');
            i += 1;
            continue;
        }
        if pending_space {
            if needs_space_before_bytes(&out, b) {
                out.push(b' ');
            }
            pending_space = false;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn needs_space_before_bytes(out: &Vec<u8>, next: u8) -> bool {
    let Some(last) = out.last().copied() else {
        return false;
    };
    if last == b'{' || last == b'}' || last == b';' || last == b',' || last == b'(' || last == b'>' || last == b'~' {
        return false;
    }
    if last == b':' && next != b'(' {
        return false;
    }
    if next == b')' {
        return false;
    }
    true
}

fn starts_with_ci(bytes: &[u8], pos: usize, lit: &[u8]) -> bool {
    if pos + lit.len() > bytes.len() {
        return false;
    }
    let mut k: usize = 0;
    while k < lit.len() {
        let a = bytes[pos + k];
        let b = lit[k];
        let al = if a >= b'A' && a <= b'Z' { a + 32 } else { a };
        if al != b {
            return false;
        }
        k += 1;
    }
    true
}

fn tag_name(bytes: &[u8], pos: usize) -> String {
    let mut i = pos + 1;
    if i < bytes.len() && bytes[i] == b'/' { i += 1; }
    let mut name = String::new();
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'!') {
        name.push((bytes[i] as char).to_ascii_lowercase());
        i += 1;
    }
    name
}

fn is_block(name: &str) -> bool {
    matches!(name, "!doctype" | "!--" | "html" | "head" | "body" | "meta" | "link" | "title" | "style" | "script" | "base"
        | "main" | "header" | "footer" | "nav" | "section" | "article" | "aside" | "div" | "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
        | "ul" | "ol" | "li" | "dl" | "dt" | "dd" | "table" | "thead" | "tbody" | "tfoot" | "tr" | "td" | "th" | "caption" | "colgroup" | "col"
        | "form" | "fieldset" | "legend" | "figure" | "figcaption" | "blockquote" | "pre" | "hr" | "br" | "address" | "details" | "summary"
        | "dialog" | "option" | "optgroup" | "source" | "track")
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r'
}

/// Strict O(N) HTML minifier: tracks `last_was_tag` + `last_tag_block` in O(1) (no backward scans!),
/// preserves `a > b` text spaces, and preserves <pre>, <code>, <textarea>, <style>, <script> verbatim.
pub fn minify_html(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    let mut raw_close: &str = "";
    let mut last_was_tag = false;
    let mut last_tag_block = false;

    while i < n {
        if !raw_close.is_empty() {
            if bytes[i] == b'<' && starts_with_ci(bytes, i, raw_close.as_bytes()) {
                raw_close = "";
            }
            out.push(bytes[i]);
            i += 1;
            continue;
        }

        if bytes[i] == b'<' && i + 3 < n && bytes[i + 1] == b'!' && bytes[i + 2] == b'-' && bytes[i + 3] == b'-' {
            i += 4;
            while i + 2 < n && !(bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>') {
                i += 1;
            }
            if i + 2 < n {
                i += 3;
            }
            continue;
        }

        if is_ws(bytes[i]) {
            while i < n && is_ws(bytes[i]) {
                i += 1;
            }
            if out.is_empty() || i >= n {
                continue;
            }
            let next_is_tag = bytes[i] == b'<';
            let next_block = if next_is_tag {
                let nt = tag_name(bytes, i);
                is_block(nt.as_str())
            } else {
                false
            };
            if (last_was_tag && last_tag_block) || (next_is_tag && next_block) {
                continue;
            }
            out.push(b' ');
            continue;
        }

        if bytes[i] == b'<' {
            let tag_start = i;
            let mut in_q: u8 = 0;
            while i < n {
                let b = bytes[i];
                out.push(b);
                i += 1;
                if in_q != 0 {
                    if b == in_q { in_q = 0; }
                } else if b == b'"' || b == b'\'' {
                    in_q = b;
                } else if b == b'>' {
                    break;
                }
            }
            let tname = tag_name(bytes, tag_start);
            last_was_tag = true;
            last_tag_block = is_block(tname.as_str());
            if tag_start + 1 < n && bytes[tag_start + 1] != b'/' {
                if tname == "pre" { raw_close = "</pre"; }
                else if tname == "code" { raw_close = "</code"; }
                else if tname == "textarea" { raw_close = "</textarea"; }
                else if tname == "style" { raw_close = "</style"; }
                else if tname == "script" { raw_close = "</script"; }
            }
            continue;
        }

        last_was_tag = false;
        last_tag_block = false;
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}
