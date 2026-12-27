// O(N) zero-copy-slice HTML and CSS minifiers written in Clack.
// Operates directly on byte arrays (UTF-8 multi-byte sequences have high bit >= 0x80 and pass through untouched).

/// Minify CSS in strict O(N) time: strips /* comments */, collapses whitespace safely,
/// preserves strings, UTF-8, custom properties, and calc() operators.
pub fn minify_css(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    let mut in_str: u8 = 0;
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
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < n {
                i += 2;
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
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
            pending_space = true;
            i += 1;
            continue;
        }
        if b == b'{' || b == b'}' || b == b';' || b == b',' || b == b'>' || b == b'~' {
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

/// Lowercase element name of the tag that starts at `pos` ("<p", "</p", "<!doctype").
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

/// Minify HTML in strict O(N) time: strips HTML comments, collapses whitespace safely,
/// preserves <pre>, <code>, <textarea>, <style>, and <script> verbatim.
pub fn minify_html(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    let mut raw_close: &str = "";

    while i < n {
        // Inside <pre>, <code>, <textarea>, <style>, <script>: verbatim until ITS OWN closing tag
        if !raw_close.is_empty() {
            if bytes[i] == b'<' && starts_with_ci(bytes, i, raw_close.as_bytes()) {
                raw_close = "";
            }
            out.push(bytes[i]);
            i += 1;
            continue;
        }

        // Strip <!-- ... --> comments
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

        // Handle tags
        if bytes[i] == b'<' {
            // Check raw-text elements
            raw_close = match tag_name(bytes, i).as_str() {
                "pre" => "</pre",
                "code" => "</code",
                "textarea" => "</textarea",
                "style" => "</style",
                "script" => "</script",
                _ => "",
            };

            // Copy tag collapsing redundant unquoted whitespace
            let mut in_q: u8 = 0;
            let mut prev_ws = false;
            out.push(b'<');
            i += 1;
            while i < n {
                let b = bytes[i];
                if in_q != 0 {
                    out.push(b);
                    if b == in_q {
                        in_q = 0;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    in_q = b;
                    prev_ws = false;
                    out.push(b);
                    i += 1;
                    continue;
                }
                if is_ws(b) {
                    if !prev_ws {
                        out.push(b' ');
                        prev_ws = true;
                    }
                    i += 1;
                    continue;
                }
                if b == b'>' {
                    if out.last().copied() == Some(b' ') {
                        out.pop();
                    }
                    out.push(b'>');
                    i += 1;
                    break;
                }
                prev_ws = false;
                out.push(b);
                i += 1;
            }
            continue;
        }

        // Text run up to next '<'
        let start = i;
        let mut all_ws = true;
        let mut has_nl = false;
        while i < n && bytes[i] != b'<' {
            let b = bytes[i];
            if !is_ws(b) {
                all_ws = false;
            } else if b == b'\n' || b == b'\r' {
                has_nl = true;
            }
            i += 1;
        }
        if all_ws {
            // A line break between inline elements is a visible space
            let mut lt = out.len();
            while lt > 0 && out[lt - 1] != b'<' { lt -= 1; }
            let droppable = has_nl && (lt == 0 || i >= n || is_block(tag_name(&out, lt - 1).as_str()) || is_block(tag_name(bytes, i).as_str()));
            if !droppable && i > start && out.last().copied() != Some(b' ') {
                out.push(b' ');
            }
        } else {
            let mut prev_ws = false;
            let mut k = start;
            while k < i {
                let b = bytes[k];
                if is_ws(b) {
                    if !prev_ws {
                        out.push(b' ');
                        prev_ws = true;
                    }
                } else {
                    out.push(b);
                    prev_ws = false;
                }
                k += 1;
            }
        }
    }

    // Trim leading/trailing ASCII whitespace
    let mut s = 0;
    let mut e = out.len();
    while s < e && is_ws(out[s]) { s += 1; }
    while e > s && is_ws(out[e - 1]) { e -= 1; }
    String::from_utf8(out[s..e].to_vec()).unwrap_or_else(|_| input.to_string())
}
