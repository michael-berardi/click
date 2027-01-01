// Strict O(N) HTML and CSS minifiers written in Clack.
// Operates directly on byte arrays (UTF-8 multi-byte sequences have high bit >= 0x80 and pass through untouched).

fn is_hex_byte(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

fn is_safe_unquoted_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'?' | b'#' | b'[' | b']'
                | b'@' | b'!' | b'$' | b'&' | b'+' | b',' | b';' | b'=' | b'%'
        )
}

/// Check whether a `#` inside `{ ... }` belongs to a declaration value (hits `;` or `}` before `{`).
fn is_decl_value_ahead(bytes: &[u8], start: usize) -> bool {
    let n = bytes.len();
    let mut i = start;
    let mut in_str: u8 = 0;
    let mut paren: usize = 0;
    while i < n {
        let b = bytes[i];
        if in_str != 0 {
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if b == in_str {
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
            if i + 1 < n { i += 2; }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = b;
        } else if b == b'(' {
            paren += 1;
        } else if b == b')' {
            paren = paren.saturating_sub(1);
        } else if paren == 0 {
            if b == b';' || b == b'}' {
                return true;
            }
            if b == b'{' {
                return false;
            }
        }
        i += 1;
    }
    false
}

/// True if the property name written just before `:` in `out` is a CSS custom property (`--*`).
fn prev_prop_is_custom(out: &[u8]) -> bool {
    let mut k = out.len();
    while k > 0 && is_ws(out[k - 1]) {
        k -= 1;
    }
    let end = k;
    while k > 0 && !matches!(out[k - 1], b'{' | b';' | b'}' | b'(' | b')' | b' ' | b'\t' | b'\n' | b'\r') {
        k -= 1;
    }
    end >= k + 2 && out[k] == b'-' && out[k + 1] == b'-'
}

/// Minify CSS in strict O(N) time: strips /* comments */ (without fusing adjacent tokens like `0/**/auto`),
/// preserves unquoted `url(...)`, strings, CSS backslash/hex escapes (`\31  .foo`, `\:` `\[` `\]`),
/// UTF-8, custom properties (including `--var: ;`), `@property`, and `calc()` operators.
/// Applies safe spec-compliant savings: no space before `!important`, leading-zero drop on fractional
/// numbers (`0.5` -> `.5`), 6/8-digit -> 3/4-digit hex colors in declaration values, and safe `url("...")` unquoting.
pub fn minify_css(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    let mut in_str: u8 = 0;
    let mut in_url = false;
    let mut pending_space = false;
    let mut brace_depth: usize = 0;
    let mut in_decl_val = false;
    let mut in_custom_prop = false;
    let mut at_property_depth: Option<usize> = None;
    let mut in_container_prelude = false;
    let mut style_query_depth: usize = 0;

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
        // Track `@property` blocks so `initial-value` stays untouched
        if b == b'@' && at_property_depth.is_none() && starts_with_ci(bytes, i, b"@property") {
            let after = i + 9;
            if after < n && (is_ws(bytes[after]) || bytes[after] == b'{') {
                at_property_depth = Some(brace_depth);
            }
        }
        // Track `@container` preludes so `style(...)` query tokens keep exact raw values (e.g. `0.5`)
        if b == b'@' && starts_with_ci(bytes, i, b"@container") {
            let after = i + 10;
            if after < n && (is_ws(bytes[after]) || bytes[after] == b'(') {
                in_container_prelude = true;
                style_query_depth = 0;
            }
        }
        if in_container_prelude {
            if style_query_depth == 0 && (b == b's' || b == b'S') && i + 5 < n && starts_with_ci(bytes, i, b"style(") {
                let prev = out.last().copied().unwrap_or(0);
                let prev_ident = !pending_space && (prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-');
                if !prev_ident {
                    if pending_space && needs_space_before_bytes(&out, b) {
                        out.push(b' ');
                    }
                    pending_space = false;
                    out.extend_from_slice(&bytes[i..i + 6]);
                    i += 6;
                    style_query_depth = 1;
                    continue;
                }
            } else if style_query_depth > 0 {
                if b == b'(' {
                    style_query_depth += 1;
                } else if b == b')' {
                    style_query_depth -= 1;
                }
            }
        }
        // Detect `url(` so `url(/a/*.png)` is never misread as a CSS comment, and strip redundant quotes safely
        if (b == b'u' || b == b'U') && i + 3 < n && starts_with_ci(bytes, i, b"url(") {
            if pending_space && needs_space_before_bytes(&out, b) {
                out.push(b' ');
            }
            pending_space = false;
            // Check if `url( "..." )` can be safely unquoted
            let mut k = i + 4;
            while k < n && is_ws(bytes[k]) {
                k += 1;
            }
            if k < n && (bytes[k] == b'"' || bytes[k] == b'\'') {
                let q = bytes[k];
                let inner_start = k + 1;
                let mut m = inner_start;
                let mut safe = true;
                while m < n && bytes[m] != q {
                    if bytes[m] == b'\\' || !is_safe_unquoted_url_byte(bytes[m]) {
                        safe = false;
                        break;
                    }
                    m += 1;
                }
                if safe && m < n && bytes[m] == q && m > inner_start {
                    let mut end = m + 1;
                    while end < n && is_ws(bytes[end]) {
                        end += 1;
                    }
                    let inner = &bytes[inner_start..m];
                    let is_data = inner.len() >= 5 && starts_with_ci(inner, 0, b"data:");
                    let has_comment = inner.windows(2).any(|w| w == b"/*" || w == b"*/");
                    if end < n && bytes[end] == b')' && !is_data && !has_comment {
                        out.extend_from_slice(b"url(");
                        out.extend_from_slice(inner);
                        out.push(b')');
                        i = end + 1;
                        continue;
                    }
                }
            }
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
        // Suppress space before `!important`
        if b == b'!' {
            pending_space = false;
            out.push(b'!');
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
            if b == b'{' {
                brace_depth += 1;
                in_decl_val = false;
                in_custom_prop = false;
                in_container_prelude = false;
                style_query_depth = 0;
            } else if b == b'}' {
                brace_depth = brace_depth.saturating_sub(1);
                in_decl_val = false;
                in_custom_prop = false;
                in_container_prelude = false;
                style_query_depth = 0;
                if let Some(d) = at_property_depth {
                    if brace_depth <= d {
                        at_property_depth = None;
                    }
                }
            } else if b == b';' {
                in_decl_val = false;
                in_custom_prop = false;
                in_container_prelude = false;
                style_query_depth = 0;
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
            if brace_depth > 0 && !in_decl_val {
                in_custom_prop = prev_prop_is_custom(&out);
                in_decl_val = true;
            }
            pending_space = false;
            out.push(b':');
            i += 1;
            continue;
        }
        // Shorten 6-digit (#rrggbb -> #rgb) and 8-digit (#rrggbbaa -> #rgba) hex colors in declaration values only
        if b == b'#' && brace_depth > 0 && in_decl_val && !in_custom_prop && at_property_depth.is_none() && style_query_depth == 0 {
            if pending_space && needs_space_before_bytes(&out, b) {
                out.push(b' ');
            }
            pending_space = false;
            let mut hlen = 0usize;
            while i + 1 + hlen < n && hlen < 9 && is_hex_byte(bytes[i + 1 + hlen]) {
                hlen += 1;
            }
            let after_ok = i + 1 + hlen >= n
                || !(bytes[i + 1 + hlen].is_ascii_alphanumeric() || bytes[i + 1 + hlen] == b'-' || bytes[i + 1 + hlen] == b'_');
            if after_ok && (hlen == 6 || hlen == 8) && is_decl_value_ahead(bytes, i + 1 + hlen) {
                let d = &bytes[i + 1..i + 1 + hlen];
                let pairs_match = if hlen == 6 {
                    d[0].eq_ignore_ascii_case(&d[1])
                        && d[2].eq_ignore_ascii_case(&d[3])
                        && d[4].eq_ignore_ascii_case(&d[5])
                } else {
                    d[0].eq_ignore_ascii_case(&d[1])
                        && d[2].eq_ignore_ascii_case(&d[3])
                        && d[4].eq_ignore_ascii_case(&d[5])
                        && d[6].eq_ignore_ascii_case(&d[7])
                };
                if pairs_match {
                    out.push(b'#');
                    out.push(d[0].to_ascii_lowercase());
                    out.push(d[2].to_ascii_lowercase());
                    out.push(d[4].to_ascii_lowercase());
                    if hlen == 8 {
                        out.push(d[6].to_ascii_lowercase());
                    }
                    i += 1 + hlen;
                    continue;
                }
            }
            out.push(b'#');
            i += 1;
            continue;
        }
        // Drop leading zero on fractional numbers (`0.5rem` -> `.5rem`, `-0.25` -> `-.25`) outside custom props, @property & @container style(...)
        if b == b'0' && !in_custom_prop && at_property_depth.is_none() && style_query_depth == 0 && i + 2 < n && bytes[i + 1] == b'.' && bytes[i + 2].is_ascii_digit() {
            let flush = pending_space && needs_space_before_bytes(&out, b'.');
            let prev = if flush { b' ' } else { out.last().copied().unwrap_or(0) };
            let prev_part_of_tok = prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.';
            if !prev_part_of_tok {
                if flush {
                    out.push(b' ');
                }
                pending_space = false;
                i += 1; // skip the leading '0'; next iteration emits '.' and digits
                continue;
            }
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

/// Zero-alloc lowercase tag name into a stack `[u8; 16]` buffer.
fn tag_name_buf(bytes: &[u8], pos: usize) -> ([u8; 16], usize) {
    let mut i = pos + 1;
    if i < bytes.len() && bytes[i] == b'/' {
        i += 1;
    }
    let mut buf = [0u8; 16];
    let mut len = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'!') {
        if len < 16 {
            buf[len] = bytes[i].to_ascii_lowercase();
            len += 1;
        } else {
            // Tag name longer than 16 bytes cannot match any known block or raw tag
            return (buf, 0);
        }
        i += 1;
    }
    (buf, len)
}

fn is_block_bytes(name: &[u8]) -> bool {
    matches!(
        name,
        b"!doctype" | b"!--" | b"html" | b"head" | b"body" | b"meta" | b"link" | b"title" | b"style" | b"script" | b"base"
            | b"main" | b"header" | b"footer" | b"nav" | b"section" | b"article" | b"aside" | b"div" | b"p"
            | b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6" | b"hgroup" | b"search" | b"menu"
            | b"ul" | b"ol" | b"li" | b"dl" | b"dt" | b"dd"
            | b"table" | b"thead" | b"tbody" | b"tfoot" | b"tr" | b"td" | b"th" | b"caption" | b"colgroup" | b"col"
            | b"form" | b"fieldset" | b"legend" | b"figure" | b"figcaption" | b"blockquote" | b"pre" | b"hr"
            | b"address" | b"details" | b"summary" | b"dialog" | b"option" | b"optgroup" | b"source" | b"track"
    )
}

fn is_safe_bool_attr(name: &[u8]) -> bool {
    let mut buf = [0u8; 16];
    if name.len() > 16 {
        return false;
    }
    for (idx, &b) in name.iter().enumerate() {
        buf[idx] = b.to_ascii_lowercase();
    }
    matches!(
        &buf[..name.len()],
        b"disabled" | b"checked" | b"open" | b"hidden" | b"required" | b"readonly" | b"novalidate"
            | b"defer" | b"async" | b"multiple" | b"selected" | b"controls" | b"autoplay"
            | b"loop" | b"muted" | b"playsinline" | b"inert"
    )
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r'
}

/// Minify an opening HTML tag slice `<tag ...>`: collapses outer tag whitespace, normalizes `class="..."`,
/// shortens the 17 safe HTML5 boolean attributes, and never strips space before `/>` after an unquoted attr.
/// Returns `true` if the tag carries `type="application/ld+json"` (for JSON-LD minification).
fn write_minified_open_tag(tag: &[u8], out: &mut Vec<u8>) -> bool {
    let n = tag.len();
    if n < 3 || tag[0] != b'<' || tag[n - 1] != b'>' || tag[1] == b'/' || tag[1] == b'!' || tag[1] == b'?' {
        out.extend_from_slice(tag);
        return false;
    }
    let start_out = out.len();
    let mut is_json_ld = false;
    // Copy `<` + tag name
    let mut i = 1usize;
    while i < n && !is_ws(tag[i]) && tag[i] != b'>' && tag[i] != b'/' {
        i += 1;
    }
    out.extend_from_slice(&tag[..i]);
    let mut last_was_unquoted = false;

    while i < n {
        while i < n && is_ws(tag[i]) {
            i += 1;
        }
        if i >= n {
            out.truncate(start_out);
            out.extend_from_slice(tag);
            return is_json_ld;
        }
        if tag[i] == b'>' {
            if i != n - 1 {
                out.truncate(start_out);
                out.extend_from_slice(tag);
                return false;
            }
            out.push(b'>');
            return is_json_ld;
        }
        if tag[i] == b'/' && i + 1 < n && tag[i + 1] == b'>' {
            if i + 1 != n - 1 {
                out.truncate(start_out);
                out.extend_from_slice(tag);
                return false;
            }
            // Never fuse `/` onto a preceding unquoted attribute value (`<input value=foo />`)
            if last_was_unquoted {
                out.push(b' ');
            }
            out.extend_from_slice(b"/>");
            return is_json_ld;
        }
        // Parse attribute name
        let name_start = i;
        while i < n && !is_ws(tag[i]) && tag[i] != b'=' && tag[i] != b'>' && tag[i] != b'/' {
            i += 1;
        }
        let name = &tag[name_start..i];
        if name.is_empty() {
            // Unexpected syntax (e.g. stray `/` or `=`) -> preserve original tag verbatim
            out.truncate(start_out);
            out.extend_from_slice(tag);
            return is_json_ld;
        }
        while i < n && is_ws(tag[i]) {
            i += 1;
        }
        if i >= n || tag[i] != b'=' {
            out.push(b' ');
            out.extend_from_slice(name);
            last_was_unquoted = false;
            continue;
        }
        // Has `=`
        i += 1;
        while i < n && is_ws(tag[i]) {
            i += 1;
        }
        if i >= n || tag[i] == b'>' {
            out.truncate(start_out);
            out.extend_from_slice(tag);
            return is_json_ld;
        }
        if tag[i] == b'"' || tag[i] == b'\'' {
            let q = tag[i];
            i += 1;
            let v_start = i;
            while i < n && tag[i] != q {
                i += 1;
            }
            if i >= n {
                out.truncate(start_out);
                out.extend_from_slice(tag);
                return is_json_ld;
            }
            let val = &tag[v_start..i];
            i += 1; // skip closing quote
            if name.eq_ignore_ascii_case(b"type") && val.trim_ascii().eq_ignore_ascii_case(b"application/ld+json") {
                is_json_ld = true;
            }
            if is_safe_bool_attr(name) && (val.is_empty() || val.eq_ignore_ascii_case(name)) {
                out.push(b' ');
                out.extend_from_slice(name);
            } else if name.eq_ignore_ascii_case(b"class") {
                out.push(b' ');
                out.extend_from_slice(name);
                out.push(b'=');
                out.push(q);
                let mut prev_ws = true;
                let mut wrote = false;
                for &vb in val {
                    if is_ws(vb) {
                        prev_ws = true;
                    } else {
                        if prev_ws && wrote {
                            out.push(b' ');
                        }
                        out.push(vb);
                        prev_ws = false;
                        wrote = true;
                    }
                }
                out.push(q);
            } else {
                out.push(b' ');
                out.extend_from_slice(name);
                out.push(b'=');
                out.push(q);
                out.extend_from_slice(val);
                out.push(q);
            }
            last_was_unquoted = false;
        } else {
            let v_start = i;
            while i < n && !is_ws(tag[i]) && tag[i] != b'>' {
                i += 1;
            }
            let val = &tag[v_start..i];
            if name.eq_ignore_ascii_case(b"type") && val.eq_ignore_ascii_case(b"application/ld+json") {
                is_json_ld = true;
            }
            if is_safe_bool_attr(name) && val.eq_ignore_ascii_case(name) {
                out.push(b' ');
                out.extend_from_slice(name);
                last_was_unquoted = false;
            } else {
                out.push(b' ');
                out.extend_from_slice(name);
                out.push(b'=');
                out.extend_from_slice(val);
                last_was_unquoted = true;
            }
        }
    }
    out.truncate(start_out);
    out.extend_from_slice(tag);
    is_json_ld
}

/// Strip ASCII whitespace outside JSON string literals only when `body` is valid JSON,
/// preserving exact escape sequences (`\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`) and key order.
fn minify_json_ld_raw(body: &str, out: &mut Vec<u8>) {
    if serde_json::from_str::<serde_json::Value>(body).is_err() {
        out.extend_from_slice(body.as_bytes());
        return;
    }
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i]);
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
            out.push(b);
        } else if !is_ws(b) {
            out.push(b);
        }
        i += 1;
    }
}

fn find_close_tag_ci(bytes: &[u8], from: usize, close: &[u8]) -> Option<usize> {
    let mut j = from;
    while j + close.len() <= bytes.len() {
        if bytes[j] == b'<' && starts_with_ci(bytes, j, close) {
            return Some(j);
        }
        j += 1;
    }
    None
}

/// Strict O(N) HTML minifier: zero-alloc stack tag names, caches whitespace lookahead,
/// safely collapses opening-tag whitespace / `class` whitespace / HTML5 boolean attrs,
/// safely minifies JSON-LD and inline `<style>` blocks, preserves `a > b` text spaces,
/// and preserves `<pre>`, `<code>`, `<textarea>`, and non-JSON-LD `<script>` verbatim.
pub fn minify_html(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    let mut raw_close: &[u8] = b"";
    let mut last_was_tag = false;
    let mut last_tag_block = false;
    let mut cached_tag_pos: usize = usize::MAX;
    let mut cached_tag_buf: [u8; 16] = [0u8; 16];
    let mut cached_tag_len: usize = 0;
    let mut cached_tag_block = false;

    while i < n {
        if !raw_close.is_empty() {
            if bytes[i] == b'<' && starts_with_ci(bytes, i, raw_close) {
                raw_close = b"";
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
                let (nb, nl) = tag_name_buf(bytes, i);
                let blk = is_block_bytes(&nb[..nl]);
                cached_tag_pos = i;
                cached_tag_buf = nb;
                cached_tag_len = nl;
                cached_tag_block = blk;
                blk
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
            let is_open = tag_start + 1 < n && bytes[tag_start + 1].is_ascii_alphabetic();
            if is_open {
                i += 1;
                while i < n && !is_ws(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
                    i += 1;
                }
                let mut expect_val = false;
                while i < n {
                    let b = bytes[i];
                    if b == b'>' {
                        i += 1;
                        break;
                    }
                    if expect_val {
                        if is_ws(b) {
                            i += 1;
                            continue;
                        }
                        expect_val = false;
                        if b == b'"' || b == b'\'' {
                            let q = b;
                            i += 1;
                            while i < n && bytes[i] != q {
                                i += 1;
                            }
                            if i < n {
                                i += 1;
                            }
                        } else {
                            while i < n && !is_ws(bytes[i]) && bytes[i] != b'>' {
                                i += 1;
                            }
                        }
                    } else {
                        if b == b'=' {
                            expect_val = true;
                        }
                        i += 1;
                    }
                }
            } else {
                let mut in_q: u8 = 0;
                while i < n {
                    let b = bytes[i];
                    i += 1;
                    if in_q != 0 {
                        if b == in_q {
                            in_q = 0;
                        }
                    } else if b == b'"' || b == b'\'' {
                        in_q = b;
                    } else if b == b'>' {
                        break;
                    }
                }
            }
            let tag_slice = &bytes[tag_start..i];
            let is_json_ld = if is_open {
                write_minified_open_tag(tag_slice, &mut out)
            } else {
                out.extend_from_slice(tag_slice);
                false
            };
            let (tbuf, tlen, blk) = if cached_tag_pos == tag_start {
                (cached_tag_buf, cached_tag_len, cached_tag_block)
            } else {
                let (nb, nl) = tag_name_buf(bytes, tag_start);
                (nb, nl, is_block_bytes(&nb[..nl]))
            };
            let tname = &tbuf[..tlen];
            last_was_tag = true;
            last_tag_block = blk;
            if is_open {
                if tname == b"pre" {
                    raw_close = b"</pre";
                } else if tname == b"code" {
                    raw_close = b"</code";
                } else if tname == b"textarea" {
                    raw_close = b"</textarea";
                } else if tname == b"style" {
                    if let Some(close_pos) = find_close_tag_ci(bytes, i, b"</style") {
                        let body = &input[i..close_pos];
                        if !body.contains("<![CDATA[")
                            && (body.contains('\n') || body.contains('\r') || body.contains('\t') || body.contains("/*") || body.contains("  "))
                        {
                            out.extend_from_slice(minify_css(body).as_bytes());
                        } else {
                            out.extend_from_slice(body.as_bytes());
                        }
                        i = close_pos;
                    } else {
                        raw_close = b"</style";
                    }
                } else if tname == b"script" {
                    if is_json_ld {
                        if let Some(close_pos) = find_close_tag_ci(bytes, i, b"</script") {
                            let body = &input[i..close_pos];
                            minify_json_ld_raw(body, &mut out);
                            i = close_pos;
                        } else {
                            raw_close = b"</script";
                        }
                    } else {
                        raw_close = b"</script";
                    }
                }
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

#[test]
fn test_minify_preserves_unquoted_apostrophes_stray_quotes_and_container_style() {
    let h1 = minify_html("<p title=it's>Hello there's</p><p>after</p>");
    assert!(h1.contains("Hello there's</p><p>after</p>"), "content dropped: {}", h1);
    let h2 = minify_html("<a href=\"/x\"\" class=y>one</a>");
    assert!(h2.contains("one</a>"), "content dropped: {}", h2);
    let mut out = Vec::new();
    let raw = b"<p title=it's>Hello there's</p>";
    assert!(!write_minified_open_tag(raw, &mut out));
    assert_eq!(out, raw);

    let css = minify_css("@container style(--opacity: 0.5) { .a { opacity: 0.5; } }");
    assert!(css.contains("style(--opacity:0.5)"), "lost leading zero in @container style(): {}", css);
    assert!(css.contains("opacity:.5"), "body should still minify: {}", css);
}
