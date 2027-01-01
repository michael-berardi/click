// Finds focusout and blur handlers that close a menu when `relatedTarget` is null.
//
// WebKit does not focus a clicked button or link. The mousedown sends focusout with a null `relatedTarget`, so
// `!menu.contains(e.relatedTarget)` is true, the menu closes, and the click that follows hits nothing.
//
// Each handler is walked twice, minified or not: once with a null `relatedTarget`, once with one inside the menu.
// A close that only the first walk reaches is the bug. Anything that cannot be known counts as "maybe".

use std::collections::HashMap;

const NONE: usize = usize::MAX;
const MAX_WALK_DEPTH: usize = 128;
const ASSIGN: [&str; 12] = ["=", "+=", "-=", "*=", "/=", "&&=", "||=", "??=", "|=", "&=", "%=", "^="];
const PUNCT: [&str; 33] = [">>>=", "===", "!==", "**=", "<<=", ">>=", ">>>", "...", "&&=", "||=", "??=", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.",
    "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**"];
/// Words in the name of a function that opens or closes something.
const CLOSING: [&str; 14] = ["close", "hide", "hidden", "toggle", "collapse", "dismiss", "menu", "dropdown", "popover", "open", "expand", "visible", "show", "drawer"];
/// Words in the name of a function that does something harmless when focus leaves.
const PASSIVE: [&str; 13] = ["pause", "resume", "autoplay", "start", "stop", "track", "hover", "focus", "drag", "touch", "timeout", "timer", "animationframe"];

#[derive(Clone, Copy, PartialEq)]
enum Kind { Word, Text, Number, Punct }

/// What is known about a value.
#[derive(Clone, Copy, PartialEq)]
enum Val { True, False, Null, Object, Unknown }

#[derive(Clone, Copy)]
struct Func { params: (usize, usize), body: (usize, usize), block: bool, end: usize }

enum Found { Function(Func), Setter, Nothing }

/// Value of an expression, and the token of the name it ends in (`NONE` without one).
#[derive(Clone, Copy)]
struct Out { val: Val, name: usize, member: bool }

struct Script {
    code: String,
    toks: Vec<(Kind, usize, usize)>,
    /// The other bracket of a pair, or `NONE`
    pair: Vec<usize>,
    /// The `{` around a token, or `NONE`
    block: Vec<usize>,
    /// Tokens where a name gets a value
    defs: HashMap<String, Vec<usize>>,
}

fn known(val: Val) -> Option<bool> {
    match val { Val::True | Val::Object => Some(true), Val::False | Val::Null => Some(false), Val::Unknown => None }
}

fn plain(val: Val) -> Out { Out { val, name: NONE, member: false } }

/// Zero-allocation ASCII case-insensitive substring search (`needle` must be lowercase ASCII).
fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    let m = needle.len();
    if m == 0 { return true; }
    if haystack.len() < m { return false; }
    let first = needle[0];
    let last = haystack.len() - m;
    let mut i = 0usize;
    while i <= last {
        if haystack[i].to_ascii_lowercase() == first {
            let mut k = 1usize;
            while k < m && haystack[i + k].to_ascii_lowercase() == needle[k] { k += 1; }
            if k == m { return true; }
        }
        i += 1;
    }
    false
}

fn has_word_ci(name: &str, words: &[&str]) -> bool {
    let b = name.as_bytes();
    words.iter().any(|w| contains_ascii_ci(b, w.as_bytes()))
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

impl Script {
    fn new(code: String) -> Script {
        let mut toks: Vec<(Kind, usize, usize)> = Vec::new();
        let b = code.as_bytes();
        let n = b.len();
        let mut i = 0usize;
        while i < n {
            let c = b[i];
            if c.is_ascii_whitespace() { i += 1; continue; }
            let start = i;
            if crate::guards::is_ident(c) {
                while i < n && (crate::guards::is_ident(b[i]) || (c.is_ascii_digit() && b[i] == b'.')) { i += 1; }
                toks.push((if c.is_ascii_digit() { Kind::Number } else { Kind::Word }, start, i));
                continue;
            }
            if matches!(c, b'"' | b'\'' | b'`') {
                let mut j = i + 1;
                while j < n && (crate::guards::is_ident(b[j]) || b[j] == b'-') { j += 1; }
                if j < n && b[j] == c { toks.push((Kind::Text, start + 1, j)); i = j + 1; continue; }
            }
            let digit_next = i + 2 < n && b[i + 2].is_ascii_digit();
            let len = PUNCT.iter().find(|p| b[i..].starts_with(p.as_bytes()) && !(**p == "?." && digit_next)).map(|p| p.len()).unwrap_or(1);
            i += len;
            toks.push((Kind::Punct, start, i));
        }
        let count = toks.len();
        let mut js = Script { code, toks, pair: vec![NONE; count], block: vec![NONE; count], defs: HashMap::new() };
        let mut open: Vec<usize> = Vec::new();
        let mut braces: Vec<usize> = Vec::new();
        for i in 0..count {
            if js.toks[i].0 == Kind::Punct {
                let c = js.code.as_bytes()[js.toks[i].1];
                if matches!(c, b'}' | b')' | b']') {
                    if let Some(at) = open.pop() { js.pair[at] = i; js.pair[i] = at; }
                    if c == b'}' { braces.pop(); }
                }
                js.block[i] = braces.last().copied().unwrap_or(NONE);
                if matches!(c, b'{' | b'(' | b'[') { open.push(i); }
                if c == b'{' { braces.push(i); }
            } else { js.block[i] = braces.last().copied().unwrap_or(NONE); }
        }
        for i in 0..count {
            if js.toks[i].0 != Kind::Word { continue; }
            let prev = if i > 0 { js.text(i - 1) } else { "" };
            let next = js.text(i + 1);
            let named = matches!(prev, "function" | "*") || (next == "=" && prev != ".") || (next == "]" && js.text(i + 2) == "=" && prev == ",") || js.is_method(i);
            if named { let name = js.text(i).to_string(); js.defs.entry(name).or_insert_with(Vec::new).push(i); }
        }
        js
    }

    fn text(&self, i: usize) -> &str {
        match self.toks.get(i) { Some((_, s, e)) => &self.code[*s..*e], None => "" }
    }

    /// Punctuation only, so that a string never passes for code.
    fn is(&self, i: usize, p: &str) -> bool {
        self.toks.get(i).map(|t| t.0 == Kind::Punct).unwrap_or(false) && self.text(i) == p
    }

    fn is_word(&self, i: usize) -> bool { self.toks.get(i).map(|t| t.0 == Kind::Word).unwrap_or(false) }

    fn starts_line(&self, i: usize) -> bool {
        i > 0 && i < self.toks.len() && self.code[self.toks[i - 1].2..self.toks[i].1].contains('\n')
    }

    fn close_of(&self, i: usize) -> usize { self.pair.get(i).copied().unwrap_or(NONE) }

    /// `name(...) {`
    fn is_method(&self, i: usize) -> bool {
        if !self.is(i + 1, "(") || (i > 0 && matches!(self.text(i - 1), "function" | "." | "new" | "*")) { return false; }
        if matches!(self.text(i), "if" | "for" | "while" | "switch" | "catch" | "with" | "function") { return false; }
        let close = self.close_of(i + 1);
        close != NONE && self.is(close + 1, "{")
    }

    fn block_func(&self, open: usize) -> Option<Func> {
        let close = self.close_of(open);
        if close == NONE || !self.is(close + 1, "{") { return None; }
        let end = self.close_of(close + 1);
        if end == NONE { return None; }
        Some(Func { params: (open + 1, close), body: (close + 2, end), block: true, end: end + 1 })
    }

    /// The function expression that starts at token `i`.
    fn function_at(&self, i: usize) -> Option<Func> {
        let mut j = i;
        if self.text(j) == "async" && self.is_word(j) && !self.is(j + 1, "=>") { j += 1; }
        if self.is_word(j) && self.text(j) == "function" {
            j += 1;
            if self.is(j, "*") { j += 1; }
            if self.is_word(j) { j += 1; }
            return if self.is(j, "(") { self.block_func(j) } else { None };
        }
        let (params, arrow) = if self.is_word(j) { ((j, j + 1), j + 1) }
            else if self.is(j, "(") && self.close_of(j) != NONE { ((j + 1, self.close_of(j)), self.close_of(j) + 1) }
            else { return None; };
        if !self.is(arrow, "=>") { return None; }
        if self.is(arrow + 1, "{") {
            let end = self.close_of(arrow + 1);
            if end == NONE { return None; }
            return Some(Func { params, body: (arrow + 2, end), block: true, end: end + 1 });
        }
        let end = self.expression_end(arrow + 1);
        Some(Func { params, body: (arrow + 1, end), block: false, end })
    }

    fn expression_end(&self, start: usize) -> usize {
        let mut i = start;
        while i < self.toks.len() {
            let t = self.text(i);
            if self.toks[i].0 == Kind::Punct {
                if matches!(t, "," | ";" | ")" | "]" | "}") { return i; }
                if matches!(t, "(" | "[" | "{") && self.pair[i] != NONE { i = self.pair[i]; }
            } else if i > start && self.toks[i].0 == Kind::Word && !matches!(t, "instanceof" | "in" | "of") {
                // Without semicolons, a word right after a value starts the next statement
                let prev = self.text(i - 1);
                let value = match self.toks[i - 1].0 {
                    Kind::Punct => matches!(prev, ")" | "]" | "}"),
                    Kind::Word => !matches!(prev, "typeof" | "void" | "await" | "new" | "delete" | "instanceof" | "in" | "async" | "function" | "yield"),
                    _ => true,
                };
                if value { return i; }
            }
            i += 1;
        }
        i
    }

    /// The function in an expression such as `e => {}`, `useCallback(e => {}, [])` or `on && (e => {})`.
    fn function_in(&self, start: usize) -> Option<Func> {
        let mut depth = 0usize;
        for i in start..(start + 12).min(self.toks.len()) {
            if let Some(f) = self.function_at(i) { return Some(f); }
            if self.toks[i].0 != Kind::Punct { continue; }
            match self.text(i) {
                "(" | "[" => { depth += 1; }
                ")" | "]" => { if depth == 0 { return None; } depth -= 1; }
                ";" | "{" | "}" => { return None; }
                "," => { if depth == 0 { return None; } }
                _ => {}
            }
        }
        None
    }

    /// Whether the function whose body opens at `brace` has a parameter `name`.
    fn has_param(&self, brace: usize, name: &str) -> bool {
        if brace == 0 { return false; }
        let mut close = brace - 1;
        if self.is(close, "=>") {
            if close == 0 { return false; }
            close -= 1;
            if self.is_word(close) { return self.text(close) == name; }
        }
        if !self.is(close, ")") || self.pair[close] == NONE { return false; }
        let open = self.pair[close];
        if open > 0 && matches!(self.text(open - 1), "if" | "for" | "while" | "switch" | "catch" | "with") { return false; }
        (open + 1..close).any(|i| self.is_word(i) && self.text(i) == name)
    }

    /// What `name` means at token `at`: the innermost definition whose block is around it.
    fn resolve(&self, name: &str, at: usize, member: bool) -> Found {
        let Some(defs) = self.defs.get(name) else { return Found::Nothing; };
        if member {
            for d in defs {
                let f = if self.is_method(*d) { self.block_func(*d + 1) } else if self.is(*d + 1, "=") { self.function_in(*d + 2) } else { None };
                if let Some(f) = f { return Found::Function(f); }
            }
            return Found::Nothing;
        }
        let mut scope = self.block.get(at).copied().unwrap_or(NONE);
        loop {
            let mut best: Option<usize> = None;
            for d in defs {
                if self.block[*d] != scope || self.is_method(*d) { continue; }
                if *d < at || best.is_none() { best = Some(*d); }
            }
            if let Some(d) = best {
                if self.is(d + 1, "]") { return Found::Setter; }
                let f = if self.is(d + 1, "=") { self.function_in(d + 2) } else if self.is(d + 1, "(") { self.block_func(d + 1) } else { None };
                return match f { Some(f) => Found::Function(f), None => Found::Nothing };
            }
            if scope == NONE || self.has_param(scope, name) { return Found::Nothing; }
            scope = self.block[scope];
        }
    }

    fn arg_is(&self, args: (usize, usize), words: &[&str]) -> bool {
        let text: String = (args.0..args.1).map(|i| self.text(i)).collect::<Vec<&str>>().join("");
        words.contains(&text.as_str())
    }

    /// Whether assigning to property or variable `i` can hide something.
    fn hides_by_assignment(&self, i: usize) -> bool {
        let name = self.text(i);
        if i > 1 && self.is(i - 1, ".") {
            if self.text(i - 2) == "dataset" {
                return has_word_ci(name, &CLOSING) || name.eq_ignore_ascii_case("state");
            }
            return ["hidden", "open", "inert", "ariaexpanded", "ariahidden", "classname", "display", "visibility"]
                .iter().any(|w| name.eq_ignore_ascii_case(w));
        }
        false
    }

    /// Whether the call of name `i` with the argument tokens `args` can close something.
    fn closes(&self, i: usize, args: (usize, usize), depth: usize) -> bool {
        if depth > 4 { return false; }
        let name = self.text(i);
        let opens = self.arg_is(args, &["true", "!0"]);
        let off = args.0 >= args.1 || self.arg_is(args, &["false", "!1", "null", "void0", "undefined", "-1"]);
        let member = i > 0 && (self.is(i - 1, ".") || self.is(i - 1, "?."));
        if member {
            let first = self.text(args.0);
            if name.eq_ignore_ascii_case("setattribute")
                || name.eq_ignore_ascii_case("removeattribute")
                || name.eq_ignore_ascii_case("toggleattribute")
            {
                return ["open", "hidden", "inert", "class", "style", "aria-expanded", "aria-hidden", "data-state"]
                    .iter().any(|w| first.eq_ignore_ascii_case(w))
                    || (starts_with_ci(first, "data-") && has_word_ci(first, &CLOSING));
            }
            if name.eq_ignore_ascii_case("add")
                || name.eq_ignore_ascii_case("remove")
                || name.eq_ignore_ascii_case("toggle")
                || name.eq_ignore_ascii_case("replace")
            {
                if i < 2 || self.text(i - 2) != "classList" { return false; }
                return has_word_ci(first, &CLOSING) || has_word_ci(first, &["active", "invisible"]);
            }
            if name.eq_ignore_ascii_case("foreach") { return self.hides((args.0, args.1), depth + 1); }
            if name.eq_ignore_ascii_case("open")
                || name.eq_ignore_ascii_case("show")
                || name.eq_ignore_ascii_case("showmodal")
                || name.eq_ignore_ascii_case("showpopover")
            {
                return false;
            }
            if name.eq_ignore_ascii_case("setstate") { return true; }
        }
        let word = has_word_ci(name, &CLOSING);
        if name.len() > 3 && has_word_ci(name, &PASSIVE) && !word { return false; }
        if word { return !opens || has_word_ci(name, &["collapse", "hid"]); }
        if opens || depth > 2 { return false; }
        match self.resolve(name, i, member) {
            Found::Function(f) => self.hides(f.body, depth + 1),
            Found::Setter => off,
            // A callback or an import. Minified, its name says nothing.
            Found::Nothing => depth == 0 && off && !member && (name.len() <= 3 || starts_with_ci(name, "set")),
        }
    }

    fn hides(&self, range: (usize, usize), depth: usize) -> bool {
        if depth > 4 { return false; }
        (range.0..range.1).any(|i| {
            if !self.is_word(i) { return false; }
            if self.is(i + 1, "=") { return self.hides_by_assignment(i); }
            if !self.is(i + 1, "(") || self.close_of(i + 1) == NONE || self.is_method(i) || (i > 0 && self.text(i - 1) == "function") { return false; }
            self.closes(i, (i + 2, self.close_of(i + 1)), depth)
        })
    }

    /// Offset of the first close in `f` that runs for a null `relatedTarget` and not for one inside the element.
    fn unguarded_close(&self, f: Func) -> Option<usize> {
        let names = |range: (usize, usize), word: &str| (range.0..range.1).any(|i| self.is_word(i) && self.text(i) == word);
        if !names(f.body, "contains") || !(names(f.body, "relatedTarget") || names(f.params, "relatedTarget")) { return None; }
        let null = Walk::closes_in(self, f, Val::Null);
        if null.is_empty() { return None; }
        let inside = Walk::closes_in(self, f, Val::Object);
        null.iter().find(|i| !inside.contains(*i)).map(|i| self.toks[*i].1)
    }
}

/// How sure it is that code runs: 0 never, 1 maybe, 2 always.
fn when(level: u8, val: Val, wanted: bool) -> u8 {
    match known(val) { Some(v) => if v == wanted { level } else { 0 }, None => level.min(1) }
}

struct Walk<'a> {
    js: &'a Script,
    i: usize,
    end: usize,
    target: Val,
    vars: HashMap<String, Val>,
    closes: Vec<usize>,
    depth: usize,
}

impl<'a> Walk<'a> {
    fn closes_in(js: &'a Script, f: Func, target: Val) -> Vec<usize> {
        let mut w = Walk { js, i: f.params.0, end: f.params.1, target, vars: HashMap::new(), closes: Vec::new(), depth: 0 };
        w.pattern(f.params.1);
        w.i = f.body.0;
        w.end = f.body.1;
        if f.block { w.statements(f.body.1, 2); } else { w.expression(2); }
        w.closes
    }

    fn enter(&mut self) -> bool {
        if self.depth >= MAX_WALK_DEPTH {
            self.i = self.end;
            return false;
        }
        self.depth += 1;
        true
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn at(&self, p: &str) -> bool { self.i < self.end && self.js.is(self.i, p) }
    fn at_word(&self, w: &str) -> bool { self.i < self.end && self.js.is_word(self.i) && self.js.text(self.i) == w }

    /// Names that `{ relatedTarget: name }` binds up to `end`.
    fn pattern(&mut self, end: usize) {
        while self.i < end {
            if self.js.is_word(self.i) && self.js.text(self.i) == "relatedTarget" {
                let name = if self.js.is(self.i + 1, ":") { self.i + 2 } else { self.i };
                self.vars.insert(self.js.text(name).to_string(), self.target);
            }
            self.i += 1;
        }
    }

    fn statements(&mut self, end: usize, level: u8) -> bool {
        if !self.enter() { return false; }
        let mut level = level;
        let mut ended = false;
        while self.i < end {
            let before = self.i;
            if self.statement(level) { ended = true; level = 0; }
            if self.i == before { self.i += 1; }
        }
        self.leave();
        ended
    }

    fn skip_pair(&mut self) {
        let close = self.js.close_of(self.i);
        self.i = if close == NONE { self.end } else { (close + 1).min(self.end) };
    }

    /// Walks one statement; true when nothing after it can run.
    fn statement(&mut self, level: u8) -> bool {
        if !self.enter() { return false; }
        let res = self.statement_inner(level);
        self.leave();
        res
    }

    fn statement_inner(&mut self, level: u8) -> bool {
        if self.at(";") { self.i += 1; return false; }
        if self.at("{") {
            let close = self.js.close_of(self.i);
            if close == NONE { self.i = self.end; return false; }
            self.i += 1;
            let ended = self.statements(close, level);
            self.i = close + 1;
            return ended;
        }
        let tok_i = self.i;
        let word = if tok_i < self.end && self.js.is_word(tok_i) { self.js.text(tok_i) } else { "" };
        match word {
            "if" if self.js.is(self.i + 1, "(") => {
                self.i += 1;
                let close = self.js.close_of(self.i);
                self.i += 1;
                let test = self.expression(level).val;
                self.i = close.saturating_add(1).min(self.end);
                let then_ends = self.statement(when(level, test, true));
                let mut else_ends = false;
                if self.at_word("else") { self.i += 1; else_ends = self.statement(when(level, test, false)); }
                match known(test) { Some(true) => then_ends, Some(false) => else_ends, None => then_ends && else_ends }
            }
            "return" | "throw" => {
                self.i += 1;
                // `return` ends at the line break
                let bare = self.js.starts_line(self.i);
                if self.i < self.end && !bare && !self.at(";") && !self.at("}") { self.expression(level); }
                if self.at(";") { self.i += 1; }
                true
            }
            "for" | "while" | "catch" => {
                self.i += 1;
                if self.at_word("await") { self.i += 1; }
                if self.at("(") { self.skip_pair(); }
                self.statement(level.min(1));
                false
            }
            "do" | "try" | "finally" => { self.i += 1; self.statement(level) && word != "do" }
            "switch" => { self.i += 1; if self.at("(") { self.skip_pair(); } if self.at("{") { self.skip_pair(); } false }
            "const" | "let" | "var" => { self.i += 1; self.declarations(level); false }
            "function" | "class" | "async" => {
                if let Some(f) = self.js.function_at(self.i) { self.i = f.end.min(self.end); return false; }
                while self.i < self.end && !self.at("{") { self.i += 1; }
                if self.at("{") { self.skip_pair(); }
                false
            }
            _ => {
                self.expression(level);
                if self.at(";") { self.i += 1; }
                false
            }
        }
    }

    fn declarations(&mut self, level: u8) {
        if !self.enter() { return; }
        loop {
            if self.i >= self.end { break; }
            if self.at("{") || self.at("[") {
                let close = self.js.close_of(self.i);
                if close == NONE { self.i = self.end; self.leave(); return; }
                self.pattern(close);
                self.i = close + 1;
                if self.at("=") { self.i += 1; self.assignment(level); }
            } else {
                let name = self.js.text(self.i).to_string();
                self.i += 1;
                let mut val = Val::Null;
                if self.at("=") { self.i += 1; val = self.assignment(level).val; }
                self.vars.insert(name, val);
            }
            if !self.at(",") { break; }
            self.i += 1;
        }
        if self.at(";") { self.i += 1; }
        self.leave();
    }

    fn expression(&mut self, level: u8) -> Out {
        if !self.enter() { return plain(Val::Unknown); }
        let mut out = self.assignment(level);
        while self.at(",") { self.i += 1; out = self.assignment(level); }
        self.leave();
        out
    }

    fn assignment(&mut self, level: u8) -> Out {
        if !self.enter() { return plain(Val::Unknown); }
        let res = self.assignment_inner(level);
        self.leave();
        res
    }

    fn assignment_inner(&mut self, level: u8) -> Out {
        if self.at("...") { self.i += 1; }
        if let Some(f) = self.js.function_at(self.i) {
            // It runs later, if at all
            if self.i < self.end { self.i = f.end.min(self.end); return plain(Val::Object); }
        }
        let left = self.either(level);
        if self.i >= self.end { return left; }
        let op_i = self.i;
        let op = self.js.text(op_i);
        if self.js.toks[op_i].0 == Kind::Punct && ASSIGN.contains(&op) {
            self.i += 1;
            let val = self.assignment(level).val;
            if level > 0 && left.name != NONE {
                let name = self.js.text(left.name);
                let off = val == Val::False;
                if left.member {
                    if self.js.hides_by_assignment(left.name) || (off && name == "value") { self.closes.push(left.name); }
                } else {
                    if off && has_word_ci(name, &["open", "visible", "expanded", "shown"]) { self.closes.push(left.name); }
                    let same = self.vars.get(name).map(|v| *v == val).unwrap_or(true);
                    self.vars.insert(name.to_string(), if op == "=" && (level == 2 || same) { val } else { Val::Unknown });
                }
            }
            return plain(val);
        }
        if self.at("?") {
            self.i += 1;
            let yes = self.assignment(when(level, left.val, true)).val;
            if self.at(":") { self.i += 1; }
            let no = self.assignment(when(level, left.val, false)).val;
            return plain(match known(left.val) { Some(true) => yes, Some(false) => no, None => if yes == no { yes } else { Val::Unknown } });
        }
        left
    }

    /// `||` and `??`
    fn either(&mut self, level: u8) -> Out {
        let mut a = self.both(level);
        loop {
            let nullish = self.at("??");
            if !nullish && !self.at("||") { return a; }
            self.i += 1;
            // What the left side says about running the right side
            let done = if nullish { match a.val { Val::Null => Val::False, Val::Unknown => Val::Unknown, _ => Val::True } } else { a.val };
            let b = self.both(when(level, done, false)).val;
            a = plain(match known(done) {
                Some(true) => a.val,
                Some(false) => b,
                None => if !nullish && known(b) == Some(true) { Val::True } else { Val::Unknown },
            });
        }
    }

    fn both(&mut self, level: u8) -> Out {
        let mut a = self.compare(level);
        while self.at("&&") {
            self.i += 1;
            let b = self.compare(when(level, a.val, true)).val;
            a = plain(match known(a.val) {
                Some(true) => b,
                Some(false) => a.val,
                None => if known(b) == Some(false) { Val::False } else { Val::Unknown },
            });
        }
        a
    }

    fn compare(&mut self, level: u8) -> Out {
        let mut a = self.unary(level);
        while self.i < self.end {
            let op_i = self.i;
            let op = self.js.text(op_i);
            let words = self.js.is_word(op_i) && matches!(op, "instanceof" | "in");
            let signs = self.js.toks[op_i].0 == Kind::Punct && matches!(op, "==" | "===" | "!=" | "!==" | "<" | ">" | "<=" | ">=" | "+" | "-" | "*" | "/" | "%" | "**" | "&" | "|" | "^" | "<<" | ">>" | ">>>");
            if !words && !signs { break; }
            self.i += 1;
            let b = self.unary(level).val;
            let val = match op {
                "instanceof" => match a.val { Val::Object => Val::True, Val::Unknown => Val::Unknown, _ => Val::False },
                "==" | "===" | "!=" | "!==" => {
                    let equal = if a.val == Val::Unknown || b == Val::Unknown || (a.val == Val::Object && b == Val::Object) { None } else { Some(a.val == b) };
                    match equal { None => Val::Unknown, Some(e) => if e == op.starts_with('=') { Val::True } else { Val::False } }
                }
                _ => Val::Unknown,
            };
            a = plain(val);
        }
        a
    }

    fn unary(&mut self, level: u8) -> Out {
        if !self.enter() { return plain(Val::Unknown); }
        // Iteratively consume chains of unary prefix operators so `!!!...` never exhausts the call stack.
        let mut ops: Vec<u8> = Vec::new();
        loop {
            if self.i >= self.end { break; }
            if self.at("!") {
                self.i += 1;
                ops.push(1);
                continue;
            }
            let mut matched_punct = false;
            for p in ["-", "+", "~", "++", "--"] {
                if self.at(p) {
                    self.i += 1;
                    ops.push(2);
                    matched_punct = true;
                    break;
                }
            }
            if matched_punct { continue; }
            let mut matched_word = false;
            for w in ["typeof", "delete", "void", "await", "new", "yield"] {
                if self.at_word(w) {
                    self.i += 1;
                    ops.push(match w { "void" => 3, "new" => 4, "await" => 5, _ => 2 });
                    matched_word = true;
                    break;
                }
            }
            if matched_word { continue; }
            break;
        }
        let mut out = self.postfix(level);
        while let Some(op) = ops.pop() {
            out = match op {
                1 => plain(match known(out.val) { Some(true) => Val::False, Some(false) => Val::True, None => Val::Unknown }),
                3 => plain(Val::Null),
                4 => plain(Val::Object),
                5 => out,
                _ => plain(Val::Unknown),
            };
        }
        self.leave();
        out
    }

    fn postfix(&mut self, level: u8) -> Out {
        let mut out = self.primary(level);
        let mut level = level;
        let mut short = false;
        while self.i < self.end {
            if self.at("?.") {
                self.i += 1;
                // `null?.x()` is undefined and runs nothing
                if out.val == Val::Null { short = true; level = 0; }
                if self.at("(") || self.at("[") { continue; }
                out = self.property();
            } else if self.at(".") {
                self.i += 1;
                out = self.property();
            } else if self.at("[") {
                let close = self.js.close_of(self.i);
                self.i += 1;
                self.expression(level);
                self.i = close.saturating_add(1).min(self.end);
                out = Out { val: Val::Unknown, name: NONE, member: true };
            } else if self.at("(") { out = self.call(out, level); }
            else if self.at("++") || self.at("--") { self.i += 1; out = plain(Val::Unknown); }
            else { break; }
        }
        if short { plain(Val::Null) } else { out }
    }

    fn property(&mut self) -> Out {
        if self.at("#") { self.i += 1; }
        let name = self.i;
        self.i += 1;
        Out { val: if self.js.text(name) == "relatedTarget" { self.target } else { Val::Unknown }, name, member: true }
    }

    fn call(&mut self, callee: Out, level: u8) -> Out {
        if !self.enter() { return plain(Val::Unknown); }
        let open = self.i;
        let close = self.js.close_of(open);
        if close == NONE { self.i = self.end; self.leave(); return plain(Val::Unknown); }
        self.i += 1;
        let mut first: Option<Val> = None;
        while self.i < close {
            let before = self.i;
            let val = self.assignment(level).val;
            if first.is_none() { first = Some(val); }
            if self.at(",") { self.i += 1; }
            if self.i == before { self.i += 1; }
        }
        self.i = close + 1;
        self.leave();
        if callee.name == NONE { return plain(Val::Unknown); }
        let name = self.js.text(callee.name);
        if name == "contains" && callee.member {
            return plain(match first { Some(Val::Object) => Val::True, Some(Val::Null) | Some(Val::False) => Val::False, _ => Val::Unknown });
        }
        if name == "Boolean" { return plain(match first.and_then(known) { Some(true) => Val::True, Some(false) => Val::False, None => Val::Unknown }); }
        if level > 0 && self.js.closes(callee.name, (open + 1, close), 0) { self.closes.push(callee.name); }
        plain(Val::Unknown)
    }

    fn primary(&mut self, level: u8) -> Out {
        if self.i >= self.end { return plain(Val::Unknown); }
        if !self.enter() { return plain(Val::Unknown); }
        let i = self.i;
        if self.at("(") {
            let close = self.js.close_of(i);
            self.i += 1;
            let out = self.expression(level);
            self.i = close.saturating_add(1).min(self.end);
            self.leave();
            return out;
        }
        if self.at("[") || self.at("{") { self.skip_pair(); self.leave(); return plain(Val::Object); }
        if self.at("`") {
            self.i += 1;
            while self.i < self.end && !self.at("`") { if self.at("{") { self.skip_pair(); } else { self.i += 1; } }
            self.i += 1;
            self.leave();
            return plain(Val::Unknown);
        }
        self.i += 1;
        let out = match self.js.toks[i].0 {
            Kind::Number => plain(if self.js.text(i) == "0" { Val::False } else { Val::True }),
            Kind::Word => match self.js.text(i) {
                "null" | "undefined" => plain(Val::Null),
                "true" => plain(Val::True),
                "false" => plain(Val::False),
                name => Out { val: self.vars.get(name).copied().unwrap_or(Val::Unknown), name: i, member: false },
            },
            _ => plain(Val::Unknown),
        };
        self.leave();
        out
    }
}

/// Line of the first focusout or blur handler that closes its menu when `relatedTarget` is null.
pub fn unguarded_close_line(src: &str) -> Option<usize> {
    if !src.contains("relatedTarget") || !src.contains(".contains") { return None; }
    let sb = src.as_bytes();
    if !contains_ascii_ci(sb, b"focusout") && !contains_ascii_ci(sb, b"onblur") { return None; }
    let js = Script::new(crate::guards::js_code_with_dashes(src));
    for i in 0..js.toks.len() {
        if js.toks[i].0 == Kind::Punct || js.toks[i].0 == Kind::Number { continue; }
        let name = js.text(i);
        let mut handler = i + 2;
        if name.eq_ignore_ascii_case("focusout") && js.toks[i].0 == Kind::Text && js.is(i + 1, ",") {
            // jQuery takes a selector before the function
            while js.toks.get(handler).map(|t| t.0 == Kind::Text).unwrap_or(false) && js.is(handler + 1, ",") { handler += 2; }
        } else if !name.eq_ignore_ascii_case("onblur")
            && !name.eq_ignore_ascii_case("onblurcapture")
            && !name.eq_ignore_ascii_case("onfocusout")
        {
            continue;
        }
        else if js.is_method(i) { handler = NONE; }
        else if !js.is(i + 1, ":") && !js.is(i + 1, "=") { continue; }
        let func = if handler == NONE { js.block_func(i + 1) } else {
            js.function_in(handler).or_else(|| {
                let mut last = handler;
                while js.is_word(last) && (js.is(last + 1, ".") || js.is(last + 1, "?.")) && js.text(last + 2) != "bind" { last += 2; }
                if !js.is_word(last) { return None; }
                match js.resolve(js.text(last), last, last != handler) { Found::Function(f) => Some(f), _ => None }
            })
        };
        if let Some(at) = func.and_then(|f| js.unguarded_close(f)) { return Some(crate::guards::line_of(&js.code, at)); }
    }
    None
}
