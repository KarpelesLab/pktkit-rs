//! A TOML 1.0 parser for spec files, hand-written on std.
//!
//! Everything a topology file needs is here: comments, bare / quoted / dotted
//! keys, basic and literal strings (single and multi-line, all escapes
//! including `\uXXXX`), integers (decimal, hex, octal, binary, with
//! underscores), floats, booleans, arrays, inline tables, `[table]` and
//! `[[array.of.tables]]`, with TOML 1.0's rules on duplicate keys and table
//! redefinition. Dates and times are the one part left out: they parse to an
//! error that says so, rather than to something silently wrong.
//!
//! Every value remembers where it was written, so that the layers above can
//! point an error at the line and column of the offending key or value.

use std::fmt;
use std::io;

/// A position in the source: 1-based line and column (in characters).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Pos {
    /// Line, from 1.
    pub line: u32,
    /// Column in characters, from 1.
    pub col: u32,
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

/// An error at a position, rendered as `line:col: message`.
pub(crate) fn error_at(pos: Pos, msg: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{pos}: {msg}"))
}

/// A TOML value together with the position it was written at.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// Where the value starts.
    pub pos: Pos,
    /// The value.
    pub value: Value,
}

/// A TOML value.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Value {
    /// A string, escapes resolved.
    String(String),
    /// A 64-bit signed integer.
    Integer(i64),
    /// A float (including `inf` and `nan`).
    Float(f64),
    /// `true` or `false`.
    Bool(bool),
    /// An array: written inline (`[1, 2]`), or built from `[[header]]`s.
    Array(Array),
    /// A table: a `[header]` section, an inline table or a dotted key.
    Table(Table),
}

impl Value {
    /// The name TOML gives this kind of value, for error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::String(_) => "string",
            Value::Integer(_) => "integer",
            Value::Float(_) => "float",
            Value::Bool(_) => "boolean",
            Value::Array(a) if a.of_tables => "array of tables",
            Value::Array(_) => "array",
            Value::Table(_) => "table",
        }
    }
}

/// An array, remembering whether `[[header]]`s built it: only such an array
/// may be extended by another one.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Array {
    /// The elements, in source order.
    pub items: Vec<Item>,
    of_tables: bool,
}

impl Array {
    /// Whether the array was built from `[[header]]` sections.
    pub fn is_array_of_tables(&self) -> bool {
        self.of_tables
    }
}

/// How a table came to exist, which decides what may add to it later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Origin {
    /// Created on the way to a deeper `[a.b.c]` header: `[a]` may still
    /// define it once.
    Implicit,
    /// Defined by its own `[header]` (or a `[[header]]` element).
    #[default]
    Header,
    /// Created by a dotted key `a.b = 1`: no header may define it.
    Dotted,
    /// An inline table: closed once written.
    Inline,
}

/// A table: keys in source order, each with its position.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Table {
    /// The entries in the order they were written.
    pub entries: Vec<Entry>,
    origin: Origin,
}

/// One `key = value` of a table.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The key (the last part of a dotted key).
    pub key: String,
    /// Where the key was written.
    pub key_pos: Pos,
    /// The value.
    pub item: Item,
}

impl Table {
    /// The entry for `key`, if any.
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.key == key)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.key == key)
    }

    fn insert(&mut self, key: String, key_pos: Pos, item: Item) -> &mut Item {
        self.entries.push(Entry { key, key_pos, item });
        &mut self.entries.last_mut().expect("just pushed").item
    }

    fn new(origin: Origin) -> Table {
        Table {
            entries: Vec::new(),
            origin,
        }
    }

    /// Close an inline table, and every table its dotted keys created.
    fn freeze(&mut self) {
        self.origin = Origin::Inline;
        for e in &mut self.entries {
            if let Value::Table(t) = &mut e.item.value {
                t.freeze();
            }
        }
    }
}

/// Parse a whole TOML document into its root table.
pub fn parse(src: &str) -> io::Result<Table> {
    let mut p = Parser {
        src,
        b: src.as_bytes(),
        i: 0,
        line: 1,
        line_start: 0,
    };
    p.document()
}

/// A key as written: its parts and where each starts.
type Key = Vec<(String, Pos)>;

struct Parser<'a> {
    src: &'a str,
    b: &'a [u8],
    i: usize,
    line: u32,
    line_start: usize,
}

// Nesting arrays and inline tables is recursion; cap it so that a hostile
// file of `[[[[...` reports an error instead of overflowing the stack.
const MAX_DEPTH: usize = 128;

impl<'a> Parser<'a> {
    fn pos(&self) -> Pos {
        self.pos_of(self.i)
    }

    fn pos_of(&self, i: usize) -> Pos {
        let col = self.src[self.line_start..i].chars().count() + 1;
        Pos {
            line: self.line,
            col: col as u32,
        }
    }

    fn err<T>(&self, msg: impl fmt::Display) -> io::Result<T> {
        Err(error_at(self.pos(), msg))
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn peek_at(&self, off: usize) -> Option<u8> {
        self.b.get(self.i + off).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.b[self.i..].starts_with(s.as_bytes())
    }

    /// Consume a newline (`\n` or `\r\n`) if one is next.
    fn newline(&mut self) -> io::Result<bool> {
        match self.peek() {
            Some(b'\n') => {
                self.i += 1;
            }
            Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                self.i += 2;
            }
            Some(b'\r') => return self.err("bare carriage return"),
            _ => return Ok(false),
        }
        self.line += 1;
        self.line_start = self.i;
        Ok(true)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }

    fn skip_comment(&mut self) -> io::Result<()> {
        if self.peek() != Some(b'#') {
            return Ok(());
        }
        self.i += 1;
        while let Some(c) = self.peek() {
            if c == b'\n' || (c == b'\r' && self.peek_at(1) == Some(b'\n')) {
                break;
            }
            if is_control(c) {
                return self.err("control character in comment");
            }
            self.i += 1;
        }
        Ok(())
    }

    /// Whitespace, comments and newlines, as allowed inside arrays.
    fn skip_ws_comments_newlines(&mut self) -> io::Result<()> {
        loop {
            self.skip_ws();
            self.skip_comment()?;
            if !self.newline()? {
                return Ok(());
            }
        }
    }

    /// After a key/value pair or a header: nothing but a comment until the
    /// end of the line.
    fn end_of_line(&mut self) -> io::Result<()> {
        self.skip_ws();
        self.skip_comment()?;
        if self.peek().is_none() || self.newline()? {
            Ok(())
        } else {
            self.err(format!(
                "expected the end of the line, found {}",
                self.describe_next()
            ))
        }
    }

    fn describe_next(&self) -> String {
        match self.src[self.i..].chars().next() {
            None => "the end of the file".into(),
            Some(c) => format!("{c:?}"),
        }
    }

    fn document(&mut self) -> io::Result<Table> {
        let mut root = Table::new(Origin::Header);
        // The table key/value pairs go to: a path from the root, where a
        // part naming an array of tables means its last element.
        let mut current: Vec<String> = Vec::new();
        // Skip a UTF-8 byte order mark.
        if self.starts_with("\u{feff}") {
            self.i += 3;
            self.line_start = self.i;
        }
        loop {
            self.skip_ws();
            self.skip_comment()?;
            if self.newline()? {
                continue;
            }
            match self.peek() {
                None => return Ok(root),
                Some(b'[') => {
                    let pos = self.pos();
                    let array = self.peek_at(1) == Some(b'[');
                    self.i += if array { 2 } else { 1 };
                    self.skip_ws();
                    let key = self.key()?;
                    self.skip_ws();
                    let close = if array { "]]" } else { "]" };
                    if !self.starts_with(close) {
                        return self.err(format!("expected `{close}` to close the table header"));
                    }
                    self.i += close.len();
                    self.end_of_line()?;
                    if array {
                        open_array_table(&mut root, &key, pos)?;
                    } else {
                        open_table(&mut root, &key, pos)?;
                    }
                    current = key.into_iter().map(|(k, _)| k).collect();
                }
                Some(_) => {
                    let (key, item) = self.key_value(0)?;
                    self.end_of_line()?;
                    let table = walk_mut(&mut root, &current);
                    insert_dotted(table, key, item)?;
                }
            }
        }
    }

    fn key_value(&mut self, depth: usize) -> io::Result<(Key, Item)> {
        let key = self.key()?;
        self.skip_ws();
        if self.peek() != Some(b'=') {
            return self.err(format!(
                "expected `=` after the key `{}`, found {}",
                join_key(&key),
                self.describe_next()
            ));
        }
        self.i += 1;
        self.skip_ws();
        let item = self.value(depth)?;
        Ok((key, item))
    }

    fn key(&mut self) -> io::Result<Key> {
        let mut parts = Vec::new();
        loop {
            let pos = self.pos();
            let part = match self.peek() {
                Some(b'"') => {
                    if self.starts_with("\"\"\"") {
                        return self.err("a key cannot be a multi-line string");
                    }
                    self.basic_string()?
                }
                Some(b'\'') => {
                    if self.starts_with("'''") {
                        return self.err("a key cannot be a multi-line string");
                    }
                    self.literal_string()?
                }
                Some(c) if is_bare_key_char(c) => {
                    let start = self.i;
                    while self.peek().is_some_and(is_bare_key_char) {
                        self.i += 1;
                    }
                    self.src[start..self.i].to_string()
                }
                _ => return self.err(format!("expected a key, found {}", self.describe_next())),
            };
            parts.push((part, pos));
            self.skip_ws();
            if self.peek() == Some(b'.') {
                self.i += 1;
                self.skip_ws();
            } else {
                return Ok(parts);
            }
        }
    }

    fn value(&mut self, depth: usize) -> io::Result<Item> {
        if depth > MAX_DEPTH {
            return self.err("arrays and inline tables nested too deeply");
        }
        let pos = self.pos();
        let value = match self.peek() {
            Some(b'"') if self.starts_with("\"\"\"") => Value::String(self.ml_basic_string()?),
            Some(b'"') => Value::String(self.basic_string()?),
            Some(b'\'') if self.starts_with("'''") => Value::String(self.ml_literal_string()?),
            Some(b'\'') => Value::String(self.literal_string()?),
            Some(b'[') => Value::Array(self.array(depth)?),
            Some(b'{') => Value::Table(self.inline_table(depth)?),
            Some(b't') if self.word("true") => Value::Bool(true),
            Some(b'f') if self.word("false") => Value::Bool(false),
            Some(c) if c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'i' | b'n') => {
                self.number()?
            }
            _ => {
                return self.err(format!("expected a value, found {}", self.describe_next()));
            }
        };
        Ok(Item { pos, value })
    }

    /// Consume `w` if it is next and is a whole word.
    fn word(&mut self, w: &str) -> bool {
        if self.starts_with(w)
            && !self
                .b
                .get(self.i + w.len())
                .is_some_and(|&c| is_bare_key_char(c))
        {
            self.i += w.len();
            true
        } else {
            false
        }
    }

    fn number(&mut self) -> io::Result<Value> {
        let start = self.i;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'-' | b'.'))
        {
            self.i += 1;
        }
        let tok = &self.src[start..self.i];
        // A date or time: `1979-05-27`, `07:32:00`.
        let bytes = tok.as_bytes();
        if self.peek() == Some(b':')
            || (bytes.len() >= 5 && bytes[..4].iter().all(u8::is_ascii_digit) && bytes[4] == b'-')
        {
            return Err(error_at(
                self.pos_of(start),
                "dates and times are not supported in spec files; use a string",
            ));
        }
        parse_number(tok).ok_or_else(|| {
            error_at(
                self.pos_of(start),
                format!("invalid number or value `{tok}`"),
            )
        })
    }

    fn array(&mut self, depth: usize) -> io::Result<Array> {
        self.i += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_comments_newlines()?;
            if self.peek() == Some(b']') {
                self.i += 1;
                return Ok(Array {
                    items,
                    of_tables: false,
                });
            }
            items.push(self.value(depth + 1)?);
            self.skip_ws_comments_newlines()?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {}
                _ => {
                    return self.err(format!(
                        "expected `,` or `]` in an array, found {}",
                        self.describe_next()
                    ));
                }
            }
        }
    }

    fn inline_table(&mut self, depth: usize) -> io::Result<Table> {
        self.i += 1; // '{'
        let mut table = Table::new(Origin::Dotted);
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            table.freeze();
            return Ok(table);
        }
        loop {
            self.skip_ws();
            let (key, item) = self.key_value(depth + 1)?;
            insert_dotted(&mut table, key, item)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return self.err("trailing comma in an inline table");
                    }
                }
                Some(b'}') => {
                    self.i += 1;
                    table.freeze();
                    return Ok(table);
                }
                Some(b'\n' | b'\r') => {
                    return self.err("an inline table must be on a single line");
                }
                _ => {
                    return self.err(format!(
                        "expected `,` or `}}` in an inline table, found {}",
                        self.describe_next()
                    ));
                }
            }
        }
    }

    fn basic_string(&mut self) -> io::Result<String> {
        let start = self.pos();
        self.i += 1; // '"'
        let mut out = String::new();
        loop {
            match self.peek() {
                None | Some(b'\n') | Some(b'\r') => {
                    return Err(error_at(start, "unterminated string"));
                }
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => self.escape(&mut out)?,
                Some(c) if is_control(c) => {
                    return self.err("control character in a string; use an escape");
                }
                Some(_) => self.push_char(&mut out),
            }
        }
    }

    fn ml_basic_string(&mut self) -> io::Result<String> {
        let start = self.pos();
        self.i += 3;
        // A newline right after the opening delimiter is trimmed.
        self.newline()?;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err(error_at(start, "unterminated multi-line string")),
                Some(b'"') if self.starts_with("\"\"\"") => {
                    // Up to two quotes may end the content, right before the
                    // delimiter: `""""""` is `""` plus the closing `"""`.
                    let mut n = 3;
                    while self.peek_at(n) == Some(b'"') && n < 5 {
                        n += 1;
                    }
                    out.extend(std::iter::repeat_n('"', n - 3));
                    self.i += n;
                    return Ok(out);
                }
                Some(b'\\') => {
                    // A backslash ending a line trims the newline and all
                    // whitespace up to the next non-blank character.
                    let save = self.i;
                    self.i += 1;
                    self.skip_ws();
                    if self.newline()? {
                        loop {
                            self.skip_ws();
                            if !self.newline()? {
                                break;
                            }
                        }
                    } else {
                        self.i = save;
                        self.escape(&mut out)?;
                    }
                }
                Some(b'\n' | b'\r') => {
                    self.newline()?;
                    out.push('\n');
                }
                Some(c) if is_control(c) => {
                    return self.err("control character in a string; use an escape");
                }
                Some(_) => self.push_char(&mut out),
            }
        }
    }

    fn literal_string(&mut self) -> io::Result<String> {
        let start_pos = self.pos();
        self.i += 1; // '\''
        let start = self.i;
        loop {
            match self.peek() {
                None | Some(b'\n') | Some(b'\r') => {
                    return Err(error_at(start_pos, "unterminated string"));
                }
                Some(b'\'') => {
                    let s = self.src[start..self.i].to_string();
                    self.i += 1;
                    return Ok(s);
                }
                Some(c) if is_control(c) => return self.err("control character in a string"),
                Some(_) => self.i += 1,
            }
        }
    }

    fn ml_literal_string(&mut self) -> io::Result<String> {
        let start = self.pos();
        self.i += 3;
        self.newline()?;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err(error_at(start, "unterminated multi-line string")),
                Some(b'\'') if self.starts_with("'''") => {
                    let mut n = 3;
                    while self.peek_at(n) == Some(b'\'') && n < 5 {
                        n += 1;
                    }
                    out.extend(std::iter::repeat_n('\'', n - 3));
                    self.i += n;
                    return Ok(out);
                }
                Some(b'\n' | b'\r') => {
                    self.newline()?;
                    out.push('\n');
                }
                Some(c) if is_control(c) => return self.err("control character in a string"),
                Some(_) => self.push_char(&mut out),
            }
        }
    }

    /// Copy one (possibly multi-byte) character to `out`.
    fn push_char(&mut self, out: &mut String) {
        let c = self.src[self.i..].chars().next().expect("not at the end");
        out.push(c);
        self.i += c.len_utf8();
    }

    fn escape(&mut self, out: &mut String) -> io::Result<()> {
        let pos = self.pos();
        self.i += 1; // '\\'
        let c = match self.peek() {
            Some(b'b') => '\u{8}',
            Some(b't') => '\t',
            Some(b'n') => '\n',
            Some(b'f') => '\u{c}',
            Some(b'r') => '\r',
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'e') => '\u{1b}',
            Some(u @ (b'u' | b'U')) => {
                let n = if u == b'u' { 4 } else { 8 };
                let hex = self
                    .src
                    .get(self.i + 1..self.i + 1 + n)
                    .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or_else(|| {
                        error_at(pos, format!("`\\{}` needs {n} hex digits", u as char))
                    })?;
                let code = u32::from_str_radix(hex, 16).expect("hex digits");
                let c = char::from_u32(code).ok_or_else(|| {
                    error_at(
                        pos,
                        format!("`\\{}{hex}` is not a Unicode scalar value", u as char),
                    )
                })?;
                self.i += n;
                c
            }
            _ => {
                return Err(error_at(
                    pos,
                    format!(
                        "invalid escape `\\{}`",
                        self.describe_next().trim_matches('\'')
                    ),
                ));
            }
        };
        self.i += 1;
        out.push(c);
        Ok(())
    }
}

fn is_bare_key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// Control characters TOML forbids unescaped: all but tab.
fn is_control(c: u8) -> bool {
    (c < 0x20 && c != b'\t') || c == 0x7f
}

fn join_key(key: &[(String, Pos)]) -> String {
    let mut s = String::new();
    for (i, (k, _)) in key.iter().enumerate() {
        if i > 0 {
            s.push('.');
        }
        if !k.is_empty() && k.bytes().all(is_bare_key_char) {
            s.push_str(k);
        } else {
            s.push_str(&format!("{k:?}"));
        }
    }
    s
}

fn parse_number(tok: &str) -> Option<Value> {
    match tok {
        "inf" | "+inf" => return Some(Value::Float(f64::INFINITY)),
        "-inf" => return Some(Value::Float(f64::NEG_INFINITY)),
        "nan" | "+nan" | "-nan" => return Some(Value::Float(f64::NAN)),
        _ => {}
    }
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(digits) = tok.strip_prefix(prefix) {
            let clean = strip_underscores(digits, |c| c.is_digit(radix))?;
            return i64::from_str_radix(&clean, radix).ok().map(Value::Integer);
        }
    }
    let (sign, body) = match tok.as_bytes().first()? {
        b'+' | b'-' => (&tok[..1], &tok[1..]),
        _ => ("", tok),
    };
    let is_float = body.contains(['.', 'e', 'E']);
    if !is_float {
        let clean = strip_underscores(body, |c| c.is_ascii_digit())?;
        if clean.len() > 1 && clean.starts_with('0') {
            return None; // leading zeros
        }
        return format!("{sign}{clean}").parse().ok().map(Value::Integer);
    }
    // A float: integer part, optional fraction, optional exponent, each
    // made of digits with single underscores between them.
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let (int, frac) = match mantissa.find('.') {
        Some(i) => (&mantissa[..i], Some(&mantissa[i + 1..])),
        None => (mantissa, None),
    };
    let int = strip_underscores(int, |c| c.is_ascii_digit())?;
    if int.len() > 1 && int.starts_with('0') {
        return None;
    }
    let mut s = format!("{sign}{int}");
    if let Some(frac) = frac {
        s.push('.');
        s.push_str(&strip_underscores(frac, |c| c.is_ascii_digit())?);
    }
    if let Some(exp) = exp {
        let (esign, edigits) = match exp.as_bytes().first()? {
            b'+' | b'-' => (&exp[..1], &exp[1..]),
            _ => ("", exp),
        };
        s.push('e');
        s.push_str(esign);
        s.push_str(&strip_underscores(edigits, |c| c.is_ascii_digit())?);
    }
    s.parse().ok().map(Value::Float)
}

/// `digits` with its underscores removed, if every underscore sits between
/// two digits and there is at least one digit.
fn strip_underscores(digits: &str, is_digit: impl Fn(char) -> bool) -> Option<String> {
    let mut out = String::with_capacity(digits.len());
    let mut prev_digit = false;
    for c in digits.chars() {
        if c == '_' {
            if !prev_digit {
                return None;
            }
            prev_digit = false;
        } else if is_digit(c) {
            out.push(c);
            prev_digit = true;
        } else {
            return None;
        }
    }
    prev_digit.then_some(out)
}

/// The table at `path`, where each part names a table or an array of
/// tables (meaning its last element). The path was checked when its header
/// was opened, so every part exists.
fn walk_mut<'t>(root: &'t mut Table, path: &[String]) -> &'t mut Table {
    let mut t = root;
    for part in path {
        t = descend(&mut t.get_mut(part).expect("header path exists").item.value);
    }
    t
}

/// The table a header path part leads into: the table itself, or the last
/// element of an array of tables. Callers have checked it is one of those.
fn descend(v: &mut Value) -> &mut Table {
    match v {
        Value::Table(next) => next,
        Value::Array(a) => match a.items.last_mut().map(|i| &mut i.value) {
            Some(Value::Table(next)) => next,
            _ => unreachable!("array of tables holds tables"),
        },
        _ => unreachable!("header path holds tables"),
    }
}

/// Walk the parts of a header but the last, creating implicit tables.
fn header_parent<'t>(root: &'t mut Table, key: &[(String, Pos)]) -> io::Result<&'t mut Table> {
    let mut t = root;
    for (part, pos) in &key[..key.len() - 1] {
        if t.get(part).is_none() {
            t.insert(
                part.clone(),
                *pos,
                Item {
                    pos: *pos,
                    value: Value::Table(Table::new(Origin::Implicit)),
                },
            );
        }
        let entry = t.get(part).expect("present");
        match &entry.item.value {
            Value::Table(next) if next.origin == Origin::Inline => {
                return Err(error_at(
                    *pos,
                    format!("`{part}` is an inline table and cannot be extended"),
                ));
            }
            Value::Table(_) => {}
            Value::Array(a) if a.of_tables => {}
            other => {
                return Err(error_at(
                    *pos,
                    format!("`{part}` is already a {}, not a table", other.type_name()),
                ));
            }
        }
        t = descend(&mut t.get_mut(part).expect("present").item.value);
    }
    Ok(t)
}

fn open_table(root: &mut Table, key: &[(String, Pos)], pos: Pos) -> io::Result<()> {
    let parent = header_parent(root, key)?;
    let (last, last_pos) = key.last().expect("keys have a part");
    match parent.get_mut(last) {
        None => {
            parent.insert(
                last.clone(),
                *last_pos,
                Item {
                    pos,
                    value: Value::Table(Table::new(Origin::Header)),
                },
            );
            Ok(())
        }
        Some(e) => match &mut e.item.value {
            Value::Table(t) if t.origin == Origin::Implicit => {
                t.origin = Origin::Header;
                Ok(())
            }
            Value::Table(t) if t.origin == Origin::Dotted => Err(error_at(
                pos,
                format!(
                    "table `{}` was already defined with dotted keys at {}",
                    join_key(key),
                    e.key_pos
                ),
            )),
            other => Err(error_at(
                pos,
                format!(
                    "`{}` is already defined at {} (as a {})",
                    join_key(key),
                    e.key_pos,
                    other.type_name()
                ),
            )),
        },
    }
}

fn open_array_table(root: &mut Table, key: &[(String, Pos)], pos: Pos) -> io::Result<()> {
    let parent = header_parent(root, key)?;
    let (last, last_pos) = key.last().expect("keys have a part");
    let element = Item {
        pos,
        value: Value::Table(Table::new(Origin::Header)),
    };
    match parent.get_mut(last) {
        None => {
            parent.insert(
                last.clone(),
                *last_pos,
                Item {
                    pos,
                    value: Value::Array(Array {
                        items: vec![element],
                        of_tables: true,
                    }),
                },
            );
            Ok(())
        }
        Some(e) => match &mut e.item.value {
            Value::Array(a) if a.of_tables => {
                a.items.push(element);
                Ok(())
            }
            other => Err(error_at(
                pos,
                format!(
                    "`{}` is already defined at {} as a {}, not an array of tables",
                    join_key(key),
                    e.key_pos,
                    other.type_name()
                ),
            )),
        },
    }
}

/// Insert `a.b.c = value` into `table`, creating the dotted tables.
///
/// Dotted keys may only extend tables that dotted keys created in the same
/// section (or inline table): not ones a header defined, nor closed inline
/// tables.
fn insert_dotted(table: &mut Table, key: Key, item: Item) -> io::Result<()> {
    let full = join_key(&key);
    let mut t = table;
    let n = key.len();
    for (idx, (part, pos)) in key.into_iter().enumerate() {
        if idx + 1 == n {
            if let Some(e) = t.get(&part) {
                return Err(error_at(
                    pos,
                    format!("duplicate key `{full}` (first defined at {})", e.key_pos),
                ));
            }
            t.insert(part, pos, item);
            return Ok(());
        }
        if t.get(&part).is_none() {
            t.insert(
                part.clone(),
                pos,
                Item {
                    pos,
                    value: Value::Table(Table::new(Origin::Dotted)),
                },
            );
        }
        let e = t.get(&part).expect("present");
        let first = e.key_pos;
        match &e.item.value {
            Value::Table(next) if next.origin == Origin::Dotted => {}
            Value::Table(next) if next.origin == Origin::Inline => {
                return Err(error_at(
                    pos,
                    format!(
                        "`{part}` is an inline table (defined at {first}) and cannot be extended"
                    ),
                ));
            }
            Value::Table(_) => {
                return Err(error_at(
                    pos,
                    format!(
                        "table `{part}` was defined by a header at {first}; \
                         dotted keys cannot add to it"
                    ),
                ));
            }
            other => {
                return Err(error_at(
                    pos,
                    format!(
                        "`{part}` is already a {} (defined at {first}), not a table",
                        other.type_name()
                    ),
                ));
            }
        }
        t = descend(&mut t.get_mut(&part).expect("present").item.value);
    }
    unreachable!("keys have at least one part")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(src: &str) -> Table {
        match parse(src) {
            Ok(t) => t,
            Err(e) => panic!("parse failed: {e}\n---\n{src}"),
        }
    }

    fn err(src: &str) -> String {
        match parse(src) {
            Ok(t) => panic!("expected an error, parsed {t:?}\n---\n{src}"),
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::InvalidData);
                e.to_string()
            }
        }
    }

    fn get<'t>(t: &'t Table, path: &str) -> &'t Value {
        let mut v: Option<&Value> = None;
        let mut cur = t;
        for part in path.split('.') {
            let e = cur
                .get(part)
                .unwrap_or_else(|| panic!("no `{part}` in {path}"));
            v = Some(&e.item.value);
            if let Value::Table(next) = &e.item.value {
                cur = next;
            }
        }
        v.unwrap()
    }

    fn s(t: &Table, path: &str) -> String {
        match get(t, path) {
            Value::String(s) => s.clone(),
            v => panic!("{path} is {v:?}"),
        }
    }

    fn int(t: &Table, path: &str) -> i64 {
        match get(t, path) {
            Value::Integer(i) => *i,
            v => panic!("{path} is {v:?}"),
        }
    }

    #[test]
    fn comments_and_blank_lines() {
        let t = ok("# header\n\n  a = 1 # trailing\n\r\nb = 2\n# end");
        assert_eq!(int(&t, "a"), 1);
        assert_eq!(int(&t, "b"), 2);
        assert!(ok("").entries.is_empty());
        assert!(ok("\u{feff}# bom\n").entries.is_empty());
    }

    #[test]
    fn keys() {
        let t = ok(r#"
bare_key-1 = 1
"quoted key" = 2
'literal key' = 3
"" = 4
a . b . "c d" = 5
1234 = 6
"#);
        assert_eq!(int(&t, "bare_key-1"), 1);
        assert_eq!(int(&t, "quoted key"), 2);
        assert_eq!(int(&t, "literal key"), 3);
        assert_eq!(int(&t, ""), 4);
        assert_eq!(int(&t, "a.b.c d"), 5);
        assert_eq!(int(&t, "1234"), 6);
    }

    #[test]
    fn strings() {
        let t = ok(r#"
basic = "tab\there \"q\" \\ \u00e9 \U0001F600 \e"
literal = 'C:\Users\x'
unicode = "日本"
ml = """
first
  second\
     third"""
ml_quotes = """two "" quotes"""""
ml_lit = '''
raw \n line
'''
lit_quotes = '''it's'''''
"#);
        assert_eq!(s(&t, "basic"), "tab\there \"q\" \\ é 😀 \u{1b}");
        assert_eq!(s(&t, "literal"), r"C:\Users\x");
        assert_eq!(s(&t, "unicode"), "日本");
        assert_eq!(s(&t, "ml"), "first\n  secondthird");
        assert_eq!(s(&t, "ml_quotes"), "two \"\" quotes\"\"");
        assert_eq!(s(&t, "ml_lit"), "raw \\n line\n");
        assert_eq!(s(&t, "lit_quotes"), "it's''");
    }

    #[test]
    fn string_errors() {
        assert!(err("a = \"open").contains("1:5: unterminated string"));
        assert!(err("a = \"bad \\q\"").contains("invalid escape"));
        assert!(err("a = \"\\u12\"").contains("needs 4 hex digits"));
        assert!(err("a = \"\\uD800\"").contains("not a Unicode scalar"));
        assert!(err("a = \"x\u{1}\"").contains("control character"));
        assert!(err("a = '''never closed").contains("unterminated multi-line"));
        assert!(err("\"\"\"k\"\"\" = 1").contains("multi-line"));
    }

    #[test]
    fn numbers() {
        let t = ok(
            "a = 42\nb = -17\nc = +3\nd = 1_000_000\ne = 0xDEAD_beef\nf = 0o755\ng = 0b1010\nh = 0\n",
        );
        assert_eq!(int(&t, "a"), 42);
        assert_eq!(int(&t, "b"), -17);
        assert_eq!(int(&t, "c"), 3);
        assert_eq!(int(&t, "d"), 1_000_000);
        assert_eq!(int(&t, "e"), 0xdead_beef);
        assert_eq!(int(&t, "f"), 0o755);
        assert_eq!(int(&t, "g"), 10);
        assert_eq!(int(&t, "h"), 0);
        let t = ok(
            "a = 3.25\nb = -1e3\nc = 6.626e-34\nd = 1_0.5\ne = inf\nf = -inf\ng = nan\nh = 0.1\n",
        );
        assert_eq!(get(&t, "a"), &Value::Float(3.25));
        assert_eq!(get(&t, "b"), &Value::Float(-1000.0));
        assert_eq!(get(&t, "c"), &Value::Float(6.626e-34));
        assert_eq!(get(&t, "d"), &Value::Float(10.5));
        assert_eq!(get(&t, "e"), &Value::Float(f64::INFINITY));
        assert_eq!(get(&t, "f"), &Value::Float(f64::NEG_INFINITY));
        assert!(matches!(get(&t, "g"), Value::Float(f) if f.is_nan()));
        assert_eq!(get(&t, "h"), &Value::Float(0.1));
    }

    #[test]
    fn number_errors() {
        for bad in [
            "a = 01",
            "a = 1__0",
            "a = 1_",
            "a = 0x",
            "a = 0xG",
            "a = 1.",
            "a = 1e",
            "a = 99999999999999999999",
            "a = +0x1",
            "a = 1.2.3",
        ] {
            assert!(err(bad).contains("invalid number"), "{bad}");
        }
        assert!(err("a = _1").contains("expected a value"));
        assert!(err("a = .5").contains("expected a value"));
        assert!(err("a = 1979-05-27").contains("dates and times"));
        assert!(err("a = 07:32:00").contains("dates and times"));
    }

    #[test]
    fn booleans_and_bad_values() {
        let t = ok("a = true\nb = false");
        assert_eq!(get(&t, "a"), &Value::Bool(true));
        assert_eq!(get(&t, "b"), &Value::Bool(false));
        assert!(err("a = truex").contains("expected a value"));
        assert!(err("a = info").contains("invalid number or value"));
        assert!(err("a = yes").contains("expected a value"));
        assert!(err("a =").contains("expected a value"));
        assert!(err("a 1").contains("expected `=`"));
        assert!(err("a = 1 b = 2").contains("expected the end of the line"));
    }

    #[test]
    fn arrays() {
        let t = ok(
            "a = [1, 2, 3]\nb = [\n  'x', # comment\n  \"y\",\n]\nc = []\nd = [[1], ['m', 2.5]]\n",
        );
        match get(&t, "a") {
            Value::Array(a) => {
                assert_eq!(a.items.len(), 3);
                assert!(!a.is_array_of_tables());
                assert_eq!(a.items[2].pos, Pos { line: 1, col: 12 });
            }
            v => panic!("{v:?}"),
        }
        match get(&t, "b") {
            Value::Array(a) => {
                assert_eq!(a.items[1].value, Value::String("y".into()));
                assert_eq!(a.items[1].pos, Pos { line: 4, col: 3 });
            }
            v => panic!("{v:?}"),
        }
        assert!(matches!(get(&t, "c"), Value::Array(a) if a.items.is_empty()));
        assert!(matches!(get(&t, "d"), Value::Array(a) if a.items.len() == 2));
        assert!(err("a = [1 2]").contains("expected `,` or `]`"));
        assert!(err("a = [1,,2]").contains("expected a value"));
        assert!(err("a = [1").contains("expected `,` or `]`"));
        let deep = format!("a = {}{}", "[".repeat(200), "]".repeat(200));
        assert!(err(&deep).contains("nested too deeply"));
    }

    #[test]
    fn inline_tables() {
        let t = ok("p = { x = 1, y.z = 'w', 'q' = {} }\n");
        assert_eq!(int(&t, "p.x"), 1);
        assert_eq!(s(&t, "p.y.z"), "w");
        assert!(err("p = { x = 1, }").contains("trailing comma"));
        assert!(err("p = { x = 1\n}").contains("single line"));
        assert!(err("p = { x = 1, x = 2 }").contains("duplicate key `x`"));
        assert!(err("p = { a = { b = 1 }, a.c = 2 }").contains("inline table"));
        // Closed once written: neither a header nor a dotted key may add.
        assert!(err("p = { x = 1 }\n[p]\n").contains("already defined"));
        assert!(err("p = { x = 1 }\n[p.q]\n").contains("inline table"));
        assert!(err("p = { x = 1 }\np.y = 2\n").contains("inline table"));
        assert!(err("p = { a = { b = 1 } }\n[p.a.c]\n").contains("inline table"));
    }

    #[test]
    fn tables() {
        let t = ok("[a]\nx = 1\n[a.b]\ny = 2\n[c . 'd e']\nz = 3\n");
        assert_eq!(int(&t, "a.x"), 1);
        assert_eq!(int(&t, "a.b.y"), 2);
        assert_eq!(int(&t, "c.d e.z"), 3);
        // Implicit tables may be defined once afterwards.
        let t = ok("[x.y.z]\na = 1\n[x]\nb = 2\n[x.y]\nc = 3\n");
        assert_eq!(int(&t, "x.y.z.a"), 1);
        assert_eq!(int(&t, "x.b"), 2);
        assert_eq!(int(&t, "x.y.c"), 3);
        // Sub-tables under dotted-key tables are fine (TOML 1.0 example).
        let t = ok("[fruit]\napple.color = 'red'\n[fruit.apple.texture]\nsmooth = true\n");
        assert_eq!(get(&t, "fruit.apple.texture.smooth"), &Value::Bool(true));
    }

    #[test]
    fn table_redefinition_errors() {
        assert!(err("[a]\n[a]\n").contains("2:1: `a` is already defined at 1:2"));
        assert!(err("[a]\nb = 1\n[a.b]\n").contains("already defined"));
        assert!(err("[a.b]\n[a]\n[a]\n").contains("already defined"));
        assert!(err("[fruit]\napple.color = 'red'\n[fruit.apple]\n").contains("dotted keys"));
        assert!(err("a.b = 1\n[a]\n").contains("dotted keys"));
        assert!(err("[a.b.c]\nz = 9\n[a]\nb.c.t = 1\n").contains("defined by a header"));
        assert!(err("a = 1\na = 2\n").contains("2:1: duplicate key `a` (first defined at 1:1)"));
        assert!(err("a.b = 1\na.b = 2\n").contains("duplicate key `a.b`"));
        assert!(err("a = 1\na.b = 2\n").contains("already a integer"));
        assert!(err("a = 1\n[a.b]\n").contains("already a integer"));
        assert!(err("[a\n").contains("expected `]`"));
        assert!(err("[]\n").contains("expected a key"));
        assert!(err("[a] x = 1\n").contains("end of the line"));
    }

    #[test]
    fn arrays_of_tables() {
        let t = ok(r#"
[[device]]
name = "a"
[device.opts]
k = 1
[[device]]
name = "b"
[[device.peer]]
key = 1
[[device.peer]]
key = 2
"#);
        let Value::Array(a) = get(&t, "device") else {
            panic!()
        };
        assert!(a.is_array_of_tables());
        assert_eq!(a.items.len(), 2);
        assert_eq!(a.items[1].pos, Pos { line: 6, col: 1 });
        let Value::Table(first) = &a.items[0].value else {
            panic!()
        };
        assert_eq!(int(first, "opts.k"), 1);
        let Value::Table(second) = &a.items[1].value else {
            panic!()
        };
        assert_eq!(s(second, "name"), "b");
        assert!(matches!(get(second, "peer"), Value::Array(p) if p.items.len() == 2));
    }

    #[test]
    fn array_of_tables_errors() {
        assert!(err("a = []\n[[a]]\n").contains("not an array of tables"));
        assert!(err("[a]\n[[a]]\n").contains("not an array of tables"));
        assert!(err("[[a]]\n[a]\n").contains("already defined"));
        assert!(err("a = [1]\n[a.b]\n").contains("already a array"));
        assert!(err("[[a]\n").contains("expected `]]`"));
    }

    #[test]
    fn positions_count_characters() {
        let t = ok("\"é\" = 'x'\n  k = \"日本\" \nm = 1");
        let e = t.get("k").unwrap();
        assert_eq!(e.key_pos, Pos { line: 2, col: 3 });
        assert_eq!(e.item.pos, Pos { line: 2, col: 7 });
        assert!(err("x = 'é'  ?").contains("1:10:"));
    }
}
