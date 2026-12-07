//! Minimal, dependency-free JSON (RFC 8259 subset) parser and writer.
//!
//! Design notes:
//! - Numbers keep their raw source text, so `1` round-trips as `1`, never `1.0`.
//! - Objects preserve insertion order (`Vec<(String, Value)>`).
//! - The parser works on bytes, validates UTF-8, and reports a byte offset.

use std::fmt;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Raw number text, kept verbatim so integers are never reformatted.
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Convenience constructor: empty object.
    #[allow(dead_code)] // used by callers; unused in some test binaries
    pub fn object() -> Value {
        Value::Object(Vec::new())
    }

    /// Convenience constructor: string value.
    pub fn string(value: &str) -> Value {
        Value::String(value.to_string())
    }

    /// Convenience constructor: integer number value.
    pub fn number(value: i64) -> Value {
        Value::Number(value.to_string())
    }

    /// Convenience constructor: boolean value.
    #[allow(dead_code)]
    pub fn boolean(value: bool) -> Value {
        Value::Bool(value)
    }

    /// Convenience constructor: object from ordered pairs.
    pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
        Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    /// Convenience constructor: array.
    #[allow(dead_code)]
    pub fn arr(items: Vec<Value>) -> Value {
        Value::Array(items)
    }

    /// Look up a key if this value is an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    #[allow(dead_code)] // exercised by the integration tests
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(raw) => raw.parse().ok(),
            _ => None,
        }
    }

    #[allow(dead_code)] // exercised by the integration tests
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[allow(dead_code)] // exercised by the integration tests
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    #[allow(dead_code)] // reserved for tool handlers
    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(pairs) => Some(pairs),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

/// A parse failure with the byte offset where it was detected.
#[derive(Debug)]
pub struct ParseError {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.message, self.offset)
    }
}

impl std::error::Error for ParseError {}

const MAX_DEPTH: usize = 128;

/// Parse a complete JSON document. Trailing non-whitespace is rejected.
pub fn parse(input: &[u8]) -> Result<Value, ParseError> {
    let mut parser = Parser { input, pos: 0 };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != input.len() {
        return Err(parser.error("trailing characters"));
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn error(&self, message: &str) -> ParseError {
        ParseError {
            offset: self.pos,
            message: message.to_string(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.error("maximum nesting depth exceeded"));
        }
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => Ok(Value::String(self.parse_string()?)),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(Value::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(self.error("unexpected character")),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), ParseError> {
        for &expected in literal {
            if self.bump() != Some(expected) {
                return Err(self.error("invalid literal"));
            }
        }
        Ok(())
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.bump(); // consume '{'
        let mut pairs: Vec<(String, Value)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Value::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected object key string"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.error("expected ':' after object key"));
            }
            self.bump();
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            pairs.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                }
                Some(b'}') => {
                    self.bump();
                    break;
                }
                _ => return Err(self.error("expected ',' or '}'")),
            }
        }
        // RFC 8259: names SHOULD be unique; a duplicate is ambiguous, so
        // reject it. One sort + adjacent compare after parsing keeps hostile
        // many-key objects at O(n log n) instead of a per-key linear scan.
        let mut names: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(self.error("duplicate object key"));
        }
        Ok(Value::Object(pairs))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.bump(); // consume '['
        let mut items: Vec<Value> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                }
                Some(b']') => {
                    self.bump();
                    break;
                }
                _ => return Err(self.error("expected ',' or ']'")),
            }
        }
        Ok(Value::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        let start = self.pos;
        self.bump(); // consume opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = match self.peek() {
                Some(b) => b,
                None => return Err(self.error("unterminated string")),
            };
            match byte {
                b'"' => {
                    self.bump();
                    return String::from_utf8(out).map_err(|_| ParseError {
                        offset: start,
                        message: "invalid UTF-8 in string".to_string(),
                    });
                }
                b'\\' => {
                    self.bump();
                    let escape = self
                        .bump()
                        .ok_or_else(|| self.error("unterminated escape"))?;
                    match escape {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let ch = self.parse_unicode_escape()?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(self.error("invalid escape sequence")),
                    }
                }
                0x00..=0x1F => return Err(self.error("control character in string")),
                _ => {
                    out.push(byte);
                    self.bump();
                }
            }
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char, ParseError> {
        let hi = self.parse_hex4()?;
        let code = if (0xD800..=0xDBFF).contains(&hi) {
            if self.bump() != Some(b'\\') {
                return Err(self.error("lone high surrogate"));
            }
            if self.bump() != Some(b'u') {
                return Err(self.error("expected low surrogate escape"));
            }
            let lo = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&lo) {
                return Err(self.error("invalid low surrogate"));
            }
            let combined = 0x1_0000 + (((hi - 0xD800) as u32) << 10) + (lo - 0xDC00) as u32;
            char::from_u32(combined).ok_or_else(|| self.error("invalid code point"))?
        } else if (0xDC00..=0xDFFF).contains(&hi) {
            return Err(self.error("lone low surrogate"));
        } else {
            char::from_u32(hi as u32).ok_or_else(|| self.error("invalid code point"))?
        };
        Ok(code)
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let byte = self
                .bump()
                .ok_or_else(|| self.error("truncated \\u escape"))?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(self.error("invalid hex digit")),
            };
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.peek() {
            Some(b'0') => {
                self.bump();
            }
            Some(b'1'..=b'9') => {
                self.bump();
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => return Err(self.error("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.bump();
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        let raw = std::str::from_utf8(&self.input[start..self.pos])
            .expect("number slice is ASCII")
            .to_string();
        Ok(Value::Number(raw))
    }
}

/// Serialize a value to compact JSON.
pub fn to_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(raw) => out.push_str(raw),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(pairs) => {
            out.push('{');
            for (index, (key, item)) in pairs.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, item);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(input: &str) -> String {
        let value = parse(input.as_bytes()).expect("valid JSON");
        to_string(&value)
    }

    #[test]
    fn parses_nested_structures() {
        let input = r#"{"a":[1,2,{"b":true}],"c":null}"#;
        let value = parse(input.as_bytes()).unwrap();
        assert_eq!(value.get("a").unwrap().as_array().unwrap().len(), 3);
        assert_eq!(value.get("c").unwrap(), &Value::Null);
        assert_eq!(to_string(&value), input);
    }

    #[test]
    fn preserves_object_order() {
        let value = parse(br#"{"z":1,"a":2,"m":3}"#).unwrap();
        assert_eq!(to_string(&value), r#"{"z":1,"a":2,"m":3}"#);
    }

    #[test]
    fn decodes_unicode_and_surrogate_pairs() {
        let value = parse(br#""\u00e9 \uD83D\uDE00""#).unwrap();
        assert_eq!(value.as_str().unwrap(), "\u{00e9} \u{1F600}");
    }

    #[test]
    fn decodes_escaped_quotes_and_backslashes() {
        let value = parse(br#""a\"b\\c\/d""#).unwrap();
        assert_eq!(value.as_str().unwrap(), "a\"b\\c/d");
    }

    #[test]
    fn writes_escaped_strings() {
        let value = Value::String("a\"b\\c\n\u{01}".to_string());
        assert_eq!(to_string(&value), r#""a\"b\\c\n\u0001""#);
    }

    #[test]
    fn preserves_big_integers_verbatim() {
        let input = "123456789012345678901234567890";
        assert_eq!(roundtrip(input), input);
    }

    #[test]
    fn integer_is_not_reformatted_as_float() {
        assert_eq!(roundtrip("1"), "1");
        assert_eq!(roundtrip("-0"), "-0");
        assert_eq!(roundtrip("1.5e10"), "1.5e10");
    }

    #[test]
    fn rejects_trailing_garbage() {
        assert!(parse(br#"{"a":1} extra"#).is_err());
        assert!(parse(b"01").is_err());
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert!(parse(b"").is_err());
        assert!(parse(b"{").is_err());
        assert!(parse(br#""unterminated"#).is_err());
        assert!(parse(br#""bad\q""#).is_err());
        assert!(parse(b"\"raw\nnewline\"").is_err());
        assert!(parse(br#"[1,]"#).is_err());
        assert!(parse(br#"{"a" 1}"#).is_err());
    }

    #[test]
    fn rejects_duplicate_object_keys() {
        assert!(parse(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse(br#"{"outer":{"b":1,"b":2}}"#).is_err());
        // Same name in distinct objects is fine.
        let ok = parse(br#"{"a":{"b":1},"c":{"b":2}}"#).unwrap();
        assert_eq!(to_string(&ok), r#"{"a":{"b":1},"c":{"b":2}}"#);
    }

    #[test]
    fn duplicate_check_scales_to_many_keys() {
        // Stress-ish: 20k unique keys exercise the post-parse duplicate
        // check; a per-key linear scan would be quadratic here.
        let mut body = String::from("{");
        for i in 0..20_000 {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!("\"k{i}\":{i}"));
        }
        body.push('}');
        assert!(parse(body.as_bytes()).is_ok(), "unique keys parse");

        // Duplicate the first key last: worst case for a linear scan.
        let mut duplicate = body.clone();
        duplicate.pop(); // drop '}'
        duplicate.push_str(",\"k0\":-1}");
        assert!(parse(duplicate.as_bytes()).is_err(), "duplicate rejected");

        // Nested duplicate still rejected in the same document.
        let nested = format!("{{\"outer\":{},\"inner\":{}}}", duplicate, body);
        assert!(parse(nested.as_bytes()).is_err());
    }

    #[test]
    fn rejects_invalid_utf8() {
        let input = [b'"', 0xFF, b'"'];
        assert!(parse(&input).is_err());
    }

    #[test]
    fn enforces_depth_limit() {
        let shallow = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert!(parse(shallow.as_bytes()).is_ok());
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn error_reports_offset() {
        let error = parse(br#"{"a": }"#).unwrap_err();
        assert_eq!(error.offset, 6);
    }
}
