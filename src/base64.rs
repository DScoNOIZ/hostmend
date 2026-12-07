//! Minimal RFC 4648 base64 (standard alphabet, `=` padding). std-only.
//!
//! Used for opaque pagination cursors. The standard alphabet contains no `;`,
//! so encoded values are safe inside `;`-delimited contexts.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes to base64 with `=` padding.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn decode_char(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some((byte - b'A') as u32),
        b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
        b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decode base64. Rejects non-alphabet bytes, bad padding, bad length.
pub fn decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last_chunk = (index + 1) * 4 == bytes.len();
        let pad = if chunk[3] == b'=' {
            1 + usize::from(chunk[2] == b'=')
        } else {
            0
        };
        if pad > 0 && !last_chunk {
            return Err("padding only allowed in final chunk".to_string());
        }
        let d0 = decode_char(chunk[0]).ok_or("invalid base64 character")?;
        let d1 = decode_char(chunk[1]).ok_or("invalid base64 character")?;
        let d2 = if pad >= 2 {
            0
        } else {
            decode_char(chunk[2]).ok_or("invalid base64 character")?
        };
        let d3 = if pad >= 1 {
            0
        } else {
            decode_char(chunk[3]).ok_or("invalid base64 character")?
        };
        // Unused bits in the last symbol must be zero (strict canonical form).
        if pad >= 2 && d1 & 0xF != 0 {
            return Err("non-canonical base64 padding bits".to_string());
        }
        if pad == 1 && d2 & 0x3 != 0 {
            return Err("non-canonical base64 padding bits".to_string());
        }
        let n = (d0 << 18) | (d1 << 12) | (d2 << 6) | d3;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let cases: &[&[u8]] = &[
            b"",
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0u8, 1, 2, 255, 254, 0],
            b"a;b",
            b"a\nb\nc",
        ];
        for case in cases {
            let encoded = encode(case);
            assert!(
                !encoded.contains(';'),
                "base64 must not contain ';': {encoded}"
            );
            assert_eq!(
                &decode(&encoded).unwrap(),
                case,
                "roundtrip failed for {case:?}"
            );
        }
    }

    #[test]
    fn known_vectors() {
        assert_eq!(encode(b"hello"), "aGVsbG8=");
        assert_eq!(encode(b"hi"), "aGk=");
        assert_eq!(encode(b"h"), "aA==");
        assert_eq!(decode("aGVsbG8=").unwrap(), b"hello");
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode("a").is_err());
        assert!(decode("aGVsbG8").is_err()); // bad length
        assert!(decode("aGVsbG8=x").is_err());
        assert!(decode("aGVs bG8=").is_err());
        assert!(decode("aGVs;G8=").is_err()); // ';' not in alphabet
        assert!(decode("aGVsbG9=").is_err()); // non-canonical bits
    }
}
