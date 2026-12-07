//! JSON-RPC 2.0 framing over line-delimited JSON.
//!
//! Request ids are kept as raw [`Value`] tokens, so `1` is echoed as `1` and
//! `"x"` as `"x"`. A missing id means notification; an explicit `null` id is
//! rejected (MCP forbids it).

use crate::json::Value;

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
#[allow(dead_code)] // part of the reserved error map; no handler can fail unexpectedly yet
pub const INTERNAL_ERROR: i64 = -32603;

/// A JSON-RPC level failure: `-32602` invalid params, `-32603` internal, ...
#[derive(Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
        }
    }

    /// `-32602` invalid params (bad input).
    pub fn invalid_params(message: impl Into<String>) -> RpcError {
        RpcError::new(INVALID_PARAMS, message)
    }

    /// `-32603` internal error.
    pub fn internal(message: impl Into<String>) -> RpcError {
        RpcError::new(INTERNAL_ERROR, message)
    }
}

/// Build a successful response, echoing `id` verbatim.
pub fn response(id: &Value, result: Value) -> Value {
    Value::obj(vec![
        ("jsonrpc", Value::string("2.0")),
        ("id", id.clone()),
        ("result", result),
    ])
}

/// Build an error response. `id` is the raw request id, or [`Value::Null`]
/// when the id could not be determined (parse / invalid-request errors).
pub fn error_response(id: &Value, code: i64, message: &str) -> Value {
    Value::obj(vec![
        ("jsonrpc", Value::string("2.0")),
        ("id", id.clone()),
        (
            "error",
            Value::obj(vec![
                ("code", Value::number(code)),
                ("message", Value::string(message)),
            ]),
        ),
    ])
}

/// A validated JSON-RPC request or notification.
pub struct Request {
    /// `None` for notifications; the raw id token otherwise.
    pub id: Option<Value>,
    pub method: String,
    pub params: Option<Value>,
}

/// A message that failed validation.
pub struct InvalidRequest {
    /// Raw id when known, [`Value::Null`] otherwise.
    pub id: Value,
    pub code: i64,
    pub message: String,
}

fn invalid(id: Value, message: &str) -> InvalidRequest {
    InvalidRequest {
        id,
        code: INVALID_REQUEST,
        message: message.to_string(),
    }
}

/// Validate a decoded JSON message as a single JSON-RPC request/notification.
/// Batches are rejected by the caller before reaching here.
pub fn parse_request(message: &Value) -> Result<Request, InvalidRequest> {
    if !matches!(message, Value::Object(_)) {
        return Err(invalid(Value::Null, "request must be a JSON object"));
    }

    match message.get("jsonrpc") {
        Some(Value::String(version)) if version == "2.0" => {}
        Some(_) => return Err(invalid(Value::Null, "\"jsonrpc\" must be \"2.0\"")),
        None => return Err(invalid(Value::Null, "missing \"jsonrpc\"")),
    }

    let id = match message.get("id") {
        None => None,
        Some(value) if value.is_null() => {
            return Err(invalid(Value::Null, "\"id\" must not be null"));
        }
        Some(value @ Value::String(_)) | Some(value @ Value::Number(_)) => Some(value.clone()),
        Some(_) => return Err(invalid(Value::Null, "\"id\" must be a string or number")),
    };

    let method = match message.get("method") {
        Some(Value::String(method)) => method.clone(),
        _ => {
            return Err(invalid(
                id.clone().unwrap_or(Value::Null),
                "\"method\" must be a string",
            ));
        }
    };

    let params = match message.get("params") {
        None => None,
        Some(value @ Value::Object(_)) | Some(value @ Value::Array(_)) => Some(value.clone()),
        Some(_) => {
            return Err(invalid(
                id.clone().unwrap_or(Value::Null),
                "\"params\" must be an object or array",
            ));
        }
    };

    Ok(Request { id, method, params })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(pairs: Vec<(&str, Value)>) -> Value {
        Value::obj(pairs)
    }

    #[test]
    fn response_echoes_id_verbatim() {
        let id = Value::string("x");
        let resp = response(&id, Value::boolean(true));
        assert_eq!(resp.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
        assert_eq!(resp.get("id"), Some(&id));
        assert_eq!(resp.get("result").and_then(Value::as_bool), Some(true));

        // A numeric id stays numeric (raw token, not re-quoted).
        let resp = response(&Value::number(7), Value::Null);
        assert_eq!(resp.get("id").and_then(Value::as_i64), Some(7));
        assert_eq!(resp.get("result"), Some(&Value::Null));
    }

    #[test]
    fn error_response_shape_and_constructors() {
        let resp = error_response(&Value::Null, METHOD_NOT_FOUND, "nope");
        assert_eq!(resp.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
        assert_eq!(resp.get("id"), Some(&Value::Null));
        let err = resp.get("error").expect("error object");
        assert_eq!(
            err.get("code").and_then(Value::as_i64),
            Some(METHOD_NOT_FOUND)
        );
        assert_eq!(err.get("message").and_then(Value::as_str), Some("nope"));

        let e = RpcError::internal("boom");
        assert_eq!(e.code, INTERNAL_ERROR);
        assert_eq!(e.message, "boom");
        let e = RpcError::invalid_params("bad");
        assert_eq!(e.code, INVALID_PARAMS);
        assert_eq!(e.message, "bad");
        let e = RpcError::new(PARSE_ERROR, String::from("owned"));
        assert_eq!((e.code, e.message.as_str()), (PARSE_ERROR, "owned"));
    }

    #[test]
    fn parse_accepts_request_and_notification() {
        let req = parse_request(&msg(vec![
            ("jsonrpc", Value::string("2.0")),
            ("id", Value::number(1)),
            ("method", Value::string("ping")),
            ("params", Value::obj(vec![("a", Value::number(1))])),
        ]))
        .ok()
        .expect("valid request");
        assert_eq!(req.id.as_ref().and_then(Value::as_i64), Some(1));
        assert_eq!(req.method, "ping");
        assert!(matches!(req.params, Some(Value::Object(_))));

        let note = parse_request(&msg(vec![
            ("jsonrpc", Value::string("2.0")),
            ("method", Value::string("notifications/initialized")),
        ]))
        .ok()
        .expect("notification");
        assert!(note.id.is_none());
        assert!(note.params.is_none());

        let req = parse_request(&msg(vec![
            ("jsonrpc", Value::string("2.0")),
            ("id", Value::string("abc")),
            ("method", Value::string("m")),
            ("params", Value::arr(vec![Value::number(1)])),
        ]))
        .ok()
        .expect("string id + array params");
        assert_eq!(req.id.as_ref().and_then(Value::as_str), Some("abc"));
        assert!(matches!(req.params, Some(Value::Array(_))));
    }

    #[test]
    fn parse_rejects_invalid_messages() {
        let cases: Vec<(Value, &str)> = vec![
            (Value::Null, "request must be a JSON object"),
            (Value::arr(vec![]), "request must be a JSON object"),
            (msg(vec![]), "missing \"jsonrpc\""),
            (
                msg(vec![("jsonrpc", Value::number(2))]),
                "\"jsonrpc\" must be \"2.0\"",
            ),
            (
                msg(vec![("jsonrpc", Value::string("1.0"))]),
                "\"jsonrpc\" must be \"2.0\"",
            ),
            (
                msg(vec![("jsonrpc", Value::string("2.0")), ("id", Value::Null)]),
                "\"id\" must not be null",
            ),
            (
                msg(vec![
                    ("jsonrpc", Value::string("2.0")),
                    ("id", Value::boolean(true)),
                ]),
                "\"id\" must be a string or number",
            ),
            (
                msg(vec![("jsonrpc", Value::string("2.0"))]),
                "\"method\" must be a string",
            ),
            (
                msg(vec![
                    ("jsonrpc", Value::string("2.0")),
                    ("method", Value::number(1)),
                ]),
                "\"method\" must be a string",
            ),
            (
                msg(vec![
                    ("jsonrpc", Value::string("2.0")),
                    ("method", Value::string("m")),
                    ("params", Value::string("x")),
                ]),
                "\"params\" must be an object or array",
            ),
        ];
        for (message, expected) in cases {
            let err = parse_request(&message).err().expect("expected parse error");
            assert_eq!(err.code, INVALID_REQUEST, "{message:?}");
            assert_eq!(err.message, expected, "{message:?}");
            assert_eq!(err.id, Value::Null, "{message:?}");
        }
    }

    #[test]
    fn parse_error_after_id_keeps_known_id() {
        // A bad method/params must echo the id that was already validated.
        let err = parse_request(&msg(vec![
            ("jsonrpc", Value::string("2.0")),
            ("id", Value::number(5)),
            ("method", Value::number(1)),
        ]))
        .err()
        .expect("expected parse error");
        assert_eq!(err.id.as_i64(), Some(5));
        assert_eq!(err.code, INVALID_REQUEST);

        let err = parse_request(&msg(vec![
            ("jsonrpc", Value::string("2.0")),
            ("id", Value::string("q")),
            ("method", Value::string("m")),
            ("params", Value::boolean(false)),
        ]))
        .err()
        .expect("expected parse error");
        assert_eq!(err.id.as_str(), Some("q"));
    }
}
