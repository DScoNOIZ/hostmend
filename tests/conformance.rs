//! JSON-RPC conformance tests: spawn the built binary and drive stdin/stdout.

#[path = "../src/json.rs"]
mod json;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};

use json::Value;

struct Server {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Server {
    fn start() -> Server {
        let mut child = Command::new(env!("CARGO_BIN_EXE_maintenance-mcp"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn maintenance-mcp");
        let stdin = child.stdin.take().expect("stdin pipe");
        let stdout = BufReader::new(child.stdout.take().expect("stdout pipe"));
        Server {
            child,
            stdin,
            stdout,
        }
    }

    fn send_raw(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn send(&mut self, value: &Value) {
        self.send_raw(&json::to_string(value));
    }

    fn recv_line(&mut self) -> String {
        let mut line = String::new();
        let read = self
            .stdout
            .read_line(&mut line)
            .expect("read response line");
        assert!(read > 0, "server closed stdout unexpectedly");
        line.trim_end_matches(['\n', '\r']).to_string()
    }

    fn recv(&mut self) -> Value {
        let line = self.recv_line();
        json::parse(line.as_bytes())
            .unwrap_or_else(|error| panic!("invalid JSON on stdout ({error}): {line:?}"))
    }

    fn finish(mut self) -> ExitStatus {
        drop(self.stdin); // signal EOF
        self.child.wait().expect("wait for server exit")
    }
}

fn request(id: Value, method: &str, params: Option<Value>) -> Value {
    let mut fields = vec![
        ("jsonrpc", Value::string("2.0")),
        ("id", id),
        ("method", Value::string(method)),
    ];
    if let Some(params) = params {
        fields.push(("params", params));
    }
    Value::obj(fields)
}

fn notification(method: &str) -> Value {
    Value::obj(vec![
        ("jsonrpc", Value::string("2.0")),
        ("method", Value::string(method)),
    ])
}

fn error_code(value: &Value) -> Option<i64> {
    value
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_i64)
}

#[test]
fn initialize_tools_list_and_echo_call() {
    let mut server = Server::start();

    // Unsupported requested version -> our latest.
    server.send(&request(
        Value::number(1),
        "initialize",
        Some(Value::obj(vec![(
            "protocolVersion",
            Value::string("1999-01-01"),
        )])),
    ));
    let response = server.recv();
    assert_eq!(response.get("id").and_then(Value::as_i64), Some(1));
    let result = response.get("result").expect("initialize result");
    assert_eq!(
        result.get("protocolVersion").and_then(Value::as_str),
        Some("2026-07-28")
    );
    assert_eq!(
        result
            .get("capabilities")
            .and_then(|capabilities| capabilities.get("tools"))
            .and_then(|tools| tools.get("listChanged"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        result
            .get("serverInfo")
            .and_then(|info| info.get("name"))
            .and_then(Value::as_str),
        Some("maintenance-mcp")
    );

    // Supported requested version -> echoed.
    server.send(&request(
        Value::number(2),
        "initialize",
        Some(Value::obj(vec![(
            "protocolVersion",
            Value::string("2025-11-25"),
        )])),
    ));
    let response = server.recv();
    assert_eq!(
        response
            .get("result")
            .and_then(|result| result.get("protocolVersion"))
            .and_then(Value::as_str),
        Some("2025-11-25")
    );

    // Initialized notification: no response expected.
    server.send(&notification("notifications/initialized"));

    server.send(&request(Value::number(3), "tools/list", None));
    let response = server.recv();
    assert_eq!(response.get("id").and_then(Value::as_i64), Some(3));
    let tools = response
        .get("result")
        .and_then(|result| result.get("tools"))
        .and_then(Value::as_array)
        .expect("tools array");
    let echo = tools
        .iter()
        .find(|tool| tool.get("name").and_then(Value::as_str) == Some("echo"))
        .expect("echo tool registered");
    assert!(echo.get("inputSchema").is_some());
    assert!(echo.get("outputSchema").is_some());
    assert_eq!(
        echo.get("annotations")
            .and_then(|a| a.get("readOnlyHint"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        echo.get("annotations")
            .and_then(|a| a.get("openWorldHint"))
            .and_then(Value::as_bool),
        Some(false)
    );

    server.send(&request(
        Value::number(4),
        "tools/call",
        Some(Value::obj(vec![
            ("name", Value::string("echo")),
            (
                "arguments",
                Value::obj(vec![("text", Value::string("hello"))]),
            ),
        ])),
    ));
    let response = server.recv();
    let result = response.get("result").expect("call result");
    assert_eq!(result.get("isError").and_then(Value::as_bool), Some(false));
    assert_eq!(
        result
            .get("structuredContent")
            .and_then(|content| content.get("text"))
            .and_then(Value::as_str),
        Some("hello")
    );

    // Unknown tool -> -32602.
    server.send(&request(
        Value::number(5),
        "tools/call",
        Some(Value::obj(vec![("name", Value::string("nope"))])),
    ));
    let response = server.recv();
    assert_eq!(error_code(&response), Some(-32602));

    assert!(server.finish().success());
}

#[test]
fn preserves_raw_id_tokens() {
    let mut server = Server::start();

    server.send_raw(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    let line = server.recv_line();
    assert!(line.contains(r#""id":1"#), "numeric id lost: {line}");
    assert!(!line.contains("1.0"), "numeric id was reformatted: {line}");

    server.send_raw(r#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#);
    let line = server.recv_line();
    assert!(line.contains(r#""id":"abc""#), "string id lost: {line}");

    let big = "123456789012345678901234567890";
    server.send_raw(&format!(
        r#"{{"jsonrpc":"2.0","id":{big},"method":"ping"}}"#
    ));
    let line = server.recv_line();
    assert!(
        line.contains(&format!(r#""id":{big}"#)),
        "big integer id lost: {line}"
    );

    assert!(server.finish().success());
}

#[test]
fn rejects_null_id() {
    let mut server = Server::start();
    server.send_raw(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#);
    let response = server.recv();
    assert_eq!(error_code(&response), Some(-32600));
    assert!(server.finish().success());
}

#[test]
fn rejects_batch_requests() {
    let mut server = Server::start();
    server.send_raw(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#);
    let response = server.recv();
    assert_eq!(error_code(&response), Some(-32600));
    assert!(server.finish().success());
}

#[test]
fn unknown_method_is_method_not_found() {
    let mut server = Server::start();
    server.send(&request(Value::number(1), "does/not/exist", None));
    let response = server.recv();
    assert_eq!(error_code(&response), Some(-32601));
    assert!(server.finish().success());
}

#[test]
fn malformed_line_recovers() {
    let mut server = Server::start();
    server.send_raw("{not json");
    let response = server.recv();
    assert_eq!(error_code(&response), Some(-32700));

    server.send(&request(Value::number(7), "ping", None));
    let response = server.recv();
    assert_eq!(response.get("id").and_then(Value::as_i64), Some(7));
    assert!(response.get("result").is_some());

    assert!(server.finish().success());
}

#[test]
fn oversized_request_line_is_drained_and_server_recovers() {
    let mut server = Server::start();
    // 8 MiB is the cap; exceed it with a single request line.
    let pad = "x".repeat(8 * 1024 * 1024 + 64);
    server.send_raw(&format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"ping","pad":"{pad}"}}"#
    ));
    let response = server.recv();
    assert_eq!(error_code(&response), Some(-32600));
    assert_eq!(response.get("id"), Some(&Value::Null), "id must be null");

    // The server keeps serving the next line.
    server.send(&request(Value::number(10), "ping", None));
    let response = server.recv();
    assert_eq!(response.get("id").and_then(Value::as_i64), Some(10));
    assert!(response.get("result").is_some());
    assert!(server.finish().success());
}

#[test]
fn duplicate_object_keys_are_parse_errors() {
    let mut server = Server::start();
    // Same `params` key twice -> whole document is a parse error.
    server.send_raw(r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1,"x":2}}"#);
    let response = server.recv();
    assert_eq!(error_code(&response), Some(-32700));

    // Server keeps serving.
    server.send(&request(Value::number(2), "ping", None));
    let response = server.recv();
    assert_eq!(response.get("id").and_then(Value::as_i64), Some(2));
    assert!(server.finish().success());
}

#[test]
fn stdout_lines_are_pure_json() {
    let mut server = Server::start();
    server.send(&request(
        Value::number(1),
        "initialize",
        Some(Value::obj(vec![(
            "protocolVersion",
            Value::string("2026-07-28"),
        )])),
    ));
    server.send(&notification("notifications/initialized"));
    server.send(&request(Value::number(2), "tools/list", None));
    server.send(&request(Value::number(3), "ping", None));
    server.send_raw("garbage");
    server.send(&request(
        Value::number(4),
        "tools/call",
        Some(Value::obj(vec![
            ("name", Value::string("echo")),
            ("arguments", Value::obj(vec![("text", Value::string("x"))])),
        ])),
    ));

    // initialize, tools/list, ping, parse error, tools/call = 5 response lines.
    for _ in 0..5 {
        let line = server.recv_line();
        json::parse(line.as_bytes())
            .unwrap_or_else(|error| panic!("non-JSON stdout line ({error}): {line:?}"));
    }
    assert!(server.finish().success());
}

#[test]
fn exits_cleanly_on_eof() {
    let mut server = Server::start();
    server.send(&request(Value::number(1), "ping", None));
    let response = server.recv();
    assert_eq!(response.get("id").and_then(Value::as_i64), Some(1));
    let status = server.finish();
    assert_eq!(status.code(), Some(0));
}
