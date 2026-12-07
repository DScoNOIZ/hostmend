#![forbid(unsafe_code)]

//! Stdio MCP server entry point: line-delimited JSON-RPC over stdin/stdout.
//! stdout carries protocol messages only; stderr carries logs.
//!
//! Args: none = stdio MCP mode (default); `--version`; `approve <plan_id>`
//! (operator TTY + exact `YES` gate before the approval artifact is written);
//! `approve-op <operation> [key=value ...]` (same TTY gate for irreversible
//! package-cache / journal operations).

mod base64;
mod db;
mod fsutil;
mod json;
mod plan;
mod rpc;
mod tools;

use std::io::{self, BufRead, IsTerminal, Write};

use json::Value;

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 2] = ["2026-07-28", "2025-11-25"];
const LATEST_PROTOCOL_VERSION: &str = "2026-07-28";
const USAGE: &str = "usage: maintenance-mcp [--version | approve <plan_id> | approve-op <operation> [key=value ...]]";
/// Hard cap for one request line. Far above any legitimate request; an
/// oversized line is drained, answered with `-32600`, and the server keeps
/// serving (a hostile client cannot make us buffer unbounded input).
const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::ExitCode::from(dispatch(&args))
}

/// No args keeps stdio MCP mode (hub entry); other args are operator CLI.
fn dispatch(args: &[String]) -> u8 {
    match args {
        [] => match run() {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("maintenance-mcp: fatal: {error}");
                1
            }
        },
        [flag] if flag == "--version" => {
            println!("maintenance-mcp {}", env!("CARGO_PKG_VERSION"));
            0
        }
        [command, plan_id] if command == "approve" => approve_command(plan_id),
        [command, operation, rest @ ..] if command == "approve-op" => {
            approve_op_command(operation, rest)
        }
        _ => {
            eprintln!("maintenance-mcp: {USAGE}");
            1
        }
    }
}

/// Operator approval CLI: validate id, require the pending plan, require a
/// real TTY, prompt, and only accept the exact answer `YES`. Never weakens
/// the gate: `cleanup_apply` still refuses without the approval artifact.
/// Exit 0 approved; 2 non-TTY; 1 any other refusal or error.
fn approve_command(plan_id: &str) -> u8 {
    if !plan::valid_plan_id(plan_id) {
        eprintln!("maintenance-mcp: invalid plan_id: {plan_id:?}");
        return 1;
    }
    let state = match tools::cleanup::state_dir() {
        Ok(state) => state,
        Err(error) => {
            eprintln!("maintenance-mcp: {}", error.message);
            return 1;
        }
    };
    if let Err(error) = plan::load_plan(&state, plan_id) {
        eprintln!("maintenance-mcp: {error}");
        return 1;
    }
    if !io::stdin().is_terminal() {
        eprintln!("maintenance-mcp: approve requires an interactive TTY; agent shells are pipes");
        return 2;
    }
    print!("Approve plan {plan_id}? type YES: ");
    if io::stdout().flush().is_err() {
        eprintln!("maintenance-mcp: cannot write prompt");
        return 1;
    }
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() {
        eprintln!("maintenance-mcp: cannot read approval answer");
        return 1;
    }
    if answer.trim_end_matches(['\r', '\n']) != "YES" {
        eprintln!("maintenance-mcp: plan not approved (expected exact YES)");
        return 1;
    }
    match plan::approve_cli(plan_id, &state, true) {
        Ok(path) => {
            println!("{}", path.display());
            0
        }
        Err(error) => {
            eprintln!("maintenance-mcp: {error}");
            1
        }
    }
}

/// Operator CLI for irreversible operations: validate args, require a real
/// TTY, display the effective operation/params/target, and only accept the
/// exact answer `YES`. Writes `<state>/approvals/op-<operation>.approved`.
/// Exit 0 approved; 2 non-TTY; 1 any other refusal or error.
fn approve_op_command(operation: &str, pairs: &[String]) -> u8 {
    let op = match tools::cleanup::op_from_args(operation, pairs) {
        Ok(op) => op,
        Err(error) => {
            eprintln!("maintenance-mcp: {}", error.message);
            return 1;
        }
    };
    let params = match op.params() {
        Ok(params) => params,
        Err(error) => {
            eprintln!("maintenance-mcp: {}", error.message);
            return 1;
        }
    };
    let state = match tools::cleanup::state_dir() {
        Ok(state) => state,
        Err(error) => {
            eprintln!("maintenance-mcp: {}", error.message);
            return 1;
        }
    };
    let target = tools::cleanup::op_approval_path(&state, op.operation());
    if !io::stdin().is_terminal() {
        eprintln!(
            "maintenance-mcp: approve-op requires an interactive TTY; agent shells are pipes"
        );
        return 2;
    }
    println!("operation: {}", op.operation());
    println!("params: {}", json::to_string(&params));
    println!("target: {}", target.display());
    print!(
        "Approve irreversible operation {}? type YES: ",
        op.operation()
    );
    if io::stdout().flush().is_err() {
        eprintln!("maintenance-mcp: cannot write prompt");
        return 1;
    }
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() {
        eprintln!("maintenance-mcp: cannot read approval answer");
        return 1;
    }
    if answer.trim_end_matches(['\r', '\n']) != "YES" {
        eprintln!("maintenance-mcp: operation not approved (expected exact YES)");
        return 1;
    }
    match tools::cleanup::create_op_approval(&state, &op) {
        Ok(path) => {
            println!("{}", path.display());
            0
        }
        Err(error) => {
            eprintln!("maintenance-mcp: {}", error.message);
            1
        }
    }
}

fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let mut buffer: Vec<u8> = Vec::new();

    loop {
        match read_bounded_line(&mut reader, &mut buffer, MAX_REQUEST_BYTES)? {
            LineRead::Eof => break, // EOF: clean exit
            LineRead::TooLong => {
                // The line was already drained; answer and keep serving.
                eprintln!(
                    "maintenance-mcp: request line exceeds {MAX_REQUEST_BYTES} bytes; drained"
                );
                let response = rpc::error_response(
                    &Value::Null,
                    rpc::INVALID_REQUEST,
                    &format!("request line exceeds {MAX_REQUEST_BYTES} bytes"),
                );
                write_response(&mut writer, &response)?;
                continue;
            }
            LineRead::Line => {}
        }
        while matches!(buffer.last(), Some(&b'\n') | Some(&b'\r')) {
            buffer.pop();
        }
        if buffer.iter().all(u8::is_ascii_whitespace) {
            continue;
        }

        let response = match json::parse(&buffer) {
            Ok(message) => handle_message(message),
            Err(error) => {
                eprintln!("maintenance-mcp: parse error: {error}");
                Some(rpc::error_response(
                    &Value::Null,
                    rpc::PARSE_ERROR,
                    &format!("parse error: {error}"),
                ))
            }
        };

        if let Some(response) = response {
            write_response(&mut writer, &response)?;
        }
    }
    Ok(())
}

/// Outcome of one bounded line read.
#[derive(Debug, PartialEq, Eq)]
enum LineRead {
    Line,
    TooLong,
    Eof,
}

/// Read one `\n`-terminated line into `buffer`, buffering at most `max` bytes.
///
/// Uses `fill_buf`/`consume`, so memory never exceeds the reader's own buffer
/// plus `max`. On overflow the remainder of the line is drained, leaving the
/// stream positioned at the next line; the caller can reply and continue.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    max: usize,
) -> io::Result<LineRead> {
    buffer.clear();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if buffer.is_empty() {
                LineRead::Eof
            } else {
                LineRead::Line
            });
        }
        let newline = chunk.iter().position(|&byte| byte == b'\n');
        let take = newline.map(|index| index + 1).unwrap_or(chunk.len());
        if buffer.len() + take > max {
            drain_to_newline(reader)?;
            return Ok(LineRead::TooLong);
        }
        buffer.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(LineRead::Line);
        }
    }
}

/// Consume input through the next `\n` (or EOF). Bounded memory.
fn drain_to_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(());
        }
        match chunk.iter().position(|&byte| byte == b'\n') {
            Some(index) => {
                reader.consume(index + 1);
                return Ok(());
            }
            None => {
                let len = chunk.len();
                reader.consume(len);
            }
        }
    }
}

fn write_response(writer: &mut impl Write, response: &Value) -> io::Result<()> {
    writer.write_all(json::to_string(response).as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn handle_message(message: Value) -> Option<Value> {
    if matches!(&message, Value::Array(_)) {
        return Some(rpc::error_response(
            &Value::Null,
            rpc::INVALID_REQUEST,
            "batch requests are not supported",
        ));
    }

    let request = match rpc::parse_request(&message) {
        Ok(request) => request,
        Err(error) => return Some(rpc::error_response(&error.id, error.code, &error.message)),
    };

    match request.id {
        Some(id) => Some(handle_request(
            &id,
            &request.method,
            request.params.as_ref(),
        )),
        None => {
            handle_notification(&request.method);
            None
        }
    }
}

fn handle_request(id: &Value, method: &str, params: Option<&Value>) -> Value {
    match method {
        "initialize" => rpc::response(id, initialize(params)),
        "ping" => rpc::response(id, Value::object()),
        "tools/list" => rpc::response(id, tools::list()),
        "tools/call" => match tools::call(params) {
            Ok(result) => rpc::response(id, result),
            Err(error) => rpc::error_response(id, error.code, &error.message),
        },
        other => rpc::error_response(
            id,
            rpc::METHOD_NOT_FOUND,
            &format!("method not found: {other}"),
        ),
    }
}

fn initialize(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|params| params.get("protocolVersion"))
        .and_then(Value::as_str);
    let version = match requested {
        Some(version) if SUPPORTED_PROTOCOL_VERSIONS.contains(&version) => version,
        _ => LATEST_PROTOCOL_VERSION,
    };

    Value::obj(vec![
        ("protocolVersion", Value::string(version)),
        (
            "capabilities",
            Value::obj(vec![(
                "tools",
                Value::obj(vec![("listChanged", Value::boolean(true))]),
            )]),
        ),
        (
            "serverInfo",
            Value::obj(vec![
                ("name", Value::string("maintenance-mcp")),
                ("version", Value::string(env!("CARGO_PKG_VERSION"))),
            ]),
        ),
    ])
}

fn handle_notification(method: &str) {
    match method {
        // Accepted and ignored: no long-running work exists yet.
        "notifications/initialized" | "notifications/cancelled" => {}
        other => eprintln!("maintenance-mcp: ignoring notification: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_line_reads_normal_lines_and_eof() {
        let mut input = Cursor::new(b"first\nsecond\n".to_vec());
        let mut buffer = Vec::new();
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 10).unwrap(),
            LineRead::Line
        );
        assert_eq!(buffer, b"first\n");
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 10).unwrap(),
            LineRead::Line
        );
        assert_eq!(buffer, b"second\n");
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 10).unwrap(),
            LineRead::Eof
        );
    }

    #[test]
    fn bounded_line_overflow_drains_to_next_line() {
        let mut input = Cursor::new(b"0123456789ABCDEF\nok\n".to_vec());
        let mut buffer = Vec::new();
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 8).unwrap(),
            LineRead::TooLong
        );
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 8).unwrap(),
            LineRead::Line
        );
        assert_eq!(buffer, b"ok\n");
    }

    #[test]
    fn bounded_line_exact_max_is_accepted() {
        let mut input = Cursor::new(b"1234567\n".to_vec()); // exactly 8 bytes
        let mut buffer = Vec::new();
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 8).unwrap(),
            LineRead::Line
        );
        assert_eq!(buffer, b"1234567\n");
    }

    #[test]
    fn bounded_line_keeps_partial_line_at_eof() {
        let mut input = Cursor::new(b"tail".to_vec());
        let mut buffer = Vec::new();
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 8).unwrap(),
            LineRead::Line
        );
        assert_eq!(buffer, b"tail");
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 8).unwrap(),
            LineRead::Eof
        );
    }

    #[test]
    fn bounded_line_overflow_at_eof_terminates() {
        let mut input = Cursor::new(b"0123456789".to_vec());
        let mut buffer = Vec::new();
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 8).unwrap(),
            LineRead::TooLong
        );
        assert_eq!(
            read_bounded_line(&mut input, &mut buffer, 8).unwrap(),
            LineRead::Eof
        );
    }
}
