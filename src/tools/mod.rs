//! Tool registry: name, schemas, annotations, handler.
//!
//! Bounds: `limit` default 10 max 50; `maxOutputChars` 20000 — arrays are
//! truncated with `"truncated": true`, never emitting partial JSON.
//! Handler failures are JSON-RPC errors: `-32602` invalid params, `-32603`
//! internal (e.g. missing sqlite3 CLI with a hint).

pub mod cleanup;
pub mod diag;
pub mod dups;
pub mod index_build;
pub mod index_query;
pub mod report;
pub mod scan_disk;

use crate::json::Value;

pub use crate::rpc::RpcError;

pub use crate::fsutil::MAX_OUTPUT_CHARS;

pub type Handler = fn(&Value) -> Result<Value, RpcError>;

/// MCP tool behavior hints.
pub struct Annotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub output_schema: Value,
    pub annotations: Annotations,
    pub handler: Handler,
}

/// The tool set.
pub fn registry() -> Vec<Tool> {
    let mut tools = vec![
        echo_tool(),
        scan_disk::tool(),
        index_build::tool(),
        index_query::tool(),
        duplicates_tool(),
        diagnostics_tool(),
        report::tool(), // `report_export`
    ];
    // Cleanup tools provide their own registry entries (handlers wired there).
    tools.extend(cleanup::registry_entries());
    tools
}

/// `find_duplicates`: convert the module's plain-tuple registry info into
/// [`Tool`]; schema/annotations are not duplicated here.
fn duplicates_tool() -> Tool {
    let (name, description, input_schema, output_schema, annotations) = dups::registry_entry();
    Tool {
        name,
        description,
        input_schema,
        output_schema,
        annotations: annotations_from_value(&annotations),
        handler: dups::handle,
    }
}

/// `collect_diagnostics`: convert the module's self-contained registry info
/// (own `Annotations` type) into [`Tool`]; schema not duplicated here.
fn diagnostics_tool() -> Tool {
    let (name, description, input_schema, output_schema, annotations) = diag::registry_entry();
    Tool {
        name,
        description,
        input_schema,
        output_schema,
        annotations: Annotations {
            read_only_hint: annotations.read_only_hint,
            destructive_hint: annotations.destructive_hint,
            idempotent_hint: annotations.idempotent_hint,
            open_world_hint: annotations.open_world_hint,
        },
        handler: diag::handle,
    }
}

/// Convert an MCP-annotations `Value` object (readOnlyHint/... keys) into
/// [`Annotations`]; missing keys default `false`.
fn annotations_from_value(value: &Value) -> Annotations {
    let flag = |key: &str| value.get(key).and_then(Value::as_bool).unwrap_or(false);
    Annotations {
        read_only_hint: flag("readOnlyHint"),
        destructive_hint: flag("destructiveHint"),
        idempotent_hint: flag("idempotentHint"),
        open_world_hint: flag("openWorldHint"),
    }
}

fn text_schema() -> Value {
    Value::obj(vec![
        ("type", Value::string("object")),
        (
            "properties",
            Value::obj(vec![(
                "text",
                Value::obj(vec![
                    ("type", Value::string("string")),
                    ("description", Value::string("Text to echo back")),
                ]),
            )]),
        ),
        ("required", Value::arr(vec![Value::string("text")])),
        ("additionalProperties", Value::boolean(false)),
    ])
}

fn echo_tool() -> Tool {
    Tool {
        name: "echo",
        description: "Echo the supplied text back. Demo tool proving the pipeline.",
        input_schema: text_schema(),
        output_schema: text_schema(),
        annotations: Annotations {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        },
        handler: echo,
    }
}

fn echo(input: &Value) -> Result<Value, RpcError> {
    let text = input.get("text").and_then(Value::as_str).ok_or_else(|| {
        RpcError::invalid_params("missing required string field 'text'".to_string())
    })?;
    Ok(Value::obj(vec![("text", Value::string(text))]))
}

fn annotations_value(annotations: &Annotations) -> Value {
    Value::obj(vec![
        ("readOnlyHint", Value::boolean(annotations.read_only_hint)),
        (
            "destructiveHint",
            Value::boolean(annotations.destructive_hint),
        ),
        (
            "idempotentHint",
            Value::boolean(annotations.idempotent_hint),
        ),
        ("openWorldHint", Value::boolean(annotations.open_world_hint)),
    ])
}

/// `tools/list` result: deterministic (name-sorted) order.
pub fn list() -> Value {
    let mut tools = registry();
    tools.sort_by(|a, b| a.name.cmp(b.name));
    let items = tools
        .iter()
        .map(|tool| {
            Value::obj(vec![
                ("name", Value::string(tool.name)),
                ("description", Value::string(tool.description)),
                ("inputSchema", tool.input_schema.clone()),
                ("outputSchema", tool.output_schema.clone()),
                ("annotations", annotations_value(&tool.annotations)),
            ])
        })
        .collect();
    Value::obj(vec![("tools", Value::arr(items))])
}

/// `tools/call` dispatch. Returns the JSON-RPC result payload; tool failures
/// surface as JSON-RPC `-32602` / `-32603`, never as partial output.
pub fn call(params: Option<&Value>) -> Result<Value, RpcError> {
    let params =
        params.ok_or_else(|| RpcError::invalid_params("tools/call requires params".to_string()))?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("missing tool name".to_string()))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(Value::object);
    let tools = registry();
    let tool = tools
        .iter()
        .find(|tool| tool.name == name)
        .ok_or_else(|| RpcError::invalid_params(format!("unknown tool: {name}")))?;

    let mut payload = (tool.handler)(&arguments)?;
    enforce_max_output(&mut payload);
    let text = crate::json::to_string(&payload);
    let mut result = vec![
        (
            "content",
            Value::arr(vec![Value::obj(vec![
                ("type", Value::string("text")),
                ("text", Value::string(&text)),
            ])]),
        ),
        ("isError", Value::boolean(false)),
    ];
    if matches!(&payload, Value::Object(_)) {
        result.push(("structuredContent", payload));
    }
    Ok(Value::obj(result))
}

// ---------------------------------------------------------------------------
// maxOutputChars: shrink arrays (setting `truncated:true`), then cap strings,
// then a valid marker; never emit partial JSON.
// ---------------------------------------------------------------------------

/// Per-string cap applied once array shrinking is exhausted.
const MAX_STRING_CHARS: usize = 4096;
/// Lower bound for the halving cap; below this the marker fallback wins.
const MIN_STRING_CHARS: usize = 64;

fn serialized_len(value: &Value) -> usize {
    crate::json::to_string(value).chars().count()
}

fn enforce_max_output(payload: &mut Value) {
    let mut guard = 0;
    while serialized_len(payload) > MAX_OUTPUT_CHARS && guard < 100 {
        guard += 1;
        let target = largest_array_len(payload);
        if target == 0 {
            break;
        }
        // Halve the largest array per pass (O(log n) passes, never O(n^2)).
        truncate_array_with_len(payload, target, target / 2);
        if let Value::Object(pairs) = payload {
            set_truncated(pairs);
        }
    }
    // Arrays are exhausted: cap string values, halving toward 64 while the
    // payload is still over budget.
    let mut cap = MAX_STRING_CHARS;
    let mut strings_shortened = false;
    while serialized_len(payload) > MAX_OUTPUT_CHARS {
        strings_shortened |= cap_strings(payload, cap);
        if cap <= MIN_STRING_CHARS || serialized_len(payload) <= MAX_OUTPUT_CHARS {
            break;
        }
        cap /= 2;
    }
    if strings_shortened && let Value::Object(pairs) = payload {
        set_truncated(pairs);
    }
    // Last resort: a small, valid JSON marker (never partial output).
    if serialized_len(payload) > MAX_OUTPUT_CHARS {
        *payload = Value::obj(vec![
            ("truncated", Value::boolean(true)),
            ("reason", Value::string("maxOutputChars")),
            ("maxOutputChars", Value::number(MAX_OUTPUT_CHARS as i64)),
        ]);
    }
}

/// Truncate every string VALUE (never object keys) to at most `cap` chars.
/// Returns whether anything was shortened.
fn cap_strings(value: &mut Value, cap: usize) -> bool {
    let mut shortened = false;
    match value {
        Value::String(s) => {
            if s.chars().count() > cap {
                *s = s.chars().take(cap).collect();
                shortened = true;
            }
        }
        Value::Array(items) => {
            for item in items {
                shortened |= cap_strings(item, cap);
            }
        }
        Value::Object(pairs) => {
            for (_, item) in pairs {
                shortened |= cap_strings(item, cap);
            }
        }
        _ => {}
    }
    shortened
}

fn set_truncated(pairs: &mut Vec<(String, Value)>) {
    if let Some(entry) = pairs.iter_mut().find(|(k, _)| k == "truncated") {
        entry.1 = Value::boolean(true);
    } else {
        pairs.push(("truncated".to_string(), Value::boolean(true)));
    }
}

/// Length of the largest non-empty array anywhere in `value`; 0 if none.
fn largest_array_len(value: &Value) -> usize {
    match value {
        Value::Array(items) => {
            let nested = items.iter().map(largest_array_len).max().unwrap_or(0);
            items.len().max(nested)
        }
        Value::Object(pairs) => pairs
            .iter()
            .map(|(_, v)| largest_array_len(v))
            .max()
            .unwrap_or(0),
        _ => 0,
    }
}

/// Truncate an array of length `target_len` down to `keep`; returns whether
/// anything was removed.
fn truncate_array_with_len(value: &mut Value, target_len: usize, keep: usize) -> bool {
    match value {
        Value::Array(items) => {
            if items.len() == target_len && items.len() > keep {
                items.truncate(keep);
                return true;
            }
            items
                .iter_mut()
                .any(|item| truncate_array_with_len(item, target_len, keep))
        }
        Value::Object(pairs) => pairs
            .iter_mut()
            .any(|(_, v)| truncate_array_with_len(v, target_len, keep)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptions_fit_bm25_budget_and_trash_limit_cap() {
        for tool in registry() {
            let len = tool.description.chars().count();
            assert!(len <= 300, "{} description {len} > 300", tool.name);
        }
        let trash = registry()
            .into_iter()
            .find(|tool| tool.name == "trash_list")
            .expect("trash_list registered");
        let max = trash
            .input_schema
            .get("properties")
            .and_then(|properties| properties.get("limit"))
            .and_then(|limit| limit.get("maximum"))
            .and_then(Value::as_i64);
        assert_eq!(max, Some(20));
    }

    #[test]
    fn max_output_chars_truncates_arrays_not_json() {
        let mut items = Vec::new();
        for i in 0..5000 {
            items.push(Value::string(&format!("path-{i}-xxxxxxxxxxxxxxxxxxxxxxxx")));
        }
        let mut payload = Value::obj(vec![
            ("truncated", Value::boolean(false)),
            ("entries", Value::arr(items)),
        ]);
        enforce_max_output(&mut payload);
        let text = crate::json::to_string(&payload);
        assert!(
            text.chars().count() <= MAX_OUTPUT_CHARS,
            "len {}",
            text.chars().count()
        );
        assert!(
            crate::json::parse(text.as_bytes()).is_ok(),
            "never partial JSON"
        );
        assert_eq!(
            payload.get("truncated").and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn max_output_chars_caps_strings_and_falls_back() {
        // Object shortened only via a string value -> truncation flagged.
        let mut payload = Value::obj(vec![("text", Value::String("q".repeat(50_000)))]);
        enforce_max_output(&mut payload);
        assert_eq!(
            payload.get("truncated").and_then(Value::as_bool),
            Some(true),
            "string-only truncation must be flagged"
        );
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());

        // One 50k string -> capped at 4096, valid JSON.
        let mut payload = Value::String("x".repeat(50_000));
        enforce_max_output(&mut payload);
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());

        // 500-key object whose values alone stay over budget -> marker.
        let pairs: Vec<(String, Value)> = (0..500)
            .map(|i| (format!("key{i:03}"), Value::String("y".repeat(200))))
            .collect();
        let mut payload = Value::Object(pairs);
        enforce_max_output(&mut payload);
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());
        assert_eq!(
            payload.get("reason").and_then(Value::as_str),
            Some("maxOutputChars")
        );
        assert_eq!(
            payload.get("maxOutputChars").and_then(Value::as_i64),
            Some(MAX_OUTPUT_CHARS as i64)
        );

        // Lone 30k string -> <= 20000 and parses.
        let mut payload = Value::String("z".repeat(30_000));
        enforce_max_output(&mut payload);
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());
    }
}
