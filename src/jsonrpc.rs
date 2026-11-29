use serde_json::{json, Map, Value};

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
#[allow(dead_code)]
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
#[allow(dead_code)]
pub const INTERNAL_ERROR: i64 = -32603;

/// Implementation-defined JSON-RPC error code used for policy denials.
pub const POLICY_DENIED: i64 = -32000;
pub const APPROVAL_REQUIRED: i64 = -32002;
pub const RATE_LIMITED: i64 = -32003;
pub const RESPONSE_BLOCKED: i64 = -32004;
pub const RESPONSE_TOO_LARGE: i64 = -32005;

#[derive(Debug, Clone)]
pub struct ToolCall<'a> {
    pub name: &'a str,
    pub arguments: &'a Value,
}

/// Extract `params.name` and `params.arguments` from a `tools/call` request.
pub fn parse_tool_call(value: &Value) -> Option<ToolCall<'_>> {
    let params = value.get("params")?;
    let name = params.get("name")?.as_str()?;
    let arguments = params.get("arguments").unwrap_or(&Value::Null);
    Some(ToolCall { name, arguments })
}

pub fn is_tool_call(value: &Value) -> bool {
    value.get("method").and_then(Value::as_str) == Some("tools/call")
}

/// Build a standard JSON-RPC 2.0 error response.
pub fn error_response(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = Map::new();
    error.insert("code".to_string(), json!(code));
    error.insert("message".to_string(), json!(message));
    if let Some(data) = data {
        error.insert("data".to_string(), data);
    }

    let mut response = Map::new();
    response.insert("jsonrpc".to_string(), json!("2.0"));
    response.insert("id".to_string(), id);
    response.insert("error".to_string(), Value::Object(error));
    Value::Object(response)
}