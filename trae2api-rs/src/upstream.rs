use serde_json::{Value, json};
use std::time::Duration;

use crate::config::{Account, PATH_CHAT, realm_cfg};

/// 该账号在指定 realm 下的鉴权头。国际版 raw_chat 用 Bearer + 当前版本头。
pub fn auth_headers(account: &Account, realm: &str) -> Vec<(String, String)> {
    let cfg = realm_cfg(realm);
    let token = account.token.clone();
    let mut h = vec![
        ("X-App-Id".into(), crate::config::APP_ID.into()),
        ("x-plugin-channel".into(), crate::config::PLUGIN_CHANNEL.into()),
        ("x-ide-version-code".into(), cfg.version_code.clone()),
        ("x-ide-token".into(), token.clone()),
        ("Authorization".into(), format!("Cloud-IDE-JWT {token}")),
        ("Content-Type".into(), "application/json".into()),
        ("Accept".into(), "application/json".into()),
        ("User-Agent".into(), cfg.ua.clone()),
    ];
    // 关键（2026-12-18 实测）：签到 claim 不带设备头会被上游拒 code:9004
    // "The submitted order parameters are incorrect"，带上后 code:0 success。
    // 真实客户端所有数据面请求都带稳定设备指纹，TRAE 靠它识别正常客户端；
    // 网关缺这套头会被风控（限流/签到被拒）。对齐 Python trae_fingerprint.trae_device_headers。
    // 若个别接口（如 pay/ent_usage）对这些头敏感，可用 TRAE_DEVICE_HEADERS=0 关闭。
    if std::env::var("TRAE_DEVICE_HEADERS").ok().as_deref() != Some("0") {
        h.extend(device_headers(account));
    }
    h
}

/// 稳定设备指纹头（对齐 Python trae_fingerprint.trae_device_headers）。
/// 同一账号长期同一台"虚拟物理机"，账号存了 OAuth 绑定的 device_id/machine_id 优先用，
/// 否则从 uid 稳定派生。
pub fn device_headers(account: &Account) -> Vec<(String, String)> {
    use sha2::{Digest, Sha256};
    let uid = account.uid.trim();
    let fallback_dev = if !uid.is_empty() && uid.chars().all(|c| c.is_ascii_digit()) {
        uid.to_string()
    } else {
        let d = &Sha256::digest(format!("trae-device:{uid}").as_bytes())[..8];
        let n = u64::from_be_bytes(d.try_into().unwrap_or([0; 8]));
        format!("{}", 1_000_000_000_000_000_000u64 + n % 9_000_000_000_000_000_000u64)
    };
    let fallback_mid = hex(&Sha256::digest(format!("trae-machine:{uid}").as_bytes()));
    let dev = if account.device_id.is_empty() { fallback_dev } else { account.device_id.clone() };
    let mid = if account.machine_id.is_empty() { fallback_mid } else { account.machine_id.clone() };
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    vec![
        ("X-Device-Id".into(), dev),
        ("X-Machine-Id".into(), mid),
        ("X-Device-Cpu".into(), "Intel".into()),
        ("X-Device-Type".into(), "windows".into()),
        ("X-Device-Brand".into(), "83DG".into()),
        ("X-OS-Version".into(), "Windows 11 Pro".into()),
        ("X-Request-Id".into(), req_id),
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 把 OpenAI messages 归一化成 Trae 的 parts 结构。
pub fn normalize_messages(messages: &Value) -> Result<Value, String> {
    let arr = messages
        .as_array()
        .ok_or_else(|| "messages 必须是数组".to_string())?;
    if arr.is_empty() {
        return Err("messages 不能为空".into());
    }
    let mut out = Vec::new();
    for raw in arr {
        if let Some(s) = raw.as_str() {
            out.push(json!({"role": "user", "content": [{"type": "text", "text": s}]}));
            continue;
        }
        let obj = raw.as_object().ok_or_else(|| "messages 元素不是对象".to_string())?;
        let role = obj
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("user")
            .to_lowercase();
        let role = match role.as_str() {
            "system" | "user" | "assistant" => role,
            _ => "user".into(),
        };
        let content = match obj.get("content") {
            Some(Value::String(s)) => vec![json!({"type": "text", "text": s})],
            Some(Value::Array(a)) => a.clone(),
            _ => vec![],
        };
        out.push(json!({"role": role, "content": content}));
    }
    Ok(Value::Array(out))
}

/// 构造 llm_raw_chat 请求体。
pub fn build_body(model: &str, messages: &Value, opts: &Value, stream: bool) -> Result<Value, String> {
    if model.trim().is_empty() {
        return Err("model 不能为空".into());
    }
    let mut body = json!({
        "model_name": model,
        "messages": normalize_messages(messages)?,
        "stream": stream,
    });
    if let Some(obj) = opts.as_object() {
        for key in ["temperature", "top_p", "max_tokens", "stop", "presence_penalty", "frequency_penalty"] {
            if let Some(v) = obj.get(key) {
                if !v.is_null() {
                    body[key] = v.clone();
                }
            }
        }
    }
    Ok(body)
}

/// 一条上游 SSE 事件。
#[derive(Debug, Clone)]
pub struct UpstreamEvent {
    pub event: String,
    pub data: Value,
}

/// 增量 SSE 行解析器：输入字节块，输出完整事件。
pub struct SseParser {
    buf: String,
    event: String,
    data_lines: Vec<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self { buf: String::new(), event: String::new(), data_lines: vec![] }
    }

    /// 喂入一段字节，返回本次解析出的所有完整事件。
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<UpstreamEvent> {
        self.buf.push_str(&String::from_utf8_lossy(chunk));
        let mut events = Vec::new();
        loop {
            let Some(pos) = self.buf.find('\n') else { break };
            let line: String = self.buf.drain(..=pos).collect();
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                if !self.data_lines.is_empty() {
                    let joined = self.data_lines.join("\n");
                    if let Ok(data) = serde_json::from_str::<Value>(&joined) {
                        events.push(UpstreamEvent {
                            event: if self.event.is_empty() { "message".into() } else { self.event.clone() },
                            data,
                        });
                    }
                }
                self.event.clear();
                self.data_lines.clear();
            } else if let Some(rest) = line.strip_prefix(':') {
                let _ = rest;
            } else if let Some(rest) = line.strip_prefix("event:") {
                self.event = rest.trim().into();
            } else if let Some(rest) = line.strip_prefix("data:") {
                self.data_lines.push(rest.trim_start().into());
            }
        }
        events
    }

    pub fn flush(&mut self) -> Vec<UpstreamEvent> {
        if self.data_lines.is_empty() {
            return vec![];
        }
        let joined = self.data_lines.join("\n");
        self.data_lines.clear();
        let event = if self.event.is_empty() { "message".into() } else { self.event.clone() };
        self.event.clear();
        serde_json::from_str(&joined)
            .map(|data| vec![UpstreamEvent { event, data }])
            .unwrap_or_default()
    }
}

/// 发起上游流式请求，返回响应体字节流。
pub async fn open_chat_stream(
    client: &reqwest::Client,
    account: &Account,
    realm: &str,
    body: &Value,
    proxy: Option<&str>,
) -> Result<reqwest::Response, String> {
    let cfg = realm_cfg(realm);
    let mut hosts = vec![cfg.core.clone()];
    hosts.extend(cfg.core_fallbacks);
    let mut headers = reqwest::header::HeaderMap::new();
    for (k, v) in auth_headers(account, realm) {
        let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| format!("header name {k}: {e}"))?;
        let val = reqwest::header::HeaderValue::from_str(&v)
            .map_err(|e| format!("header value {k}: {e}"))?;
        headers.insert(name, val);
    }
    // intl chat 专用覆写（对齐 Python open_chat）：Bearer + 当前客户端版本，
    // 否则上游 4015。注意这些只用于 chat，pay/ent_usage 仍用 auth_headers 基础头。
    if realm == "intl" {
        let token = &account.token;
        let pairs = [
            ("Authorization", format!("Bearer {token}")),
            ("x-ide-token", token.clone()),
            ("x-ide-version-code", crate::config::INTL_VERSION_CODE.to_string()),
            ("x-ide-version", "3.6.2".into()),
            ("x-app-version", "3.6.2".into()),
            ("x-app-version-code", crate::config::INTL_VERSION_CODE.to_string()),
            ("User-Agent", "TraeClient/TTNet".into()),
            ("store-country-code", "us".into()),
        ];
        for (k, v) in pairs {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                reqwest::header::HeaderValue::from_str(&v),
            ) {
                headers.insert(name, val);
            }
        }
    }
    headers.insert("Accept", "text/event-stream".parse().unwrap());

    // 账号级代理：创建一个带代理的 client（请求级 proxy 在 reqwest 中不可用）
    let proxied_client;
    let client = if let Some(p) = proxy.filter(|p| !p.is_empty() && *p != "direct") {
        if let Ok(px) = reqwest::Proxy::all(p) {
            proxied_client = reqwest::Client::builder().proxy(px).build();
            match &proxied_client {
                Ok(c) => c,
                Err(_) => client,
            }
        } else {
            client
        }
    } else {
        client
    };

    let mut last_err = String::new();
    for host in hosts {
        let url = format!("{}{}", host.trim_end_matches('/'), PATH_CHAT);
        let builder = client
            .post(&url)
            .headers(headers.clone())
            .json(body)
            .timeout(Duration::from_secs(600));
        match builder.send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    return Ok(resp);
                }
                let code = status.as_u16();
                let text = resp.text().await.unwrap_or_default();
                return Err(format!("upstream HTTP {code}: {}", truncate(&text, 300)));
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("upstream network error: {last_err}"))
}

/// 上游 FunctionDefinition.tools[].function.parameters 是 string；直接把 OpenAI 的
/// object 发过去会 4001: json: cannot unmarshal object into Go struct field
/// FunctionDefinition.tools.function.parameters of type string。与 Python _solo_tools 对齐。
fn solo_tools(tools: &Value) -> Value {
    let arr = match tools.as_array() {
        Some(a) => a.clone(),
        None => return tools.clone(),
    };
    let out: Vec<Value> = arr
        .into_iter()
        .filter_map(|tool| {
            let obj = tool.as_object()?.clone();
            match obj.get("function").and_then(|f| f.as_object()).cloned() {
                None => Some(Value::Object(obj)),
                Some(mut f) => {
                    let params = f.get("parameters").cloned().unwrap_or(Value::Null);
                    if params.is_object() || params.is_array() {
                        if let Ok(s) = serde_json::to_string(&params) {
                            f.insert("parameters".to_string(), Value::String(s));
                        }
                    }
                    let mut out = obj;
                    out.insert("function".to_string(), Value::Object(f));
                    Some(Value::Object(out))
                }
            }
        })
        .collect();
    Value::Array(out)
}

/// CN 模型的 SOLO（agent）通道请求体：与 Python _solo_body 对齐。
/// OpenAI messages -> SOLO messages；function 按模型选择。
///
/// 两个上游约束（见 Python `_solo_messages`）：
///   · assistant 消息即使 content=null，只要带 tool_calls 也必须保留；
///   · 历史 assistant.tool_calls 必须是上游的 `function_call` 形态（不是 OpenAI 的
///     `function`），tool 消息必须带 tool_call_id + name（从历史映射）。
pub fn build_solo_body(model: &str, messages: &Value, opts: &Value) -> Result<Value, String> {
    let arr = messages.as_array().ok_or_else(|| "messages 必须是数组".to_string())?;
    if arr.is_empty() { return Err("messages 不能为空".into()); }
    // 先建 id -> name 映射（OpenAI 的 tool 消息只有 tool_call_id）
    let mut id_to_name: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for raw in arr {
        if let Some(obj) = raw.as_object() {
            if obj.get("role").and_then(|v| v.as_str()) != Some("assistant") { continue; }
            if let Some(tcs) = obj.get("tool_calls").and_then(|v| v.as_array()) {
                for tc in tcs {
                    let id = tc.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let name = tc.get("function").and_then(|f| f.get("name")).and_then(|v| v.as_str()).unwrap_or("");
                    if !id.is_empty() && !name.is_empty() {
                        id_to_name.insert(id.to_string(), name.to_string());
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for raw in arr {
        if let Some(s) = raw.as_str() {
            out.push(json!({"role":"user","content":[{"type":"text","text":s}]}));
            continue;
        }
        let obj = match raw.as_object() { Some(o) => o, None => continue };
        let role = obj.get("role").and_then(|v| v.as_str()).unwrap_or("user");
        let role = match role { "developer" => "system", r => r };
        let blocks: Vec<Value> = match obj.get("content") {
            Some(Value::String(s)) => vec![json!({"type":"text","text":s})],
            Some(Value::Array(a)) => a.iter().filter_map(|part| {
                let p = part.as_object()?;
                if p.get("type").and_then(|v| v.as_str()) == Some("text") {
                    Some(json!({"type":"text","text": p.get("text").and_then(|v| v.as_str()).unwrap_or("")}))
                } else {
                    Some(Value::Object(p.clone()))
                }
            }).collect(),
            _ => Vec::new(),
        };
        let mut item = json!({"role": role, "content": blocks});
        if role == "assistant" {
            // OpenAI tool_calls -> 上游 function_call 形态
            if let Some(tcs) = obj.get("tool_calls").and_then(|v| v.as_array()) {
                let mut calls = Vec::new();
                for (index, tc) in tcs.iter().enumerate() {
                    let name = tc.get("function").and_then(|f| f.get("name")).and_then(|v| v.as_str()).unwrap_or("").trim();
                    if name.is_empty() { continue; }
                    let arguments = match tc.get("function").and_then(|f| f.get("arguments")) {
                        Some(Value::String(s)) => s.clone(),
                        Some(other) => serde_json::to_string(other).unwrap_or_else(|_| "{}".to_string()),
                        None => String::new(),
                    };
                    calls.push(json!({
                        "index": index,
                        "id": tc.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                        "type": "function",
                        "function_call": {
                            "name": name,
                            "arguments": arguments,
                            "partial_arguments": Value::Null,
                            "namespace": Value::Null,
                        }
                    }));
                }
                if !calls.is_empty() { item["tool_calls"] = json!(calls); }
            }
        } else if role == "tool" {
            let call_id = obj.get("tool_call_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let name = id_to_name.get(&call_id).cloned().unwrap_or_else(|| {
                obj.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string()
            });
            if !call_id.is_empty() {
                item["tool_call_id"] = json!(call_id);
                item["name"] = json!(name);
            }
        }
        // content 为空且没有 tool_calls 的消息丢弃（上游不接受空消息）
        let has_tools = item.get("tool_calls").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
        let has_content = item.get("content").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
        if !has_content && !has_tools { continue; }
        out.push(item);
    }
    if out.is_empty() {
        return Err("messages 不能为空".into());
    }
    let function = if model == "Doubao-Seed-Code" || model == "qwen3.8-flash" {
        "solo_agent_remote"
    } else {
        "solo_work_lite"
    };
    let max_tokens = opts.get("max_tokens").and_then(|v| v.as_u64()).unwrap_or(1_000_000);
    let mut body = json!({
        "messages": out,
        "function": function,
        "stream": true,
        "config_name": model,
        "model": model,
        "max_tokens": max_tokens,
    });
    if let Some(tools) = opts.get("tools") {
        if !tools.is_null() && tools.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            body["tools"] = solo_tools(tools);
        }
    }
    Ok(body)
}

/// CN 模型 SOLO 通道：Python _open_solo_chat 的等价实现。
pub async fn open_solo_chat(
    client: &reqwest::Client,
    account: &Account,
    body: &Value,
) -> Result<reqwest::Response, String> {
    use sha2::{Digest, Sha256};
    let token = account.token.trim();
    if token.is_empty() { return Err("账号缺少 access token".into()); }
    let uid = account.uid.trim();
    let fallback_dev = if uid.chars().all(|c| c.is_ascii_digit()) && !uid.is_empty() {
        uid.to_string()
    } else {
        let d = &Sha256::digest(format!("trae-device:{uid}").as_bytes())[..8];
        let n = u64::from_be_bytes(d.try_into().unwrap_or([0; 8]));
        format!("{}", 1_000_000_000_000_000_000u64 + n % 9_000_000_000_000_000_000u64)
    };
    let fallback_mid = hex(&Sha256::digest(format!("trae-machine:{uid}").as_bytes()));
    let dev = if account.device_id.is_empty() { fallback_dev } else { account.device_id.clone() };
    let mid = if account.machine_id.is_empty() { fallback_mid } else { account.machine_id.clone() };
    let auth = format!("Cloud-IDE-JWT {token}");
    let headers = [
        ("Accept", "text/event-stream".to_string()),
        ("Content-Type", "application/json".to_string()),
        ("User-Agent", "Trae/0.1.61 antigravity-cockpit-tools".to_string()),
        ("Authorization", auth),
        ("X-Cloudide-Token", token.to_string()),
        ("X-Ide-Token", token.to_string()),
        ("X-Uid", uid.to_string()),
        ("X-Machine-Id", mid),
        ("X-Device-Id", dev),
        ("X-App-Id", crate::config::APP_ID.to_string()),
        ("X-App-Version", "default".to_string()),
        ("X-Ide-Version", "0.1.61".to_string()),
        ("X-Ide-Version-Code", "20260820".to_string()),
        ("X-App-Version-Code", "20260820".to_string()),
        ("X-Ide-Version-Type", "stable".to_string()),
        ("X-Device-Type", "windows".to_string()),
        ("X-OS-Version", "Windows 11 Pro".to_string()),
        ("X-Device-Brand", "83DG".to_string()),
        ("Request-Traffic-Type", "prod".to_string()),
    ];
    let mut hm = reqwest::header::HeaderMap::new();
    for (k, v) in &headers {
        hm.insert(
            reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|e| e.to_string())?,
            reqwest::header::HeaderValue::from_str(v).map_err(|e| e.to_string())?,
        );
    }
    let url = format!("https://trae-api-cn.mchost.guru{}", crate::config::PATH_SOLO);
    let resp = client.post(&url).headers(hm).json(body).timeout(Duration::from_secs(600))
        .send().await.map_err(|e| format!("SOLO 网络错误: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("SOLO HTTP {status}: {}", truncate(&text, 300)));
    }
    Ok(resp)
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { return s.into(); }
    s.chars().take(n).collect()
}
