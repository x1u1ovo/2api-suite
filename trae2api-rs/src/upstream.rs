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
    if realm == "intl" {
        set_header(&mut h, "Authorization", &format!("Bearer {token}"));
        set_header(&mut h, "x-ide-token", &token);
        set_header(&mut h, "x-ide-version-code", crate::config::INTL_VERSION_CODE);
        set_header(&mut h, "x-ide-version", "3.6.2");
        set_header(&mut h, "x-app-version", "3.6.2");
        set_header(&mut h, "x-app-version-code", crate::config::INTL_VERSION_CODE);
        set_header(&mut h, "User-Agent", "TraeClient/TTNet");
        set_header(&mut h, "store-country-code", "us");
    }
    if !account.device_id.is_empty() {
        set_header(&mut h, "X-Device-Id", &account.device_id);
    }
    if !account.machine_id.is_empty() {
        set_header(&mut h, "X-Machine-Id", &account.machine_id);
    }
    h
}

fn set_header(headers: &mut Vec<(String, String)>, key: &str, value: &str) {
    for (k, v) in headers.iter_mut() {
        if k.eq_ignore_ascii_case(key) {
            *v = value.into();
            return;
        }
    }
    headers.push((key.into(), value.into()));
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
    headers.insert("Accept", "text/event-stream".parse().unwrap());
    headers.insert("Cache-Control", "no-cache".parse().unwrap());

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

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { return s.into(); }
    s.chars().take(n).collect()
}
