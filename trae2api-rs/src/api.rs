use axum::{
    Json, Router,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response, Sse},
    routing::{get, post},
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio_stream::wrappers::ReceiverStream;

use crate::catalog::ModelInfo;
use crate::config::State as AppConfig;
use crate::oauth::OAuthManager;
use crate::upstream::{SseParser, build_body, build_solo_body, open_chat_stream, open_solo_chat};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub models: Arc<Vec<ModelInfo>>,
    pub client: reqwest::Client,
    pub oauth: Arc<OAuthManager>,
    pub callback_port: u16,
}

pub fn router(config: Arc<AppConfig>, models: Arc<Vec<ModelInfo>>, oauth: Arc<OAuthManager>) -> Router {
    // OAuth 回调监听端口（独立 listener，处理浏览器跳回）
    let callback_port = std::env::var("OAUTH_CALLBACK_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(33727);
    let callback_oauth = oauth.clone();
    let callback_cfg = config.clone();
    let callback_client = reqwest::Client::new();
    tokio::spawn(async move {
        start_callback_server(callback_port, callback_oauth, callback_cfg, callback_client).await;
    });

    let state = AppState {
        config,
        models,
        client: reqwest::Client::new(),
        oauth,
        callback_port,
    };
    Router::new()
        .route("/", get(panel))
        .route("/panel", get(panel))
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .route("/v1/models", get(models_handler))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/messages", post(chat_completions))
        .route("/admin/api/overview", get(overview))
        .route("/admin/api/models", get(admin_models))
        .route("/admin/api/history", get(history))
        .route("/admin/api/accounts/{action}", post(account_action))
        .route("/admin/api/credentials/scan", get(scan_credentials))
        .route("/admin/api/credentials/import", post(import_credentials))
        .route("/admin/api/oauth/start", post(oauth_start))
        .route("/admin/api/oauth/poll", post(oauth_poll))
        .route("/admin/api/oauth/mode", get(oauth_mode))
        .route("/admin/api/oauth/callback-url", post(oauth_callback_url))
        .route("/admin/api/oauth/launch-incognito", post(oauth_launch_incognito))
        .route("/admin/api/settings/password", post(set_password))
        .with_state(state)
}

fn auth_ok(headers: &HeaderMap, state: &AppState) -> bool {
    let cfg = match state.config.config.lock() {
        Ok(c) => c,
        Err(_) => return false,
    };
    // 空 key 不再放行：State::load 保证 key 非空；若运行时被清空则拒绝访问，
    // 避免管理端点（删账号/改密码/导入凭证）无鉴权裸奔。
    if cfg.api_key.is_empty() {
        return false;
    }
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .strip_prefix("Bearer ")
        .unwrap_or("");
    provided == cfg.api_key || cfg.api_keys.iter().any(|k| k == provided)
}

/// 上游 1001 "not able to authenticate"（token 过期/被轮换/设备不匹配）。
fn is_auth_error(msg: &str) -> bool {
    let m = msg.to_string();
    m.contains("not able to authenticate")
        || m.contains("HTTP 401")
        || m.contains("HTTP 403")
        || m.contains("\"code\":1001")
        || m.contains("code\": 1001")
        || m.contains("鉴权失败")
}

/// 是否被 TRAE 服务端限流（429 / exceeded the rate limit）。
fn is_rate_limit_error(msg: &str) -> bool {
    let m = msg.to_lowercase();
    m.contains("rate limit")
        || m.contains("exceeded the rate")
        || m.contains("too many requests")
        || m.contains("http 429")
}

fn err_json(status: StatusCode, message: &str, code: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": message, "type": "invalid_request_error", "code": code}})),
    )
        .into_response()
}

async fn healthz() -> impl IntoResponse {
    "ok"
}

/// 内嵌面板：注入服务端 api_key，打开即登录。
async fn panel(State(st): State<AppState>) -> Response {
    let raw = include_str!("../assets/panel.html");
    let key = st
        .config
        .config
        .lock()
        .map(|c| c.api_key.clone())
        .unwrap_or_default();
    let quoted = serde_json::to_string(&key).unwrap_or_else(|_| "\"\"".into());
    let html = raw.replace("__AUTO_KEY__", &quoted);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

#[derive(serde::Deserialize)]
struct ModelsQuery {
    realm: Option<String>,
}

async fn models_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ModelsQuery>,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let list: Vec<Value> = st
        .models
        .iter()
        .filter(|m| {
            q.realm
                .as_deref()
                .map(|r| r == "auto" || r == m.realm)
                .unwrap_or(true)
        })
        .map(|m| {
            let mut obj = json!({
                "id": m.id,
                "object": "model",
                "created": 1753600000u64,
                "owned_by": m.realm,
                "realm": m.realm,
                "context_window": m.context_window,
            });
            if m.multimodal {
                obj["multimodal"] = json!(true);
            }
            obj
        })
        .collect();
    Json(json!({"object": "list", "data": list})).into_response()
}

async fn chat_completions(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, &format!("invalid json: {e}"), "400"),
    };
    let model = payload.get("model").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if model.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "model 不能为空", "400");
    }
    // 解析 realm：显式 ?realm= / X-Realm 优先，否则按模型归属
    let realm = headers
        .get("x-realm")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| {
            crate::catalog::realm_of(&st.models, &model).map(|s| s.to_string())
        })
        .unwrap_or_else(|| "cn".into());
    let canonical = crate::catalog::canonical_id(&st.models, &model);

    let messages = payload.get("messages").cloned().unwrap_or(json!([]));
    let want_stream = payload
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // CN 模型必须走 SOLO（agent）通道：llm_raw_chat 对 CN 模型返回 4023 model unknown。
    // CN 模型统一走 SOLO 通道。
    let use_solo = realm == "cn";
    let upstream_body = if use_solo {
        match build_solo_body(&canonical, &messages, &payload) {
            Ok(b) => b,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, &e, "400"),
        }
    } else {
        match build_body(&canonical, &messages, &payload, true) {
            Ok(b) => b,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, &e, "400"),
        }
    };

    let started = std::time::Instant::now();
    // 账号选择 + 首帧鉴权探测：
    //   - 上游 1001（token 失效/被轮换）→ ExchangeToken 轮换一次并重开上游；
    //   - 轮换失败（refreshToken 也死了）→ 把账号置冷却，换下一个账号重试；
    //   - 其余情况把已读到的首块字节原样喂给转发任务（prefix），不丢数据。
    let mut account: crate::config::Account;
    let mut body_stream;
    let mut prefix: axum::body::Bytes = axum::body::Bytes::new();
    let mut tried: Vec<String> = Vec::new();
    let affinity_key = crate::config::derive_affinity_key(&messages);
    loop {
        // 换号重试（tried 非空）时解绑亲和，避免一直粘在失败的账号上。
        if !tried.is_empty() {
            if let Some(ref k) = affinity_key { st.config.affinity.unbind(k); }
        }
        account = match st.config.pick_for_session(Some(&realm), &messages, &tried) {
            Some(a) => a,
            None => {
                return err_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &format!("无可用账号（realm={realm}），请先在面板添加并导入凭证"),
                    "no_account",
                )
            }
        };
        eprintln!("[affinity] key={:?} -> uid={} realm={}",
            affinity_key.as_deref().unwrap_or("none"), account.uid, realm);
        let resp = if use_solo {
            match open_solo_chat(&st.client, &account, &upstream_body).await {
                Ok(r) => r,
                Err(e) => {
                    st.config.record_call(&account.uid, 0, 0, false);
                    return err_json(StatusCode::BAD_GATEWAY, &e, "upstream_error");
                }
            }
        } else {
            match open_chat_stream(&st.client, &account, &realm, &upstream_body, None).await {
                Ok(r) => r,
                Err(e) => {
                    st.config.record_call(&account.uid, 0, 0, false);
                    return err_json(StatusCode::BAD_GATEWAY, &e, "upstream_error");
                }
            }
        };
        body_stream = resp.bytes_stream();
        let mut retry_other = false;
        {
            use futures_util::StreamExt as _;
            match tokio::time::timeout(std::time::Duration::from_secs(20), body_stream.next()).await {
                Ok(Some(Ok(first))) => {
                    let mut peek = SseParser::new();
                    let evs = peek.feed(&first);
                    let auth_fail = evs.iter().any(|ev| {
                        ev.event == "error"
                            && is_auth_error(ev.data.get("message").and_then(|v| v.as_str()).unwrap_or(""))
                    });
                    let rate_limited = evs.iter().any(|ev| {
                        ev.event == "error"
                            && is_rate_limit_error(ev.data.get("message").and_then(|v| v.as_str()).unwrap_or(""))
                    });
                    if rate_limited {
                        // 首包即限流：临时冷却该号 10 分钟并换下一个账号重试。
                        eprintln!("[chat] 账号 {} 被限流，临时冷却 10 分钟并换号", account.uid);
                        st.config.set_cooldown_temp(&account.uid, 600);
                        let _ = st.config.save();
                        st.config.record_call(&account.uid, 0, 0, false);
                        tried.push(account.uid.clone());
                        retry_other = true;
                    } else if auth_fail {
                        match crate::features::refresh_access_token(&st.client, &account).await {
                            Ok((new_token, new_refresh, new_key)) => {
                                if let Ok(mut cfg) = st.config.config.lock() {
                                    if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == account.uid) {
                                        a.token = new_token;
                                        if !new_refresh.is_empty() {
                                            a.refresh_token = new_refresh;
                                        }
                                        if !new_key.is_empty() {
                                            a.private_key_pem = new_key;
                                        }
                                        a.cooling = false;
                                        a.cooldown_until = 0;
                                    }
                                }
                                let _ = st.config.save();
                                st.config.sync_legacy_for(&account.uid);
                                let refreshed = {
                                    let cfg = st.config.config.lock().unwrap_or_else(|e| e.into_inner());
                                    cfg.accounts.iter().find(|a| a.uid == account.uid).cloned()
                                };
                                if let Some(refreshed) = refreshed {
                                    eprintln!("[chat] 账号 {} token 已轮换，重开上游", account.uid);
                                    let reopened = if use_solo {
                                        open_solo_chat(&st.client, &refreshed, &upstream_body).await
                                    } else {
                                        open_chat_stream(&st.client, &refreshed, &realm, &upstream_body, None).await
                                    };
                                    match reopened {
                                        Ok(r) => body_stream = r.bytes_stream(),
                                        Err(e) => {
                                            st.config.record_call(&account.uid, 0, 0, false);
                                            return err_json(StatusCode::BAD_GATEWAY, &e, "upstream_error");
                                        }
                                    }
                                } else {
                                    prefix = first;
                                }
                            }
                            Err(e) => {
                                eprintln!("[chat] 账号 {} 鉴权失败且 token 轮换失败: {e}", account.uid);
                                // refreshToken 也失效了：冷却该号，换下一个账号重试。
                                st.config.set_cooling(&account.uid, true);
                                let _ = st.config.save();
                                tried.push(account.uid.clone());
                                retry_other = true;
                            }
                        }
                    } else {
                        prefix = first;
                    }
                }
                Ok(_) => {}                       // 上游在超时内没发首帧：按原样继续
                Err(_) => {}                      // 20s 没等到首帧：按原样继续（慢模型）
            }
        }
        if retry_other {
            continue;
        }
        break;
    }
    let mut parser = SseParser::new();
    let mut ttft: u64 = 0;
    let mut prompt_tokens = 0u64;
    let mut completion_tokens = 0u64;
    let mut finish_reason = "stop".to_string();
    let mut had_error: Option<String> = None;
    let chat_id = uuid::Uuid::new_v4().simple().to_string();

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(64);
    let st2 = st.clone();
    let account2 = account.clone();
    let model_out = canonical.clone();
    let realm2 = realm.clone();
    // 允许的工具名（用于文本协议标记解析时校验调用名）
    let allowed_tool_names: Option<Vec<String>> = payload
        .get("tools")
        .and_then(|t| t.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|t| {
                    let fnobj = t.get("function").and_then(|f| f.as_object()).or_else(|| t.as_object())?;
                    fnobj.get("name").and_then(|n| n.as_str()).map(|s| s.to_string())
                })
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty());

    tokio::spawn(async move {
        let mut first = true;
        let mut sent_finish = false;
        // 上游 tool_calls 是增量帧：首帧给 id/name，后续帧只给 arguments 片段。
        // 按 index 聚合槽位，done 时一次性释放完整调用（与 Python _solo_deltas 一致）。
        let mut tool_slots: std::collections::BTreeMap<u64, (String, String, String)> =
            std::collections::BTreeMap::new();
        // 兜底：模型偶尔按 Trae 文本协议输出 <|FunctionCallBegin|>…<|FunctionCallEnd|>。
        let mut marker = crate::toolmarkers::ToolMarkerStream::new(allowed_tool_names);
        let mut marker_calls: Vec<Value> = vec![];
        let mut has_text = false;
        // 首帧被鉴权探测读走过，这里先回灌，不能丢。
        let mut pending: Option<axum::body::Bytes> =
            if prefix.is_empty() { None } else { Some(prefix) };
        'stream: loop {
            let chunk = match pending.take() {
                Some(c) => Ok(c),
                None => match body_stream.next().await {
                    Some(c) => c,
                    None => break,
                },
            };
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(Ok(axum::body::Bytes::from(format!(
                        "data: {}\n\n",
                        json!({"error": {"message": e.to_string(), "type": "upstream_error"}})
                    )))).await;
                    break;
                }
            };
            for ev in parser.feed(&chunk) {
                if std::env::var("TRAE_DEBUG_EVENTS").is_ok() {
                    eprintln!("[dbg] event={} data={}", ev.event, serde_json::to_string(&ev.data).unwrap_or_default().chars().take(400).collect::<String>());
                }
                let (content, reasoning, tool_calls, done, reason, usage, err) = translate_event(&ev);
                if first && (!content.is_empty() || !reasoning.is_empty()) {
                    ttft = started.elapsed().as_millis() as u64;
                    first = false;
                }
                if let Some(u) = usage {
                    prompt_tokens = u.0;
                    completion_tokens = u.1;
                }
                if let Some(e) = err {
                    // 上游错误必须显式发给客户端：否则只剩一个空 finish(stop)，
                    // 客户端报 "completed response with no content"（不可重试）而不是可重试错误。
                    had_error = Some(e.clone());
                    let _ = tx.send(Ok(axum::body::Bytes::from(format!(
                        "data: {}\n\n",
                        json!({"error": {"message": e, "type": "upstream_error"}})
                    )))).await;
                    let _ = tx.send(Ok(axum::body::Bytes::from("data: [DONE]\n\n"))).await;
                    sent_finish = true;
                    break 'stream;
                }
                if let Some(r) = reason {
                    finish_reason = r;
                }
                // 累积工具调用槽位（不等 done，立即释放会让客户端拿到半截 arguments）
                for tc in &tool_calls {
                    let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0);
                    let entry = tool_slots.entry(idx).or_insert_with(|| {
                        (String::new(), String::new(), String::new())
                    });
                    if let Some(id) = tc.get("id").and_then(|v| v.as_str()) {
                        if !id.is_empty() {
                            entry.0 = id.to_string();
                        }
                    }
                    if let Some(f) = tc.get("function") {
                        if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
                            if !n.is_empty() {
                                entry.1 = n.to_string();
                            }
                        }
                        if let Some(a) = f.get("arguments").and_then(|v| v.as_str()) {
                            if !a.is_empty() {
                                entry.2.push_str(a);
                            }
                        }
                    }
                }
                // 文本协议兜底：正文里的 <|FunctionCallBegin|>… 转成工具调用，
                // 标记之外的正文字段原样转发。
                let mut content = content;
                if !content.is_empty() {
                    let mut marker_content = String::new();
                    for piece in marker.feed(&content) {
                        if let Some(tcs) = piece.get("tool_calls").and_then(|v| v.as_array()) {
                            for tc in tcs {
                                marker_calls.push(tc.clone());
                            }
                        } else if let Some(c) = piece.get("content").and_then(|v| v.as_str()) {
                            marker_content.push_str(c);
                        }
                    }
                    content = marker_content;
                }
                if done {
                    // 上游结束：flush 标记缓冲，未闭合块原样吐出正文
                    for piece in marker.flush() {
                        if let Some(tcs) = piece.get("tool_calls").and_then(|v| v.as_array()) {
                            for tc in tcs { marker_calls.push(tc.clone()); }
                        } else if let Some(c) = piece.get("content").and_then(|v| v.as_str()) {
                            if !c.is_empty() {
                                let chunk_obj = json!({
                                    "id": format!("chatcmpl-{chat_id}"),
                                    "object": "chat.completion.chunk",
                                    "created": 1753600000u64,
                                    "model": model_out,
                                    "choices": [{"index": 0, "delta": {"content": c}, "finish_reason": null}]
                                });
                                let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {chunk_obj}\n\n")))).await;
                            }
                        }
                    }
                    // 释放聚合后的完整工具调用
                    let released: Vec<Value> = tool_slots
                        .iter()
                        .map(|(idx, (id, name, args))| {
                            json!({
                                "index": idx,
                                "id": if id.is_empty() { format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]) } else { id.clone() },
                                "type": "function",
                                "function": {"name": name, "arguments": if args.is_empty() { "{}".to_string() } else { args.clone() }}
                            })
                        })
                        .collect();
                    // 文本协议解析出的调用也在此释放（原生调用优先，标记调用追加在后）
                    let mut released = released;
                    let mut next_index = released.len() as u64;
                    for mut mc in marker_calls.drain(..) {
                        let idx = next_index;
                        next_index += 1;
                        mc["index"] = json!(idx);
                        released.push(mc);
                    }
                    let had_tools = !released.is_empty();
                    for frame in released {
                        let chunk_obj = json!({
                            "id": format!("chatcmpl-{chat_id}"),
                            "object": "chat.completion.chunk",
                            "created": 1753600000u64,
                            "model": model_out,
                            "choices": [{"index": 0, "delta": {"tool_calls": [frame]}, "finish_reason": null}]
                        });
                        let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {chunk_obj}\n\n")))).await;
                    }
                    // 空流保护（与 Python "solo returned empty content" 对齐）：
                    // 既无正文也无工具调用时不要伪装成 stop —— 客户端会报
                    // "completed response with no content"（不可诊断）。显式报错可重试。
                    if !has_text && !had_tools && had_error.is_none() {
                        let _ = tx.send(Ok(axum::body::Bytes::from(format!(
                            "data: {}\n\n",
                            json!({"error": {"message": "solo returned empty content", "type": "upstream_error"}})
                        )))).await;
                        let _ = tx.send(Ok(axum::body::Bytes::from("data: [DONE]\n\n"))).await;
                        sent_finish = true;
                        break;
                    }
                    // 有工具调用时 finish_reason 强制为 tool_calls（与 Python SOLO 路径一致）。
                    let final_reason = if had_tools {
                        "tool_calls".to_string()
                    } else {
                        finish_reason.clone()
                    };
                    // 结束帧必须带 finish_reason，且必须在 [DONE] 之前发出：
                    // 客户端读到 [DONE] 即断流，否则只会看到 "Stream ended without finish_reason"。
                    // 线序与 Python/OpenAI 一致：finish chunk -> usage chunk(choices=[]) -> [DONE]。
                    let finish_obj = json!({
                        "id": format!("chatcmpl-{chat_id}"),
                        "object": "chat.completion.chunk",
                        "created": 1753600000u64,
                        "model": model_out,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": final_reason}]
                    });
                    let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {finish_obj}\n\n")))).await;
                    // 上游 error 事件后跟 done：同样把错误帧透传给客户端。
                    if let Some(err) = &had_error {
                        let err_frame = json!({
                            "error": {"message": err, "type": "upstream_error"}
                        });
                        let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {err_frame}\n\n")))).await;
                    }
                    let usage_obj = json!({
                        "id": format!("chatcmpl-{chat_id}"),
                        "object": "chat.completion.chunk",
                        "created": 1753600000u64,
                        "model": model_out,
                        "choices": [],
                        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": prompt_tokens + completion_tokens}
                    });
                    let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {usage_obj}\n\n")))).await;
                    let _ = tx.send(Ok(axum::body::Bytes::from("data: [DONE]\n\n"))).await;
                    sent_finish = true;
                    break;
                }
                if content.is_empty() && reasoning.is_empty() && tool_calls.is_empty() {
                    continue;
                }
                let mut delta = json!({});
                if !content.is_empty() { has_text = true; delta["content"] = json!(content); }
                if !reasoning.is_empty() { delta["reasoning_content"] = json!(reasoning); }
                // 工具调用增量不在此直发：等 done 时按 index 聚合后一次性释放完整调用。
                let chunk_obj = json!({
                    "id": format!("chatcmpl-{chat_id}"),
                    "object": "chat.completion.chunk",
                    "created": 1753600000u64,
                    "model": model_out,
                    "choices": [{"index": 0, "delta": delta, "finish_reason": null}]
                });
                let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {chunk_obj}\n\n")))).await;
            }
        }
        for ev in parser.flush() {
            if sent_finish { break; }
            let (content, reasoning, tool_calls, _done, _reason, _usage, err) = translate_event(&ev);
            if let Some(e) = err { had_error = Some(e); }
            for tc in &tool_calls {
                let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0);
                let entry = tool_slots.entry(idx).or_insert_with(|| {
                    (String::new(), String::new(), String::new())
                });
                if let Some(id) = tc.get("id").and_then(|v| v.as_str()) {
                    if !id.is_empty() { entry.0 = id.to_string(); }
                }
                if let Some(f) = tc.get("function") {
                    if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
                        if !n.is_empty() { entry.1 = n.to_string(); }
                    }
                    if let Some(a) = f.get("arguments").and_then(|v| v.as_str()) {
                        if !a.is_empty() { entry.2.push_str(a); }
                    }
                }
            }
            let mut content = content;
            if !content.is_empty() {
                let mut marker_content = String::new();
                for piece in marker.feed(&content) {
                    if let Some(tcs) = piece.get("tool_calls").and_then(|v| v.as_array()) {
                        for tc in tcs { marker_calls.push(tc.clone()); }
                    } else if let Some(c) = piece.get("content").and_then(|v| v.as_str()) {
                        marker_content.push_str(c);
                    }
                }
                content = marker_content;
            }
            if !content.is_empty() || !reasoning.is_empty() {
                let mut delta = json!({});
                if !content.is_empty() { has_text = true; delta["content"] = json!(content); }
                if !reasoning.is_empty() { delta["reasoning_content"] = json!(reasoning); }
                let chunk_obj = json!({
                    "id": format!("chatcmpl-{chat_id}"),
                    "object": "chat.completion.chunk",
                    "created": 1753600000u64,
                    "model": model_out,
                    "choices": [{"index": 0, "delta": delta, "finish_reason": null}]
                });
                let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {chunk_obj}\n\n")))).await;
            }
        }
        // 若上游未发 done，补一个收尾；done 分支已发过结束帧和 [DONE] 时跳过，避免重复。
        if !sent_finish {
            // 收尾前 flush 标记缓冲：未闭合的块原样吐出正文，已闭合的转成调用
            for piece in marker.flush() {
                if let Some(tcs) = piece.get("tool_calls").and_then(|v| v.as_array()) {
                    for tc in tcs { marker_calls.push(tc.clone()); }
                } else if let Some(c) = piece.get("content").and_then(|v| v.as_str()) {
                    if !c.is_empty() {
                        has_text = true;
                        let chunk_obj = json!({
                            "id": format!("chatcmpl-{chat_id}"),
                            "object": "chat.completion.chunk",
                            "created": 1753600000u64,
                            "model": model_out,
                            "choices": [{"index": 0, "delta": {"content": c}, "finish_reason": null}]
                        });
                        let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {chunk_obj}\n\n")))).await;
                    }
                }
            }
            // 上游没发 done 但攒到了工具调用：仍然释放完整调用，并置 finish_reason=tool_calls。
            let mut released: Vec<Value> = tool_slots
                .iter()
                .map(|(idx, (id, name, args))| {
                    json!({
                        "index": idx,
                        "id": if id.is_empty() { format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]) } else { id.clone() },
                        "type": "function",
                        "function": {"name": name, "arguments": if args.is_empty() { "{}".to_string() } else { args.clone() }}
                    })
                })
                .collect();
            let mut next_index = released.len() as u64;
            for mut mc in marker_calls.drain(..) {
                mc["index"] = json!(next_index);
                next_index += 1;
                released.push(mc);
            }
            if !released.is_empty() {
                for frame in released {
                    let chunk_obj = json!({
                        "id": format!("chatcmpl-{chat_id}"),
                        "object": "chat.completion.chunk",
                        "created": 1753600000u64,
                        "model": model_out,
                        "choices": [{"index": 0, "delta": {"tool_calls": [frame]}, "finish_reason": null}]
                    });
                    let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {chunk_obj}\n\n")))).await;
                }
                finish_reason = "tool_calls".to_string();
            }
            // 上游只回了 error 事件（如 1001 鉴权失败、4023 模型未知）：把错误
            // 透传给客户端，而不是发一个空的 finish_reason=stop 让调用方以为成功。
            if let Some(err) = &had_error {
                let err_frame = json!({
                    "error": {"message": err, "type": "upstream_error"}
                });
                let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {err_frame}\n\n")))).await;
            }
            if !has_text && finish_reason != "tool_calls" && had_error.is_none() {
                // 空流保护：同上
                let _ = tx.send(Ok(axum::body::Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"error": {"message": "solo returned empty content", "type": "upstream_error"}})
                )))).await;
                let _ = tx.send(Ok(axum::body::Bytes::from("data: [DONE]\n\n"))).await;
            } else {
                let done_frame = json!({
                    "id": format!("chatcmpl-{chat_id}"),
                    "object": "chat.completion.chunk",
                    "created": 1753600000u64,
                    "model": model_out,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
                    "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": prompt_tokens + completion_tokens}
                });
                let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {done_frame}\n\n")))).await;
                let _ = tx.send(Ok(axum::body::Bytes::from("data: [DONE]\n\n"))).await;
            }
        }

        st2.config.record_call(&account2.uid, prompt_tokens, completion_tokens, had_error.is_none());
        let rec = crate::config::UsageRecord {
            time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            model: model_out.clone(),
            realm: realm2,
            uid: account2.uid,
            ok: had_error.is_none(),
            ttft_ms: ttft,
            total_ms: started.elapsed().as_millis() as u64,
            error: had_error.unwrap_or_default(),
            prompt_tokens,
            completion_tokens,
        };
        if let Ok(mut u) = st2.config.usage.lock() {
            u.push(rec);
            if u.len() > 2000 { u.remove(0); }
        }
    });

    let stream = ReceiverStream::new(rx);
    if want_stream {
        Sse::new(stream.map(|r| r.map(|b| {
            axum::response::sse::Event::default().data(String::from_utf8_lossy(&b).trim_start_matches("data: ").trim())
        })))
        .into_response()
    } else {
        // 非流式：聚合所有 SSE chunk 成一条 JSON 响应
        let mut collected = Vec::new();
        let mut s = stream;
        while let Some(chunk) = s.next().await {
            if let Ok(bytes) = chunk {
                let text = String::from_utf8_lossy(&bytes);
                if let Some(data) = text.strip_prefix("data: ") {
                    let data = data.trim();
                    if data == "[DONE]" { break; }
                    collected.push(data.to_string());
                }
            }
        }
        aggregate_chunks(&collected, &canonical).into_response()
    }
}

fn aggregate_chunks(frames: &[String], model: &str) -> Response {
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut usage = json!({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0});
    let mut tool_calls: Vec<Value> = vec![];
    let mut finish_reason = String::new();
    let mut last_error: Option<String> = None;
    for f in frames {
        if let Ok(v) = serde_json::from_str::<Value>(f) {
            if let Some(e) = v.get("error") {
                last_error = Some(
                    e.get("message").and_then(|x| x.as_str()).unwrap_or("upstream error").to_string(),
                );
                continue;
            }
            if let Some(ch) = v.get("choices").and_then(|c| c.get(0)) {
                if let Some(d) = ch.get("delta") {
                    if let Some(c) = d.get("content").and_then(|x| x.as_str()) { content.push_str(c); }
                    if let Some(r) = d.get("reasoning_content").and_then(|x| x.as_str()) { reasoning.push_str(r); }
                    if let Some(tcs) = d.get("tool_calls").and_then(|x| x.as_array()) {
                        for tc in tcs {
                            // 按 index 合并同一调用的增量片段
                            let idx = tc.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                            let name = tc.get("function").and_then(|x| x.get("name")).and_then(|x| x.as_str());
                            let args = tc.get("function").and_then(|x| x.get("arguments")).and_then(|x| x.as_str());
                            let id = tc.get("id").and_then(|x| x.as_str());
                            let entry = tool_calls.get_mut(idx);
                            match entry {
                                None => {
                                    let mut m = json!({"index": idx, "type": "function", "function": {"name": name.unwrap_or(""), "arguments": args.unwrap_or("")}});
                                    if let Some(i) = id { m["id"] = json!(i); }
                                    tool_calls.push(m);
                                }
                                Some(existing) => {
                                    if let Some(n) = name {
                                        existing["function"]["name"] = json!(n);
                                    }
                                    if let Some(a) = args {
                                        let prev = existing["function"]["arguments"].as_str().unwrap_or("");
                                        existing["function"]["arguments"] = json!(format!("{prev}{a}"));
                                    }
                                    if let Some(i) = id { existing["id"] = json!(i); }
                                }
                            }
                        }
                    }
                }
                if let Some(r) = ch.get("finish_reason").and_then(|x| x.as_str()) {
                    if !r.is_empty() { finish_reason = r.to_string(); }
                }
            }
            if let Some(u) = v.get("usage") { usage = u.clone(); }
        }
    }
    let mut msg = json!({"role": "assistant", "content": content});
    if !reasoning.is_empty() { msg["reasoning_content"] = json!(reasoning); }
    // 有工具调用时 finish_reason 为 tool_calls（与流式路径及 Python 实现一致）
    if !tool_calls.is_empty() {
        msg["tool_calls"] = json!(tool_calls);
        finish_reason = "tool_calls".to_string();
    }
    if finish_reason.is_empty() { finish_reason = "stop".to_string(); }
    // 上游只回了 error 且没有任何正文：返回 502 错误 JSON，而不是空 content 的“成功”。
    if content.is_empty() && reasoning.is_empty() && tool_calls.is_empty() {
        if let Some(err) = last_error {
            return err_json(StatusCode::BAD_GATEWAY, &err, "upstream_error");
        }
    }
    Json(json!({
        "id": format!("chatcmpl-{}", uuid::Uuid::new_v4().simple()),
        "object": "chat.completion",
        "created": 1753600000u64,
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": finish_reason}],
        "usage": usage,
    }))
    .into_response()
}

/// 解析一条上游事件 → (content, reasoning, tool_calls, done, finish_reason, usage, error)
fn translate_event(
    ev: &crate::upstream::UpstreamEvent,
) -> (String, String, Vec<Value>, bool, Option<String>, Option<(u64, u64)>, Option<String>) {
    let data = &ev.data;
    // 上游错误：code 非 0（可能是数字或字符串 "1001"），或显式 error 字段。
    // 与 Python 的 `event.get("code") not in (None, 0, "0") or event.get("error")` 对齐。
    if let Some(code) = data.get("code") {
        let nonzero = match code {
            Value::Null => false,
            Value::Number(n) => n.as_i64().map(|v| v != 0).unwrap_or(true),
            Value::String(s) => !s.is_empty() && s != "0",
            _ => true,
        };
        if nonzero {
            let msg = data
                .get("message")
                .or_else(|| data.get("msg"))
                .or_else(|| data.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("upstream error");
            return (String::new(), String::new(), vec![], false, None, None, Some(format!("upstream error {code}: {msg}")));
        }
    }
    if let Some(err) = data.get("error") {
        if !err.is_null() {
            let msg = err
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| err.get("message").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .unwrap_or_else(|| "upstream error".to_string());
            return (String::new(), String::new(), vec![], false, None, None, Some(msg));
        }
    }
    match ev.event.as_str() {
        "token_usage" => {
            let p = data.get("prompt_tokens").or_else(|| data.get("prompt")).and_then(|v| v.as_u64()).unwrap_or(0);
            let c = data.get("completion_tokens").or_else(|| data.get("completion")).and_then(|v| v.as_u64()).unwrap_or(0);
            return (String::new(), String::new(), vec![], false, None, Some((p, c)), None);
        }
        "done" => {
            let reason = data.get("finish_reason").and_then(|v| v.as_str()).unwrap_or("stop").to_string();
            return (String::new(), String::new(), vec![], true, Some(reason), None, None);
        }
        // extra_info 是上游的元数据（内含整段 reasoning 的 JSON 快照），
        // 不能当正文转发，否则客户端会收到原始 JSON。
        "extra_info" | "metadata" | "timing_cost" => {
            return (String::new(), String::new(), vec![], false, None, None, None);
        }
        _ => {}
    }
    // output / message 事件：文本可能在 response / text / content / delta
    let text = data
        .get("response")
        .or_else(|| data.get("text"))
        .or_else(|| data.get("content"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let reasoning = data
        .get("reasoning_content")
        .or_else(|| data.get("reasoning"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut tools = vec![];
    if let Some(tcs) = data.get("tool_calls").and_then(|v| v.as_array()) {
        for (i, tc) in tcs.iter().enumerate() {
            // 上游 SOLO 的格式是 {"function_call": {name, arguments, partial_arguments, namespace}}，
            // 也可能直接是 OpenAI 风格的 {"function": {...}}；两者都要认。
            let func = tc
                .get("function_call")
                .or_else(|| tc.get("function"))
                .unwrap_or(tc);
            let name = func.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = func
                .get("arguments")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            tools.push(json!({
                "index": tc.get("index").and_then(|v| v.as_u64()).unwrap_or(i as u64),
                "id": tc.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                "type": "function",
                "function": {"name": name, "arguments": args}
            }));
        }
    }
    // 有些帧用 [DONE] 文本表示结束
    let done = text.trim() == "[DONE]";
    let usage = data.get("usage").and_then(|u| {
        Some((
            u.get("prompt_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
            u.get("completion_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
        ))
    });
    (text, reasoning, tools, done, None, usage, None)
}

async fn overview(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    // 每次刷新热加载 accounts/ 目录下的账号文件（外部添加的账号自动出现在面板）
    st.config.reload_legacy();
    // 冷却到期（限流 10 分钟）的账号自动解冻，恢复参与调度
    if st.config.auto_unfreeze() > 0 {
        let _ = st.config.save();
    }
    // 积分为 0 的账号（例如通过面板 OAuth 新增、没有 accounts/ 缓存文件的）
    // 后台异步拉取一次真实积分并写回，这样面板加载即显示积分，无需手动点“刷新凭证”。
    {
        let need: Vec<crate::config::Account> = {
            let cfg = st.config.config.lock().unwrap_or_else(|e| e.into_inner());
            cfg.accounts.iter()
                .filter(|a| a.enabled && a.credits_total <= 0.0 && !a.token.is_empty())
                .cloned().collect()
        };
        for a in need {
            let st2 = st.clone();
            tokio::spawn(async move {
                match crate::features::fetch_credits(&st2.client, &a, &a.realm).await {
                    Ok((remain, total)) => {
                        if let Ok(mut cfg) = st2.config.config.lock() {
                            if let Some(x) = cfg.accounts.iter_mut().find(|x| x.uid == a.uid) {
                                x.credits_remain = remain;
                                x.credits_total = total;
                            }
                        }
                        let _ = st2.config.save();
                        eprintln!("[credits] 后台同步 {}: {remain}/{total}", a.uid);
                    }
                    Err(e) => eprintln!("[credits] 后台同步 {} 失败: {e}", a.uid),
                }
            });
        }
    }
    let cfg = match st.config.config.lock() { Ok(c) => c, Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock", "500") };
    let total = cfg.accounts.len();
    let healthy = cfg.accounts.iter().filter(|a| a.enabled && !crate::config::State::is_cooling(a)).count();
    let cooling = cfg.accounts.iter().filter(|a| crate::config::State::is_cooling(a)).count();
    let disabled = cfg.accounts.iter().filter(|a| !a.enabled).count();
    let credits_remain: f64 = cfg.accounts.iter().map(|a| a.credits_remain).sum();
    let credits_total: f64 = cfg.accounts.iter().map(|a| a.credits_total).sum();
    let calls: u64 = cfg.accounts.iter().map(|a| a.calls).sum();
    let accounts: Vec<Value> = cfg.accounts.iter().map(|a| json!({
        "uid": a.uid,
        "nickname": if a.nickname.is_empty() { a.uid.chars().take(12).collect::<String>() } else { a.nickname.clone() },
        "realm": a.realm,
        "status": if !a.enabled { "disabled" } else if crate::config::State::is_cooling(a) { "cooling" } else { "healthy" },
        "cooling": crate::config::State::is_cooling(a),
        "disabled": !a.enabled,
        "credits_remain": a.credits_remain,
        "credits_total": a.credits_total,
        "calls": a.calls,
        "tokens": a.tokens,
        "checkin_msg": a.note,
        "reason": "",
    })).collect();
    Json(json!({
        "stats": {"total": total, "healthy": healthy, "cooling": cooling, "disabled": disabled, "credits_remain": credits_remain, "credits_total": credits_total, "calls": calls},
        "accounts": accounts,
        "service": "trae2api-rs",
        "region": "cn",
    }))
    .into_response()
}

async fn admin_models(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let list: Vec<Value> = st.models.iter().map(|m| json!({
        "id": m.id, "realm": m.realm, "display_name": m.display_name,
        "context_window": m.context_window, "max_output": m.max_output,
        "consumption_rate": m.consumption_rate,
    })).collect();
    Json(json!({"models": list})).into_response()
}

async fn history(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let u = st.config.usage.lock().map(|g| g.clone()).unwrap_or_default();
    let records: Vec<Value> = u.iter().rev().map(|r| json!({
        "time": r.time, "model": r.model, "realm": r.realm, "uid": r.uid,
        "ok": r.ok, "ttft_ms": r.ttft_ms, "total_ms": r.total_ms, "error": r.error,
    })).collect();
    Json(json!({"records": records})).into_response()
}

#[derive(serde::Deserialize)]
struct ActionBody {
    uid: String,
}

async fn account_action(
    State(st): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(action): axum::extract::Path<String>,
    Json(body): Json<ActionBody>,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    // 先取出账号快照，避免持锁做网络请求
    let account = st
        .config
        .config
        .lock()
        .ok()
        .and_then(|c| c.accounts.iter().find(|a| a.uid == body.uid).cloned());
    let account = match account {
        Some(a) => a,
        None => return Json(json!({"ok": false, "message": "账号不存在"})).into_response(),
    };

    // 需要上游请求的动作
    match action.as_str() {
        "checkin" => {
            match crate::features::checkin(&st.client, &account, &account.realm).await {
                Ok(m) => return Json(json!({"ok": true, "message": m})).into_response(),
                Err(e) => return Json(json!({"ok": false, "message": e})).into_response(),
            }
        }
        "refresh" => {
            // 面板「刷新凭证」：走 ExchangeToken 轮换并原子落盘。
            match crate::features::refresh_access_token(&st.client, &account).await {
                Ok((new_token, new_refresh, new_key)) => {
                    if let Ok(mut cfg) = st.config.config.lock() {
                        if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == body.uid) {
                            a.token = new_token;
                            if !new_refresh.is_empty() {
                                a.refresh_token = new_refresh;
                            }
                            if !new_key.is_empty() {
                                a.private_key_pem = new_key;
                            }
                            a.cooling = false;
                            a.cooldown_until = 0;
                        }
                    }
                    let _ = st.config.save();
                    st.config.sync_legacy_for(&body.uid);
                    return Json(json!({"ok": true, "message": "凭证已刷新"})).into_response();
                }
                Err(e) => return Json(json!({"ok": false, "message": e})).into_response(),
            }
        }
        "credits" => {
            match crate::features::fetch_credits(&st.client, &account, &account.realm).await {
                Ok((remain, total)) => {
                    if let Ok(mut cfg) = st.config.config.lock() {
                        if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == body.uid) {
                            a.credits_remain = remain;
                            a.credits_total = total;
                        }
                    }
                    let _ = st.config.save();
                    return Json(json!({"ok": true, "message": format!("积分 {remain}/{total}")})).into_response();
                }
                Err(e) => return Json(json!({"ok": false, "message": e})).into_response(),
            }
        }
        "test" => {
            // 依次尝试若干上游确认可用的模型，避开目录里已下线的旧模型（如 glm-5.2）。
            // 2026-12-18 实测：intl 上游 model_list 已轮换，raw_chat 只认
            // gemini_2.5_flash（下划线命名）；旧的 gemini-2.5-pro-latest 等一律
            // 4023 model unknown。CN 模型走 SOLO 通道，Doubao-Seed-Code 实测可用。
            let candidates: Vec<&str> = if account.realm == "intl" {
                vec!["gemini_2.5_flash", "gemini-2.5-pro-latest"]
            } else {
                vec!["Doubao-Seed-Code", "deepseek-v4.1-flash", "glm-5.3-flash"]
            };
            let mut account = account;
            let mut last_err = String::new();
            let mut refreshed_ok = false;
            for attempt in 0..2u8 {
                for model in &candidates {
                    match crate::features::test_account(&st.client, &account, &account.realm, model).await {
                        Ok(m) => {
                            if refreshed_ok || crate::config::State::is_cooling(&account) {
                                st.config.set_cooling(&account.uid, false);
                                let _ = st.config.save();
                            }
                            return Json(json!({"ok": true, "message": m})).into_response();
                        }
                        Err(e) => {
                            eprintln!("[test] 模型 {model} 测试失败: {e}");
                            last_err = e;
                        }
                    }
                }
                // 全部候选都失败且疑似鉴权问题（1001）时，用 refreshToken 轮换一次
                // 新 token 后重试（轮换式令牌：换号即旧 refresh 失效，需原子落盘）。
                if attempt == 0 && is_auth_error(&last_err) {
                    match crate::features::refresh_access_token(&st.client, &account).await {
                        Ok((new_token, new_refresh, new_key)) => {
                            if let Ok(mut cfg) = st.config.config.lock() {
                                if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == account.uid) {
                                    a.token = new_token;
                                    if !new_refresh.is_empty() {
                                        a.refresh_token = new_refresh;
                                    }
                                    if !new_key.is_empty() {
                                        a.private_key_pem = new_key;
                                    }
                                    a.cooling = false;
                                    a.cooldown_until = 0;
                                }
                            }
                            let _ = st.config.save();
                            st.config.sync_legacy_for(&account.uid);
                            refreshed_ok = true;
                            eprintln!("[test] 账号 {} token 已轮换，重试", account.uid);
                            let cfg = st.config.config.lock().unwrap_or_else(|e| e.into_inner());
                            match cfg.accounts.iter().find(|a| a.uid == account.uid) {
                                Some(a) => account = a.clone(),
                                None => break,
                            }
                            continue;
                        }
                        Err(e) => {
                            eprintln!("[test] 账号 {} token 轮换失败: {e}", account.uid);
                            // refreshToken 也死了：置冷却，聊天请求不会再先撞到这个号。
                            st.config.set_cooling(&account.uid, true);
                            let _ = st.config.save();
                            last_err = format!("{last_err}（刷新凭证失败: {e}）");
                            break;
                        }
                    }
                }
                break;
            }
            let mut msg = last_err;
            if is_rate_limit_error(&msg) {
                // 被 TRAE 限流：临时冷却 10 分钟（到期自动恢复），调度跳过它。
                st.config.set_cooldown_temp(&account.uid, 600);
                let _ = st.config.save();
                msg.push_str("（该账号被 TRAE 临时限流，已冷却 10 分钟；到期自动恢复）");
            } else if is_auth_error(&msg) && !msg.contains("重新 OAuth 授权") {
                msg.push_str("（鉴权失败：请点「刷新凭证」重试；仍失败则重新 OAuth 授权）");
            }
            return Json(json!({"ok": false, "message": msg})).into_response();
        }
        _ => {}
    }

    // 本地状态变更
    let mut msg = format!("已执行 {action}");
    let mut ok = true;
    if let Ok(mut cfg) = st.config.config.lock() {
        match action.as_str() {
            "enable" => {
                if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == body.uid) { a.enabled = true; }
                msg = "已启用".into();
            }
            "disable" => {
                if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == body.uid) { a.enabled = false; }
                msg = "已禁用".into();
            }
            "clear" | "cooldown" => {
                if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == body.uid) {
                    a.cooling = false;
                    a.cooldown_until = 0;
                }
                msg = "已清除冷却".into();
            }
            "delete" => {
                cfg.accounts.retain(|a| a.uid != body.uid);
                // 记入黑名单：否则 overview 的 reload_legacy 会从 accounts/*.json 重新导入，
                // 表现为“点了删除，刷新后账号又回来”。
                if !cfg.deleted_uids.iter().any(|u| u == &body.uid) {
                    cfg.deleted_uids.push(body.uid.clone());
                }
                msg = "账号已删除".into();
            }
            _ => { ok = false; msg = format!("未知操作 {action}"); }
        }
    }
    if ok {
        let _ = st.config.save();
    }
    Json(json!({"ok": ok, "message": msg})).into_response()
}

/// 扫描本机 Trae 凭证（只读，不写盘）。
async fn scan_credentials(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let found = crate::credentials::scan_local_credentials();
    let rows: Vec<Value> = found
        .iter()
        .map(|a| {
            json!({
                "uid": a.uid,
                "nickname": a.nickname,
                "realm": a.realm,
                "source": a.source,
                "hasToken": !a.token.is_empty(),
            })
        })
        .collect();
    Json(json!({"accounts": rows})).into_response()
}

/// 导入本机凭证到账号池（按 uid 去重）。
async fn import_credentials(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let found = crate::credentials::scan_local_credentials();
    let mut added = 0usize;
    if let Ok(mut cfg) = st.config.config.lock() {
        for a in found {
            if cfg.accounts.iter().any(|x| x.uid == a.uid) {
                continue;
            }
            cfg.accounts.push(crate::config::Account {
                uid: a.uid,
                nickname: a.nickname,
                realm: a.realm,
                token: a.token,
                refresh_token: String::new(),
                private_key_pem: String::new(),
                enabled: true,
                cooling: false,
                cooldown_until: 0,
                calls: 0,
                tokens: 0,
                credits_remain: 0.0,
                credits_total: 0.0,
                device_id: String::new(),
                machine_id: String::new(),
                note: a.source,
            });
            added += 1;
        }
    }
    let _ = st.config.save();
    Json(json!({"ok": true, "added": added, "message": format!("已导入 {added} 个账号")})).into_response()
}

#[derive(serde::Deserialize)]
struct PasswordBody {
    password: String,
}

async fn set_password(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    if let Ok(mut cfg) = st.config.config.lock() {
        cfg.panel_password = body.password;
        let _ = st.config.save();
    }
    Json(json!({"ok": true, "message": "面板密码已更新"})).into_response()
}

/// 拉起一次性隔离浏览器登录助手（Playwright 临时 profile，等同无痕）。
/// 助手在独立窗口打开授权 URL，登录成功后命中本地回调即由回调服务器落库，
/// 随后自动关闭并删除临时 profile。前端只需轮询 /oauth/poll 等待结果。
async fn oauth_launch_incognito(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let sid = body.get("session_id").and_then(|v| v.as_str()).unwrap_or("");
    let auth_url = body.get("auth_url").and_then(|v| v.as_str()).unwrap_or("");
    if sid.is_empty() || auth_url.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "缺少 session_id 或 auth_url", "bad_request");
    }

    // 直接用系统真实 Firefox 打开 TRAE 登录页：
    //  - 真实浏览器不会被 Google 的自动化风控拦截（Playwright 系都会被拦）
    //  - 用户主 Firefox 已装 trae-picker 扩展，会在点 Google 时注入 prompt=select_account
    //    强制弹出账号选择框，可换号；GitHub 复用本地会话。
    let realm_cn = auth_url.contains("trae.cn");
    let host = if realm_cn { "https://www.trae.cn" } else { "https://www.trae.ai" };
    let login_url = format!(
        "{host}/login?login_platform=trae&redirect_url={}",
        urlencoding::encode(auth_url)
    );

    // 找一个可用的 firefox 启动命令：PATH 里的 firefox / snap 包装 / 真实二进制
    let candidates = ["firefox", "/snap/bin/firefox", "/usr/bin/firefox"];
    let mut chosen: Option<&str> = None;
    for c in &candidates {
        if std::path::Path::new(c).exists()
            || which_in_path(c) {
            chosen = Some(c);
            break;
        }
    }
    let browser = match chosen {
        Some(b) => b,
        None => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "未找到 firefox 浏览器", "browser_missing"),
    };

    match tokio::process::Command::new(browser)
        .arg(&login_url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => {
            let pid = child.id().unwrap_or(0);
            eprintln!("[oauth] 已用真实 Firefox 打开登录页 pid={pid}");
            Json(json!({"ok": true, "launched": true, "pid": pid, "mode": "real-firefox", "url": login_url})).into_response()
        }
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, &format!("启动 Firefox 失败: {e}"), "launch_failed"),
    }
}

/// 在 PATH 中查找命令是否存在
fn which_in_path(cmd: &str) -> bool {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if std::path::Path::new(dir).join(cmd).exists() {
                return true;
            }
        }
    }
    false
}

/// 面板据此决定用哪种方式打开登录窗口。
/// incognito=true 时前端拉起一次性隔离浏览器（每次全新 profile，等同无痕），
/// 从根本上避免 Google/GitHub/TRAE 旧 cookie 复用导致无法切换账号。
async fn oauth_mode() -> Response {
    Json(json!({
        "ok": true,
        "incognito": false,
        "mode": "local-browser-account-picker",
        "message": "使用本地浏览器已登录会话，并强制弹出账号选择框（不清除 cookie）",
    }))
    .into_response()
}

/// 隔离浏览器在命中本地回调后回传最终 URL 的兜底通知端点。
/// 真正的 code 交换由 127.0.0.1:33727 的回调服务器同步完成；这里只记录，
/// 让面板 poll 能立即看到结果，绝不重复消费一次性 code。
async fn oauth_callback_url(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let sid = body.get("session_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
    eprintln!("[oauth] 隔离浏览器回调通知: session={sid}, url_len={}", url.len());
    // 若回调服务器尚未处理完，标记会话，poll 会继续等待；不在此处交换 code。
    Json(json!({"ok": true, "received": true})).into_response()
}

/// 发起 OAuth 授权：返回授权 URL 让面板跳转。
async fn oauth_start(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let realm = body
        .get("realm")
        .and_then(|v| v.as_str())
        .unwrap_or("cn");
    // 可选 uid：重新授权已有账号时复用其原始 device_id/machine_id，
    // 避免 TRAE 认为又绑新设备而报 "Device limit reached"。
    let uid = body.get("uid").and_then(|v| v.as_str()).unwrap_or("");
    let (reuse_device, reuse_machine) = if uid.is_empty() {
        (String::new(), String::new())
    } else {
        let cfg = st.config.config.lock().unwrap_or_else(|e| e.into_inner());
        cfg.accounts.iter()
            .find(|a| a.uid == uid)
            .map(|a| (a.device_id.clone(), a.machine_id.clone()))
            .unwrap_or_default()
    };
    match st.oauth.start_with_device(realm, st.callback_port, &reuse_device, &reuse_machine) {
        Ok(sess) => {
            // 打开“登录页”而不是直接授权页：登录页强制重新认证，
            // 这样每次点“添加账号”都能用另一个账号登录，而不是被已有 cookie 自动授权。
            // 用 /login?redirect_url= 而不是 /passport/web/logout/：后者在国际版返回
            // 500 service discovery failure（国际版没有该路径）。
            let login = build_login_url(realm, &sess.auth_url);
            // 先走 passport 登出接口清掉浏览器里该域名的旧会话 cookie，再 302 到登录页，
            // 避免登录页/授权页直接用上一个已登录账号自动授权。
            let logout_url = build_logout_url(realm, &login);
            Json(json!({
                "ok": true,
                "session_id": sess.state,
                "auth_url": sess.auth_url,
                "login_url": login,
                "logout_url": logout_url,
                "redirect_uri": sess.redirect_uri,
                "message": "请使用本地浏览器登录，已强制弹出账号选择框",
            }))
            .into_response()
        }
        Err(e) => err_json(StatusCode::BAD_REQUEST, &e, "oauth_start_failed"),
    }
}

/// 构造强制登录 URL：Trae 登录页 + redirect_url 跳回授权页。
fn build_login_url(realm: &str, auth_url: &str) -> String {
    let host = if realm == "intl" { "https://www.trae.ai" } else { "https://www.trae.cn" };
    let next = urlencoding::encode(auth_url);
    format!("{host}/login?login_platform=trae&redirect_url={next}")
}

/// 构造“先登出再登录”URL：passport 登出接口清掉 trae.ai / trae.cn 的会话 cookie
/// （sessionid / sid_guard 等），再 302 到登录页。每次添加账号都从干净会话开始，
/// 可换另一个 GitHub / Google 账号登录，不会被上一个账号自动授权。
fn build_logout_url(realm: &str, login_url: &str) -> String {
    let host = if realm == "intl" { "https://www.trae.ai" } else { "https://www.trae.cn" };
    format!("{host}/passport/web/logout/?next={}", urlencoding::encode(login_url))
}

/// 把 OAuth 结果写入账号池（不存在则新增，已存在则刷新凭证）。
/// 抽取为独立函数：token 交换成功后立即调用，不依赖面板轮询，
/// 避免用户授权后刷新页面/后台标签节流导致 result 卡在内存、账号加不进去。
fn persist_oauth_account(st: &AppState, result: &Value) {
    let uid = result.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let nickname = result.get("nickname").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let realm = result.get("realm").and_then(|v| v.as_str()).unwrap_or("cn").to_string();
    let token = result.get("token").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let device_id = result.get("device_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let machine_id = result.get("machine_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // OAuth 换发的 refreshToken 必须落库：轮换式令牌，丢了就只能重新授权。
    let refresh_token = result
        .get("refresh_token")
        .or_else(|| result.get("refreshToken"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let private_key_pem = result
        .get("private_key_pem")
        .or_else(|| result.get("privateKeyPEM"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if uid.is_empty() || token.is_empty() {
        eprintln!("[oauth] 警告：结果缺少 uid 或 token，未入池（uid={uid:?}）");
        return;
    }
    if let Ok(mut cfg) = st.config.config.lock() {
        // 重新授权该 uid 时从删除黑名单移除
        cfg.deleted_uids.retain(|u| u != &uid);
        if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == uid) {
            a.token = token.clone();
            if !nickname.is_empty() { a.nickname = nickname.clone(); }
            a.realm = realm.clone();
            a.enabled = true;
            a.cooling = false;
            a.cooldown_until = 0;
            a.device_id = device_id.clone();
            a.machine_id = machine_id.clone();
            if !refresh_token.is_empty() {
                a.refresh_token = refresh_token.clone();
            }
            if !private_key_pem.is_empty() {
                a.private_key_pem = private_key_pem.clone();
            }
        } else {
            cfg.accounts.push(crate::config::Account {
                uid: uid.clone(),
                nickname: nickname.clone(),
                realm: realm.clone(),
                token: token.clone(),
                refresh_token: refresh_token.clone(),
                private_key_pem: private_key_pem.clone(),
                enabled: true,
                cooling: false,
                cooldown_until: 0,
                calls: 0,
                tokens: 0,
                credits_remain: 0.0,
                credits_total: 0.0,
                device_id: device_id.clone(),
                machine_id: machine_id.clone(),
                note: "oauth".into(),
            });
        }
    }
    let _ = st.config.save();
    eprintln!("[oauth] 账号已写入账号池: {uid}");
}

/// 轮询 OAuth 授权结果。
async fn oauth_poll(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !auth_ok(&headers, &st) {
        return err_json(StatusCode::UNAUTHORIZED, "invalid api key", "401");
    }
    let sid = body.get("session_id").and_then(|v| v.as_str()).unwrap_or("");
    let sess = match st.oauth.get(sid) {
        Some(s) => s,
        None => return err_json(StatusCode::NOT_FOUND, "会话不存在或已过期", "404"),
    };
    if sess.status == "done" {
        if let Some(result) = st.oauth.take_result(sid) {
            let uid = result.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
            persist_oauth_account(&st, &result);
            return Json(json!({
                "ok": true,
                "status": "done",
                "message": format!("登录成功：{uid}"),
                "account": result,
            }))
            .into_response();
        }
        // done 但结果已被上一次 poll 取走：幂等返回 done，避免面板卡在 pending
        eprintln!("[oauth] poll: 会话 {sid} 已完成（结果已取走），幂等返回 done");
        return Json(json!({"ok": true, "status": "done", "message": "登录成功"})).into_response();
    }
    if sess.status == "has_code" || sess.status == "exchanging" {
        // 拿到 code，服务端异步交换 token。claim_exchange 保证只 spawn 一次，
        // 避免面板 2 秒轮询对同一个一次性 code 重复交换。
        if st.oauth.claim_exchange(sid) {
            let code = sess.error.clone();
            let st2 = st.clone();
            let sid2 = sid.to_string();
            let sess2 = sess.clone();
            tokio::spawn(async move {
                match crate::oauth::exchange_token(&st2.client, &sess2, &code).await {
                    Ok(result) => {
                        // 立即入池：不依赖面板继续轮询（用户可能已刷新页面或标签被节流），
                        // 否则 result 会一直卡在 oauth.results 里，面板显示不出账号。
                        persist_oauth_account(&st2, &result);
                        st2.oauth.set_result(&sid2, result);
                    },
                    Err(e) => {
                        eprintln!("[oauth] ExchangeToken 阶段失败: {e}");
                        if let Ok(mut sessions) = st2.oauth.sessions.lock() {
                            if let Some(s) = sessions.get_mut(&sid2) {
                                s.status = "error".into();
                                s.error = e;
                            }
                        }
                    }
                }
            });
        }
        return Json(json!({"ok": true, "status": "pending", "message": "正在交换凭证…"}))
            .into_response();
    }
    if sess.status == "error" {
        return Json(json!({
            "ok": false,
            "status": "error",
            "message": sess.error,
        }))
        .into_response();
    }
    Json(json!({"ok": true, "status": "pending", "message": "等待浏览器完成授权…"})).into_response()
}

/// 独立回调服务器：监听 127.0.0.1:{port}/authorize?state=&code=
async fn start_callback_server(port: u16, oauth: Arc<OAuthManager>, config: Arc<AppConfig>, client: reqwest::Client) {
    use axum::Router;
    use axum::extract::Query;
    use axum::routing::get;
    use std::collections::HashMap;

    #[derive(Clone)]
    struct CallbackState {
        oauth: Arc<OAuthManager>,
        config: Arc<AppConfig>,
        client: reqwest::Client,
    }

    async fn callback(
        Query(q): Query<HashMap<String, String>>,
        State(cs): State<CallbackState>,
    ) -> Response {
        let oauth = &cs.oauth;
        eprintln!("[oauth] 收到回调，参数: {:?}", q.keys().collect::<Vec<_>>());
        // state 可能在 loginTraceID / login_trace_id / state / login_traceId
        let state = q
            .get("loginTraceID")
            .or_else(|| q.get("login_trace_id"))
            .or_else(|| q.get("login_traceId"))
            .or_else(|| q.get("state"))
            .cloned()
            .unwrap_or_default();
        // code 分支：authCodeInfo JSON 里的 AuthCode，或直接 code
        let code = q
            .get("code")
            .cloned()
            .filter(|s| !s.is_empty())
            .or_else(|| extract_auth_code(q.get("authCodeInfo").map(|s| s.as_str())))
            .unwrap_or_default();
        // token 分支：回调直接带 accessToken / userJwt + refreshToken
        let token = q
            .get("accessToken")
            .or_else(|| q.get("access_token"))
            .or_else(|| q.get("userJwt"))
            .or_else(|| q.get("user_jwt"))
            .cloned()
            .filter(|s| !s.is_empty());
        let refresh = q
            .get("refreshToken")
            .or_else(|| q.get("refresh_token"))
            .cloned()
            .filter(|s| !s.is_empty());
        if state.is_empty() {
            let keys: Vec<&str> = q.keys().map(|s| s.as_str()).collect();
            eprintln!("[oauth] 回调缺少 state，收到: {:?}", keys);
            return (StatusCode::BAD_REQUEST, format!("缺少 state（收到参数: {}）", keys.join(", "))).into_response();
        }
        // token 分支：直接从回调参数构造结果，无需 ExchangeToken
        if let (Some(t), Some(r)) = (token, refresh) {
            eprintln!("[oauth] 回调直接携带 token（token分支），state={}", state);
            let sess = oauth.get(&state);
            let realm = sess.map(|s| s.realm).unwrap_or_else(|| "cn".into());
            let uid = crate::oauth::jwt_claim_id_public(&t).unwrap_or_else(|| state.clone());
            let screen = extract_screen_name(q.get("userInfo").map(|s| s.as_str())).unwrap_or_default();
            let result = json!({
                "uid": uid, "nickname": screen, "realm": realm,
                "token": t, "refresh_token": r,
            });
            let full = AppState {
                config: cs.config.clone(),
                models: Arc::new(vec![]),
                client: cs.client.clone(),
                oauth: cs.oauth.clone(),
                callback_port: 0,
            };
            persist_oauth_account(&full, &result);
            oauth.set_result(&state, result);
            return html_ok();
        }
        if code.is_empty() {
            let keys: Vec<&str> = q.keys().map(|s| s.as_str()).collect();
            eprintln!("[oauth] 回调既无 code 也无 token，收到: {:?}", keys);
            for (k, v) in q.iter() {
                let shown = if v.len() > 80 { &v[..80] } else { v.as_str() };
                eprintln!("[oauth]   {k} = {shown}");
            }
            return (StatusCode::BAD_REQUEST, format!("缺少 code/token（收到参数: {}）", keys.join(", "))).into_response();
        }
        match oauth.receive_code(&state, &code) {
            Ok(()) => {
                // 收到 code 立即交换并入池，不依赖面板 poll：
                // 用户授权后常直接关窗口/刷新面板，poll 不再发生，
                // 若把交换放在 poll 里，code 会永远停在 has_code、账号加不进去。
                let cs2 = cs.clone();
                let state2 = state.clone();
                let sess2 = oauth.get(&state);
                if let Some(sess2) = sess2 {
                    if oauth.claim_exchange(&state) {
                        tokio::spawn(async move {
                            let full = AppState {
                                config: cs2.config.clone(),
                                models: Arc::new(vec![]),
                                client: cs2.client.clone(),
                                oauth: cs2.oauth.clone(),
                                callback_port: 0,
                            };
                            match crate::oauth::exchange_token(&cs2.client, &sess2, &code).await {
                                Ok(result) => {
                                    persist_oauth_account(&full, &result);
                                    cs2.oauth.set_result(&state2, result);
                                }
                                Err(e) => {
                                    eprintln!("[oauth] ExchangeToken 阶段失败: {e}");
                                    if let Ok(mut sessions) = cs2.oauth.sessions.lock() {
                                        if let Some(s) = sessions.get_mut(&state2) {
                                            s.status = "error".into();
                                            s.error = e;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
                html_ok()
            }
            Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
        }
    }

    fn html_ok() -> Response {
        (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body style='font-family:sans-serif;text-align:center;padding:60px'><h2>✅ 授权成功</h2><p>可以关闭此窗口，返回面板。</p></body></html>".to_string(),
        ).into_response()
    }

    fn extract_screen_name(raw: Option<&str>) -> Option<String> {
        let raw = raw?;
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        for k in ["ScreenName", "screenName", "UserName", "userName", "name"] {
            if let Some(s) = v.get(k).and_then(|x| x.as_str()) { return Some(s.to_string()); }
        }
        None
    }

    fn extract_auth_code(raw: Option<&str>) -> Option<String> {
        let raw = raw?;
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        for key in ["AuthCode", "authCode", "code"] {
            if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
        None
    }

    let cs = CallbackState { oauth: oauth.clone(), config: config.clone(), client: client.clone() };
    let app = Router::new()
        .route("/authorize", get(callback))
        .with_state(cs);
    match tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await {
        Ok(listener) => {
            eprintln!("[trae2api-rs] OAuth 回调监听: http://127.0.0.1:{port}/authorize");
            let _ = axum::serve(listener, app).await;
        }
        Err(e) => eprintln!("[trae2api-rs] OAuth 回调端口 {port} 监听失败: {e}"),
    }
}
