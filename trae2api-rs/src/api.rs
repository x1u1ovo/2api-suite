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
use crate::upstream::{SseParser, build_body, open_chat_stream};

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
    tokio::spawn(async move {
        start_callback_server(callback_port, callback_oauth, callback_cfg).await;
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
        .route("/admin/api/settings/password", post(set_password))
        .with_state(state)
}

fn auth_ok(headers: &HeaderMap, state: &AppState) -> bool {
    let cfg = match state.config.config.lock() {
        Ok(c) => c,
        Err(_) => return false,
    };
    if cfg.api_key.is_empty() {
        return true;
    }
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .strip_prefix("Bearer ")
        .unwrap_or("");
    provided == cfg.api_key || cfg.api_keys.iter().any(|k| k == provided)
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

    let account = match st.config.pick_account(Some(&realm)) {
        Some(a) => a,
        None => {
            return err_json(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("无可用账号（realm={realm}），请先在面板添加并导入凭证"),
                "no_account",
            )
        }
    };

    let messages = payload.get("messages").cloned().unwrap_or(json!([]));
    let want_stream = payload
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let upstream_body = match build_body(&canonical, &messages, &payload, true) {
        Ok(b) => b,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, &e, "400"),
    };

    let started = std::time::Instant::now();
    let resp = match open_chat_stream(&st.client, &account, &realm, &upstream_body, None).await {
        Ok(r) => r,
        Err(e) => {
            st.config.record_call(&account.uid, 0, 0, false);
            return err_json(StatusCode::BAD_GATEWAY, &e, "upstream_error");
        }
    };
    let mut body_stream = resp.bytes_stream();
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

    tokio::spawn(async move {
        let mut first = true;
        while let Some(chunk) = body_stream.next().await {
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
                    had_error = Some(e);
                }
                if let Some(r) = reason {
                    finish_reason = r;
                }
                if done {
                    for frame in tool_calls {
                        let chunk_obj = json!({
                            "id": format!("chatcmpl-{chat_id}"),
                            "object": "chat.completion.chunk",
                            "created": 1753600000u64,
                            "model": model_out,
                            "choices": [{"index": 0, "delta": {"tool_calls": [frame]}, "finish_reason": null}]
                        });
                        let _ = tx.send(Ok(axum::body::Bytes::from(format!("data: {chunk_obj}\n\n")))).await;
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
                    break;
                }
                if content.is_empty() && reasoning.is_empty() && tool_calls.is_empty() {
                    continue;
                }
                let mut delta = json!({});
                if !content.is_empty() { delta["content"] = json!(content); }
                if !reasoning.is_empty() { delta["reasoning_content"] = json!(reasoning); }
                if !tool_calls.is_empty() { delta["tool_calls"] = json!(tool_calls); }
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
            let (content, reasoning, tool_calls, _done, _reason, _usage, err) = translate_event(&ev);
            if let Some(e) = err { had_error = Some(e); }
            if !content.is_empty() || !reasoning.is_empty() || !tool_calls.is_empty() {
                let mut delta = json!({});
                if !content.is_empty() { delta["content"] = json!(content); }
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
        // 若上游未发 done，补一个收尾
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
    for f in frames {
        if let Ok(v) = serde_json::from_str::<Value>(f) {
            if let Some(ch) = v.get("choices").and_then(|c| c.get(0)) {
                if let Some(d) = ch.get("delta") {
                    if let Some(c) = d.get("content").and_then(|x| x.as_str()) { content.push_str(c); }
                    if let Some(r) = d.get("reasoning_content").and_then(|x| x.as_str()) { reasoning.push_str(r); }
                }
            }
            if let Some(u) = v.get("usage") { usage = u.clone(); }
        }
    }
    let mut msg = json!({"role": "assistant", "content": content});
    if !reasoning.is_empty() { msg["reasoning_content"] = json!(reasoning); }
    Json(json!({
        "id": format!("chatcmpl-{}", uuid::Uuid::new_v4().simple()),
        "object": "chat.completion",
        "created": 1753600000u64,
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
        "usage": usage,
    }))
    .into_response()
}

/// 解析一条上游事件 → (content, reasoning, tool_calls, done, finish_reason, usage, error)
fn translate_event(
    ev: &crate::upstream::UpstreamEvent,
) -> (String, String, Vec<Value>, bool, Option<String>, Option<(u64, u64)>, Option<String>) {
    let data = &ev.data;
    match ev.event.as_str() {
        "error" | "done" if data.get("code").is_some() && data.get("code").and_then(|v| v.as_i64()).unwrap_or(0) != 0 => {
            let msg = data.get("message").or_else(|| data.get("error")).and_then(|v| v.as_str()).unwrap_or("upstream error");
            return (String::new(), String::new(), vec![], false, None, None, Some(msg.into()));
        }
        "token_usage" => {
            let p = data.get("prompt_tokens").or_else(|| data.get("prompt")).and_then(|v| v.as_u64()).unwrap_or(0);
            let c = data.get("completion_tokens").or_else(|| data.get("completion")).and_then(|v| v.as_u64()).unwrap_or(0);
            return (String::new(), String::new(), vec![], false, None, Some((p, c)), None);
        }
        "done" => {
            let reason = data.get("finish_reason").and_then(|v| v.as_str()).unwrap_or("stop").to_string();
            return (String::new(), String::new(), vec![], true, Some(reason), None, None);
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
            let func = tc.get("function").unwrap_or(tc);
            let name = func.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = func.get("arguments").and_then(|v| v.as_str()).unwrap_or("{}");
            tools.push(json!({
                "index": i,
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
    let cfg = match st.config.config.lock() { Ok(c) => c, Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock", "500") };
    let total = cfg.accounts.len();
    let healthy = cfg.accounts.iter().filter(|a| a.enabled && !a.cooling).count();
    let cooling = cfg.accounts.iter().filter(|a| a.cooling).count();
    let disabled = cfg.accounts.iter().filter(|a| !a.enabled).count();
    let credits_remain: f64 = cfg.accounts.iter().map(|a| a.credits_remain).sum();
    let credits_total: f64 = cfg.accounts.iter().map(|a| a.credits_total).sum();
    let calls: u64 = cfg.accounts.iter().map(|a| a.calls).sum();
    let accounts: Vec<Value> = cfg.accounts.iter().map(|a| json!({
        "uid": a.uid,
        "nickname": if a.nickname.is_empty() { a.uid.chars().take(12).collect::<String>() } else { a.nickname.clone() },
        "realm": a.realm,
        "status": if !a.enabled { "disabled" } else if a.cooling { "cooling" } else { "healthy" },
        "cooling": a.cooling,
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
        "refresh" | "credits" => {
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
            // 选该 realm 的一个稳定可用模型（用快照默认模型，避免冷门模型 4023）
            let model = if account.realm == "intl" {
                "gemini-2.5-pro-latest".to_string()
            } else {
                "glm-5.2".to_string()
            };
            match crate::features::test_account(&st.client, &account, &account.realm, &model).await {
                Ok(m) => return Json(json!({"ok": true, "message": m})).into_response(),
                Err(e) => return Json(json!({"ok": false, "message": e})).into_response(),
            }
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
                if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == body.uid) { a.cooling = false; }
                msg = "已清除冷却".into();
            }
            "delete" => {
                cfg.accounts.retain(|a| a.uid != body.uid);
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
                enabled: true,
                cooling: false,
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
    match st.oauth.start(realm, st.callback_port) {
        Ok(sess) => Json(json!({
            "ok": true,
            "session_id": sess.state,
            "auth_url": sess.auth_url,
            "redirect_uri": sess.redirect_uri,
            "message": "请在浏览器打开授权链接并登录",
        }))
        .into_response(),
        Err(e) => err_json(StatusCode::BAD_REQUEST, &e, "oauth_start_failed"),
    }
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
            // 把 token 存入账号池
            let uid = result.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let dup = st
                .config
                .config
                .lock()
                .map(|c| c.accounts.iter().any(|a| a.uid == uid))
                .unwrap_or(false);
            if !dup && !uid.is_empty() {
                if let Ok(mut cfg) = st.config.config.lock() {
                    cfg.accounts.push(crate::config::Account {
                        uid: uid.clone(),
                        nickname: result.get("nickname").and_then(|v| v.as_str()).unwrap_or("").into(),
                        realm: result.get("realm").and_then(|v| v.as_str()).unwrap_or("cn").into(),
                        token: result.get("token").and_then(|v| v.as_str()).unwrap_or("").into(),
                        enabled: true,
                        cooling: false,
                        calls: 0,
                        tokens: 0,
                        credits_remain: 0.0,
                        credits_total: 0.0,
                        device_id: result.get("device_id").and_then(|v| v.as_str()).unwrap_or("").into(),
                        machine_id: result.get("machine_id").and_then(|v| v.as_str()).unwrap_or("").into(),
                        note: "oauth".into(),
                    });
                }
                let _ = st.config.save();
            }
            return Json(json!({
                "ok": true,
                "status": "done",
                "message": format!("登录成功：{uid}"),
                "account": result,
            }))
            .into_response();
        }
    }
    if sess.status == "has_code" {
        // 拿到 code，服务端异步交换 token
        let code = sess.error.clone();
        let st2 = st.clone();
        let sid2 = sid.to_string();
        let sess2 = sess.clone();
        tokio::spawn(async move {
            match crate::oauth::exchange_token(&st2.client, &sess2, &code).await {
                Ok(result) => st2.oauth.set_result(&sid2, result),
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
async fn start_callback_server(port: u16, oauth: Arc<OAuthManager>, _config: Arc<AppConfig>) {
    use axum::Router;
    use axum::extract::Query;
    use axum::routing::get;
    use std::collections::HashMap;

    async fn callback(
        Query(q): Query<HashMap<String, String>>,
        State(oauth): State<Arc<OAuthManager>>,
    ) -> Response {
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
            oauth.set_result(&state, json!({
                "uid": uid, "nickname": screen, "realm": realm,
                "token": t, "refresh_token": r,
            }));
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
            Ok(()) => html_ok(),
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

    let app = Router::new()
        .route("/authorize", get(callback))
        .with_state(oauth);
    match tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await {
        Ok(listener) => {
            eprintln!("[trae2api-rs] OAuth 回调监听: http://127.0.0.1:{port}/authorize");
            let _ = axum::serve(listener, app).await;
        }
        Err(e) => eprintln!("[trae2api-rs] OAuth 回调端口 {port} 监听失败: {e}"),
    }
}
