use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxPath, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{Html, IntoResponse, Response},
    routing::{any, delete, get, patch, post},
    Json, Router,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod relay;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 12 {
        return "••••••••".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}••••{}", head, tail)
}

/* ───────────────────────────── accounts ───────────────────────────── */

struct AccountRt {
    in_flight: usize,
    ok: u64,
    fail: u64,
    prompt: u64,
    completion: u64,
    last_used: u64,
    last_ok: u64,
    last_error: Option<String>,
    cooldown_until: u64,
    key_invalid: bool,
    consec_fail: u32,
    latency_total: u64,
}

impl Default for AccountRt {
    fn default() -> Self {
        Self {
            in_flight: 0,
            ok: 0,
            fail: 0,
            prompt: 0,
            completion: 0,
            last_used: 0,
            last_ok: 0,
            last_error: None,
            cooldown_until: 0,
            key_invalid: false,
            consec_fail: 0,
            latency_total: 0,
        }
    }
}

struct Account {
    id: String,
    name: String,
    key: String,
    enabled: bool,
    created: u64,
    rt: Mutex<AccountRt>,
}

struct InFlightGuard {
    acc: Arc<Account>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut rt) = self.acc.rt.lock() {
            rt.in_flight = rt.in_flight.saturating_sub(1);
        }
    }
}

struct Pool {
    accounts: RwLock<Vec<Arc<Account>>>,
    rr: AtomicU64,
    max_in_flight: AtomicUsize,
    cooldown_base: AtomicU64,
}

impl Pool {
    fn new() -> Self {
        Self {
            accounts: RwLock::new(Vec::new()),
            rr: AtomicU64::new(0),
            max_in_flight: AtomicUsize::new(4),
            cooldown_base: AtomicU64::new(60),
        }
    }

    fn load(&self, root: &Value) {
        let mut list: Vec<Arc<Account>> = Vec::new();
        if let Some(arr) = root.get("accounts").and_then(|v| v.as_array()) {
            for (i, a) in arr.iter().enumerate() {
                let key = a.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if key.trim().is_empty() {
                    continue;
                }
                let id = a
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("acc_{}", &hex(Sha256::digest(key.as_bytes()))[..10]));
                let name = a
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("账户 {}", i + 1));
                let enabled = a.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                let created = a.get("created").and_then(|v| v.as_u64()).unwrap_or_else(now_ms);
                list.push(Arc::new(Account {
                    id,
                    name,
                    key,
                    enabled,
                    created,
                    rt: Mutex::new(AccountRt::default()),
                }));
            }
        }
        if list.is_empty() {
            if let Some(arr) = root.get("zen_keys").and_then(|v| v.as_array()) {
                for (i, k) in arr.iter().filter_map(|v| v.as_str()).enumerate() {
                    if k.trim().is_empty() {
                        continue;
                    }
                    let id = format!("acc_{}", &hex(Sha256::digest(k.as_bytes()))[..10]);
                    list.push(Arc::new(Account {
                        id,
                        name: format!("账户 {}", i + 1),
                        key: k.to_string(),
                        enabled: true,
                        created: now_ms(),
                        rt: Mutex::new(AccountRt::default()),
                    }));
                }
            }
        }
        *self.accounts.write().unwrap() = list;
    }

    fn list(&self) -> Vec<Arc<Account>> {
        self.accounts.read().unwrap().clone()
    }

    fn get(&self, id: &str) -> Option<Arc<Account>> {
        self.accounts
            .read()
            .unwrap()
            .iter()
            .find(|a| a.id == id)
            .cloned()
    }

    fn add(&self, name: String, key: String) -> Arc<Account> {
        let id = format!(
            "acc_{}",
            &hex(Sha256::digest(format!("{}-{}-{}", key, now_ms(), self.rr.fetch_add(1, Ordering::Relaxed)).as_bytes()))[..10]
        );
        let acc = Arc::new(Account {
            id,
            name,
            key,
            enabled: true,
            created: now_ms(),
            rt: Mutex::new(AccountRt::default()),
        });
        self.accounts.write().unwrap().push(acc.clone());
        acc
    }

    fn update(&self, id: &str, name: Option<String>, key: Option<String>, enabled: Option<bool>) -> Option<Arc<Account>> {
        let mut list = self.accounts.write().unwrap();
        let pos = list.iter().position(|a| a.id == id)?;
        let acc = list[pos].clone();
        let new_acc = Arc::new(Account {
            id: acc.id.clone(),
            name: name.unwrap_or_else(|| acc.name.clone()),
            key: key.unwrap_or_else(|| acc.key.clone()),
            enabled: enabled.unwrap_or(acc.enabled),
            created: acc.created,
            rt: Mutex::new(AccountRt::default()),
        });
        list[pos] = new_acc.clone();
        Some(new_acc)
    }

    fn remove(&self, id: &str) -> bool {
        let mut list = self.accounts.write().unwrap();
        let before = list.len();
        list.retain(|a| a.id != id);
        list.len() != before
    }

    fn pick(&self, exclude: &HashSet<String>) -> Option<(Arc<Account>, InFlightGuard)> {
        let list = self.accounts.read().unwrap();
        let now = now_ms();
        let max = self.max_in_flight.load(Ordering::Relaxed).max(1);
        let mut candidates: Vec<(usize, Arc<Account>)> = Vec::new();
        let mut sleepy: Vec<(usize, Arc<Account>, u64)> = Vec::new();
        for (i, a) in list.iter().enumerate() {
            if exclude.contains(&a.id) || !a.enabled {
                continue;
            }
            let rt = a.rt.lock().unwrap();
            if rt.key_invalid || rt.in_flight >= max {
                continue;
            }
            if rt.cooldown_until > now {
                sleepy.push((i, a.clone(), rt.cooldown_until));
                continue;
            }
            candidates.push((i, a.clone()));
        }
        if candidates.is_empty() {
            // Every healthy account is cooling down: fall back to the one whose
            // cooldown expires first instead of failing the request outright.
            sleepy.sort_by_key(|(_, _, until)| *until);
            if let Some((_, acc, _)) = sleepy.into_iter().next() {
                {
                    let mut rt = acc.rt.lock().unwrap();
                    rt.in_flight += 1;
                    rt.last_used = now;
                }
                let guard = InFlightGuard { acc: acc.clone() };
                return Some((acc, guard));
            }
            return None;
        }
        let start = (self.rr.fetch_add(1, Ordering::Relaxed) as usize) % candidates.len();
        let mut best_idx = 0usize;
        let mut best_inflight = usize::MAX;
        for offset in 0..candidates.len() {
            let idx = (start + offset) % candidates.len();
            let inflight = candidates[idx].1.rt.lock().unwrap().in_flight;
            if inflight < best_inflight {
                best_inflight = inflight;
                best_idx = idx;
            }
        }
        let acc = candidates[best_idx].1.clone();
        {
            let mut rt = acc.rt.lock().unwrap();
            rt.in_flight += 1;
            rt.last_used = now;
        }
        drop(list);
        Some((acc.clone(), InFlightGuard { acc }))
    }

    fn report_success(&self, acc: &Arc<Account>, prompt: u64, completion: u64, latency_ms: u64) {
        let now = now_ms();
        let mut rt = acc.rt.lock().unwrap();
        rt.ok += 1;
        rt.consec_fail = 0;
        rt.key_invalid = false;
        rt.cooldown_until = 0;
        rt.last_ok = now;
        rt.last_used = now;
        rt.last_error = None;
        rt.prompt += prompt;
        rt.completion += completion;
        rt.latency_total += latency_ms;
    }

    fn mark_ok(&self, acc: &Arc<Account>, latency_ms: u64) {
        let mut rt = acc.rt.lock().unwrap();
        rt.consec_fail = 0;
        rt.key_invalid = false;
        rt.cooldown_until = 0;
        rt.last_error = None;
        rt.last_ok = now_ms();
        rt.latency_total += latency_ms;
    }

    fn report_failure(&self, acc: &Arc<Account>, status: u16, msg: &str) {
        let now = now_ms();
        let base = self.cooldown_base.load(Ordering::Relaxed).max(5) * 1000;
        let mut rt = acc.rt.lock().unwrap();
        rt.fail += 1;
        rt.consec_fail = rt.consec_fail.saturating_add(1);
        rt.last_used = now;
        rt.last_error = Some(msg.chars().take(400).collect());
        if status == 401 || status == 403 {
            rt.key_invalid = true;
            rt.cooldown_until = now + 3_600_000;
        } else if status == 429 {
            let mult = 1u64 << rt.consec_fail.saturating_sub(1).min(4);
            let cd = (base.saturating_mul(mult)).min(1_800_000);
            rt.cooldown_until = now + cd;
        } else if status >= 500 || status == 408 || status == 0 {
            let cd = (base / 2).max(5_000);
            rt.cooldown_until = now + cd;
        }
    }
}

fn account_view(a: &Arc<Account>) -> Value {
    let now = now_ms();
    let rt = a.rt.lock().unwrap();
    let status = if !a.enabled {
        "disabled"
    } else if rt.key_invalid {
        "invalid"
    } else if rt.cooldown_until > now {
        "cooldown"
    } else {
        "available"
    };
    let avg = if rt.ok > 0 { rt.latency_total / rt.ok } else { 0 };
    json!({
        "id": a.id,
        "name": a.name,
        "key": mask_key(&a.key),
        "enabled": a.enabled,
        "status": status,
        "in_flight": rt.in_flight,
        "ok": rt.ok,
        "fail": rt.fail,
        "prompt_tokens": rt.prompt,
        "completion_tokens": rt.completion,
        "last_used_ms": rt.last_used,
        "last_ok_ms": rt.last_ok,
        "last_error": rt.last_error,
        "cooldown_until_ms": rt.cooldown_until,
        "cooldown_remaining_s": if rt.cooldown_until > now { (rt.cooldown_until - now) / 1000 } else { 0 },
        "avg_latency_ms": avg,
        "created_ms": a.created,
        "key_invalid": rt.key_invalid
    })
}

/* ───────────────────────────── state ───────────────────────────── */

#[derive(Clone, Serialize)]
struct LogEntry {
    id: String,
    ts: u64,
    method: String,
    path: String,
    model: String,
    status: u16,
    account: String,
    duration_ms: u64,
    stream: bool,
    prompt_tokens: u64,
    completion_tokens: u64,
    error: Option<String>,
    bytes: Option<u64>,
}

struct AppState {
    cfg_path: PathBuf,
    root: RwLock<Value>,
    pool: Arc<Pool>,
    http: reqwest::Client,
    started: Instant,
    sessions: Mutex<HashMap<String, u64>>,
    logs: Mutex<VecDeque<LogEntry>>,
    total_req: AtomicU64,
    total_ok: AtomicU64,
    total_err: AtomicU64,
    total_prompt: AtomicU64,
    total_completion: AtomicU64,
    req_seq: AtomicU64,
    models: RwLock<Option<(Instant, Value)>>,
    model_meta: RwLock<Option<(Instant, std::collections::HashMap<String, Value>)>>,
    upstream: RwLock<String>,
    model_refresh: AtomicU64,
    relay: Arc<relay::Relay>,
    tail: Mutex<relay::LogTail>,
}


fn account_views(st: &AppState) -> Vec<Value> {
    let mut views: Vec<Value> = st.pool.list().iter().map(account_view).collect();
    let anon_on = st
        .root
        .read()
        .unwrap()
        .get("anonymous")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if anon_on {
        views.push(json!({
            "id": "anonymous",
            "name": "匿名通道",
            "key": "Bearer public",
            "enabled": true,
            "status": "available",
            "virtual": true,
            "in_flight": 0,
            "ok": 0,
            "fail": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "last_used_ms": 0,
            "last_ok_ms": 0,
            "last_error": null,
            "cooldown_until_ms": 0,
            "cooldown_remaining_s": 0,
            "avg_latency_ms": 0,
            "created_ms": 0,
            "key_invalid": false
        }));
    }
    views
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({"error": {"message": msg.into()}}))).into_response()
}

fn server_key_ok(st: &AppState, headers: &HeaderMap) -> bool {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
        .unwrap_or("");
    if token.is_empty() {
        return false;
    }
    let root = st.root.read().unwrap();
    root.get("server_keys")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).any(|k| k == token))
        .unwrap_or(false)
}

fn push_log(st: &AppState, entry: LogEntry) {
    let mut logs = st.logs.lock().unwrap();
    logs.push_back(entry);
    while logs.len() > 600 {
        logs.pop_front();
    }
}

fn next_req_id(st: &AppState) -> String {
    let seq = st.req_seq.fetch_add(1, Ordering::Relaxed);
    format!("req_{:x}{:04x}", now_ms(), seq % 0xffff)
}

fn parse_usage(bytes: &Bytes) -> (u64, u64) {
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        let u = &v["usage"];
        let p = u["prompt_tokens"]
            .as_u64()
            .or_else(|| u["input_tokens"].as_u64())
            .unwrap_or(0);
        let c = u["completion_tokens"]
            .as_u64()
            .or_else(|| u["output_tokens"].as_u64())
            .unwrap_or(0);
        (p, c)
    } else {
        (0, 0)
    }
}

fn relay_url(st: &AppState, path: &str, query: &str) -> String {
    format!("http://{}{}{}", st.relay.api_listen, path, query)
}

fn model_is_free(m: &Value) -> bool {
    if let Some(id) = m["id"].as_str() {
        if id.to_lowercase().contains("free") {
            return true;
        }
    }
    let c = &m["cost"];
    let inp = c["input"].as_f64();
    let out = c["output"].as_f64();
    inp == Some(0.0) && out == Some(0.0)
}

async fn fetch_models(st: &AppState, force: bool) -> Result<Value, (StatusCode, String)> {
    let refresh = st.model_refresh.load(Ordering::Relaxed);
    if !force {
        if let Some((t, v)) = st.models.read().unwrap().clone() {
            if t.elapsed().as_secs() < refresh {
                return Ok(v);
            }
        }
    }
    let url = relay_url(st, "/v1/models", "");
    match st
        .http
        .get(&url)
        .header("authorization", format!("Bearer {}", st.relay.server_key))
        .header("accept", "application/json")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => match r.json::<Value>().await {
            Ok(mut v) => {
                // 只保留免费模型
                if let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
                    let kept: Vec<Value> = arr.iter().filter(|m| model_is_free(m)).cloned().collect();
                    v["data"] = Value::Array(kept);
                }
                let n = v["data"].as_array().map(|a| a.len()).unwrap_or(0);
                if n > 0 {
                    *st.models.write().unwrap() = Some((Instant::now(), v.clone()));
                }
                Ok(v)
            }
            Err(e) => Err((StatusCode::BAD_GATEWAY, format!("invalid relay response: {}", e))),
        },
        Ok(r) => {
            let code = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            let short: String = text.chars().take(200).collect();
            Err((
                StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
                format!("relay HTTP {}: {}", code, short),
            ))
        }
        Err(e) => Err((StatusCode::BAD_GATEWAY, format!("relay error: {}", e))),
    }
}

/* ───────────────────────────── API proxy ───────────────────────────── */

async fn proxy(
    State(st): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !server_key_ok(&st, &headers) {
        return json_error(StatusCode::UNAUTHORIZED, "invalid api key");
    }
    let path = uri.path().to_string();
    if method == Method::GET && path == "/v1/models" {
        return match fetch_models(&st, false).await {
            Ok(v) => Json(v).into_response(),
            Err((code, msg)) => json_error(code, msg),
        };
    }
    let rest = path.strip_prefix("/v1").unwrap_or("").to_string();
    if rest.is_empty() {
        return json_error(StatusCode::NOT_FOUND, "not found");
    }
    let query = uri.query().map(|q| format!("?{}", q)).unwrap_or_default();
    let url = relay_url(&st, &format!("/v1{}", rest), &query);
    let req_id = next_req_id(&st);
    st.total_req.fetch_add(1, Ordering::Relaxed);

    let mut rb = st
        .http
        .request(method.clone(), &url)
        .header("authorization", format!("Bearer {}", st.relay.server_key));
    for h in [
        "content-type",
        "accept",
        "anthropic-version",
        "anthropic-beta",
        "openai-beta",
        "user-agent",
    ] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            rb = rb.header(h, v);
        }
    }
    match rb.body(body).send().await {
        Ok(resp) => {
            let status = resp.status();
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            if status.is_success() {
                st.total_ok.fetch_add(1, Ordering::Relaxed);
                let s = resp.bytes_stream().map(|item| {
                    item.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
                });
                let mut out = Response::new(Body::from_stream(s));
                *out.status_mut() = status;
                if let Ok(v) = HeaderValue::from_str(&ct) {
                    out.headers_mut().insert(header::CONTENT_TYPE, v);
                }
                if let Ok(v) = HeaderValue::from_str(&req_id) {
                    out.headers_mut().insert("x-request-id", v);
                }
                out
            } else {
                st.total_err.fetch_add(1, Ordering::Relaxed);
                let bytes = resp.bytes().await.unwrap_or_default();
                let mut out = Response::new(Body::from(bytes));
                *out.status_mut() = status;
                if let Ok(v) = HeaderValue::from_str(&ct) {
                    out.headers_mut().insert(header::CONTENT_TYPE, v);
                }
                if let Ok(v) = HeaderValue::from_str(&req_id) {
                    out.headers_mut().insert("x-request-id", v);
                }
                out
            }
        }
        Err(e) => {
            st.total_err.fetch_add(1, Ordering::Relaxed);
            json_error(StatusCode::BAD_GATEWAY, format!("relay unreachable: {}", e))
        }
    }
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

/* ───────────────────────────── admin helpers ───────────────────────────── */

fn session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(t) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
            if !t.trim().is_empty() {
                return Some(t.trim().to_string());
            }
        }
    }
    if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some(rest) = part.strip_prefix("relay_session=") {
                if !rest.is_empty() {
                    return Some(rest.to_string());
                }
            }
        }
    }
    None
}

fn auth_ok(st: &AppState, headers: &HeaderMap) -> bool {
    let Some(tok) = session_token(headers) else {
        return false;
    };
    let sessions = st.sessions.lock().unwrap();
    sessions.get(&tok).map(|exp| *exp > now_ms()).unwrap_or(false)
}

fn auth_guard(st: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if auth_ok(st, headers) {
        Ok(())
    } else {
        Err(json_error(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

fn verify_login(root: &Value, user: &str, pass: &str) -> bool {
    let w = &root["webui"];
    let cfg_user = w.get("username").and_then(|v| v.as_str()).unwrap_or("admin");
    if cfg_user != user {
        return false;
    }
    if let Some(hash) = w.get("password_hash").and_then(|v| v.as_str()) {
        if !hash.is_empty() {
            if let Ok(parsed) = PasswordHash::new(hash) {
                if Argon2::default()
                    .verify_password(pass.as_bytes(), &parsed)
                    .is_ok()
                {
                    return true;
                }
            }
        }
    }
    if let Some(plain) = w.get("password").and_then(|v| v.as_str()) {
        if !plain.is_empty() && plain == pass {
            return true;
        }
    }
    false
}

fn persist_accounts(st: &AppState) {
    let accs = st.pool.list();
    let arr: Vec<Value> = accs
        .iter()
        .map(|a| {
            json!({
                "id": a.id,
                "name": a.name,
                "key": a.key,
                "enabled": a.enabled,
                "created": a.created
            })
        })
        .collect();
    let keys: Vec<Value> = accs
        .iter()
        .filter(|a| a.enabled)
        .map(|a| json!(a.key))
        .collect();
    {
        let mut root = st.root.write().unwrap();
        root["accounts"] = Value::Array(arr);
        root["zen_keys"] = Value::Array(keys);
    }
    let _ = save_config(st).map_err(|e| eprintln!("config save failed: {}", e));
}

fn save_config(st: &AppState) -> Result<(), String> {
    let root = st.root.read().unwrap().clone();
    let s = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    let tmp = st.cfg_path.with_extension("json.tmp");
    std::fs::write(&tmp, s).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &st.cfg_path).map_err(|e| e.to_string())?;
    Ok(())
}

/* ───────────────────────────── admin handlers ───────────────────────────── */

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

fn issue_session(st: &AppState, username: &str) -> Response {
    let seq = st.req_seq.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(format!("{}-{}-{}", now_ms(), std::process::id(), seq).as_bytes());
    let token = hex(&h.finalize());
    let ttl_min = {
        let root = st.root.read().unwrap();
        root["webui"]["session_ttl_minutes"].as_u64().unwrap_or(720)
    };
    st.sessions
        .lock()
        .unwrap()
        .insert(token.clone(), now_ms() + ttl_min * 60_000);
    let mut out = Json(json!({"token": token, "username": username})).into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "relay_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        token,
        ttl_min * 60
    )) {
        out.headers_mut().insert(header::SET_COOKIE, v);
    }
    out
}

async fn api_login(State(st): State<Arc<AppState>>, Json(body): Json<LoginReq>) -> Response {
    let ok = {
        let root = st.root.read().unwrap();
        verify_login(&root, &body.username, &body.password)
    };
    if !ok {
        return json_error(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    }
    issue_session(&st, &body.username)
}

async fn api_auto_login(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let (enabled, username) = {
        let root = st.root.read().unwrap();
        (
            root["webui"]["auto_login"].as_bool().unwrap_or(false),
            root["webui"]["username"]
                .as_str()
                .unwrap_or("admin")
                .to_string(),
        )
    };
    if !enabled {
        return json_error(StatusCode::NOT_FOUND, "auto login disabled");
    }
    if !addr.ip().is_loopback() {
        return json_error(StatusCode::FORBIDDEN, "auto login is loopback only");
    }
    issue_session(&st, &username)
}

async fn api_logout(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(tok) = session_token(&headers) {
        st.sessions.lock().unwrap().remove(&tok);
    }
    Json(json!({"ok": true})).into_response()
}

async fn api_overview(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    tail_relay_log(&st);
    let views = account_views(&st);
    let count = |s: &str| views.iter().filter(|v| v["status"] == s).count();
    let model_count = match fetch_models(&st, false).await {
        Ok(v) => v["data"].as_array().map(|a| a.len()).unwrap_or(0),
        Err(_) => 0,
    };
    let recent: Vec<Value> = st
        .logs
        .lock()
        .unwrap()
        .iter()
        .rev()
        .take(8)
        .filter_map(|e| serde_json::to_value(e).ok())
        .collect();
    Json(json!({
        "version": VERSION,
        "uptime_s": st.started.elapsed().as_secs(),
        "accounts": views,
        "summary": {
            "total": views.len(),
            "available": count("available"),
            "cooldown": count("cooldown"),
            "invalid": count("invalid"),
            "disabled": count("disabled")
        },
        "requests": st.total_req.load(Ordering::Relaxed),
        "success": st.total_ok.load(Ordering::Relaxed),
        "errors": st.total_err.load(Ordering::Relaxed),
        "prompt_tokens": st.total_prompt.load(Ordering::Relaxed),
        "completion_tokens": st.total_completion.load(Ordering::Relaxed),
        "models": model_count,
        "recent": recent
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AddAccountReq {
    name: Option<String>,
    key: String,
}

async fn api_accounts(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    tail_relay_log(&st);
    let views = account_views(&st);
    Json(json!({"accounts": views})).into_response()
}

async fn api_account_add(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<AddAccountReq>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    let key = body.key.trim().to_string();
    if key.len() < 10 {
        return json_error(StatusCode::BAD_REQUEST, "密钥格式无效");
    }
    if st.pool.list().iter().any(|a| a.key == key) {
        return json_error(StatusCode::CONFLICT, "该密钥已存在");
    }
    let idx = st.pool.list().len() + 1;
    let name = body
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("账户 {}", idx));
    let acc = st.pool.add(name, key);
    persist_accounts(&st);
    restart_relay(&st);
    Json(json!({"account": account_view(&acc)})).into_response()
}

#[derive(Deserialize)]
struct PatchAccountReq {
    name: Option<String>,
    key: Option<String>,
    enabled: Option<bool>,
}

async fn api_account_patch(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
    Json(body): Json<PatchAccountReq>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    if let Some(k) = &body.key {
        if k.trim().len() < 10 {
            return json_error(StatusCode::BAD_REQUEST, "密钥格式无效");
        }
    }
    let name = body.name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    match st
        .pool
        .update(&id, name, body.key.map(|s| s.trim().to_string()), body.enabled)
    {
        Some(acc) => {
            persist_accounts(&st);
            restart_relay(&st);
            Json(json!({"account": account_view(&acc)})).into_response()
        }
        None => json_error(StatusCode::NOT_FOUND, "账户不存在"),
    }
}

async fn api_account_delete(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    if st.pool.remove(&id) {
        persist_accounts(&st);
        restart_relay(&st);
        Json(json!({"ok": true})).into_response()
    } else {
        json_error(StatusCode::NOT_FOUND, "账户不存在")
    }
}

async fn api_account_test(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    if st.pool.get(&id).is_none() {
        return json_error(StatusCode::NOT_FOUND, "账户不存在");
    }
    let url = relay_url(&st, "/v1/models", "");
    let t0 = Instant::now();
    match st
        .http
        .get(&url)
        .header("authorization", format!("Bearer {}", st.relay.server_key))
        .header("accept", "application/json")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let v: Value = r.json().await.unwrap_or(json!({}));
            Json(json!({
                "ok": true,
                "status": 200,
                "latency_ms": t0.elapsed().as_millis() as u64,
                "models": v["data"].as_array().map(|a| a.len()).unwrap_or(0)
            }))
            .into_response()
        }
        Ok(r) => {
            let code = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            Json(json!({"ok": false, "status": code, "error": text.chars().take(200).collect::<String>()}))
                .into_response()
        }
        Err(e) => Json(json!({"ok": false, "status": 0, "error": e.to_string()})).into_response(),
    }
}

async fn fetch_upstream_meta(st: &AppState) -> std::collections::HashMap<String, Value> {
    if let Some((t, map)) = st.model_meta.read().unwrap().clone() {
        if t.elapsed().as_secs() < 300 {
            return map;
        }
    }
    let base = st.upstream.read().unwrap().clone();
    let key = st
        .pool
        .list()
        .into_iter()
        .find(|a| a.enabled)
        .map(|a| a.key.clone())
        .unwrap_or_default();
    if key.is_empty() {
        return std::collections::HashMap::new();
    }
    let url = format!("{}/v1/models", base.trim_end_matches('/'));
    let resp = st
        .http
        .get(&url)
        .header("authorization", format!("Bearer {}", key))
        .header("accept", "application/json")
        .send()
        .await;
    if let Ok(r) = resp {
        if r.status().is_success() {
            if let Ok(v) = r.json::<Value>().await {
                let mut map = std::collections::HashMap::new();
                if let Some(arr) = v["data"].as_array() {
                    for m in arr {
                        if let Some(id) = m["id"].as_str() {
                            map.insert(id.to_string(), m.clone());
                        }
                    }
                }
                *st.model_meta.write().unwrap() = Some((Instant::now(), map.clone()));
                return map;
            }
        }
    }
    std::collections::HashMap::new()
}

async fn api_models(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    match fetch_models(&st, false).await {
        Ok(v) => {
            let meta = fetch_upstream_meta(&st).await;
            let data = v["data"].as_array().cloned().unwrap_or_default();
            let models: Vec<Value> = data
                .iter()
                .map(|m| {
                    let id = m["id"].as_str().unwrap_or("-").to_string();
                    let mm = meta.get(&id);
                    let ctx = m["context_window"]
                        .as_u64()
                        .or_else(|| m["context_length"].as_u64())
                        .unwrap_or(0);
                    let max_out = m["max_output"].as_u64().unwrap_or(0);
                    let cost = m["cost"].clone();
                    json!({
                        "id": id,
                        "name": mm.and_then(|x| x["name"].as_str()).unwrap_or(&id),
                        "description": mm.and_then(|x| x["description"].as_str()).unwrap_or(""),
                        "family": mm.and_then(|x| x["family"].as_str()).unwrap_or(""),
                        "release_date": mm.and_then(|x| x["release_date"].as_str()).unwrap_or(""),
                        "knowledge": mm.and_then(|x| x["knowledge"].as_str()).unwrap_or(""),
                        "context_window": ctx,
                        "max_output": max_out,
                        "max_input": m["max_input"].as_u64().unwrap_or(0),
                        "cost": { "input": cost["input"].as_f64().unwrap_or(0.0), "output": cost["output"].as_f64().unwrap_or(0.0) },
                        "reasoning": m["reasoning"].as_bool().unwrap_or(false),
                        "tool_call": m["tool_call"].as_bool().unwrap_or(false),
                        "structured_output": m["structured_output"].as_bool().unwrap_or(false),
                        "input_modalities": m["metadata"]["input_modalities"],
                        "output_modalities": m["metadata"]["output_modalities"],
                        "supported_endpoints": m["supported_endpoints"],
                        "reasoning_efforts": m["reasoning_efforts"],
                        "default_reasoning_effort": m["default_reasoning_effort"],
                        "native_protocol": m["native_protocol"],
                        "owned_by": m["owned_by"],
                        "created": m["created"]
                    })
                })
                .collect();
            let mut models = models;
            models.sort_by(|a, b| {
                b["context_window"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["context_window"].as_u64().unwrap_or(0))
            });
            Json(json!({"models": models})).into_response()
        }
        Err((code, msg)) => json_error(code, msg),
    }
}

async fn api_keys(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    let keys = {
        let root = st.root.read().unwrap();
        root["server_keys"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let masked: Vec<Value> = keys
        .iter()
        .filter_map(|v| v.as_str())
        .map(|k| {
            json!({
                "key": k,
                "masked": mask_key(k),
                "prefix": k.chars().take(8).collect::<String>()
            })
        })
        .collect();
    Json(json!({"keys": masked})).into_response()
}

#[derive(Deserialize)]
struct AddKeyReq {
    key: Option<String>,
}

fn random_key() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut out = String::from("sk-local-");
    let mut seed = format!("{}-{}-{}", now_ms(), SEQ.fetch_add(1, Ordering::Relaxed), std::process::id());
    for _ in 0..4 {
        let d = Sha256::digest(seed.as_bytes());
        out.push_str(&hex(&d));
        seed = hex(&d);
    }
    out.truncate(8 + 32);
    out
}

async fn api_key_add(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<AddKeyReq>>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    let key = body
        .and_then(|Json(b)| b.key)
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 8)
        .unwrap_or_else(random_key);
    {
        let mut root = st.root.write().unwrap();
        if let Some(arr) = root["server_keys"].as_array_mut() {
            arr.push(json!(key));
        } else {
            root["server_keys"] = json!([key]);
        }
    }
    let _ = save_config(&st);
    Json(json!({"ok": true, "key": key})).into_response()
}

async fn api_key_delete(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxPath(idx): AxPath<usize>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    let mut root = st.root.write().unwrap();
    let Some(arr) = root["server_keys"].as_array_mut() else {
        return json_error(StatusCode::NOT_FOUND, "密钥不存在");
    };
    if arr.len() <= 1 {
        return json_error(StatusCode::BAD_REQUEST, "至少保留一个 API Key");
    }
    if idx >= arr.len() {
        return json_error(StatusCode::NOT_FOUND, "密钥不存在");
    }
    arr.remove(idx);
    drop(root);
    let _ = save_config(&st);
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct LogsQuery {
    limit: Option<usize>,
}

async fn api_logs(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    tail_relay_log(&st);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let logs: Vec<Value> = st
        .logs
        .lock()
        .unwrap()
        .iter()
        .rev()
        .take(limit)
        .filter_map(|e| serde_json::to_value(e).ok())
        .collect();
    Json(json!({"logs": logs})).into_response()
}

async fn api_settings_get(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    let root = st.root.read().unwrap();
    let base = st.upstream.read().unwrap().clone();
    Json(json!({
        "upstream_base": base,
        "max_in_flight": st.pool.max_in_flight.load(Ordering::Relaxed),
        "cooldown_seconds": st.pool.cooldown_base.load(Ordering::Relaxed),
        "refresh_seconds": st.model_refresh.load(Ordering::Relaxed),
        "max_attempts": root["retry"]["max_attempts"].as_u64().unwrap_or(3),
        "listen": root["listen"].as_str().unwrap_or("127.0.0.1:8080"),
        "web_listen": root["webui"]["listen"].as_str().unwrap_or("127.0.0.1:8081"),
        "username": root["webui"]["username"].as_str().unwrap_or("admin"),
        "version": VERSION
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SettingsReq {
    upstream_base: Option<String>,
    max_in_flight: Option<u64>,
    cooldown_seconds: Option<u64>,
    refresh_seconds: Option<u64>,
    max_attempts: Option<u64>,
}

async fn api_settings_put(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SettingsReq>,
) -> Response {
    if let Err(r) = auth_guard(&st, &headers) {
        return r;
    }
    let mut new_base: Option<String> = None;
    if let Some(base) = body.upstream_base {
        let base = base.trim().trim_end_matches('/').to_string();
        if !base.starts_with("http://") && !base.starts_with("https://") {
            return json_error(StatusCode::BAD_REQUEST, "上游地址必须以 http:// 或 https:// 开头");
        }
        new_base = Some(base);
    }
    if let Some(v) = body.max_in_flight {
        st.pool
            .max_in_flight
            .store(v.clamp(1, 64) as usize, Ordering::Relaxed);
    }
    if let Some(v) = body.cooldown_seconds {
        st.pool
            .cooldown_base
            .store(v.clamp(5, 3600), Ordering::Relaxed);
    }
    if let Some(v) = body.refresh_seconds {
        st.model_refresh
            .store(v.clamp(10, 86400), Ordering::Relaxed);
    }
    {
        let mut root = st.root.write().unwrap();
        if let Some(b) = &new_base {
            if !root["upstream"].is_object() {
                root["upstream"] = json!({});
            }
            root["upstream"]["zen"] = json!(b);
            root["prefer"] = json!("zen");
        }
        if let Some(v) = body.max_attempts {
            if !root["retry"].is_object() {
                root["retry"] = json!({});
            }
            root["retry"]["max_attempts"] = json!(v.clamp(1, 8));
        }
    }
    if let Some(b) = new_base {
        *st.upstream.write().unwrap() = b;
    }
    let _ = save_config(&st);
    restart_relay(&st);
    Json(json!({"ok": true})).into_response()
}

async fn index() -> Html<&'static str> {
    Html(include_str!("../assets/index.html"))
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

/* ────── relay log tail: per-account stats and request log from the relay ────── */

fn account_name_for_key_id(st: &AppState, key_id: &str) -> Option<String> {
    let list = st.pool.list();
    for a in list.iter() {
        if !key_id.is_empty() && a.key.ends_with(key_id) {
            return Some(a.name.clone());
        }
    }
    None
}

fn tail_relay_log(st: &AppState) {
    let lines = {
        let mut guard = st.tail.lock().unwrap();
        guard.read_new(&st.relay.log_path)
    };
    if lines.is_empty() {
        return;
    }
    for v in lines {
        let ev = v.get("event").and_then(|x| x.as_str()).unwrap_or("");
        if ev != "request_routed" {
            continue;
        }
        let key_id = v.get("key_id").and_then(|x| x.as_str()).unwrap_or("");
        let ts = v
            .get("time")
            .and_then(|x| x.as_str())
            .map(relay::parse_rfc3339_ms)
            .unwrap_or_else(now_ms);
        let status = v.get("status").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
        let ok = status > 0 && status < 400;
        let in_tok = v.get("in").and_then(|x| x.as_u64()).unwrap_or(0);
        let out_tok = v.get("out").and_then(|x| x.as_u64()).unwrap_or(0);
        let dur = v.get("duration_ms").and_then(|x| x.as_u64()).unwrap_or(0);
        let account = if key_id == "anonymous" {
            "匿名通道".to_string()
        } else {
            account_name_for_key_id(st, key_id)
                .unwrap_or_else(|| if key_id.is_empty() { "-".into() } else { key_id.to_string() })
        };
        if key_id != "anonymous" {
            if let Some(acc) = st.pool.list().into_iter().find(|a| a.key.ends_with(key_id)) {
                if let Ok(mut rt) = acc.rt.lock() {
                    if ok {
                        rt.ok += 1;
                        rt.prompt += in_tok;
                        rt.completion += out_tok;
                        rt.latency_total += dur;
                        rt.last_ok = ts;
                        rt.last_error = None;
                    } else {
                        rt.fail += 1;
                        rt.last_error = v
                            .get("tail")
                            .and_then(|x| x.as_str())
                            .map(|x| x.chars().take(200).collect::<String>());
                    }
                    rt.last_used = ts;
                }
            }
        }
        st.total_prompt.fetch_add(in_tok, Ordering::Relaxed);
        st.total_completion.fetch_add(out_tok, Ordering::Relaxed);
        let entry = LogEntry {
            id: v.get("request_id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ts,
            method: v.get("method").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            path: v.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            model: v.get("model").and_then(|x| x.as_str()).unwrap_or("-").to_string(),
            status,
            account,
            duration_ms: dur,
            stream: v.get("stream").and_then(|x| x.as_bool()).unwrap_or(false),
            prompt_tokens: in_tok,
            completion_tokens: out_tok,
            error: if ok {
                None
            } else {
                v.get("tail").and_then(|x| x.as_str()).map(|x| x.chars().take(200).collect())
            },
            bytes: None,
        };
        push_log(st, entry);
    }
}

fn restart_relay(st: &AppState) {
    let keys: Vec<String> = st
        .pool
        .list()
        .iter()
        .filter(|a| a.enabled)
        .map(|a| a.key.clone())
        .collect();
    let base = st.root.read().unwrap().clone();
    match st.relay.restart(&base, &keys) {
        Ok(()) => eprintln!("relay restarted with {} key(s)", keys.len()),
        Err(e) => eprintln!("relay restart failed: {}", e),
    }
}

/* ───────────────────────────── main ───────────────────────────── */

fn parse_args() -> (String, Option<String>, Option<String>) {
    let args: Vec<String> = std::env::args().collect();
    let mut config = "config.json".to_string();
    let mut listen = None;
    let mut web_listen = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-config" | "--config" => {
                if i + 1 < args.len() {
                    config = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-listen" | "--listen" => {
                if i + 1 < args.len() {
                    listen = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-web-listen" | "--web-listen" => {
                if i + 1 < args.len() {
                    web_listen = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    (config, listen, web_listen)
}

#[tokio::main]
async fn main() {
    let (config_path, listen_override, web_override) = parse_args();
    let cfg_path = PathBuf::from(&config_path);
    let raw = match std::fs::read_to_string(&cfg_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("无法读取配置 {}: {}", cfg_path.display(), e);
            std::process::exit(1);
        }
    };
    let mut root: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("配置解析失败: {}", e);
            std::process::exit(1);
        }
    };
    if !root.is_object() {
        eprintln!("配置必须是 JSON 对象");
        std::process::exit(1);
    }

    let mut changed = false;
    // Remove legacy wording/channel fields from configuration.
    if let Some(obj) = root.as_object_mut() {
        if obj.remove("go_keys").is_some() {
            changed = true;
        }
    }
    if let Some(up) = root.get_mut("upstream").and_then(|v| v.as_object_mut()) {
        if up.remove("go").is_some() {
            changed = true;
        }
    }
    if root.get("prefer").and_then(|v| v.as_str()) == Some("go") {
        root["prefer"] = json!("zen");
        changed = true;
    }

    // Migrate legacy key array into explicit accounts.
    let has_accounts = root
        .get("accounts")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if !has_accounts {
        let keys: Vec<String> = root
            .get("zen_keys")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        if !keys.is_empty() {
            let arr: Vec<Value> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    json!({
                        "id": format!("acc_{}", &hex(Sha256::digest(k.as_bytes()))[..10]),
                        "name": format!("账户 {}", i + 1),
                        "key": k,
                        "enabled": true,
                        "created": now_ms()
                    })
                })
                .collect();
            root["accounts"] = Value::Array(arr);
            changed = true;
        }
    }

    let listen = listen_override
        .or_else(|| root.get("listen").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let web_listen = web_override
        .or_else(|| {
            root.get("webui")
                .and_then(|w| w.get("listen"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "0.0.0.0:8081".to_string());
    let upstream_base = root["upstream"]["zen"]
        .as_str()
        .unwrap_or("https://opencode.ai/zen")
        .trim_end_matches('/')
        .to_string();
    let max_in_flight = root["pool"]["max_in_flight"].as_u64().unwrap_or(4);
    let cooldown = root["pool"]["cooldown_seconds"].as_u64().unwrap_or(60);
    let refresh = root["models"]["refresh_seconds"].as_u64().unwrap_or(300);

    let pool = Arc::new(Pool::new());
    pool.max_in_flight
        .store(max_in_flight.clamp(1, 64) as usize, Ordering::Relaxed);
    pool.cooldown_base
        .store(cooldown.clamp(5, 3600), Ordering::Relaxed);
    pool.load(&root);

    let explicit_proxy = root
        .get("proxies")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .find(|s| s.starts_with("http://") || s.starts_with("https://") || s.starts_with("socks5://"))
                .map(|s| s.to_string())
        })
        .unwrap_or(None);
    let mut client_builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(32);
    client_builder = match explicit_proxy {
        Some(proxy) => match reqwest::Proxy::all(&proxy) {
            Ok(p) => client_builder.proxy(p),
            Err(_) => client_builder.no_proxy(),
        },
        None => client_builder.no_proxy(),
    };
    let http = client_builder.build().expect("build http client");

    let relay_cfg_path = root["relay"]["config"]
        .as_str()
        .map(|s| s.to_string())
        .unwrap_or_else(|| cfg_path.with_file_name("relay.config.json").to_string_lossy().to_string());
    let relay_bin = root["relay"]["binary"]
        .as_str()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "opencode2api".to_string());
    let relay_api = root["relay"]["listen"]
        .as_str()
        .unwrap_or("127.0.0.1:18080")
        .to_string();
    let relay_web = root["relay"]["web_listen"]
        .as_str()
        .unwrap_or("127.0.0.1:18081")
        .to_string();
    let relay_key = root["relay"]["server_key"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(random_key);
    let relay_log = root["relay"]["log"]
        .as_str()
        .map(|s| s.to_string())
        .unwrap_or_else(|| cfg_path.with_file_name("relay.log").to_string_lossy().to_string());
    let relay_stdout = cfg_path.with_file_name("relay.stdout.log").to_string_lossy().to_string();
    let relay = Arc::new(relay::Relay::new(
        PathBuf::from(relay_bin),
        PathBuf::from(relay_cfg_path),
        relay_api,
        relay_web,
        relay_key,
        PathBuf::from(relay_log),
        PathBuf::from(relay_stdout),
    ));

    let st = Arc::new(AppState {
        cfg_path: cfg_path.clone(),
        root: RwLock::new(root),
        pool: pool.clone(),
        http,
        started: Instant::now(),
        sessions: Mutex::new(HashMap::new()),
        logs: Mutex::new(VecDeque::new()),
        total_req: AtomicU64::new(0),
        total_ok: AtomicU64::new(0),
        total_err: AtomicU64::new(0),
        total_prompt: AtomicU64::new(0),
        total_completion: AtomicU64::new(0),
        req_seq: AtomicU64::new(1),
        models: RwLock::new(None),
        model_meta: RwLock::new(None),
        upstream: RwLock::new(upstream_base),
        model_refresh: AtomicU64::new(refresh.clamp(10, 86400)),
        relay: relay.clone(),
        tail: Mutex::new(relay::LogTail::new()),
    });

    if changed {
        let backup = cfg_path.with_extension("json.pre-rs.bak");
        if !backup.exists() {
            let _ = std::fs::copy(&cfg_path, &backup);
        }
        persist_accounts(&st);
    }

    restart_relay(&st);
    {
        // wait briefly for the relay to bind its loopback port
        let probe = format!("http://{}/v1/models", st.relay.api_listen);
        for _ in 0..40 {
            if st
                .http
                .get(&probe)
                .header("authorization", format!("Bearer {}", st.relay.server_key))
                .send()
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    let api_app = Router::new()
        .route("/v1", any(proxy))
        .route("/v1/{*rest}", any(proxy))
        .route("/healthz", get(healthz))
        .with_state(st.clone())
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024));

    let web_app = Router::new()
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/favicon.ico", get(favicon))
        .route("/api/login", post(api_login))
        .route("/api/auto_login", post(api_auto_login))
        .route("/api/logout", post(api_logout))
        .route("/api/overview", get(api_overview))
        .route("/api/accounts", get(api_accounts).post(api_account_add))
        .route(
            "/api/accounts/{id}",
            patch(api_account_patch).delete(api_account_delete),
        )
        .route("/api/accounts/{id}/test", post(api_account_test))
        .route("/api/models", get(api_models))
        .route("/api/keys", get(api_keys))
        .route("/api/keys/add", post(api_key_add))
        .route("/api/keys/{idx}", delete(api_key_delete))
        .route("/api/logs", get(api_logs))
        .route("/api/settings", get(api_settings_get).put(api_settings_put))
        .with_state(st.clone());

    {
        let st_w = st.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if !st_w.relay.alive() {
                    eprintln!("relay child exited; restarting");
                    restart_relay(&st_w);
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        });
    }

    let api_listener = match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("API 监听 {} 失败: {}", listen, e);
            std::process::exit(1);
        }
    };
    let web_listener = match tokio::net::TcpListener::bind(&web_listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("控制台监听 {} 失败: {}", web_listen, e);
            std::process::exit(1);
        }
    };
    eprintln!(
        "opencode2api-rs {} listening api={} web={} accounts={}",
        VERSION,
        listen,
        web_listen,
        st.pool.list().len()
    );
    let a = tokio::spawn(async move {
        if let Err(e) = axum::serve(api_listener, api_app).await {
            eprintln!("api server error: {}", e);
        }
    });
    let b = tokio::spawn(async move {
        if let Err(e) = axum::serve(
            web_listener,
            web_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            eprintln!("web server error: {}", e);
        }
    });
    let _ = tokio::join!(a, b);
}
