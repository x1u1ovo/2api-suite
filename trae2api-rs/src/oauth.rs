//! Trae 浏览器 OAuth 登录（PKCE + 本地回调 + ExchangeToken）。

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const CLIENT_ID: &str = "ono9krqynydwx5";
const PLUGIN_VERSION: &str = "2.3.102387";
const CALLBACK_PATH: &str = "/authorize";
const EXCHANGE_PATH: &str = "/trae/api/v3/oauth/ExchangeToken";
const AUTH_URLS: [(&str, &str); 2] = [
    ("cn", "https://www.trae.cn/authorization"),
    ("intl", "https://www.trae.ai/authorization"),
];
const API_HOSTS: [(&str, &str); 2] = [
    ("cn", "https://api.trae.cn"),
    ("intl", "https://grow-normal.trae.ai"),
];

#[derive(Debug, Clone)]
pub struct OAuthSession {
    pub state: String,
    pub verifier: String,
    pub realm: String,
    pub redirect_uri: String,
    pub auth_url: String,
    pub machine_id: String,
    pub device_id: String,
    pub public_key_pem: String,
    pub private_key_pem: String,
    pub status: String,
    pub error: String,
}

/// 生成 P-256 设备密钥对（SPKI 公钥 PEM + PKCS8 私钥 PEM），用于 Device proof。
fn generate_device_key() -> (String, String) {
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    let signing = SigningKey::random(&mut rand::rngs::OsRng);
    let verifying = signing.verifying_key();
    let public_pem = verifying
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .unwrap_or_default();
    let private_pem = signing
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .map(|p| p.to_string())
        .unwrap_or_default();
    (public_pem, private_pem)
}

pub struct OAuthManager {
    pub sessions: Mutex<HashMap<String, OAuthSession>>,
    pub results: Mutex<HashMap<String, Value>>,
}

impl OAuthManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            results: Mutex::new(HashMap::new()),
        }
    }

    /// 发起授权：生成 PKCE + 本地回调端口，返回授权 URL 和会话 id。
    #[allow(dead_code)]
    pub fn start(&self, realm: &str, callback_port: u16) -> Result<OAuthSession, String> {
        self.start_with_device(realm, callback_port, "", "")
    }

    /// 发起授权，可复用已有 device_id / machine_id（避免设备数上限）。
    /// 传空字符串则随机生成新设备。
    pub fn start_with_device(
        &self,
        realm: &str,
        callback_port: u16,
        reuse_device_id: &str,
        reuse_machine_id: &str,
    ) -> Result<OAuthSession, String> {
        let state = random_hex(16);
        let verifier = random_urlsafe(32);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        let machine_id = if reuse_machine_id.is_empty() {
            random_hex(16)
        } else {
            reuse_machine_id.to_string()
        };
        // CN 版 device_id 是 16 位纯数字（首位 1-9），INTL 是 19 位。
        let digits = if realm == "cn" { 16 } else { 19 };
        let device_id = if reuse_device_id.is_empty() {
            random_numeric_id(digits)
        } else {
            reuse_device_id.to_string()
        };
        let (public_key_pem, private_key_pem) = generate_device_key();
        let redirect_uri = format!("http://127.0.0.1:{callback_port}{CALLBACK_PATH}");
        let auth_base = AUTH_URLS
            .iter()
            .find(|(r, _)| *r == realm)
            .map(|(_, u)| *u)
            .ok_or_else(|| format!("不支持的 realm: {realm}"))?;
        let app_version = if realm == "cn" { "3.4.18" } else { "3.6.2" };

        let params = [
            ("client_id", CLIENT_ID.to_string()),
            ("login_version", "1".into()),
            ("auth_from", "trae".into()),
            ("login_channel", "native_ide".into()),
            ("plugin_version", PLUGIN_VERSION.into()),
            ("auth_type", "local".into()),
            ("hide_saas_login", "true".into()),
            // redirect=0：授权页展示「登录并打开 TRAE」同意页，点击后浏览器 302 回本地回调
            // （redirect=1 是 CLI/IDE 轮询模式，页面只显示“登录成功”且永不回调本地监听，
            //   会导致面板一直 pending、账号加不进去）。
            ("redirect", "0".into()),
            ("login_trace_id", state.clone()),
            ("auth_callback_url", redirect_uri.clone()),
            ("machine_id", machine_id.clone()),
            ("device_id", device_id.clone()),
            ("x_device_id", device_id.clone()),
            ("x_machine_id", machine_id.clone()),
            ("x_device_type", "linux".into()),
            ("x_device_brand", "".into()),
            ("x_os_version", "Ubuntu 22.04.5 LTS".into()),
            ("x_env", "".into()),
            ("x_app_version", app_version.into()),
            ("x_app_type", "stable".into()),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256".into()),
            ("channel_name", "common".into()),
        ];
        let query: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
            .collect();
        let auth_url = format!("{auth_base}?{}", query.join("&"));

        let sess = OAuthSession {
            state: state.clone(),
            verifier,
            realm: realm.into(),
            redirect_uri,
            auth_url,
            machine_id,
            device_id,
            public_key_pem,
            private_key_pem,
            status: "pending".into(),
            error: String::new(),
        };
        self.sessions
            .lock()
            .map_err(|e| e.to_string())?
            .insert(state.clone(), sess.clone());
        Ok(sess)
    }

    /// 回调收到 authorization code 后记录。
    pub fn receive_code(&self, state: &str, code: &str) -> Result<(), String> {
        let mut sessions = self.sessions.lock().map_err(|e| e.to_string())?;
        let sess = sessions.get_mut(state).ok_or("会话不存在或已过期")?;
        if sess.status == "done" {
            eprintln!("[oauth] 回调命中已完成会话 {state}，忽略重复回调");
            return Ok(());
        }
        eprintln!("[oauth] 记录授权码: state={state}, code长度={}", code.len());
        // 交换 token 在 async 上下文做；这里暂存 code 到 error 字段是权宜之计，
        // 实际由 poll 取出并交换。用一个特殊前缀标记。
        sess.status = "has_code".into();
        sess.error = code.to_string();
        Ok(())
    }

    /// 领取交换任务：仅当状态为 has_code 时改为 exchanging 并返回 true，
    /// 防止面板多次 poll 重复 spawn 同一个 code 的交换（code 只能用一次）。
    pub fn claim_exchange(&self, state: &str) -> bool {
        if let Ok(mut sessions) = self.sessions.lock() {
            if let Some(s) = sessions.get_mut(state) {
                if s.status == "has_code" {
                    s.status = "exchanging".into();
                    return true;
                }
            }
        }
        false
    }

    pub fn get(&self, state: &str) -> Option<OAuthSession> {
        self.sessions.lock().ok()?.get(state).cloned()
    }

    pub fn set_result(&self, state: &str, result: Value) {
        if let Ok(mut s) = self.sessions.lock() {
            if let Some(sess) = s.get_mut(state) {
                sess.status = "done".into();
            }
        }
        if let Ok(mut r) = self.results.lock() {
            r.insert(state.to_string(), result);
        }
    }

    pub fn take_result(&self, state: &str) -> Option<Value> {
        self.results.lock().ok()?.remove(state)
    }
}

/// 用 authorization code 交换 token。
pub async fn exchange_token(
    client: &reqwest::Client,
    sess: &OAuthSession,
    code: &str,
) -> Result<Value, String> {
    eprintln!("[oauth] 开始 ExchangeToken: realm={}, code长度={}", sess.realm, code.len());
    let host = API_HOSTS
        .iter()
        .find(|(r, _)| *r == sess.realm)
        .map(|(_, h)| *h)
        .ok_or("unsupported realm")?;
    let url = format!("{host}{EXCHANGE_PATH}");
    // 官方 device_info 字段（含 DevicePublicKey 用于 device proof）
    let app_version = if sess.realm == "cn" { "3.4.18" } else { "3.6.2" };
    let device_info = json!({
        "DeviceID": sess.device_id,
        "MachineID": sess.machine_id,
        "PlatformCode": "IDE_PC",
        "DeviceType": "PC",
        "ClientVersion": app_version,
        "DeviceName": "",
        "DeviceModel": "",
        "DeviceCPU": "",
        "OSInfo": "Linux",
        "DevicePublicKey": sess.public_key_pem,
        "DeviceBrand": "PC",
        "OSVersion": "Ubuntu 22.04.5 LTS",
        "AppType": "stable",
        "ChannelName": "common",
    });
    let payload = json!({
        "ClientID": CLIENT_ID,
        "AuthCode": code,
        "CodeVerifier": sess.verifier,
        "DeviceInfo": device_info,
        "IDEVersion": app_version,
    });
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("x-cloudide-token", "")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("交换请求失败: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        eprintln!("[oauth] ExchangeToken 失败 HTTP {status}: {}", &text[..text.len().min(300)]);
        return Err(format!("ExchangeToken HTTP {status}: {}", &text[..text.len().min(300)]));
    }
    eprintln!("[oauth] ExchangeToken 响应字段: {:?}", object_keys(&serde_json::from_str::<Value>(&text).unwrap_or(json!({}))));
    let data: Value = serde_json::from_str(&text).map_err(|e| format!("交换响应解析失败: {e}"))?;
    // 响应可能是 {data:{...}} 或 {Result:{...}} 包装，也可能字段直接在顶层
    let inner = data
        .get("data")
        .or_else(|| data.get("Result"))
        .or_else(|| data.get("result"))
        .unwrap_or(&data);
    eprintln!("[oauth] ExchangeToken 顶层字段: {:?}, Result字段: {:?}", object_keys(&data), object_keys(inner));
    let token = pick_text(inner, &["Token", "token", "AccessToken", "accessToken", "access_token"])
        .ok_or_else(|| format!("交换响应缺少 token（Result字段: {:?}）", object_keys(inner)))?;
    let refresh = pick_text(inner, &["RefreshToken", "refreshToken", "refresh_token"])
        .unwrap_or_default();
    let uid = pick_text(inner, &["UserID", "userId", "user_id", "uid"])
        .or_else(|| pick_text(&data, &["UserID", "userId"]))
        // Result 里没有 UserID 时，从 UserJwt 的 payload.data.id 解析
        .or_else(|| pick_text(inner, &["UserJwt", "userJwt"]).and_then(|jwt| jwt_claim_id(&jwt)))
        .ok_or_else(|| format!("交换响应缺少 UserID（Result字段: {:?}）", object_keys(inner)))?;
    let name = pick_text(inner, &["ScreenName", "screenName", "UserName", "userName", "name"])
        .unwrap_or_default();
    eprintln!("[oauth] ExchangeToken 成功: uid={uid}, 字段={:?}", object_keys(inner));
    Ok(json!({
        "uid": uid,
        "nickname": name,
        "realm": sess.realm,
        "token": token,
        "refresh_token": refresh,
        "device_id": sess.device_id,
        "machine_id": sess.machine_id,
        "private_key_pem": sess.private_key_pem,
    }))
}

/// 从 JWT 的 payload.data.id 解析用户 ID（公开给回调 token 分支使用）。
pub fn jwt_claim_id_public(token: &str) -> Option<String> {
    jwt_claim_id(token)
}

fn jwt_claim_id(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let padded = format!("{}{}", payload, "=".repeat((4 - payload.len() % 4) % 4));
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE, padded).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get("data")
        .and_then(|d| d.get("id"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .or_else(|| v.get("uid").and_then(|x| x.as_str()).map(|s| s.to_string()))
}

fn object_keys(v: &Value) -> Vec<String> {
    v.as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

fn pick_text<'a>(obj: &'a Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = obj.get(k).and_then(|v| v.as_str()) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> String {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = (now().wrapping_add(i as u64) % 251) as u8;
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_numeric_id(digits: usize) -> String {
    use std::io::Read;
    let mut buf = vec![0u8; digits];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    let mut s = String::with_capacity(digits);
    for (i, b) in buf.iter().enumerate() {
        let d = if i == 0 { (b % 9) + 1 } else { b % 10 };
        s.push((b'0' + d as u8) as char);
    }
    s
}

fn random_urlsafe(bytes: usize) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_hex(bytes).into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_urlsafe() {
        let verifier = random_urlsafe(32);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        assert!(!challenge.contains('+'));
        assert!(!challenge.contains('/'));
        assert!(!challenge.contains('='));
    }

    #[test]
    fn auth_url_has_required_params() {
        let mgr = OAuthManager::new();
        let s = mgr.start("cn", 12345).unwrap();
        assert!(s.auth_url.contains("client_id=ono9krqynydwx5"));
        assert!(s.auth_url.contains("code_challenge_method=S256"));
        assert!(s.auth_url.contains("auth_callback_url=http%3A%2F%2F127.0.0.1%3A12345%2Fauthorize"));
    }
}
