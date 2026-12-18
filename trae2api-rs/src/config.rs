use serde::{Deserialize, Serialize};
use serde_json::Value;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

pub const APP_ID: &str = "6eefa01c-1036-4c7e-9ca5-d891f63bfcd8";
pub const PLUGIN_CHANNEL: &str = "icube-ai";
pub const IDE_VERSION_CODE: &str = "20260212";
pub const INTL_VERSION_CODE: &str = "20260924";
pub const PATH_CHAT: &str = "/api/ide/v1/llm_raw_chat";
/// CN 模型实际走 SOLO（agent）通道；llm_raw_chat 对这些模型返回 4023。
pub const PATH_SOLO: &str = "/api/agent/v3/llm_utils_chat";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealmCfg {
    pub key: String,
    pub label: String,
    pub core: String,
    pub core_fallbacks: Vec<String>,
    pub account: String,
    pub ua: String,
    pub version_code: String,
    pub region: String,
    pub model_list_supported: bool,
}

pub fn realm_cfg(realm: &str) -> RealmCfg {
    if realm == "intl" {
        RealmCfg {
            key: "intl".into(),
            label: "国际版".into(),
            // 2026-12-18 实测：core-normal.traeapi.us 对这批 token 全面返回
            // 1001 "not able to authenticate"（chat/ent_usage 全挂），而
            // core-normal.trae.ai 用同一 token 直接 200 出流。主备换序，
            // trae.ai 优先，traeapi.us 退为备选。
            core: "https://core-normal.trae.ai".into(),
            core_fallbacks: vec![
                "https://core-normal.traeapi.us".into(),
                "https://coresg-normal.trae.ai".into(),
            ],
            account: "https://grow-normal.trae.ai".into(),
            ua: "Trae/3.6.2".into(),
            // 官方 REALMS intl 的 version_code 为 IDE_VERSION_CODE（20260212）；
            // 只有 chat 覆写为 INTL_VERSION_CODE（20260924）。auth_headers 必须用
            // 20260212，否则 pay/ent_usage 等接口 401 code 1001。
            version_code: IDE_VERSION_CODE.into(),
            region: "US".into(),
            model_list_supported: false,
        }
    } else {
        RealmCfg {
            key: "cn".into(),
            label: "国内版".into(),
            core: "https://trae-api-cn.mchost.guru".into(),
            core_fallbacks: vec![],
            account: "https://api.trae.com.cn".into(),
            ua: "Trae CN/3.4.3".into(),
            version_code: IDE_VERSION_CODE.into(),
            region: "CN".into(),
            model_list_supported: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub uid: String,
    #[serde(default)]
    pub nickname: String,
    #[serde(default = "default_realm")]
    pub realm: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub enabled: bool,
    /// 冷却标记。真正的冷却到期以 cooldown_until 为准。
    #[serde(default)]
    pub cooling: bool,
    /// 冷却到期时间（Unix 秒）。0=健康；>now=冷却中；i64::MAX=永久冷却。
    /// 临时冷却（限流）设为 now+sec；到期后 auto_unfreeze 自动恢复。
    #[serde(default)]
    pub cooldown_until: i64,
    #[serde(default)]
    pub calls: u64,
    #[serde(default)]
    pub tokens: u64,
    #[serde(default)]
    pub credits_remain: f64,
    #[serde(default)]
    pub credits_total: f64,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub machine_id: String,
    /// 轮换式 refreshToken（ExchangeToken 用）。必须由 OAuth / ExchangeToken
    /// 响应落盘；缺失时从本机 Trae 桌面端凭证兜底读取，仍无则提示重新授权。
    #[serde(default)]
    pub refresh_token: String,
    /// INTL ExchangeToken 的 DeviceProof 设备私钥（PEM）。OAuth 时生成，
    /// 必须随账号落盘，否则下次刷新无法构造设备证明。
    #[serde(default)]
    pub private_key_pem: String,
    #[serde(default)]
    pub note: String,
}

fn default_realm() -> String {
    "cn".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_api_key")]
    pub api_key: String,
    #[serde(default = "default_password")]
    pub panel_password: String,
    #[serde(default)]
    pub default_realm: String,
    #[serde(default)]
    pub accounts: Vec<Account>,
    /// 面板删除过的 uid：reload_legacy 热加载时跳过，避免删完刷新又出现。
    #[serde(default)]
    pub deleted_uids: Vec<String>,
    #[serde(default)]
    pub api_keys: Vec<String>,
    /// 轮询游标：下次选号从该位置开始，实现真正的 round-robin（而非按累计 calls）。
    #[serde(default)]
    pub rr_cursor: usize,
}

fn default_listen() -> String {
    "127.0.0.1:8791".into()
}
fn default_api_key() -> String {
    String::new()
}

/// 生成一个随机 API Key（本地网关凭据），避免空 key 导致管理端点裸奔。
fn generate_api_key() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::rngs::OsRng;
    let mut s = String::from("trae-");
    for _ in 0..24 {
        s.push(CHARS[rng.gen_range(0..CHARS.len())] as char);
    }
    s
}
fn default_password() -> String {
    "admin".into()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            api_key: default_api_key(),
            panel_password: default_password(),
            default_realm: "cn".into(),
            accounts: vec![],
            deleted_uids: vec![],
            api_keys: vec![],
            rr_cursor: 0,
        }
    }
}

/// 会话亲和：affinity_key -> (uid, 到期时间)。同一对话固定落到同一账号，
/// 命中上游按账号的 prompt cache（更快、更省额度）。仅运行时内存，不持久化。
pub struct SessionAffinity {
    bindings: Mutex<HashMap<String, (String, i64)>>,
    ttl_secs: i64,
    max_entries: usize,
}

impl SessionAffinity {
    pub fn new() -> Self {
        Self {
            bindings: Mutex::new(HashMap::new()),
            ttl_secs: 7200,
            max_entries: 5000,
        }
    }

    /// 查询绑定；命中则刷新 TTL 返回 uid，过期则清除。
    pub fn get(&self, key: &str) -> Option<String> {
        if key.is_empty() { return None; }
        let now = chrono::Utc::now().timestamp();
        if let Ok(mut m) = self.bindings.lock() {
            match m.get(key).cloned() {
                Some((uid, exp)) if exp > now => {
                    m.insert(key.to_string(), (uid.clone(), now + self.ttl_secs));
                    Some(uid)
                }
                Some(_) => { m.remove(key); None }
                None => None,
            }
        } else { None }
    }

    pub fn bind(&self, key: &str, uid: &str) {
        if key.is_empty() || uid.is_empty() { return; }
        let now = chrono::Utc::now().timestamp();
        if let Ok(mut m) = self.bindings.lock() {
            if m.len() >= self.max_entries {
                m.retain(|_, (_, exp)| *exp > now);
            }
            m.insert(key.to_string(), (uid.to_string(), now + self.ttl_secs));
        }
    }

    pub fn unbind(&self, key: &str) {
        if key.is_empty() { return; }
        if let Ok(mut m) = self.bindings.lock() { m.remove(key); }
    }
}

/// 从消息列表派生会话亲和 key：用前两条消息（system + 首轮 user）的规范 JSON 做 SHA256。
/// serde_json 的 Object 默认按 key 排序（BTreeMap），同一对话得到稳定 hash。
/// 超长对话（>40 条）放弃亲和，让池轮转。
pub fn derive_affinity_key(messages: &Value) -> Option<String> {
    use sha2::{Digest, Sha256};
    let arr = messages.as_array()?;
    if arr.is_empty() || arr.len() > 40 { return None; }
    let head = &arr[..arr.len().min(2)];
    let blob = serde_json::to_string(head).ok()?;
    let hash = Sha256::digest(blob.as_bytes());
    Some(format!("pfx-{}", hex(&hash[..8])))
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0x0f) as usize] as char);
    }
    s
}

pub struct State {
    pub config: Mutex<Config>,
    pub path: PathBuf,
    pub usage: Mutex<Vec<UsageRecord>>,
    pub affinity: SessionAffinity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRecord {
    pub time: String,
    pub model: String,
    pub realm: String,
    pub uid: String,
    pub ok: bool,
    pub ttft_ms: u64,
    pub total_ms: u64,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
}

impl State {
    pub fn load(path: PathBuf) -> Result<Self, String> {
        let mut config = if path.exists() {
            let bytes = std::fs::read(&path).map_err(|e| format!("read config: {e}"))?;
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            Config::default()
        };
        // 导入 accounts/<uid>.json 账号文件（与其它工具的 OAuth 导出兼容）
        let accounts_dir = std::env::var("TRAE_ACCOUNTS_DIR")
            .ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "accounts".into());
        let imported = load_legacy_accounts(&accounts_dir);
        if !imported.is_empty() {
            // accounts/<uid>.json 是凭证权威来源：同 uid 用其 token/设备信息覆盖
            // config.json 里的旧值（例如 Rust 面板 OAuth 写入的、绑定到不同设备的 token），
            // 否则上游会按设备不匹配返回 4023 model unknown。
            for a in imported {
                if config.deleted_uids.iter().any(|u| u == &a.uid) {
                    eprintln!("[config] 跳过已删除账号: {} ({})", a.uid, a.realm);
                    continue;
                }
                if let Some(existing) = config.accounts.iter_mut().find(|x| x.uid == a.uid) {
                    // 只有文件里的 token 不旧于 config 才覆盖：网关刷新后旧文件可能落后，
                    // 无条件覆盖会把刚轮换的新凭证打回已作废的旧值。
                    let prefer_legacy = match (jwt_iat(&a.token), jwt_iat(&existing.token)) {
                        (Some(l), Some(e)) => l >= e,
                        _ => existing.token.is_empty(),
                    };
                    if prefer_legacy {
                        eprintln!("[config] 用账号文件凭证刷新账号: {} ({})", a.uid, a.realm);
                        existing.token = a.token;
                        existing.realm = a.realm;
                        if !a.device_id.is_empty() { existing.device_id = a.device_id; }
                        if !a.machine_id.is_empty() { existing.machine_id = a.machine_id; }
                        if !a.refresh_token.is_empty() {
                            existing.refresh_token = a.refresh_token;
                        }
                        if !a.private_key_pem.is_empty() {
                            existing.private_key_pem = a.private_key_pem;
                        }
                    }
                    existing.enabled = a.enabled;
                    if a.credits_total > 0.0 || a.credits_remain > 0.0 {
                        existing.credits_remain = a.credits_remain;
                        existing.credits_total = a.credits_total;
                    }
                } else {
                    eprintln!("[config] 导入账号文件: {} ({})", a.uid, a.realm);
                    config.accounts.push(a);
                }
            }
            // 兜底：config 里若残留已删除 uid（历史保存），这里也清掉
            config.accounts.retain(|a| !config.deleted_uids.iter().any(|u| u == &a.uid));
        }
        // 空 api_key 会让 auth_ok 放行所有管理端点（裸奔）。自动生成随机 key 并写回，
        // 从源头杜绝无鉴权访问；密钥打印在日志，用户可从面板/配置查看。
        if config.api_key.trim().is_empty() {
            config.api_key = generate_api_key();
            eprintln!("[config] 未配置 api_key，已自动生成: {}", config.api_key);
            let bytes = serde_json::to_vec_pretty(&config).unwrap_or_default();
            let _ = std::fs::write(&path, bytes);
        }
        Ok(Self {
            config: Mutex::new(config),
            path,
            usage: Mutex::new(vec![]),
            affinity: SessionAffinity::new(),
        })
    }

    /// 重新从 accounts 目录加载账号（面板刷新时调用），返回新增数量。
    pub fn reload_legacy(&self) -> usize {
        let accounts_dir = std::env::var("TRAE_ACCOUNTS_DIR")
            .ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "accounts".into());
        let imported = load_legacy_accounts(&accounts_dir);
        let mut added = 0;
        if let Ok(mut cfg) = self.config.lock() {
            for a in imported {
                // 面板已删除的账号不再热加载回来
                if cfg.deleted_uids.iter().any(|u| u == &a.uid) {
                    continue;
                }
                if let Some(existing) = cfg.accounts.iter_mut().find(|x| x.uid == a.uid) {
                    let prefer_legacy = match (jwt_iat(&a.token), jwt_iat(&existing.token)) {
                        (Some(l), Some(e)) => l >= e,
                        _ => existing.token.is_empty(),
                    };
                    if prefer_legacy {
                        existing.token = a.token;
                        existing.realm = a.realm;
                        if !a.device_id.is_empty() { existing.device_id = a.device_id; }
                        if !a.machine_id.is_empty() { existing.machine_id = a.machine_id; }
                        if !a.refresh_token.is_empty() {
                            existing.refresh_token = a.refresh_token;
                        }
                        if !a.private_key_pem.is_empty() {
                            existing.private_key_pem = a.private_key_pem;
                        }
                    }
                    existing.enabled = a.enabled;
                    // 冷却同步：只在本机没有主动冷却（cooldown_until==0）时才接受文件状态，
                    // 避免刷新面板把限流/鉴权冷却冲掉。
                    if existing.cooldown_until == 0 {
                        existing.cooling = a.cooling;
                        if a.cooling {
                            // 文件里的冷却没有到期时间 → 视为僵尸状态，auto_unfreeze 会处理
                            existing.cooldown_until = 0;
                        }
                    }
                    // 积分也从账号文件缓存同步（签到/刷新后这里跟着更新）
                    if a.credits_total > 0.0 || a.credits_remain > 0.0 {
                        existing.credits_remain = a.credits_remain;
                        existing.credits_total = a.credits_total;
                    }
                } else {
                    eprintln!("[config] 热加载账号: {} ({})", a.uid, a.realm);
                    cfg.accounts.push(a);
                    added += 1;
                }
            }
        }
        added
    }

    pub fn save(&self) -> Result<(), String> {
        let cfg = self.config.lock().map_err(|e| e.to_string())?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
        }
        let bytes = serde_json::to_vec_pretty(&*cfg).map_err(|e| e.to_string())?;
        std::fs::write(&self.path, bytes).map_err(|e| format!("write: {e}"))
    }

    /// 按 realm 选一个可用账号（简单轮询 + 冷却/禁用过滤）。
    #[allow(dead_code)]
    pub fn pick_account(&self, realm_hint: Option<&str>) -> Option<Account> {
        self.pick_account_excluding(realm_hint, &[])
    }

    /// 同 pick_account，但跳过 exclude 里的 uid（一次请求里已试过/已失败的账号）。
    pub fn pick_account_excluding(&self, realm_hint: Option<&str>, exclude: &[String]) -> Option<Account> {
        // 选号时也尝试解冻到期的临时冷却，不依赖刷面板。
        if self.auto_unfreeze() > 0 {
            let _ = self.save();
        }
        let mut cfg = self.config.lock().ok()?;
        let realm_hint = realm_hint.unwrap_or("");
        let mut candidates: Vec<&Account> = cfg
            .accounts
            .iter()
            .filter(|a| a.enabled && !Self::is_cooling(a) && !a.token.is_empty())
            .filter(|a| !exclude.iter().any(|u| u == &a.uid))
            .filter(|a| realm_hint.is_empty() || realm_hint == "auto" || realm_hint == a.realm)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        // 按 uid 排序保证顺序稳定，再用游标轮转，实现真正的 round-robin。
        candidates.sort_by(|a, b| a.uid.cmp(&b.uid));
        let start = cfg.rr_cursor % candidates.len();
        let picked = candidates[start].clone();
        cfg.rr_cursor = (cfg.rr_cursor + 1) % candidates.len();
        Some(picked)
    }

    /// 考虑会话亲和的选号：同一对话固定账号（命中 prompt cache），
    /// 绑定账号不可用时解绑并正常轮询。
    pub fn pick_for_session(
        &self,
        realm: Option<&str>,
        messages: &Value,
        exclude: &[String],
    ) -> Option<Account> {
        let key = derive_affinity_key(messages);
        if let Some(ref k) = key {
            if let Some(uid) = self.affinity.get(k) {
                if !exclude.iter().any(|u| u == &uid) {
                    let cfg = self.config.lock().ok()?;
                    if let Some(a) = cfg.accounts.iter().find(|a| a.uid == uid) {
                        if a.enabled && !Self::is_cooling(a) && !a.token.is_empty()
                            && realm.map(|r| r == "auto" || r == a.realm).unwrap_or(true) {
                            return Some(a.clone());
                        }
                    }
                }
                self.affinity.unbind(k);
            }
        }
        let picked = self.pick_account_excluding(realm, exclude)?;
        if let Some(k) = key {
            self.affinity.bind(&k, &picked.uid);
        }
        Some(picked)
    }

    /// 设置账号冷却状态（鉴权永久失败时置 true，避免每次请求都先撞到死号）。
    /// 把账号当前凭证同步回 accounts/<uid>.json（若存在）。
    pub fn sync_legacy_for(&self, uid: &str) {
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = cfg.accounts.iter().find(|a| a.uid == uid) {
            sync_legacy_account(&a.uid, &a.token, &a.refresh_token);
        }
    }

    /// 永久冷却（鉴权彻底失败/手动）：cooling=true + cooldown_until=i64::MAX。
    pub fn set_cooling(&self, uid: &str, on: bool) {
        if let Ok(mut cfg) = self.config.lock() {
            if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == uid) {
                a.cooling = on;
                a.cooldown_until = if on { i64::MAX } else { 0 };
            }
        }
    }

    /// 临时冷却（限流等）：sec 秒后自动恢复。
    pub fn set_cooldown_temp(&self, uid: &str, sec: i64) {
        if let Ok(mut cfg) = self.config.lock() {
            if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == uid) {
                a.cooling = true;
                a.cooldown_until = chrono::Utc::now().timestamp() + sec;
            }
        }
    }

    /// 是否处于冷却中（cooling 标记 或 到期时间未到）。
    pub fn is_cooling(a: &Account) -> bool {
        a.cooling || a.cooldown_until > 0
    }

    /// 自动解冻：把到期的临时冷却恢复；并清理「cooling=true 但无到期时间」的僵尸状态
    /// （这种状态通常来自旧版本或外部同步，无法区分永久/临时，按到期处理避免永久卡死）。
    /// 返回本次解冻数量。永久冷却（cooldown_until=i64::MAX）不会被解冻。
    pub fn auto_unfreeze(&self) -> usize {
        let now = chrono::Utc::now().timestamp();
        let mut n = 0;
        if let Ok(mut cfg) = self.config.lock() {
            for a in cfg.accounts.iter_mut() {
                if !a.cooling && a.cooldown_until == 0 {
                    continue;
                }
                // 永久冷却：跳过
                if a.cooldown_until == i64::MAX {
                    continue;
                }
                // 到期（含 cooldown_until==0 的僵尸状态：视为立即解冻）
                if a.cooldown_until <= now {
                    a.cooling = false;
                    a.cooldown_until = 0;
                    n += 1;
                }
            }
        }
        n
    }

    pub fn record_call(&self, uid: &str, prompt: u64, completion: u64, ok: bool) {
        if let Ok(mut cfg) = self.config.lock() {
            if let Some(a) = cfg.accounts.iter_mut().find(|a| a.uid == uid) {
                a.calls += 1;
                a.tokens += prompt + completion;
            }
        }
        let _ = (ok, prompt, completion);
    }
}


fn jwt_iat(token: &str) -> Option<i64> {
    use base64::Engine;
    let payload = token.split('.').nth(1)?;
    let padded = format!("{}{}", payload, "=".repeat((4 - payload.len() % 4) % 4));
    let bytes = base64::engine::general_purpose::URL_SAFE.decode(padded).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("iat").and_then(|x| x.as_i64())
}

/// 把刷新后的凭证同步回 accounts/<uid>.json（若存在），避免下次启动或
/// 其它工具用旧值把新凭证覆盖掉。
pub fn sync_legacy_account(uid: &str, token: &str, refresh_token: &str) {
    let accounts_dir = std::env::var("TRAE_ACCOUNTS_DIR")
        .ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "accounts".into());
    let path = PathBuf::from(&accounts_dir).join(format!("{uid}.json"));
    let Ok(bytes) = std::fs::read(&path) else { return };
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return };
    if let Some(obj) = v.as_object_mut() {
        obj.insert("token".into(), serde_json::Value::String(token.to_string()));
        if !refresh_token.is_empty() {
            let key = if obj.contains_key("refreshToken") { "refreshToken" } else { "refresh_token" };
            obj.insert(key.into(), serde_json::Value::String(refresh_token.to_string()));
        }
        if let Ok(out) = serde_json::to_vec_pretty(&v) {
            let _ = std::fs::write(&path, out);
        }
    }
}

/// 读取 accounts/*.json 账号文件，转成 Rust Account。
fn load_legacy_accounts(dir: &str) -> Vec<Account> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let bytes = match std::fs::read(&p) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let v: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let get_str = |k: &str| -> String {
            v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
        };
        let uid = get_str("uid");
        if uid.is_empty() { continue; }
        let mut token = get_str("token");
        if token.is_empty() {
            for k in ["access_token", "accessToken", "ide_token", "userJwt"] {
                let t = get_str(k);
                if !t.is_empty() { token = t; break; }
            }
        }
        if token.is_empty() { continue; }
        let cooling_until = v.get("cooldown_until").and_then(|x| x.as_i64()).unwrap_or(0);
        let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
        let realm = { let r = get_str("realm"); if r.is_empty() { "cn".into() } else { r } };
        // 读取账号文件已缓存的积分（entitlement.ent_usage / usage_summary），
        // 这样面板加载即显示积分，无需用户手动点“刷新凭证”才拉取。
        let (credits_remain, credits_total) = v
            .get("entitlement")
            .and_then(|e| crate::features::parse_usage_credits(e))
            .or_else(|| crate::features::parse_usage_credits(&v))
            .unwrap_or((0.0, 0.0));
        out.push(Account {
            uid,
            nickname: get_str("nickname"),
            realm,
            token,
            enabled,
            cooling: cooling_until > now_secs(),
            cooldown_until: cooling_until,
            calls: 0,
            tokens: 0,
            credits_remain,
            credits_total,
            device_id: String::new(),
            machine_id: String::new(),
            refresh_token: {
                let mut rt = get_str("refresh_token");
                if rt.is_empty() { rt = get_str("refreshToken"); }
                rt
            },
            private_key_pem: {
                let mut pk = get_str("privateKeyPEM");
                if pk.is_empty() { pk = get_str("devicePrivateKeyPEM"); }
                pk
            },
            note: format!("legacy:{}", p.file_name().and_then(|n| n.to_str()).unwrap_or("")),
        });
    }
    out
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
