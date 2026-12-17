use serde::{Deserialize, Serialize};

use std::path::PathBuf;
use std::sync::Mutex;

pub const APP_ID: &str = "6eefa01c-1036-4c7e-9ca5-d891f63bfcd8";
pub const PLUGIN_CHANNEL: &str = "icube-ai";
pub const IDE_VERSION_CODE: &str = "20260212";
pub const INTL_VERSION_CODE: &str = "20260924";
pub const PATH_CHAT: &str = "/api/ide/v1/llm_raw_chat";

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
            core: "https://core-normal.traeapi.us".into(),
            core_fallbacks: vec![
                "https://core-normal.trae.ai".into(),
                "https://coresg-normal.trae.ai".into(),
            ],
            account: "https://grow-normal.trae.ai".into(),
            ua: "Trae/3.6.2".into(),
            version_code: INTL_VERSION_CODE.into(),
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
    #[serde(default)]
    pub cooling: bool,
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
    #[serde(default)]
    pub api_keys: Vec<String>,
}

fn default_listen() -> String {
    "127.0.0.1:8791".into()
}
fn default_api_key() -> String {
    String::new()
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
            api_keys: vec![],
        }
    }
}

pub struct State {
    pub config: Mutex<Config>,
    pub path: PathBuf,
    pub usage: Mutex<Vec<UsageRecord>>,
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
        let config = if path.exists() {
            let bytes = std::fs::read(&path).map_err(|e| format!("read config: {e}"))?;
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            Config::default()
        };
        Ok(Self {
            config: Mutex::new(config),
            path,
            usage: Mutex::new(vec![]),
        })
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
    pub fn pick_account(&self, realm_hint: Option<&str>) -> Option<Account> {
        let cfg = self.config.lock().ok()?;
        let mut candidates: Vec<&Account> = cfg
            .accounts
            .iter()
            .filter(|a| a.enabled && !a.cooling && !a.token.is_empty())
            .filter(|a| realm_hint.map(|r| r == a.realm || r == "auto").unwrap_or(true))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        // 用调用次数最少的，达到基本均衡
        candidates.sort_by_key(|a| a.calls);
        Some(candidates[0].clone())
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
