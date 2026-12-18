use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// 兜底上下文窗口大小（default 与 max 都缺失时使用）。
pub const FALLBACK_CONTEXT_WINDOW: u64 = 131_072;

/// 一个模型条目（对外 OpenAI /v1/models 用）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    /// 快照里的 `name` 字段。
    pub id: String,
    /// `"cn"` 或 `"intl"`。
    pub realm: String,
    /// 快照 `display_name`，缺失时用 `name`。
    pub display_name: String,
    /// `context_window_size.default`，缺失用 `max`，再缺失用兜底值。
    pub context_window: u64,
    /// `prompt_max_tokens`，有就填。
    pub max_output: Option<u64>,
    pub is_default: bool,
    pub multimodal: bool,
    /// 消费倍率（快照 `consumption_rate`），越大越贵；缺失为 None。
    pub consumption_rate: Option<f64>,
}

#[derive(Deserialize)]
struct Snapshot {
    #[serde(default)]
    models: Vec<RawModel>,
}

#[derive(Deserialize)]
struct WindowSize {
    #[serde(default, deserialize_with = "into_opt_u64")]
    default: Option<u64>,
    #[serde(default, deserialize_with = "into_opt_u64")]
    max: Option<u64>,
}

#[derive(Deserialize)]
struct RawModel {
    #[serde(default)]
    name: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default, deserialize_with = "into_bool")]
    multimodal: bool,
    #[serde(default, deserialize_with = "into_bool")]
    is_default: bool,
    #[serde(default)]
    model_type: Option<String>,
    #[serde(default, deserialize_with = "into_opt_bool")]
    status: Option<bool>,
    #[serde(default)]
    context_window_size: Option<WindowSize>,
    #[serde(default, deserialize_with = "into_opt_u64")]
    prompt_max_tokens: Option<u64>,
    /// 消费倍率：接受数字、null、以及单元素数字数组。
    #[serde(default, deserialize_with = "into_opt_f64")]
    consumption_rate: Option<f64>,
}

/// 接受数字、null，以及单元素数字数组（真实快照里 `max` 会是 `[1000000]`）。
fn num_from_value(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n.as_u64(),
        Value::Array(items) => items.first().and_then(num_from_value),
        _ => None,
    }
}

/// 消费倍率：数字、null、单元素数字数组都接受（与 num_from_value 同形，允许小数）。
fn f64_from_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::Array(items) => items.first().and_then(f64_from_value),
        _ => None,
    }
}

fn into_opt_f64<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(f64_from_value(&value))
}

fn into_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(num_from_value(&value))
}

fn into_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(value.as_bool().unwrap_or(false))
}

fn into_opt_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(value.as_bool())
}

/// 加载快照。参数 `realm = "cn"|"intl"`，`data` 为 JSON 文件字节。
pub fn load_snapshot(realm: &str, data: &[u8]) -> Result<Vec<ModelInfo>, String> {
    let snapshot: Snapshot =
        serde_json::from_slice(data).map_err(|e| format!("解析 {realm} 模型快照失败: {e}"))?;

    let mut seen = HashSet::new();
    let mut models = Vec::new();

    for raw in snapshot.models {
        let RawModel {
            name,
            display_name,
            multimodal,
            is_default,
            model_type,
            status,
            context_window_size,
            prompt_max_tokens,
            consumption_rate,
        } = raw;

        if status == Some(false) {
            continue;
        }
        // chat_model 与 reasoning_model 都是可聊模型；只有明确是其它类型（builder 等）才跳过。
        // model_type 缺失/null 也视为可聊（快照里部分条目无此字段）。
        if model_type
            .as_deref()
            .is_some_and(|kind| kind != "chat_model" && kind != "reasoning_model")
        {
            continue;
        }
        if !seen.insert(name.clone()) {
            continue;
        }

        let window = context_window_size.as_ref();
        let context_window = window
            .and_then(|w| w.default)
            .or_else(|| window.and_then(|w| w.max))
            .unwrap_or(FALLBACK_CONTEXT_WINDOW);

        models.push(ModelInfo {
            id: name.clone(),
            realm: realm.to_string(),
            display_name: display_name.unwrap_or(name),
            context_window,
            max_output: prompt_max_tokens,
            is_default,
            multimodal,
            consumption_rate,
        });
    }

    Ok(models)
}

/// 按 id 查模型（精确匹配，区分大小写）。
pub fn find_model<'a>(models: &'a [ModelInfo], id: &str) -> Option<&'a ModelInfo> {
    models.iter().find(|m| m.id == id)
}

/// 归一化模型名：精确匹配优先；否则大小写不敏感匹配（返回精确 id）；都不匹配返回原输入。
pub fn canonical_id(models: &[ModelInfo], id: &str) -> String {
    if let Some(model) = find_model(models, id) {
        return model.id.clone();
    }
    let lowered = id.to_lowercase();
    if let Some(model) = models.iter().find(|m| m.id.to_lowercase() == lowered) {
        return model.id.clone();
    }
    id.to_string()
}

/// 判断模型是否属于某 realm（用于路由）；返回 `Option<&str>`。
pub fn realm_of<'a>(models: &'a [ModelInfo], id: &str) -> Option<&'a str> {
    find_model(models, id)
        .or_else(|| {
            let lowered = id.to_lowercase();
            models.iter().find(|m| m.id.to_lowercase() == lowered)
        })
        .map(|m| m.realm.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_snapshot() -> Vec<ModelInfo> {
        let json = r#"{
            "schema": 1,
            "realm": "cn",
            "models": [
                {
                    "name": "Chat-A",
                    "display_name": "Chat A",
                    "multimodal": true,
                    "is_default": true,
                    "model_type": "chat_model",
                    "status": true,
                    "context_window_size": {"max": null, "default": 256000},
                    "prompt_max_tokens": 224000
                },
                {
                    "name": "Chat-A",
                    "model_type": "chat_model",
                    "status": true
                },
                {
                    "name": "Reasoner",
                    "model_type": "reasoning_model",
                    "status": true
                },
                {
                    "name": "Offline",
                    "model_type": "chat_model",
                    "status": false
                },
                {
                    "name": "NoDisplay",
                    "status": true,
                    "context_window_size": {"default": null, "max": [999]}
                },
                {
                    "name": "NoWindow",
                    "model_type": "chat_model",
                    "status": true,
                    "context_window_size": {"default": null, "max": null}
                }
            ]
        }"#;
        load_snapshot("cn", json.as_bytes()).expect("tiny snapshot should parse")
    }

    #[test]
    fn load_filters_deduplicates_and_defaults() {
        let models = tiny_snapshot();
        // chat_model 与 reasoning_model 都保留；status=false 的 Offline 被过滤
        assert_eq!(models.len(), 4);
        assert_eq!(models[0].id, "Chat-A");
        assert_eq!(models[0].realm, "cn");
        assert_eq!(models[0].display_name, "Chat A");
        assert_eq!(models[0].context_window, 256_000);
        assert_eq!(models[0].max_output, Some(224_000));
        assert!(models[0].is_default);
        assert!(models[0].multimodal);

        // reasoning_model 也被保留为可聊模型
        assert_eq!(models[1].id, "Reasoner");

        assert_eq!(models[2].id, "NoDisplay");
        assert_eq!(models[2].display_name, "NoDisplay");
        assert_eq!(models[2].context_window, 999);
        assert_eq!(models[2].max_output, None);

        assert_eq!(models[3].id, "NoWindow");
        assert_eq!(models[3].context_window, FALLBACK_CONTEXT_WINDOW);
    }

    #[test]
    fn lookup_helpers_work() {
        let models = tiny_snapshot();
        assert_eq!(find_model(&models, "Chat-A").map(|m| m.context_window), Some(256_000));
        assert!(find_model(&models, "chat-a").is_none());

        assert_eq!(canonical_id(&models, "chat-a"), "Chat-A");
        assert_eq!(canonical_id(&models, "CHAT-a"), "Chat-A");
        assert_eq!(canonical_id(&models, "Chat-A"), "Chat-A");
        assert_eq!(canonical_id(&models, "unknown"), "unknown");

        assert_eq!(realm_of(&models, "nowindow"), Some("cn"));
        assert_eq!(realm_of(&models, "Offline"), None);
    }

    #[test]
    fn real_snapshots_load() {
        let cn = include_str!("../assets/trae_catalog_cn.json");
        let intl = include_str!("../assets/trae_catalog_intl.json");
        let cn_models = load_snapshot("cn", cn.as_bytes()).expect("cn snapshot should parse");
        let intl_models = load_snapshot("intl", intl.as_bytes()).expect("intl snapshot should parse");
        assert!(!cn_models.is_empty());
        assert!(!intl_models.is_empty());
        assert!(cn_models.iter().all(|m| m.realm == "cn"));
        assert!(intl_models.iter().all(|m| m.realm == "intl"));
    }

    #[test]
    fn invalid_json_is_error() {
        let err = load_snapshot("cn", b"not json").unwrap_err();
        assert!(err.contains("cn"));
    }
}
