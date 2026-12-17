//! 账号真实操作：签到、积分查询、账号测试。
//! 协议与上游路径对齐原版 trae2api-hub。

use serde_json::{Value, json};
use std::time::Duration;

use crate::config::{Account, realm_cfg};
use crate::upstream::auth_headers;

const PATH_CHECKIN_STATUS: &str = "/trae/api/v2/ug/checkin_credits/status";
const PATH_CHECKIN_CLAIM: &str = "/trae/api/v2/ug/checkin_credits/claim";
const PATH_SESSION_USAGE: &str = "/api/v1/commercial/get_session_usage";
const PATH_ENT_USAGE_V2: &str = "/trae/api/v2/pay/ide_user_ent_usage";
const PATH_ENT_USAGE: &str = "/trae/api/v1/pay/ide_user_ent_usage";

/// 带鉴权的 JSON POST（复用 auth_headers）。
async fn post_json(
    client: &reqwest::Client,
    account: &Account,
    realm: &str,
    host: &str,
    path: &str,
    body: &Value,
) -> Result<Value, String> {
    let url = format!("{}{}", host.trim_end_matches('/'), path);
    let mut headers = reqwest::header::HeaderMap::new();
    for (k, v) in auth_headers(account, realm) {
        let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| format!("header {k}: {e}"))?;
        let val = reqwest::header::HeaderValue::from_str(&v)
            .map_err(|e| format!("header value {k}: {e}"))?;
        headers.insert(name, val);
    }
    let resp = client
        .post(&url)
        .headers(headers)
        .json(body)
        .timeout(Duration::from_secs(45))
        .send()
        .await
        .map_err(|e| format!("请求失败: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("HTTP {status}: {}", &text[..text.len().min(200)]));
    }
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&text).map_err(|e| format!("响应非 JSON: {e}"))
}

fn ug_host(realm: &str) -> &'static str {
    if realm == "cn" {
        "https://api.trae.cn"
    } else {
        "https://grow-normal.traeapi.us"
    }
}

fn pay_host(realm: &str) -> String {
    let cfg = realm_cfg(realm);
    cfg.account
}

fn as_i64(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|x| x as i64)).unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

fn pick<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(x) = v.get(k) {
            if !x.is_null() {
                return Some(x);
            }
        }
    }
    None
}

/// 签到状态：返回 (是否已签到, 积分)。
async fn checkin_status(client: &reqwest::Client, account: &Account, realm: &str) -> Result<(bool, i64), String> {
    let data = post_json(client, account, realm, ug_host(realm), PATH_CHECKIN_STATUS, &json!({"req_source": 1})).await?;
    let checked = pick(&data, &["checked_in", "did_checked_in", "checkedIn"])
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let credits = as_i64(pick(&data, &["credits", "credit"]));
    Ok((checked, credits))
}

/// 每日签到（仅 CN）。幂等；领取后再查一次用差额算实际到账。
pub async fn checkin(client: &reqwest::Client, account: &Account, realm: &str) -> Result<String, String> {
    if realm != "cn" {
        return Err("国际版没有每日签到接口".into());
    }
    let (before_checked, before_credits) = checkin_status(client, account, realm).await?;
    if before_checked {
        return Ok(format!("今日已签到（积分 {before_credits}）"));
    }
    let _raw = post_json(client, account, realm, ug_host(realm), PATH_CHECKIN_CLAIM, &json!({"req_source": 1})).await?;
    // 上游状态翻转有延迟，等一小会儿再查（原版等 20s，这里缩短到 2s 改善面板体验）
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (after_checked, after_credits) = checkin_status(client, account, realm).await?;
    let earned = (after_credits - before_credits).max(0);
    if after_checked {
        Ok(format!("签到成功，到账 +{earned}（积分 {after_credits}）"))
    } else {
        Ok("签到请求已提交，状态尚未确认（稍后刷新）".into())
    }
}

/// 查询积分：优先 ent_usage v2 的 usage_summary，退回 session_usage。返回 (剩余, 总额)。
pub async fn fetch_credits(client: &reqwest::Client, account: &Account, realm: &str) -> Result<(f64, f64), String> {
    let host = pay_host(realm);
    let ent_path = if realm == "cn" { PATH_ENT_USAGE_V2 } else { PATH_ENT_USAGE };
    if let Ok(data) = post_json(client, account, realm, &host, ent_path, &json!({})).await {
        if let Some(v) = parse_usage_credits(&data) {
            return Ok(v);
        }
    }
    let core = realm_cfg(realm).core;
    let data = post_json(client, account, realm, &core, PATH_SESSION_USAGE, &json!({})).await?;
    parse_usage_credits(&data).ok_or_else(|| "上游未返回可解析的积分数据".into())
}

/// 从 usage/ent_usage 响应里提取积分（对齐原版 account_credit_view）。
fn parse_usage_credits(v: &Value) -> Option<(f64, f64)> {
    // 1) ent_usage v2：优先 balance_summary / credit_category_summaries / total_balance
    let ent = pick(v, &["ent_usage", "entitlement"])
        .or_else(|| v.get("data").and_then(|d| pick(d, &["ent_usage"])))
        .unwrap_or(v);
    if let Some(balance) = pick(ent, &["total_balance"]) {
        if let Some(total) = pick(ent, &["total_quota"]).and_then(num) {
            if let Some(remain) = balance.as_f64().or_else(|| balance.as_str()?.parse().ok()) {
                return Some((remain, total));
            }
        }
    }
    // credit_category_summaries[].remaining_credits / quota_credits
    if let Some(list) = ent.get("credit_category_summaries").and_then(|x| x.as_array()) {
        let mut remain = 0.0;
        let mut total = 0.0;
        for item in list {
            remain += item.get("remaining_credits").and_then(num).unwrap_or(0.0);
            total += item.get("quota_credits").and_then(num).unwrap_or(0.0);
        }
        if total > 0.0 {
            return Some((remain, total));
        }
    }
    // 2) usage_summary: total_amount - consumed_amount
    let summary = pick(ent, &["usage_summary"])
        .or_else(|| pick(v, &["usage_summary"]))
        .or_else(|| v.get("data").and_then(|d| pick(d, &["usage_summary"])));
    if let Some(s) = summary {
        let total = pick(s, &["total_amount", "total", "limit"]).and_then(num);
        let consumed = pick(s, &["consumed_amount", "used"]).and_then(num).unwrap_or(0.0);
        if let Some(total) = total {
            return Some(((total - consumed).max(0.0), total));
        }
    }
    // 3) 通用 remain/total
    let remain = pick(v, &["remain", "remaining", "balance", "remaining_credits"]).and_then(num)?;
    let total = pick(v, &["total", "size", "limit", "total_quota"]).and_then(num).unwrap_or(0.0);
    Some((remain, total))
}

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// 测试账号：用给定模型发一个最小 chat 请求，成功返回描述。
pub async fn test_account(
    client: &reqwest::Client,
    account: &Account,
    realm: &str,
    model: &str,
) -> Result<String, String> {
    let body = json!({
        "model_name": model,
        "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
        "stream": true,
    });
    let resp = crate::upstream::open_chat_stream(client, account, realm, &body, None).await?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("上游 HTTP {status}"));
    }
    // 读第一帧确认没有 error 事件即可
    let mut stream = resp.bytes_stream();
    use futures_util::StreamExt;
    let mut parser = crate::upstream::SseParser::new();
    while let Some(Ok(chunk)) = stream.next().await {
        for ev in parser.feed(&chunk) {
            if ev.event == "error" {
                let msg = ev.data.get("message").and_then(|v| v.as_str()).unwrap_or("上游错误");
                return Err(format!("测试失败: {msg}"));
            }
            if !ev.event.is_empty() {
                return Ok(format!("测试成功（模型 {model}）"));
            }
        }
    }
    Ok(format!("测试成功（模型 {model}）"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ent_usage_summary() {
        // 真实 ent_usage 结构：total_balance / total_quota
        let v = json!({"ent_usage": {"total_balance": 851.43, "total_quota": 2400}});
        assert_eq!(parse_usage_credits(&v), Some((851.43, 2400.0)));
        // usage_summary 形式：total_amount - consumed_amount
        let v2 = json!({"usage_summary": {"total_amount": 2400, "consumed_amount": 1548.57}});
        let got = parse_usage_credits(&v2).unwrap();
        assert!((got.0 - 851.43).abs() < 0.01 && (got.1 - 2400.0).abs() < 0.01);
    }

    #[test]
    fn parse_session_usage_balance() {
        let v = json!({"balance": 123, "limit": 500});
        assert_eq!(parse_usage_credits(&v), Some((123.0, 500.0)));
    }

    #[test]
    fn parse_missing_returns_none() {
        assert_eq!(parse_usage_credits(&json!({"foo": 1})), None);
    }
}
