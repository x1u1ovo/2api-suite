//! 账号真实操作：签到、积分查询、账号测试。
//! 协议与上游路径定义。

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

/// pay/ent_usage 主机列表：intl 实测 grow-normal.trae.ai（account 主机）返回 200，
/// traeapi.us 返回 401；两个都试，trae.ai 优先。
fn pay_hosts(realm: &str) -> Vec<String> {
    if realm == "intl" {
        let cfg = realm_cfg(realm);
        vec![cfg.account, "https://grow-normal.traeapi.us".into()]
    } else {
        vec![realm_cfg(realm).account]
    }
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
/// 每日签到（仅 CN）。对齐 Python claim_checkin：
///  - 幂等：已签到直接返回，不重复领取
///  - 上游会静默丢弃同一出口的快速连续 claim，且状态翻转延迟约 20s，
///    因此提交后等 20s 再查；未生效则再提交一次（共 2 次）。
///  - 用 credits 差额算真实到账，不把接口 200 当成已到账。
pub async fn checkin(client: &reqwest::Client, account: &Account, realm: &str) -> Result<String, String> {
    if realm != "cn" {
        return Err("国际版没有每日签到接口".into());
    }
    const CONFIRM_DELAY_SECS: u64 = 20;
    const ATTEMPTS: u8 = 2;

    let (before_checked, before_credits) = checkin_status(client, account, realm).await?;
    if before_checked {
        return Ok(format!("今日已签到（积分 {before_credits}）"));
    }
    let body = json!({"req_source": 1});
    let mut after_checked = false;
    let mut after_credits = before_credits;
    let mut last_msg = String::new();
    for attempt in 0..ATTEMPTS {
        match post_json(client, account, realm, ug_host(realm), PATH_CHECKIN_CLAIM, &body).await {
            Ok(raw) => {
                if let Some(m) = raw.get("message").and_then(|v| v.as_str()) {
                    last_msg = m.to_string();
                }
                if raw.get("code").and_then(|v| v.as_i64()).map(|c| c != 0).unwrap_or(false) {
                    // code 9004 等：上游拒绝，记录后仍查一次状态（可能已到账）
                    eprintln!("[checkin] {} claim 业务码: {:?}", account.uid, raw.get("code"));
                }
            }
            Err(e) => {
                last_msg = e;
                if attempt + 1 < ATTEMPTS { continue; }
            }
        }
        // 上游状态翻转延迟 ~20s，必须等够再查（等待过短会误判"待确认"）
        tokio::time::sleep(Duration::from_secs(CONFIRM_DELAY_SECS)).await;
        let (checked, credits) = checkin_status(client, account, realm).await?;
        after_checked = checked;
        after_credits = credits;
        if after_checked { break; }
        if attempt + 1 < ATTEMPTS {
            eprintln!("[checkin] {} 首次 claim 未生效，20s 后重试一次", account.uid);
        }
    }
    let earned = (after_credits - before_credits).max(0);
    if after_checked {
        Ok(format!("签到成功，到账 +{earned}（积分 {after_credits}）"))
    } else {
        Ok(format!("签到未生效（{last_msg}），请稍后重试"))
    }
}

/// 查询积分：优先 ent_usage v2 的 usage_summary，退回 session_usage。返回 (剩余, 总额)。
pub async fn fetch_credits(client: &reqwest::Client, account: &Account, realm: &str) -> Result<(f64, f64), String> {
    let ent_path = if realm == "cn" { PATH_ENT_USAGE_V2 } else { PATH_ENT_USAGE };
    // 逐个 pay 主机尝试（intl: trae.ai 主 → traeapi.us 备），聚合每个主机的结果
    let mut attempts: Vec<String> = Vec::new();
    for host in pay_hosts(realm) {
        match post_json(client, account, realm, &host, ent_path, &json!({})).await {
            Ok(data) => {
                if let Some(v) = parse_usage_credits(&data) {
                    return Ok(v);
                }
                attempts.push(format!("{host}: 数据未解析（顶层字段={:?}）",
                    data.as_object().map(|m| m.keys().cloned().collect::<Vec<_>>()).unwrap_or_default()));
            }
            Err(e) => attempts.push(format!("{host}: {e}")),
        }
    }
    let core = realm_cfg(realm).core;
    match post_json(client, account, realm, &core, PATH_SESSION_USAGE, &json!({})).await {
        Ok(data) => parse_usage_credits(&data)
            .ok_or_else(|| format!("上游未返回可解析的积分数据（{}）", attempts.join(" | "))),
        Err(e) => Err(format!("积分获取失败（{} | core session_usage: {e}）", attempts.join(" | "))),
    }
}

/// 从 usage/ent_usage 响应里提取积分（对齐官方 credit view 口径）。
pub fn parse_usage_credits(v: &Value) -> Option<(f64, f64)> {
    // 1) ent_usage v2：优先 balance_summary / credit_category_summaries / total_balance
    let ent = pick(v, &["ent_usage", "entitlement"])
        .or_else(|| v.get("data").and_then(|d| pick(d, &["ent_usage"])))
        .unwrap_or(v);
    // billing_version 3（intl 请求数套餐）：user_entitlement_pack_list[0] 的
    // quota.advanced_model_request_limit − usage.advanced_model_request_usage，
    // 与官方 credit view 的兜底分支一致。quota 在 entitlement_base_info
    // 里（实测 intl 响应 pack 顶层没有 quota 字段）。
    if let Some(pack) = ent
        .get("user_entitlement_pack_list")
        .and_then(|l| l.as_array())
        .and_then(|l| l.first())
    {
        let quota = pack
            .get("quota")
            .or_else(|| pack.get("entitlement_base_info").and_then(|b| b.get("quota")));
        let usage = pack.get("usage");
        let limit = quota
            .and_then(|q| q.get("advanced_model_request_limit"))
            .and_then(num);
        if let Some(limit) = limit {
            let consumed = usage
                .and_then(|u| u.get("advanced_model_request_usage"))
                .and_then(num)
                .unwrap_or(0.0);
            return Some(((limit - consumed).max(0.0), limit));
        }
    }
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
    let resp = if realm == "cn" {
        // CN 模型走 SOLO 通道，llm_raw_chat 会返回 4023。
        let body = crate::upstream::build_solo_body(
            model,
            &json!([{"role":"user","content":"hi"}]),
            &json!({}),
        )?;
        crate::upstream::open_solo_chat(client, account, &body).await?
    } else {
        let body = json!({
            "model_name": model,
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
            "stream": true,
        });
        crate::upstream::open_chat_stream(client, account, realm, &body, None).await?
    };
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("测试失败: 上游 HTTP {status}"));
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

/// ExchangeToken 轮换刷新：返回 (新 access token, 新 refreshToken, 设备私钥 PEM)。
/// 调用方负责把结果原子写回账号池（旧 refreshToken 立即失效）。
///
/// refreshToken 来源优先级：账号自身 refresh_token > 本机 Trae 桌面端同 uid
/// 凭证。绝不再用 JWT 的 data.source_id 充当 refreshToken——它可能是已被轮换
/// 作废的旧值，拿去换 token 只会得到 401 "refresh token is invalid"。
pub async fn refresh_access_token(
    client: &reqwest::Client,
    account: &Account,
) -> Result<(String, String, String), String> {
    let (refresh, desktop_pem) = if !account.refresh_token.is_empty() {
        (account.refresh_token.clone(), String::new())
    } else if let Some((rt, pem)) =
        crate::credentials::desktop_refresh_for(&account.uid, &account.realm)
    {
        (rt, pem)
    } else {
        return Err("缺少 refreshToken，无法刷新凭证，请重新 OAuth 授权（点「添加账号」）".into());
    };
    // 设备私钥：账号自带 > 本机同 uid 桌面凭证 > 本机同区桌面凭证。
    let device_pem = if !account.private_key_pem.is_empty() {
        account.private_key_pem.clone()
    } else if !desktop_pem.is_empty() {
        desktop_pem
    } else if account.realm == "intl" {
        crate::credentials::desktop_device_key(&account.uid, "intl").unwrap_or_default()
    } else {
        String::new()
    };

    // 2026-12-18 实测：intl 的 ExchangeToken 在 grow-normal.trae.ai 上 200，
    // traeapi.us 对同一 refresh 返回 401 "refresh token is invalid"。
    let hosts: Vec<&str> = if account.realm == "intl" {
        vec!["https://grow-normal.trae.ai", "https://grow-normal.traeapi.us"]
    } else {
        vec!["https://api.trae.com.cn", "https://api.trae.cn"]
    };
    let mut payload = json!({
        "ClientID": "ono9krqynydwx5",
        "RefreshToken": refresh,
        "ClientSecret": "-",
        "UserID": "",
    });
    // INTL 客户端刷新时带设备证明；无私钥时不带，不阻断请求。
    if account.realm == "intl" && !device_pem.is_empty() {
        match build_device_proof(&account.uid, &refresh, &device_pem) {
            Ok((info, proof)) => {
                payload["DeviceInfo"] = info;
                payload["DeviceProof"] = proof;
            }
            Err(e) => eprintln!("[refresh] DeviceProof 构造失败（不带证明继续）: {e}"),
        }
    }
    let mut last_err = String::new();
    for host in hosts {
        let url = format!("{host}/cloudide/api/v3/trae/oauth/ExchangeToken");
        let resp = client
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("User-Agent", if account.realm == "intl" { "Trae/3.6.2" } else { "Trae CN/3.4.3" })
            .json(&payload)
            .timeout(Duration::from_secs(30))
            .send()
            .await;
        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("{host}: {e}");
                continue;
            }
        };
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            last_err = format!("{host}: HTTP {status} {}", &text[..text.len().min(160)]);
            continue;
        }
        let v: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                last_err = format!("{host}: 响应非 JSON: {e}");
                continue;
            }
        };
        let inner = v.get("Result").unwrap_or(&v);
        let token = inner
            .get("Token")
            .or_else(|| inner.get("token"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let new_refresh = inner
            .get("RefreshToken")
            .or_else(|| inner.get("refreshToken"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        if token.is_empty() {
            last_err = format!("{host}: 响应缺少 Token（字段 {:?}）",
                inner.as_object().map(|m| m.keys().cloned().collect::<Vec<_>>()).unwrap_or_default());
            continue;
        }
        return Ok((token, new_refresh, device_pem));
    }
    Err(format!("ExchangeToken 失败: {last_err}"))
}

/// 构造 INTL ExchangeToken 的 DeviceInfo + DeviceProof（对齐官方客户端
/// build_device_proof）：对 "POST <path> <ClientID> <refresh> <ts> <nonce>"
/// 做 ECDSA-SHA256（P-256，low-S，DER base64）。
fn build_device_proof(uid: &str, refresh: &str, pem: &str) -> Result<(Value, Value), String> {
    use base64::Engine;
    use p256::ecdsa::{SigningKey, Signature, signature::Signer};
    use p256::pkcs8::DecodePrivateKey;
    use sha2::{Digest, Sha256};

    let trimmed = pem.trim();
    let signing = SigningKey::from_pkcs8_pem(trimmed).or_else(|_| {
        p256::SecretKey::from_sec1_pem(trimmed)
            .map(|sk| SigningKey::from_slice(&sk.to_bytes()).map_err(|e| e.to_string()))
            .map_err(|e| e.to_string())?
            .map_err(|e| e)
    }).map_err(|e: String| format!("私钥解析失败: {e}"))?;

    let ts = chrono::Utc::now().timestamp_millis();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let msg = format!(
        "POST {} {} {} {} {}",
        "/cloudide/api/v3/trae/oauth/ExchangeToken",
        "ono9krqynydwx5",
        refresh,
        ts,
        nonce
    );
    let sig: Signature = signing.sign(msg.as_bytes());
    let sig = sig.normalize_s().unwrap_or(sig);
    let raw = sig.to_bytes();
    let (r, s) = raw.split_at(32);
    let der = der_sig(r, s);
    let signature = base64::engine::general_purpose::STANDARD.encode(der);

    let dev = if !uid.is_empty() && uid.chars().all(|c| c.is_ascii_digit()) {
        uid.to_string()
    } else {
        let d = &Sha256::digest(format!("trae-device:{uid}").as_bytes())[..8];
        let n = u64::from_be_bytes(d.try_into().unwrap_or([0; 8]));
        format!("{}", 1_000_000_000_000_000_000u64 + n % 9_000_000_000_000_000_000u64)
    };
    let mid: String = Sha256::digest(format!("trae-machine:{uid}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let info = json!({
        "DeviceId": dev,
        "MachineId": mid,
        "DeviceType": "windows",
        "OsVersion": "Windows 11 Pro",
        "DeviceBrand": "unknown",
    });
    let proof = json!({
        "Signature": signature,
        "Timestamp": ts,
        "Nonce": nonce,
    });
    Ok((info, proof))
}

/// DER 编码 ECDSA 签名：SEQUENCE { INTEGER r, INTEGER s }。
fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn int(bytes: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = bytes.iter().skip_while(|&&b| b == 0).cloned().collect();
        if v.is_empty() {
            v.push(0);
        }
        if v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend(v);
        out
    }
    let body = [int(r), int(s)].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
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

    #[test]
    fn device_proof_builds_with_pkcs8_key() {
        use p256::pkcs8::EncodePrivateKey;
        let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let pem = sk.to_pkcs8_pem(p256::pkcs8::LineEnding::LF).unwrap();
        let (info, proof) = build_device_proof("7720479094743270418", "rt", &pem).unwrap();
        assert_eq!(info["DeviceId"], "7720479094743270418");
        assert_eq!(info["DeviceType"], "windows");
        assert!(proof["Signature"].as_str().map(|x| x.len() > 40).unwrap_or(false));
        assert!(proof["Timestamp"].as_i64().unwrap_or(0) > 0);
        assert!(!proof["Nonce"].as_str().unwrap_or("").is_empty());
    }
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn parses_billing_v3_pack() {
        // 实测 intl 响应：quota 在 entitlement_base_info 里，pack 顶层没有
        let v = json!({
            "billing_version": 3,
            "user_entitlement_pack_list": [{
                "entitlement_base_info": {
                    "quota": {"advanced_model_request_limit": 1000}
                },
                "usage": {"credits_amount": 0}
            }]
        });
        let got = parse_usage_credits(&v);
        assert_eq!(got, Some((1000.0, 1000.0)), "got {:?}", got);
    }
}
