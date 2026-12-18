//! 扫描本机 Trae 桌面版 / CLI 凭证，解密 iCubeAuthInfo 得到可聊账号。
//! 协议来自逆向（AES-128-CBC + SHA512 派生，固定 ULE/DLE 常量）。

use aes::Aes128;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::path::PathBuf;

type Aes128CbcDec = cbc::Decryptor<Aes128>;

const ULE: [u8; 64] = [
    82, 9, 106, 213, 48, 54, 165, 56, 191, 64, 163, 158, 129, 243, 215, 251,
    124, 227, 57, 130, 155, 47, 255, 135, 52, 142, 67, 68, 196, 222, 233, 203,
    84, 123, 148, 50, 166, 194, 35, 61, 238, 76, 149, 11, 66, 250, 195, 78,
    8, 46, 161, 102, 40, 217, 36, 178, 118, 91, 162, 73, 109, 139, 209, 37,
];
const DLE: [u8; 64] = [
    31, 221, 168, 51, 136, 7, 199, 49, 177, 18, 16, 89, 39, 128, 236, 95,
    96, 81, 127, 169, 25, 181, 74, 13, 45, 229, 122, 159, 147, 201, 156, 239,
    160, 224, 59, 77, 174, 42, 245, 176, 200, 235, 187, 60, 131, 83, 153, 97,
    23, 43, 4, 126, 186, 119, 214, 38, 225, 105, 20, 99, 85, 33, 12, 125,
];

#[derive(Debug, Clone)]
pub struct FoundAccount {
    pub uid: String,
    pub nickname: String,
    pub realm: String,
    pub token: String,
    pub source: String,
}

/// 解密一个 iCubeAuthInfo base64 blob，返回明文 JSON。
fn decrypt_blob(value: &str) -> Result<Value, String> {
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, value.trim())
        .map_err(|e| format!("base64 解码失败: {e}"))?;
    if raw.len() < 54 {
        return Err(format!("封装过短: {} 字节", raw.len()));
    }
    if &raw[..2] != b"tc" {
        return Err("magic 不是 tc".into());
    }
    if raw[2] != 5 {
        return Err(format!("未知封装版本: {}", raw[2]));
    }
    let key_material = &raw[6..38];
    let cipher = &raw[38..];

    let outer = Sha512::digest(key_material);
    let mixed: Vec<u8> = ULE.iter().zip(DLE.iter()).map(|(a, b)| a ^ b).collect();
    let mut seed = Vec::with_capacity(128);
    seed.extend_from_slice(&outer);
    seed.extend_from_slice(&mixed);
    let seed_hash = Sha512::digest(&seed);
    seed[..64].copy_from_slice(&seed_hash);
    let key = &seed[..16];
    let iv = &seed[16..32];

    let mut cipher_buf = cipher.to_vec();
    let decrypted = Aes128CbcDec::new(key.into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut cipher_buf)
        .map_err(|e| format!("AES 解密失败: {e}"))?;
    if decrypted.len() < 64 {
        return Err("明文过短".into());
    }
    let digest = &decrypted[..64];
    let body = &decrypted[64..];
    if Sha512::digest(body).as_slice() != digest {
        return Err("正文摘要校验失败".into());
    }
    serde_json::from_slice(body).map_err(|e| format!("正文 JSON 解析失败: {e}"))
}

/// 从 storage.json 的解密结果里提取账号字段。
fn account_from_body(body: &Value, realm_hint: &str, source: &str) -> Option<FoundAccount> {
    let token = body
        .get("token")
        .or_else(|| body.get("access_token"))
        .or_else(|| body.get("accessToken"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if token.is_empty() {
        return None;
    }
    let uid = body
        .get("uid")
        .or_else(|| body.get("userId"))
        .or_else(|| body.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let nickname = body
        .get("nickname")
        .or_else(|| body.get("userName"))
        .or_else(|| body.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let region = body
        .get("userRegion")
        .and_then(|v| v.get("region"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let realm = if region.eq_ignore_ascii_case("CN") {
        "cn"
    } else {
        realm_hint
    };
    Some(FoundAccount {
        uid: if uid.is_empty() { source.into() } else { uid },
        nickname,
        realm: realm.into(),
        token,
        source: source.into(),
    })
}

/// 桌面端 storage.json 候选路径（CN / INTL）。
fn storage_paths(home: &str) -> Vec<(PathBuf, &'static str)> {
    let config_dir = PathBuf::from(home).join(".config");
    let mut out = Vec::new();
    for (dir, realm_hint) in [("Trae CN", "cn"), ("Trae", "intl"), ("trae-cn", "cn"), ("trae", "intl")] {
        let path = config_dir.join(dir).join("User").join("globalStorage").join("storage.json");
        if path.exists() {
            out.push((path, realm_hint));
        }
    }
    out
}

fn realm_from_body(body: &Value, realm_hint: &str) -> String {
    let region = body
        .get("userRegion")
        .and_then(|v| v.get("region"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if region.eq_ignore_ascii_case("CN") {
        "cn".into()
    } else if region.eq_ignore_ascii_case("US") || region.eq_ignore_ascii_case("INTL") {
        "intl".into()
    } else {
        realm_hint.into()
    }
}

fn body_uid(body: &Value) -> String {
    body.get("userId")
        .or_else(|| body.get("uid"))
        .or_else(|| body.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

/// 从 storage.json 里解出 iCubeAuthInfo://icube-dc:<holder> 的设备私钥。
fn device_keys(store: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(map) = store.as_object() {
        for (key, value) in map {
            if !key.starts_with("iCubeAuthInfo://icube-dc") {
                continue;
            }
            let holder = key.rsplit(':').next().unwrap_or("").to_string();
            let body = match value {
                Value::String(s) => match decrypt_blob(s) {
                    Ok(b) => b,
                    Err(_) => continue,
                },
                Value::Object(_) => value.clone(),
                _ => continue,
            };
            if let Some(pem) = body.get("privateKeyPEM").and_then(|v| v.as_str()) {
                if !pem.is_empty() {
                    out.push((holder, pem.to_string()));
                }
            }
        }
    }
    out
}

/// 读取本机桌面端指定 uid 的 refreshToken 和设备私钥（同区兜底）。
/// 返回 (refresh_token, private_key_pem)；找不到返回 None。
pub fn desktop_refresh_for(uid: &str, realm: &str) -> Option<(String, String)> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    for (path, realm_hint) in storage_paths(&home) {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Ok(store) = serde_json::from_slice::<Value>(&bytes) else { continue };
        let blob = match store.get("iCubeAuthInfo://icube.cloudide") {
            Some(Value::String(s)) => s.clone(),
            _ => continue,
        };
        let Ok(body) = decrypt_blob(&blob) else { continue };
        let body_realm = realm_from_body(&body, realm_hint);
        if body_uid(&body) != uid || body_realm != realm {
            continue;
        }
        let refresh = body
            .get("refreshToken")
            .or_else(|| body.get("refresh_token"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let keys = device_keys(&store);
        let pem = keys
            .iter()
            .find(|(holder, _)| holder == uid)
            .or_else(|| keys.first())
            .map(|(_, pem)| pem.clone())
            .unwrap_or_default();
        if refresh.is_empty() {
            return None;
        }
        return Some((refresh, pem));
    }
    None
}

/// 读取本机同区桌面端的设备私钥（用于 INTL DeviceProof，按 uid 优先）。
pub fn desktop_device_key(uid: &str, realm: &str) -> Option<String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    for (path, realm_hint) in storage_paths(&home) {
        if realm_hint != realm {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Ok(store) = serde_json::from_slice::<Value>(&bytes) else { continue };
        let keys = device_keys(&store);
        if let Some((_, pem)) = keys.iter().find(|(holder, _)| holder == uid).or_else(|| keys.first()) {
            return Some(pem.clone());
        }
    }
    None
}

/// 扫描本机所有已知凭证位置。
pub fn scan_local_credentials() -> Vec<FoundAccount> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let mut out = Vec::new();

    // 1) Trae 桌面版 storage.json（CN + INTL）
    let config_dir = PathBuf::from(&home).join(".config");
    let candidates = [
        ("Trae CN", "cn"),
        ("Trae", "intl"),
        ("trae-cn", "cn"),
        ("trae", "intl"),
    ];
    for (dir, realm_hint) in candidates {
        let path = config_dir
            .join(dir)
            .join("User")
            .join("globalStorage")
            .join("storage.json");
        if !path.exists() {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(store) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(Value::String(blob)) = store.get("iCubeAuthInfo://icube.cloudide") {
                    match decrypt_blob(blob) {
                        Ok(body) => {
                            if let Some(acc) =
                                account_from_body(&body, realm_hint, &format!("{dir}/storage.json"))
                            {
                                out.push(acc);
                            }
                        }
                        Err(e) => eprintln!("[credentials] {dir} 解密失败: {e}"),
                    }
                }
            }
        }
    }

    // 2) CLI token 文件（JWT 明文）
    for (dir, realm) in [(".trae-cn", "cn"), (".trae", "intl")] {
        let path = PathBuf::from(&home).join(dir).join("trae-jwt-token");
        if let Ok(text) = std::fs::read_to_string(&path) {
            let token = text.trim();
            if token.is_empty() {
                continue;
            }
            // JWT payload 里通常带 uid
            let uid = jwt_claim(token, "uid")
                .or_else(|| jwt_claim(token, "id"))
                .unwrap_or_else(|| format!("cli-{realm}"));
            out.push(FoundAccount {
                uid,
                nickname: "CLI token".into(),
                realm: realm.into(),
                token: token.into(),
                source: format!("{dir}/trae-jwt-token"),
            });
        }
    }

    // 按 uid 去重
    let mut seen = std::collections::HashSet::new();
    out.retain(|a| seen.insert(a.uid.clone()));
    out
}

fn jwt_claim(token: &str, key: &str) -> Option<String> {
    let mut parts = token.split('.');
    let payload = parts.nth(1)?;
    let padded = format!("{}{}", payload, "=".repeat((4 - payload.len() % 4) % 4));
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE, padded).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    // 可能在 data 里嵌套
    v.get(key)
        .or_else(|| v.get("data")?.get(key))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumbled_constants_have_right_length() {
        assert_eq!(ULE.len(), 64);
        assert_eq!(DLE.len(), 64);
    }

    #[test]
    fn jwt_claim_parses_nested() {
        // header.payload.signature，payload 含 data.id
        let payload = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE,
            br#"{"data":{"id":"abc123"}}"#,
        );
        let token = format!("hdr.{payload}.sig");
        assert_eq!(jwt_claim(&token, "id").as_deref(), Some("abc123"));
    }
}
