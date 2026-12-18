//! Trae 文本协议工具标记解析（兜底）。
//!
//! 上游 SOLO 多数情况下返回原生 `tool_calls`，但有时模型会按 Trae 的文本协议
//! 输出 `<|FunctionCallBegin|>[{...}]<|FunctionCallEnd|>`。本模块在流式文本上
//! 做跨 chunk 缓冲，把完整标记转成 OpenAI tool_calls。
//!
//! 规则（与 Python `ToolMarkerStream` 一致）：
//!   · 标记完整且 JSON 合法 -> 转 tool_calls，正文里不留标记
//!   · JSON 坏 / 名字不认识 / 未闭合 -> 原样保留在正文里，一个字都不吞（fail-open）

use serde_json::{Value, json};

pub const TRAE_TOOL_BEGIN: &str = "<|FunctionCallBegin|>";
pub const TRAE_TOOL_END: &str = "<|FunctionCallEnd|>";
pub const TRAE_TOOL_MAX_BUFFER: usize = 256 * 1024;

/// 解析标记内的 payload -> [{name, arguments}]；认不出返回 None。
///
/// 接受：JSON 数组 / 单个对象 / {"calls":[...]} / {"tool_calls":[...]}；
/// 参数键接受 parameters / arguments / input / args，嵌套 function 子对象也算。
fn parse_call_payload(payload: &str, allowed: Option<&[String]>) -> Option<Vec<(String, String)>> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    let mut raw_items: Vec<Value> = match &parsed {
        Value::Array(a) => a.clone(),
        Value::Object(o) => {
            let mut found = None;
            for key in ["calls", "tool_calls", "function_calls"] {
                if let Some(Value::Array(a)) = o.get(key) {
                    found = Some(a.clone());
                    break;
                }
            }
            found.unwrap_or_else(|| vec![parsed.clone()])
        }
        _ => return None,
    };
    if raw_items.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for item in raw_items.drain(..) {
        let obj = item.as_object()?;
        let fnobj = obj.get("function").and_then(|v| v.as_object());
        let name = obj
            .get("name")
            .or_else(|| obj.get("tool"))
            .or_else(|| obj.get("tool_name"))
            .or_else(|| fnobj.and_then(|f| f.get("name")))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            return None;
        }
        if let Some(allow) = allowed {
            if !allow.iter().any(|n| n == &name) {
                return None;
            }
        }
        let mut args_value: Option<Value> = None;
        for key in ["parameters", "arguments", "input", "args"] {
            if let Some(v) = obj.get(key) {
                if !v.is_null() {
                    args_value = Some(v.clone());
                    break;
                }
            }
        }
        if args_value.is_none() {
            if let Some(f) = fnobj {
                if let Some(v) = f.get("arguments") {
                    if !v.is_null() {
                        args_value = Some(v.clone());
                    }
                }
            }
        }
        let args = match args_value {
            None => "{}".to_string(),
            Some(Value::String(s)) => s,
            Some(other) => serde_json::to_string(&other).unwrap_or_else(|_| "{}".to_string()),
        };
        out.push((name, args));
    }
    Some(out)
}

/// 统计 buf 末尾有多少字节可能是标记前缀（跨 chunk 切断时必须留住）。
///
/// 只按字节比较（标记本身是 ASCII），但返回的字节数必须落在 UTF-8 字符边界上，
/// 否则调用方切片会 panic。
fn marker_prefix_hold(buf: &str) -> usize {
    let limit = std::cmp::min(buf.len(), TRAE_TOOL_BEGIN.len() - 1);
    let mut k = limit;
    while k > 0 {
        // 只在字符边界上尝试切片，避免切进多字节字符内部
        if buf.is_char_boundary(buf.len() - k) {
            let tail = &buf[buf.len() - k..];
            if TRAE_TOOL_BEGIN.starts_with(tail) {
                return k;
            }
        }
        k -= 1;
    }
    0
}

/// 把 buf 切成 (head, tail)，保证 head 的结尾落在 UTF-8 字符边界上。
fn split_at_boundary(buf: &str, cut: usize) -> (String, String) {
    let mut cut = cut.min(buf.len());
    while cut > 0 && !buf.is_char_boundary(cut) {
        cut -= 1;
    }
    (buf[..cut].to_string(), buf[cut..].to_string())
}

/// 流式工具标记状态机。
pub struct ToolMarkerStream {
    buf: String,
    in_call: bool,
    pub emitted: usize,
    pub failed: usize,
    allowed: Option<Vec<String>>,
}

impl ToolMarkerStream {
    pub fn new(allowed: Option<Vec<String>>) -> Self {
        Self { buf: String::new(), in_call: false, emitted: 0, failed: 0, allowed }
    }

    /// 喂入一段上游文本，产出 OpenAI delta 片段：{"content": ...} 或 {"tool_calls": [...]}。
    pub fn feed(&mut self, text: &str) -> Vec<Value> {
        if !text.is_empty() {
            self.buf.push_str(text);
        }
        self.drain()
    }

    /// 收尾：未闭合的标记块原样吐回正文。
    pub fn flush(&mut self) -> Vec<Value> {
        let mut out = Vec::new();
        if self.in_call {
            out.push(json!({"content": format!("{}{}", TRAE_TOOL_BEGIN, self.buf)}));
        } else if !self.buf.is_empty() {
            out.push(json!({"content": self.buf.clone()}));
        }
        self.buf.clear();
        self.in_call = false;
        out
    }

    fn drain(&mut self) -> Vec<Value> {
        let mut out: Vec<Value> = Vec::new();
        loop {
            if !self.in_call {
                let i = match self.buf.find(TRAE_TOOL_BEGIN) {
                    Some(i) => i,
                    None => {
                        let hold = marker_prefix_hold(&self.buf);
                        let cut = self.buf.len() - hold;
                        if cut > 0 {
                            let (head, tail) = split_at_boundary(&self.buf, cut);
                            self.buf = tail;
                            if !head.is_empty() {
                                out.push(json!({"content": head}));
                            }
                        }
                        break;
                    }
                };
                if i > 0 {
                    let (head, tail) = split_at_boundary(&self.buf, i);
                    self.buf = tail;
                    if !head.is_empty() {
                        out.push(json!({"content": head}));
                    }
                }
                self.buf = self.buf[TRAE_TOOL_BEGIN.len()..].to_string();
                self.in_call = true;
                continue;
            }
            let j = match self.buf.find(TRAE_TOOL_END) {
                Some(j) => j,
                None => {
                    if self.buf.len() > TRAE_TOOL_MAX_BUFFER {
                        // 病态超长未闭合块：原样吐回，避免内容被困死
                        let chunk = format!("{}{}", TRAE_TOOL_BEGIN, self.buf);
                        self.buf.clear();
                        self.in_call = false;
                        self.failed += 1;
                        out.push(json!({"content": chunk}));
                    }
                    break;
                }
            };
            let payload = self.buf[..j].to_string();
            self.buf = self.buf[j + TRAE_TOOL_END.len()..].to_string();
            self.in_call = false;
            match parse_call_payload(&payload, self.allowed.as_deref()) {
                Some(calls) => {
                    let tcs: Vec<Value> = calls
                        .into_iter()
                        .map(|(name, arguments)| {
                            let idx = self.emitted;
                            self.emitted += 1;
                            json!({
                                "index": idx,
                                "id": format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]),
                                "type": "function",
                                "function": {"name": name, "arguments": arguments}
                            })
                        })
                        .collect();
                    out.push(json!({"tool_calls": tcs}));
                }
                None => {
                    // fail-open：原样保留标记，绝不吞内容
                    self.failed += 1;
                    out.push(json!({"content": format!("{}{}{}", TRAE_TOOL_BEGIN, payload, TRAE_TOOL_END)}));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &Value) -> Vec<String> {
        v.get("tool_calls")
            .and_then(|t| t.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.get("function").and_then(|f| f.get("name")).and_then(|n| n.as_str()))
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn parses_complete_marker_across_chunks() {
        let mut st = ToolMarkerStream::new(None);
        let mut out = Vec::new();
        for part in ["<|Func", "tionCallBegin|>[{\"na", "me\":\"get_weather\",\"parameters\":{\"city\":\"北京\"}}]<|FunctionCallEnd|>"] {
            out.extend(st.feed(part));
        }
        let calls: Vec<String> = out.iter().flat_map(names).collect();
        assert_eq!(calls, vec!["get_weather".to_string()]);
    }

    #[test]
    fn keeps_unclosed_marker_as_content() {
        let mut st = ToolMarkerStream::new(None);
        let mut out = st.feed("hello <|FunctionCallBegin|>[{\"name\":\"x\"");
        out.extend(st.flush());
        let text: String = out
            .iter()
            .filter_map(|v| v.get("content").and_then(|c| c.as_str()))
            .collect();
        assert!(text.contains("hello"));
        assert!(text.contains("<|FunctionCallBegin|>"));
    }

    #[test]
    fn rejects_unknown_tool_name() {
        let mut st = ToolMarkerStream::new(Some(vec!["get_weather".to_string()]));
        let out = st.feed("<|FunctionCallBegin|>[{\"name\":\"evil\",\"parameters\":{}}]<|FunctionCallEnd|>");
        assert!(names(&out[0]).is_empty());
        assert!(out[0].get("content").is_some());
    }

    #[test]
    fn plain_text_passes_through() {
        let mut st = ToolMarkerStream::new(None);
        let out = st.feed("just text");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].get("content").and_then(|c| c.as_str()), Some("just text"));
    }

    #[test]
    fn multibyte_text_does_not_panic_on_boundary() {
        // 中文等多字节字符必须原样透传，且切片不得落在字符中间
        let mut st = ToolMarkerStream::new(None);
        let text = "今天天气不错，检查。";
        let out = st.feed(text);
        let joined: String = out
            .iter()
            .filter_map(|v| v.get("content").and_then(|c| c.as_str()))
            .collect();
        assert_eq!(joined, text);
    }

    #[test]
    fn multibyte_prefix_before_marker_is_preserved() {
        let mut st = ToolMarkerStream::new(None);
        let mut out = st.feed("好的，");
        let marker = "<|FunctionCallBegin|>[{\"name\":\"get_weather\",\"parameters\":{\"city\":\"北京\"}}]<|FunctionCallEnd|>";
        out.extend(st.feed(marker));
        let text: String = out
            .iter()
            .filter_map(|v| v.get("content").and_then(|c| c.as_str()))
            .collect();
        assert_eq!(text, "好的，");
        let call_names: Vec<String> = out.iter().flat_map(names).collect();
        assert_eq!(call_names, vec!["get_weather".to_string()]);
    }
}
