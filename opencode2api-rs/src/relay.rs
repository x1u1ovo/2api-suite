//! Supervisor for the upstream relay binary.
//!
//! The upstream provider gates free-model traffic on details of the client
//! handshake that only the reference relay implements correctly, so this
//! gateway runs that relay as a local child process (loopback only) and
//! forwards `/v1/*` traffic to it. Accounts (upstream keys) are written into
//! the child's configuration; changing them restarts the child.

use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

pub struct Relay {
    pub bin: PathBuf,
    pub cfg: PathBuf,
    pub api_listen: String,
    pub web_listen: String,
    pub server_key: String,
    pub log_path: PathBuf,
    pub stdout_path: PathBuf,
    child: Mutex<Option<Child>>,
}

impl Relay {
    pub fn new(
        bin: PathBuf,
        cfg: PathBuf,
        api_listen: String,
        web_listen: String,
        server_key: String,
        log_path: PathBuf,
        stdout_path: PathBuf,
    ) -> Relay {
        Relay {
            bin,
            cfg,
            api_listen,
            web_listen,
            server_key,
            log_path,
            stdout_path,
            child: Mutex::new(None),
        }
    }

    pub fn write_config(&self, base: &Value, keys: &[String]) -> Result<(), String> {
        let mut cfg = base.clone();
        if let Some(o) = cfg.as_object_mut() {
            o.remove("accounts");
            o.remove("relay");
            o.remove("pool");
        }
        if !cfg["webui"].is_object() {
            cfg["webui"] = json!({});
        }
        if let Some(w) = cfg["webui"].as_object_mut() {
            w.remove("password");
            w.remove("auto_login");
        }
        cfg["listen"] = json!(self.api_listen);
        cfg["webui"]["listen"] = json!(self.web_listen);
        cfg["server_keys"] = json!([self.server_key]);
        cfg["zen_keys"] = json!(keys);
        if !cfg["logging"].is_object() {
            cfg["logging"] = json!({});
        }
        cfg["logging"]["file_path"] = json!(self.log_path.to_string_lossy());
        if cfg.get("upstream").and_then(|v| v.get("go")).is_some() {
            if let Some(u) = cfg["upstream"].as_object_mut() {
                u.remove("go");
            }
        }
        if cfg.get("go_keys").is_some() {
            if let Some(o) = cfg.as_object_mut() {
                o.remove("go_keys");
            }
        }
        if cfg.get("prefer").and_then(|v| v.as_str()) == Some("go") {
            cfg["prefer"] = json!("zen");
        }
        let s = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
        let tmp = self.cfg.with_extension("json.tmp");
        std::fs::write(&tmp, s).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.cfg).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut c) = guard.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    pub fn start(&self) -> Result<(), String> {
        self.stop();
        let out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.stdout_path)
            .map_err(|e| format!("open relay stdout: {}", e))?;
        let err = out.try_clone().map_err(|e| e.to_string())?;
        let cmd = Command::new(&self.bin)
            .arg("-config")
            .arg(&self.cfg)
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn();
        match cmd {
            Ok(c) => {
                *self.child.lock().unwrap() = Some(c);
                Ok(())
            }
            Err(e) => Err(format!("spawn relay: {}", e)),
        }
    }

    pub fn restart(&self, base: &Value, keys: &[String]) -> Result<(), String> {
        self.write_config(base, keys)?;
        self.start()
    }

    pub fn alive(&self) -> bool {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(c) = guard.as_mut() {
                return matches!(c.try_wait(), Ok(None));
            }
        }
        false
    }
}

/// Reads new lines the relay appended to its JSON log since the last call.
pub struct LogTail {
    pub offset: u64,
}

impl LogTail {
    pub fn new() -> LogTail {
        LogTail { offset: 0 }
    }

    pub fn read_new(&mut self, path: &PathBuf) -> Vec<Value> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        let len = meta.len();
        if len < self.offset {
            self.offset = 0;
        }
        if len == self.offset {
            return Vec::new();
        }
        let mut f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(_) => return Vec::new(),
        };
        use std::io::{Seek, SeekFrom};
        if f.seek(SeekFrom::Start(self.offset)).is_err() {
            return Vec::new();
        }
        let mut buf = String::new();
        let _ = f.read_to_string(&mut buf);
        let consumed = buf.len() as u64;
        // Only advance over complete lines.
        let complete = match buf.rfind('\n') {
            Some(i) => i + 1,
            None => 0,
        };
        self.offset += complete as u64;
        let _ = consumed;
        let mut out = Vec::new();
        for line in buf[..complete].lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                out.push(v);
            }
        }
        out
    }
}

/// "2026-12-17T11:59:17.816761953+08:00" -> epoch milliseconds
pub fn parse_rfc3339_ms(s: &str) -> u64 {
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return 0;
    }
    let num = |a: usize, b: usize| -> i64 { s[a..b].parse::<i64>().unwrap_or(0) };
    let (y, mo, d) = (num(0, 4), num(5, 7), num(8, 10));
    let (h, mi, sec) = (num(11, 13), num(14, 16), num(17, 19));
    let mut ms = 0i64;
    if bytes.len() > 20 && bytes[19] == b'.' {
        let frac: String = s[20..].chars().take_while(|c| c.is_ascii_digit()).collect();
        let f3: String = frac.chars().take(3).collect();
        let padded = format!("{:0<3}", f3);
        ms = padded.parse::<i64>().unwrap_or(0);
    }
    // timezone
    let mut offset_min = 0i64;
    if let Some(idx) = s.rfind(['+', '-']) {
        if idx > 19 {
            let sign = if bytes[idx] == b'+' { 1 } else { -1 };
            let hh = s[idx + 1..idx + 3].parse::<i64>().unwrap_or(0);
            let mm = s.get(idx + 4..idx + 6).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            offset_min = sign * (hh * 60 + mm);
        }
    }
    // days from civil
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + h * 3600 + mi * 60 + sec - offset_min * 60;
    (secs * 1000 + ms) as u64
}
