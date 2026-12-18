mod api;
mod catalog;
mod config;
mod credentials;
mod features;
mod oauth;
mod toolmarkers;
mod upstream;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::serve::ListenerExt;
use oauth::OAuthManager;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let config_path = args
        .iter()
        .position(|a| a == "-config" || a == "--config")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| "config.json".into());

    let state = match config::State::load(config_path.into()) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("[trae2api-rs] 加载配置失败: {e}");
            std::process::exit(1);
        }
    };

    let cn = include_bytes!("../assets/trae_catalog_cn.json");
    let intl = include_bytes!("../assets/trae_catalog_intl.json");
    let mut models = Vec::new();
    match catalog::load_snapshot("cn", cn) {
        Ok(m) => models.extend(m),
        Err(e) => eprintln!("[trae2api-rs] 国内版模型目录加载失败: {e}"),
    }
    match catalog::load_snapshot("intl", intl) {
        Ok(m) => models.extend(m),
        Err(e) => eprintln!("[trae2api-rs] 国际版模型目录加载失败: {e}"),
    }
    let models = Arc::new(models);
    eprintln!("[trae2api-rs] 模型目录: {} 个", models.len());

    // 开机自动签到：后台任务，启动后短暂延迟执行一次，之后每 12 小时巡检一次。
    // checkin() 内置今日已签到判断（checkin_status），重复运行不会重复领取。
    spawn_auto_checkin(state.clone());

    let app = api::router(state.clone(), models, Arc::new(OAuthManager::new()));

    let listen = {
        let cfg = state.config.lock().unwrap();
        let port = std::env::var("PORT").ok().and_then(|p| p.parse::<u16>().ok());
        match port {
            Some(p) => format!("0.0.0.0:{p}"),
            None => cfg.listen.clone(),
        }
    };
    let addr: SocketAddr = listen
        .parse()
        .unwrap_or_else(|_| "127.0.0.1:8791".parse().unwrap());

    eprintln!("[trae2api-rs] 网关: http://{addr}/v1");
    eprintln!("[trae2api-rs] 面板: http://{addr}/");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("绑定端口失败");
    let listener = listener.tap_io(|tcp| {
        let _ = tcp.set_nodelay(true);
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("服务异常");
}

/// 开机自动签到后台任务：启动后 15 秒跑一次，之后每 12 小时巡检。
/// 账号之间错峰 20 秒，避免同时打上游；仅对启用的 CN 账号生效。
/// 用 TRAE_AUTO_CHECKIN=0 可关闭。
fn spawn_auto_checkin(state: Arc<config::State>) {
    if std::env::var("TRAE_AUTO_CHECKIN").ok().as_deref() == Some("0") {
        eprintln!("[auto-checkin] 已通过 TRAE_AUTO_CHECKIN=0 关闭");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        loop {
            let client = reqwest::Client::new();
            let accounts: Vec<config::Account> = {
                let cfg = state.config.lock().unwrap_or_else(|e| e.into_inner());
                cfg.accounts.iter()
                    .filter(|a| a.enabled && a.realm == "cn" && !a.token.is_empty())
                    .cloned().collect()
            };
            eprintln!("[auto-checkin] 开始巡检 {} 个 CN 账号", accounts.len());
            for (i, a) in accounts.iter().enumerate() {
                if i > 0 {
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                }
                match features::checkin(&client, a, "cn").await {
                    Ok(msg) => {
                        eprintln!("[auto-checkin] {} -> {msg}", a.uid);
                        // 签到后同步一次积分到面板显示
                        if let Ok((remain, total)) = features::fetch_credits(&client, a, "cn").await {
                            if let Ok(mut cfg) = state.config.lock() {
                                if let Some(x) = cfg.accounts.iter_mut().find(|x| x.uid == a.uid) {
                                    x.credits_remain = remain;
                                    x.credits_total = total;
                                }
                            }
                            let _ = state.save();
                        }
                    }
                    Err(e) => eprintln!("[auto-checkin] {} 失败: {e}", a.uid),
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(12 * 3600)).await;
        }
    });
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
