mod api;
mod catalog;
mod config;
mod credentials;
mod features;
mod oauth;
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

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
