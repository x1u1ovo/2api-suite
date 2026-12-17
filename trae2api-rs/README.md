# Trae2API-RS

把 Trae **国内版 / 国际版** 的原生模型服务封装成 **OpenAI 兼容 API** 的纯 Rust 网关。
本项目是 [trae2api-hub](https://github.com/shuishuipingan/trae2api-hub) 的 Rust 重写：
独立二进制，**不依赖 Python** 运行，双区账号池 + 流式推理 + workbuddy 风格面板。

> ⚠️ 仅供学习与研究使用。依赖逆向未公开接口与个人账号凭证，风险自负。

## 功能

- 双区路由：国内版 `trae-api-cn.mchost.guru` / 国际版 `core-normal.traeapi.us`，按模型归属自动选区，支持 `X-Realm` 显式指定
- OpenAI 兼容：`/v1/models`、`/v1/chat/completions`（流式 SSE + 非流式聚合）、`/v1/messages`
- 双区模型目录：内置 CN/INTL 快照，49 个可聊模型（含 reasoning_model）
- 多账号池：按调用次数均衡选号，冷却/禁用过滤，用量与 Token 统计
- 面板：workbuddy 风格浅色仪表盘（账号池 / 模型 / 调用历史 / 设置），API Key 自动注入登录

## 构建与运行

```bash
cd rust/standalone
cargo build --release
cp config.example.json config.json      # 填 api_key / panel_password / accounts
./target/release/trae2api-rs -config config.json
# 或 PORT=8792 ./target/release/trae2api-rs
```

- API：`http://127.0.0.1:8792/v1`
- 面板：`http://127.0.0.1:8792/`（密码默认 `admin`）

## 配置

```jsonc
{
  "listen": "127.0.0.1:8792",
  "api_key": "填一个随机串，客户端 Bearer 用它",
  "panel_password": "admin",
  "default_realm": "cn",
  "accounts": [
    { "uid": "账号ID", "nickname": "备注", "realm": "cn|intl",
      "token": "access_token", "enabled": true }
  ],
  "api_keys": []
}
```

账号凭证的获取（浏览器 OAuth）由原版 trae2api-hub 完成；把导出的账号按上面格式填入
`accounts` 即可。Rust 版当前聚焦于网关转发，OAuth 登录/签到/活动积分等仍需原版或后续接入。

## 客户端

```
Base URL : http://127.0.0.1:8792/v1
API Key  : config.json 里的 api_key
模型      : GET /v1/models 获取（含 realm 字段）
```

## 说明

- 鉴权头按双区实测实现：CN 用 `Cloud-IDE-JWT`，INTL raw_chat 用 `Bearer` + 当前客户端版本头
- 上游 SSE 事件（metadata/output/token_usage/done/error）解析后转成 OpenAI chunk
- 面板 HTML 通过 `include_str!` 内嵌，服务端注入 `api_key`，打开即登录

## License

MIT
