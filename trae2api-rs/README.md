# Trae2API-RS

把 Trae **国内版 / 国际版** 的原生模型服务封装成 **OpenAI 兼容 API** 的纯 Rust 网关。
独立二进制，双区账号池 + 浏览器 OAuth + 自动签到 + 流式推理 + 内置管理面板。

> ⚠️ 仅供学习与研究使用。依赖逆向未公开接口与个人账号凭证，风险自负。

## 功能

- 双区路由：国内版 `trae-api-cn.mchost.guru` / 国际版 `core-normal.traeapi.us`，按模型归属自动选区，支持 `X-Realm` 显式指定
- OpenAI 兼容：`/v1/models`、`/v1/chat/completions`（流式 SSE + 非流式聚合）、`/v1/messages`
- 双区模型目录：内置 CN/INTL 快照，49 个可聊模型（含 reasoning_model）
- 多账号池：按调用次数均衡选号，冷却/禁用过滤，用量与 Token 统计
- 面板：workbuddy 风格浅色仪表盘（账号池 / 模型 / 调用历史 / 设置），API Key 自动注入登录

## 构建与运行

```bash
cd trae2api-rs
./start.sh                              # 首次自动 cargo build --release
# 或手动：cargo build --release
# cp config.example.json config.json    # 填 api_key / panel_password / accounts
# ./target/release/trae2api-rs -config config.json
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

账号可通过面板「＋添加账号」浏览器 OAuth 登录获取（支持 CN / 国际版切换，每次登录
强制重新认证），或把导出的账号文件放进 `accounts/` 目录自动导入。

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
