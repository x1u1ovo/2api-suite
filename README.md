# 2api-suite

把几个「网页端 / 免费额度」的 AI 服务包装成 **OpenAI 兼容 API** 的反向代理网关合集。

各项目相互独立、互不依赖，共用一套思路：账号池轮转 → 伪装成官方客户端请求上游 →
对外暴露 `/v1/models`、`/v1/chat/completions`，再配一个本地面板管理账号与额度。

> ⚠️ 仅供学习与研究使用。所有项目都依赖**逆向未公开接口**和**个人账号凭证**，
> 上游随时可能改协议或封号。请遵守各服务商的条款，风险自负，不要公开分发或商用。

## 项目一览

| 目录 | 语言 | 上游服务 | 默认端口 | 说明 |
| --- | --- | --- | --- | --- |
| [`codearts2api/`](codearts2api/) | Go | 华为云 CodeArts Agent（盘古助手 / 码道） | `7866` | 纯 Go 直连，OAuth2+PKCE 登录，多账号轮转、token 自动续期、每日签到领积分、WebUI |
| [`workbuddy2api-panel/`](workbuddy2api-panel/) | Go | WorkBuddy CN | `7863` | 账号池 / 签到 / 成长任务 / 模型档位，功能最全（自带大面板） |
| [`opencode2api-rs/`](opencode2api-rs/) | Rust | opencode.ai（zen / inference） | `8080`（控制台 `8081`） | Rust 实现，多账号池 + 精简控制台，上游请求交给本地转发子进程 |
| [`trae2api-rs/`](trae2api-rs/) | Rust | Trae 国内版 / 国际版 | `8792` | 纯 Rust 双区网关：SOLO/raw_chat 双通道、浏览器 OAuth 登录、自动签到、消费倍率展示，内置面板 |

每个子目录都有自己的 README，细节看各自的文档。

## 快速开始

### codearts2api（Go）

```bash
cd codearts2api
make linux                 # bin/ 下 4 个静态二进制
./login.sh                 # 华为云账号 OAuth 登录 → auths/
cp config.example.json config.json
export CA2A_API_KEY=$(openssl rand -hex 24)   # 必填，否则拒绝启动
./bin/codearts2api -config config.json
# 打开 http://127.0.0.1:7866/ ，服务端已注入 api_key，打开即登录
```

### workbuddy2api-panel（Go）

```bash
cd workbuddy2api-panel
cp config.example.json config.json   # 填 api_key / 上游配置
go build -o wb2api ./cmd/...         # 或直接用 Dockerfile / docker-compose.yml
./wb2api -config config.json
# 面板 http://127.0.0.1:7863/panel/
```

### opencode2api-rs（Rust）

```bash
cd opencode2api-rs
cp config.example.json config.json   # 填 accounts[].key / server_keys / webui 密码
# 把上游转发程序放到 relay-bin/opencode2api（或改 config.json 的 relay.binary）
cargo build --release
./target/release/opencode2api-rs -config config.json
# API http://127.0.0.1:8080  控制台 http://127.0.0.1:8081
```

### trae2api-rs（Rust，Trae 双区）

```bash
cd trae2api-rs
./start.sh                             # 首次自动 cargo build --release
# 或手动：cargo build --release && cp config.example.json config.json
# 面板「＋添加账号」浏览器 OAuth 登录（支持国内/国际切换）
# API http://127.0.0.1:8792/v1  面板 http://127.0.0.1:8792/
```


```bash
cp config.example.json config.json   # 填 api_key / accounts（access_token）
cargo build --release
# API http://127.0.0.1:8792/v1  面板 http://127.0.0.1:8792/
```

## 目录约定

- `config.json`、`auths/`、`.api_key`、`*.log`、`data/`、`bin/`、`target/` 均**不入库**
  （见各子项目的 `.gitignore`），首次部署从 `config.example.json` 复制。
- 所有项目的监听地址默认都是回环 `127.0.0.1`，需要对外请自行加 Nginx 反代 + HTTPS。

## 共同的使用姿势

客户端（Cherry Studio / Open WebUI / one-api / new-api / 各类 IDE 插件）里填：

```
Base URL : http://127.0.0.1:<端口>/v1
API Key  : 各项目 config.json 里的 api_key / server_keys
模型      : 调用 GET /v1/models 获取
```

## License

各子项目见各自的 `LICENSE`（均为 MIT）。
