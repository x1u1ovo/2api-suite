# relay-gateway（opencode2api-rs）

Rust 重写的 API 网关：多账号池 + 精简控制台（对接原上游转发程序）。

## 结构

```
opencode2api-rs/
├── Cargo.toml
├── config.example.json        # 配置样例（复制成 config.json 后填自己的 key）
├── config.json                # 主配置（账号、API Key、控制台账号、relay 参数，本地生成，不入库）
├── relay-bin/opencode2api     # 上游转发引擎（不入库，见下方说明）
├── relay.config.json          # 由网关生成，供本地上游转发子进程使用（不入库）
├── relay.log                  # 子进程请求日志（网关据此统计每个账号）
├── relay.stdout.log           # 子进程 stdout/stderr
├── assets/index.html          # 控制台（内嵌进二进制）
└── src/
    ├── main.rs                # API 代理 + 管理接口 + 控制台
    ├── relay.rs               # 子进程托管 / 日志跟踪
    └── tls13.rs               # TLS 1.3 / 指纹相关实现
```

> `relay-bin/opencode2api` 是上游转发程序（非本仓库源码，且体积较大），
> 不入版本库。使用前把它放到 `relay-bin/opencode2api`（或改 `config.json` 的
> `relay.binary` 指向它），并保证可执行。
>
> `config.json`、`relay.config.json`、日志均已在 `.gitignore` 中排除；
> 首次部署请 `cp config.example.json config.json` 后填入自己的 key / 密码。

网关本身对外提供 `/v1/*` 与 `/api/*`；真正的上游请求交给本机的转发子进程
（`config.json` 的 `relay.binary`）。子进程只监听回环地址，不对外暴露。

## 启动

```bash
./target/release/opencode2api-rs -config config.json
# 可选覆盖： -listen 127.0.0.1:8080   -web-listen 127.0.0.1:8081
```

- API：`http://127.0.0.1:8080`（`Authorization: Bearer <server_keys 中的 key>`）
- 控制台：`http://127.0.0.1:8081`（账号 `config.webui.username`，密码同原配置）
- `GET /healthz` 健康检查

启动时会：清理配置里的旧渠道字段（`go_keys`、`upstream.go`、`prefer: "go"`），
把旧的 `zen_keys` 迁移成 `accounts`，并生成 `relay.config.json` 后拉起子进程。
子进程异常退出会被自动重启。

## 配置要点

| 字段 | 说明 |
| --- | --- |
| `accounts[]` | 账号池：`{id, name, key, enabled, created}`，界面/接口增删改 |
| `server_keys[]` | 调用网关用的 API Key |
| `anonymous` | 是否启用免密钥的内置"匿名通道" |
| `webui` | 控制台账号（`password_hash` argon2id，或明文 `password`） |
| `relay.binary` | 上游转发程序路径 |
| `relay.config` | 生成的子进程配置路径 |
| `relay.listen` / `relay.web_listen` | 子进程监听的本地地址（默认 18080 / 18081） |
| `relay.server_key` | 网关调用子进程用的内部 Key |
| `relay.log` | 子进程 JSON 日志路径（用于统计） |

## 接口

网关 API（同 OpenAI 兼容）：

- `GET /v1/models`
- `POST /v1/chat/completions`（流式/非流式）
- 其它 `/v1/*` 原样转发

控制台 API（需登录，Cookie `relay_session` 或 `Authorization: Bearer <token>`）：

- `POST /api/login`、`POST /api/logout`
- `GET /api/overview`、`GET /api/accounts`、`POST /api/accounts`
- `PATCH /api/accounts/{id}`、`DELETE /api/accounts/{id}`、`POST /api/accounts/{id}/test`
- `GET /api/models`、`GET /api/keys`、`POST /api/keys/add`、`DELETE /api/keys/{idx}`
- `GET /api/logs`、`GET /api/settings`、`PUT /api/settings`

## 说明

- 控制台为深色精简风格：概览 / 账号池 / 模型 / API Keys / 日志 / 设置，4 秒轮询。
- 账号页会额外显示内置的"匿名通道"行（当 `anonymous` 为真）。
- 修改账号或设置会重写 `relay.config.json` 并重启子进程（约 1–2 秒）。
- 账号的请求数、Token、耗时就来自子进程日志（`relay.log`）。
