# Model Audit v3

`model-audit` 是 Rust 单文件 HTTP 反向代理。默认链路为 `客户端 → 127.0.0.1:3426 → http://127.0.0.1:3000`。代理转发请求方法、路径、查询参数、客户端鉴权头和正文，记录模型、用量、时延及推理信号。告警不拦截响应。被动审计和报告只需要编译后的可执行文件。

## 构建与运行

在构建机安装 Rust stable 和 C 编译工具链。小内存 VPS 可直接部署构建产物。

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
./target/release/model-audit serve
```

构建后可用 Node.js 24+ 和 Firefox 运行 `node tests/web.mjs`，检查筛选重置和探针估算。

省略子命令也会启动代理。所有命令均以**当前工作目录**为根目录。已有部署保留原来的 `data/` 和 `.env`，在同一目录运行新二进制即可读取原有数据。缺少 `data/config.json` 时，程序从编译时嵌入的 [config.example.json](config.example.json) 创建配置。允许只覆盖部分字段，包括 `defaults` 和 `anomaly` 下的单个字段。修改监听地址、上游或保留期后重启服务。

### 指定目标和交叉编译

在目标平台原生构建时使用上面的 Cargo 命令。GNU 目标依赖部署机器的 glibc 版本。跨平台部署可在安装了 Docker 或 Podman 的构建机上用 [cross](https://github.com/cross-rs/cross) 构建 Linux musl 版本。按 VPS 的 `uname -m` 选择 `x86_64-unknown-linux-musl` 或 `aarch64-unknown-linux-musl`。

```sh
cargo install cross --locked
TARGET=x86_64-unknown-linux-musl
rustup target add "$TARGET"
cross build --release --locked --target "$TARGET"
file "target/$TARGET/release/model-audit"
```

将 `target/release/model-audit` 或 `target/$TARGET/release/model-audit`、`deploy/model-audit.service.example` 复制到 VPS 的临时部署目录。

## 桌面后台审计（Arch Linux）

将 [config.example.json](config.example.json) 复制到工作目录的 `data/config.json`。修改 `upstream` 指向实际模型服务，例如 `https://api.openai.com`。保持 `newApi.enabled=false` 和 `breaker.enabled=false`。此时无需管理令牌，控制模块不会访问 New API。仅做被动审计时，另将 `anomaly.autoVerifyFreeOnAnomaly` 设为 `false`。

以下为首次安装，升级时保留配置和数据库。

```sh
install -Dm755 target/release/model-audit ~/.local/bin/model-audit
install -Dm600 config.example.json ~/.local/state/model-audit/data/config.json
install -Dm600 .env.example ~/.config/model-audit/env
install -Dm644 deploy/model-audit-user.service.example ~/.config/systemd/user/model-audit.service
nano ~/.local/state/model-audit/data/config.json
systemctl --user daemon-reload
systemctl --user enable --now model-audit
journalctl --user -u model-audit -n 30
cd ~/.local/state/model-audit
~/.local/bin/model-audit report
```

用户登录后服务自动启动。将 CLI 或 IDE 的 API 地址设为 `http://127.0.0.1:3426`，需要 OpenAI 版本前缀的客户端使用 `http://127.0.0.1:3426/v1`。访问 [本机仪表盘](http://127.0.0.1:3428/) 查看记录。配置和环境变更后运行 `systemctl --user restart model-audit`。命令行需在同一工作目录运行。服务从 EnvironmentFile 加载变量，手动调用 CLI 时在 shell 中导出相应变量。

## VPS 多渠道代理与监听器

客户端继续发送鉴权头。如果客户端会附加 `/v1`，上游地址不要重复这一段。VPS 建议保留回环监听，使用 SSH 隧道访问管理端口。

- 主监听器默认使用 `127.0.0.1:3426`。普通路径转发到 `upstream`。当 `downstream.enabled=false` 时，同一监听器也接受 `/u/{slug}/...`。
- 设置 `downstream.enabled=true` 后，只有独立的 `127.0.0.1:3427` 监听器接受命名路由。可将 New API 的某个渠道地址设为 `http://127.0.0.1:3427/u/local-codex`。前置部署则把主监听器的 `upstream` 指向 New API。代理只转发到静态配置的 HTTP(S) 地址，移除渠道前缀，保留查询参数，不跟随上游重定向。
- 新配置默认在 `http://127.0.0.1:3428` 提供管理页面。设置 `admin.bearerTokenEnv` 后，启动时从环境变量读取令牌，管理 API 校验 `Authorization: Bearer …`，网页在连接时提示输入。存在 Origin 时校验它与 Host 一致。配置也支持 `admin.bearerToken`。设置 `admin.enabled=false` 可关闭此监听器。
- v2 单上游配置保留原端口和 JSONL 输出，默认不开管理端口。添加 `admin` 或 `channels` 后，按 v3 的默认值加载新增字段。设置 `legacyJsonl=true` 可继续镜像前置代理的审计与告警。

以下配置可合并进 [config.example.json](config.example.json)。`apiKeyEnv` 仅用于主动核验，`newApiChannelId` 绑定 New API 的渠道编号。别名按请求模型声明，也可传入整个渠道共享的返回模型数组。

```json
{
  "upstream": "https://api.openai.com",
  "channels": [
    {
      "slug": "local-codex",
      "upstream": "http://127.0.0.1:8000",
      "provider": "openai",
      "apiKeyEnv": "LOCAL_CODEX_KEY",
      "model": "gpt-5",
      "newApiChannelId": 7,
      "free": true,
      "allowedAliases": {"local-model": ["local-model-2026"]}
    }
  ],
  "downstream": {"enabled": false},
  "admin": {"enabled": true, "bearerTokenEnv": "MODEL_AUDIT_ADMIN_TOKEN"}
}
```

## 可选 New API 熔断器

将命名路由指向各自的真实供应商，避免转发回同一个 New API 入口。只对设置了唯一 `newApiChannelId` 的命名渠道自动操作。前置代理的 `front` 流量不归因到具体渠道。先导出 `NEW_API_ADMIN_TOKEN`，将 `userId` 改为管理员 ID，在配置中合并以下字段并重启。

```json
{
  "newApi": {"enabled": true, "baseUrl": "http://127.0.0.1:3000", "tokenEnv": "NEW_API_ADMIN_TOKEN", "userId": 1, "timeoutMs": 10000},
  "breaker": {"enabled": true, "dryRun": true, "action": "demote", "demotePriority": -100, "minAlternatives": 1,
    "cooldownMinutes": 30, "backoffScheduleMinutes": [30, 60, 120, 360],
    "halfOpenRequiredSuccesses": 3, "halfOpenProbeSpacingMinutes": 5,
    "healthTripThreshold": 40, "sustainedIncidentMinutes": 15}
}
```

- **Closed** 同一渠道和模型连续两次出现相同的家族或档位错配、至少两次观测后健康分持续低于 40 达 15 分钟，或主动探针完成并判定 `FAIL` 时触发。单次被动请求不会触发。
- **保护检查** 对目标的每个分组与模型组合，至少保留一个启用且未处于 Open 的其他渠道。缺少覆盖时记录 `BLOCKED_LAST_CHANNEL` 并告警。默认 `dryRun` 完成读取与检查，记录 `DRY_RUN`，不写入远端。确认模拟结果后，设为 `false` 并重启以启用写入。
- **Open** 保存原优先级和状态。`demote` 只改优先级，`disable` 只改状态为 2。每次写入前后都读取目标并校验，PUT 仅携带 ID 和需要修改的字段。远端设置被人工改动时记录 `MANUAL_OVERRIDE`，校验失败时记录 `WRITE_FAILED`，两者都会暂停自动操作。
- **HalfOpen** 默认冷却 30 分钟后，直连渠道重跑失败的探针，被动异常使用快速 FPD。连续通过三次后恢复原设置，间隔至少 5 分钟。未通过则重新 Open，依次等待 60、120、360 分钟，之后保持 360 分钟。显式退避表从第一个值开始，否则 `cooldownMinutes` 指定首次等待。恢复探针遵守日预算、`autoPaid` 和 `autoDeep`。仅将真实免费渠道标为 `free`，付费渠道需开启 `probes.autoPaid` 才能自动探测恢复。

```sh
./model-audit breaker status
./model-audit breaker status --channel local-codex
./model-audit breaker simulate --channel local-codex --reason drill
./model-audit breaker restore --channel local-codex
./model-audit breaker restore --channel local-codex --apply
```

Control 页展示状态和操作日志。管理 API 提供 GET `/api/v3/breakers`、GET `/api/v3/control-log`、POST `/api/v3/breakers/{slug}/simulate`（可选 `{"reason":"drill"}`）和 POST `/api/v3/breakers/{slug}/restore`。恢复默认预览，`--apply` 或 `{"apply":true}` 在关闭 dry run 后才执行。首次发现人工改动会中止操作。核对远端后对已暂停的渠道显式执行恢复会覆盖当前值，并清除暂停。

### 用量与渠道面板

设置 `newApi.enabled=true` 并提供 `NEW_API_ADMIN_TOKEN` 后，Web 的 New API 页展示 Token 用量趋势、请求数、实时 RPM / TPM、模型用量和渠道状态，可切换 24 小时、7 天、30 天或立即刷新。总览页显示今日与 24 小时 Token 用量摘要，渠道页为已映射 `newApiChannelId` 的渠道附加状态、周期请求数与 Token 量。渠道 Token 量由消费日志汇总，每次最多读取最近 2000 条，超出时响应中的 `summary.logsCapped` 为 `true`。面板只读，无需启用熔断器。管理 API 为 GET `/api/v3/newapi?range=24h|7d|30d`，加 `&refresh=true` 跳过缓存。

## Telegram 与 Webhook

通过 @BotFather 创建机器人，向机器人发送消息或将它加入目标群组，从 Bot API 的 getUpdates 结果获取 chat.id。在服务进程的环境中设置 `TELEGRAM_BOT_TOKEN`。将下面的 `chatId` 替换为目标会话。运行 `./model-audit notify test` 直接调用 Telegram 的 `sendMessage`。默认直连，使用 Clash 时将 `proxy` 设为本地 HTTP 代理地址，例如 `http://127.0.0.1:7890`。自建 Bot API 服务可覆盖 `notify.telegram.apiBase`。Telegram 使用显式 `proxy` 配置。Webhook 单独启用，发送 JSON POST。

```json
{
  "notify": {
    "telegram": {
      "enabled": true,
      "botTokenEnv": "TELEGRAM_BOT_TOKEN",
      "chatId": "-1001234567890",
      "apiBase": "https://api.telegram.org",
      "proxy": null,
      "parseMode": "HTML"
    },
    "webhook": {"enabled": false, "url": "https://example.org/audit"}
  }
}
```

Low 只记录，Medium 合并 15 分钟，High 和 Critical 立即入队并去重 30 分钟。同一事件连续 3 次有效观测正常后恢复，规则再次触发时清零计数。仅向已成功收到该事件告警的目标发送恢复通知，按目标、渠道、模型和规则去重 30 分钟。事件恢复时取消所有待发和待重试的告警。若发送过程中事件已恢复，投递成功后会补发恢复通知。投递回执随事件保留，不受发件箱清理或配额名称变化影响。服务从 SQLite 发件箱投递，失败后依次等待 30 秒、2 分钟、10 分钟，之后每小时重试，累计 8 次失败后停止。确认事件会停止新增告警并取消尚未领取的合并项。Telegram 告警通知与 Web 管理面板默认使用中文展示。

回执和去重记录按 Telegram 聊天 ID 或 Webhook URL 的哈希值区分收件人。更改目标后，旧目标的待发消息不会转发给新目标。旧版数据库只记录通知方式，升级时按当时的配置绑定一次收件人。

Telegram 和 Webhook 分别记录领取、重试、成功、取消和终态失败。发送期间进程退出仍可能造成重复投递。双层审计通过 `audit_links` 关联两侧证据，在响应 ID 非空、规范模型与规则相同、相隔不超过 5 秒且另一层存在有效投递记录时合并通知。入口缺少响应 ID 时，若最近 5 秒已有同模型下游记录，则抑制入口通知。

## Telegram 私聊指令

指令接收默认关闭，不影响原告警。仅在机器人由本服务独占时启用，要求 Telegram 端没有 webhook。沿用 `notify.telegram` 的 `enabled`、`chatId`、`botTokenEnv`、`apiBase`、`proxy` 和 `parseMode`。令牌放在服务环境，不写入配置。将下列 `commands` 片段合并到 `notify.telegram`，替换示例私聊 ID、渠道和别名后重启。数字 ID 需要同时匹配私聊和发送者。`allowedChatIds` 为空时使用现有 `chatId`，非空时替换默认范围，`allowedUserIds` 非空时还需匹配发送者。

```json
{
  "commands": {
    "enabled": true,
    "registerMenu": true,
    "allowedChatIds": [123456789],
    "allowedUserIds": [123456789],
    "allowProbes": true,
    "allowPaid": true,
    "allowedChannels": ["magpie-codex", "tokenshop-codex", "tokenshop-grok", "magpie-aws"],
    "allowedProbes": ["fpd", "ladder", "pelican", "cache", "billing", "fidelity", "niah"],
    "allowedTiers": ["quick", "standard"],
    "aliases": {"mc":"magpie-codex", "tc":"tokenshop-codex", "tg":"tokenshop-grok", "ma":"magpie-aws"},
    "cooldownSeconds": 60,
    "allowControl": false,
    "dailyDigestHour": null
  }
}
```

机器人菜单共 7 项：`/quota`、`/status`、`/alerts`、`/verify`、`/probe`、`/runs`、`/help`。前六项可简写为 `/q`、`/s`、`/a`、`/v`、`/p`、`/r`。关闭 `allowProbes` 时隐藏测试相关菜单和按钮。启用 `newApi.enabled` 后增加第 8 项 `/usage`（简写 `/u`）。

日常操作点按钮即可，下表文字指令仍全部可用：

- `/start` 或 `/help` 打开操作面板，可查看或刷新配额、查看状态、快速核验、选择探针和查看最近任务。
- `/quota` 下方可刷新，按 5h、7d 或全部筛选，并对前 3 个有效窗口申请静默 1 小时或解除静默。
- `/verify` 列出可核验渠道。`/probe` 先选渠道，再选探针与档位。
- 需要确认的操作附「✅ 一键确认」和「❌ 取消」，无需输入 6 位确认码。
- 排队或运行中的任务附「⏹ 取消」按钮。
- `/status` 下方可进入告警、渠道健康、近期失败（1 小时或 24 小时）、熔断状态与最近操作、配额和 Token 用量。
- `chatId` 为已授权私聊时，推送的告警附「📋 详情」和「✅ 确认止噪」。渠道在白名单且允许 fpd quick 时另附「🔍 快速核验」。恢复通知不附按钮。
- 渠道、探针、快速核验和重跑按钮 5 分钟内有效，确认按钮 60 秒内有效，其余按钮 24 小时内有效。

| 指令 | 用法与效果 |
| --- | --- |
| `/start`、`/help` | 操作面板与指令说明，支持 `/help@机器人用户名` |
| `/quota`、`/quota 5h mc`、`/quota 7d` | 查询持久化窗口、年龄、重置时间及静默状态。使用窗口编号，隐藏账号与 PIN |
| `/quota refresh` | 异步刷新并返回摘要，全局冷却 60 秒。刷新按正常规则触发或恢复告警 |
| `/usage`、`/u 7d`、`/usage refresh` | New API Token 用量、请求数、RPM / TPM、前 5 个模型与前 8 个渠道，范围可选 24h（默认）、7d、30d。优先返回缓存，无缓存或刷新时异步拉取，全局冷却 15 秒 |
| `/status` | 最近采集、过期窗口、丢弃计数、待发告警、本人任务与日预算，附下钻面板按钮 |
| `/alerts`、`/a` | 按严重程度列出最多 5 条未恢复告警，可查看详情、确认止噪或发起核验。确认后停止新增告警并取消合并中的待发通知 |
| `/silence 1`、`/silence 1 30`、`/silence 1 0` | 窗口 #1 静默 60 分钟（默认）、30 分钟或解除，允许 0–1440 分钟，均需确认。以当前 `/quota` 编号为准 |
| `/probe`、`/probe ma`、`/probe ma ladder`、`/probe mc cache standard` | 渠道、探针、可选档位，缺少渠道或探针时用按钮选择。档位默认 quick。免费 quick 直接入队，付费或 standard 返回预估和确认按钮 |
| `/verify`、`/verify mc` | 不带渠道时用按钮选择，带渠道等同 `/probe mc fpd quick`。工具和协议支持时调用外部行为核验，汇总注明实际执行情况 |
| `/confirm 123456` | 一键确认的文字方式，60 秒内确认最新操作，连续输错 3 次失效。窗口、路由或估算发生变化时须重新申请 |
| `/runs`、`/runs 128` | 最近 5 条本人 Telegram 任务或单条摘要，按钮可查看详情或重跑已结束的任务。重跑沿用原渠道、探针和档位，重新检查授权、冷却与预算，付费或 standard 仍须确认。入队与终态单独回执，正常探针异常告警也可能出现 |
| `/cancel`、`/cancel 128` | 取消本人最近的活动任务或指定任务，只限本人 Telegram 任务。运行中取消仍会结算已消耗用量 |

- `allowProbes`、`allowPaid` 分别控制测试和付费准入。禁用前者仍允许授权用户刷新与确认静默。禁止 deep、suite、front、自定义 URL 和模型。每人每分钟最多 10 条命令，同一人仅一个活动测试，同一渠道模型和探针默认冷却 60 秒。Telegram 最多两个活动任务，与 Web、CLI 和自动任务共用全局串行锁及 UTC 日预算（北京时间 08:00 重置），报价不占用额度。测试沿用现有证据、健康和告警逻辑，不改变 `autoPaid`、`autoDeep` 或熔断开关。
- `allowControl` 默认关闭。它与 `newApi.enabled` 同时开启后，熔断面板为未关闭的已映射渠道提供「♻️ 恢复」。恢复先读取远端并显示预览，60 秒内确认后再次核对状态，有变化则取消，无变化才写入原始优先级和状态。`breaker.dryRun` 开启时不写入。
- `dailyDigestHour` 默认 `null`（关闭）。设为 0–23 后，在该北京时间整点起的一小时内向每个授权私聊发送一次汇总，包含未恢复告警、配额窗口和 24 小时 Token 用量（需有 New API 缓存）。同一天不重复发送，服务在该小时内未运行则跳过当天。
- 机器人仅需出站访问。首次启用或更换 bot ID 时跳过历史积压更新，之后从 SQLite 偏移续接。请在 `/_audit/health` 或 `/api/v3/metrics` 确认 `telegramCommands.initialized`、`menuRegistered` 和近期 `lastPollAt` 后再发送命令。长轮询 25 秒，HTTP 总超时 40 秒。409 暂停并复核 webhook，重复冲突终止接收，排除其他消费者后重启。服务不会删除 webhook。菜单仅在授权私聊的已有命令不同才更新。
- 预览仅在发送前的待发队列含确认码，发送成功后清空正文。任务终态由后台从 SQLite 补发，网络中断可能导致相同编号回执重复。通过 `/runs` 核对。关停时先取消或等待 TG 队列清空，再关闭 `commands.enabled`。如回滚到旧版，恢复原私聊菜单及配置并保留数据库和备份。

## 5h / 7d 配额监控告警

支持定时轮询 Magpie 网关的 `GET /v1/magpie/quotas`（默认 `http://127.0.0.1:3425/v1/magpie/quotas`），监测各订阅账号的 5 小时（5h）与 7 天（7d）窗口使用率：

- 当 5h 或 7d 窗口使用率达到 `thresholdPercent`（默认 `90.0`）时，记录告警事件并立即通过 Telegram/Webhook 推送一次中文告警（同一高占用周期内不会重复刷屏）。
- 当该窗口连续 3 次有效检测满足恢复条件（使用率降至 `recoverPercent` 默认 `85.0` 或更低，或重置时间晚于最近一次达到告警阈值时记录的重置时间且使用率低于告警阈值）时，自动标记恢复，按上述通知规则发送恢复消息。
- 启用时要求 `0 ≤ recoverPercent < thresholdPercent ≤ 100`，`pollSeconds` 为 5–3600 秒。`providers` 为空时监控全部服务商，非空时忽略大小写匹配。单次响应上限为 1 MiB。
- 同一账号同类窗口取本次快照最高使用率。账号下线、窗口缺失或返回错误时保留上次状态并标为过期，不触发恢复。连续无法获取快照超过两次轮询间隔加 15 秒也标为过期。取消监控的服务商隐藏，重新启用时沿用原告警状态。
- Web 管理面板总览页实时展示各窗口使用进度、重置时间与告警状态，并提供「立即检测」按钮（管理 API：`GET /api/v3/quotas`、`POST /api/v3/quotas/check`）。

```json
{
  "quota": {
    "enabled": true,
    "sourceUrl": "http://127.0.0.1:3425/v1/magpie/quotas",
    "pollSeconds": 60,
    "thresholdPercent": 90.0,
    "recoverPercent": 85.0,
    "providers": []
  }
}
```

## 代理与数据

支持 Anthropic Messages、OpenAI Responses、Chat Completions 和 Gemini v1beta。Gemini 流使用 `?alt=sse`。WebSocket 升级返回 426。请求流只投影模型、流式开关和推理配置，最多扫描 16 MiB、64 层嵌套、单个标记 1024 字节，不保留完整请求。非流式响应 JSON 上限 256 KiB，SSE 单行 64 KiB、单事件 128 KiB，达到限制后继续转发正文，记录 `parseCapped`。审计不保存提示词、生成正文、签名内容、工具参数内容或原始错误消息。

SQLite 主库为 `data/model-audit.sqlite3`，使用 WAL。代理向容量 512 的队列提交记录，写线程最多每批 64 条或等待 200 ms。队列满时计入 `audit_dropped_total`。默认保留 7 天，`maxDiskBytes` 默认为 512 MiB，按 SQLite 已用页清理旧数据。Golden、未解决事件和待投递消息保留。WAL 临时空间、可选 JSONL 和核验原始文件单独占用磁盘。

升级时先从 v2 数据目录导入，再启动服务。导入以文件类型、行号和行内容计算 BLAKE3 标识，重复导入相同文件不会新增记录。历史记录标记为 `legacy`，不参与新基线。导出为每行一个 JSON 对象，`recordType` 区分 audit、alert、verify。

```sh
./model-audit migrate --from-v2 ./data
./model-audit channels list
./model-audit doctor
./model-audit export --format jsonl > history.jsonl
./model-audit baseline list
./model-audit baseline freeze --bucket '[null,"gpt-6.3-astra","responses","high",true,"small","front"]'
./model-audit baseline diff 1
./model-audit baseline diff 1 2
./model-audit baseline activate 2
```

## 检测与评分

从 `baseline list` 复制实际的 `bucket`。每个桶按渠道、规范模型、协议、推理强度、流式标志、输入规模、来源分组。短窗口按 `anomaly.maxWindowSamples` 保留样本（默认 50，限制在 10 至 200）。TPS 偏快或偏慢、TTFT 漂移和 SSE 节奏变化分别连续命中 3 次才告警。短暂抖动和一般性能告警仍参与滚动更新。模型不匹配、签名异常、推理缺失、响应头指纹或 ID 前缀变化、可用性异常和高危 TPS 偏快的样本从首次命中起就不进入窗口。首次冻结后自动激活第一版。后续冻结创建独立版本，需手动激活。单 ID 的 diff 对比当前短窗口，双 ID 比较两个版本。

- 身份解析区分厂商、家族、版本、档位、快照和上下文。被动检测与 lmfpd 共用解析器。核验缺少置信度或置信度低于 60% 时记录 Inconclusive。启用 tokenizer 后，分词器不一致也参与判定。
- 检测推理缺失、推理 token 比例与思考长度下降、签名缺失与格式异常、可见字节计费比例下降、缓存命中率下降、TPS 和 TTFT 漂移、SSE 节奏变化、响应头和 ID 前缀变化、错误结构变化以及失败率上升。速度和首字时延在对数空间使用中位数、MAD、EWMA 和 CUSUM。优先使用激活的 Golden。
- 身份、推理、保真度、计费、缓存和性能权重分别为 30、20、15、15、10、10。同组信号仅取最大扣分，覆盖率低于 60% 时显示 INSUFFICIENT_DATA。确认身份不符时总分上限为 29。

管理页面包含总览、请求、渠道、New API、趋势、告警、基线、探针、画廊和控制。管理 API 位于 `/api/v3/`，GET 支持 `health`、`channels`、`channels/{slug}`、`channels/{slug}/scores`、`metrics`、`newapi`、`audits`、`baselines`、`incidents`。POST 支持 `baselines/freeze`（JSON 包含 `bucket`）、`baselines/{id}/activate` 和 `incidents/{id}/ack`。主监听器保留 `/_audit/health`，配置管理令牌后关闭旧的 `/_audit/stats`。

### 明细与运维

- 请求详情中的 `requestBytes`、`requestMetadata`、`requestCapped` 与 `responseCapped` 分别描述请求大小、元数据解析状态及两侧限制。`parseCapped` 保留两侧的汇总。`protocolTerminal` 与 `transportEnd` 分开记录，完整 SSE 终态后的客户端断开仍可计入成功。窗口失败率含本次请求，区分 429、上游故障，排除其他输入类 4xx。基线 `progress` 给出各指标有效样本与预热进度。
- `GET /api/v3/audits` 和 `incidents` 支持 `limit`（1–200）、`before`（上一页末条 ID）、`channel`、`source`、`model`、`rule`、`status` 和 RFC3339 的 `from`、`to`。请求另支持 `reason`。例如 `curl 'http://127.0.0.1:3428/api/v3/audits?source=channel&status=200&limit=25'`。在路径后加 `/{id}` 查看详情。
- 默认保留回环无令牌访问。非回环管理端须设置管理员令牌，使用 TLS 反代。可将 `admin` 合并配置为 `{"bearerTokenEnv":"AUDIT_ADMIN","readOnlyBearerTokenEnv":"AUDIT_VIEWER","maskAccounts":true}`，分别设置两个不同的环境变量。也支持 `bearerToken` 和 `readOnlyBearerToken`。只读令牌仅能 GET，`GET /api/v3/access` 返回权限。敏感写操作每分钟全局最多 30 次。脱敏只影响展示，数据库和通知仍含账号信息。
- `quota.channelPools` 按渠道名映射 Magpie provider，例如 `{"primary":"codex","reserve":"backup"}`。缺省时按模型前缀推断。轮询结果展示最后成功、坏行、无匹配、连续失败和数据年龄。离线或过期窗口不自动恢复。`POST /api/v3/quotas/{id}/silence` 接收 `{"minutes":60}`，最长 1440 分钟，0 取消。静默期间继续记录状态，期满后下一次有效采样复核。
- 配额按窗口约每 5 分钟取样，保留 24 小时。按同一重置周期最近两小时至少 4 点、跨度至少 15 分钟估算耗尽时间。仅在同模型、不同池、候选配额新鲜且低于 75%、最近 15 分钟健康分至少 90、覆盖率至少 60 时建议切换。预测和建议均仅展示，不触发自动切换、扣分或熔断。
- 计划探针与 lmfpd 共用串行锁和每日预算，按渠道、规范模型和探针记录冷却。人工调用仍受预算约束。直连 lmfpd 按保守上限记账，内嵌探针避免重复扣费。`autoPaid` 和 `autoDeep` 默认关闭。
- `/_audit/health` 和 `/api/v3/metrics` 的 `writer` 提供队列、丢弃原因、耗时、截断统计和 WAL 大小。`model-audit doctor` 检查表、索引、数据库完整性、体积和配额。工作目录下运行 `model-audit backup backups/snapshot.sqlite3`，先创建目标目录。命令用 SQLite 在线备份并校验，拒绝覆盖。恢复演练应在独立目录用快照副本检查，避免覆盖运行中的库。
- CI 检查格式、测试、Clippy、JS 和发布脚本，生成静态 musl 二进制与 SHA256。当前回环无令牌的 us-vps 专用发布流程为先确认 `/opt/model-audit/bin/model-audit.next` 不存在，再上传产物到该路径，在目标机运行 `bash deploy/release.sh "$SHA256"`。脚本在 `/opt/model-audit/backups/` 保存数据库和旧程序，原子替换并重启，健康检查失败时回滚程序，保留数据库。

- `GET /api/v3/incidents` 支持 `state=open|resolved|all`、`severity=critical|high|medium|low`、`channel`、`rule`、`model`、`exclude_model`、`sort=priority|recent` 和 `limit`（默认 200，最多 500）。默认优先展示未恢复事件，再按级别和最近更新时间降序排列。`resolved` 对应返回值 `recovered`。
- `GET /api/v3/audits` 支持 `channel`、`model`、`layer=all|channel|front` 和 `dedup=true|false`。模型按子串匹配。API 默认不合并，总览默认合并。跨层查询按非空 `responseId` 配对，保留下游记录并附加 `layers` 和 `pairedLayer`，最多返回 100 条。

## 七种主动探针与 Pelican SVG Gallery

| 命令参数 | 检查内容 |
| --- | --- |
| `fpd` | 返回身份、分词差分和可选的行为指纹 |
| `ladder` | 不同推理强度下的答案、推理量和时延 |
| `pelican` | 鹈鹕骑自行车 SVG 的结构与构图 |
| `niah` | 长上下文中埋入的键值召回 |
| `cache` | 重复前缀的缓存命中与延迟 |
| `fidelity` | 工具调用、参数约束和支持的签名回放 |
| `billing` | 上游报告的输入、输出用量与本地估算的差异 |

```sh
./model-audit probe suite --channel local-codex --tier quick --seed 42
./model-audit probe ladder --channels front,local-codex --model gpt-4.1 --tier standard --seed 7
./model-audit probe niah --context 8192
./model-audit probe pelican --seed 0
```

可选 `fpd`、`ladder`、`pelican`、`niah`、`cache`、`fidelity`、`billing` 或 `suite`。默认使用 `front`、`quick`、种子 0。每个渠道输出一行 JSON。渠道可指定 `model` 和 `protocol`（`responses`、`chat`、`anthropic`、`gemini`），否则按 provider、模型和 defaults 选择。密钥优先读取渠道的 `apiKeyEnv`，再读取环境变量或工作目录 .env 中的 `MODEL_AUDIT_API_KEY`。主动请求直连上游，证据参与健康评分与通知，提示词仅保存哈希，不更新被动基线。

- ladder 的 quick、standard、deep 分别发送 3、9、18 次请求。niah 的三个档位依次覆盖 16k、16k + 64k、16k + 64k + 128k，quick 支持 `--context 256..131072`。cache 统一按所有渠道中最大的 `minCacheTokens` 加 256 生成前缀，最少 2304 个词。
- pelican 的种子 0 或 `--canonical` 使用原始题目，非零种子生成变体。Gallery 可锁定种子对比不同渠道和日期。原图、白名单重建的预览和评分分别存放在 `data/artifacts/pelican/YYYY-MM-DD/`。原图仅归档。预览拒绝超过 256 KiB、2000 个元素或 20000 条路径命令的 SVG。
- fpd 内置 Rust 分词差分。检测到 lmfpd 时，非 Gemini 渠道还会通过临时本机计量端点运行行为核验，默认开启 tokenizer，可用 `--tokenizer=false` 关闭外部 tokenizer。差分参考为 o200k 和 cl100k。其他词表的差异也会影响结果。默认构建使用预校准样本和输出词数或字符数估计，`cargo build --release --features tiktoken-rs` 可开启输出精确分词。Claude 签名回放仅在内存中保存思考和签名块。
- 同一工作目录的 CLI 和服务共用串行执行锁及 UTC 日预算。按 UTF-8 字节上界、协议开销和最大输出预留，超额标记 `SKIPPED_BUDGET`。完成后按上游用量结算，缺失的用量和中断的在途请求保留预留额。默认每百万输入、输出 token 的估算单价为 5、25 美元。请按实际收费在渠道或 probes 下配置 `inputPerMillion` 和 `outputPerMillion`。免费渠道只计 token。
- 服务默认没有定时任务。以下配置每小时对免费渠道执行一次快速测试。付费和 deep 自动执行分别受 `autoPaid`、`autoDeep` 控制，默认均关闭。

```json
{
  "probes": {
    "dailyTokens": 2000000,
    "dailyCost": 50,
    "timeoutSeconds": 120,
    "schedules": [
      {"everySeconds": 3600, "request": {"channel": "local-codex", "probe": "ladder", "seed": 42}}
    ]
  }
}
```

管理 API 前缀为 `/api/v3`。POST `/probes/estimate` 与 `/probes/run` 使用上例中的 request 对象，还可传 model、tier、context、canonical、tokenizer。后者返回 runId。GET `/probes` 查看队列与历史，GET `/probes/{id}` 查看评分与样本，POST `/probes/{id}/cancel` 取消。GET `/gallery` 支持 channel、model、seed、date（UTC YYYY-MM-DD）过滤。GET `/artifacts/{id}/preview` 仅返回通过哈希校验的安全预览。

## CLI 和 lmfpd

```sh
./model-audit report 15
./model-audit status                   # report 的别名
./model-audit verify cc --count 3 --tokenizer
./model-audit verify codex --model MODEL --trigger manual
./model-audit verify grok -m MODEL
./model-audit verify codex --channel local-codex --model MODEL --tokenizer
./model-audit verify all               # 与原版一致，只执行 cc 和 codex
./model-audit prune 7
./model-audit update-fpd
```

`verify` 和 `update-fpd` 使用外部 [Bun](https://bun.sh/) 与 [lmfpd](https://github.com/Ikaleio/dubias)。检查 `bunPath`、`lmDetectorDir` 和 `defaults`。先在专用目录安装 lmfpd 或使用已有安装。程序依次查找 `bin/fpd.js`、`node_modules/lmfpd/bin/fpd.js`、`cli/fpd.ts`。更新命令在目标父目录内临时安装 `lmfpd@latest` 和生产依赖，成功后替换整个专用目录。执行账户需有父目录写权限。更新不会清空系统 Bun 缓存。

核验读取环境变量 `MODEL_AUDIT_API_KEY`，未设置或为空时读取工作目录的 `.env`。可用 `install -m 600 .env.example .env` 创建新文件，再填入密钥。核验直接请求上游并消耗配额。`--count` 范围为 1 到 3，默认 3。`--trigger` 可取 `manual` 或 `auto-anomaly`。

前置代理中只有模型不匹配或速度过快会触发后台核验。仅允许 `freeProviders` 中的提供方，默认仅 `cc-aws`，每个提供方冷却 30 分钟。兼容读取 `autoVerifyPaidOnAnomaly`，该字段不能开启付费提供方的自动核验。只做被动审计时，将 `anomaly.autoVerifyFreeOnAnomaly` 设为 `false`。

## VPS systemd 部署

以下命令从 VPS 上的临时部署目录执行。首次部署创建服务账户，升级时沿用原账户和数据目录。

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin model-audit
sudo install -d /opt/model-audit
sudo install -d -o model-audit -g model-audit -m 700 /var/lib/model-audit /var/lib/model-audit/data
sudo install -d -m 700 /etc/model-audit
sudo install -m 755 model-audit /opt/model-audit/model-audit
sudo install -m 644 model-audit.service.example /etc/systemd/system/model-audit.service
sudo systemctl daemon-reload
sudo systemctl enable model-audit.service
sudo systemctl restart model-audit.service
curl -fsS http://127.0.0.1:3426/_audit/health
```

服务工作目录为 `/var/lib/model-audit`，配置和 SQLite WAL 文件位于其 `data/` 子目录。首次启动会创建默认配置。将变量写入权限为 0600 的 `/etc/model-audit/env`，编辑配置后重启。旧版部署升级时先停止服务，将整个旧 `data/`（包括 WAL 文件）迁至新工作目录并保留服务账户读写权限。v2 JSONL 使用上文的 `migrate --from-v2` 导入。

示例设置 `MemoryHigh=64M` 和 `MemoryMax=128M`，包括核验子进程。可选 Bun 与 lmfpd 需单独安装。静态 musl 构建可用上文的 `cross` 命令在构建机完成，使用 `file` 确认产物为静态链接后再部署。
