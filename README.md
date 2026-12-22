# Model Audit

`model-audit` 是 Rust 单文件 HTTP 反向代理。默认链路为 `客户端 → 127.0.0.1:3426 → http://127.0.0.1:3000`。代理转发请求方法、路径、查询参数、客户端鉴权头和正文，记录模型、用量、时延及推理信号。告警不拦截响应。被动审计和报告只需要编译后的可执行文件。

## 构建与运行

在构建机安装 Rust stable 和 C 编译工具链。小内存 VPS 可直接部署构建产物。

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
./target/release/model-audit serve
```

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

## 代理与数据

Tokio 和 Axum 处理入站 HTTP，reqwest 和 rustls 复用上游连接。正文按块转发，JSON 解析使用有界通道，SSE 解析只保留尚未处理的事件。代理不等待整条 SSE 响应再转发。WebSocket 升级请求返回 426。

| 协议 | 路径 | 审计信号 |
| --- | --- | --- |
| Anthropic | `/v1/messages`，排除 `count_tokens` | thinking、签名、缓存读写、工具调用增量 |
| OpenAI Responses | `/v1/responses` | reasoning、加密内容标记、文本和工具增量 |
| OpenAI Chat Completions | `/v1/chat/completions` | reasoning_content、消息增量、用量 |
| Gemini | `/v1beta/*` | 路径中的模型、modelVersion、thought、thoughtSignature、usageMetadata |

其他路径直接转发。Gemini 记录使用新增的 `protocol: "gemini"`，提供方通常为 `other`。逐事件统计 Gemini 流式请求时使用 `?alt=sse`。日志中的路径不含查询参数。审计仅保留响应头白名单、推理字符数和签名是否存在。

| 相对路径 | 内容 |
| --- | --- |
| `data/config.json` | camelCase 配置，字段见 [ServerConfig](src/types.rs) |
| `data/baselines.json` | 版本 1 的基线，按 `provider::model` 索引 |
| `data/audit.jsonl`、`data/alerts.jsonl` | 每次审计和逐条告警 |
| `data/verify.jsonl`、`data/fpd-runs/*.json` | 核验摘要和脱敏后的原始报告 |
| `data/verify-cooldown.json` | 各提供方最近自动核验的 Unix 毫秒时间戳 |

日志时间为 UTC，CLI 以北京时间显示。代理启动时及之后每 6 小时清理一次过期日志和原始报告，默认保留 7 天。无法解析日期的记录、基线和冷却时间保留。写入使用 `data/.lock` 协调进程，基线、冷却时间和清理后的日志通过同目录重命名替换。

两个内部接口均无鉴权。保持回环监听或限制访问。

- `GET /_audit/health` 返回进程 PID、运行秒数、上游地址和各提供方的计数。此接口不探测上游。
- `GET /_audit/stats` 返回进程信息、计数、基线和最近 10 条告警。

## 检测规则

仅对带请求模型名的 2xx 审计记录执行检测。按提供方和规范化后的请求模型分别维护基线。以下为默认阈值。

| 告警 | 触发条件 |
| --- | --- |
| `MODEL_MISMATCH` | 返回模型与请求模型不匹配。比较时考虑 AWS Quick 别名、Claude 家族、Codex 前缀和版本后缀。 |
| `REASONING_DROPPED` | 缺少思考块、思考文本和推理 token。Codex 请求 medium、high、xhigh 或 max 且输出 ≥80 token 即告警。其他提供方需启用思考、输出 ≥150 token，且历史思考率 ≥70% 或连续缺失 ≥3 次，排除 `aws-quick/fast`。 |
| `TPS_ANOMALY_FAST` / `TPS_ANOMALY_SLOW` | 相对历史 TPS 中位数，单次 ≥2.4 倍或连续两次 ≥1.85 倍报过快，连续两次 ≤0.4 倍报过慢。 |
| `HEADER_SHIFT` / `ID_PREFIX_SHIFT` | 响应头指纹或响应 ID 前缀偏离历史占比 ≥80% 的主值，至少需要 5 个历史样本。 |
| `FPD_DEGRADATION` | 指纹核验首选模型不符合预期家族，且置信度 ≥60% 或未提供置信度。无评分时仅记录核验结果。 |

TPS 样本要求输出 ≥40 token、速度在 (0, 2000) token/s 内，流式请求还需至少 2 个增量事件。累计 5 个合格样本后比较，窗口最多 50 个样本。模型不匹配或速度过快的记录不纳入基线。

Responses 仅在首个增量之后至少有 300 ms 且可见输出 ≥20 token 时，用可见输出计算隐藏推理场景的 TPS。未提供增量的普通 JSON 响应没有 TTFT。

## CLI 和 lmfpd

```sh
./model-audit report 15
./model-audit status                   # report 的别名
./model-audit verify cc --count 3 --tokenizer
./model-audit verify codex --model MODEL --trigger manual
./model-audit verify grok -m MODEL
./model-audit verify all               # 与原版一致，只执行 cc 和 codex
./model-audit prune 7
./model-audit update-fpd
```

`verify` 和 `update-fpd` 使用外部 [Bun](https://bun.sh/) 与 [lmfpd](https://github.com/Ikaleio/dubias)。检查 `bunPath`、`lmDetectorDir` 和 `defaults`。先在专用目录安装 lmfpd 或使用已有安装。程序依次查找 `bin/fpd.js`、`node_modules/lmfpd/bin/fpd.js`、`cli/fpd.ts`。更新命令在目标父目录内临时安装 `lmfpd@latest` 和生产依赖，成功后替换整个专用目录。执行账户需有父目录写权限。更新不会清空系统 Bun 缓存。

核验读取环境变量 `MODEL_AUDIT_API_KEY`，未设置或为空时读取工作目录的 `.env`。可用 `install -m 600 .env.example .env` 创建新文件，再填入密钥。核验直接请求上游并消耗配额。`--count` 范围为 1 到 3，默认 3。`--trigger` 可取 `manual` 或 `auto-anomaly`。

只有模型不匹配或速度过快会触发后台核验。仅允许 `freeProviders` 中的提供方，默认仅 `cc-aws`，每个提供方冷却 30 分钟。兼容读取 `autoVerifyPaidOnAnomaly`，该字段不能开启付费提供方的自动核验。只做被动审计时，将 `anomaly.autoVerifyFreeOnAnomaly` 设为 `false`。

## systemd 部署

以下命令从 VPS 上的临时部署目录执行。首次部署创建服务账户，升级时沿用原账户和数据目录。

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin model-audit
sudo install -d /opt/model-audit
sudo install -d -o model-audit -g model-audit -m 700 /opt/model-audit/data
sudo install -m 755 model-audit /opt/model-audit/model-audit
sudo install -m 644 model-audit.service.example /etc/systemd/system/model-audit.service
sudo systemctl daemon-reload
sudo systemctl enable model-audit.service
sudo systemctl restart model-audit.service
curl -fsS http://127.0.0.1:3426/_audit/health
```

服务工作目录为 `/opt/model-audit`。迁移已有文件时，确保服务账户可读写 `data/`。启用核验时还需确保服务账户能读取 `.env` 和 lmfpd 安装目录并执行 Bun。示例设置 `MemoryHigh=64M` 和 `MemoryMax=128M`，该限制也覆盖服务启动的核验子进程。
