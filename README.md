# Model Audit

基于 Bun 的 HTTP 反向代理。客户端把 API 地址指向代理，代理将路径、查询参数和客户端鉴权头转发给 `upstream`，从 JSON 响应或 SSE 事件中提取模型名、用量、首字延迟（TTFT）、输出速度（TPS）和推理信号。告警只记录异常，不拦截响应。

代理审计 Anthropic Messages（排除 `count_tokens`）、OpenAI Responses 和 Chat Completions。其他 HTTP 路径直接转发，WebSocket 升级请求返回 426。

## 启动

安装 [Bun](https://bun.sh/)，在项目根目录执行。代理本身无需安装 npm 依赖。

```sh
mkdir -p data
cp config.example.json data/config.json
install -m 600 .env.example .env
bun run start
```

默认链路为 `客户端 → 127.0.0.1:3426 → http://127.0.0.1:3000`。在 `data/config.json` 中修改监听地址和上游，重启代理生效。配置文件不存在时，程序按 `src/config.ts` 的 `DEFAULT_CONFIG` 创建。字段定义见 `src/types.ts` 的 `ServerConfig`。

`.env` 中的 `MODEL_AUDIT_API_KEY` 仅供指纹核验使用，普通代理请求使用客户端自己的凭据。只做被动审计时，留空该值并将 `anomaly.autoVerifyFreeOnAnomaly` 设为 `false`。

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

## lmfpd 指纹核验

在独立目录安装 [lmfpd](https://github.com/Ikaleio/dubias)。以有权创建该目录的账户执行，已有安装可跳过。

```sh
mkdir -p /opt/lmfpd
(cd /opt/lmfpd && bun add lmfpd@latest)
```

在项目根目录的 `.env` 填入上游密钥，或设置同名环境变量 `MODEL_AUDIT_API_KEY`。检查 `bunPath`、`lmDetectorDir` 和 `defaults` 中的模型名。程序在 `lmDetectorDir` 下依次查找 `bin/fpd.js`、`node_modules/lmfpd/bin/fpd.js`、`cli/fpd.ts`。

核验子进程直接请求上游，消耗上游配额。只有模型不匹配和速度过快会触发自动核验。默认仅对 `freeProviders` 中的 `cc-aws` 启用，每个提供方冷却 30 分钟。请按实际计费情况调整该列表和 `anomaly` 下的两个自动核验开关。

## CLI

```sh
bun run report 15                       # 状态、基线、最近 15 条审计及近期告警和核验
bun run src/cli.ts status               # report 的别名
bun run verify cc --count 3 --tokenizer # Anthropic Messages，可选分词器核验
bun run verify codex --model MODEL      # Responses，将 MODEL 换成上游模型名
bun run verify grok                     # Chat Completions
bun run verify all                      # 仅 cc 和 codex，Grok 需单独执行
bun run src/cli.ts prune 7              # 清理超过 7 天的日志和核验报告
```

`bun run update-fpd` 会删除并重建整个 `lmDetectorDir`，安装 `lmfpd@latest`，随后删除 `/root/.bun/install/cache`。仅在专用目录中使用。

运行数据位于 `data/`。审计、告警和核验分别写入 `audit.jsonl`、`alerts.jsonl`、`verify.jsonl`，原始核验报告位于 `fpd-runs/`。代理启动时及之后每 6 小时清理一次，默认保留 7 天。基线存于 `baselines.json`，不随日志清理。

## 内部接口

两个接口均无鉴权，保持回环监听或限制访问。

- `GET /_audit/health` 返回进程 PID、运行秒数、上游地址及各提供方的请求、审计、告警计数。此接口不探测上游。
- `GET /_audit/stats` 返回进程信息、计数、基线和最近 10 条告警。

## systemd 部署

将项目放在 `/opt/model-audit`，按上文准备配置和 `.env`。示例使用 `/usr/local/bin/bun`，如路径不同，同步修改服务文件和 `bunPath`。确保服务账户可读取项目和独立安装的 lmfpd。

```sh
cd /opt/model-audit
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin model-audit
sudo chown -R model-audit:model-audit data
sudo chown root:model-audit .env
sudo chmod 640 .env
sudo install -m 644 deploy/model-audit.service.example /etc/systemd/system/model-audit.service
sudo systemctl daemon-reload
sudo systemctl enable --now model-audit.service
curl -fsS http://127.0.0.1:3426/_audit/health
```

服务设置 `MemoryHigh=300M` 和 `MemoryMax=450M`。修改 `.env` 后执行 `sudo systemctl restart model-audit.service`。
