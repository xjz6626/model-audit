import { existsSync } from 'node:fs'
import {
  ALERTS_LOG_PATH,
  AUDIT_LOG_PATH,
  VERIFY_LOG_PATH,
  formatBjt,
  loadConfig,
  pruneOldLogs,
  readJsonlTail,
} from './config'
import { loadBaselines, median } from './detector'
import type { AlertRecord, ProviderId, ProxyAuditRecord, VerifyRecord } from './types'
import { runFpdVerify } from './verify-fpd'

async function checkHealth(): Promise<{ ok: boolean; pid?: number; uptimeSec?: number; upstream?: string }> {
  const cfg = loadConfig()
  try {
    const res = await fetch(`http://${cfg.listenHost}:${cfg.listenPort}/_audit/health`, {
      signal: AbortSignal.timeout(1500),
    })
    if (!res.ok) return { ok: false }
    return (await res.json()) as { ok: boolean; pid?: number; uptimeSec?: number; upstream?: string }
  } catch {
    return { ok: false }
  }
}

async function cmdReport(limit = 15): Promise<void> {
  const cfg = loadConfig()
  const h = await checkHealth()
  console.log('=== Model-Audit (us-vps) 状态总览 ===')
  console.log(
    `Proxy: http://${cfg.listenHost}:${cfg.listenPort} -> ${cfg.upstream} [${h.ok ? `ONLINE pid=${h.pid} up=${h.uptimeSec}s` : 'OFFLINE'}]`,
  )

  const baselines = loadBaselines()
  const bKeys = Object.keys(baselines.models)
  console.log(`\n=== 侧信道基线 (${bKeys.length}) ===`)
  if (bKeys.length === 0) {
    console.log('  暂无基线样本（正常对话 5 轮以上自动成形）')
  } else {
    for (const k of bKeys) {
      const b = baselines.models[k]
      const medTps = median(b.tpsSamples)
      const medTtft = median(b.ttftSamples)
      const thinkRate = b.totalTrackedTurns > 0 ? `${Math.round((b.thinkingTurns / b.totalTrackedTurns) * 100)}%` : '-'
      const retModels = Object.entries(b.returnedModelCounts)
        .map(([m, c]) => `${m}(${c})`)
        .join(', ')
      console.log(
        `  ${b.provider} | ${b.requestedModel} | n=${b.sampleCount} | medTPS=${medTps?.toFixed(1) ?? '-'} | medTTFT=${medTtft ? Math.round(medTtft) + 'ms' : '-'} | think=${thinkRate} | returned=[${retModels || '-'}]`,
      )
    }
  }

  const proxyRecs = readJsonlTail<ProxyAuditRecord>(AUDIT_LOG_PATH, limit)
  console.log(`\n=== 最近代理审计记录 (${proxyRecs.length}，北京时间) ===`)
  for (const r of proxyRecs) {
    const alertTag = r.alerts.length > 0 ? ` [ALERT: ${r.alerts.map(a => a.type).join(',')}]` : ''
    console.log(
      `  ${formatBjt(r.ts).slice(5)} | ${r.provider} | req=${r.requestedModel ?? '-'} -> ret=${r.returnedModel ?? '-'} | HTTP ${r.status} | TTFT=${r.ttftMs ?? '-'}ms | TPS=${r.tps ?? '-'} | out=${r.outputTokens ?? '-'} | reas=${r.reasoningTokens ?? '-'}/thk=${r.thinkingChars}c${alertTag}`,
    )
  }

  const alerts = readJsonlTail<AlertRecord>(ALERTS_LOG_PATH, 10)
  console.log(`\n=== 最近告警 (${alerts.length}，北京时间) ===`)
  if (alerts.length === 0) {
    console.log('  无异常告警')
  } else {
    for (const a of alerts) {
      console.log(`  ${formatBjt(a.ts)} | [${a.severity.toUpperCase()}] ${a.provider} ${a.type} | ${a.message}`)
    }
  }

  const verifies = readJsonlTail<VerifyRecord>(VERIFY_LOG_PATH, 5)
  console.log(`\n=== 最近 lm-detector 指纹核验 (${verifies.length}，北京时间) ===`)
  if (verifies.length === 0) {
    console.log('  暂无核验记录（可运行 verify cc / verify codex / verify grok）')
  } else {
    for (const v of verifies) {
      const top = v.topCandidates
        .slice(0, 3)
        .map(c => `${c.model}:${c.score}`)
        .join(', ')
      console.log(
        `  ${formatBjt(v.ts)} | ${v.provider} (${v.trigger}) | req=${v.requestedModel} | ${v.suspectedSwap ? 'SUSPECT_SWAP' : 'OK'} | Top=[${top}] | ${v.verdictNote}`,
      )
    }
  }
}

async function cmdVerify(args: string[]): Promise<void> {
  const target = (args[0] ?? 'cc').toLowerCase()
  let model: string | undefined
  let count: number | undefined
  let tokenizer = false
  let trigger: 'manual' | 'auto-anomaly' = 'manual'

  for (let i = 1; i < args.length; i++) {
    const a = args[i]
    if ((a === '--model' || a === '-m') && args[i + 1]) model = args[++i]
    else if (a === '--count' && args[i + 1]) count = Number(args[++i])
    else if (a === '--tokenizer') tokenizer = true
    else if (a === '--trigger' && args[i + 1]) trigger = args[++i] as 'manual' | 'auto-anomaly'
  }

  const targets: ProviderId[] =
    target === 'all'
      ? ['cc-aws', 'codex-relay']
      : target === 'codex' || target === 'codex-relay'
        ? ['codex-relay']
        : target === 'grok' || target === 'grok-relay'
          ? ['grok-relay']
          : ['cc-aws']

  for (const provider of targets) {
    console.log(`正在 us-vps 上调用 lm-detector 核验 ${provider} (count=${count ?? 3}, tokenizer=${tokenizer})...`)
    const res = await runFpdVerify({ provider, model, count, tokenizer, trigger })
    console.log(`\n[${provider}] 核验完成:`)
    console.log(`  请求模型: ${res.requestedModel}`)
    console.log(`  返回模型: ${res.responseModels.join(', ') || '未返回'}`)
    console.log(
      `  行为指纹 Top3: ${res.topCandidates.slice(0, 3).map(c => `${c.model} (${c.score})`).join(' | ') || '无'}`,
    )
    if (res.confidence !== null) console.log(`  置信度:   ${(res.confidence * 100).toFixed(1)}%`)
    if (res.tokenizerVerdict) {
      console.log(
        `  Tokenizer: ${res.tokenizerVerdict.tokenizerClass ?? '-'} (${res.tokenizerVerdict.lab ?? '-'}) match=${res.tokenizerVerdict.matchesModel}`,
      )
    }
    console.log(`  结论:     ${res.verdictNote}`)
    if (res.rawOutputFile) console.log(`  完整报告: ${res.rawOutputFile}`)
  }
}

async function cmdUpdateFpd(): Promise<void> {
  const cfg = loadConfig()
  const bunExe = existsSync(cfg.bunPath) ? cfg.bunPath : process.execPath
  const run = async (cmd: string[], cwd: string) => {
    const p = Bun.spawn(cmd, { cwd, stdout: 'inherit', stderr: 'inherit' })
    const code = await p.exited
    if (code !== 0) throw new Error(`${cmd.join(' ')} exited with ${code}`)
  }
  const script = `
set -e
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
cd "$TMP_DIR"
"${bunExe}" init -y >/dev/null 2>&1 || true
"${bunExe}" add --no-cache lmfpd@latest
rm -rf "${cfg.lmDetectorDir}"
mkdir -p "${cfg.lmDetectorDir}"
cp -a "$TMP_DIR/node_modules/lmfpd/." "${cfg.lmDetectorDir}/"
cd "${cfg.lmDetectorDir}"
"${bunExe}" install --production --no-cache
rm -rf /root/.bun/install/cache
`
  await run(['bash', '-c', script], '/tmp')
  console.log(`us-vps ${cfg.lmDetectorDir} 已更新到最新 lmfpd@latest（精简模式）。`)
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2)
  switch (cmd) {
    case 'report':
    case 'status':
      await cmdReport(rest[0] ? Number(rest[0]) : 15)
      break
    case 'verify':
      await cmdVerify(rest)
      break
    case 'update-fpd':
      await cmdUpdateFpd()
      break
    case 'prune': {
      const days = rest[0] ? Number(rest[0]) : undefined
      const res = pruneOldLogs(days)
      console.log(`日志清理完成（保留 ${res.retentionDays} 天）:`, JSON.stringify(res))
      break
    }
    default:
      console.log(
        [
          '用法: cli.ts <report [N] | verify <cc|codex|grok|all> [--model M] [--count 1..3] [--tokenizer] | update-fpd | prune [days]>',
        ].join('\n'),
      )
  }
}

main().catch(err => {
  console.error(err instanceof Error ? err.message : String(err))
  process.exit(1)
})
