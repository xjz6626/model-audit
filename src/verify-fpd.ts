import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  ALERTS_LOG_PATH,
  FPD_RUNS_DIR,
  VERIFY_COOLDOWN_PATH,
  VERIFY_LOG_PATH,
  appendJsonl,
  ensureDir,
  loadConfig,
  readApiKey,
  readJsonFile,
  redactSecrets,
  writeJsonFileAtomic,
} from './config'
import { normalizeModelName } from './detector'
import type { ProviderId, VerifyCandidate, VerifyRecord } from './types'

export interface VerifyOptions {
  provider: ProviderId
  model?: string
  count?: number
  tokenizer?: boolean
  trigger?: 'manual' | 'auto-anomaly'
  timeoutSec?: number
}

interface FpdJsonOutput {
  rounds?: Array<{
    samples?: Array<{ responseModel?: string; state?: string; error?: string }>
    analysis?: {
      prediction?: string
      probability?: number | null
      results?: Array<{ model: string; probability?: number | null; score: number }>
    }
    error?: string
  }>
  analysis?: {
    prediction?: string
    probability?: number | null
    results?: Array<{ model: string; probability?: number | null; score: number }>
  }
  tokenizer?: {
    verdict?: {
      label?: string
      tokenizerClass?: string
      class?: string
      lab?: string
      match?: boolean | null
      matchesModel?: boolean | null
      summary?: string
      status?: string
    }
  }
}

function isExpectedFpdWinner(provider: ProviderId, requestedModel: string, winnerModel: string): boolean {
  const req = normalizeModelName(requestedModel)
  const win = normalizeModelName(winnerModel)
  if (!req || !win) return true
  if (provider === 'cc-aws') {
    if (req === 'aws-quick/smart' || req.includes('opus')) return win.includes('opus') || win.includes('fable')
    if (req === 'aws-quick/balanced' || req.includes('sonnet')) return win.includes('sonnet')
    if (req === 'aws-quick/fast' || req.includes('haiku')) return win.includes('haiku')
    if (req === 'aws-quick/advanced' || req.includes('fable')) return win.includes('fable') || win.includes('opus')
    return true
  }
  if (provider === 'grok-relay') return win.startsWith('grok-')
  if (req.startsWith('gpt-6')) return win.startsWith('gpt-6')
  if (req.startsWith('gpt-5')) return win.startsWith('gpt-5') || win.startsWith('gpt-6')
  return win.includes(req) || req.includes(win)
}

export function canRunAutoVerify(provider: ProviderId): boolean {
  const cfg = loadConfig()
  const isFree = cfg.freeProviders.includes(provider)
  if (!isFree && !cfg.anomaly.autoVerifyPaidOnAnomaly) return false
  if (isFree && !cfg.anomaly.autoVerifyFreeOnAnomaly) return false
  const cooldowns = readJsonFile<Record<string, number>>(VERIFY_COOLDOWN_PATH, {})
  const last = cooldowns[provider] ?? 0
  return Date.now() - last >= cfg.anomaly.autoVerifyCooldownMinutes * 60_000
}

export function markAutoVerifyRun(provider: ProviderId): void {
  const cooldowns = readJsonFile<Record<string, number>>(VERIFY_COOLDOWN_PATH, {})
  cooldowns[provider] = Date.now()
  writeJsonFileAtomic(VERIFY_COOLDOWN_PATH, cooldowns)
}

export async function runFpdVerify(opts: VerifyOptions): Promise<VerifyRecord> {
  const cfg = loadConfig()
  const fpdCandidates = [
    join(cfg.lmDetectorDir, 'bin', 'fpd.js'),
    join(cfg.lmDetectorDir, 'node_modules', 'lmfpd', 'bin', 'fpd.js'),
    join(cfg.lmDetectorDir, 'cli', 'fpd.ts'),
  ]
  const fpdEntry = fpdCandidates.find(p => existsSync(p))
  if (!fpdEntry) {
    throw new Error(`未找到 lm-detector / lmfpd 入口: ${cfg.lmDetectorDir}`)
  }

  const apiKey = readApiKey()
  if (!apiKey) {
    throw new Error('未设置 MODEL_AUDIT_API_KEY（请检查 /opt/model-audit/.env）')
  }

  const trigger = opts.trigger ?? 'manual'
  const count = opts.count ?? 3
  const useTokenizer = !!opts.tokenizer
  const timeoutSec = opts.timeoutSec ?? 120
  const upstreamBase = cfg.upstream.replace(/\/$/, '')

  let baseUrl: string
  let requestedModel: string
  let api: 'message' | 'responses' | 'chatcompletion'

  if (opts.provider === 'cc-aws') {
    baseUrl = upstreamBase
    requestedModel = normalizeModelName(opts.model || cfg.defaults.ccModel) || 'claude-opus-5-5'
    api = 'message'
  } else if (opts.provider === 'grok-relay') {
    baseUrl = `${upstreamBase}/v1`
    requestedModel = (opts.model || cfg.defaults.grokModel || 'grok-4.6').trim()
    api = 'chatcompletion'
  } else {
    baseUrl = `${upstreamBase}/v1/responses`
    requestedModel = (opts.model || cfg.defaults.codexModel || 'gpt-6.3-astra').trim()
    api = 'responses'
  }

  const bunExe = existsSync(cfg.bunPath) ? cfg.bunPath : process.execPath
  const args = [
    bunExe,
    'run',
    fpdEntry,
    '--json',
    '--no-update-check',
    '-a',
    api,
    '--count',
    String(count),
    '-p',
    '1',
    '-n',
    '1',
    '--timeout',
    String(timeoutSec),
  ]
  if (useTokenizer) args.push('--tokenizer')

  const child = Bun.spawn(args, {
    cwd: cfg.lmDetectorDir,
    env: {
      ...process.env,
      API_KEY: apiKey,
      BASE_URL: baseUrl,
      MODEL: requestedModel,
      FPD_NO_UPDATE_CHECK: '1',
    },
    stdout: 'pipe',
    stderr: 'pipe',
  })

  const [stdoutRaw, stderrRaw, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ])

  const safeStdout = redactSecrets(stdoutRaw, [apiKey])
  const safeStderr = redactSecrets(stderrRaw, [apiKey])

  ensureDir(FPD_RUNS_DIR)
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  const rawOutputFile = join(FPD_RUNS_DIR, `${stamp}-${opts.provider}.json`)

  let parsed: FpdJsonOutput | null = null
  try {
    parsed = JSON.parse(safeStdout) as FpdJsonOutput
    writeFileSync(rawOutputFile, JSON.stringify(parsed, null, 2) + '\n', 'utf8')
  } catch {
    writeFileSync(
      rawOutputFile,
      JSON.stringify({ exitCode, stdout: safeStdout.slice(0, 4000), stderr: safeStderr.slice(0, 4000) }, null, 2) + '\n',
      'utf8',
    )
  }

  const round = parsed?.rounds?.[0]
  const analysis = parsed?.analysis ?? round?.analysis
  const responseModels = Array.from(
    new Set(
      (round?.samples ?? [])
        .map(s => s.responseModel)
        .filter((m): m is string => typeof m === 'string' && m.length > 0),
    ),
  )

  const topCandidates: VerifyCandidate[] = (analysis?.results ?? []).slice(0, 5).map((r, idx) => ({
    model: r.model,
    score: Number((r.probability ?? r.score ?? 0).toFixed(4)),
    rank: idx + 1,
  }))

  const winner = analysis?.prediction ?? topCandidates[0]?.model ?? null
  const confidence = typeof analysis?.probability === 'number' ? Number(analysis.probability.toFixed(4)) : null

  const tokRaw = parsed?.tokenizer?.verdict
  const tokenizerVerdict = tokRaw
    ? {
        tokenizerClass: tokRaw.tokenizerClass ?? tokRaw.class ?? tokRaw.label,
        lab: tokRaw.lab,
        matchesModel: tokRaw.matchesModel ?? tokRaw.match ?? null,
        summary: tokRaw.summary ?? tokRaw.status,
      }
    : null

  let suspectedSwap = false
  let verdictNote = ''

  if (!analysis || !winner) {
    const errText = round?.error || safeStderr.trim().split(/\r?\n/).slice(-2).join(' | ') || `exitCode=${exitCode}`
    verdictNote = `指纹检测未产出评分: ${errText}`
  } else {
    const matchesFamily = isExpectedFpdWinner(opts.provider, requestedModel, winner)
    const highConf = confidence === null ? true : confidence >= 0.6
    suspectedSwap = !matchesFamily && highConf
    const confStr = confidence !== null ? `${(confidence * 100).toFixed(1)}%` : '无置信度(count<3)'
    if (suspectedSwap) {
      verdictNote = `疑似偷换/降级! 请求 ${requestedModel}，行为指纹最接近 ${winner} (${confStr})，接口声明模型: ${responseModels.join(', ') || '未知'}`
    } else if (!matchesFamily) {
      verdictNote = `边界样本: 请求 ${requestedModel}，Top1=${winner} 但置信度偏低 (${confStr})，建议加测 --count 3`
    } else {
      verdictNote = `指纹一致: 请求 ${requestedModel}，Top1=${winner} (${confStr})，接口声明模型: ${responseModels.join(', ') || '未知'}`
    }
  }

  const record: VerifyRecord = {
    ts: new Date().toISOString(),
    trigger,
    provider: opts.provider,
    requestedModel,
    api,
    count,
    tokenizerUsed: useTokenizer,
    exitCode,
    responseModels,
    winner,
    confidence,
    topCandidates,
    tokenizerVerdict,
    suspectedSwap,
    verdictNote,
    rawOutputFile,
    error: !analysis && exitCode !== 0 ? safeStderr.trim().slice(0, 400) || `exit ${exitCode}` : undefined,
  }

  appendJsonl(VERIFY_LOG_PATH, record, [apiKey])

  if (suspectedSwap) {
    appendJsonl(
      ALERTS_LOG_PATH,
      {
        ts: record.ts,
        source: 'verify-fpd',
        provider: opts.provider,
        type: 'FPD_DEGRADATION',
        severity: 'high',
        requestedModel,
        returnedModel: responseModels[0] ?? winner,
        message: verdictNote,
        details: { winner, confidence, topCandidates: topCandidates.slice(0, 3), rawOutputFile },
      },
      [apiKey],
    )
  }

  return record
}

export function spawnBackgroundVerify(provider: ProviderId, requestedModel?: string): void {
  if (!canRunAutoVerify(provider)) return
  markAutoVerifyRun(provider)
  const cfg = loadConfig()
  const bunExe = existsSync(cfg.bunPath) ? cfg.bunPath : process.execPath
  const cliScript = join(import.meta.dir, 'cli.ts')
  const target = provider === 'cc-aws' ? 'cc' : provider === 'grok-relay' ? 'grok' : 'codex'
  const args = [bunExe, 'run', cliScript, 'verify', target, '--trigger', 'auto-anomaly', '--count', '3']
  if (requestedModel) args.push('--model', requestedModel)
  try {
    Bun.spawn(args, { stdout: 'ignore', stderr: 'ignore', stdin: 'ignore' })
  } catch {}
}
