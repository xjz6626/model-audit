import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import type { ServerConfig } from './types'

export const ROOT_DIR = resolve(import.meta.dir, '..')
export const DATA_DIR = join(ROOT_DIR, 'data')
export const FPD_RUNS_DIR = join(DATA_DIR, 'fpd-runs')
export const ENV_PATH = join(ROOT_DIR, '.env')

export const CONFIG_PATH = join(DATA_DIR, 'config.json')
export const AUDIT_LOG_PATH = join(DATA_DIR, 'audit.jsonl')
export const ALERTS_LOG_PATH = join(DATA_DIR, 'alerts.jsonl')
export const VERIFY_LOG_PATH = join(DATA_DIR, 'verify.jsonl')
export const BASELINES_PATH = join(DATA_DIR, 'baselines.json')
export const VERIFY_COOLDOWN_PATH = join(DATA_DIR, 'verify-cooldown.json')

export const DEFAULT_CONFIG: ServerConfig = {
  listenHost: '127.0.0.1',
  listenPort: 3426,
  upstream: 'http://127.0.0.1:3000',
  bunPath: '/usr/local/bin/bun',
  lmDetectorDir: '/opt/lmfpd',
  retentionDays: 7,
  freeProviders: ['cc-aws'],
  defaults: {
    ccModel: 'claude-opus-5-5',
    codexModel: 'gpt-6.3-astra',
    grokModel: 'grok-4.6',
  },
  anomaly: {
    warmupSamples: 5,
    maxWindowSamples: 50,
    tpsHighRatio: 1.85,
    tpsExtremeRatio: 2.4,
    tpsLowRatio: 0.4,
    minOutputTokensForTps: 40,
    minOutputTokensForReasoningCheck: 80,
    autoVerifyFreeOnAnomaly: true,
    autoVerifyPaidOnAnomaly: false,
    autoVerifyCooldownMinutes: 30,
  },
}

export function ensureDir(dir: string): void {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true })
}

export function loadConfig(): ServerConfig {
  ensureDir(DATA_DIR)
  if (!existsSync(CONFIG_PATH)) {
    writeFileSync(CONFIG_PATH, JSON.stringify(DEFAULT_CONFIG, null, 2) + '\n', 'utf8')
    return structuredClone(DEFAULT_CONFIG)
  }
  try {
    const raw = JSON.parse(readFileSync(CONFIG_PATH, 'utf8')) as Partial<ServerConfig>
    return {
      ...DEFAULT_CONFIG,
      ...raw,
      defaults: { ...DEFAULT_CONFIG.defaults, ...(raw.defaults ?? {}) },
      anomaly: { ...DEFAULT_CONFIG.anomaly, ...(raw.anomaly ?? {}) },
    }
  } catch {
    return structuredClone(DEFAULT_CONFIG)
  }
}

export function readApiKey(): string {
  const fromEnv = process.env.MODEL_AUDIT_API_KEY?.trim()
  if (fromEnv) return fromEnv
  if (existsSync(ENV_PATH)) {
    try {
      const raw = readFileSync(ENV_PATH, 'utf8')
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim()
        if (!trimmed || trimmed.startsWith('#')) continue
        const m = trimmed.match(/^MODEL_AUDIT_API_KEY=(.+)$/)
        if (m) {
          const v = m[1].trim()
          return (v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))
            ? v.slice(1, -1)
            : v
        }
      }
    } catch {}
  }
  return ''
}

export function redactSecrets(input: string, extraSecrets: string[] = []): string {
  let out = input
  const apiKey = readApiKey()
  const all = [apiKey, ...extraSecrets].filter(s => s && s.length >= 8)
  for (const secret of all) {
    out = out.replaceAll(secret, '[REDACTED]')
  }
  out = out.replace(/\bsk-[A-Za-z0-9_-]{16,}\b/g, 'sk-[REDACTED]')
  return out
}

export function appendJsonl(filePath: string, record: unknown, extraSecrets: string[] = []): void {
  ensureDir(dirname(filePath))
  const line = redactSecrets(JSON.stringify(record), extraSecrets) + '\n'
  appendFileSync(filePath, line, 'utf8')
}

export function readJsonlTail<T>(filePath: string, limit: number): T[] {
  if (!existsSync(filePath)) return []
  try {
    const raw = readFileSync(filePath, 'utf8').trim()
    if (!raw) return []
    const lines = raw.split(/\r?\n/)
    const slice = limit > 0 ? lines.slice(-limit) : lines
    const out: T[] = []
    for (const line of slice) {
      if (!line.trim()) continue
      try {
        out.push(JSON.parse(line) as T)
      } catch {}
    }
    return out
  } catch {
    return []
  }
}

export function readJsonFile<T>(filePath: string, fallback: T): T {
  if (!existsSync(filePath)) return fallback
  try {
    return JSON.parse(readFileSync(filePath, 'utf8')) as T
  } catch {
    return fallback
  }
}

export function writeJsonFileAtomic(filePath: string, data: unknown): void {
  ensureDir(dirname(filePath))
  writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8')
}

export function formatBjt(iso: string): string {
  const ms = Date.parse(iso)
  if (Number.isNaN(ms)) return iso
  return new Date(ms + 8 * 3600_000).toISOString().replace('T', ' ').slice(0, 19)
}

function pruneJsonlFile(filePath: string, cutoffMs: number): { kept: number; removed: number } {
  if (!existsSync(filePath)) return { kept: 0, removed: 0 }
  try {
    const raw = readFileSync(filePath, 'utf8')
    if (!raw.trim()) return { kept: 0, removed: 0 }
    const keptLines: string[] = []
    let removed = 0
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue
      try {
        const obj = JSON.parse(line) as { ts?: string }
        const tsMs = typeof obj.ts === 'string' ? Date.parse(obj.ts) : NaN
        if (!Number.isNaN(tsMs) && tsMs < cutoffMs) {
          removed += 1
          continue
        }
      } catch {
        // Keep unparseable lines out of caution
      }
      keptLines.push(line)
    }
    if (removed > 0) {
      const tmp = `${filePath}.tmp`
      writeFileSync(tmp, keptLines.length > 0 ? keptLines.join('\n') + '\n' : '', 'utf8')
      renameSync(tmp, filePath)
    }
    return { kept: keptLines.length, removed }
  } catch {
    return { kept: 0, removed: 0 }
  }
}

export function pruneOldLogs(days?: number): {
  retentionDays: number
  auditRemoved: number
  alertsRemoved: number
  verifyRemoved: number
  fpdFilesRemoved: number
} {
  const cfg = loadConfig()
  const retentionDays = Math.max(1, days ?? cfg.retentionDays ?? 7)
  const cutoffMs = Date.now() - retentionDays * 86_400_000

  const a = pruneJsonlFile(AUDIT_LOG_PATH, cutoffMs)
  const al = pruneJsonlFile(ALERTS_LOG_PATH, cutoffMs)
  const v = pruneJsonlFile(VERIFY_LOG_PATH, cutoffMs)

  let fpdFilesRemoved = 0
  if (existsSync(FPD_RUNS_DIR)) {
    for (const name of readdirSync(FPD_RUNS_DIR)) {
      const full = join(FPD_RUNS_DIR, name)
      try {
        if (statSync(full).mtimeMs < cutoffMs) {
          unlinkSync(full)
          fpdFilesRemoved += 1
        }
      } catch {}
    }
  }

  return {
    retentionDays,
    auditRemoved: a.removed,
    alertsRemoved: al.removed,
    verifyRemoved: v.removed,
    fpdFilesRemoved,
  }
}
