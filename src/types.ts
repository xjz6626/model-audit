export type ProviderId = 'cc-aws' | 'codex-relay' | 'grok-relay' | 'other'

export type ProtocolKind = 'anthropic' | 'responses' | 'chat' | 'other'

export type AlertSeverity = 'low' | 'medium' | 'high'

export type AlertType =
  | 'MODEL_MISMATCH'
  | 'REASONING_DROPPED'
  | 'TPS_ANOMALY_FAST'
  | 'TPS_ANOMALY_SLOW'
  | 'HEADER_SHIFT'
  | 'ID_PREFIX_SHIFT'
  | 'FPD_DEGRADATION'

export interface AuditAlert {
  type: AlertType
  severity: AlertSeverity
  message: string
}

export interface ProxyAuditRecord {
  ts: string
  source: 'proxy'
  provider: ProviderId
  protocol: ProtocolKind
  method: string
  path: string
  status: number
  stream: boolean
  requestedModel: string | null
  returnedModel: string | null
  responseId: string | null
  requestedThinking: boolean | null
  requestedEffort: string | null
  headersMs: number
  ttftMs: number | null
  totalMs: number
  streamDurationMs: number | null
  inputTokens: number | null
  cachedInputTokens: number | null
  cacheCreationTokens: number | null
  outputTokens: number | null
  reasoningTokens: number | null
  thinkingBlocks: number
  thinkingChars: number
  hasThinkingSignature: boolean
  tps: number | null
  sseChunkCount: number
  avgChunkIntervalMs: number | null
  avgChunkChars: number | null
  headersFingerprint: string
  responseHeaders: Record<string, string>
  stopReason: string | null
  errorMessage: string | null
  alerts: AuditAlert[]
}

export interface AlertRecord {
  ts: string
  source: 'proxy' | 'verify-fpd'
  provider: ProviderId
  type: AlertType
  severity: AlertSeverity
  requestedModel: string | null
  returnedModel: string | null
  message: string
  details?: Record<string, unknown>
}

export interface VerifyCandidate {
  model: string
  score: number
  rank: number
}

export interface VerifyRecord {
  ts: string
  trigger: 'manual' | 'auto-anomaly'
  provider: ProviderId
  requestedModel: string
  api: 'message' | 'responses' | 'chatcompletion'
  count: number
  tokenizerUsed: boolean
  exitCode: number
  responseModels: string[]
  winner: string | null
  confidence: number | null
  topCandidates: VerifyCandidate[]
  tokenizerVerdict: {
    tokenizerClass?: string
    lab?: string
    matchesModel?: boolean | null
    summary?: string
  } | null
  suspectedSwap: boolean
  verdictNote: string
  rawOutputFile: string | null
  error?: string
}

export interface ModelBaseline {
  provider: ProviderId
  requestedModel: string
  sampleCount: number
  tpsSamples: number[]
  ttftSamples: number[]
  chunkCharSamples: number[]
  thinkingTurns: number
  totalTrackedTurns: number
  headerCounts: Record<string, number>
  idPrefixCounts: Record<string, number>
  returnedModelCounts: Record<string, number>
  consecutiveFast: number
  consecutiveSlow: number
  consecutiveNoThinking: number
  updatedAt: string
}

export interface BaselineStore {
  version: 1
  models: Record<string, ModelBaseline>
}

export interface ServerConfig {
  listenHost: string
  listenPort: number
  upstream: string
  bunPath: string
  lmDetectorDir: string
  retentionDays: number
  freeProviders: ProviderId[]
  defaults: {
    ccModel: string
    codexModel: string
    grokModel: string
  }
  anomaly: {
    warmupSamples: number
    maxWindowSamples: number
    tpsHighRatio: number
    tpsExtremeRatio: number
    tpsLowRatio: number
    minOutputTokensForTps: number
    minOutputTokensForReasoningCheck: number
    autoVerifyFreeOnAnomaly: boolean
    autoVerifyPaidOnAnomaly: boolean
    autoVerifyCooldownMinutes: number
  }
}
