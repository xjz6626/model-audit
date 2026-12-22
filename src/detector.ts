import { BASELINES_PATH, loadConfig, readJsonFile, writeJsonFileAtomic } from './config'
import type { AuditAlert, BaselineStore, ModelBaseline, ProtocolKind, ProviderId, ProxyAuditRecord } from './types'

export function normalizeModelName(model: string | null | undefined): string {
  if (!model) return ''
  return model.trim().toLowerCase().replace(/\[[^\]]+\]$/, '')
}

export function classifyProvider(model: string | null | undefined, protocol: ProtocolKind): ProviderId {
  const m = normalizeModelName(model)
  if (m.startsWith('aws-quick/') || m.startsWith('claude')) return 'cc-aws'
  if (m.startsWith('gpt-') || m.startsWith('codex') || /^o[134](-|$)/.test(m)) return 'codex-relay'
  if (m.startsWith('grok-')) return 'grok-relay'
  if (protocol === 'anthropic') return 'cc-aws'
  if (protocol === 'responses') return 'codex-relay'
  return 'other'
}

export function extractIdPrefix(id: string | null | undefined): string | null {
  if (!id) return null
  const trimmed = id.trim()
  if (trimmed.startsWith('chatcmpl-quick-')) return 'chatcmpl-quick-'
  if (trimmed.startsWith('msg_quick-')) return 'msg_quick-'
  if (trimmed.startsWith('msg_01')) return 'msg_01'
  if (trimmed.startsWith('msg_')) return 'msg_'
  if (trimmed.startsWith('resp_')) return 'resp_'
  if (trimmed.startsWith('chatcmpl-')) return 'chatcmpl-'
  const m = trimmed.match(/^([a-zA-Z]+[_-])/)
  return m ? m[1] : trimmed.slice(0, 8)
}

export function checkModelMatch(
  provider: ProviderId,
  requestedModel: string | null,
  returnedModel: string | null,
): AuditAlert | null {
  if (!requestedModel || !returnedModel) return null
  const req = normalizeModelName(requestedModel)
  const ret = normalizeModelName(returnedModel)
  if (!req || !ret || ret === '<synthetic>') return null
  if (req === ret) return null

  if (provider === 'cc-aws') {
    const expectedPatterns: Record<string, RegExp[]> = {
      'aws-quick/smart': [/^aws-quick\/smart$/, /^claude-opus-/],
      'aws-quick/balanced': [/^aws-quick\/balanced$/, /^claude-sonnet-/],
      'aws-quick/fast': [/^aws-quick\/fast$/, /^claude-haiku-/],
      'aws-quick/advanced': [/^aws-quick\/advanced$/, /^claude-fable-/, /^claude-opus-/],
    }
    const rules = expectedPatterns[req]
    if (rules) {
      if (rules.some(rx => rx.test(ret))) return null
      const downgradeHint = req === 'aws-quick/smart' && /sonnet|haiku|balanced|fast/.test(ret)
        ? '（疑似 Opus 退化降级）'
        : ''
      return {
        type: 'MODEL_MISMATCH',
        severity: 'high',
        message: `模型不匹配${downgradeHint}: 请求 ${requestedModel}，上游返回 ${returnedModel}`,
      }
    }
    const familyAliases: Record<string, RegExp[]> = {
      opus: [/opus/, /^aws-quick\/smart$/],
      sonnet: [/sonnet/, /^aws-quick\/balanced$/],
      haiku: [/haiku/, /^aws-quick\/fast$/],
      fable: [/fable/, /^aws-quick\/advanced$/, /^aws-quick\/smart$/],
    }
    for (const [family, allowPatterns] of Object.entries(familyAliases)) {
      if (req.includes(family)) {
        if (allowPatterns.some(rx => rx.test(ret))) return null
        const downgradeHint = family === 'opus' && /sonnet|haiku|balanced|fast/.test(ret)
          ? '（疑似 Opus 退化降级）'
          : ''
        return {
          type: 'MODEL_MISMATCH',
          severity: 'high',
          message: `模型家族漂移${downgradeHint}: 请求 ${requestedModel}，上游返回 ${returnedModel}`,
        }
      }
    }
    if (ret.startsWith(req + '-')) return null
    return {
      type: 'MODEL_MISMATCH',
      severity: 'high',
      message: `模型不匹配: 请求 ${requestedModel}，上游返回 ${returnedModel}`,
    }
  }

  if (provider === 'codex-relay') {
    const reqBase = req.replace(/^codex\//, '')
    const retBase = ret.replace(/^codex\//, '')
    if (retBase === reqBase || retBase.startsWith(reqBase + '-') || reqBase.startsWith(retBase + '-')) {
      return null
    }
  }

  if (ret.startsWith(req + '-') || req.startsWith(ret + '-')) return null
  return {
    type: 'MODEL_MISMATCH',
    severity: 'high',
    message: `中转模型不匹配: 请求 ${requestedModel}，上游返回 ${returnedModel}`,
  }
}

export function median(values: number[]): number | null {
  if (values.length === 0) return null
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid]
}

export function loadBaselines(): BaselineStore {
  return readJsonFile<BaselineStore>(BASELINES_PATH, { version: 1, models: {} })
}

export function saveBaselines(store: BaselineStore): void {
  writeJsonFileAtomic(BASELINES_PATH, store)
}

function getDominantKey(counts: Record<string, number>, minSamples: number, minShare = 0.8): string | null {
  const entries = Object.entries(counts)
  const total = entries.reduce((sum, [, c]) => sum + c, 0)
  if (total < minSamples) return null
  entries.sort((a, b) => b[1] - a[1])
  if (entries[0][1] / total >= minShare) return entries[0][0]
  return null
}

function emptyBaseline(provider: ProviderId, requestedModel: string): ModelBaseline {
  return {
    provider,
    requestedModel,
    sampleCount: 0,
    tpsSamples: [],
    ttftSamples: [],
    chunkCharSamples: [],
    thinkingTurns: 0,
    totalTrackedTurns: 0,
    headerCounts: {},
    idPrefixCounts: {},
    returnedModelCounts: {},
    consecutiveFast: 0,
    consecutiveSlow: 0,
    consecutiveNoThinking: 0,
    updatedAt: new Date().toISOString(),
  }
}

export function evaluateProxyRecord(record: ProxyAuditRecord): AuditAlert[] {
  const config = loadConfig()
  const alerts: AuditAlert[] = []

  if (record.status < 200 || record.status >= 300) return alerts
  if (record.protocol === 'other') return alerts
  if (!record.requestedModel) return alerts

  const normReq = normalizeModelName(record.requestedModel)
  const baselineKey = `${record.provider}::${normReq}`
  const store = loadBaselines()
  const base = store.models[baselineKey] ?? emptyBaseline(record.provider, normReq)

  const mismatch = checkModelMatch(record.provider, record.requestedModel, record.returnedModel)
  if (mismatch) alerts.push(mismatch)

  const outputTokens = record.outputTokens ?? 0
  const hasThinking = record.thinkingBlocks > 0 || record.thinkingChars > 0 || (record.reasoningTokens ?? 0) > 0

  const highEffortRequested =
    record.provider === 'codex-relay'
      ? ['medium', 'high', 'xhigh', 'max'].includes((record.requestedEffort ?? '').toLowerCase())
      : record.requestedThinking === true && normReq !== 'aws-quick/fast'

  if (highEffortRequested && outputTokens >= config.anomaly.minOutputTokensForReasoningCheck) {
    if (!hasThinking) {
      base.consecutiveNoThinking += 1
      const histThinkingRate =
        base.totalTrackedTurns >= config.anomaly.warmupSamples ? base.thinkingTurns / base.totalTrackedTurns : 0
      if (record.provider === 'codex-relay') {
        alerts.push({
          type: 'REASONING_DROPPED',
          severity: base.consecutiveNoThinking >= 2 ? 'high' : 'medium',
          message: `推理缺失: 请求 effort=${record.requestedEffort}，输出 ${outputTokens} tok 但 reasoning_tokens=0（连续 ${base.consecutiveNoThinking} 次）`,
        })
      } else if (outputTokens >= 150 && (histThinkingRate >= 0.7 || base.consecutiveNoThinking >= 3)) {
        alerts.push({
          type: 'REASONING_DROPPED',
          severity: base.consecutiveNoThinking >= 3 ? 'high' : 'medium',
          message: `思考链缺失: 请求 ${record.requestedModel} 且输出 ${outputTokens} tok，但未返回 thinking 块（连续 ${base.consecutiveNoThinking} 次）`,
        })
      }
    } else {
      base.consecutiveNoThinking = 0
    }
  }

  // Require >= 2 SSE chunks to avoid false TPS spikes from single-burst tool/short responses
  const qualifiedForTps =
    outputTokens >= config.anomaly.minOutputTokensForTps &&
    record.tps !== null &&
    record.tps > 0 &&
    record.tps < 2000 &&
    (!record.stream || record.sseChunkCount >= 2)

  if (qualifiedForTps && record.tps !== null) {
    const medTps = base.tpsSamples.length >= config.anomaly.warmupSamples ? median(base.tpsSamples) : null
    const medTtft = base.ttftSamples.length >= config.anomaly.warmupSamples ? median(base.ttftSamples) : null

    if (medTps !== null && medTps > 0) {
      const ratio = record.tps / medTps
      if (ratio >= config.anomaly.tpsHighRatio) {
        base.consecutiveFast += 1
        base.consecutiveSlow = 0
        const ttftDropNote =
          medTtft && record.ttftMs !== null && record.ttftMs < medTtft * 0.7
            ? `，且首字延迟从基线 ${Math.round(medTtft)}ms 降至 ${Math.round(record.ttftMs)}ms`
            : ''
        if (ratio >= config.anomaly.tpsExtremeRatio || base.consecutiveFast >= 2) {
          alerts.push({
            type: 'TPS_ANOMALY_FAST',
            severity:
              normReq.includes('smart') || normReq.includes('opus') || record.provider === 'codex-relay'
                ? 'high'
                : 'medium',
            message: `速度异常飙升（疑似偷换轻量/降级模型）: 当前 ${record.tps.toFixed(1)} tok/s vs 基线 ${medTps.toFixed(1)} tok/s (${ratio.toFixed(2)}x，连续 ${base.consecutiveFast} 次)${ttftDropNote}`,
          })
        }
      } else if (ratio <= config.anomaly.tpsLowRatio) {
        base.consecutiveSlow += 1
        base.consecutiveFast = 0
        if (base.consecutiveSlow >= 2) {
          alerts.push({
            type: 'TPS_ANOMALY_SLOW',
            severity: 'low',
            message: `输出速度明显变慢: 当前 ${record.tps.toFixed(1)} tok/s vs 基线 ${medTps.toFixed(1)} tok/s (${ratio.toFixed(2)}x，连续 ${base.consecutiveSlow} 次)`,
          })
        }
      } else {
        base.consecutiveFast = 0
        base.consecutiveSlow = 0
      }
    }
  }

  const dominantHeader = getDominantKey(base.headerCounts, config.anomaly.warmupSamples, 0.8)
  if (dominantHeader && record.headersFingerprint && record.headersFingerprint !== dominantHeader) {
    alerts.push({
      type: 'HEADER_SHIFT',
      severity: 'medium',
      message: `上游响应头指纹突变: ${record.headersFingerprint}（基线: ${dominantHeader}）`,
    })
  }

  const idPrefix = extractIdPrefix(record.responseId)
  const dominantPrefix = getDominantKey(base.idPrefixCounts, config.anomaly.warmupSamples, 0.8)
  if (dominantPrefix && idPrefix && idPrefix !== dominantPrefix) {
    alerts.push({
      type: 'ID_PREFIX_SHIFT',
      severity: 'medium',
      message: `上游响应 ID 前缀突变: ${idPrefix}（基线: ${dominantPrefix}）`,
    })
  }

  const hasHardAnomaly = alerts.some(a => a.type === 'MODEL_MISMATCH' || a.type === 'TPS_ANOMALY_FAST')
  if (!hasHardAnomaly) {
    base.sampleCount += 1
    if (qualifiedForTps && record.tps !== null) {
      base.tpsSamples.push(Number(record.tps.toFixed(2)))
      if (base.tpsSamples.length > config.anomaly.maxWindowSamples) base.tpsSamples.shift()
    }
    if (record.ttftMs !== null && record.ttftMs > 0) {
      base.ttftSamples.push(Math.round(record.ttftMs))
      if (base.ttftSamples.length > config.anomaly.maxWindowSamples) base.ttftSamples.shift()
    }
    if (record.avgChunkChars !== null && record.avgChunkChars > 0) {
      base.chunkCharSamples.push(Number(record.avgChunkChars.toFixed(1)))
      if (base.chunkCharSamples.length > config.anomaly.maxWindowSamples) base.chunkCharSamples.shift()
    }
    if (outputTokens >= config.anomaly.minOutputTokensForReasoningCheck) {
      base.totalTrackedTurns += 1
      if (hasThinking) base.thinkingTurns += 1
    }
    if (record.headersFingerprint) {
      base.headerCounts[record.headersFingerprint] = (base.headerCounts[record.headersFingerprint] ?? 0) + 1
    }
    if (idPrefix) {
      base.idPrefixCounts[idPrefix] = (base.idPrefixCounts[idPrefix] ?? 0) + 1
    }
    if (record.returnedModel) {
      base.returnedModelCounts[record.returnedModel] = (base.returnedModelCounts[record.returnedModel] ?? 0) + 1
    }
  }

  base.updatedAt = new Date().toISOString()
  store.models[baselineKey] = base
  saveBaselines(store)

  return alerts
}
