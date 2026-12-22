import {
  ALERTS_LOG_PATH,
  AUDIT_LOG_PATH,
  DATA_DIR,
  appendJsonl,
  ensureDir,
  loadConfig,
  pruneOldLogs,
  readJsonlTail,
} from './config'
import { classifyProvider, evaluateProxyRecord, loadBaselines } from './detector'
import type { AlertRecord, ProtocolKind, ProviderId, ProxyAuditRecord } from './types'
import { spawnBackgroundVerify } from './verify-fpd'

const HOP_BY_HOP_REQ_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'content-length',
])

const STRIP_RES_HEADERS = new Set([
  'content-encoding',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
])

const SAFE_AUDIT_HEADERS = [
  'server',
  'via',
  'cf-ray',
  'x-amzn-requestid',
  'x-request-id',
  'x-oneapi-request-id',
  'request-id',
  'x-upstream',
  'x-provider',
  'x-powered-by',
  'openai-version',
  'openai-model',
  'openai-processing-ms',
  'anthropic-organization-id',
  'content-type',
]

function extractSafeHeaders(headers: Headers): { safe: Record<string, string>; fingerprint: string } {
  const safe: Record<string, string> = {}
  for (const name of SAFE_AUDIT_HEADERS) {
    const val = headers.get(name)
    if (val !== null) safe[name] = val
  }
  const fpParts = [
    safe.server ? `srv=${safe.server}` : '',
    safe.via ? `via=${safe.via}` : '',
    safe['cf-ray'] ? 'cf=1' : '',
    safe['x-amzn-requestid'] ? 'amzn=1' : '',
    safe['x-oneapi-request-id'] ? 'newapi=1' : '',
    safe['x-upstream'] ? `up=${safe['x-upstream']}` : '',
    safe['x-provider'] ? `prov=${safe['x-provider']}` : '',
    safe['openai-version'] ? `oai=${safe['openai-version']}` : '',
  ].filter(Boolean)
  return {
    safe,
    fingerprint: fpParts.length > 0 ? fpParts.join('|') : 'minimal',
  }
}

function detectProtocol(pathname: string): ProtocolKind {
  const lower = pathname.toLowerCase()
  if (lower.includes('/messages') && !lower.includes('count_tokens')) return 'anthropic'
  if (lower.includes('/responses')) return 'responses'
  if (lower.includes('/chat/completions')) return 'chat'
  return 'other'
}

interface ParsedRequestMeta {
  model: string | null
  stream: boolean
  requestedThinking: boolean | null
  requestedEffort: string | null
}

function parseRequestBody(bytes: Uint8Array | null): ParsedRequestMeta {
  if (!bytes || bytes.byteLength === 0) {
    return { model: null, stream: false, requestedThinking: null, requestedEffort: null }
  }
  try {
    const obj = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
    const model = typeof obj.model === 'string' ? obj.model : null
    const stream = obj.stream === true
    let requestedThinking: boolean | null = null
    let requestedEffort: string | null = null

    if (obj.thinking && typeof obj.thinking === 'object') {
      const t = obj.thinking as Record<string, unknown>
      if (t.type === 'disabled') requestedThinking = false
      else if (t.type === 'enabled' || t.type === 'adaptive') requestedThinking = true
    }
    if (obj.output_config && typeof obj.output_config === 'object') {
      const oc = obj.output_config as Record<string, unknown>
      if (typeof oc.effort === 'string') {
        requestedEffort = oc.effort
        if (requestedThinking === null) requestedThinking = oc.effort !== 'none'
      }
    }
    if (obj.reasoning && typeof obj.reasoning === 'object') {
      const r = obj.reasoning as Record<string, unknown>
      if (typeof r.effort === 'string') {
        requestedEffort = r.effort
        requestedThinking = r.effort !== 'none'
      }
    }
    if (typeof obj.reasoning_effort === 'string') {
      requestedEffort = obj.reasoning_effort
      requestedThinking = obj.reasoning_effort !== 'none'
    }

    return { model, stream, requestedThinking, requestedEffort }
  } catch {
    return { model: null, stream: false, requestedThinking: null, requestedEffort: null }
  }
}

interface StreamTelemetry {
  returnedModel: string | null
  responseId: string | null
  inputTokens: number | null
  cachedInputTokens: number | null
  cacheCreationTokens: number | null
  outputTokens: number | null
  reasoningTokens: number | null
  thinkingBlocks: number
  thinkingChars: number
  hasThinkingSignature: boolean
  stopReason: string | null
  errorMessage: string | null
  firstTokenMs: number | null
  chunkCount: number
  chunkDeltaChars: number
  lastChunkMs: number | null
  chunkIntervalSumMs: number
  chunkIntervalCount: number
}

function createTelemetry(): StreamTelemetry {
  return {
    returnedModel: null,
    responseId: null,
    inputTokens: null,
    cachedInputTokens: null,
    cacheCreationTokens: null,
    outputTokens: null,
    reasoningTokens: null,
    thinkingBlocks: 0,
    thinkingChars: 0,
    hasThinkingSignature: false,
    stopReason: null,
    errorMessage: null,
    firstTokenMs: null,
    chunkCount: 0,
    chunkDeltaChars: 0,
    lastChunkMs: null,
    chunkIntervalSumMs: 0,
    chunkIntervalCount: 0,
  }
}

function asObj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
}

function asNum(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null
}

function applyUsage(tel: StreamTelemetry, usageObj: Record<string, unknown> | null): void {
  if (!usageObj) return
  const inp = asNum(usageObj.input_tokens) ?? asNum(usageObj.prompt_tokens)
  if (inp !== null) tel.inputTokens = inp
  const out = asNum(usageObj.output_tokens) ?? asNum(usageObj.completion_tokens)
  if (out !== null) tel.outputTokens = out

  const cacheRead =
    asNum(usageObj.cache_read_input_tokens) ??
    asNum(asObj(usageObj.input_tokens_details)?.cached_tokens) ??
    asNum(asObj(usageObj.prompt_tokens_details)?.cached_tokens)
  if (cacheRead !== null) tel.cachedInputTokens = cacheRead

  const cacheCreate = asNum(usageObj.cache_creation_input_tokens)
  if (cacheCreate !== null) tel.cacheCreationTokens = cacheCreate

  const reasoning =
    asNum(asObj(usageObj.output_tokens_details)?.reasoning_tokens) ??
    asNum(asObj(usageObj.output_tokens_details)?.thinking_tokens) ??
    asNum(asObj(usageObj.completion_tokens_details)?.reasoning_tokens)
  if (reasoning !== null && reasoning > 0) tel.reasoningTokens = reasoning
  else if (reasoning === 0 && tel.reasoningTokens === null) tel.reasoningTokens = 0
}

function recordDeltaTiming(tel: StreamTelemetry, now: number, reqStartMs: number, chars: number): void {
  if (tel.firstTokenMs === null) tel.firstTokenMs = now - reqStartMs
  if (tel.lastChunkMs !== null) {
    tel.chunkIntervalSumMs += now - tel.lastChunkMs
    tel.chunkIntervalCount += 1
  }
  tel.lastChunkMs = now
  tel.chunkCount += 1
  tel.chunkDeltaChars += chars
}

function processSseFrame(tel: StreamTelemetry, protocol: ProtocolKind, frame: string, now: number, reqStartMs: number): void {
  const dataLines = frame
    .split(/\r?\n/)
    .filter(l => l.startsWith('data:'))
    .map(l => l.slice(5).replace(/^ /, ''))
  if (dataLines.length === 0) return
  const payload = dataLines.join('\n').trim()
  if (!payload || payload === '[DONE]') return

  let d: Record<string, unknown>
  try {
    const parsed = JSON.parse(payload)
    if (!parsed || typeof parsed !== 'object') return
    d = parsed as Record<string, unknown>
  } catch {
    return
  }

  if (typeof d.model === 'string') tel.returnedModel = d.model
  if (typeof d.id === 'string' && !tel.responseId) tel.responseId = d.id

  if (protocol === 'anthropic') {
    const type = typeof d.type === 'string' ? d.type : ''
    if (type === 'message_start') {
      const msg = asObj(d.message)
      if (msg) {
        if (typeof msg.model === 'string') tel.returnedModel = msg.model
        if (typeof msg.id === 'string') tel.responseId = msg.id
        applyUsage(tel, asObj(msg.usage))
      }
    } else if (type === 'content_block_start') {
      const block = asObj(d.content_block)
      if (block?.type === 'thinking' || block?.type === 'redacted_thinking') {
        tel.thinkingBlocks += 1
        if (typeof block.signature === 'string' && block.signature.length > 0) tel.hasThinkingSignature = true
        if (typeof block.thinking === 'string') tel.thinkingChars += block.thinking.length
      }
    } else if (type === 'content_block_delta') {
      const delta = asObj(d.delta)
      if (delta) {
        if (delta.type === 'thinking_delta' && typeof delta.thinking === 'string') {
          tel.thinkingChars += delta.thinking.length
          recordDeltaTiming(tel, now, reqStartMs, delta.thinking.length)
        } else if (delta.type === 'signature_delta' && typeof delta.signature === 'string' && delta.signature.length > 0) {
          tel.hasThinkingSignature = true
        } else if (delta.type === 'text_delta' && typeof delta.text === 'string') {
          recordDeltaTiming(tel, now, reqStartMs, delta.text.length)
        } else if (delta.type === 'input_json_delta' && typeof delta.partial_json === 'string') {
          recordDeltaTiming(tel, now, reqStartMs, delta.partial_json.length)
        }
      }
    } else if (type === 'message_delta') {
      const delta = asObj(d.delta)
      if (typeof delta?.stop_reason === 'string') tel.stopReason = delta.stop_reason
      applyUsage(tel, asObj(d.usage))
    } else if (type === 'error') {
      const err = asObj(d.error)
      tel.errorMessage = typeof err?.message === 'string' ? err.message : 'anthropic_stream_error'
    }
    return
  }

  if (protocol === 'responses') {
    const type = typeof d.type === 'string' ? d.type : ''
    const resp = asObj(d.response)
    if (resp) {
      if (typeof resp.model === 'string') tel.returnedModel = resp.model
      if (typeof resp.id === 'string') tel.responseId = resp.id
      if (typeof resp.status === 'string') tel.stopReason = resp.status
      applyUsage(tel, asObj(resp.usage))
    }
    if (type === 'response.output_item.added' || type === 'response.output_item.done') {
      const item = asObj(d.item)
      if (item?.type === 'reasoning') {
        if (type === 'response.output_item.added') tel.thinkingBlocks += 1
        if (typeof item.encrypted_content === 'string' && item.encrypted_content.length > 0) {
          tel.hasThinkingSignature = true
          if (tel.thinkingBlocks === 0) tel.thinkingBlocks = 1
        }
      }
    } else if (type.startsWith('response.reasoning')) {
      const deltaText = typeof d.delta === 'string' ? d.delta : ''
      if (tel.thinkingBlocks === 0) tel.thinkingBlocks = 1
      tel.thinkingChars += deltaText.length
      recordDeltaTiming(tel, now, reqStartMs, deltaText.length)
    } else if (
      type === 'response.output_text.delta' ||
      type === 'response.function_call_arguments.delta' ||
      type === 'response.custom_tool_call_input.delta'
    ) {
      const deltaText = typeof d.delta === 'string' ? d.delta : ''
      recordDeltaTiming(tel, now, reqStartMs, deltaText.length)
    } else if (type === 'error' || type === 'response.failed') {
      const err = asObj(d.error) ?? asObj(resp?.error)
      tel.errorMessage = typeof err?.message === 'string' ? err.message : type
    }
    return
  }

  if (protocol === 'chat') {
    applyUsage(tel, asObj(d.usage))
    const choices = Array.isArray(d.choices) ? d.choices : []
    const first = asObj(choices[0])
    const delta = asObj(first?.delta)
    if (delta) {
      if (typeof delta.reasoning_content === 'string' && delta.reasoning_content.length > 0) {
        if (tel.thinkingBlocks === 0) tel.thinkingBlocks = 1
        tel.thinkingChars += delta.reasoning_content.length
        recordDeltaTiming(tel, now, reqStartMs, delta.reasoning_content.length)
      }
      if (typeof delta.content === 'string' && delta.content.length > 0) {
        recordDeltaTiming(tel, now, reqStartMs, delta.content.length)
      }
    }
    if (typeof first?.finish_reason === 'string') tel.stopReason = first.finish_reason
  }
}

function processJsonBody(tel: StreamTelemetry, protocol: ProtocolKind, rawText: string): void {
  try {
    const d = JSON.parse(rawText) as Record<string, unknown>
    if (typeof d.model === 'string') tel.returnedModel = d.model
    if (typeof d.id === 'string') tel.responseId = d.id
    applyUsage(tel, asObj(d.usage))

    if (protocol === 'anthropic') {
      if (typeof d.stop_reason === 'string') tel.stopReason = d.stop_reason
      if (Array.isArray(d.content)) {
        for (const item of d.content) {
          const b = asObj(item)
          if (b?.type === 'thinking' || b?.type === 'redacted_thinking') {
            tel.thinkingBlocks += 1
            if (typeof b.thinking === 'string') tel.thinkingChars += b.thinking.length
            if (typeof b.signature === 'string' && b.signature.length > 0) tel.hasThinkingSignature = true
          }
        }
      }
    } else if (protocol === 'responses') {
      if (typeof d.status === 'string') tel.stopReason = d.status
      if (Array.isArray(d.output)) {
        for (const item of d.output) {
          const b = asObj(item)
          if (b?.type === 'reasoning') {
            tel.thinkingBlocks += 1
            if (typeof b.encrypted_content === 'string' && b.encrypted_content.length > 0) tel.hasThinkingSignature = true
          }
        }
      }
    } else if (protocol === 'chat') {
      const first = Array.isArray(d.choices) ? asObj(d.choices[0]) : null
      if (typeof first?.finish_reason === 'string') tel.stopReason = first.finish_reason
      const msg = asObj(first?.message)
      if (typeof msg?.reasoning_content === 'string' && msg.reasoning_content.length > 0) {
        tel.thinkingBlocks += 1
        tel.thinkingChars += msg.reasoning_content.length
      }
    }
    const err = asObj(d.error)
    if (err && typeof err.message === 'string') tel.errorMessage = err.message
  } catch {}
}

const startedAt = Date.now()
const counters: Record<ProviderId, { requests: number; audited: number; alerts: number }> = {
  'cc-aws': { requests: 0, audited: 0, alerts: 0 },
  'codex-relay': { requests: 0, audited: 0, alerts: 0 },
  'grok-relay': { requests: 0, audited: 0, alerts: 0 },
  other: { requests: 0, audited: 0, alerts: 0 },
}

function finalizeAudit(
  protocol: ProtocolKind,
  method: string,
  path: string,
  status: number,
  reqMeta: ParsedRequestMeta,
  tel: StreamTelemetry,
  headersMs: number,
  totalMs: number,
  safeHeaders: Record<string, string>,
  headersFingerprint: string,
): void {
  if (protocol === 'other') return
  const provider = classifyProvider(reqMeta.model ?? tel.returnedModel, protocol)

  const streamDurationMs = tel.firstTokenMs !== null ? Math.max(0, totalMs - tel.firstTokenMs) : null
  const outTokens = tel.outputTokens
  let tps: number | null = null
  if (outTokens !== null && outTokens > 0) {
    // OpenAI Responses API includes hidden reasoning_tokens in output_tokens while generating them
    // silently during TTFT (thinkingChars === 0). Measure visible streaming TPS so high-reasoning
    // turns don't inflate TPS by dividing hidden reasoning tokens over a short visible tail.
    const hiddenReasoning =
      protocol === 'responses' && tel.thinkingChars === 0 && tel.reasoningTokens !== null && tel.reasoningTokens > 0
        ? tel.reasoningTokens
        : 0
    const visibleTokens = Math.max(0, outTokens - hiddenReasoning)
    if (streamDurationMs !== null && streamDurationMs >= 300 && visibleTokens >= 20) {
      tps = Number((visibleTokens / (streamDurationMs / 1000)).toFixed(2))
    } else if (hiddenReasoning === 0) {
      const denomMs = streamDurationMs && streamDurationMs >= 300 ? streamDurationMs : totalMs
      if (denomMs >= 300) tps = Number((outTokens / (denomMs / 1000)).toFixed(2))
    }
  }

  const record: ProxyAuditRecord = {
    ts: new Date().toISOString(),
    source: 'proxy',
    provider,
    protocol,
    method,
    path,
    status,
    stream: reqMeta.stream,
    requestedModel: reqMeta.model,
    returnedModel: tel.returnedModel,
    responseId: tel.responseId,
    requestedThinking: reqMeta.requestedThinking,
    requestedEffort: reqMeta.requestedEffort,
    headersMs: Math.round(headersMs),
    ttftMs: tel.firstTokenMs !== null ? Math.round(tel.firstTokenMs) : null,
    totalMs: Math.round(totalMs),
    streamDurationMs: streamDurationMs !== null ? Math.round(streamDurationMs) : null,
    inputTokens: tel.inputTokens,
    cachedInputTokens: tel.cachedInputTokens,
    cacheCreationTokens: tel.cacheCreationTokens,
    outputTokens: tel.outputTokens,
    reasoningTokens: tel.reasoningTokens,
    thinkingBlocks: tel.thinkingBlocks,
    thinkingChars: tel.thinkingChars,
    hasThinkingSignature: tel.hasThinkingSignature,
    tps,
    sseChunkCount: tel.chunkCount,
    avgChunkIntervalMs:
      tel.chunkIntervalCount > 0 ? Number((tel.chunkIntervalSumMs / tel.chunkIntervalCount).toFixed(1)) : null,
    avgChunkChars: tel.chunkCount > 0 ? Number((tel.chunkDeltaChars / tel.chunkCount).toFixed(1)) : null,
    headersFingerprint,
    responseHeaders: safeHeaders,
    stopReason: tel.stopReason,
    errorMessage: tel.errorMessage,
    alerts: [],
  }

  const alerts = evaluateProxyRecord(record)
  record.alerts = alerts
  counters[provider].audited += 1
  appendJsonl(AUDIT_LOG_PATH, record)

  if (alerts.length > 0) {
    counters[provider].alerts += alerts.length
    for (const a of alerts) {
      const alertRecord: AlertRecord = {
        ts: record.ts,
        source: 'proxy',
        provider,
        type: a.type,
        severity: a.severity,
        requestedModel: record.requestedModel,
        returnedModel: record.returnedModel,
        message: a.message,
        details: {
          path: record.path,
          ttftMs: record.ttftMs,
          tps: record.tps,
          outputTokens: record.outputTokens,
          reasoningTokens: record.reasoningTokens,
          thinkingBlocks: record.thinkingBlocks,
          headersFingerprint: record.headersFingerprint,
          responseId: record.responseId,
        },
      }
      appendJsonl(ALERTS_LOG_PATH, alertRecord)
    }

    const shouldVerify = alerts.some(a => a.type === 'MODEL_MISMATCH' || a.type === 'TPS_ANOMALY_FAST')
    if (shouldVerify) {
      spawnBackgroundVerify(provider, record.requestedModel ?? undefined)
    }
  }
}

function main(): void {
  ensureDir(DATA_DIR)
  const cfg = loadConfig()
  const upstreamBase = cfg.upstream.replace(/\/$/, '')

  // Enforce 7-day rolling log retention on startup and every 6 hours
  pruneOldLogs(cfg.retentionDays)
  setInterval(() => {
    try {
      pruneOldLogs(cfg.retentionDays)
    } catch {}
  }, 6 * 3600_000)

  const server = Bun.serve({
    hostname: cfg.listenHost,
    port: cfg.listenPort,
    idleTimeout: 0,
    async fetch(req: Request): Promise<Response> {
      const url = new URL(req.url)

      if (url.pathname === '/_audit/health') {
        return Response.json({
          ok: true,
          pid: process.pid,
          uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
          upstream: upstreamBase,
          counters,
        })
      }
      if (url.pathname === '/_audit/stats') {
        return Response.json({
          ok: true,
          pid: process.pid,
          uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
          counters,
          baselines: loadBaselines(),
          recentAlerts: readJsonlTail<AlertRecord>(ALERTS_LOG_PATH, 10),
        })
      }

      if (req.headers.get('upgrade')?.toLowerCase() === 'websocket') {
        return new Response(
          JSON.stringify({ error: { message: 'WebSocket disabled by model-audit proxy; use HTTP SSE.' } }),
          { status: 426, headers: { 'content-type': 'application/json' } },
        )
      }

      const reqStartMs = performance.now()
      const protocol = detectProtocol(url.pathname)
      const targetUrl = `${upstreamBase}${url.pathname}${url.search}`

      const forwardHeaders = new Headers()
      req.headers.forEach((value, key) => {
        if (!HOP_BY_HOP_REQ_HEADERS.has(key.toLowerCase())) {
          forwardHeaders.set(key, value)
        }
      })

      const hasBody = req.method !== 'GET' && req.method !== 'HEAD'
      let rawBody: Uint8Array | null = null
      if (hasBody) {
        rawBody = new Uint8Array(await req.arrayBuffer())
      }
      const reqMeta =
        protocol !== 'other'
          ? parseRequestBody(rawBody)
          : { model: null, stream: false, requestedThinking: null, requestedEffort: null }

      const reqProvider = classifyProvider(reqMeta.model, protocol)
      counters[reqProvider].requests += 1

      let upstreamRes: Response
      try {
        upstreamRes = await fetch(targetUrl, {
          method: req.method,
          headers: forwardHeaders,
          body: rawBody ? rawBody : undefined,
          redirect: 'follow',
        })
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        return new Response(
          JSON.stringify({ error: { type: 'proxy_upstream_error', message: `model-audit upstream unreachable: ${msg}` } }),
          { status: 502, headers: { 'content-type': 'application/json' } },
        )
      }

      const headersMs = performance.now() - reqStartMs
      const { safe: safeHeaders, fingerprint: headersFingerprint } = extractSafeHeaders(upstreamRes.headers)

      const responseHeaders = new Headers()
      upstreamRes.headers.forEach((value, key) => {
        if (!STRIP_RES_HEADERS.has(key.toLowerCase())) {
          responseHeaders.set(key, value)
        }
      })

      if (protocol === 'other' || !upstreamRes.body) {
        return new Response(upstreamRes.body, {
          status: upstreamRes.status,
          statusText: upstreamRes.statusText,
          headers: responseHeaders,
        })
      }

      const contentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase()
      const isSse = contentType.includes('text/event-stream')
      const tel = createTelemetry()

      if (isSse) {
        const reader = upstreamRes.body.getReader()
        const decoder = new TextDecoder()
        let buffer = ''
        let finalized = false

        const finish = () => {
          if (finalized) return
          finalized = true
          if (buffer.trim()) {
            processSseFrame(tel, protocol, buffer, performance.now(), reqStartMs)
            buffer = ''
          }
          finalizeAudit(
            protocol,
            req.method,
            url.pathname,
            upstreamRes.status,
            reqMeta,
            tel,
            headersMs,
            performance.now() - reqStartMs,
            safeHeaders,
            headersFingerprint,
          )
        }

        const passthrough = new ReadableStream<Uint8Array>({
          async pull(controller) {
            try {
              const { done, value } = await reader.read()
              if (done) {
                buffer += decoder.decode()
                finish()
                controller.close()
                return
              }
              controller.enqueue(value)
              const now = performance.now()
              buffer += decoder.decode(value, { stream: true })
              let match: RegExpExecArray | null
              while ((match = /\r?\n\r?\n/.exec(buffer)) !== null) {
                const frame = buffer.slice(0, match.index)
                buffer = buffer.slice(match.index + match[0].length)
                if (frame.trim()) processSseFrame(tel, protocol, frame, now, reqStartMs)
              }
            } catch (err) {
              finish()
              controller.error(err)
            }
          },
          cancel(reason) {
            finish()
            return reader.cancel(reason)
          },
        })

        return new Response(passthrough, {
          status: upstreamRes.status,
          statusText: upstreamRes.statusText,
          headers: responseHeaders,
        })
      }

      const resBytes = new Uint8Array(await upstreamRes.arrayBuffer())
      const totalMs = performance.now() - reqStartMs
      if (contentType.includes('json') || resBytes.byteLength > 0) {
        processJsonBody(tel, protocol, new TextDecoder().decode(resBytes))
      }
      finalizeAudit(
        protocol,
        req.method,
        url.pathname,
        upstreamRes.status,
        reqMeta,
        tel,
        headersMs,
        totalMs,
        safeHeaders,
        headersFingerprint,
      )
      return new Response(resBytes, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: responseHeaders,
      })
    },
  })

  console.log(`[model-audit-vps] listening http://${cfg.listenHost}:${server.port} -> ${upstreamBase} (pid=${process.pid})`)

  const shutdown = () => {
    try {
      server.stop(true)
    } catch {}
    process.exit(0)
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
}

main()
