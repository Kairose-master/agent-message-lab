export const DEFAULT_OLLAMA_HOST = (process.env.OLLAMA_HOST || 'http://127.0.0.1:11434').replace(/\/+$/, '')
export const DEFAULT_OLLAMA_MODEL = process.env.OLLAMA_MODEL || 'qwen2.5:3b'

const NS_PER_MS = 1_000_000

export function nsToMs(ns) {
  if (typeof ns !== 'number' || !Number.isFinite(ns)) return null
  return Number((ns / NS_PER_MS).toFixed(3))
}

function normalizeHost(host) {
  return String(host || DEFAULT_OLLAMA_HOST).replace(/\/+$/, '')
}

async function fetchJsonWithTimeout(url, options = {}, { fetchImpl = globalThis.fetch, timeoutMs = 45000 } = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(new Error(`Request timed out after ${timeoutMs}ms`)), timeoutMs)
  const t0 = process.hrtime.bigint()
  try {
    const res = await fetchImpl(url, { ...options, signal: controller.signal })
    const wallMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    const text = await res.text()
    let data = null
    try { data = text ? JSON.parse(text) : null } catch { data = null }
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        wallMs: Number(wallMs.toFixed(3)),
        timedOut: false,
        error: data?.error || text || `HTTP ${res.status}`,
        data
      }
    }
    return { ok: true, status: res.status, wallMs: Number(wallMs.toFixed(3)), timedOut: false, error: null, data }
  } catch (err) {
    const wallMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    const timedOut = err?.name === 'AbortError' || /timed out/i.test(String(err?.message || ''))
    return {
      ok: false,
      status: null,
      wallMs: Number(wallMs.toFixed(3)),
      timedOut,
      error: String(err?.message || err),
      data: null
    }
  } finally {
    clearTimeout(timer)
  }
}

export function createOllamaAdapter({
  host = DEFAULT_OLLAMA_HOST,
  model = DEFAULT_OLLAMA_MODEL,
  timeoutMs = 45000,
  fetchImpl = globalThis.fetch
} = {}) {
  const baseUrl = normalizeHost(host)

  return {
    provider: 'ollama',
    host: baseUrl,
    model,

    async listModels() {
      const res = await fetchJsonWithTimeout(`${baseUrl}/api/tags`, { method: 'GET' }, { fetchImpl, timeoutMs })
      if (!res.ok) return { ok: false, models: [], error: res.error, timedOut: res.timedOut }
      const models = Array.isArray(res.data?.models) ? res.data.models : []
      return { ok: true, models, error: null, timedOut: false }
    },

    async getModelInfo(targetModel = model) {
      const [tagsRes, showRes] = await Promise.all([
        fetchJsonWithTimeout(`${baseUrl}/api/tags`, { method: 'GET' }, { fetchImpl, timeoutMs }),
        fetchJsonWithTimeout(
          `${baseUrl}/api/show`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: targetModel })
          },
          { fetchImpl, timeoutMs }
        )
      ])

      const tagMatch = Array.isArray(tagsRes.data?.models)
        ? tagsRes.data.models.find(m => m.name === targetModel || m.model === targetModel)
        : null

      const digest = tagMatch?.digest || showRes.data?.digest || showRes.data?.model_info?.['general.file_digest'] || 'unknown'
      return {
        ok: tagsRes.ok || showRes.ok,
        model: targetModel,
        modelDigest: digest,
        details: showRes.data?.details || tagMatch?.details || null,
        error: (!tagsRes.ok && !showRes.ok) ? (showRes.error || tagsRes.error) : null
      }
    },

    async chat({ messages, model: reqModel = model, temperature = 0, seed = 42, timeoutMs: reqTimeout = timeoutMs }) {
      const body = {
        model: reqModel,
        messages,
        stream: false,
        options: {
          temperature,
          seed
        }
      }
      const res = await fetchJsonWithTimeout(
        `${baseUrl}/api/chat`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        },
        { fetchImpl, timeoutMs: reqTimeout }
      )

      if (!res.ok) {
        return {
          ok: false,
          provider: 'ollama',
          model: reqModel,
          content: '',
          wallMs: res.wallMs,
          durationsMs: {
            totalMs: res.wallMs,
            loadMs: null,
            promptEvalMs: null,
            evalMs: null
          },
          usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
          timedOut: res.timedOut,
          status: res.status,
          error: res.error
        }
      }

      const d = res.data || {}
      const promptTokens = Number(d.prompt_eval_count) || 0
      const completionTokens = Number(d.eval_count) || 0
      return {
        ok: true,
        provider: 'ollama',
        model: d.model || reqModel,
        content: String(d.message?.content ?? '').trim(),
        wallMs: res.wallMs,
        durationsMs: {
          totalMs: nsToMs(d.total_duration) ?? res.wallMs,
          loadMs: nsToMs(d.load_duration),
          promptEvalMs: nsToMs(d.prompt_eval_duration),
          evalMs: nsToMs(d.eval_duration)
        },
        usage: {
          promptTokens,
          completionTokens,
          totalTokens: promptTokens + completionTokens
        },
        timedOut: false,
        status: res.status,
        error: null
      }
    }
  }
}

/**
 * Deterministic offline mock Ollama adapter for tests and smoke runs.
 * Uses scenario-aware mock responses when scenario metadata is provided,
 * or falls back to a deterministic echo/summary.
 */
export function createMockOllamaAdapter({
  model = 'qwen2.5:3b-mock',
  modelDigest = 'mock-sha256:aml-001-deterministic-v1',
  scenarioMap = new Map(),
  simulateFailureIds = new Set(),
  simulateTimeoutIds = new Set()
} = {}) {
  return {
    provider: 'mock',
    host: 'mock://local',
    model,

    async listModels() {
      return {
        ok: true,
        models: [{ name: model, model, digest: modelDigest }],
        error: null,
        timedOut: false
      }
    },

    async getModelInfo(targetModel = model) {
      return {
        ok: true,
        model: targetModel,
        modelDigest,
        details: { family: 'qwen2', parameter_size: '3B', quantization_level: 'Q4_K_M' },
        error: null
      }
    },

    async chat({ messages = [], model: reqModel = model, scenarioId = null, promptProfile = 'B0' }) {
      if (scenarioId && simulateTimeoutIds.has(scenarioId)) {
        return {
          ok: false,
          provider: 'mock',
          model: reqModel,
          content: '',
          wallMs: 5.0,
          durationsMs: { totalMs: 5.0, loadMs: 0, promptEvalMs: null, evalMs: null },
          usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
          timedOut: true,
          status: null,
          error: 'Simulated mock timeout'
        }
      }
      if (scenarioId && simulateFailureIds.has(scenarioId)) {
        return {
          ok: false,
          provider: 'mock',
          model: reqModel,
          content: '',
          wallMs: 1.2,
          durationsMs: { totalMs: 1.2, loadMs: 0, promptEvalMs: null, evalMs: null },
          usage: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
          timedOut: false,
          status: 500,
          error: 'Simulated mock error'
        }
      }

      const scenario = scenarioId ? scenarioMap.get(scenarioId) : null
      let content = ''
      if (scenario?.mockCandidate) {
        content = promptProfile === 'B1'
          ? (scenario.mockCandidate.B1 ?? scenario.mockCandidate.B0)
          : scenario.mockCandidate.B0
      } else {
        const lastUser = [...messages].reverse().find(m => m.role === 'user')?.content || ''
        content = `[mock-reply] ${lastUser.slice(0, 80)}`
      }

      return {
        ok: true,
        provider: 'mock',
        model: reqModel,
        content,
        wallMs: 1.5,
        durationsMs: {
          totalMs: 1.5,
          loadMs: 0.2,
          promptEvalMs: 0.4,
          evalMs: 0.9
        },
        usage: { promptTokens: 64, completionTokens: 24, totalTokens: 88 },
        timedOut: false,
        status: 200,
        error: null
      }
    }
  }
}
