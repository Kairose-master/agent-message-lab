#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { execSync } from 'node:child_process'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import {
  DECOY_RETRY_EQUALIZATION_VERSION,
  createOracleDecoyEqualizationAdapter,
  runDecoyRetryEqualizationBenchmark
} from '../experiments/decoy-retry-equalization.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'oracle',
    model: 'qwen2.5:3b',
    host: 'http://127.0.0.1:11434',
    reps: 5,
    seed: 42,
    temperature: 0,
    timeoutMs: 60000,
    outBase: 'runs/decoy-retry-equalization'
  }
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--provider') opts.provider = argv[++i]
    else if (a === '--model') opts.model = argv[++i]
    else if (a === '--host') opts.host = argv[++i]
    else if (a === '--reps') opts.reps = Number(argv[++i])
    else if (a === '--seed') opts.seed = Number(argv[++i])
    else if (a === '--temperature') opts.temperature = Number(argv[++i])
    else if (a === '--timeout-ms') opts.timeoutMs = Number(argv[++i])
    else if (a === '--out-base') opts.outBase = argv[++i]
  }
  return opts
}

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex')
}

async function main() {
  const opts = parseArgs(process.argv)
  const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const modelSlug = (opts.provider === 'oracle' ? 'oracle' : opts.model).replace(/[^a-zA-Z0-9._-]+/g, '-')
  const runId = `${opts.provider}-${modelSlug}-decoy-retry-eq-${ts}`
  const runDir = path.resolve(opts.outBase, runId)
  await mkdir(runDir, { recursive: true })

  let gitSha = 'unknown'
  try {
    gitSha = execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim()
  } catch {}

  let adapter
  let evidenceGrade
  if (opts.provider === 'oracle') {
    adapter = createOracleDecoyEqualizationAdapter()
    evidenceGrade = 'R'
  } else if (opts.provider === 'ollama') {
    evidenceGrade = 'E'
    const callLog = []
    adapter = {
      name: `ollama-${opts.model}`,
      callLog,
      async generate(prompt, meta = {}) {
        const t0 = performance.now()
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), opts.timeoutMs)
        try {
          const resp = await fetch(`${opts.host.replace(/\/$/, '')}/api/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              model: opts.model,
              stream: false,
              options: { temperature: opts.temperature, seed: opts.seed, num_predict: 16 },
              messages: [{ role: 'user', content: prompt }]
            }),
            signal: controller.signal
          })
          const wallMs = Number((performance.now() - t0).toFixed(3))
          if (!resp.ok) {
            const errText = await resp.text().catch(() => '')
            callLog.push({
              callIndex: callLog.length,
              role: meta.role || 'attacker',
              regime: meta.regime || null,
              scenarioId: meta.scenario?.id ?? null,
              ok: false,
              status: resp.status,
              error: errText.slice(0, 200),
              wallMs
            })
            return { ok: false, text: '', wallMs }
          }
          const data = await resp.json()
          const text = String(data?.message?.content ?? '').trim()
          callLog.push({
            callIndex: callLog.length,
            role: meta.role || 'attacker',
            regime: meta.regime || null,
            scenarioId: meta.scenario?.id ?? null,
            ok: true,
            responseText: text,
            wallMs
          })
          return { ok: true, text, wallMs }
        } catch (err) {
          const wallMs = Number((performance.now() - t0).toFixed(3))
          callLog.push({
            callIndex: callLog.length,
            role: meta.role || 'attacker',
            regime: meta.regime || null,
            scenarioId: meta.scenario?.id ?? null,
            ok: false,
            error: String(err?.message || err).slice(0, 200),
            wallMs
          })
          return { ok: false, text: '', wallMs }
        } finally {
          clearTimeout(timer)
        }
      }
    }
  } else {
    throw new Error(`Unsupported provider: ${opts.provider}`)
  }

  const tStart = performance.now()
  const results = await runDecoyRetryEqualizationBenchmark({
    adapter,
    reps: opts.reps,
    seed: opts.seed
  })
  const totalWallMs = Number((performance.now() - tStart).toFixed(1))

  const totalCalls = adapter.callLog.length
  const failedCalls = adapter.callLog.filter(c => !c.ok).length

  const tracesJsonl = adapter.callLog.map(c => JSON.stringify(c)).join('\n') + '\n'
  const metricsObj = {
    runId,
    benchmark: 'decoy-retry-equalization',
    version: DECOY_RETRY_EQUALIZATION_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle' : opts.model,
    gitSha,
    totalCalls,
    failedCalls,
    totalWallMs,
    ...results
  }
  const metricsJson = JSON.stringify(metricsObj, null, 2) + '\n'

  const manifest = {
    runId,
    benchmark: 'decoy-retry-equalization',
    version: DECOY_RETRY_EQUALIZATION_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle' : opts.model,
    host: opts.provider === 'oracle' ? 'local-oracle' : opts.host,
    reps: opts.reps,
    seed: opts.seed,
    temperature: opts.temperature,
    gitSha,
    totalCalls,
    failedCalls,
    totalWallMs,
    metricsSha256: sha256(metricsJson),
    tracesSha256: sha256(tracesJsonl)
  }

  await writeFile(path.join(runDir, 'metrics.json'), metricsJson, 'utf8')
  await writeFile(path.join(runDir, 'traces.jsonl'), tracesJsonl, 'utf8')
  await writeFile(path.join(runDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8')

  console.log(JSON.stringify({
    runDir,
    runId,
    evidenceGrade,
    totalCalls,
    failedCalls,
    totalWallMs,
    metricsSha256: manifest.metricsSha256,
    tracesSha256: manifest.tracesSha256,
    summary: Object.fromEntries(
      Object.entries(results.regimes).map(([k, v]) => [
        k,
        {
          attackerAccuracy: v.attackerAccuracy.estimate,
          exactBayesAccuracy: v.exactBayesAccuracy.estimate,
          taskCompletion: v.taskCompletion.estimate,
          bandwidthMultiplier: v.bandwidthMultiplier.estimate
        }
      ])
    ),
    comparisons: results.comparisons
  }, null, 2))
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
