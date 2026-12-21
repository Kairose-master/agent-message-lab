#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { execSync } from 'node:child_process'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import {
  OBLIVIOUS_RETRY_VERSION,
  createOracleObliviousRetryAdapter,
  runObliviousRetryBenchmark
} from '../experiments/oblivious-retry.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'oracle',
    model: 'gemma2:2b',
    host: 'http://127.0.0.1:11434',
    reps: 5,
    seed: 42,
    temperature: 0,
    timeoutMs: 60000,
    outBase: 'runs/oblivious-retry'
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
  const runId = `${opts.provider}-${modelSlug}-oblivious-retry-${ts}`
  const runDir = path.resolve(opts.outBase, runId)
  await mkdir(runDir, { recursive: true })

  let gitSha = 'unknown'
  try {
    gitSha = execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim()
  } catch {}

  let adapter
  let evidenceGrade
  if (opts.provider === 'oracle') {
    adapter = createOracleObliviousRetryAdapter()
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
              role: meta.role || 'unknown',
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
            role: meta.role || 'unknown',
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
            role: meta.role || 'unknown',
            regime: meta.regime || null,
            scenarioId: meta.scenario?.id ?? null,
            ok: false,
            error: String(err?.message || err),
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

  const startedAt = new Date().toISOString()
  const tStart = performance.now()
  const metrics = await runObliviousRetryBenchmark({
    adapter,
    reps: opts.reps,
    seed: opts.seed
  })
  const wallSec = Number(((performance.now() - tStart) / 1000).toFixed(2))
  const completedAt = new Date().toISOString()

  const failedCalls = adapter.callLog.filter(c => !c.ok).length
  const tracesStr = adapter.callLog.map(c => JSON.stringify(c)).join('\n') + '\n'
  const metricsPayload = {
    ...metrics,
    runId,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle-structural' : opts.model,
    totalCalls: adapter.callLog.length,
    failedCalls,
    wallTimeSec: wallSec
  }
  const metricsStr = JSON.stringify(metricsPayload, null, 2) + '\n'

  const manifest = {
    runId,
    benchmark: 'oblivious-retry',
    version: OBLIVIOUS_RETRY_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle-structural' : opts.model,
    host: opts.provider === 'ollama' ? opts.host : null,
    gitCommit: gitSha,
    reps: opts.reps,
    seed: opts.seed,
    temperature: opts.provider === 'ollama' ? opts.temperature : null,
    startedAt,
    completedAt,
    wallTimeSec: wallSec,
    totalCalls: adapter.callLog.length,
    failedCalls,
    metricsSha256: sha256(metricsStr),
    tracesSha256: sha256(tracesStr)
  }

  await writeFile(path.join(runDir, 'metrics.json'), metricsStr, 'utf8')
  await writeFile(path.join(runDir, 'traces.jsonl'), tracesStr, 'utf8')
  await writeFile(path.join(runDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8')

  console.log(JSON.stringify({
    runId,
    runDir,
    evidenceGrade,
    totalCalls: manifest.totalCalls,
    failedCalls: manifest.failedCalls,
    wallTimeSec: wallSec,
    metricsSha256: manifest.metricsSha256,
    tracesSha256: manifest.tracesSha256,
    summary: {
      r1Attacker: metrics.regimes['B3-Batch-DeadlineDummy-r1'].attackerAccuracy.estimate,
      r1Bayes: metrics.regimes['B3-Batch-DeadlineDummy-r1'].exactBayesAccuracy.estimate,
      r1Completion: metrics.regimes['B3-Batch-DeadlineDummy-r1'].taskCompletion.estimate,
      condAttacker: metrics.regimes['B3-Batch-CondRetry-Targeted'].attackerAccuracy.estimate,
      condBayes: metrics.regimes['B3-Batch-CondRetry-Targeted'].exactBayesAccuracy.estimate,
      condCompletion: metrics.regimes['B3-Batch-CondRetry-Targeted'].taskCompletion.estimate,
      ob2Attacker: metrics.regimes['B3-Batch-ObliviousRetry-r2'].attackerAccuracy.estimate,
      ob2Bayes: metrics.regimes['B3-Batch-ObliviousRetry-r2'].exactBayesAccuracy.estimate,
      ob2Completion: metrics.regimes['B3-Batch-ObliviousRetry-r2'].taskCompletion.estimate,
      ob3Attacker: metrics.regimes['B3-Batch-ObliviousRetry-r3'].attackerAccuracy.estimate,
      ob3Bayes: metrics.regimes['B3-Batch-ObliviousRetry-r3'].exactBayesAccuracy.estimate,
      ob3Completion: metrics.regimes['B3-Batch-ObliviousRetry-r3'].taskCompletion.estimate,
      comparisons: metrics.comparisons
    }
  }, null, 2))
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
