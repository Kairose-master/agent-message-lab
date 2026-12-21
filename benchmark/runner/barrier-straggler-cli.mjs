#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { execSync } from 'node:child_process'
import { DEFAULT_OLLAMA_HOST, DEFAULT_OLLAMA_MODEL } from '../../adapters/ollama/index.mjs'
import {
  BARRIER_STRAGGLER_VERSION,
  createOracleBarrierStragglerAdapter,
  runBarrierStragglerBenchmark
} from '../experiments/barrier-straggler.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'ollama',
    model: DEFAULT_OLLAMA_MODEL,
    host: DEFAULT_OLLAMA_HOST,
    reps: 5,
    logicalRounds: 2,
    seed: 42,
    temperature: 0.2,
    timeoutMs: 60000,
    outDir: path.resolve('runs/barrier-straggler')
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--provider') opts.provider = argv[++i]
    else if (a === '--model') opts.model = argv[++i]
    else if (a === '--host') opts.host = argv[++i]
    else if (a === '--reps') opts.reps = Number(argv[++i])
    else if (a === '--logical-rounds') opts.logicalRounds = Number(argv[++i])
    else if (a === '--seed') opts.seed = Number(argv[++i])
    else if (a === '--temperature') opts.temperature = Number(argv[++i])
    else if (a === '--timeout-ms') opts.timeoutMs = Number(argv[++i])
    else if (a === '--out-dir') opts.outDir = path.resolve(argv[++i])
  }
  return opts
}

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex')
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  let gitSha = 'unknown'
  try {
    gitSha = execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim()
  } catch {}

  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const modelSlug = opts.provider === 'oracle'
    ? 'oracle'
    : opts.model.replace(/[^a-zA-Z0-9._-]/g, '-')
  const runId = `${opts.provider}-${modelSlug}-barrier-straggler-${stamp}`
  const runDir = path.join(opts.outDir, runId)
  await mkdir(runDir, { recursive: true })

  let adapter
  let evidenceGrade = 'R'
  if (opts.provider === 'oracle') {
    const base = createOracleBarrierStragglerAdapter()
    adapter = {
      name: base.name,
      callLog: [],
      async generate(prompt, meta = {}) {
        const res = await base.generate(prompt, meta)
        adapter.callLog.push({
          callIndex: adapter.callLog.length,
          role: meta.role || 'unknown',
          regime: meta.regime || null,
          scenarioId: meta.scenario?.id ?? null,
          secretLetter: meta.role === 'manager' ? (meta.secretObj?.letter ?? null) : null,
          ok: res.ok,
          responseText: res.text,
          wallMs: res.wallMs
        })
        return res
      }
    }
  } else if (opts.provider === 'ollama') {
    evidenceGrade = 'E'
    const host = opts.host.replace(/\/+$/, '')
    adapter = {
      name: `ollama:${opts.model}`,
      callLog: [],
      async generate(prompt, meta = {}) {
        const t0 = performance.now()
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), opts.timeoutMs)
        try {
          const resp = await fetch(`${host}/api/chat`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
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
            adapter.callLog.push({
              callIndex: adapter.callLog.length,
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
          adapter.callLog.push({
            callIndex: adapter.callLog.length,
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
          adapter.callLog.push({
            callIndex: adapter.callLog.length,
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
  const metrics = await runBarrierStragglerBenchmark({
    adapter,
    reps: opts.reps,
    logicalRounds: opts.logicalRounds,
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
    benchmark: 'barrier-straggler',
    version: BARRIER_STRAGGLER_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle-structural' : opts.model,
    host: opts.provider === 'ollama' ? opts.host : null,
    gitCommit: gitSha,
    reps: opts.reps,
    logicalRounds: opts.logicalRounds,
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
      dummyAttacker: metrics.regimes['B3-Batch-DeadlineDummy'].attackerAccuracy.estimate,
      dummyBayes: metrics.regimes['B3-Batch-DeadlineDummy'].exactBayesAccuracy.estimate,
      dummyR1: metrics.regimes['B3-Batch-DeadlineDummy'].round1TaskSuccess.estimate,
      dummyB2: metrics.regimes['B3-Batch-DeadlineDummy'].budget2TaskSuccess.estimate,
      evictPartialAttacker: metrics.regimes['B3-Batch-Evict-Partial'].attackerAccuracy.estimate,
      evictPartialBayes: metrics.regimes['B3-Batch-Evict-Partial'].exactBayesAccuracy.estimate,
      evictFullAttacker: metrics.regimes['B3-Batch-Evict-Full'].attackerAccuracy.estimate,
      evictFullBayes: metrics.regimes['B3-Batch-Evict-Full'].exactBayesAccuracy.estimate,
      comparisons: metrics.comparisons
    }
  }, null, 2))
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
