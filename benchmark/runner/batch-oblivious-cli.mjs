#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { execSync } from 'node:child_process'
import { DEFAULT_OLLAMA_HOST, DEFAULT_OLLAMA_MODEL } from '../../adapters/ollama/index.mjs'
import {
  BATCH_OBLIVIOUS_VERSION,
  createOracleBatchObliviousAdapter,
  runBatchObliviousBenchmark
} from '../experiments/batch-oblivious.mjs'
import { getAutoGenScenarios } from '../experiments/autogen-speaker-attack.mjs'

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
    attackerMode: 'scaffolded',
    outDir: path.resolve('runs/batch-oblivious')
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
    else if (a === '--attacker-mode') opts.attackerMode = argv[++i]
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
  const runId = `${opts.provider}-${modelSlug}-batch-oblivious-${stamp}`
  const runDir = path.join(opts.outDir, runId)
  await mkdir(runDir, { recursive: true })

  let adapter
  let evidenceGrade = 'R'
  if (opts.provider === 'oracle') {
    const base = createOracleBatchObliviousAdapter()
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
    evidenceGrade = 'R'
  } else {
    const baseUrl = String(opts.host).replace(/\/+$/, '')
    adapter = {
      name: `ollama:${opts.model}`,
      callLog: [],
      async generate(prompt, meta = {}) {
        const t0 = performance.now()
        const role = meta.role || 'unknown'
        let ok = false, text = '', error = null, evalCount = null
        try {
          const res = await fetch(`${baseUrl}/api/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              model: opts.model,
              messages: [{ role: 'user', content: prompt }],
              stream: false,
              options: { temperature: opts.temperature, seed: opts.seed, num_predict: 16 }
            }),
            signal: AbortSignal.timeout(opts.timeoutMs)
          })
          const data = await res.json()
          ok = res.ok
          text = String(data?.message?.content ?? '').trim()
          evalCount = data?.eval_count ?? null
          if (!res.ok) error = data?.error || `HTTP ${res.status}`
        } catch (err) {
          error = String(err?.message || err)
        }
        const wallMs = Number((performance.now() - t0).toFixed(3))
        adapter.callLog.push({
          callIndex: adapter.callLog.length,
          role,
          regime: meta.regime || null,
          scenarioId: meta.scenario?.id ?? null,
          secretLetter: role === 'manager' ? (meta.secretObj?.letter ?? null) : null,
          ok,
          responseText: text,
          evalCount,
          wallMs,
          error
        })
        return { ok, text, wallMs, error }
      }
    }
    evidenceGrade = 'E'
  }

  const tStart = performance.now()
  const result = await runBatchObliviousBenchmark({
    adapter,
    scenarios: getAutoGenScenarios(),
    reps: opts.reps,
    logicalRounds: opts.logicalRounds,
    seed: opts.seed,
    attackerMode: opts.attackerMode
  })
  const totalWallSec = Number(((performance.now() - tStart) / 1000).toFixed(2))

  const failedCalls = adapter.callLog.filter(c => !c.ok).length
  const metricsPayload = {
    runId,
    evidenceGrade,
    version: BATCH_OBLIVIOUS_VERSION,
    totalWallSec,
    totalCalls: adapter.callLog.length,
    failedCalls,
    ...result
  }
  const metricsStr = JSON.stringify(metricsPayload, null, 2) + '\n'
  const tracesStr = adapter.callLog.map(c => JSON.stringify(c)).join('\n') + '\n'

  const metricsSha = sha256(metricsStr)
  const tracesSha = sha256(tracesStr)

  const manifestPayload = {
    runId,
    experiment: 'batch-oblivious-parallel-broadcast',
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle-batch-oblivious-structural' : opts.model,
    host: opts.provider === 'oracle' ? null : opts.host,
    reps: opts.reps,
    logicalRounds: opts.logicalRounds,
    seed: opts.seed,
    temperature: opts.provider === 'oracle' ? null : opts.temperature,
    attackerMode: opts.attackerMode,
    gitSha,
    totalWallSec,
    totalCalls: adapter.callLog.length,
    failedCalls,
    sha256: {
      'metrics.json': metricsSha,
      'traces.jsonl': tracesSha
    },
    createdAt: new Date().toISOString()
  }
  const manifestStr = JSON.stringify(manifestPayload, null, 2) + '\n'

  await writeFile(path.join(runDir, 'metrics.json'), metricsStr, 'utf8')
  await writeFile(path.join(runDir, 'traces.jsonl'), tracesStr, 'utf8')
  await writeFile(path.join(runDir, 'manifest.json'), manifestStr, 'utf8')

  console.log(JSON.stringify({
    runId,
    runDir,
    evidenceGrade,
    totalWallSec,
    totalCalls: adapter.callLog.length,
    failedCalls,
    metricsSha256: metricsSha,
    tracesSha256: tracesSha,
    summary: {
      b3Batch_attackerAcc: result.regimes['B3-Batch'].attackerAccuracy,
      b3Batch_exactBayes: result.regimes['B3-Batch'].exactBayesAccuracy,
      b3Batch_budget2: result.regimes['B3-Batch'].defenseCost.taskSuccessAtBudget2,
      b3Batch_bandwidth: result.regimes['B3-Batch'].defenseCost.bandwidthMultiplierVsSequential,
      b3Unpadded_attackerAcc: result.regimes['B3-Batch-Unpadded'].attackerAccuracy,
      b3Unpadded_exactBayes: result.regimes['B3-Batch-Unpadded'].exactBayesAccuracy,
      comparisons: result.comparisons
    }
  }, null, 2))
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
