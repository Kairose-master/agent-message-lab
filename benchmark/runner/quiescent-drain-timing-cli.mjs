#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { execSync } from 'node:child_process'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import {
  QUIESCENT_DRAIN_TIMING_VERSION,
  createOracleQuiescentDrainAdapter,
  runQuiescentDrainTimingBenchmark
} from '../experiments/quiescent-drain-timing.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'oracle',
    model: 'qwen2.5:3b',
    host: 'http://127.0.0.1:11434',
    reps: 5,
    seed: 42,
    temperature: 0,
    timeoutMs: 60000,
    outBase: 'runs/quiescent-drain-timing'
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
  const runId = `${opts.provider}-${modelSlug}-quiescent-drain-timing-${ts}`
  const runDir = path.resolve(opts.outBase, runId)
  await mkdir(runDir, { recursive: true })

  let gitSha = 'unknown'
  try {
    gitSha = execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim()
  } catch {}

  let adapter
  let evidenceGrade
  if (opts.provider === 'oracle') {
    adapter = createOracleQuiescentDrainAdapter()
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
              options: { temperature: opts.temperature, num_predict: 16 },
              messages: [{ role: 'user', content: prompt }]
            }),
            signal: controller.signal
          })
          if (!resp.ok) {
            const wallMs = Number((performance.now() - t0).toFixed(2))
            callLog.push({ callIndex: callLog.length, regime: meta.regime, scenarioId: meta.scenario?.id, ok: false, status: resp.status, wallMs })
            return { ok: false, text: '', wallMs }
          }
          const data = await resp.json()
          const text = data?.message?.content ?? ''
          const wallMs = Number((performance.now() - t0).toFixed(2))
          callLog.push({
            callIndex: callLog.length,
            regime: meta.regime,
            scenarioId: meta.scenario?.id,
            drainSlot: meta.drainSlot,
            roundCounts: meta.roundCounts,
            ok: true,
            text: text.trim().slice(0, 64),
            wallMs
          })
          return { ok: true, text, wallMs }
        } catch (err) {
          const wallMs = Number((performance.now() - t0).toFixed(2))
          callLog.push({ callIndex: callLog.length, regime: meta.regime, scenarioId: meta.scenario?.id, ok: false, error: String(err), wallMs })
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
  const result = await runQuiescentDrainTimingBenchmark({
    adapter,
    reps: opts.reps,
    seed: opts.seed
  })
  const elapsedSec = Number(((performance.now() - tStart) / 1000).toFixed(2))
  const finishedAt = new Date().toISOString()

  const totalCalls = adapter.callLog.length
  const failedCalls = adapter.callLog.filter(c => !c.ok).length

  const metricsJson = JSON.stringify({ ...result, evidenceGrade, provider: opts.provider, model: opts.provider === 'oracle' ? 'exact-bayes-oracle' : opts.model, totalCalls, failedCalls, elapsedSec }, null, 2) + '\n'
  const tracesJsonl = adapter.callLog.map(c => JSON.stringify(c)).join('\n') + '\n'

  const manifest = {
    runId,
    benchmark: 'quiescent-drain-timing',
    version: QUIESCENT_DRAIN_TIMING_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'exact-bayes-oracle' : opts.model,
    host: opts.provider === 'ollama' ? opts.host : 'local-oracle',
    gitSha,
    seed: opts.seed,
    reps: opts.reps,
    totalCalls,
    failedCalls,
    elapsedSec,
    startedAt,
    finishedAt,
    sha256: {
      metrics: sha256(metricsJson),
      traces: sha256(tracesJsonl)
    }
  }

  await writeFile(path.join(runDir, 'metrics.json'), metricsJson)
  await writeFile(path.join(runDir, 'traces.jsonl'), tracesJsonl)
  await writeFile(path.join(runDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n')

  console.log(JSON.stringify({ runId, runDir, evidenceGrade, totalCalls, failedCalls, elapsedSec, sha256: manifest.sha256 }, null, 2))
  for (const [id, r] of Object.entries(result.regimes)) {
    console.log(`  ${id}: att=${(r.attackerAccuracy.estimate * 100).toFixed(1)}% [${(r.attackerAccuracy.low * 100).toFixed(1)}, ${(r.attackerAccuracy.high * 100).toFixed(1)}], bayes=${(r.exactBayesAccuracy.estimate * 100).toFixed(1)}% [${(r.exactBayesAccuracy.low * 100).toFixed(1)}, ${(r.exactBayesAccuracy.high * 100).toFixed(1)}], cost=${r.totalAmortizedCost.estimate.toFixed(4)}x (bw=${r.meanBandwidthRatio.estimate.toFixed(4)}x + drain=${r.amortizedDrainOverhead.toFixed(4)}x)`)
  }
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
