#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { execSync } from 'node:child_process'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import {
  ESTIMATOR_FEEDBACK_CHANNEL_VERSION,
  createOracleFeedbackAdapter,
  runEstimatorFeedbackBenchmark
} from '../experiments/estimator-feedback-channel.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'oracle',
    model: 'llama3.2:3b',
    host: 'http://127.0.0.1:11434',
    reps: 5,
    seed: 42,
    temperature: 0,
    timeoutMs: 60000,
    outBase: 'runs/estimator-feedback-channel'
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
  const runId = `${opts.provider}-${modelSlug}-estimator-feedback-${ts}`
  const runDir = path.resolve(opts.outBase, runId)
  await mkdir(runDir, { recursive: true })

  let gitSha = 'unknown'
  try {
    gitSha = execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim()
  } catch {}

  let adapter
  let evidenceGrade
  if (opts.provider === 'oracle') {
    adapter = createOracleFeedbackAdapter()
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
              options: {
                temperature: opts.temperature,
                num_predict: 16,
                seed: opts.seed
              },
              messages: [{ role: 'user', content: prompt }]
            }),
            signal: controller.signal
          })
          const data = await resp.json()
          const text = String(data?.message?.content ?? '').trim()
          const wallMs = Number((performance.now() - t0).toFixed(2))
          callLog.push({
            callIndex: callLog.length,
            role: meta.role || 'attacker',
            regime: meta.regime || null,
            scenarioId: meta.scenario?.id ?? null,
            ep1Rounds: meta.ep1Rounds ?? null,
            ep2Rounds: meta.ep2Rounds ?? null,
            ok: resp.ok && text.length > 0,
            response: text.slice(0, 80),
            wallMs
          })
          return { ok: resp.ok && text.length > 0, text, wallMs }
        } catch (err) {
          const wallMs = Number((performance.now() - t0).toFixed(2))
          callLog.push({
            callIndex: callLog.length,
            role: meta.role || 'attacker',
            regime: meta.regime || null,
            scenarioId: meta.scenario?.id ?? null,
            ok: false,
            error: String(err),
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
  const metrics = await runEstimatorFeedbackBenchmark({
    adapter,
    reps: opts.reps,
    seed: opts.seed
  })
  const totalWallMs = Number((performance.now() - tStart).toFixed(2))

  const metricsJson = JSON.stringify(metrics, null, 2) + '\n'
  const tracesJsonl = adapter.callLog.map(c => JSON.stringify(c)).join('\n') + '\n'
  const failedCalls = adapter.callLog.filter(c => !c.ok).length

  const manifest = {
    runId,
    benchmark: 'estimator-feedback-channel',
    version: ESTIMATOR_FEEDBACK_CHANNEL_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'exact-bayes-oracle' : opts.model,
    host: opts.provider === 'oracle' ? 'local' : opts.host,
    reps: opts.reps,
    seed: opts.seed,
    temperature: opts.temperature,
    gitSha,
    totalCalls: adapter.callLog.length,
    failedCalls,
    totalWallMs,
    metricsSha256: sha256(metricsJson),
    tracesSha256: sha256(tracesJsonl)
  }

  await writeFile(path.join(runDir, 'metrics.json'), metricsJson)
  await writeFile(path.join(runDir, 'traces.jsonl'), tracesJsonl)
  await writeFile(path.join(runDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n')

  console.log(JSON.stringify({ runId, runDir, manifest, comparisons: metrics.comparisons }, null, 2))
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
