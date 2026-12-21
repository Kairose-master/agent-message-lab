#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { execSync } from 'node:child_process'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import {
  FULL_COHORT_RETRY_VERSION,
  createOracleFullCohortRetryAdapter,
  runFullCohortRetryBenchmark
} from '../experiments/full-cohort-retry.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'oracle',
    model: 'gemma2:2b',
    host: 'http://127.0.0.1:11434',
    reps: 5,
    seed: 42,
    temperature: 0,
    timeoutMs: 60000,
    outBase: 'runs/full-cohort-retry'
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
  const runId = `${opts.provider}-${modelSlug}-full-cohort-retry-${ts}`
  const runDir = path.resolve(opts.outBase, runId)
  await mkdir(runDir, { recursive: true })

  let gitSha = 'unknown'
  try {
    gitSha = execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim()
  } catch {}

  let adapter
  let evidenceGrade
  if (opts.provider === 'oracle') {
    adapter = createOracleFullCohortRetryAdapter()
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
  const metrics = await runFullCohortRetryBenchmark({
    adapter,
    reps: opts.reps,
    seed: opts.seed,
    bootstrapResamples: 2000
  })
  const finishedAt = new Date().toISOString()

  const callLog = adapter.callLog || []
  const failedCalls = callLog.filter(c => !c.ok).length
  const tracesJsonl = callLog.map(c => JSON.stringify(c)).join('\n') + '\n'
  const metricsJson = JSON.stringify(metrics, null, 2) + '\n'

  const manifest = {
    runId,
    benchmark: 'full-cohort-retry',
    version: FULL_COHORT_RETRY_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle-structural' : opts.model,
    temperature: opts.temperature,
    seed: opts.seed,
    reps: opts.reps,
    gitSha,
    startedAt,
    finishedAt,
    totalCalls: callLog.length,
    failedCalls,
    metricsSha256: sha256(metricsJson),
    tracesSha256: sha256(tracesJsonl)
  }

  await writeFile(path.join(runDir, 'metrics.json'), metricsJson, 'utf8')
  await writeFile(path.join(runDir, 'traces.jsonl'), tracesJsonl, 'utf8')
  await writeFile(path.join(runDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8')

  console.log(JSON.stringify({
    runDir,
    manifest,
    summary: {
      symAttacker: metrics.regimes['CondRetry-FullCohort-Sym'].attackerAccuracy,
      symBayes: metrics.regimes['CondRetry-FullCohort-Sym'].exactBayesAccuracy,
      symBandwidth: metrics.regimes['CondRetry-FullCohort-Sym'].bandwidthMultiplier,
      asymAttacker: metrics.regimes['CondRetry-FullCohort-Asym'].attackerAccuracy,
      asymBayes: metrics.regimes['CondRetry-FullCohort-Asym'].exactBayesAccuracy,
      asymBandwidth: metrics.regimes['CondRetry-FullCohort-Asym'].bandwidthMultiplier,
      targAttacker: metrics.regimes['CondRetry-Targeted-Asym'].attackerAccuracy,
      targBayes: metrics.regimes['CondRetry-Targeted-Asym'].exactBayesAccuracy,
      targBandwidth: metrics.regimes['CondRetry-Targeted-Asym'].bandwidthMultiplier,
      ob2Attacker: metrics.regimes['ObliviousRetry2-Asym'].attackerAccuracy,
      ob2Bayes: metrics.regimes['ObliviousRetry2-Asym'].exactBayesAccuracy,
      ob2Bandwidth: metrics.regimes['ObliviousRetry2-Asym'].bandwidthMultiplier,
      comparisons: metrics.comparisons
    }
  }, null, 2))
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
