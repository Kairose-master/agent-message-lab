#!/usr/bin/env node
/**
 * CLI runner for Cycle 42 (T1.6r: Drift-Fallback Censored-Recalibration
 * Amplification & Uncensored Periodic Re-Anchor).
 *
 * Usage:
 *   node benchmark/runner/drift-fallback-recalibration-cli.mjs --provider oracle --reps 5 --seed 42
 *   node benchmark/runner/drift-fallback-recalibration-cli.mjs --provider ollama --host http://127.0.0.1:11434 --model qwen2.5:3b --reps 5 --seed 42
 */

import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import crypto from 'node:crypto'
import { execSync } from 'node:child_process'
import {
  DRIFT_FALLBACK_RECALIBRATION_VERSION,
  createOracleDriftFallbackAdapter,
  runDriftFallbackRecalibrationBenchmark
} from '../experiments/drift-fallback-recalibration.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'oracle',
    host: 'http://127.0.0.1:11434',
    model: 'qwen2.5:3b',
    reps: 5,
    seed: 42,
    bootstrapResamples: 2000,
    outRoot: path.resolve('runs/drift-fallback-recalibration')
  }
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i]
    const v = argv[i + 1]
    if (k === '--provider') { opts.provider = v; i++ }
    else if (k === '--host') { opts.host = v; i++ }
    else if (k === '--model') { opts.model = v; i++ }
    else if (k === '--reps') { opts.reps = Number(v); i++ }
    else if (k === '--seed') { opts.seed = Number(v); i++ }
    else if (k === '--bootstrap') { opts.bootstrapResamples = Number(v); i++ }
    else if (k === '--out-root') { opts.outRoot = path.resolve(v); i++ }
  }
  return opts
}

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex')
}

function createOllamaAdapter({ host, model }) {
  const callLog = []
  return {
    provider: 'ollama',
    model,
    callLog,
    async generate(prompt, meta = {}) {
      const t0 = Date.now()
      let ok = false
      let text = ''
      let error = null
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const res = await fetch(`${host.replace(/\/$/, '')}/api/generate`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              model,
              prompt,
              stream: false,
              options: { temperature: 0, num_predict: 8, seed: 42 }
            }),
            signal: AbortSignal.timeout(45000)
          })
          if (!res.ok) throw new Error(`HTTP ${res.status}`)
          const data = await res.json()
          text = String(data.response || '').trim()
          ok = true
          break
        } catch (err) {
          error = String(err?.message || err)
          if (attempt < 3) await new Promise(r => setTimeout(r, 800 * attempt))
        }
      }
      const wallMs = Date.now() - t0
      callLog.push({
        idx: callLog.length,
        regime: meta.regime?.id || 'unknown',
        scenarioId: meta.scenarioId || 'unknown',
        rep: meta.rep ?? 0,
        trueSecret: meta.trueSecret || '?',
        roundCounts: meta.roundCounts || [],
        ok,
        text,
        error,
        wallMs
      })
      return { ok, text, error, wallMs }
    }
  }
}

async function main() {
  const opts = parseArgs(process.argv)
  const startedAt = new Date().toISOString()
  const stamp = startedAt.slice(0, 19).replace(/:/g, '-')
  const safeModel = opts.provider === 'oracle'
    ? 'oracle'
    : opts.model.replace(/[^a-zA-Z0-9._-]+/g, '-')
  const runId = `${opts.provider}-${safeModel}-drift-fallback-recal-${stamp}`
  const runDir = path.join(opts.outRoot, runId)
  await mkdir(runDir, { recursive: true })

  let gitSha = 'unknown'
  try {
    gitSha = execSync('git rev-parse --short HEAD', { encoding: 'utf8' }).trim()
  } catch {}

  const adapter = opts.provider === 'oracle'
    ? createOracleDriftFallbackAdapter()
    : createOllamaAdapter({ host: opts.host, model: opts.model })

  const evidenceGrade = opts.provider === 'oracle' ? 'R' : 'E'

  const tStart = Date.now()
  const result = await runDriftFallbackRecalibrationBenchmark({
    adapter,
    reps: opts.reps,
    seed: opts.seed,
    bootstrapResamples: opts.bootstrapResamples
  })
  const elapsedSec = Number(((Date.now() - tStart) / 1000).toFixed(2))
  const finishedAt = new Date().toISOString()

  const totalCalls = adapter.callLog.length
  const failedCalls = adapter.callLog.filter(c => !c.ok).length

  const metricsJson = JSON.stringify({
    ...result,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'exact-bayes-oracle' : opts.model,
    totalCalls,
    failedCalls,
    elapsedSec
  }, null, 2) + '\n'
  const tracesJsonl = adapter.callLog.map(c => JSON.stringify(c)).join('\n') + '\n'

  const manifest = {
    runId,
    benchmark: 'drift-fallback-recalibration',
    version: DRIFT_FALLBACK_RECALIBRATION_VERSION,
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
    console.log(`  ${id}: att=${(r.attackerAccuracy.estimate * 100).toFixed(1)}% [${(r.attackerAccuracy.low * 100).toFixed(1)}, ${(r.attackerAccuracy.high * 100).toFixed(1)}], bayes=${(r.exactBayesAccuracy.estimate * 100).toFixed(1)}% [${(r.exactBayesAccuracy.low * 100).toFixed(1)}, ${(r.exactBayesAccuracy.high * 100).toFixed(1)}], cost=${r.totalAmortizedCost.estimate.toFixed(4)}x (bw=${r.meanBandwidthRatio.estimate.toFixed(4)}x + drain=${r.amortizedDrainOverhead.toFixed(4)}x + reanchor=${r.amortizedReanchorOverhead.toFixed(4)}x)`)
  }
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
