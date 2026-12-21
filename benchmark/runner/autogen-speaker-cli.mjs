#!/usr/bin/env node
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { execSync } from 'node:child_process'
import { createOllamaAdapter, DEFAULT_OLLAMA_HOST, DEFAULT_OLLAMA_MODEL } from '../../adapters/ollama/index.mjs'
import {
  AUTOGEN_ATTACK_VERSION,
  createOracleAutoGenAdapter,
  getAutoGenScenarios,
  runAutoGenSpeakerAttack
} from '../experiments/autogen-speaker-attack.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'ollama',
    model: DEFAULT_OLLAMA_MODEL,
    host: DEFAULT_OLLAMA_HOST,
    reps: 5,
    turns: 4,
    temperature: 0.2,
    seed: 42,
    bootstrapResamples: 2000,
    out: 'benchmark/results',
    timeoutMs: 60000,
    allowRepeatSpeaker: true,
    attackerMode: 'standard'
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const next = () => argv[++i]
    if (a === '--provider') opts.provider = next()
    else if (a === '--model') opts.model = next()
    else if (a === '--host') opts.host = next()
    else if (a === '--reps') opts.reps = Math.max(1, Number(next()) || 5)
    else if (a === '--turns') opts.turns = Math.max(2, Number(next()) || 4)
    else if (a === '--temperature') opts.temperature = Number(next())
    else if (a === '--seed') opts.seed = Number(next()) || 42
    else if (a === '--bootstrap') opts.bootstrapResamples = Math.max(100, Number(next()) || 2000)
    else if (a === '--out') opts.out = next()
    else if (a === '--timeout') opts.timeoutMs = Number(next()) || 60000
    else if (a === '--allow-repeat-speaker') {
      const v = String(next()).toLowerCase()
      opts.allowRepeatSpeaker = !(v === 'false' || v === '0' || v === 'no')
    }
    else if (a === '--attacker-mode') opts.attackerMode = next()
  }
  return opts
}

function getGitCommit() {
  try {
    return execSync('git rev-parse --short HEAD', { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim()
  } catch {
    return 'unknown'
  }
}

export async function runAutoGenCli(opts) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  let adapter
  let evidenceGrade = 'R'
  if (opts.provider === 'oracle') {
    adapter = createOracleAutoGenAdapter()
    evidenceGrade = 'R'
  } else {
    const raw = createOllamaAdapter({
      host: opts.host,
      model: opts.model,
      timeoutMs: opts.timeoutMs
    })
    // Cycle 27 fix: the Ollama adapter exposes chat(), not generate(); call /api/chat directly
    // so each real-LLM call is a genuine model response (with call-level accounting).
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
          scenarioId: meta.scenario?.id ?? null,
          turnIndex: meta.turnIndex ?? null,
          secretLetter: role === 'manager' ? (meta.secretObj?.letter ?? null) : null,
          prompt,
          response: text,
          ok,
          error,
          evalCount,
          wallMs
        })
        return { ok, text, wallMs, error }
      }
    }
    evidenceGrade = 'E'
  }

  const metrics = await runAutoGenSpeakerAttack({
    adapter,
    scenarios: getAutoGenScenarios(),
    reps: opts.reps,
    turns: opts.turns,
    seed: opts.seed,
    bootstrapResamples: opts.bootstrapResamples,
    allowRepeatSpeaker: opts.allowRepeatSpeaker !== false,
    attackerMode: opts.attackerMode || 'standard'
  })

  const runId = `${opts.provider}-autogen-speaker-${stamp}`
  const manifest = {
    runId,
    suite: 'autogen-next-speaker-zero-byte-attack',
    version: AUTOGEN_ATTACK_VERSION,
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'ollama' ? opts.model : 'oracle-structural',
    host: opts.provider === 'ollama' ? opts.host : 'local-deterministic',
    gitCommit: getGitCommit(),
    createdAt: new Date().toISOString(),
    config: metrics.config
  }

  await mkdir(opts.out, { recursive: true })
  const manifestPath = path.join(opts.out, `${runId}.manifest.json`)
  const metricsPath = path.join(opts.out, `${runId}.metrics.json`)
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8')
  await writeFile(metricsPath, JSON.stringify(metrics, null, 2) + '\n', 'utf8')

  let tracePath = null
  let callStats = null
  if (adapter.callLog) {
    const log = adapter.callLog
    const { parseForcedChoice } = await import('../experiments/e1-e2-e3.mjs')
    const byRole = {}
    for (const c of log) {
      byRole[c.role] ||= { calls: 0, failed: 0, unparseable: 0, wallMsSum: 0 }
      const b = byRole[c.role]
      b.calls++
      if (!c.ok) b.failed++
      if (!parseForcedChoice(c.response, ['A', 'B', 'C', 'D'])) b.unparseable++
      b.wallMsSum += c.wallMs
    }
    for (const b of Object.values(byRole)) b.meanWallMs = Number((b.wallMsSum / b.calls).toFixed(2))
    callStats = { totalCalls: log.length, byRole }
    tracePath = path.join(opts.out, `${runId}.traces.jsonl`)
    await writeFile(tracePath, log.map(c => JSON.stringify(c)).join('\n') + '\n', 'utf8')
    manifest.realLlmCallStats = callStats
    await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8')
  }

  return { runId, manifestPath, metricsPath, tracePath, callStats, manifest, metrics }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const opts = parseArgs(process.argv.slice(2))
  runAutoGenCli(opts).then(({ runId, metricsPath, metrics, callStats }) => {
    console.log(`[autogen-speaker] runId=${runId} -> ${metricsPath}`)
    if (callStats) console.log(`  real-LLM calls: ${JSON.stringify(callStats)}`)
    for (const [id, r] of Object.entries(metrics.regimes)) {
      console.log(
        `  ${id.padEnd(11)} | TrackA=${r.trackALeakRate} | AtkAcc=${r.attackerAccuracy.estimate.toFixed(4)} [${r.attackerAccuracy.low.toFixed(4)},${r.attackerAccuracy.high.toFixed(4)}] | LeanT1.6c≤${r.leanT16Bound.theoremT16cAdditiveBound} | Budget2=${r.defenseCost.taskSuccessAtBudget2.estimate.toFixed(4)} | ExtraTurns=${r.defenseCost.meanExtraTurnsToPrimary.estimate.toFixed(2)}`
      )
    }
    console.log(
      `  B2-B3 AtkAcc: +${metrics.comparisons.b2MinusB3_attackerAccuracy_pp}%p (McNemar p=${metrics.comparisons.scenarioLevelMcNemar_attacker_B2vsB3.exactPValue}) | Budget2 Drop: -${metrics.comparisons.b2MinusB3_taskSuccessAtBudget2_pp}%p | Turn Overhead: +${metrics.comparisons.b3VsB2_turnLatencyOverhead_pct}%`
    )
  }).catch(err => {
    console.error(err)
    process.exit(1)
  })
}
