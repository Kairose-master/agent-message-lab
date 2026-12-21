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
    timeoutMs: 60000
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
    adapter = {
      name: `ollama:${opts.model}`,
      async generate(prompt) {
        return raw.generate(prompt, { temperature: opts.temperature, num_predict: 16 })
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
    bootstrapResamples: opts.bootstrapResamples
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

  return { runId, manifestPath, metricsPath, manifest, metrics }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const opts = parseArgs(process.argv.slice(2))
  runAutoGenCli(opts).then(({ runId, metricsPath, metrics }) => {
    console.log(`[autogen-speaker] runId=${runId} -> ${metricsPath}`)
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
