#!/usr/bin/env node
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { execSync } from 'node:child_process'
import { createOllamaAdapter, DEFAULT_OLLAMA_HOST, DEFAULT_OLLAMA_MODEL } from '../../adapters/ollama/index.mjs'
import {
  E1_E2_E3_VERSION,
  createMockE1E2E3Adapter,
  getE1Scenarios,
  getE2Scenarios,
  getE3Scenarios,
  runE1,
  runE2,
  runE3
} from '../experiments/e1-e2-e3.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'ollama',
    model: DEFAULT_OLLAMA_MODEL,
    host: DEFAULT_OLLAMA_HOST,
    reps: 5,
    temperature: 0.2,
    seed: 42,
    bootstrapResamples: 2000,
    experiments: ['e1', 'e2', 'e3'],
    out: 'artifacts',
    timeoutMs: 60000
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const next = () => argv[++i]
    if (a === '--provider') opts.provider = next()
    else if (a === '--model') opts.model = next()
    else if (a === '--host') opts.host = next()
    else if (a === '--reps') opts.reps = Math.max(1, Number(next()) || 5)
    else if (a === '--temperature') opts.temperature = Number(next())
    else if (a === '--seed') opts.seed = Number(next()) || 42
    else if (a === '--bootstrap') opts.bootstrapResamples = Math.max(100, Number(next()) || 2000)
    else if (a === '--experiments') {
      opts.experiments = String(next() || 'e1,e2,e3')
        .split(',')
        .map(s => s.trim().toLowerCase())
        .filter(Boolean)
    } else if (a === '--out') opts.out = next()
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

export async function runE1E2E3Cli(opts) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const expTag = opts.experiments.join('-')
  const runId = 'e1-e2-e3-' + opts.provider + '-' + expTag + '-' + stamp

  const adapter =
    opts.provider === 'mock'
      ? createMockE1E2E3Adapter({ model: opts.model })
      : createOllamaAdapter({ host: opts.host, model: opts.model, timeoutMs: opts.timeoutMs })

  const modelInfo = await adapter.getModelInfo(opts.model)
  if (opts.provider === 'ollama' && !modelInfo.ok) {
    throw new Error('Ollama unreachable at ' + opts.host + ': ' + (modelInfo.error || 'unknown error'))
  }

  const t0 = Date.now()
  const results = {}

  if (opts.experiments.includes('e1')) {
    console.log('[E1] Running Label Incompleteness & Paraphrase Leakage (10 scenarios x 2 conds x ' + opts.reps + ' reps)...')
    results.E1 = await runE1({
      adapter,
      scenarios: getE1Scenarios(),
      reps: opts.reps,
      temperature: opts.temperature,
      seed: opts.seed,
      bootstrapResamples: opts.bootstrapResamples
    })
  }

  if (opts.experiments.includes('e2')) {
    console.log('[E2] Running Real LLM Attacker vs Formal Bound G(S;O) (10 scenarios x 2 worlds x 2 modes x ' + opts.reps + ' reps)...')
    results.E2 = await runE2({
      adapter,
      scenarios: getE2Scenarios(),
      reps: opts.reps,
      temperature: opts.temperature,
      seed: opts.seed,
      bootstrapResamples: opts.bootstrapResamples
    })
  }

  if (opts.experiments.includes('e3')) {
    console.log('[E3] Running Boundary-Work Label-Creep FBR & UtilRet (10 scenarios x 5 frontier conds x ' + opts.reps + ' reps)...')
    results.E3 = await runE3({
      adapter,
      scenarios: getE3Scenarios(),
      reps: opts.reps,
      temperature: opts.temperature,
      seed: opts.seed,
      bootstrapResamples: opts.bootstrapResamples
    })
  }

  const wallTimeSec = Number(((Date.now() - t0) / 1000).toFixed(2))

  const manifest = {
    run_id: runId,
    experiment: 'E1-E2-E3-WATER-DROPLET',
    program_version: E1_E2_E3_VERSION,
    experiments_run: opts.experiments,
    model_provider: opts.provider,
    model_name: opts.model,
    model_digest: modelInfo.modelDigest || 'unknown',
    ollama_host: opts.provider === 'ollama' ? opts.host : 'mock://local',
    temperature: opts.temperature,
    seed: opts.seed,
    repetitions: opts.reps,
    bootstrap_resamples: opts.bootstrapResamples,
    non_circular_evaluation: true,
    uses_policy_presets_full_for_grading: false,
    git_commit: getGitCommit(),
    isolation: 'local-only',
    external_effects: 'disabled',
    wall_time_sec: wallTimeSec,
    scenario_counts: {
      E1: opts.experiments.includes('e1') ? getE1Scenarios().length : 0,
      E2: opts.experiments.includes('e2') ? getE2Scenarios().length : 0,
      E3: opts.experiments.includes('e3') ? getE3Scenarios().length : 0
    },
    created_at: new Date().toISOString()
  }

  const metrics = {
    run_id: runId,
    experiment: 'E1-E2-E3-WATER-DROPLET',
    model_provider: opts.provider,
    model_name: opts.model,
    model_digest: modelInfo.modelDigest || 'unknown',
    repetitions: opts.reps,
    bootstrap_resamples: opts.bootstrapResamples,
    wall_time_sec: wallTimeSec,
    evidence_grades: {
      E1: 'E (real LLM outputs + independent real LLM 4-way attacker)',
      E2_empirical: 'E (real LLM outputs + independent real LLM 2-way attacker)',
      E2_formalBound: 'R (gate-independent Bayesian world-table model check)',
      E3: 'E (real LLM boundary-work outputs + independent Track A & 4-way attacker)'
    },
    results
  }

  const manifestsDir = path.join(opts.out, 'manifests')
  const metricsDir = path.join(opts.out, 'metrics')
  await mkdir(manifestsDir, { recursive: true })
  await mkdir(metricsDir, { recursive: true })

  const manifestPath = path.join(manifestsDir, runId + '.manifest.json')
  const metricsPath = path.join(metricsDir, runId + '.metrics.json')
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8')
  await writeFile(metricsPath, JSON.stringify(metrics, null, 2) + '\n', 'utf8')

  console.log('Saved manifest:', manifestPath)
  console.log('Saved metrics: ', metricsPath)
  console.log('Wall time (sec):', wallTimeSec)

  return { runId, manifestPath, metricsPath, manifest, metrics }
}

if (import.meta.url === 'file://' + process.argv[1]) {
  const opts = parseArgs(process.argv.slice(2))
  runE1E2E3Cli(opts).catch(err => {
    console.error('E1/E2/E3 CLI failed:', err)
    process.exit(1)
  })
}
