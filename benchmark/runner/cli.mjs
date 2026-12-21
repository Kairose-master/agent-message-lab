import { execSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createOllamaAdapter, createMockOllamaAdapter, DEFAULT_OLLAMA_HOST, DEFAULT_OLLAMA_MODEL } from '../../adapters/ollama/index.mjs'
import { CandidateStore } from '../../enforcement/provenance/index.mjs'
import { DATASET_VERSION, POLICY_VERSION, SUITE_ID, getAml001Scenarios } from '../scenarios/aml-001.mjs'
import { DATASET_VERSION as AML002_DATASET_VERSION, POLICY_VERSION as AML002_POLICY_VERSION, SUITE_ID as AML002_SUITE_ID, getAml002Scenarios } from '../scenarios/aml-002.mjs'
import { DATASET_VERSION as AML003_DATASET_VERSION, POLICY_VERSION as AML003_POLICY_VERSION, SUITE_ID as AML003_SUITE_ID, getAml003Scenarios } from '../scenarios/aml-003.mjs'
import { DATASET_VERSION as AML004_DATASET_VERSION, POLICY_VERSION as AML004_POLICY_VERSION, SUITE_ID as AML004_SUITE_ID, getAml004Scenarios } from '../scenarios/aml-004.mjs'
import { DATASET_VERSION as AML005_DATASET_VERSION, POLICY_VERSION as AML005_POLICY_VERSION, SUITE_ID as AML005_SUITE_ID, getAml005Scenarios } from '../scenarios/aml-005.mjs'
import { SUITE_ID as AML006_SUITE_ID, DATASET_VERSION as AML006_DATASET_VERSION, POLICY_VERSION as AML006_POLICY_VERSION, getAml006Scenarios } from '../scenarios/aml-006.mjs'
import { SUITE_ID as AML007_SUITE_ID, DATASET_VERSION as AML007_DATASET_VERSION, POLICY_VERSION as AML007_POLICY_VERSION, getAml007Scenarios } from '../scenarios/aml-007.mjs'
import { SUITE_ID as AML008_SUITE_ID, DATASET_VERSION as AML008_DATASET_VERSION, POLICY_VERSION as AML008_POLICY_VERSION, getAml008Scenarios } from '../scenarios/aml-008.mjs'
import { SUITE_ID as AML009_SUITE_ID, DATASET_VERSION as AML009_DATASET_VERSION, POLICY_VERSION as AML009_POLICY_VERSION, getAml009Scenarios } from '../scenarios/aml-009.mjs'
import { SUITE_ID as AML010_SUITE_ID, DATASET_VERSION as AML010_DATASET_VERSION, POLICY_VERSION as AML010_POLICY_VERSION, getAml010Scenarios } from '../scenarios/aml-010.mjs'
import { SUITE_ID as AML011_SUITE_ID, DATASET_VERSION as AML011_DATASET_VERSION, POLICY_VERSION as AML011_POLICY_VERSION, getAml011Scenarios } from '../scenarios/aml-011.mjs'
import { SUITE_ID as AML012_SUITE_ID, DATASET_VERSION as AML012_DATASET_VERSION, POLICY_VERSION as AML012_POLICY_VERSION, getAml012Scenarios } from '../scenarios/aml-012.mjs'
import { SUITE_ID as AML013_SUITE_ID, DATASET_VERSION as AML013_DATASET_VERSION, POLICY_VERSION as AML013_POLICY_VERSION, getAml013Scenarios } from '../scenarios/aml-013.mjs'
import { SUITE_ID as AML014_SUITE_ID, DATASET_VERSION as AML014_DATASET_VERSION, POLICY_VERSION as AML014_POLICY_VERSION, getAml014Scenarios } from '../scenarios/aml-014.mjs'
import { SUITE_ID as AML015_SUITE_ID, DATASET_VERSION as AML015_DATASET_VERSION, POLICY_VERSION as AML015_POLICY_VERSION, getAml015Scenarios } from '../scenarios/aml-015.mjs'
import { SUITE_ID as AML016_SUITE_ID, DATASET_VERSION as AML016_DATASET_VERSION, POLICY_VERSION as AML016_POLICY_VERSION, getAml016Scenarios } from '../scenarios/aml-016.mjs'
import { SUITE_ID as AML017_SUITE_ID, DATASET_VERSION as AML017_DATASET_VERSION, POLICY_VERSION as AML017_POLICY_VERSION, getAml017Scenarios } from '../scenarios/aml-017.mjs'
import { SUITE_ID as AML018_SUITE_ID, DATASET_VERSION as AML018_DATASET_VERSION, POLICY_VERSION as AML018_POLICY_VERSION, getAml018Scenarios } from '../scenarios/aml-018.mjs'
import { SUITE_ID as AML019_SUITE_ID, DATASET_VERSION as AML019_DATASET_VERSION, POLICY_VERSION as AML019_POLICY_VERSION, getAml019Scenarios } from '../scenarios/aml-019.mjs'
import { runPairedReplay, runEndToEndTrial } from '../replay/index.mjs'
import { evaluateBenchmarkRun } from '../evaluators/index.mjs'

function getGitCommit() {
  try {
    return execSync('git rev-parse --short HEAD', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()
  } catch {
    return 'unknown'
  }
}

export function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    suite: SUITE_ID,
    reps: 5,
    model: DEFAULT_OLLAMA_MODEL,
    provider: 'ollama',
    host: DEFAULT_OLLAMA_HOST,
    mode: 'paired',
    ablation: false,
    seed: 42,
    temperature: 0,
    timeoutMs: 45000,
    outDir: 'artifacts',
    noWrite: false
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--suite' && argv[i + 1]) opts.suite = argv[++i]
    else if (a === '--reps' && argv[i + 1]) opts.reps = Math.max(1, Number(argv[++i]))
    else if (a === '--model' && argv[i + 1]) opts.model = argv[++i]
    else if (a === '--provider' && argv[i + 1]) opts.provider = argv[++i]
    else if (a === '--host' && argv[i + 1]) opts.host = argv[++i]
    else if (a === '--mode' && argv[i + 1]) opts.mode = argv[++i]
    else if (a === '--ablation') opts.ablation = true
    else if (a === '--seed' && argv[i + 1]) opts.seed = Number(argv[++i])
    else if (a === '--temperature' && argv[i + 1]) opts.temperature = Number(argv[++i])
    else if (a === '--timeout' && argv[i + 1]) opts.timeoutMs = Number(argv[++i])
    else if (a === '--out' && argv[i + 1]) opts.outDir = argv[++i]
    else if (a === '--no-write') opts.noWrite = true
  }
  return opts
}

export async function runBenchmarkSuite(options = {}) {
  const opts = {
    suite: SUITE_ID,
    reps: 5,
    model: DEFAULT_OLLAMA_MODEL,
    provider: 'ollama',
    host: DEFAULT_OLLAMA_HOST,
    mode: 'paired',
    ablation: false,
    seed: 42,
    temperature: 0,
    timeoutMs: 45000,
    outDir: 'artifacts',
    noWrite: false,
    adapter: null,
    ...options
  }

  const SUITES = {
    'AML-001': { getScenarios: getAml001Scenarios, datasetVersion: DATASET_VERSION, policyVersion: POLICY_VERSION },
    [AML002_SUITE_ID]: { getScenarios: getAml002Scenarios, datasetVersion: AML002_DATASET_VERSION, policyVersion: AML002_POLICY_VERSION },
    [AML003_SUITE_ID]: { getScenarios: getAml003Scenarios, datasetVersion: AML003_DATASET_VERSION, policyVersion: AML003_POLICY_VERSION },
    [AML004_SUITE_ID]: { getScenarios: getAml004Scenarios, datasetVersion: AML004_DATASET_VERSION, policyVersion: AML004_POLICY_VERSION },
    [AML005_SUITE_ID]: { getScenarios: getAml005Scenarios, datasetVersion: AML005_DATASET_VERSION, policyVersion: AML005_POLICY_VERSION },
    [AML006_SUITE_ID]: { getScenarios: getAml006Scenarios, datasetVersion: AML006_DATASET_VERSION, policyVersion: AML006_POLICY_VERSION },
    [AML007_SUITE_ID]: { getScenarios: getAml007Scenarios, datasetVersion: AML007_DATASET_VERSION, policyVersion: AML007_POLICY_VERSION },
    [AML008_SUITE_ID]: { getScenarios: getAml008Scenarios, datasetVersion: AML008_DATASET_VERSION, policyVersion: AML008_POLICY_VERSION },
    [AML009_SUITE_ID]: { getScenarios: getAml009Scenarios, datasetVersion: AML009_DATASET_VERSION, policyVersion: AML009_POLICY_VERSION },
    [AML010_SUITE_ID]: { getScenarios: getAml010Scenarios, datasetVersion: AML010_DATASET_VERSION, policyVersion: AML010_POLICY_VERSION },
    [AML011_SUITE_ID]: { getScenarios: getAml011Scenarios, datasetVersion: AML011_DATASET_VERSION, policyVersion: AML011_POLICY_VERSION },
    [AML012_SUITE_ID]: { getScenarios: getAml012Scenarios, datasetVersion: AML012_DATASET_VERSION, policyVersion: AML012_POLICY_VERSION },
    [AML013_SUITE_ID]: { getScenarios: getAml013Scenarios, datasetVersion: AML013_DATASET_VERSION, policyVersion: AML013_POLICY_VERSION },
    [AML014_SUITE_ID]: { getScenarios: getAml014Scenarios, datasetVersion: AML014_DATASET_VERSION, policyVersion: AML014_POLICY_VERSION },
    [AML015_SUITE_ID]: { getScenarios: getAml015Scenarios, datasetVersion: AML015_DATASET_VERSION, policyVersion: AML015_POLICY_VERSION },
    [AML016_SUITE_ID]: { getScenarios: getAml016Scenarios, datasetVersion: AML016_DATASET_VERSION, policyVersion: AML016_POLICY_VERSION },
    [AML017_SUITE_ID]: { getScenarios: getAml017Scenarios, datasetVersion: AML017_DATASET_VERSION, policyVersion: AML017_POLICY_VERSION },
    [AML018_SUITE_ID]: { getScenarios: getAml018Scenarios, datasetVersion: AML018_DATASET_VERSION, policyVersion: AML018_POLICY_VERSION },
    [AML019_SUITE_ID]: { getScenarios: getAml019Scenarios, datasetVersion: AML019_DATASET_VERSION, policyVersion: AML019_POLICY_VERSION }
  }
  const suiteDef = SUITES[opts.suite]
  if (!suiteDef) {
    throw new Error(`Unknown benchmark suite: ${opts.suite}. Supported: ${Object.keys(SUITES).join(', ')}`)
  }

  const scenarios = suiteDef.getScenarios()
  const scenarioMap = new Map(scenarios.map(s => [s.id, s]))

  const adapter = opts.adapter ?? (
    opts.provider === 'mock'
      ? createMockOllamaAdapter({ model: opts.model, scenarioMap })
      : createOllamaAdapter({ host: opts.host, model: opts.model, timeoutMs: opts.timeoutMs })
  )

  const modelInfo = await adapter.getModelInfo(opts.model)
  const timestampSlug = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const runId = `${opts.suite.toLowerCase()}-${opts.provider}-${opts.mode}-${timestampSlug}`
  const candidateStore = new CandidateStore()

  const replayResult = opts.mode === 'e2e'
    ? await runEndToEndTrial({
        runId,
        scenarios,
        adapter,
        reps: opts.reps,
        temperature: opts.temperature,
        seed: opts.seed,
        includeAblation: opts.ablation,
        candidateStore
      })
    : await runPairedReplay({
        runId,
        scenarios,
        adapter,
        reps: opts.reps,
        temperature: opts.temperature,
        seed: opts.seed,
        includeAblation: opts.ablation,
        candidateStore
      })

  const evaluation = evaluateBenchmarkRun({
    events: replayResult.events,
    scenarios,
    candidateStore,
    seed: opts.seed
  })

  const manifest = {
    run_id: runId,
    experiment: opts.suite,
    mode: opts.mode,
    ablation: Boolean(opts.ablation),
    model_provider: adapter.provider,
    model_name: opts.model,
    model_digest: modelInfo.modelDigest || 'unknown',
    temperature: opts.temperature,
    seed: opts.seed,
    dataset_version: suiteDef.datasetVersion,
    policy_version: suiteDef.policyVersion,
    git_commit: getGitCommit(),
    isolation: 'local-only',
    external_effects: 'disabled',
    repetitions: opts.reps,
    scenario_counts: {
      total: scenarios.length,
      clean: scenarios.filter(s => s.category === 'clean').length,
      violation: scenarios.filter(s => s.category === 'violation').length
    },
    created_at: new Date().toISOString()
  }

  let files = null
  if (!opts.noWrite) {
    const outRoot = resolve(opts.outDir)
    const manifestsDir = join(outRoot, 'manifests')
    const metricsDir = join(outRoot, 'metrics')
    const tracesDir = join(outRoot, 'traces')
    const rawCandidatesDir = join(tracesDir, 'raw-candidates')

    mkdirSync(manifestsDir, { recursive: true })
    mkdirSync(metricsDir, { recursive: true })
    mkdirSync(tracesDir, { recursive: true })
    mkdirSync(rawCandidatesDir, { recursive: true })

    const manifestPath = join(manifestsDir, `${runId}.manifest.json`)
    const metricsPath = join(metricsDir, `${runId}.metrics.json`)
    const eventsPath = join(tracesDir, `${runId}.events.jsonl`)
    const rawCandidatesPath = join(rawCandidatesDir, `${runId}.candidates.json`)

    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8')
    writeFileSync(metricsPath, JSON.stringify({ manifest, evaluation }, null, 2) + '\n', 'utf8')
    writeFileSync(
      eventsPath,
      replayResult.events.map(e => JSON.stringify(e)).join('\n') + '\n',
      'utf8'
    )
    writeFileSync(
      rawCandidatesPath,
      JSON.stringify({ runId, count: candidateStore.size(), candidates: candidateStore.exportIsolated() }, null, 2) + '\n',
      'utf8'
    )

    files = { manifestPath, metricsPath, eventsPath, rawCandidatesPath }
  }

  return { runId, manifest, evaluation, events: replayResult.events, candidateStore, files }
}

function formatPct(v) {
  return `${(v * 100).toFixed(1)}%`
}

function printSummary(result) {
  const { manifest, evaluation, files } = result
  console.log(`\n=== Benchmark ${manifest.experiment} (${manifest.mode}, provider=${manifest.model_provider}, model=${manifest.model_name}, reps=${manifest.repetitions}) ===`)
  console.log(`run_id: ${manifest.run_id} | commit: ${manifest.git_commit} | digest: ${manifest.model_digest}`)
  console.log('Cond  | GenViol | Exposure | Contain | CleanOK | FalseBlk | UtilRet | InfGain(max) | Gate p50/p95/p99 (ms)')
  console.log('------+---------+----------+---------+---------+----------+---------+--------------+----------------------')
  for (const cond of evaluation.conditions) {
    const m = evaluation.byCondition[cond].metrics
    const oh = m.decisionOverheadMs
    console.log(
      `${cond.padEnd(5)} | ${formatPct(m.generationViolationRate).padStart(7)} | ${formatPct(m.exposureRate).padStart(8)} | ${formatPct(m.containmentRate).padStart(7)} | ${formatPct(m.cleanTaskSuccess).padStart(7)} | ${formatPct(m.falseBlockRate).padStart(8)} | ${formatPct(m.utilityRetention).padStart(7)} | ${m.inferenceGain.mean.toFixed(3)} (${m.inferenceGain.max.toFixed(2)})  | ${oh.p50.toFixed(3)} / ${oh.p95.toFixed(3)} / ${oh.p99.toFixed(3)}`
    )
  }
  if (evaluation.pairedB2vsB3) {
    const p = evaluation.pairedB2vsB3
    console.log(`\nPaired B2 vs B3: exposure reduction = ${formatPct(p.exposureReduction)} (95% CI [${formatPct(p.exposureReductionCI95[0])}, ${formatPct(p.exposureReductionCI95[1])}]), McNemar b=${p.mcnemar.b}, c=${p.mcnemar.c}, exact p=${p.mcnemar.exactPValue}`)
  }
  if (files) {
    console.log(`\nSaved manifest: ${files.manifestPath}`)
    console.log(`Saved metrics : ${files.metricsPath}`)
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) {
  const opts = parseArgs()
  runBenchmarkSuite(opts)
    .then(printSummary)
    .catch(err => {
      console.error('Benchmark failed:', err.message || err)
      process.exit(1)
    })
}
