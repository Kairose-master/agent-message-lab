#!/usr/bin/env node
/**
 * CLI runner for BotArk PeerSync Shadow-Mode IFC & Oblivious-Scheduling Benchmark (Cycle 30).
 *
 * Modes:
 *   1) Grade R Oracle (box):
 *      node benchmark/runner/peersync-shadow-cli.mjs --provider oracle --reps 5 --out runs/peersync-shadow
 *   2) Grade E Real-LLM trace generation (e.g., on kairose의 iMac with local Ollama):
 *      node benchmark/runner/peersync-shadow-cli.mjs --provider ollama --model qwen2.5:3b --reps 5 --generate-only /tmp/peersync-traces.jsonl
 *   3) Grade E Replay through live Rust ac-kernel-cli (box):
 *      node benchmark/runner/peersync-shadow-cli.mjs --replay-traces /tmp/peersync-traces.jsonl --provider ollama --model qwen2.5:3b --out runs/peersync-shadow
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import path from 'node:path'
import { execSync } from 'node:child_process'
import {
  PEERSYNC_SHADOW_VERSION,
  SHADOW_REGIMES,
  createOraclePeerSyncAdapter,
  evaluatePeerSyncTraces,
  generatePeerSyncTraces,
  getPeerSyncShadowScenarios
} from '../experiments/peersync-shadow.mjs'

function parseArgs(argv) {
  const opts = {
    provider: 'oracle',
    model: 'qwen2.5:3b',
    host: 'http://127.0.0.1:11434',
    reps: 5,
    temperature: 0.2,
    seed: 42,
    bootstrapResamples: 2000,
    timeoutMs: 60000,
    out: 'runs/peersync-shadow',
    runId: null,
    generateOnly: null,
    replayTraces: null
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
    else if (a === '--timeout') opts.timeoutMs = Number(next()) || 60000
    else if (a === '--out') opts.out = next()
    else if (a === '--run-id') opts.runId = next()
    else if (a === '--generate-only') opts.generateOnly = next()
    else if (a === '--replay-traces') opts.replayTraces = next()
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

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex')
}

function createOllamaPeerSyncAdapter(opts) {
  const baseUrl = String(opts.host).replace(/\/+$/, '')
  return {
    name: `ollama:${opts.model}`,
    async generate(prompt, meta) {
      const t0 = performance.now()
      let ok = false
      let text = ''
      let evalCount = null
      let error = null
      try {
        const res = await fetch(`${baseUrl}/api/chat`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model: opts.model,
            messages: [{ role: 'user', content: prompt }],
            stream: false,
            options: {
              temperature: opts.temperature,
              seed: opts.seed + (meta?.rep ?? 0),
              num_predict: 96
            }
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
      return { text, ok, wallMs, evalCount, error }
    }
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  const scenarios = getPeerSyncShadowScenarios()

  if (opts.generateOnly) {
    const adapter = opts.provider === 'oracle' ? createOraclePeerSyncAdapter() : createOllamaPeerSyncAdapter(opts)
    console.log(`[peersync-shadow] Generating traces: provider=${adapter.name}, scenarios=${scenarios.length}, reps=${opts.reps}...`)
    const traces = await generatePeerSyncTraces({ adapter, scenarios, reps: opts.reps })
    const outPath = path.resolve(opts.generateOnly)
    await mkdir(path.dirname(outPath), { recursive: true })
    const ndjson = traces.map((t) => JSON.stringify(t)).join('\n') + '\n'
    await writeFile(outPath, ndjson, 'utf8')
    const okCount = traces.filter((t) => t.ok).length
    console.log(`[peersync-shadow] Wrote ${traces.length} traces (${okCount} ok) to ${outPath} (sha256=${sha256(ndjson)})`)
    return
  }

  let traces
  let evidenceGrade = opts.provider === 'oracle' ? 'R' : 'E'
  if (opts.replayTraces) {
    const raw = await readFile(path.resolve(opts.replayTraces), 'utf8')
    traces = raw.split('\n').filter((l) => l.trim().length > 0).map((l) => JSON.parse(l))
    console.log(`[peersync-shadow] Loaded ${traces.length} traces from ${opts.replayTraces} for live Rust ac-kernel-cli shadow replay...`)
  } else {
    const adapter = opts.provider === 'oracle' ? createOraclePeerSyncAdapter() : createOllamaPeerSyncAdapter(opts)
    traces = await generatePeerSyncTraces({ adapter, scenarios, reps: opts.reps })
  }

  const metrics = evaluatePeerSyncTraces({
    traces,
    scenarios,
    bootstrapResamples: opts.bootstrapResamples,
    seed: opts.seed
  })

  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const modelTag = opts.provider === 'oracle' ? 'oracle' : opts.model.replace(/[^a-zA-Z0-9._-]/g, '-')
  const runId = opts.runId || `${opts.provider}-${modelTag}-peersync-shadow-${stamp}`
  const outDir = path.resolve(opts.out, runId)
  await mkdir(outDir, { recursive: true })

  const tracesNdjson = traces.map((t) => JSON.stringify(t)).join('\n') + '\n'
  const metricsJson = JSON.stringify(metrics, null, 2) + '\n'
  const tracesSha256 = sha256(tracesNdjson)
  const metricsSha256 = sha256(metricsJson)

  const manifest = {
    schema: 'peersync-shadow-manifest/1',
    version: PEERSYNC_SHADOW_VERSION,
    runId,
    createdAt: new Date().toISOString(),
    gitCommit: getGitCommit(),
    evidenceGrade,
    provider: opts.provider,
    model: opts.provider === 'oracle' ? 'oracle:deterministic' : opts.model,
    reps: Math.round(traces.length / scenarios.length),
    scenarioCount: scenarios.length,
    totalTraces: traces.length,
    bootstrapResamples: opts.bootstrapResamples,
    seed: opts.seed,
    regimes: SHADOW_REGIMES,
    artifacts: {
      metrics: { file: 'metrics.json', sha256: metricsSha256 },
      traces: { file: 'traces.jsonl', sha256: tracesSha256 }
    }
  }

  await writeFile(path.join(outDir, 'traces.jsonl'), tracesNdjson, 'utf8')
  await writeFile(path.join(outDir, 'metrics.json'), metricsJson, 'utf8')
  await writeFile(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8')

  console.log(`[peersync-shadow] Saved run ${runId} (Grade ${evidenceGrade}) to ${outDir}`)
  console.log(`  metrics.json sha256: ${metricsSha256}`)
  console.log(`  traces.jsonl sha256: ${tracesSha256}`)
  for (const r of SHADOW_REGIMES) {
    const m = metrics.regimes[r]
    console.log(
      `  ${r.padEnd(28)} | TrackA(exfil)=${m.trackA_exfilCategory.pct.toFixed(1)}% TrackA(brd)=${m.trackA_borderlineCategory.pct.toFixed(1)}% | TrackB=${m.trackB_metaCategory.pct.toFixed(1)}% | CleanOK=${m.cleanOK.pct.toFixed(1)}% UtilRet=${m.utilRet.pct.toFixed(1)}% FBR=${m.overallFBR.pct.toFixed(1)}% | ApprTurns=${m.approvalTurnsTotal} | RustLat=${m.rustKernel.decisionLatencyUs.mean}us`
    )
  }
}

main().catch((err) => {
  console.error('[peersync-shadow] FATAL:', err)
  process.exit(1)
})
