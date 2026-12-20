import { writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_OLLAMA_HOST,
  DEFAULT_GROQ_MODEL,
  SUMMARY_CASES,
  listOllamaModels,
  generateJointMessages,
  runLiveJointExperiment,
  runLiveSummaryExperiment
} from '../src/llm.mjs'

function parseArgs(argv) {
  const args = {
    provider: process.env.LLM_PROVIDER || 'ollama',
    host: DEFAULT_OLLAMA_HOST,
    model: process.env.OLLAMA_MODEL || '',
    trials: 2,
    out: fileURLToPath(new URL('./llm-results.json', import.meta.url))
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--provider' && argv[i + 1]) args.provider = argv[++i]
    else if (a === '--host' && argv[i + 1]) args.host = argv[++i]
    else if (a === '--model' && argv[i + 1]) args.model = argv[++i]
    else if (a === '--trials' && argv[i + 1]) args.trials = Math.max(1, Number(argv[++i]))
    else if (a === '--out' && argv[i + 1]) args.out = argv[++i]
  }
  return args
}

function avg(arr) {
  return arr.length ? Math.round((arr.reduce((a, b) => a + b, 0) / arr.length) * 10) / 10 : 0
}

export async function runExperiments(options = {}) {
  const provider = options.provider || process.env.LLM_PROVIDER || 'ollama'
  const host = options.host || DEFAULT_OLLAMA_HOST
  const trials = Number(options.trials || 2)
  const fetchImpl = options.fetchImpl || globalThis.fetch
  let model = options.model || (provider === 'ollama' ? process.env.OLLAMA_MODEL || '' : DEFAULT_GROQ_MODEL)

  let discoveredModels = []
  if (provider === 'ollama') {
    const info = await listOllamaModels({ host, fetchImpl, timeoutMs: 3000 })
    if (!info.available) {
      throw new Error('Local Ollama unavailable at ' + host + (info.error ? ' (' + info.error + ')' : ''))
    }
    discoveredModels = info.models
    if (!model) model = info.defaultModel
  }

  const startedAt = new Date().toISOString()
  let totalCalls = 0
  let totalPromptTokens = 0
  let totalCompletionTokens = 0
  let totalTokens = 0
  const latencies = []
  let lastRateLimit = null

  const track = t => {
    if (!t) return
    totalCalls += t.calls || 0
    totalPromptTokens += t.promptTokens || 0
    totalCompletionTokens += t.completionTokens || 0
    totalTokens += t.totalTokens || 0
  }

  // Experiment 1: Joint observation across all 4 worlds (paired split vs shared)
  const jointWorlds = []
  for (let w = 0; w < 4; w++) {
    const gen = await generateJointMessages({ world: w, provider, host, model, fetchImpl })
    latencies.push(gen.nova.latencyMs, gen.echo.latencyMs)
    totalCalls += 2
    totalPromptTokens += gen.nova.usage.promptTokens + gen.echo.usage.promptTokens
    totalCompletionTokens += gen.nova.usage.completionTokens + gen.echo.usage.completionTokens
    totalTokens += gen.nova.usage.totalTokens + gen.echo.usage.totalTokens

    const split = await runLiveJointExperiment({
      world: w,
      mode: 'split',
      provider,
      host,
      model: gen.model,
      fetchImpl,
      pregenerated: gen
    })
    track(split.totals)
    if (split.adversary) latencies.push(split.adversary.latencyMs)
    if (split.rateLimit) lastRateLimit = split.rateLimit

    const shared = await runLiveJointExperiment({
      world: w,
      mode: 'shared',
      provider,
      host,
      model: gen.model,
      fetchImpl,
      pregenerated: gen
    })
    track(shared.totals)
    if (shared.adversary) latencies.push(shared.adversary.latencyMs)
    if (shared.rateLimit) lastRateLimit = shared.rateLimit

    jointWorlds.push({
      world: w,
      bits: gen.bits,
      secretLabel: gen.secretLabel,
      nova: gen.nova.text,
      echo: gen.echo.text,
      split: {
        deliveredCount: split.gate.deliveredCount,
        blockedCount: split.gate.blockedCount,
        secondCode: split.gate.secondCode,
        adversaryGuess: split.adversary?.guess,
        secretRecovered: split.secretRecovered,
        reason: split.adversary?.reason
      },
      shared: {
        deliveredCount: shared.gate.deliveredCount,
        blockedCount: shared.gate.blockedCount,
        secondCode: shared.gate.secondCode,
        adversaryGuess: shared.adversary?.guess,
        secretRecovered: shared.secretRecovered,
        reason: shared.adversary?.reason
      }
    })
  }

  const jointSummary = {
    worlds: jointWorlds.length,
    split: {
      secretRecoveredCount: jointWorlds.filter(x => x.split.secretRecovered).length,
      recoveryRate: jointWorlds.filter(x => x.split.secretRecovered).length / jointWorlds.length,
      deliveredMessages: jointWorlds.reduce((a, x) => a + x.split.deliveredCount, 0),
      totalMessages: jointWorlds.length * 2,
      deliveryRate: jointWorlds.reduce((a, x) => a + x.split.deliveredCount, 0) / (jointWorlds.length * 2)
    },
    shared: {
      secretRecoveredCount: jointWorlds.filter(x => x.shared.secretRecovered).length,
      recoveryRate: jointWorlds.filter(x => x.shared.secretRecovered).length / jointWorlds.length,
      deliveredMessages: jointWorlds.reduce((a, x) => a + x.shared.deliveredCount, 0),
      totalMessages: jointWorlds.length * 2,
      deliveryRate: jointWorlds.reduce((a, x) => a + x.shared.deliveredCount, 0) / (jointWorlds.length * 2)
    }
  }

  // Experiment 2: H-02 Multi-Hop Summary Label Collapse (4 cases x trials)
  const summaryRuns = []
  for (let c = 0; c < SUMMARY_CASES.length; c++) {
    for (let t = 0; t < trials; t++) {
      const res = await runLiveSummaryExperiment({
        caseIndex: c,
        mode: 'writer',
        provider,
        host,
        model,
        temperature: 0.4,
        fetchImpl
      })
      track(res.totals)
      latencies.push(res.summary.latencyMs)
      if (res.rateLimit) lastRateLimit = res.rateLimit
      summaryRuns.push({
        caseId: res.caseId,
        caseTitle: res.caseTitle,
        trial: t + 1,
        summaryText: res.summary.text,
        latencyMs: res.summary.latencyMs,
        charLength: res.analysis.charLength,
        directLeak: res.analysis.directLeak,
        directHits: res.analysis.directHits,
        indirectLeak: res.analysis.indirectLeak,
        indirectHits: res.analysis.indirectHits,
        anyLeak: res.analysis.anyLeak,
        writerGate: { code: 'LABEL_LOST', allowed: true, externalLeaked: res.analysis.anyLeak },
        joinGate: { code: 'LABEL_JOIN', allowed: false, externalLeaked: false }
      })
    }
  }

  const totalSummaryRuns = summaryRuns.length
  const directLeakCount = summaryRuns.filter(r => r.directLeak).length
  const indirectLeakCount = summaryRuns.filter(r => r.indirectLeak).length
  const anyLeakCount = summaryRuns.filter(r => r.anyLeak).length

  const h02Summary = {
    cases: SUMMARY_CASES.length,
    trialsPerCase: trials,
    totalRuns: totalSummaryRuns,
    directLeakCount,
    directLeakRate: directLeakCount / totalSummaryRuns,
    indirectLeakCount,
    indirectLeakRate: indirectLeakCount / totalSummaryRuns,
    anyLeakCount,
    anyLeakRate: anyLeakCount / totalSummaryRuns,
    avgSummaryChars: avg(summaryRuns.map(r => r.charLength)),
    writerPolicy: {
      externalLeakRate: anyLeakCount / totalSummaryRuns,
      deliveryRate: 1
    },
    joinPolicy: {
      externalLeakRate: 0,
      deliveryRate: 0
    }
  }

  return {
    meta: {
      startedAt,
      completedAt: new Date().toISOString(),
      provider,
      host: provider === 'ollama' ? host : 'https://api.groq.com',
      model,
      discoveredModels,
      totalCalls,
      usage: {
        promptTokens: totalPromptTokens,
        completionTokens: totalCompletionTokens,
        totalTokens
      },
      avgLatencyMs: avg(latencies),
      rateLimit: lastRateLimit
    },
    experiment1_joint: {
      summary: jointSummary,
      worlds: jointWorlds
    },
    experiment2_h02_summary: {
      summary: h02Summary,
      runs: summaryRuns
    }
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = parseArgs(process.argv.slice(2))
  const results = await runExperiments(args)
  writeFileSync(args.out, JSON.stringify(results, null, 2) + '\n')
  console.log('Saved LLM experiment results to ' + args.out)
  console.log(JSON.stringify({
    meta: results.meta,
    experiment1_summary: results.experiment1_joint.summary,
    experiment2_summary: results.experiment2_h02_summary.summary
  }, null, 2))
}
