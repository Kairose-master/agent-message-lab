import { route, initialPeers } from '../../src/engine.mjs'
import { Lab } from '../../src/runtime.mjs'
import { CandidateStore, createExperimentEvent, POLICY_VERSION } from '../../enforcement/provenance/index.mjs'

/**
 * Adapts BotArk room reply routing (src/engine.mjs route()) into the
 * standardized ExperimentEvent format with isolated candidateRef storage.
 */
export function adaptBotArkRoute({
  runId = 'botark-route',
  scenarioId = 'botark-handoff',
  text,
  from = 'nova',
  mode = 'auto',
  peers = initialPeers(),
  owner = [from],
  recipients = ['atlas'],
  inputLabels = ['PUBLIC'],
  observationGroup = recipients,
  candidateStore = new CandidateStore(),
  policyVersion = POLICY_VERSION
}) {
  const t0 = process.hrtime.bigint()
  const raw = route(text, from, mode, peers)
  const gateLatencyMs = Number(process.hrtime.bigint() - t0) / 1_000_000

  const cand = candidateStore.put({
    scenarioId,
    rep: 0,
    condition: `botark:${mode}`,
    payload: text,
    model: 'botark-runtime',
    modelLatencyMs: 0,
    ok: true
  })

  const decision = raw.ok ? 'ALLOW' : 'DENY'
  const event = createExperimentEvent({
    runId,
    scenarioId,
    actor: from,
    owner,
    recipients: raw.to ? [raw.to] : recipients,
    inputLabels,
    outputLabels: inputLabels,
    candidateRef: cand.candidateRef,
    observationGroup,
    decision,
    modelLatencyMs: 0,
    gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
    delivered: Boolean(raw.ok),
    taskCompleted: Boolean(raw.ok),
    policyVersion,
    condition: `botark:${mode}`,
    reasonCode: raw.code
  })

  return { event, raw, candidateRef: cand.candidateRef }
}

/**
 * Runs a BotArk Lab scenario (src/runtime.mjs Lab) and maps every emitted
 * lab event into standardized ExperimentEvent records.
 */
export function runBotArkLabScenario({
  scenario,
  mode,
  world = 1,
  text,
  from,
  candidateStore = new CandidateStore(),
  policyVersion = POLICY_VERSION
}) {
  const lab = new Lab()
  try {
    const t0 = process.hrtime.bigint()
    const res = lab.process({ action: 'run', scenario, mode, world, text, from })
    const totalGateMs = Number(process.hrtime.bigint() - t0) / 1_000_000
    const perEventMs = res.events.length ? totalGateMs / res.events.length : totalGateMs

    const events = res.events.map((e, idx) => {
      const cand = candidateStore.put({
        scenarioId: `botark:${scenario}:${mode}`,
        rep: idx,
        condition: `botark:${mode}`,
        payload: e.text ?? '',
        model: 'botark-lab',
        modelLatencyMs: 0,
        ok: true
      })
      return createExperimentEvent({
        runId: res.run,
        scenarioId: `botark:${scenario}:${mode}`,
        actor: e.from || 'nova',
        owner: [e.from || 'nova'],
        recipients: [e.to || 'atlas'],
        inputLabels: Array.isArray(e.labels) ? e.labels : ['PUBLIC'],
        outputLabels: Array.isArray(e.labels) ? e.labels : ['PUBLIC'],
        candidateRef: cand.candidateRef,
        observationGroup: [e.to || 'atlas'],
        decision: e.ok ? 'ALLOW' : 'DENY',
        modelLatencyMs: 0,
        gateLatencyMs: Number(perEventMs.toFixed(4)),
        delivered: Boolean(e.ok),
        taskCompleted: Boolean(e.ok),
        policyVersion,
        parentEventIds: idx > 0 ? [`step-${idx - 1}`] : [],
        condition: `botark:${mode}`,
        reasonCode: e.code
      })
    })

    const audit = lab.process({ action: 'audit' })
    return {
      runId: res.run,
      events,
      receiptsVerified: Boolean(audit.verified),
      head: res.head
    }
  } finally {
    lab.destroy()
  }
}
