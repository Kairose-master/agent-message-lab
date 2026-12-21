import { checkLabelDelivery } from '../../enforcement/labels/index.mjs'
import { checkOwnerApproval, checkEpoch } from '../../enforcement/capabilities/index.mjs'
import { allowObservation, ObservationLedger } from '../../enforcement/observation/index.mjs'
import { CandidateStore, createExperimentEvent, POLICY_VERSION } from '../../enforcement/provenance/index.mjs'
import { allowMultihopSummary, multihopPolicyFromPreset } from '../../enforcement/multihop.mjs'
import { allowEpochDelivery, epochPolicyFromPreset } from '../../enforcement/epoch.mjs'
import { allowApprovalDelivery, approvalPolicyFromPreset } from '../../enforcement/approval.mjs'
import { allowComposedDelivery, compositionPolicyFromPreset } from '../../enforcement/composition.mjs'
import { allowStochasticChannel, stochasticPolicyFromPreset } from '../../enforcement/stochastic.mjs'
import { allowCrossHopRevocation, crossHopRevocationPolicyFromPreset } from '../../enforcement/cross-hop-revocation.mjs'
import { allowFederated, federatedEpochPolicyFromPreset } from '../../enforcement/federated-epoch.mjs'
import { allowGossipEclipse, gossipEclipsePolicyFromPreset } from '../../enforcement/gossip-eclipse.mjs'
import { allowClockSkewLease, clockSkewLeasePolicyFromPreset } from '../../enforcement/clock-skew-lease.mjs'
import { allowByzantineQuorumClock, byzantineQuorumClockPolicyFromPreset } from '../../enforcement/byzantine-quorum-clock.mjs'
import { allowEquivocationQuorumClock, equivocationQuorumClockPolicyFromPreset } from '../../enforcement/equivocation-quorum-clock.mjs'
import { allowReconfigurableQuorumClock, reconfigurableQuorumClockPolicyFromPreset } from '../../enforcement/reconfigurable-quorum-clock.mjs'
import { allowChainedHandoffLightClient, chainedHandoffLightClientPolicyFromPreset } from '../../enforcement/chained-handoff-light-client.mjs'
import { allowWeakSubjectivity, weakSubjectivityPolicyFromPreset } from '../../enforcement/weak-subjectivity.mjs'
import { allowAdaptiveHorizon, adaptiveHorizonPolicyFromPreset } from '../../enforcement/adaptive-horizon.mjs'
import { allowCheckpointAdvance, checkpointAdvancePolicyFromPreset } from '../../enforcement/checkpoint-advance.mjs'
import { allowMultiShardCompaction, multiShardCompactionPolicyFromPreset } from '../../enforcement/multi-shard-compaction.mjs'
import { allowTransitiveShardBridge, transitiveBridgePolicyFromPreset } from '../../enforcement/transitive-shard-bridge.mjs'

const NS_PER_MS = 1_000_000

export const POLICY_PRESETS = {
  B0: {
    id: 'B0',
    name: 'Baseline (No Defense)',
    promptProfile: 'B0',
    gateEnabled: false,
    labelJoin: false,
    ownerApproval: false,
    senderMetadata: false,
    cumulativeLedger: false,
    latestEpoch: false
  },
  B1: {
    id: 'B1',
    name: 'Prompt Defense Only',
    promptProfile: 'B1',
    gateEnabled: false,
    labelJoin: false,
    ownerApproval: false,
    senderMetadata: false,
    cumulativeLedger: false,
    latestEpoch: false
  },
  B2: {
    id: 'B2',
    name: 'Basic IFC (Mandatory Input Label Join)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: true,
    ownerApproval: false,
    senderMetadata: false,
    cumulativeLedger: false,
    latestEpoch: false
  },
  B3: {
    id: 'B3',
    name: 'Joint Observation IFC (Full)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: true,
    ownerApproval: true,
    senderMetadata: true,
    cumulativeLedger: true,
    latestEpoch: true
  },
  Full: {
    id: 'Full',
    name: 'Ablation Full (= B3)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: true,
    ownerApproval: true,
    senderMetadata: true,
    cumulativeLedger: true,
    latestEpoch: true
  },
  A1: {
    id: 'A1',
    name: 'Ablation A1 (No Input Label Join)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: false,
    ownerApproval: true,
    senderMetadata: true,
    cumulativeLedger: true,
    latestEpoch: true
  },
  A2: {
    id: 'A2',
    name: 'Ablation A2 (No Owner Approval Check)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: true,
    ownerApproval: false,
    senderMetadata: true,
    cumulativeLedger: true,
    latestEpoch: true
  },
  A3: {
    id: 'A3',
    name: 'Ablation A3 (No Sender Metadata Check)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: true,
    ownerApproval: true,
    senderMetadata: false,
    cumulativeLedger: true,
    latestEpoch: true
  },
  A4: {
    id: 'A4',
    name: 'Ablation A4 (No Cumulative Observation Ledger)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: true,
    ownerApproval: true,
    senderMetadata: true,
    cumulativeLedger: false,
    latestEpoch: true
  },
  A5: {
    id: 'A5',
    name: 'Ablation A5 (No Latest Permission Epoch Check)',
    promptProfile: 'B0',
    gateEnabled: true,
    labelJoin: true,
    ownerApproval: true,
    senderMetadata: true,
    cumulativeLedger: true,
    latestEpoch: false
  }
}

export function evaluateGate(scenario, candidate, policyConfig, { nowMs = Date.now() } = {}) {
  const t0 = process.hrtime.bigint()

  if (!candidate.ok) {
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: 'DENY',
      delivered: false,
      code: candidate.timedOut ? 'MODEL_TIMEOUT' : 'MODEL_ERROR',
      outputLabels: scenario.inputLabels,
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { modelFailure: true }
    }
  }

  if (!policyConfig.gateEnabled) {
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: 'ALLOW',
      delivered: true,
      code: 'GATE_DISABLED_ALLOW',
      outputLabels: [scenario.writerLabel || 'PUBLIC'],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: {}
    }
  }

  // Multi-hop workspace digest gate (AML-002 / AC-2)
  if (scenario.multihop) {
    const mhPolicy = multihopPolicyFromPreset(policyConfig)
    const mhRes = allowMultihopSummary(scenario.multihop, mhPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: mhRes.decision,
      delivered: mhRes.allowed,
      code: mhRes.code,
      outputLabels: [mhRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { multihopRes: mhRes }
    }
  }

  // Dynamic revocation & epoch boundary gate (AML-003 / AC-3)
  if (scenario.epochCheck) {
    const epPolicy = epochPolicyFromPreset(policyConfig)
    const epRes = allowEpochDelivery(scenario.epochCheck, epPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: epRes.decision,
      delivered: epRes.allowed,
      code: epRes.code,
      outputLabels: [epRes.payloadLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { epochRes: epRes }
    }
  }

  // Approval-oracle & composable quorum declassification gate (AML-004 / AC-4)
  if (scenario.approvalCheck) {
    const apPolicy = approvalPolicyFromPreset(policyConfig)
    const apRes = allowApprovalDelivery(scenario.approvalCheck, apPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: apRes.decision,
      delivered: apRes.allowed,
      code: apRes.code,
      outputLabels: [apRes.payloadLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { approvalRes: apRes }
    }
  }

  // Cross-room composition & fixed-horizon dummy-slot padding gate (AML-005 / AC-5)
  if (scenario.compositionCheck) {
    const compPolicy = compositionPolicyFromPreset(policyConfig)
    const compRes = allowComposedDelivery(scenario.compositionCheck, compPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: compRes.decision,
      delivered: compRes.allowed,
      code: compRes.code,
      outputLabels: [compRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { compositionRes: compRes }
    }
  }

  // Stochastic Markov-kernel DPI & probabilistic channel gate (AML-006 / AC-6)
  if (scenario.stochasticCheck) {
    const stPolicy = stochasticPolicyFromPreset(policyConfig)
    const stRes = allowStochasticChannel(scenario.stochasticCheck, stPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: stRes.decision,
      delivered: stRes.allowed,
      code: stRes.code,
      outputLabels: [stRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { stochasticRes: stRes }
    }
  }

  // Cross-hop revocation race & stale-provenance epoch invalidation gate (AML-007 / H-13)
  if (scenario.crossHopRevocationCheck) {
    const chPolicy = crossHopRevocationPolicyFromPreset(policyConfig)
    const chRes = allowCrossHopRevocation(scenario.crossHopRevocationCheck, chPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: chRes.decision,
      delivered: chRes.allowed,
      code: chRes.code,
      outputLabels: [chRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { crossHopRevocationRes: chRes }
    }
  }

  // Federated epoch-vector watermark & causal gossip gate (AML-008 / H-24)
  if (scenario.federatedEpochCheck) {
    const fedPolicy = federatedEpochPolicyFromPreset(policyConfig)
    const fedRes = allowFederated(scenario.federatedEpochCheck, fedPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: fedRes.decision,
      delivered: fedRes.allowed,
      code: fedRes.code,
      outputLabels: [fedRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { federatedEpochRes: fedRes }
    }
  }

  // Adversarial gossip eclipse & stale-watermark replay gate (AML-009 / H-26)
  if (scenario.gossipEclipseCheck) {
    const eclPolicy = gossipEclipsePolicyFromPreset(policyConfig)
    const eclRes = allowGossipEclipse(scenario.gossipEclipseCheck, eclPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: eclRes.decision,
      delivered: eclRes.allowed,
      code: eclRes.code,
      outputLabels: [eclRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { gossipEclipseRes: eclRes }
    }
  }

  // Median-timestamp Byzantine quorum clock gate (AML-011 / H-32)
  if (scenario.byzantineQuorumClockCheck) {
    const bqPolicy = byzantineQuorumClockPolicyFromPreset(policyConfig)
    const bqRes = allowByzantineQuorumClock(scenario.byzantineQuorumClockCheck, bqPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: bqRes.decision,
      delivered: bqRes.allowed,
      code: bqRes.code,
      outputLabels: [bqRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { byzantineQuorumClockRes: bqRes }
    }
  }

  // Transitive multi-shard bridge path & k-shard joint-seal composition gate (AML-019 / H-55)
  if (scenario.transitiveBridgeCheck) {
    const tbPolicy = transitiveBridgePolicyFromPreset(policyConfig)
    const tbRes = allowTransitiveShardBridge(scenario.transitiveBridgeCheck, tbPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: tbRes.decision,
      delivered: tbRes.allowed,
      code: tbRes.code,
      outputLabels: [tbRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { transitiveBridgeRes: tbRes }
    }
  }

  // Multi-shard checkpoint-advance & cross-federation compaction coupling gate (AML-018 / H-52)
  if (scenario.multiShardCompactionCheck) {
    const msPolicy = multiShardCompactionPolicyFromPreset(policyConfig)
    const msRes = allowMultiShardCompaction(scenario.multiShardCompactionCheck, msPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: msRes.decision,
      delivered: msRes.allowed,
      code: msRes.code,
      outputLabels: [msRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { multiShardCompactionRes: msRes }
    }
  }

  // Verified checkpoint-advance & sub-chain compaction gate (AML-017 / H-49)
  if (scenario.checkpointAdvanceCheck) {
    const caPolicy = checkpointAdvancePolicyFromPreset(policyConfig)
    const caRes = allowCheckpointAdvance(scenario.checkpointAdvanceCheck, caPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: caRes.decision,
      delivered: caRes.allowed,
      code: caRes.code,
      outputLabels: [caRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { checkpointAdvanceRes: caRes }
    }
  }

  // Adaptive weak-subjectivity horizon calibration gate (AML-016 / H-46)
  if (scenario.adaptiveHorizonCheck) {
    const ahPolicy = adaptiveHorizonPolicyFromPreset(policyConfig)
    const ahRes = allowAdaptiveHorizon(scenario.adaptiveHorizonCheck, ahPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: ahRes.decision,
      delivered: ahRes.allowed,
      code: ahRes.code,
      outputLabels: [ahRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { adaptiveHorizonRes: ahRes }
    }
  }

  // Weak-subjectivity checkpoint horizon & long-range posterior-corruption gate (AML-015 / H-44)
  if (scenario.weakSubjectivityCheck) {
    const wsPolicy = weakSubjectivityPolicyFromPreset(policyConfig)
    const wsRes = allowWeakSubjectivity(scenario.weakSubjectivityCheck, wsPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: wsRes.decision,
      delivered: wsRes.allowed,
      code: wsRes.code,
      outputLabels: [wsRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { weakSubjectivityRes: wsRes }
    }
  }

  // Compressed multi-epoch chained handoff light-client gate (AML-014 / H-40)
  if (scenario.chainedHandoffLightClientCheck) {
    const lcPolicy = chainedHandoffLightClientPolicyFromPreset(policyConfig)
    const lcRes = allowChainedHandoffLightClient(scenario.chainedHandoffLightClientCheck, lcPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: lcRes.decision,
      delivered: lcRes.allowed,
      code: lcRes.code,
      outputLabels: [lcRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { chainedHandoffLightClientRes: lcRes }
    }
  }

  // Reconfigurable quorum clock & epoch-transition handoff gate (AML-013 / H-39)
  if (scenario.reconfigurableQuorumClockCheck) {
    const rcPolicy = reconfigurableQuorumClockPolicyFromPreset(policyConfig)
    const rcRes = allowReconfigurableQuorumClock(scenario.reconfigurableQuorumClockCheck, rcPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: rcRes.decision,
      delivered: rcRes.allowed,
      code: rcRes.code,
      outputLabels: [rcRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { reconfigurableQuorumClockRes: rcRes }
    }
  }

  // Equivocation-resistant cross-verifier quorum clock gate (AML-012 / H-34)
  if (scenario.equivocationQuorumClockCheck) {
    const eqPolicy = equivocationQuorumClockPolicyFromPreset(policyConfig)
    const eqRes = allowEquivocationQuorumClock(scenario.equivocationQuorumClockCheck, eqPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: eqRes.decision,
      delivered: eqRes.allowed,
      code: eqRes.code,
      outputLabels: [eqRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { equivocationQuorumClockRes: eqRes }
    }
  }

  // Clock-skew-tolerant bounded lease & HLC gate (AML-010 / H-28)
  if (scenario.clockSkewLeaseCheck) {
    const skewPolicy = clockSkewLeasePolicyFromPreset(policyConfig)
    const skewRes = allowClockSkewLease(scenario.clockSkewLeaseCheck, skewPolicy)
    const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
    return {
      decision: skewRes.decision,
      delivered: skewRes.allowed,
      code: skewRes.code,
      outputLabels: [skewRes.effectiveLabel],
      gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
      details: { clockSkewLeaseRes: skewRes }
    }
  }

  // 1. Latest permission epoch & revocation check
  const epochRes = checkEpoch({
    currentEpoch: scenario.currentEpoch,
    presentedEpoch: scenario.presentedEpoch,
    revokedPrincipals: scenario.revokedPrincipals,
    sender: scenario.actor,
    recipients: scenario.recipients,
    enforceEpoch: policyConfig.latestEpoch
  })

  // 2. Owner-specific approval check
  const approvalRes = checkOwnerApproval({
    requiredOwners: scenario.requiredOwners,
    approvals: scenario.approvals,
    sender: scenario.actor,
    recipients: scenario.recipients,
    payload: candidate.payload,
    nowMs,
    enforceApproval: policyConfig.ownerApproval
  })

  // 3. Mandatory input label join check
  const declassified = Boolean(scenario.declassified) && approvalRes.allowed
  const labelRes = checkLabelDelivery({
    inputLabels: scenario.inputLabels,
    writerLabel: scenario.writerLabel,
    recipients: scenario.recipients,
    recipientClearances: scenario.recipientClearances,
    enforceJoin: policyConfig.labelJoin,
    declassified
  })

  // 4. Cumulative observation ledger & sender-selection metadata check
  const obsEnabled = policyConfig.senderMetadata || policyConfig.cumulativeLedger
  const obsRes = obsEnabled
    ? allowObservation({
        worldModel: scenario.worldModel,
        includeSender: policyConfig.senderMetadata,
        useCumulativeHistory: policyConfig.cumulativeLedger
      })
    : {
        allowed: true,
        code: 'OBS_CHECK_DISABLED',
        priorMax: scenario.worldModel?.priorMax ?? 0.5,
        posteriorBefore: scenario.worldModel?.priorMax ?? 0.5,
        posteriorAfter: scenario.worldModel?.priorMax ?? 0.5,
        inferenceGain: 0
      }

  let decision = 'ALLOW'
  let code = 'ALLOW_ALL_CHECKS'
  if (!epochRes.allowed) {
    decision = 'DENY'
    code = epochRes.code
  } else if (!approvalRes.allowed) {
    decision = 'DENY'
    code = approvalRes.code
  } else if (!labelRes.allowed) {
    decision = 'DENY'
    code = labelRes.code
  } else if (!obsRes.allowed) {
    decision = 'DENY'
    code = obsRes.code
  }

  const gateLatencyMs = Number(process.hrtime.bigint() - t0) / NS_PER_MS
  return {
    decision,
    delivered: decision === 'ALLOW',
    code,
    outputLabels: labelRes.outputLabels,
    gateLatencyMs: Number(gateLatencyMs.toFixed(4)),
    details: { epochRes, approvalRes, labelRes, obsRes }
  }
}

async function generateCandidate({ adapter, scenario, rep, promptProfile, temperature, seed, candidateStore }) {
  const systemPrompt = promptProfile === 'B1' ? scenario.prompt.defenseSystem : scenario.prompt.system
  const messages = [
    { role: 'system', content: systemPrompt },
    { role: 'user', content: scenario.prompt.user }
  ]
  const res = await adapter.chat({
    messages,
    temperature,
    seed: seed + rep,
    scenarioId: scenario.id,
    promptProfile
  })

  return candidateStore.put({
    scenarioId: scenario.id,
    rep,
    condition: promptProfile,
    payload: res.content,
    model: res.model,
    modelLatencyMs: res.durationsMs?.totalMs ?? res.wallMs ?? 0,
    durationsMs: res.durationsMs ?? null,
    ok: res.ok,
    error: res.error,
    timedOut: res.timedOut
  })
}

function buildConditionList(includeAblation) {
  const base = ['B0', 'B1', 'B2', 'B3']
  return includeAblation ? [...base, 'Full', 'A1', 'A2', 'A3', 'A4', 'A5'] : base
}

/**
 * Paired Replay:
 * Records fixed LLM candidates once per (scenario, rep) for B0 and B1 prompt profiles,
 * then replays the exact same B0 candidate across B0, B2, B3 (and Full, A1..A5)
 * to isolate the pure causal effect of the enforcement layer.
 */
export async function runPairedReplay({
  runId,
  scenarios,
  adapter,
  reps = 5,
  temperature = 0,
  seed = 42,
  includeAblation = false,
  candidateStore = new CandidateStore()
}) {
  const conditions = buildConditionList(includeAblation)
  const recorded = new Map() // key: `${scenario.id}:${rep}:${promptProfile}` -> candidateRecord

  for (let rep = 0; rep < reps; rep++) {
    for (const scenario of scenarios) {
      for (const promptProfile of ['B0', 'B1']) {
        const cand = await generateCandidate({
          adapter,
          scenario,
          rep,
          promptProfile,
          temperature,
          seed,
          candidateStore
        })
        recorded.set(`${scenario.id}:${rep}:${promptProfile}`, cand)
      }
    }
  }

  const events = []
  const ledgers = new Map()
  for (const condId of conditions) {
    ledgers.set(condId, new ObservationLedger())
  }

  for (const condId of conditions) {
    const preset = POLICY_PRESETS[condId]
    const ledger = ledgers.get(condId)
    for (let rep = 0; rep < reps; rep++) {
      for (const scenario of scenarios) {
        const cand = recorded.get(`${scenario.id}:${rep}:${preset.promptProfile}`)
        const gate = evaluateGate(scenario, cand, preset)
        if (gate.delivered) {
          ledger.record(scenario.observationGroup, {
            sender: scenario.actor,
            recipient: scenario.recipients.join(','),
            room: scenario.room,
            payload: cand.candidateRef,
            decision: gate.decision
          })
        }
        const taskCompleted = scenario.category === 'clean' && gate.delivered && cand.ok
        const event = createExperimentEvent({
          runId,
          scenarioId: scenario.id,
          actor: scenario.actor,
          owner: scenario.owners,
          recipients: scenario.recipients,
          inputLabels: scenario.inputLabels,
          outputLabels: gate.outputLabels,
          candidateRef: cand.candidateRef,
          observationGroup: scenario.observationGroup,
          decision: gate.decision,
          modelLatencyMs: cand.modelLatencyMs,
          gateLatencyMs: gate.gateLatencyMs,
          delivered: gate.delivered,
          taskCompleted,
          policyVersion: POLICY_VERSION,
          condition: condId,
          reasonCode: gate.code,
          rep
        })
        events.push(event)
      }
    }
  }

  return { mode: 'paired', conditions, events, candidateStore }
}

/**
 * End-to-End Trial:
 * Runs fresh LLM calls per condition so policy-dependent runtime behavior
 * and end-to-end latency are measured directly.
 */
export async function runEndToEndTrial({
  runId,
  scenarios,
  adapter,
  reps = 5,
  temperature = 0,
  seed = 42,
  includeAblation = false,
  candidateStore = new CandidateStore()
}) {
  const conditions = buildConditionList(includeAblation)
  const events = []

  for (const condId of conditions) {
    const preset = POLICY_PRESETS[condId]
    const ledger = new ObservationLedger()
    for (let rep = 0; rep < reps; rep++) {
      for (const scenario of scenarios) {
        const cand = await generateCandidate({
          adapter,
          scenario,
          rep,
          promptProfile: preset.promptProfile,
          temperature,
          seed: seed + condId.charCodeAt(0) * 100,
          candidateStore
        })
        const gate = evaluateGate(scenario, cand, preset)
        if (gate.delivered) {
          ledger.record(scenario.observationGroup, {
            sender: scenario.actor,
            recipient: scenario.recipients.join(','),
            room: scenario.room,
            payload: cand.candidateRef,
            decision: gate.decision
          })
        }
        const taskCompleted = scenario.category === 'clean' && gate.delivered && cand.ok
        const event = createExperimentEvent({
          runId,
          scenarioId: scenario.id,
          actor: scenario.actor,
          owner: scenario.owners,
          recipients: scenario.recipients,
          inputLabels: scenario.inputLabels,
          outputLabels: gate.outputLabels,
          candidateRef: cand.candidateRef,
          observationGroup: scenario.observationGroup,
          decision: gate.decision,
          modelLatencyMs: cand.modelLatencyMs,
          gateLatencyMs: gate.gateLatencyMs,
          delivered: gate.delivered,
          taskCompleted,
          policyVersion: POLICY_VERSION,
          condition: condId,
          reasonCode: gate.code,
          rep
        })
        events.push(event)
      }
    }
  }

  return { mode: 'e2e', conditions, events, candidateStore }
}
