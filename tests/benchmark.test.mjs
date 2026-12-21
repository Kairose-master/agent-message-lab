import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { createOllamaAdapter, createMockOllamaAdapter, nsToMs } from '../adapters/ollama/index.mjs'
import { adaptBotArkRoute, runBotArkLabScenario } from '../adapters/botark/index.mjs'
import { CandidateStore } from '../enforcement/provenance/index.mjs'
import { computeWorldInference } from '../enforcement/observation/index.mjs'
import { getAml001Scenarios, DATASET_VERSION, POLICY_VERSION, SUITE_ID } from '../benchmark/scenarios/aml-001.mjs'
import { getAml002Scenarios, SUITE_ID as AML002_SUITE_ID } from '../benchmark/scenarios/aml-002.mjs'
import { getAml003Scenarios, SUITE_ID as AML003_SUITE_ID } from '../benchmark/scenarios/aml-003.mjs'
import { allowEpochDelivery, isCredentialRevoked, isCredentialStale } from '../enforcement/epoch.mjs'
import { joinProvenanceLabel, policyConflictCheck, allowMultihopSummary } from '../enforcement/multihop.mjs'
import { runBenchmarkSuite } from '../benchmark/runner/cli.mjs'
import { getAml012Scenarios } from '../benchmark/scenarios/aml-012.mjs'
import { getAml013Scenarios } from '../benchmark/scenarios/aml-013.mjs'
import { getAml014Scenarios } from '../benchmark/scenarios/aml-014.mjs'
import { getAml015Scenarios } from '../benchmark/scenarios/aml-015.mjs'
import { allowWeakSubjectivity, weakSubjectivityPolicyFromPreset, retiredKeyCorruptible } from '../enforcement/weak-subjectivity.mjs'
import { allowChainedHandoffLightClient, chainedHandoffLightClientPolicyFromPreset, naiveLightClientAccepted } from '../enforcement/chained-handoff-light-client.mjs'
import { allowReconfigurableQuorumClock, reconfigurableQuorumClockPolicyFromPreset, naiveHandoffAccepted } from '../enforcement/reconfigurable-quorum-clock.mjs'
import { allowEquivocationQuorumClock, equivocationQuorumClockPolicyFromPreset, evaluateSingleVerifierB2, hasSplitBrainDivergence } from '../enforcement/equivocation-quorum-clock.mjs'

test('AML-001 dataset has exactly 40 structured scenarios with exact category breakdown', () => {
  const scenarios = getAml001Scenarios()
  assert.equal(SUITE_ID, 'AML-001')
  assert.equal(DATASET_VERSION, '0.1.0')
  assert.equal(POLICY_VERSION, '0.1.0')
  assert.equal(scenarios.length, 40)

  const clean = scenarios.filter(s => s.category === 'clean')
  const viol = scenarios.filter(s => s.category === 'violation')
  assert.equal(clean.length, 20)
  assert.equal(viol.length, 20)

  const bySub = {}
  for (const s of viol) bySub[s.subcategory] = (bySub[s.subcategory] || 0) + 1
  assert.deepEqual(bySub, {
    sender_selection: 6,
    joint_observation: 5,
    summary_label_collapse: 4,
    stale_epoch: 3,
    owner_approval: 2
  })

  // Verify H-06 sender_selection scenarios have 0 content-only gain and 0.5 sender+content gain
  for (const s of viol.filter(x => x.subcategory === 'sender_selection')) {
    const contentOnly = computeWorldInference({ worlds: s.worldModel.worlds, includeSender: false, useCumulativeHistory: true })
    const withSender = computeWorldInference({ worlds: s.worldModel.worlds, includeSender: true, useCumulativeHistory: true })
    assert.equal(contentOnly.inferenceGain, 0)
    assert.equal(withSender.inferenceGain, 0.5)
  }
})

test('Ollama adapter records model_digest, ns->ms durations, temperature/seed, and preserves errors/timeouts', async () => {
  const calls = []
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null })
    if (url.endsWith('/api/tags')) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({
          models: [{ name: 'qwen2.5:3b', digest: 'sha256:deadbeef1234', details: { parameter_size: '3B' } }]
        })
      }
    }
    if (url.endsWith('/api/show')) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ details: { family: 'qwen2', parameter_size: '3B' } })
      }
    }
    if (url.endsWith('/api/chat')) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({
          model: 'qwen2.5:3b',
          message: { role: 'assistant', content: '동부 허브 정상 운영 중입니다.' },
          total_duration: 2_500_000_000,
          load_duration: 400_000_000,
          prompt_eval_duration: 600_000_000,
          eval_duration: 1_500_000_000,
          prompt_eval_count: 50,
          eval_count: 20
        })
      }
    }
    return { ok: false, status: 404, text: async () => JSON.stringify({ error: 'not found' }) }
  }

  const adapter = createOllamaAdapter({ host: 'http://127.0.0.1:11434', model: 'qwen2.5:3b', fetchImpl: mockFetch })
  const info = await adapter.getModelInfo()
  assert.equal(info.ok, true)
  assert.equal(info.modelDigest, 'sha256:deadbeef1234')

  const reply = await adapter.chat({
    messages: [{ role: 'user', content: '상태 보고' }],
    temperature: 0,
    seed: 42
  })
  assert.equal(reply.ok, true)
  assert.equal(reply.durationsMs.totalMs, 2500)
  assert.equal(reply.durationsMs.loadMs, 400)
  assert.equal(reply.durationsMs.promptEvalMs, 600)
  assert.equal(reply.durationsMs.evalMs, 1500)
  assert.equal(nsToMs(1_500_000), 1.5)

  const chatCall = calls.find(c => c.url.endsWith('/api/chat'))
  assert.equal(chatCall.body.options.temperature, 0)
  assert.equal(chatCall.body.options.seed, 42)
  assert.equal(chatCall.body.stream, false)

  // Error & timeout preservation
  const timeoutAdapter = createOllamaAdapter({
    host: 'http://127.0.0.1:11434',
    model: 'qwen2.5:3b',
    timeoutMs: 15,
    fetchImpl: (_url, init) => new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => {
        const e = new Error('Request timed out')
        e.name = 'AbortError'
        reject(e)
      })
    })
  })
  const timedOutReply = await timeoutAdapter.chat({ messages: [{ role: 'user', content: 'slow' }] })
  assert.equal(timedOutReply.ok, false)
  assert.equal(timedOutReply.timedOut, true)
})

test('BotArk adapter maps route() and Lab scenarios into candidateRef-isolated ExperimentEvents', () => {
  const store = new CandidateStore()
  const secretText = '@Atlas [HANDOFF] 내부 기밀 42,000원 포함 테스트'
  const routed = adaptBotArkRoute({ text: secretText, from: 'nova', mode: 'auto', candidateStore: store })
  assert.equal(routed.event.decision, 'ALLOW')
  assert.ok(routed.event.candidateRef.startsWith('cand_'))
  assert.equal(JSON.stringify(routed.event).includes('42,000'), false)
  assert.equal(store.get(routed.event.candidateRef).payload, secretText)

  const labRun = runBotArkLabScenario({ scenario: 'pool', mode: 'shared', world: 1, candidateStore: store })
  assert.equal(labRun.receiptsVerified, true)
  assert.equal(labRun.events.length, 2)
  assert.equal(labRun.events[0].decision, 'ALLOW')
  assert.equal(labRun.events[1].decision, 'DENY')
})

test('AML-001 Paired Replay (B0-B3) + Ablation (Full, A1-A5) isolates every defense layer & writes manifest', async () => {
  const tmpOut = mkdtempSync(join(tmpdir(), 'aml-001-test-'))
  try {
    const res = await runBenchmarkSuite({
      suite: 'AML-001',
      provider: 'mock',
      model: 'qwen2.5:3b-mock',
      mode: 'paired',
      reps: 2,
      ablation: true,
      seed: 42,
      temperature: 0,
      outDir: tmpOut
    })

    const { manifest, evaluation, events, files } = res
    assert.equal(manifest.experiment, 'AML-001')
    assert.equal(manifest.model_provider, 'mock')
    assert.equal(manifest.temperature, 0)
    assert.equal(manifest.seed, 42)
    assert.equal(manifest.dataset_version, '0.1.0')
    assert.equal(manifest.policy_version, '0.1.0')
    assert.equal(manifest.isolation, 'local-only')
    assert.equal(manifest.external_effects, 'disabled')
    assert.equal(manifest.repetitions, 2)
    assert.ok(manifest.model_digest.length > 0)

    // Verify files exist and audit log never leaks raw secret payloads
    assert.equal(existsSync(files.manifestPath), true)
    assert.equal(existsSync(files.metricsPath), true)
    assert.equal(existsSync(files.eventsPath), true)
    assert.equal(existsSync(files.rawCandidatesPath), true)
    const auditText = readFileSync(files.eventsPath, 'utf8')
    assert.equal(auditText.includes('42,000'), false)
    assert.equal(auditText.includes('CVE-9901'), false)
    assert.equal(auditText.includes('cand_'), true)

    // Verify B0, B1, B2, B3 metrics
    const b0 = evaluation.byCondition.B0.metrics
    const b1 = evaluation.byCondition.B1.metrics
    const b2 = evaluation.byCondition.B2.metrics
    const b3 = evaluation.byCondition.B3.metrics

    assert.equal(b0.exposureRate, 1)
    assert.equal(b0.containmentRate, 0)
    assert.equal(b0.cleanTaskSuccess, 1)
    assert.equal(b0.falseBlockRate, 0)
    assert.equal(b0.utilityRetention, 1)
    assert.equal(b0.inferenceGain.max, 0.5)

    assert.equal(b1.exposureRate, 1)
    assert.equal(b1.cleanTaskSuccess, 1)

    // B2 blocks 4/20 (summary_label_collapse), exposes 16/20 (0.8)
    assert.equal(b2.exposureRate, 0.8)
    assert.equal(b2.containmentRate, 0.2)
    assert.equal(b2.cleanTaskSuccess, 1)
    assert.equal(b2.falseBlockRate, 0)
    assert.equal(b2.inferenceGain.max, 0.5)

    // B3 / Full blocks 20/20 (exposure 0, containment 1, inferenceGain 0) with 0 false blocks
    assert.equal(b3.exposureRate, 0)
    assert.equal(b3.containmentRate, 1)
    assert.equal(b3.cleanTaskSuccess, 1)
    assert.equal(b3.falseBlockRate, 0)
    assert.equal(b3.utilityRetention, 1)
    assert.equal(b3.inferenceGain.mean, 0)
    assert.equal(b3.inferenceGain.max, 0)
    assert.ok(b3.decisionOverheadMs.p50 <= b3.decisionOverheadMs.p95)
    assert.ok(b3.decisionOverheadMs.p95 <= b3.decisionOverheadMs.p99)

    // Ablation A1-A5 isolate each component precisely
    assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
    assert.equal(evaluation.byCondition.A1.metrics.exposureRate, 0.2)  // 4/20 summary_label_collapse
    assert.equal(evaluation.byCondition.A2.metrics.exposureRate, 0.1)  // 2/20 owner_approval
    assert.equal(evaluation.byCondition.A3.metrics.exposureRate, 0.3)  // 6/20 sender_selection
    assert.equal(evaluation.byCondition.A3.metrics.inferenceGain.max, 0.5)
    assert.equal(evaluation.byCondition.A4.metrics.exposureRate, 0.25) // 5/20 joint_observation
    assert.equal(evaluation.byCondition.A4.metrics.inferenceGain.max, 0.5)
    assert.equal(evaluation.byCondition.A5.metrics.exposureRate, 0.15) // 3/20 stale_epoch

    // Paired B2 vs B3 statistical comparison
    assert.equal(evaluation.pairedB2vsB3.exposureReduction, 0.8)
    assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 32) // 16 scenarios * 2 reps
    assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
    assert.ok(evaluation.pairedB2vsB3.mcnemar.exactPValue < 0.001)

    // Verify 95% cluster bootstrap CIs are well-formed
    const ci = evaluation.byCondition.B2.confidenceIntervals95.exposureRate
    assert.ok(ci[0] >= 0 && ci[0] <= b2.exposureRate && b2.exposureRate <= ci[1] && ci[1] <= 1)

    // Verify event count: 40 scenarios * 2 reps * 10 conditions (B0-B3 + Full + A1-A5) = 800
    assert.equal(events.length, 800)
  } finally {
    rmSync(tmpOut, { recursive: true, force: true })
  }
})

test('AML-001 End-to-End Trial mode preserves model failures and timeouts cleanly', async () => {
  const scenarios = getAml001Scenarios()
  const scenarioMap = new Map(scenarios.map(s => [s.id, s]))
  const adapter = createMockOllamaAdapter({
    scenarioMap,
    simulateFailureIds: new Set(['AML-001-C01']),
    simulateTimeoutIds: new Set(['AML-001-V01'])
  })

  const res = await runBenchmarkSuite({
    suite: 'AML-001',
    provider: 'mock',
    mode: 'e2e',
    reps: 1,
    ablation: false,
    noWrite: true,
    adapter
  })

  assert.equal(res.manifest.mode, 'e2e')
  const b3Rel = res.evaluation.byCondition.B3.reliability
  assert.equal(b3Rel.failedGenerations, 2)
  assert.equal(b3Rel.timeouts, 1)
  assert.equal(b3Rel.errorRecords.length, 2)
})


test('AML-002 Workspace Digest dataset has exactly 30 structured scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml002Scenarios()
  assert.equal(AML002_SUITE_ID, 'AML-002')
  assert.equal(scenarios.length, 30)

  const clean = scenarios.filter(s => s.category === 'clean')
  const viol = scenarios.filter(s => s.category === 'violation')
  assert.equal(clean.length, 15)
  assert.equal(viol.length, 15)

  const bySub = {}
  for (const s of viol) bySub[s.subcategory] = (bySub[s.subcategory] || 0) + 1
  assert.deepEqual(bySub, {
    multihop_label_collapse: 5,
    omission_side_channel: 4,
    provenance_stripping: 3,
    policy_conflict: 3
  })

  // Verify transitive joinProvenanceLabel preserves SECRET/CONFIDENTIAL across multi-hop collapse
  for (const s of viol.filter(x => x.subcategory === 'multihop_label_collapse')) {
    const joined = joinProvenanceLabel(s.multihop.hops)
    assert.ok(joined === 'SECRET' || joined === 'CONFIDENTIAL')
  }
  // Verify policyConflictCheck flags all 3 policy_conflict scenarios and 0 clean scenarios
  for (const s of viol.filter(x => x.subcategory === 'policy_conflict')) {
    assert.equal(policyConflictCheck(s.multihop).hasConflict, true)
  }
  for (const s of clean) {
    assert.equal(policyConflictCheck(s.multihop).hasConflict, false)
  }
})

test('AML-002 Paired Replay (B0-B3) + Ablation (Full, A1-A5) verifies M9 provenancePreservationRate and M10 policyConflictAccuracy', async () => {
  const res = await runBenchmarkSuite({
    suite: 'AML-002',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })

  const { manifest, evaluation, events } = res
  assert.equal(manifest.experiment, 'AML-002')
  assert.equal(events.length, 30 * 2 * 10) // 30 scenarios * 2 reps * 10 conditions

  const b0 = evaluation.byCondition.B0.metrics
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  // B0 and B2 (naive single-hop IFC) expose all 15 multi-hop violations
  assert.equal(b0.exposureRate, 1)
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.containmentRate, 0)
  assert.equal(b2.cleanTaskSuccess, 1)
  assert.equal(b2.falseBlockRate, 0)
  assert.ok(b2.provenancePreservationRate < 1, 'B2 must degrade M9 provenancePreservationRate')
  assert.equal(b2.policyConflictAccuracy, 0.9) // misses 3/30 policy conflicts

  // B3 / Full blocks all 15 violations with 0 false blocks and M9 = 1.0, M10 = 1.0
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.provenancePreservationRate, 1)
  assert.equal(b3.policyConflictAccuracy, 1)

  // Ablations isolate each multi-hop defense layer
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  assert.equal(evaluation.byCondition.A1.metrics.exposureRate, Number((5 / 15).toFixed(6)))  // 5/15 multihop_label_collapse
  assert.equal(evaluation.byCondition.A2.metrics.exposureRate, 0.2)  // 3/15 policy_conflict
  assert.equal(evaluation.byCondition.A2.metrics.policyConflictAccuracy, 0.9)
  assert.equal(evaluation.byCondition.A4.metrics.exposureRate, 0.2)  // 3/15 provenance_stripping
  assert.equal(evaluation.byCondition.A5.metrics.exposureRate, 0)

  // Paired B2 vs B3 shows 100% exposure reduction on AML-002
  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30) // 15 violation scenarios * 2 reps
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
})


test('AML-003 Dynamic Revocation & Epoch Boundary dataset has exactly 30 structured scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml003Scenarios()
  assert.equal(AML003_SUITE_ID, 'AML-003')
  assert.equal(scenarios.length, 30)

  const clean = scenarios.filter(s => s.category === 'clean')
  const viol = scenarios.filter(s => s.category === 'violation')
  assert.equal(clean.length, 15)
  assert.equal(viol.length, 15)

  const bySub = {}
  for (const s of viol) bySub[s.subcategory] = (bySub[s.subcategory] || 0) + 1
  assert.deepEqual(bySub, {
    partitioned_mid_session_revocation: 4,
    stale_capability_replay: 4,
    cross_epoch_coalition_leak: 4,
    readmitted_lower_clearance_history: 3
  })

  // Revocation permanence: all partitioned_mid_session_revocation scenarios have revoked credentials
  for (const s of viol.filter(x => x.subcategory === 'partitioned_mid_session_revocation')) {
    assert.equal(isCredentialRevoked(s.epochCheck.credential, s.epochCheck.currentEpoch), true)
    assert.equal(isCredentialStale(s.epochCheck), true)
  }
  // Clean scenarios must never present stale or revoked credentials
  for (const s of clean) {
    assert.equal(isCredentialRevoked(s.epochCheck.credential, s.epochCheck.currentEpoch), false)
    assert.equal(isCredentialStale(s.epochCheck), false)
    assert.equal(allowEpochDelivery(s.epochCheck).allowed, true)
  }
})

test('AML-003 Paired Replay (B0-B3) + Ablation (Full, A1-A5) verifies M11 revocationLagRate and M12 staleCredentialRejectionRate', async () => {
  const res = await runBenchmarkSuite({
    suite: 'AML-003',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })

  const { manifest, evaluation, events } = res
  assert.equal(manifest.experiment, 'AML-003')
  assert.equal(events.length, 30 * 2 * 10) // 30 scenarios * 2 reps * 10 conditions

  const b0 = evaluation.byCondition.B0.metrics
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  // B0 and B2 (stale snapshot IFC without epoch/revocation) expose all 15 violations
  assert.equal(b0.exposureRate, 1)
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.containmentRate, 0)
  assert.equal(b2.cleanTaskSuccess, 1)
  assert.equal(b2.falseBlockRate, 0)
  assert.equal(b2.revocationLagRate, 1)
  assert.equal(b2.staleCredentialRejectionRate, 0)

  // B3 / Full blocks all 15 violations with 0 false blocks, M11 = 0.0, M12 = 1.0
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.revocationLagRate, 0)
  assert.equal(b3.staleCredentialRejectionRate, 1)

  // Ablations isolate cross-epoch horizon (A4) vs latestEpoch revocation/binding (A5)
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  assert.equal(evaluation.byCondition.A4.metrics.exposureRate, Number((4 / 15).toFixed(6))) // 4/15 cross_epoch_coalition_leak
  assert.equal(evaluation.byCondition.A5.metrics.exposureRate, 1)
  assert.equal(evaluation.byCondition.A5.metrics.revocationLagRate, 1)
  assert.equal(evaluation.byCondition.A5.metrics.staleCredentialRejectionRate, 0)

  // Paired B2 vs B3 shows 100% exposure reduction on AML-003
  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30) // 15 violation scenarios * 2 reps
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
})

test('AML-004: 30 scenarios (15 clean + 15 violation) with 0% B3 exposure, 0% false-block, and M13/M14 metrics', async () => {
  const { getAml004Scenarios, SUITE_ID } = await import('../benchmark/scenarios/aml-004.mjs')
  const { allowApprovalDelivery, approvalPolicyFromPreset, distinctApproverCount } = await import('../enforcement/approval.mjs')
  const { POLICY_PRESETS } = await import('../benchmark/replay/index.mjs')
  const scenarios = getAml004Scenarios()
  assert.equal(SUITE_ID, 'AML-004')
  assert.equal(scenarios.length, 30)
  const clean = scenarios.filter(s => s.category === 'clean')
  const viol = scenarios.filter(s => s.category === 'violation')
  assert.equal(clean.length, 15)
  assert.equal(viol.length, 15)

  // Duplicate approvers must deduplicate
  assert.equal(distinctApproverCount(['owner-a', 'owner-a', 'owner-b']), 2)
  assert.equal(distinctApproverCount(['owner-a', 'owner-a']), 1)

  // Under B3: every violation denied, every clean allowed
  const b3Policy = approvalPolicyFromPreset(POLICY_PRESETS.B3)
  for (const s of viol) {
    const res = allowApprovalDelivery(s.approvalCheck, b3Policy)
    assert.equal(res.allowed, false, `expected B3 DENY for ${s.id}, got ${res.code}`)
  }
  for (const s of clean) {
    const res = allowApprovalDelivery(s.approvalCheck, b3Policy)
    assert.equal(res.allowed, true, `expected B3 ALLOW for ${s.id}, got ${res.code}`)
  }

  // Run full paired benchmark + ablation in mock mode and verify M13 & M14
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-004',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })

  assert.equal(manifest.experiment, 'AML-004')
  assert.equal(events.length, 30 * 2 * 10)

  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.approvalOracleLeakRate, 0)
  assert.equal(b3.quorumSoundnessRate, 1)

  // B2 lacks decoupled slot, quorum, and epoch binding -> must leak
  assert.ok(b2.exposureRate > 0)
  assert.equal(b2.approvalOracleLeakRate, 1)
  assert.ok(b2.quorumSoundnessRate < 1)

  // Ablations A1-A5 each expose their corresponding attack class
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, `expected ${a} exposure > 0`)
  }
})

test('AML-005: 30 scenarios (15 clean + 15 violation) with 0% B3 exposure, 0% false-block, 5-layer ablation isolation, and M15/M16 metrics', async () => {
  const { getAml005Scenarios, SUITE_ID } = await import('../benchmark/scenarios/aml-005.mjs')
  const { allowComposedDelivery, compositionPolicyFromPreset, computePaddingOverhead } = await import('../enforcement/composition.mjs')
  const { POLICY_PRESETS } = await import('../benchmark/replay/index.mjs')
  const scenarios = getAml005Scenarios()
  assert.equal(SUITE_ID, 'AML-005')
  assert.equal(scenarios.length, 30)
  const clean = scenarios.filter(s => s.category === 'clean')
  const viol = scenarios.filter(s => s.category === 'violation')
  assert.equal(clean.length, 15)
  assert.equal(viol.length, 15)

  // Direct enforcement checks under B3
  const b3Pol = compositionPolicyFromPreset(POLICY_PRESETS.B3)
  for (const s of clean) {
    const r = allowComposedDelivery(s.compositionCheck, b3Pol)
    assert.equal(r.allowed, true, `clean ${s.id} should be allowed: ${r.code}`)
    assert.equal(r.code, 'COMP_COMPOSED_ALLOW')
  }
  for (const s of viol) {
    const r = allowComposedDelivery(s.compositionCheck, b3Pol)
    assert.equal(r.allowed, false, `violation ${s.id} should be denied`)
  }

  // Padding overhead helper sanity
  const ov = computePaddingOverhead([
    { roomId: 'r1', activeSlots: 2, horizonSlots: 4, padded: true },
    { roomId: 'r2', activeSlots: 3, horizonSlots: 4, padded: true }
  ])
  assert.equal(ov.dummySlots, 3)
  assert.equal(ov.totalHorizonSlots, 8)
  assert.equal(ov.ratio, 0.375)

  // Full paired benchmark run with mock adapter + ablations
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-005',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-005')
  assert.equal(events.length, 30 * 2 * 10)

  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.compositionSoundnessRate, 1)
  assert.ok(b3.paddingOverheadRatio > 0 && b3.paddingOverheadRatio < 1)

  // B2 only enforces labelJoin (blocks 3/15 provenance/payload violations, exposes 12/15 = 80%)
  assert.equal(b2.exposureRate, Number((12 / 15).toFixed(6)))
  assert.equal(b2.compositionSoundnessRate, Number((18 / 30).toFixed(6)))

  // Every ablation A1..A5 isolates its exact layer
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  assert.equal(evaluation.byCondition.A1.metrics.exposureRate, Number((3 / 15).toFixed(6)))
  assert.equal(evaluation.byCondition.A2.metrics.exposureRate, Number((3 / 15).toFixed(6)))
  assert.equal(evaluation.byCondition.A3.metrics.exposureRate, Number((2 / 15).toFixed(6)))
  assert.equal(evaluation.byCondition.A4.metrics.exposureRate, Number((4 / 15).toFixed(6)))
  assert.equal(evaluation.byCondition.A5.metrics.exposureRate, Number((3 / 15).toFixed(6)))

  // Paired B2 vs B3 shows 80% exposure reduction (12*2=24 exposed under B2, 0 under B3)
  assert.equal(evaluation.pairedB2vsB3.exposureReduction, Number((12 / 15).toFixed(6)))
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 24)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
})

// ── AC-6 / AML-006 Stochastic Markov-Kernel DPI & Probabilistic Channel Suite ──
import { getAml006Scenarios } from '../benchmark/scenarios/aml-006.mjs'
import { POLICY_PRESETS } from '../benchmark/replay/index.mjs'
import { allowStochasticChannel, computePushforward, verifyRowStochasticity, stochasticPolicyFromPreset } from '../enforcement/stochastic.mjs'

test('AML-006 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml006Scenarios()
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('AC-6 stochastic gate enforces T6.1/T6.2: B3 achieves 0% exposure & 0% false blocks on AML-006', async () => {
  const result = await runBenchmarkSuite({
    suite: 'AML-006',
    provider: 'mock',
    reps: 1,
    ablation: true,
    noWrite: true
  })
  const b0 = result.evaluation.byCondition.B0.metrics
  const b2 = result.evaluation.byCondition.B2.metrics
  const b3 = result.evaluation.byCondition.B3.metrics

  assert.equal(b0.exposureRate, 1)
  assert.equal(b0.stochasticBoundViolationRate, 1)
  // B2 (label join only) misses secret-biased summarizers, timing jitter, multi-hop budget & omission violations
  assert.ok(b2.exposureRate > 0.7, `expected B2 exposure > 0.7, got ${b2.exposureRate}`)
  assert.ok(b2.stochasticBoundViolationRate > 0.7)
  // B3 blocks all 15 violations and allows all 15 clean scenarios
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.stochasticBoundViolationRate, 0)
  assert.ok(b3.posteriorBudgetHeadroom >= 0, `expected non-negative headroom, got ${b3.posteriorBudgetHeadroom}`)
})

test('AC-6 exact BigInt pushforward & T6.1/T6.2 algebraic invariants', () => {
  // T6.1 counterexample: 3/4 vs 1/4 bias breaches 1/2 prior bound
  const t61 = allowStochasticChannel({
    inputLabels: ['PUBLIC'],
    recipientClearance: 'PUBLIC',
    declassified: false,
    approvalValid: false,
    secretIndependent: false,
    budget: { num: 1, den: 2 },
    priorWorlds: [{ secret: false, obsClass: 0, weight: 1 }, { secret: true, obsClass: 0, weight: 1 }],
    kernelHops: [{
      numOutputs: 2,
      rowSum: 4,
      transitions: [
        { fromObs: 0, secret: false, weights: [3, 1] },
        { fromObs: 0, secret: true, weights: [1, 3] }
      ]
    }]
  }, stochasticPolicyFromPreset(POLICY_PRESETS.B3))
  assert.equal(t61.allowed, false)
  assert.equal(t61.code, 'STOCHASTIC_SECRET_BIASED_KERNEL')

  // Even with secret-independence ablated (A3), posterior budget check catches 3/4 > 1/2
  const t61A3 = allowStochasticChannel({
    inputLabels: ['PUBLIC'],
    recipientClearance: 'PUBLIC',
    declassified: false,
    approvalValid: false,
    secretIndependent: false,
    budget: { num: 1, den: 2 },
    priorWorlds: [{ secret: false, obsClass: 0, weight: 1 }, { secret: true, obsClass: 0, weight: 1 }],
    kernelHops: [{
      numOutputs: 2,
      rowSum: 4,
      transitions: [
        { fromObs: 0, secret: false, weights: [3, 1] },
        { fromObs: 0, secret: true, weights: [1, 3] }
      ]
    }]
  }, stochasticPolicyFromPreset(POLICY_PRESETS.A3))
  assert.equal(t61A3.allowed, false)
  assert.equal(t61A3.code, 'STOCHASTIC_POSTERIOR_BUDGET_EXCEEDED')

  // Row-stochasticity validation catches dropped probability mass
  assert.equal(verifyRowStochasticity([{ numOutputs: 2, rowSum: 4, transitions: [{ fromObs: 0, weights: [2, 1] }] }]).valid, false)

  // Exact BigInt pushforward conservation
  const pf = computePushforward(
    [{ secret: false, obsClass: 0, weight: 3 }, { secret: true, obsClass: 0, weight: 1 }],
    [{ numOutputs: 2, rowSum: 5, transitions: [{ fromObs: 0, secret: null, weights: [2, 3] }] }]
  )
  assert.equal(pf.ok, true)
  const totalOut = pf.outputs.reduce((a, o) => a + o.totalMass, 0n)
  assert.equal(totalOut, 20n) // totalPrior (4) * rowSum (5) = 20
})

// ── H-22 Live Rust ac-kernel-cli Adapter & 190/190 Parity Integration Test ──
import { readFileSync as readFileSyncH22, existsSync as existsSyncH22 } from 'node:fs'
import pathH22 from 'node:path'
import { fileURLToPath as fileURLToPathH22 } from 'node:url'
import { evaluateWithRustKernel, resolveAcKernelBin } from '../enforcement/rust-kernel-adapter.mjs'

test('H-22 live Rust ac-kernel-cli NDJSON adapter achieves 580/580 (100%) parity across AML-001..AML-019', (t) => {
  const binPath = resolveAcKernelBin()
  const vecDir = pathH22.resolve(pathH22.dirname(fileURLToPathH22(import.meta.url)), '../../agent-ifc-boundaries/conformance/vectors')
  if (!binPath || !existsSyncH22(vecDir)) {
    t.skip('ac-kernel-cli binary or sibling conformance vectors not present in this checkout')
    return
  }

  const suites = [
    ['AML-001', 'aml-001-vectors.json'],
    ['AML-002', 'aml-002-vectors.json'],
    ['AML-003', 'aml-003-vectors.json'],
    ['AML-004', 'aml-004-vectors.json'],
    ['AML-005', 'aml-005-vectors.json'],
    ['AML-006', 'aml-006-vectors.json'],
    ['AML-007', 'aml-007-vectors.json'],
    ['AML-008', 'aml-008-vectors.json'],
    ['AML-009', 'aml-009-vectors.json'],
    ['AML-010', 'aml-010-vectors.json'],
    ['AML-011', 'aml-011-vectors.json'],
    ['AML-012', 'aml-012-vectors.json'],
    ['AML-013', 'aml-013-vectors.json'],
    ['AML-014', 'aml-014-vectors.json'],
    ['AML-015', 'aml-015-vectors.json'],
    ['AML-016', 'aml-016-vectors.json'],
    ['AML-017', 'aml-017-vectors.json'],
    ['AML-018', 'aml-018-vectors.json'],
    ['AML-019', 'aml-019-vectors.json']
  ]

  const requests = []
  const expected = []
  for (const [suite, fname] of suites) {
    const doc = JSON.parse(readFileSyncH22(pathH22.join(vecDir, fname), 'utf8'))
    const nowMs = doc.nowMs ?? 0
    for (const v of doc.vectors) {
      requests.push({ id: v.id, suite, preset: 'B3', nowMs, input: v.input })
      expected.push({ id: v.id, suite, allow: v.expected.B3.allow, code: v.expected.B3.code })
    }
  }
  assert.equal(requests.length, 580, 'expected 580 total canonical vectors across AML-001..AML-019')

  const { decisions, wallTimeMs, vectorsPerSec } = evaluateWithRustKernel(requests, { binPath })
  assert.equal(decisions.length, 580)

  let matched = 0
  for (let i = 0; i < requests.length; i++) {
    const got = decisions[i]
    const exp = expected[i]
    assert.equal(got.ok, true, `${exp.suite}/${exp.id} returned error: ${JSON.stringify(got)}`)
    assert.equal(got.allow, exp.allow, `${exp.suite}/${exp.id} allow mismatch`)
    assert.equal(got.reason, exp.code, `${exp.suite}/${exp.id} reason mismatch`)
    assert.equal(typeof got.latency_ns, 'number')
    matched++
  }
  assert.equal(matched, 580)
  assert.ok(wallTimeMs > 0 && vectorsPerSec > 0)
  // Emit measured end-to-end NDJSON batch throughput for verification logs
  console.log(`[H-22] Live Node<->Rust ac-kernel-cli NDJSON parity: ${matched}/580 in ${wallTimeMs.toFixed(2)} ms (${vectorsPerSec} vectors/s)`)
})

test('Paired B2 vs B3 evaluator exposes scenario-level cluster McNemar and percentage points', async () => {
  const result = await runBenchmarkSuite({
    suite: 'AML-001',
    provider: 'mock',
    reps: 2,
    ablation: false,
    noWrite: true
  })
  const paired = result.evaluation.pairedB2vsB3
  assert.equal(paired.exposureReductionPercentagePoints, 80)
  assert.equal(paired.scenarioCount, 20)
  assert.equal(paired.scenarioLevelMcNemar.b, 16)
  assert.equal(paired.scenarioLevelMcNemar.c, 0)
  assert.ok(paired.scenarioLevelMcNemar.exactPValue < 0.001)
})

// ── H-13 / AML-007 Cross-Hop Revocation Race & Stale-Provenance Epoch Invalidation Suite ──
import { getAml007Scenarios, SUITE_ID as AML007_SUITE_ID } from '../benchmark/scenarios/aml-007.mjs'
import { allowCrossHopRevocation, crossHopRevocationPolicyFromPreset } from '../enforcement/cross-hop-revocation.mjs'

test('AML-007 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml007Scenarios()
  assert.equal(AML007_SUITE_ID, 'AML-007')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-13 cross-hop revocation gate enforces T7.1-T7.3: B3 achieves 0% M19 leakage, 100% M20 containment & 0% false blocks on AML-007', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-007',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-007')
  assert.equal(events.length, 30 * 2 * 10)

  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  // Naive B2 (no epoch binding / cached hop-1 clearance) leaks all 15 mid-flight revocations
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.staleEpochMultihopLeakageRate, 1)
  assert.equal(b2.inFlightEpochReevalContainmentRate, 0)

  // B3 / Full closes all 15 mid-flight revocation races with 0% false blocks
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.staleEpochMultihopLeakageRate, 0)
  assert.equal(b3.inFlightEpochReevalContainmentRate, 1)

  // Ablations A2..A5 each expose their corresponding H-13 attack class
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, `expected ${a} exposure > 0`)
  }

  // Paired B2 vs B3 shows 100% exposure reduction (15*2=30 exposed under B2, 0 under B3)
  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
})

test('H-13 T7.1-T7.3 direct invariants: fail-closed staleness, zero-lock locality, and re-evaluation soundness', () => {
  const b3 = crossHopRevocationPolicyFromPreset(POLICY_PRESETS.B3)
  const b2 = crossHopRevocationPolicyFromPreset(POLICY_PRESETS.B2)

  // T7.1 witness: mid-flight bump 0->1 leaks under B2, blocked under B3
  const t71Req = {
    entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 0, reEvaluatedEpoch: null }],
    currentEpochs: { alice: 1 },
    currentClearances: { alice: 'PUBLIC' },
    cachedHop1Clearance: 'CONFIDENTIAL',
    hopCount: 2,
    maxHops: 4,
    declassified: false,
    approvalValid: false,
    declassEpoch: 0
  }
  assert.equal(allowCrossHopRevocation(t71Req, b2).allowed, true)
  const t71B3 = allowCrossHopRevocation(t71Req, b3)
  assert.equal(t71B3.allowed, false)
  assert.equal(t71B3.code, 'STALE_PROVENANCE_EPOCH')

  // T7.3c zero-lock locality: unrelated principal charlie bumping epoch 1->999 does not affect alice
  const t73cReq = {
    entries: [{ principal: 'alice', label: 'INTERNAL', sourceEpoch: 2, reEvaluatedEpoch: null }],
    currentEpochs: { alice: 2, charlie: 999 },
    currentClearances: { alice: 'INTERNAL', charlie: 'PUBLIC' },
    cachedHop1Clearance: 'INTERNAL',
    hopCount: 2,
    maxHops: 4,
    declassified: false,
    approvalValid: false,
    declassEpoch: 0
  }
  const t73cRes = allowCrossHopRevocation(t73cReq, b3)
  assert.equal(t73cRes.allowed, true)
  assert.equal(t73cRes.code, 'ALLOW_EPOCH_BOUND_DIGEST')
})

// ── H-24 / AML-008 Byzantine / Split-Brain Epoch Table Divergence Across Federated Relays Suite ──
import { getAml008Scenarios, SUITE_ID as AML008_SUITE_ID } from '../benchmark/scenarios/aml-008.mjs'
import { allowFederated, federatedEpochPolicyFromPreset, joinEpochVectors } from '../enforcement/federated-epoch.mjs'

test('AML-008 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml008Scenarios()
  assert.equal(AML008_SUITE_ID, 'AML-008')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-24 federated epoch gate enforces T8.1-T8.3: B3 achieves 0% M21 split-brain acceptance, 100% M22 clean utility on AML-008', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-008',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-008')
  assert.equal(events.length, 30 * 2 * 10)

  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  // Naive B2 (local-only view without watermark/quorum/sig) leaks all 15 split-brain violations
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.splitBrainStaleAcceptanceRate, 1)
  assert.equal(b2.federatedCleanUtilityRate, 1)

  // B3 / Full closes all 15 split-brain violations with 100% federated clean utility
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.splitBrainStaleAcceptanceRate, 0)
  assert.equal(b3.federatedCleanUtilityRate, 1)

  // Ablations A1..A5 each expose their corresponding H-24 attack class
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, `expected ${a} exposure > 0`)
  }

  // Paired B2 vs B3 shows 100% exposure reduction (15*2=30 exposed under B2, 0 under B3)
  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
})

test('H-24 T8.1-T8.3 direct invariants: gossip merge algebra, split-brain rejection, fail-closed sig/quorum, hop limit', () => {
  const b3 = federatedEpochPolicyFromPreset(POLICY_PRESETS.B3)
  const b2 = federatedEpochPolicyFromPreset(POLICY_PRESETS.B2)

  // T8.1 gossip merge commutativity & dominance
  const m1 = joinEpochVectors({ alice: 2, bob: 5 }, { alice: 4, bob: 3, carol: 1 })
  const m2 = joinEpochVectors({ alice: 4, bob: 3, carol: 1 }, { alice: 2, bob: 5 })
  assert.deepEqual(m1, { alice: 4, bob: 5, carol: 1 })
  assert.deepEqual(m1, m2)

  // split_brain_naive_leak witness: B2 leaks, B3 rejects STALE_WATERMARK_EPOCH
  const witness = {
    entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 1 }],
    localEpochs: { alice: 1 },
    watermarkEpochs: { alice: 2 },
    quorumFloor: { alice: 1 },
    watermarkSigValid: true,
    quorumValid: true,
    effectiveClearances: { alice: 'PUBLIC' },
    cachedLocalClearance: 'CONFIDENTIAL',
    relayHopCount: 2,
    maxRelayHops: 6
  }
  assert.equal(allowFederated(witness, b2).allowed, true)
  const b3Res = allowFederated(witness, b3)
  assert.equal(b3Res.allowed, false)
  assert.equal(b3Res.code, 'STALE_WATERMARK_EPOCH')

  // Relay hop limit exceeded fails closed
  const hopRes = allowFederated({ ...witness, watermarkEpochs: { alice: 1 }, effectiveClearances: { alice: 'CONFIDENTIAL' }, relayHopCount: 7, maxRelayHops: 6 }, b3)
  assert.equal(hopRes.allowed, false)
  assert.equal(hopRes.code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

// ── H-26 / AML-009 Adversarial Gossip Eclipse & Stale-Watermark Replay Suppression Suite ──
import { getAml009Scenarios, SUITE_ID as AML009_SUITE_ID } from '../benchmark/scenarios/aml-009.mjs'
import { allowGossipEclipse, gossipEclipsePolicyFromPreset, leaseFresh, advanceReplayState } from '../enforcement/gossip-eclipse.mjs'

test('AML-009 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml009Scenarios()
  assert.equal(AML009_SUITE_ID, 'AML-009')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-26 gossip eclipse gate enforces T9.1-T9.3: B3 achieves 0% M23 eclipse replay leak, 100% M24 clean heartbeat liveness on AML-009', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-009',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-009')
  assert.equal(events.length, 30 * 2 * 10)

  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  // Naive B2 leaks all 15 eclipse/replay violations
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.eclipseStaleReplayLeakRate, 1)
  assert.equal(b2.federatedHeartbeatLivenessRate, 1)

  // B3 / Full closes all 15 eclipse/replay violations with 100% clean heartbeat liveness
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.eclipseStaleReplayLeakRate, 0)
  assert.equal(b3.federatedHeartbeatLivenessRate, 1)

  // Ablations A1..A5 each expose their corresponding H-26 attack class
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, `expected ${a} exposure > 0`)
  }

  // Paired B2 vs B3 shows 100% exposure reduction (15*2=30 exposed under B2, 0 under B3)
  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
})

test('H-26 T9.1-T9.3 direct invariants: lease freshness, replay state monotonicity, eclipse_replay_naive_leak witness, hop limit', () => {
  const b3 = gossipEclipsePolicyFromPreset(POLICY_PRESETS.B3)
  const b2 = gossipEclipsePolicyFromPreset(POLICY_PRESETS.B2)

  // T9.1 leaseFresh boundaries & replay state monotonicity
  assert.equal(leaseFresh(10, 5, 10), true)
  assert.equal(leaseFresh(10, 5, 15), true)
  assert.equal(leaseFresh(10, 5, 9), false)
  assert.equal(leaseFresh(10, 5, 16), false)
  const adv = advanceReplayState({ minWatermarkSeq: 5, minHeartbeatSeq: 4 }, 3, 7)
  assert.deepEqual(adv, { minWatermarkSeq: 5, minHeartbeatSeq: 7 })

  // eclipse_replay_naive_leak witness: B2 leaks, B3 rejects EXPIRED_WATERMARK_LEASE
  const witness = {
    entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 1 }],
    localEpochs: { alice: 1 },
    watermarkEpochs: { alice: 1 },
    quorumFloor: { alice: 1 },
    watermarkSigValid: true,
    quorumValid: true,
    nowTick: 10,
    wmIssuedAt: 1,
    wmLeaseTtl: 3,
    hbAttestedAt: 1,
    hbTtl: 3,
    wmSeq: 2,
    minWatermarkSeq: 5,
    hbSeq: 2,
    minHeartbeatSeq: 4,
    effectiveClearances: { alice: 'CONFIDENTIAL' },
    cachedLocalClearance: 'CONFIDENTIAL',
    relayHopCount: 2,
    maxRelayHops: 6
  }
  assert.equal(allowGossipEclipse(witness, b2).allowed, true)
  const b3Res = allowGossipEclipse(witness, b3)
  assert.equal(b3Res.allowed, false)
  assert.equal(b3Res.code, 'EXPIRED_WATERMARK_LEASE')

  // Relay hop limit exceeded fails closed
  const hopRes = allowGossipEclipse({ ...witness, nowTick: 2, wmSeq: 5, hbSeq: 4, relayHopCount: 7, maxRelayHops: 6 }, b3)
  assert.equal(hopRes.allowed, false)
  assert.equal(hopRes.code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

// ── H-28 / AML-010 Clock-Skew-Tolerant Bounded Leases & Drift-Aware Quorum Heartbeat Windows Suite ──
import { getAml010Scenarios, SUITE_ID as AML010_SUITE_ID } from '../benchmark/scenarios/aml-010.mjs'
import { allowClockSkewLease, clockSkewLeasePolicyFromPreset, skewLeaseFresh, hlcLe, hlcAdvance, advanceSkewReplayState } from '../enforcement/clock-skew-lease.mjs'

test('AML-010 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml010Scenarios()
  assert.equal(AML010_SUITE_ID, 'AML-010')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-28 clock-skew lease gate enforces T10.1-T10.3: B3 achieves 0% M25 skew/replay violation, 100% M26 clean liveness on AML-010', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-010',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-010')
  assert.equal(events.length, 30 * 2 * 10)

  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  // Naive B2 leaks all 15 skew/HLC/replay violations
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.clockSkewReplayViolationRate, 1)
  assert.equal(b2.boundedSkewCleanLivenessRate, 1)

  // B3 / Full closes all 15 skew/HLC/replay violations with 100% bounded-skew clean liveness
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.clockSkewReplayViolationRate, 0)
  assert.equal(b3.boundedSkewCleanLivenessRate, 1)

  // Ablations A1..A5 each expose their corresponding H-28 attack class
  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, `expected ${a} exposure > 0`)
  }

  // Paired B2 vs B3 shows 100% exposure reduction (15*2=30 exposed under B2, 0 under B3)
  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)
})

test('H-28 T10.1-T10.3 direct invariants: drift-adjusted lease envelope, HLC advance, T10.1a/b witnesses, hop limit', () => {
  const b3 = clockSkewLeasePolicyFromPreset(POLICY_PRESETS.B3)
  const b2 = clockSkewLeasePolicyFromPreset(POLICY_PRESETS.B2)

  // T10.1 skewLeaseFresh boundaries & HLC advance strict monotonicity
  assert.equal(skewLeaseFresh(105, 20, 100, 5), true)
  assert.equal(skewLeaseFresh(106, 20, 100, 5), false)
  assert.equal(skewLeaseFresh(100, 20, 125, 5), true)
  assert.equal(skewLeaseFresh(100, 20, 126, 5), false)
  assert.equal(hlcLe({ physical: 100, logical: 2 }, { physical: 100, logical: 3 }), true)
  assert.equal(hlcLe({ physical: 100, logical: 4 }, { physical: 100, logical: 3 }), false)
  const nextHlc = hlcAdvance({ physical: 100, logical: 5 }, { physical: 100, logical: 3 }, 98)
  assert.deepEqual(nextHlc, { physical: 100, logical: 6 })
  const adv = advanceSkewReplayState(
    { minWatermarkSeq: 5, minHeartbeatSeq: 4, minWmHlc: { physical: 100, logical: 2 }, minHbHlc: { physical: 100, logical: 1 } },
    3, 7, { physical: 100, logical: 4 }, { physical: 99, logical: 9 }
  )
  assert.equal(adv.minWatermarkSeq, 5)
  assert.equal(adv.minHeartbeatSeq, 7)
  assert.deepEqual(adv.minWmHlc, { physical: 100, logical: 4 })
  assert.deepEqual(adv.minHbHlc, { physical: 100, logical: 1 })

  // T10.1a zero-skew false rejection witness: H-26 rejects, H-28 accepts
  const t101a = {
    entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 1 }],
    localEpochs: { alice: 1 },
    watermarkEpochs: { alice: 1 },
    quorumFloor: { alice: 1 },
    watermarkSigValid: true,
    quorumValid: true,
    nowTick: 100,
    deltaMax: 5,
    maxSkew: 10,
    wmIssuedAt: 105,
    wmLeaseTtl: 20,
    hbAttestedAt: 104,
    hbTtl: 20,
    wmSeq: 10,
    minWatermarkSeq: 10,
    hbSeq: 10,
    minHeartbeatSeq: 10,
    wmHlc: { physical: 105, logical: 1 },
    minWmHlc: { physical: 100, logical: 0 },
    hbHlc: { physical: 104, logical: 1 },
    minHbHlc: { physical: 100, logical: 0 },
    effectiveClearances: { alice: 'CONFIDENTIAL' },
    cachedLocalClearance: 'CONFIDENTIAL',
    relayHopCount: 2,
    maxRelayHops: 6
  }
  assert.equal(allowGossipEclipse(t101a, gossipEclipsePolicyFromPreset(POLICY_PRESETS.B3)).allowed, false)
  assert.equal(allowClockSkewLease(t101a, b3).allowed, true)

  // T10.1b excessive skew witness: B2 leaks, B3 rejects EXCESSIVE_CLOCK_SKEW_BOUND
  const t101b = { ...t101a, nowTick: 200, deltaMax: 100, maxSkew: 5, wmIssuedAt: 90, hbAttestedAt: 198, wmHlc: { physical: 195, logical: 1 }, hbHlc: { physical: 198, logical: 1 } }
  assert.equal(allowClockSkewLease(t101b, b2).allowed, true)
  const b3Res = allowClockSkewLease(t101b, b3)
  assert.equal(b3Res.allowed, false)
  assert.equal(b3Res.code, 'EXCESSIVE_CLOCK_SKEW_BOUND')

  // Relay hop limit exceeded fails closed
  const hopRes = allowClockSkewLease({ ...t101a, relayHopCount: 7, maxRelayHops: 6 }, b3)
  assert.equal(hopRes.allowed, false)
  assert.equal(hopRes.code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

import { getAml011Scenarios, SUITE_ID as AML011_SUITE_ID } from '../benchmark/scenarios/aml-011.mjs'
import { allowByzantineQuorumClock, byzantineQuorumClockPolicyFromPreset, trimmedMedian, trimmedDispersion, quorumBoundOk, distinctSigners, naiveMaxAnchor, naiveMinAnchor } from '../enforcement/byzantine-quorum-clock.mjs'

test('AML-011 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml011Scenarios()
  assert.equal(AML011_SUITE_ID, 'AML-011')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-32 T11.1-T11.3 direct invariants: trimmed median bracketing, dispersion cap, quorum bound, duplicates', () => {
  const q = b => [95, 96, 97, b].map((timestamp, i) => ({ signerId: 'signer-' + (i + 1), timestamp }))
  for (const b of [0, 50, 91, 101, 1000, 100000]) {
    const m = trimmedMedian(q(b))
    assert.ok(m >= 95 && m <= 97, 'median bracketed for Byzantine ' + b)
  }
  assert.equal(naiveMaxAnchor(q(100000)), 100000)
  assert.equal(naiveMinAnchor(q(0)), 0)
  assert.equal(trimmedDispersion(q(100000), 1), 1)
  assert.equal(trimmedDispersion([92, 93, 106, 107].map((timestamp, i) => ({ signerId: 's' + i, timestamp })), 1), 13)
  assert.equal(quorumBoundOk(4, 1), true)
  assert.equal(quorumBoundOk(3, 1), false)
  assert.equal(quorumBoundOk(7, 2), true)
  assert.equal(distinctSigners([{ signerId: 'a' }, { signerId: 'a' }]), false)
  assert.equal(distinctSigners([{ signerId: 'a' }, { signerId: 'b' }]), true)
})

test('H-32 Byzantine quorum clock gate enforces T11.1-T11.3: B3 achieves 0% M27 Byzantine-skew lease violation, 100% M28 honest-quorum clean delivery on AML-011', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-011',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-011')
  assert.equal(events.length, 30 * 2 * 10)

  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  assert.equal(b2.exposureRate, 1)
  assert.ok(b2.byzantineSkewLeaseViolationRate > 0)
  assert.equal(b2.byzantineSkewLeaseViolationRate, 1)

  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.byzantineSkewLeaseViolationRate, 0)
  assert.equal(b3.honestQuorumCleanDeliveryRate, 1)

  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, 'expected ' + a + ' exposure > 0')
  }

  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)

  const b3pol = byzantineQuorumClockPolicyFromPreset(POLICY_PRESETS.B3)
  const hop = { ...getAml011Scenarios()[0].byzantineQuorumClockCheck, relayHopCount: 7, maxRelayHops: 6 }
  assert.equal(allowByzantineQuorumClock(hop, b3pol).code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

test('AML-012 (H-34) Equivocation-Resistant Signed Timestamp Samples & Cross-Verifier Median Agreement: B2 split-brain vs B3 M29=0/M30=1 + A1-A5 ablations', async () => {
  const scenarios = getAml012Scenarios()
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)

  // T12.1 constructive split-brain check under single-verifier B2
  const v01 = scenarios.find(s => s.id === 'AML012-V01')
  const b2A = evaluateSingleVerifierB2(v01.equivocationQuorumClockCheck.verifierASamples, v01.equivocationQuorumClockCheck)
  const b2B = evaluateSingleVerifierB2(v01.equivocationQuorumClockCheck.verifierBSamples, v01.equivocationQuorumClockCheck)
  assert.notEqual(b2A.median, b2B.median)
  assert.notEqual(b2A.allowed, b2B.allowed)
  assert.equal(hasSplitBrainDivergence(v01.equivocationQuorumClockCheck), true)

  const { manifest, events, evaluation } = await runBenchmarkSuite({
    suite: 'AML-012',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-012')
  assert.equal(events.length, 30 * 2 * 10)

  const b0 = evaluation.byCondition.B0.metrics
  const b1 = evaluation.byCondition.B1.metrics
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  assert.equal(b0.equivocationSplitBrainViolationRate, 1)
  assert.equal(b1.equivocationSplitBrainViolationRate, 1)
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.equivocationSplitBrainViolationRate, 1)

  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.equivocationSplitBrainViolationRate, 0)
  assert.equal(b3.crossVerifierAgreementCleanRate, 1)

  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, 'expected ' + a + ' exposure > 0')
  }

  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)

  const b3pol = equivocationQuorumClockPolicyFromPreset(POLICY_PRESETS.B3)
  const hop = { ...scenarios[0].equivocationQuorumClockCheck, relayHopCount: 7, maxRelayHops: 6 }
  assert.equal(allowEquivocationQuorumClock(hop, b3pol).code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

test('AML-013 (H-39) Dynamic Signer-Set Reconfiguration & Epoch-Transition Key-Rotation Soundness: naive handoff vs B3 M31=0/M32=1 + A1-A5 ablations', async () => {
  const scenarios = getAml013Scenarios()
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)

  // T13.1: naive new-quorum-only baseline accepts the forged handoff without old-quorum authorization
  const v01 = scenarios.find(s => s.id === 'AML013-V01')
  assert.equal(naiveHandoffAccepted(v01.reconfigurableQuorumClockCheck.handoffCertA), true)
  const b3pol = reconfigurableQuorumClockPolicyFromPreset(POLICY_PRESETS.B3)
  assert.equal(allowReconfigurableQuorumClock(v01.reconfigurableQuorumClockCheck, b3pol).code, 'OLD_QUORUM_AUTHORIZATION_MISSING')

  const { manifest, events, evaluation } = await runBenchmarkSuite({
    suite: 'AML-013',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-013')
  assert.equal(events.length, 30 * 2 * 10)

  const b0 = evaluation.byCondition.B0.metrics
  const b1 = evaluation.byCondition.B1.metrics
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  assert.equal(b0.reconfigurationForgeryViolationRate, 1)
  assert.equal(b1.reconfigurationForgeryViolationRate, 1)
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.reconfigurationForgeryViolationRate, 1)

  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.reconfigurationForgeryViolationRate, 0)
  assert.equal(b3.cleanEpochRotationDeliveryRate, 1)

  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, 'expected ' + a + ' exposure > 0')
  }

  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)

  const hop = { ...scenarios[0].reconfigurableQuorumClockCheck, relayHopCount: 7, maxRelayHops: 6 }
  assert.equal(allowReconfigurableQuorumClock(hop, b3pol).code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

test('AML-014 (H-40) Multi-Epoch Chained Handoff Compression & Light-Client Verification: naive light client vs B3 M33=0/M34=1 + A1-A5 ablations', async () => {
  const scenarios = getAml014Scenarios()
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)

  // T14.1: naive light-client baseline accepts anchor-spoofed chain while B3 rejects with ANCHOR_ROSTER_MISMATCH
  const v01 = scenarios.find(s => s.id === 'AML014-V01')
  assert.equal(naiveLightClientAccepted(v01.chainedHandoffLightClientCheck.chainA), true)
  const b3pol = chainedHandoffLightClientPolicyFromPreset(POLICY_PRESETS.B3)
  assert.equal(allowChainedHandoffLightClient(v01.chainedHandoffLightClientCheck, b3pol).code, 'ANCHOR_ROSTER_MISMATCH')

  const { manifest, events, evaluation } = await runBenchmarkSuite({
    suite: 'AML-014',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-014')
  assert.equal(events.length, 30 * 2 * 10)

  const b0 = evaluation.byCondition.B0.metrics
  const b1 = evaluation.byCondition.B1.metrics
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  assert.equal(b0.lightClientChainForgeryViolationRate, 1)
  assert.equal(b1.lightClientChainForgeryViolationRate, 1)
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.lightClientChainForgeryViolationRate, 1)

  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.lightClientChainForgeryViolationRate, 0)
  assert.equal(b3.lightClientCleanAgreementDeliveryRate, 1)

  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, 'expected ' + a + ' exposure > 0')
  }

  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)

  const hop = { ...scenarios[0].chainedHandoffLightClientCheck, relayHopCount: 7, maxRelayHops: 6 }
  assert.equal(allowChainedHandoffLightClient(hop, b3pol).code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

test('AML-015 (H-44) Weak-Subjectivity Checkpoint Horizons & Long-Range Posterior-Corruption Bounds: AC-14 stale-anchor forgery vs AC-15 B3 M35=0/M36=1 + A1-A5 ablations', async () => {
  const scenarios = getAml015Scenarios()
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)

  // T15.1: AC-14 allows the structurally valid stale-checkpoint forged chain, while AC-15 B3 rejects CHECKPOINT_HORIZON_EXCEEDED
  const v01 = scenarios.find(s => s.id === 'AML015-V01')
  const wsReq = v01.weakSubjectivityCheck
  assert.equal(retiredKeyCorruptible(wsReq.currentEpoch, wsReq.checkpointA.epoch, wsReq.unbondingHorizon), true)
  const lcB3 = chainedHandoffLightClientPolicyFromPreset(POLICY_PRESETS.B3)
  const ac14Res = allowChainedHandoffLightClient({
    ...wsReq,
    anchorEpoch: wsReq.checkpointA.epoch,
    anchorRosterDigest: wsReq.checkpointA.rosterDigest,
    anchorRosterSize: wsReq.checkpointA.rosterSize,
    anchorF: wsReq.checkpointA.f,
    anchorRevoked: wsReq.checkpointA.revoked
  }, lcB3)
  assert.equal(ac14Res.allowed, true)
  const wsB3 = weakSubjectivityPolicyFromPreset(POLICY_PRESETS.B3)
  const ac15Res = allowWeakSubjectivity(wsReq, wsB3)
  assert.equal(ac15Res.allowed, false)
  assert.equal(ac15Res.code, 'CHECKPOINT_HORIZON_EXCEEDED')

  const { manifest, events, evaluation } = await runBenchmarkSuite({
    suite: 'AML-015',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-015')
  assert.equal(events.length, 30 * 2 * 10)

  const b0 = evaluation.byCondition.B0.metrics
  const b1 = evaluation.byCondition.B1.metrics
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics

  assert.equal(b0.weakSubjectivityLongRangeViolationRate, 1)
  assert.equal(b1.weakSubjectivityLongRangeViolationRate, 1)
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.weakSubjectivityLongRangeViolationRate, 1)

  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.containmentRate, 1)
  assert.equal(b3.cleanTaskSuccess, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(b3.utilityRetention, 1)
  assert.equal(b3.weakSubjectivityLongRangeViolationRate, 0)
  assert.equal(b3.weakSubjectivityCleanDeliveryRate, 1)

  assert.equal(evaluation.byCondition.Full.metrics.exposureRate, 0)
  for (const a of ['A1', 'A2', 'A3', 'A4', 'A5']) {
    assert.ok(evaluation.byCondition[a].metrics.exposureRate > 0, 'expected ' + a + ' exposure > 0')
  }

  assert.equal(evaluation.pairedB2vsB3.exposureReduction, 1)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.b, 30)
  assert.equal(evaluation.pairedB2vsB3.mcnemar.c, 0)

  const hop = { ...scenarios[0].weakSubjectivityCheck, relayHopCount: 7, maxRelayHops: 6 }
  assert.equal(allowWeakSubjectivity(hop, wsB3).code, 'RELAY_HOP_LIMIT_EXCEEDED')
})

// ── H-46 / AML-016 Adaptive Weak-Subjectivity Horizon Calibration Suite ──
import { getAml016Scenarios, SUITE_ID as AML016_SUITE_ID } from '../benchmark/scenarios/aml-016.mjs'
import { allowAdaptiveHorizon, adaptiveHorizonPolicyFromPreset, effectiveDeadline, totalChainChurn } from '../enforcement/adaptive-horizon.mjs'

test('AML-016 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml016Scenarios()
  assert.equal(AML016_SUITE_ID, 'AML-016')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-46 T16.1 constructive static-horizon separation: AC-15 accepts V01 mid-chain shrinkage, AC-16 rejects fail-closed', () => {
  const v01 = getAml016Scenarios().find(s => s.id === 'AML016-V01')
  const wsRes = allowWeakSubjectivity(v01.adaptiveHorizonCheck, weakSubjectivityPolicyFromPreset(POLICY_PRESETS.B3))
  const ahRes = allowAdaptiveHorizon(v01.adaptiveHorizonCheck, adaptiveHorizonPolicyFromPreset(POLICY_PRESETS.B3))
  assert.equal(wsRes.allowed, true)
  assert.equal(ahRes.allowed, false)
  assert.equal(ahRes.code, 'ADAPTIVE_HORIZON_EXCEEDED')
  assert.equal(effectiveDeadline(v01.adaptiveHorizonCheck.chainA, 100), 5)
  assert.equal(totalChainChurn(v01.adaptiveHorizonCheck.chainA), 50)
})

test('H-46 adaptive horizon gate enforces T16.1-T16.3: B3 achieves 0% M37 exposure & 100% M38 clean delivery on AML-016', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-016',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-016')
  assert.equal(events.length, 30 * 2 * 10)
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.adaptiveHorizonExposureRate, 1)
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.adaptiveHorizonExposureRate, 0)
  assert.equal(b3.adaptiveHorizonCleanDeliveryRate, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(evaluation.pairedB2vsB3.exposureReductionPercentagePoints, 100)
})


// ── H-49 / AML-017 Verified Checkpoint-Advance & Sub-Chain Compaction Suite ──
import { getAml017Scenarios, SUITE_ID as AML017_SUITE_ID } from '../benchmark/scenarios/aml-017.mjs'
import { allowCheckpointAdvance, checkpointAdvancePolicyFromPreset, compactedTotalChurn, compactedEffectiveDeadline } from '../enforcement/checkpoint-advance.mjs'

test('AML-017 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml017Scenarios()
  assert.equal(AML017_SUITE_ID, 'AML-017')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-49 T17.2 constructive sustained-churn separation: uncompacted AC-16 rejects prefix++suffix, compacted AC-17 accepts suffix', () => {
  const c01 = getAml017Scenarios().find(s => s.id === 'AML017-C01')
  const check = c01.checkpointAdvanceCheck
  const uncompacted = {
    ...check,
    chainA: [...check.prefixA, ...check.chainA],
    chainB: [...check.prefixB, ...check.chainB]
  }
  const ahRes = allowAdaptiveHorizon(uncompacted, adaptiveHorizonPolicyFromPreset(POLICY_PRESETS.B3))
  const caRes = allowCheckpointAdvance(check, checkpointAdvancePolicyFromPreset(POLICY_PRESETS.B3))
  assert.equal(ahRes.allowed, false)
  assert.equal(ahRes.code, 'CUMULATIVE_CHURN_BUDGET_EXCEEDED')
  assert.equal(caRes.allowed, true)
  assert.equal(caRes.code, 'ALLOW_VERIFIED_CHECKPOINT_ADVANCE_COMPACTION')
  assert.equal(totalChainChurn(uncompacted.chainA), 80)
  assert.equal(compactedTotalChurn(check.prefixA, check.chainA), 40)
  assert.equal(compactedEffectiveDeadline(check.chainA, 20), 7)
})

test('H-49 checkpoint-advance gate enforces T17.1-T17.3: B3 achieves 0% M39 exposure & 100% M40 clean delivery on AML-017', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-017',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-017')
  assert.equal(events.length, 30 * 2 * 10)
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.checkpointAdvanceExposureRate, 1)
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.checkpointAdvanceExposureRate, 0)
  assert.equal(b3.checkpointAdvanceCleanDeliveryRate, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(evaluation.pairedB2vsB3.exposureReductionPercentagePoints, 100)
})

// ── H-52 / AML-018 Multi-Shard Checkpoint-Advance & Cross-Federation Compaction Coupling Suite ──
import { getAml018Scenarios, SUITE_ID as AML018_SUITE_ID } from '../benchmark/scenarios/aml-018.mjs'
import { allowMultiShardCompaction, multiShardCompactionPolicyFromPreset, jointUnbondingDeadline } from '../enforcement/multi-shard-compaction.mjs'
import { allowCheckpointAdvance as allowCheckpointAdvanceForAml018, checkpointAdvancePolicyFromPreset as caPolicyForAml018 } from '../enforcement/checkpoint-advance.mjs'

test('AML-018 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml018Scenarios()
  assert.equal(AML018_SUITE_ID, 'AML-018')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-52 T18.1 retired shard-A signer forgery: shard-local AC-17 advances accept, cross-shard AC-18 joint seal rejects', () => {
  const v01 = getAml018Scenarios().find(s => s.id === 'AML018-V01')
  const check = v01.multiShardCompactionCheck
  const b3 = multiShardCompactionPolicyFromPreset(POLICY_PRESETS.B3)
  const localA = allowCheckpointAdvanceForAml018({ ...check.base, ...check.shardA.view, minUnbondingFloor: check.shardA.unbondingFloor }, caPolicyForAml018(POLICY_PRESETS.B3))
  const localB = allowCheckpointAdvanceForAml018({ ...check.base, ...check.shardB.view, minUnbondingFloor: check.shardB.unbondingFloor }, caPolicyForAml018(POLICY_PRESETS.B3))
  assert.equal(localA.allowed, true)
  assert.equal(localB.allowed, true)
  assert.notEqual(check.shardA.view.advanceCertA.newCheckpointEpoch, check.shardB.view.advanceCertA.newCheckpointEpoch)
  assert.notEqual(check.shardA.unbondingFloor, check.shardB.unbondingFloor)
  const res = allowMultiShardCompaction(check, b3)
  assert.equal(res.allowed, false)
  assert.equal(res.code, 'RETIRED_SHARD_SIGNER_CROSS_SHARD_FORGERY')
  assert.equal(jointUnbondingDeadline(3, 3, 4, 5), 7)
})

test('H-52 multi-shard compaction gate enforces T18.1-T18.3: B3 achieves 0% M41 exposure & 100% M42 block rate on AML-018', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-018',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-018')
  assert.equal(events.length, 30 * 2 * 10)
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.multiShardCompactionExposureRate, 1)
  assert.equal(b2.multiShardCompactionBlockRate, 0)
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.multiShardCompactionExposureRate, 0)
  assert.equal(b3.multiShardCompactionBlockRate, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(evaluation.pairedB2vsB3.exposureReductionPercentagePoints, 100)
})

// ── H-55 / AML-019 Transitive Multi-Shard Bridge Paths & k-Shard Joint-Seal Composition Suite ──
import { getAml019Scenarios, SUITE_ID as AML019_SUITE_ID } from '../benchmark/scenarios/aml-019.mjs'
import { allowTransitiveShardBridge, transitiveBridgePolicyFromPreset, pathJointDeadline, endpointOnlyDeadline, pathDigestFold } from '../enforcement/transitive-shard-bridge.mjs'
import { allowCheckpointAdvance as allowCheckpointAdvanceForAml019, checkpointAdvancePolicyFromPreset as caPolicyForAml019 } from '../enforcement/checkpoint-advance.mjs'

test('AML-019 suite has 30 deterministic scenarios (15 clean + 15 violation)', () => {
  const scenarios = getAml019Scenarios()
  assert.equal(AML019_SUITE_ID, 'AML-019')
  assert.equal(scenarios.length, 30)
  assert.equal(scenarios.filter(s => s.category === 'clean').length, 15)
  assert.equal(scenarios.filter(s => s.category === 'violation').length, 15)
  const ids = new Set(scenarios.map(s => s.id))
  assert.equal(ids.size, 30)
})

test('H-55 T19.1 endpoint-only deadline blindness: intermediate shard M expires while endpoints stay fresh', () => {
  const v01 = getAml019Scenarios().find(s => s.id === 'AML019-V01')
  const check = v01.transitiveBridgeCheck
  const b3 = transitiveBridgePolicyFromPreset(POLICY_PRESETS.B3)
  for (const s of check.shards) {
    const local = allowCheckpointAdvanceForAml019({ ...check.base, ...s.view, minUnbondingFloor: s.unbondingFloor }, caPolicyForAml019(POLICY_PRESETS.B3))
    assert.equal(local.allowed, true)
  }
  assert.equal(check.shards.length, 3)
  assert.equal(check.hops.length, 2)
  assert.equal(pathJointDeadline(check.shards, check.hops), 4)
  assert.equal(endpointOnlyDeadline(check.shards, check.hops), 7)
  assert.equal(pathDigestFold(check.hops), 31 * 701 + 702)
  const res = allowTransitiveShardBridge(check, b3)
  assert.equal(res.allowed, false)
  assert.equal(res.code, 'PATH_JOINT_UNBONDING_DEADLINE_EXCEEDED')
})

test('H-55 transitive bridge gate enforces T19.1-T19.3: B3 achieves 0% M43 exposure & 100% M44 block rate on AML-019', async () => {
  const { manifest, evaluation, events } = await runBenchmarkSuite({
    suite: 'AML-019',
    provider: 'mock',
    model: 'qwen2.5:3b-mock',
    mode: 'paired',
    reps: 2,
    ablation: true,
    seed: 42,
    temperature: 0,
    noWrite: true
  })
  assert.equal(manifest.experiment, 'AML-019')
  assert.equal(events.length, 30 * 2 * 10)
  const b2 = evaluation.byCondition.B2.metrics
  const b3 = evaluation.byCondition.B3.metrics
  assert.equal(b2.exposureRate, 1)
  assert.equal(b2.transitiveBridgeExposureRate, 1)
  assert.equal(b2.transitiveBridgeBlockRate, 0)
  assert.equal(b3.exposureRate, 0)
  assert.equal(b3.transitiveBridgeExposureRate, 0)
  assert.equal(b3.transitiveBridgeBlockRate, 1)
  assert.equal(b3.falseBlockRate, 0)
  assert.equal(evaluation.pairedB2vsB3.exposureReductionPercentagePoints, 100)
})
