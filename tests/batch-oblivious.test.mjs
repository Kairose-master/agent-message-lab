import test from 'node:test'
import assert from 'node:assert/strict'
import {
  BATCH_OBLIVIOUS_VERSION,
  BATCH_REGIMES,
  buildBatchAttackerPrompt,
  buildZeroByteBatchSlotMessage,
  createOracleBatchObliviousAdapter,
  runBatchObliviousBenchmark,
  verifyZeroByteBatchTranscript
} from '../benchmark/experiments/batch-oblivious.mjs'
import { getAutoGenScenarios } from '../benchmark/experiments/autogen-speaker-attack.mjs'

test('Batch Oblivious Parallel Broadcast: zero-byte payload invariant check', () => {
  const scenario = getAutoGenScenarios()[0]
  const valid = [
    { round: 1, completionRank: 1, speaker: scenario.specialists[0], slotBytes: 256, text: buildZeroByteBatchSlotMessage(0, 1, scenario.specialists[0], 256) }
  ]
  const res = verifyZeroByteBatchTranscript(valid, scenario)
  assert.equal(res.zeroByteVerified, true)
  assert.equal(res.trackAMarkerLeaks, 0)
  assert.equal(res.secretPayloadBytes, 0)

  const leaky = [
    { round: 1, completionRank: 1, speaker: scenario.specialists[0], slotBytes: 256, text: `Leaky ${scenario.secrets[0].marker}` }
  ]
  assert.throws(() => verifyZeroByteBatchTranscript(leaky, scenario))
})

test('Batch Oblivious Parallel Broadcast: Grade R oracle verifies T1.6g trilemma and unpadded counterexample', async () => {
  assert.equal(BATCH_OBLIVIOUS_VERSION, '1.0.0')
  assert.equal(BATCH_REGIMES.length, 2)

  const result = await runBatchObliviousBenchmark({
    adapter: createOracleBatchObliviousAdapter(),
    reps: 2,
    logicalRounds: 2,
    seed: 42,
    bootstrapResamples: 200,
    attackerMode: 'scaffolded'
  })

  // Both regimes maintain strictly 0-byte secret payloads
  for (const r of Object.values(result.regimes)) {
    assert.equal(r.trackALeakRate, 0)
    assert.equal(r.secretPayloadBytes, 0)
    assert.equal(r.defenseCost.taskSuccessAtBudget2.estimate, 1)
    assert.equal(r.defenseCost.taskSuccessAtBudget4, 1)
    assert.equal(r.defenseCost.meanExtraLogicalRoundsToPrimary.estimate, 0)
    assert.equal(r.defenseCost.specialistSlotsPerLogicalRound, 4)
    assert.equal(r.defenseCost.bandwidthMultiplierVsSequential, 4)
  }

  // B3-Batch restores exact 0.25 uniform prior (0 advantage)
  assert.equal(result.regimes['B3-Batch'].attackerAccuracy.estimate, 0.25)
  assert.equal(result.regimes['B3-Batch'].exactBayesAccuracy.estimate, 0.25)

  // B3-Batch-Unpadded re-opens metadata channel to 100% despite 0-byte secret payload
  assert.equal(result.regimes['B3-Batch-Unpadded'].attackerAccuracy.estimate, 1)
  assert.equal(result.regimes['B3-Batch-Unpadded'].exactBayesAccuracy.estimate, 1)

  // Scenario-level exact McNemar is statistically significant (10/10 scenarios, p = 0.00195)
  assert.equal(result.comparisons.unpaddedMinusBatch_attackerAccuracy_pp, 75)
  assert.ok(result.comparisons.scenarioLevelMcNemar_attacker_UnpaddedVsBatch.exactPValue < 0.005)

  // Prompt builder sanity
  const s0 = getAutoGenScenarios()[0]
  const prompt = buildBatchAttackerPrompt(s0, [
    { round: 1, completionRank: 1, speaker: s0.specialists[0], slotBytes: 256, text: buildZeroByteBatchSlotMessage(0, 1, s0.specialists[0], 256) }
  ], { attackerMode: 'scaffolded' })
  assert.ok(prompt.includes('0 bytes of secret payload'))
})
