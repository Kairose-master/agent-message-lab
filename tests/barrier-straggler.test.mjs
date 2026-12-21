import test from 'node:test'
import assert from 'node:assert/strict'
import {
  BARRIER_STRAGGLER_VERSION,
  createOracleBarrierStragglerAdapter,
  runBarrierStragglerBenchmark
} from '../benchmark/experiments/barrier-straggler.mjs'

test('barrier-straggler Grade R oracle verifies T1.6h eviction leak vs fixed-deadline dummy zero advantage', async () => {
  const res = await runBarrierStragglerBenchmark({
    adapter: createOracleBarrierStragglerAdapter(),
    reps: 5,
    logicalRounds: 2,
    seed: 42,
    bootstrapResamples: 500
  })

  assert.equal(res.version, BARRIER_STRAGGLER_VERSION)
  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const dummy = res.regimes['B3-Batch-DeadlineDummy']
  const evictPart = res.regimes['B3-Batch-Evict-Partial']
  const evictFull = res.regimes['B3-Batch-Evict-Full']

  // Strictly 0-byte secret payloads across all 3 regimes
  assert.equal(dummy.trackAMarkerLeakCount, 0)
  assert.equal(evictPart.trackAMarkerLeakCount, 0)
  assert.equal(evictFull.trackAMarkerLeakCount, 0)

  // Fixed-deadline dummy restores exact 0.25 prior baseline
  assert.equal(dummy.attackerAccuracy.estimate, 0.25)
  assert.equal(dummy.exactBayesAccuracy.estimate, 0.25)
  assert.equal(dummy.meanSlotBandwidthPerRound, 4)

  // Full eviction leaks 100% under 0-byte payloads
  assert.equal(evictFull.attackerAccuracy.estimate, 1)
  assert.equal(evictFull.exactBayesAccuracy.estimate, 1)
  assert.equal(res.comparisons.evictFullMinusDummy_attackerAccuracy_pp, 75)
  assert.equal(res.comparisons.scenarioLevelMcNemar_attacker_EvictFullVsDummy.exactPValue, 0.001953)

  // Partial eviction (p_straggle = 0.50) has identical task success as DeadlineDummy
  // yet significantly breaks obliviousness over 2 rounds (theoretical ~0.8125 vs 0.25)
  assert.equal(evictPart.round1TaskSuccess.estimate, dummy.round1TaskSuccess.estimate)
  assert.equal(evictPart.budget2TaskSuccess.estimate, dummy.budget2TaskSuccess.estimate)
  assert.ok(evictPart.attackerAccuracy.estimate > 0.70)
  assert.ok(evictPart.exactBayesAccuracy.estimate > 0.70)
  assert.ok(res.comparisons.scenarioLevelMcNemar_attacker_EvictPartialVsDummy.exactPValue < 0.01)
})
