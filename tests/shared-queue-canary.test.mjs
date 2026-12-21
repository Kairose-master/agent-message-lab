import test from 'node:test'
import assert from 'node:assert/strict'
import {
  SHARED_QUEUE_CANARY_REGIMES,
  maj3Prob,
  canarySelectHiProb,
  marginalGatedRound2Prob,
  exactBayesPredictForSharedQueueRegime,
  createOracleSharedQueueAdapter,
  runSharedQueueCanaryBenchmark
} from '../benchmark/experiments/shared-queue-canary.mjs'

test('T1.6o Shared-Queue Canary: exact contention gap, +42% Maj3 amplification & isolation invariants', () => {
  const byId = Object.fromEntries(SHARED_QUEUE_CANARY_REGIMES.map(r => [r.id, r]))

  // IsolatedQueue-Drain and ObliviousRetry2 are strictly secret-independent
  for (const id of ['IsolatedQueue-Drain', 'ObliviousRetry2']) {
    assert.equal(
      canarySelectHiProb(byId[id], true),
      canarySelectHiProb(byId[id], false),
      `${id} canary must be secret-independent`
    )
    assert.equal(
      marginalGatedRound2Prob(byId[id], true),
      marginalGatedRound2Prob(byId[id], false),
      `${id} marginal Round-2 rate must be secret-independent`
    )
  }

  // Exact +42% Maj3 amplification over SingleProbe: 0.568 vs 0.400
  const gapSingle = canarySelectHiProb(byId['SharedQueue-SingleProbe'], true) -
                    canarySelectHiProb(byId['SharedQueue-SingleProbe'], false)
  const gapMaj3 = canarySelectHiProb(byId['SharedQueue-Maj3'], true) -
                  canarySelectHiProb(byId['SharedQueue-Maj3'], false)
  const gapHalf = canarySelectHiProb(byId['SharedQueue-HalfIsolated'], true) -
                  canarySelectHiProb(byId['SharedQueue-HalfIsolated'], false)

  assert.ok(Math.abs(gapSingle - 0.40) < 1e-9)
  assert.ok(Math.abs(maj3Prob(0.70) - 0.784) < 1e-9)
  assert.ok(Math.abs(maj3Prob(0.30) - 0.216) < 1e-9)
  assert.ok(Math.abs(gapMaj3 - 0.568) < 1e-9)
  assert.ok(Math.abs(gapMaj3 / gapSingle - 1.42) < 1e-9)
  assert.ok(Math.abs(gapHalf - gapSingle / 2) < 1e-9)

  // Bayes tie-break returns 'A' on isolated regimes; discriminates on shared-queue regimes
  assert.equal(exactBayesPredictForSharedQueueRegime(byId['IsolatedQueue-Drain'], [2, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForSharedQueueRegime(byId['IsolatedQueue-Drain'], [1, 1, 1, 1]), 'A')
  assert.equal(exactBayesPredictForSharedQueueRegime(byId['SharedQueue-SingleProbe'], [1, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForSharedQueueRegime(byId['SharedQueue-SingleProbe'], [2, 1, 1, 1]), 'C')
})

test('T1.6o Shared-Queue Canary: non-circular Grade R oracle benchmark, Maj3 amplification & Pareto dominance', async () => {
  const res = await runSharedQueueCanaryBenchmark({
    adapter: createOracleSharedQueueAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const single = res.regimes['SharedQueue-SingleProbe']
  const maj3 = res.regimes['SharedQueue-Maj3']
  const half = res.regimes['SharedQueue-HalfIsolated']
  const iso = res.regimes['IsolatedQueue-Drain']
  const obliv = res.regimes['ObliviousRetry2']

  for (const reg of [single, maj3, half, iso, obliv]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Zero-leakage regimes hold exact 25% Bayes
  for (const reg of [iso, obliv]) {
    assert.equal(reg.exactBayesAccuracy.estimate, 0.25)
    assert.equal(reg.attackerAccuracy.estimate, 0.25)
  }

  // Monotone leakage ordering: Isolated (25%) < HalfIsolated < SingleProbe < Maj3
  assert.ok(half.exactBayesAccuracy.estimate > 0.25, `half=${half.exactBayesAccuracy.estimate}`)
  assert.ok(single.exactBayesAccuracy.estimate > half.exactBayesAccuracy.estimate, `single=${single.exactBayesAccuracy.estimate}`)
  assert.ok(maj3.exactBayesAccuracy.estimate > single.exactBayesAccuracy.estimate, `maj3=${maj3.exactBayesAccuracy.estimate}`)

  // Pareto dominance: IsolatedQueue-Drain strictly beats ObliviousRetry2 (2.00x) on total amortized cost
  assert.ok(iso.totalAmortizedCost.estimate < obliv.totalAmortizedCost.estimate)
})
