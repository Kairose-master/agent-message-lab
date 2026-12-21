import test from 'node:test'
import assert from 'node:assert/strict'
import {
  createOracleDriftDecoyAdapter,
  runDriftDecoyEqualizationBenchmark
} from '../benchmark/experiments/drift-decoy-equalization.mjs'

test('drift-decoy-equalization: oracle Grade R verifies T1.6l uniform-drift leak, safety-margin attenuation & residual leak, proportional invariance, and online recalibration double dominance', async () => {
  const res = await runDriftDecoyEqualizationBenchmark({
    adapter: createOracleDriftDecoyAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const stale = res.regimes['Drift-StaleCalibrated']
  const margin = res.regimes['Drift-SafetyMargin-80']
  const prop = res.regimes['Drift-ProportionalSurvival']
  const recal = res.regimes['Drift-OnlineRecalibrated']
  const ob2 = res.regimes['ObliviousRetry2-Drift']

  for (const reg of [stale, margin, prop, recal, ob2]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Proportional survival, OnlineRecalibrated, and ObliviousRetry2 hold exact 25% Bayes (0 advantage)
  for (const reg of [prop, recal, ob2]) {
    assert.equal(reg.exactBayesAccuracy.estimate, 0.25)
    assert.equal(reg.attackerAccuracy.estimate, 0.25)
  }

  // Uniform additive load spike breaks StaleCalibrated AND SafetyMargin-80 remains > 25%
  assert.ok(stale.exactBayesAccuracy.estimate > 0.27, `expected stale > 0.27, got ${stale.exactBayesAccuracy.estimate}`)
  assert.ok(margin.exactBayesAccuracy.estimate > 0.25, `expected margin > 0.25, got ${margin.exactBayesAccuracy.estimate}`)
  assert.ok(margin.exactBayesAccuracy.estimate < stale.exactBayesAccuracy.estimate, 'safety margin attenuates leak')

  // OnlineRecalibrated strictly saves bandwidth vs ObliviousRetry2 AND has 0 leak
  assert.ok(recal.bandwidthMultiplier.estimate < ob2.bandwidthMultiplier.estimate)
  assert.equal(ob2.bandwidthMultiplier.estimate, 2.0)

  // Identical task completion across all 4 uniform-spike regimes
  for (const reg of [stale, margin, recal]) {
    assert.equal(reg.taskCompletion.estimate, ob2.taskCompletion.estimate)
  }
})
