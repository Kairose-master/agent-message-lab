import test from 'node:test'
import assert from 'node:assert/strict'
import {
  createOracleDecoyEqualizationAdapter,
  runDecoyRetryEqualizationBenchmark
} from '../benchmark/experiments/decoy-retry-equalization.mjs'

test('decoy-retry-equalization: oracle Grade R verifies T1.6k calibrated equalization, secret-indep impossibility, under-calibration leak, and double dominance', async () => {
  const res = await runDecoyRetryEqualizationBenchmark({
    adapter: createOracleDecoyEqualizationAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const noDecoy = res.regimes['CondRetry-FullCohort-Asym']
  const indep = res.regimes['DecoyEq-SecretIndep-50']
  const under = res.regimes['DecoyEq-UnderCalibrated']
  const cal = res.regimes['DecoyEq-Calibrated']
  const ob2 = res.regimes['ObliviousRetry2-Asym']

  for (const reg of [noDecoy, indep, under, cal, ob2]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Calibrated decoy & ObliviousRetry2 hold exact 25% Bayes (0 advantage)
  assert.equal(cal.exactBayesAccuracy.estimate, 0.25)
  assert.equal(cal.attackerAccuracy.estimate, 0.25)
  assert.equal(ob2.exactBayesAccuracy.estimate, 0.25)
  assert.equal(ob2.attackerAccuracy.estimate, 0.25)

  // All 3 leaking regimes exceed 25% prior
  assert.ok(noDecoy.exactBayesAccuracy.estimate > 0.33, `expected noDecoy > 0.33, got ${noDecoy.exactBayesAccuracy.estimate}`)
  assert.ok(indep.exactBayesAccuracy.estimate > 0.28, `expected indep > 0.28, got ${indep.exactBayesAccuracy.estimate}`)
  assert.ok(under.exactBayesAccuracy.estimate > 0.28, `expected under > 0.28, got ${under.exactBayesAccuracy.estimate}`)

  // Calibrated decoy strictly dominates ObliviousRetry2 in bandwidth (saves ~20%)
  assert.ok(cal.bandwidthMultiplier.estimate < ob2.bandwidthMultiplier.estimate - 0.3)
  assert.equal(ob2.bandwidthMultiplier.estimate, 2.0)

  // Double dominance: calibrated decoy uses STRICTLY LESS bandwidth than secret-independent decoy AND has 0 leak
  assert.ok(cal.bandwidthMultiplier.estimate < indep.bandwidthMultiplier.estimate)
  assert.ok(cal.exactBayesAccuracy.estimate < indep.exactBayesAccuracy.estimate)

  // Identical task completion across all 5 regimes
  for (const reg of [noDecoy, indep, under, cal]) {
    assert.equal(reg.taskCompletion.estimate, ob2.taskCompletion.estimate)
  }
})
