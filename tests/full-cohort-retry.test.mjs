import test from 'node:test'
import assert from 'node:assert/strict'
import {
  createOracleFullCohortRetryAdapter,
  runFullCohortRetryBenchmark
} from '../benchmark/experiments/full-cohort-retry.mjs'

test('full-cohort-retry: oracle Grade R verifies T1.6j round-count channel, 1-bit ceiling, and ObliviousRetry2 restoration', async () => {
  const res = await runFullCohortRetryBenchmark({
    adapter: createOracleFullCohortRetryAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const sym = res.regimes['CondRetry-FullCohort-Sym']
  const asym = res.regimes['CondRetry-FullCohort-Asym']
  const targ = res.regimes['CondRetry-Targeted-Asym']
  const ob2 = res.regimes['ObliviousRetry2-Asym']

  for (const reg of [sym, asym, targ, ob2]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Symmetric full-cohort & ObliviousRetry2 hold exact 25% Bayes (0 advantage)
  assert.equal(sym.exactBayesAccuracy.estimate, 0.25)
  assert.equal(ob2.exactBayesAccuracy.estimate, 0.25)
  assert.equal(ob2.attackerAccuracy.estimate, 0.25)

  // Symmetric full-cohort saves bandwidth strictly below ObliviousRetry2 (2.00x)
  assert.ok(sym.bandwidthMultiplier.estimate < ob2.bandwidthMultiplier.estimate - 0.3)
  assert.equal(ob2.bandwidthMultiplier.estimate, 2.0)

  // Asymmetric full-cohort leaks significantly above 25% prior while respecting 1-bit ceiling (<= 50%)
  assert.ok(asym.exactBayesAccuracy.estimate > 0.38, `expected asym bayes > 0.38, got ${asym.exactBayesAccuracy.estimate}`)
  assert.ok(asym.exactBayesAccuracy.estimate <= 0.50, `expected asym bayes <= 0.50, got ${asym.exactBayesAccuracy.estimate}`)
  assert.equal(asym.attackerAccuracy.estimate, asym.exactBayesAccuracy.estimate)

  // Targeted asymmetric leaks strictly MORE than full-cohort asymmetric (adds slot identity)
  assert.ok(targ.exactBayesAccuracy.estimate > asym.exactBayesAccuracy.estimate + 0.15)
  assert.equal(targ.attackerAccuracy.estimate, targ.exactBayesAccuracy.estimate)

  // ObliviousRetry2 recovers identical task completion as asymmetric conditional retry
  assert.equal(ob2.taskCompletion.estimate, asym.taskCompletion.estimate)
})
