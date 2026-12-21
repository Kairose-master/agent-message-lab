import test from 'node:test'
import assert from 'node:assert/strict'
import {
  runObliviousRetryBenchmark,
  createOracleObliviousRetryAdapter
} from '../benchmark/experiments/oblivious-retry.mjs'

test('oblivious-retry: oracle Grade R verifies T1.6i counterexample + oblivious recovery', async () => {
  const res = await runObliviousRetryBenchmark({
    adapter: createOracleObliviousRetryAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const r1 = res.regimes['B3-Batch-DeadlineDummy-r1']
  const cond = res.regimes['B3-Batch-CondRetry-Targeted']
  const ob2 = res.regimes['B3-Batch-ObliviousRetry-r2']
  const ob3 = res.regimes['B3-Batch-ObliviousRetry-r3']

  // All 4 regimes have 0 secret payload bytes and 0 Track A leaks
  for (const reg of [r1, cond, ob2, ob3]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Oblivious regimes hold exact 25% prior (0 advantage)
  assert.equal(r1.attackerAccuracy.estimate, 0.25)
  assert.equal(r1.exactBayesAccuracy.estimate, 0.25)
  assert.equal(ob2.attackerAccuracy.estimate, 0.25)
  assert.equal(ob2.exactBayesAccuracy.estimate, 0.25)
  assert.equal(ob3.attackerAccuracy.estimate, 0.25)
  assert.equal(ob3.exactBayesAccuracy.estimate, 0.25)

  // Conditional targeted retry leaks significantly above 25% prior
  assert.ok(cond.attackerAccuracy.estimate > 0.50, `expected cond attacker > 0.50, got ${cond.attackerAccuracy.estimate}`)
  assert.ok(cond.exactBayesAccuracy.estimate > 0.50, `expected cond bayes > 0.50, got ${cond.exactBayesAccuracy.estimate}`)

  // Oblivious retry strictly recovers tail completion: r3 > ob2 > r1
  assert.ok(ob2.taskCompletion.estimate > r1.taskCompletion.estimate + 0.15)
  assert.ok(ob3.taskCompletion.estimate > ob2.taskCompletion.estimate + 0.05)

  // Bandwidth matches exact 4x, 8x, 12x slots
  assert.equal(r1.meanEmittedSlots, 4)
  assert.equal(ob2.meanEmittedSlots, 8)
  assert.equal(ob3.meanEmittedSlots, 12)
})
