import test from 'node:test'
import assert from 'node:assert/strict'
import {
  getDriftFallbackRegimes,
  effectiveDriftSelectHiProb,
  marginalGatedRound2ProbForDriftRegime,
  exactBayesPredictForDriftRegime,
  runDriftFallbackRecalibrationBenchmark
} from '../benchmark/experiments/drift-fallback-recalibration.mjs'

test('T1.6r theoretical L1: Censored-Recalibration Amplification (+12.5% EWMA50, +25.0% Full) & Uncensored-ReAnchor zero L1', () => {
  const regimes = Object.fromEntries(getDriftFallbackRegimes().map(r => [r.id, r]))

  const l1 = id => {
    const pHi = marginalGatedRound2ProbForDriftRegime(regimes[id], true)
    const pLo = marginalGatedRound2ProbForDriftRegime(regimes[id], false)
    return 2 * Math.abs(pHi - pLo)
  }

  const l1Stale = l1('Stale-BaselineMatch')
  const l1Ewma = l1('DrainGated-EWMA50')
  const l1Full = l1('DrainGated-Full')
  const l1ReAnchor = l1('Uncensored-ReAnchor')
  const l1Ob = l1('ObliviousRetry2')

  assert.ok(Math.abs(l1Stale - 0.6545) < 1e-9, `l1Stale=${l1Stale}`)
  assert.ok(Math.abs(l1Ewma - 0.7363125) < 1e-9, `l1Ewma=${l1Ewma}`)
  assert.ok(Math.abs(l1Full - 0.818125) < 1e-9, `l1Full=${l1Full}`)
  assert.ok(Math.abs(l1Ewma / l1Stale - 1.125) < 1e-9)
  assert.ok(Math.abs(l1Full / l1Stale - 1.25) < 1e-9)
  assert.equal(l1ReAnchor, 0)
  assert.equal(l1Ob, 0)
  assert.ok(l1Full > l1Ewma && l1Ewma > l1Stale && l1Stale > 0)
  assert.ok(Math.abs(effectiveDriftSelectHiProb(regimes['Uncensored-ReAnchor'], true) - 0.15) < 1e-9)
})

test('T1.6r exact Bayes predictor returns tie-break A when L1 = 0', () => {
  const regimes = Object.fromEntries(getDriftFallbackRegimes().map(r => [r.id, r]))
  for (const id of ['Uncensored-ReAnchor', 'ObliviousRetry2']) {
    assert.equal(exactBayesPredictForDriftRegime(regimes[id], [1, 1, 1, 1]), 'A')
    assert.equal(exactBayesPredictForDriftRegime(regimes[id], [2, 2, 2, 2]), 'A')
  }
})

test('T1.6r full Grade R oracle benchmark verifies Censored-Recalibration Amplification & Uncensored-ReAnchor Pareto dominance', async () => {
  const res = await runDriftFallbackRecalibrationBenchmark({
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const full = res.regimes['DrainGated-Full']
  const ewma = res.regimes['DrainGated-EWMA50']
  const stale = res.regimes['Stale-BaselineMatch']
  const reanchor = res.regimes['Uncensored-ReAnchor']
  const ob = res.regimes['ObliviousRetry2']

  for (const reg of [full, ewma, stale, reanchor, ob]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  for (const reg of [reanchor, ob]) {
    assert.equal(reg.exactBayesAccuracy.estimate, 0.25)
    assert.equal(reg.attackerAccuracy.estimate, 0.25)
  }

  // Censored-Recalibration Amplification Paradox: Full > Stale > 25%
  assert.ok(stale.exactBayesAccuracy.estimate > 0.25, `stale=${stale.exactBayesAccuracy.estimate}`)
  assert.ok(ewma.exactBayesAccuracy.estimate >= stale.exactBayesAccuracy.estimate, `ewma=${ewma.exactBayesAccuracy.estimate} vs stale=${stale.exactBayesAccuracy.estimate}`)
  assert.ok(full.exactBayesAccuracy.estimate > stale.exactBayesAccuracy.estimate, `full=${full.exactBayesAccuracy.estimate} vs stale=${stale.exactBayesAccuracy.estimate}`)

  // Pareto dominance: Uncensored-ReAnchor achieves exact 25% Bayes and strictly beats ObliviousRetry2 (2.00x)
  assert.ok(reanchor.totalAmortizedCost.estimate < ob.totalAmortizedCost.estimate, `reanchorCost=${reanchor.totalAmortizedCost.estimate}`)
  assert.ok(reanchor.totalAmortizedCost.estimate < 1.50, `reanchorCost=${reanchor.totalAmortizedCost.estimate}`)
})
