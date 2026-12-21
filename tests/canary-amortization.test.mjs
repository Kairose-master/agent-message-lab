import test from 'node:test'
import assert from 'node:assert/strict'
import {
  CANARY_AMORTIZATION_REGIMES,
  publicRound2Prob,
  exactBayesPredictForCanaryRegime,
  createOracleCanaryAdapter,
  runCanaryAmortizationBenchmark
} from '../benchmark/experiments/canary-amortization.mjs'

test('T1.6n Canary Amortization: exact publicRound2Prob & headroom invariants', () => {
  const byId = Object.fromEntries(CANARY_AMORTIZATION_REGIMES.map(r => [r.id, r]))

  // FreshCanary-K1, Amortized-Buffered-K4, ObliviousRetry2 are secret-independent at every episode
  for (const id of ['FreshCanary-K1', 'Amortized-Buffered-K4', 'ObliviousRetry2']) {
    for (let t = 0; t < 4; t++) {
      assert.equal(
        publicRound2Prob(byId[id], t, true),
        publicRound2Prob(byId[id], t, false),
        `${id} must be secret-independent at ep ${t}`
      )
    }
  }

  // Amortized-Unbuffered-K4 overflows by exact Delta=0.36 on Ep1..3
  assert.equal(publicRound2Prob(byId['Amortized-Unbuffered-K4'], 0, true), 0.40)
  assert.equal(publicRound2Prob(byId['Amortized-Unbuffered-K4'], 0, false), 0.40)
  assert.equal(Number(publicRound2Prob(byId['Amortized-Unbuffered-K4'], 1, true).toFixed(2)), 0.76)
  assert.equal(Number(publicRound2Prob(byId['Amortized-Unbuffered-K4'], 1, false).toFixed(2)), 0.40)

  // Amortized-Underbuffered-K4 cuts gap by exact 50% (0.18 vs 0.36)
  const gapUnbuf = publicRound2Prob(byId['Amortized-Unbuffered-K4'], 1, true) -
                   publicRound2Prob(byId['Amortized-Unbuffered-K4'], 1, false)
  const gapUnder = publicRound2Prob(byId['Amortized-Underbuffered-K4'], 1, true) -
                   publicRound2Prob(byId['Amortized-Underbuffered-K4'], 1, false)
  assert.ok(Math.abs(gapUnder - gapUnbuf / 2) < 1e-9)

  // Bayes tie-break returns 'A' on secret-independent regimes
  assert.equal(exactBayesPredictForCanaryRegime(byId['Amortized-Buffered-K4'], [2, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForCanaryRegime(byId['Amortized-Unbuffered-K4'], [1, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForCanaryRegime(byId['Amortized-Unbuffered-K4'], [1, 1, 1, 1]), 'C')
})

test('T1.6n Canary Amortization: non-circular Grade R oracle benchmark & Pareto dominance', async () => {
  const res = await runCanaryAmortizationBenchmark({
    adapter: createOracleCanaryAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const fresh = res.regimes['FreshCanary-K1']
  const unbuf = res.regimes['Amortized-Unbuffered-K4']
  const under = res.regimes['Amortized-Underbuffered-K4']
  const buf = res.regimes['Amortized-Buffered-K4']
  const obliv = res.regimes['ObliviousRetry2']

  for (const reg of [fresh, unbuf, under, buf, obliv]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Zero-leakage regimes hold exact 25% Bayes
  for (const reg of [fresh, buf, obliv]) {
    assert.equal(reg.exactBayesAccuracy.estimate, 0.25)
    assert.equal(reg.attackerAccuracy.estimate, 0.25)
  }

  // Unbuffered leaks strictly > 33%, Underbuffered degrades gracefully (< Unbuffered, > 27%)
  assert.ok(unbuf.exactBayesAccuracy.estimate > 0.33, `unbuf=${unbuf.exactBayesAccuracy.estimate}`)
  assert.ok(under.exactBayesAccuracy.estimate > 0.27, `under=${under.exactBayesAccuracy.estimate}`)
  assert.ok(under.exactBayesAccuracy.estimate < unbuf.exactBayesAccuracy.estimate)

  // Pareto double dominance: Amortized-Buffered-K4 strictly beats BOTH FreshCanary-K1 and ObliviousRetry2
  assert.ok(buf.totalAmortizedCost.estimate < fresh.totalAmortizedCost.estimate)
  assert.ok(buf.totalAmortizedCost.estimate < obliv.totalAmortizedCost.estimate)
})
