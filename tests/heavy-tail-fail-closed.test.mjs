import test from 'node:test'
import assert from 'node:assert/strict'
import {
  getHeavyTailFallbackRegimes,
  effectiveFallbackSelectHiProb,
  marginalGatedRound2ProbForFallback,
  exactBayesPredictForFallbackRegime,
  createOracleHeavyTailFallbackAdapter,
  runHeavyTailFallbackBenchmark
} from '../benchmark/experiments/heavy-tail-fail-closed.mjs'

test('T1.6q Heavy-Tail Fail-Closed: exact channel rates, amplification paradox & Bayes predictor', () => {
  const byId = Object.fromEntries(getHeavyTailFallbackRegimes().map(r => [r.id, r]))

  // FailClosed-rHi (cFb = 1.00): cEff(hi)=0.84, cEff(lo)=0.28 -> R2 = 0.822 vs 0.374 -> L1 = 0.896
  assert.ok(Math.abs(effectiveFallbackSelectHiProb(byId['FailClosed-rHi'], true) - 0.84) < 1e-12)
  assert.ok(Math.abs(effectiveFallbackSelectHiProb(byId['FailClosed-rHi'], false) - 0.28) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['FailClosed-rHi'], true) - 0.822) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['FailClosed-rHi'], false) - 0.374) < 1e-12)

  // HardCutoff-Drain (cFb = 0.90): cEff(hi)=0.76, cEff(lo)=0.27 -> R2 = 0.758 vs 0.366 -> L1 = 0.784
  assert.ok(Math.abs(effectiveFallbackSelectHiProb(byId['HardCutoff-Drain'], true) - 0.76) < 1e-12)
  assert.ok(Math.abs(effectiveFallbackSelectHiProb(byId['HardCutoff-Drain'], false) - 0.27) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['HardCutoff-Drain'], true) - 0.758) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['HardCutoff-Drain'], false) - 0.366) < 1e-12)

  // FailClosed strictly amplifies L1 over HardCutoff (0.896 > 0.784)
  const l1FailClosed = 2 * Math.abs(marginalGatedRound2ProbForFallback(byId['FailClosed-rHi'], true) - marginalGatedRound2ProbForFallback(byId['FailClosed-rHi'], false))
  const l1HardCutoff = 2 * Math.abs(marginalGatedRound2ProbForFallback(byId['HardCutoff-Drain'], true) - marginalGatedRound2ProbForFallback(byId['HardCutoff-Drain'], false))
  assert.ok(l1FailClosed > l1HardCutoff)

  // EstBaseline-Fallback (cFb = 0.35): cEff(hi)=0.32, cEff(lo)=0.215 -> R2 = 0.406 vs 0.322 -> L1 = 0.168
  assert.ok(Math.abs(effectiveFallbackSelectHiProb(byId['EstBaseline-Fallback'], true) - 0.32) < 1e-12)
  assert.ok(Math.abs(effectiveFallbackSelectHiProb(byId['EstBaseline-Fallback'], false) - 0.215) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['EstBaseline-Fallback'], true) - 0.406) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['EstBaseline-Fallback'], false) - 0.322) < 1e-12)

  // BaselineMatch-Fallback (cFb = c0 = 0.20): exact zero L1 even under heavy-tail u_hi=0.80 != u_lo=0.10
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['BaselineMatch-Fallback'], true) - 0.31) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForFallback(byId['BaselineMatch-Fallback'], false) - 0.31) < 1e-12)

  // Bayes predictor sanity
  assert.equal(exactBayesPredictForFallbackRegime(byId['BaselineMatch-Fallback'], [1, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForFallbackRegime(byId['ObliviousRetry2'], [2, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForFallbackRegime(byId['FailClosed-rHi'], [1, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForFallbackRegime(byId['FailClosed-rHi'], [2, 1, 1, 1]), 'C')
  assert.equal(exactBayesPredictForFallbackRegime(byId['HardCutoff-Drain'], [1, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForFallbackRegime(byId['HardCutoff-Drain'], [2, 1, 1, 1]), 'C')
})

test('T1.6q Heavy-Tail Fail-Closed: non-circular Grade R oracle benchmark, amplification paradox & Pareto dominance', async () => {
  const res = await runHeavyTailFallbackBenchmark({
    adapter: createOracleHeavyTailFallbackAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const fc = res.regimes['FailClosed-rHi']
  const hc = res.regimes['HardCutoff-Drain']
  const eb = res.regimes['EstBaseline-Fallback']
  const bm = res.regimes['BaselineMatch-Fallback']
  const ob = res.regimes['ObliviousRetry2']

  for (const reg of [fc, hc, eb, bm, ob]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Zero-leakage regimes hold exact 25% Bayes
  for (const reg of [bm, ob]) {
    assert.equal(reg.exactBayesAccuracy.estimate, 0.25)
    assert.equal(reg.attackerAccuracy.estimate, 0.25)
  }

  // Fail-Closed Amplification Paradox: FailClosed >= HardCutoff on leakage AND strictly > HardCutoff on bandwidth!
  assert.ok(fc.exactBayesAccuracy.estimate > 0.25, `fc=${fc.exactBayesAccuracy.estimate}`)
  assert.ok(hc.exactBayesAccuracy.estimate > 0.25, `hc=${hc.exactBayesAccuracy.estimate}`)
  assert.ok(fc.exactBayesAccuracy.estimate >= hc.exactBayesAccuracy.estimate, `fc=${fc.exactBayesAccuracy.estimate} vs hc=${hc.exactBayesAccuracy.estimate}`)
  assert.ok(fc.totalAmortizedCost.estimate > hc.totalAmortizedCost.estimate, `fcCost=${fc.totalAmortizedCost.estimate} vs hcCost=${hc.totalAmortizedCost.estimate}`)

  // EstBaseline strictly attenuates HardCutoff
  assert.ok(eb.exactBayesAccuracy.estimate < hc.exactBayesAccuracy.estimate, `eb=${eb.exactBayesAccuracy.estimate} vs hc=${hc.exactBayesAccuracy.estimate}`)

  // Pareto dominance: BaselineMatch-Fallback achieves exact 25% Bayes and strictly beats ObliviousRetry2 (2.00x)
  assert.ok(bm.totalAmortizedCost.estimate < ob.totalAmortizedCost.estimate, `bmCost=${bm.totalAmortizedCost.estimate}`)
  assert.ok(bm.totalAmortizedCost.estimate < fc.totalAmortizedCost.estimate, `bmCost=${bm.totalAmortizedCost.estimate} vs fcCost=${fc.totalAmortizedCost.estimate}`)
})
