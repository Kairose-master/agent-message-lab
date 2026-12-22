import test from 'node:test'
import assert from 'node:assert/strict'
import {
  getQuiescentDrainRegimes,
  effectiveCanaryTimeoutProb,
  marginalGatedRound2ProbForDrain,
  slowDrainProb,
  exactBayesPredictForDrainRegime,
  createOracleQuiescentDrainAdapter,
  runQuiescentDrainTimingBenchmark
} from '../benchmark/experiments/quiescent-drain-timing.mjs'

test('T1.6p Quiescent-Drain Timing: exact channel rates, conservation law & Bayes predictor', () => {
  const byId = Object.fromEntries(getQuiescentDrainRegimes().map(r => [r.id, r]))

  // EventDriven-Drain: canary marginal L1 = 0, timing L1 = 1.40
  assert.equal(marginalGatedRound2ProbForDrain(byId['EventDriven-Drain'], true), marginalGatedRound2ProbForDrain(byId['EventDriven-Drain'], false))
  assert.ok(Math.abs(slowDrainProb(byId['EventDriven-Drain'], true) - 0.80) < 1e-12)
  assert.ok(Math.abs(slowDrainProb(byId['EventDriven-Drain'], false) - 0.10) < 1e-12)

  // HardCutoff-Drain: timing L1 = 0, residual canary contention C_eff(hi)=0.76 vs C_eff(lo)=0.27
  assert.equal(slowDrainProb(byId['HardCutoff-Drain'], true), 0)
  assert.equal(slowDrainProb(byId['HardCutoff-Drain'], false), 0)
  assert.ok(Math.abs(effectiveCanaryTimeoutProb(byId['HardCutoff-Drain'], true) - 0.76) < 1e-12)
  assert.ok(Math.abs(effectiveCanaryTimeoutProb(byId['HardCutoff-Drain'], false) - 0.27) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForDrain(byId['HardCutoff-Drain'], true) - 0.758) < 1e-12)
  assert.ok(Math.abs(marginalGatedRound2ProbForDrain(byId['HardCutoff-Drain'], false) - 0.366) < 1e-12)

  // PartialPad-Drain: half the timing gap of EventDriven (0.35 vs 0.70)
  assert.ok(Math.abs((slowDrainProb(byId['PartialPad-Drain'], true) - slowDrainProb(byId['PartialPad-Drain'], false)) - 0.35) < 1e-12)

  // FixedDeadline-Pad: zero timing AND zero canary gap
  assert.equal(slowDrainProb(byId['FixedDeadline-Pad'], true), 0)
  assert.equal(slowDrainProb(byId['FixedDeadline-Pad'], false), 0)
  assert.equal(marginalGatedRound2ProbForDrain(byId['FixedDeadline-Pad'], true), marginalGatedRound2ProbForDrain(byId['FixedDeadline-Pad'], false))

  // Bayes predictor sanity
  assert.equal(exactBayesPredictForDrainRegime(byId['FixedDeadline-Pad'], 'FIXED', [1, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForDrainRegime(byId['EventDriven-Drain'], 'SLOW', [1, 1, 1, 1]), 'A')
  assert.equal(exactBayesPredictForDrainRegime(byId['EventDriven-Drain'], 'FAST', [2, 2, 2, 2]), 'C')
  assert.equal(exactBayesPredictForDrainRegime(byId['HardCutoff-Drain'], 'FIXED', [1, 2, 2, 2]), 'A')
  assert.equal(exactBayesPredictForDrainRegime(byId['HardCutoff-Drain'], 'FIXED', [2, 1, 1, 1]), 'C')
})

test('T1.6p Quiescent-Drain Timing: non-circular Grade R oracle benchmark, conservation law & Pareto dominance', async () => {
  const res = await runQuiescentDrainTimingBenchmark({
    adapter: createOracleQuiescentDrainAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const ev = res.regimes['EventDriven-Drain']
  const hc = res.regimes['HardCutoff-Drain']
  const pp = res.regimes['PartialPad-Drain']
  const fd = res.regimes['FixedDeadline-Pad']
  const ob = res.regimes['ObliviousRetry2']

  for (const reg of [ev, hc, pp, fd, ob]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Zero-leakage regimes hold exact 25% Bayes
  for (const reg of [fd, ob]) {
    assert.equal(reg.exactBayesAccuracy.estimate, 0.25)
    assert.equal(reg.attackerAccuracy.estimate, 0.25)
  }

  // Conservation impossibility: BOTH EventDriven (timing) AND HardCutoff (residual contention) AND PartialPad leak strictly > 25%
  assert.ok(pp.exactBayesAccuracy.estimate > 0.25, `pp=${pp.exactBayesAccuracy.estimate}`)
  assert.ok(hc.exactBayesAccuracy.estimate > 0.25, `hc=${hc.exactBayesAccuracy.estimate}`)
  assert.ok(ev.exactBayesAccuracy.estimate > pp.exactBayesAccuracy.estimate, `ev=${ev.exactBayesAccuracy.estimate} vs pp=${pp.exactBayesAccuracy.estimate}`)
  assert.ok(ev.exactBayesAccuracy.estimate > hc.exactBayesAccuracy.estimate, `ev=${ev.exactBayesAccuracy.estimate} vs hc=${hc.exactBayesAccuracy.estimate}`)

  // Pareto dominance: FixedDeadline-Pad strictly beats ObliviousRetry2 (2.00x) on total amortized cost
  assert.ok(fd.totalAmortizedCost.estimate < ob.totalAmortizedCost.estimate, `fd=${fd.totalAmortizedCost.estimate}`)
})
