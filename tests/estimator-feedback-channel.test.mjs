import test from 'node:test'
import assert from 'node:assert/strict'
import {
  createOracleFeedbackAdapter,
  runEstimatorFeedbackBenchmark
} from '../benchmark/experiments/estimator-feedback-channel.mjs'

test('estimator-feedback-channel: oracle Grade R verifies T1.6m second-order leak, damping attenuation, retroactive decoy de-anonymization, and public/canary restoration', async () => {
  const res = await runEstimatorFeedbackBenchmark({
    adapter: createOracleFeedbackAdapter(),
    reps: 5,
    seed: 42,
    bootstrapResamples: 200
  })

  assert.equal(res.nonCircular, true)
  assert.equal(res.usesPolicyPresetsFullForGrading, false)

  const ep1 = res.regimes['Ep1-Only-Equalized']
  const strong = res.regimes['StatefulFeedback-Strong']
  const damped = res.regimes['StatefulFeedback-Damped']
  const pub = res.regimes['PublicTranscript-Feedback']
  const canary = res.regimes['ExogenousCanary-Recal']

  for (const reg of [ep1, strong, damped, pub, canary]) {
    assert.equal(reg.secretPayloadBytes, 0)
    assert.equal(reg.trackAMarkerLeakCount, 0)
    assert.equal(reg.trials, 200)
  }

  // Control Ep1-Only, PublicTranscript-Feedback, and ExogenousCanary-Recal hold exact 25% Bayes
  for (const reg of [ep1, pub, canary]) {
    assert.equal(reg.exactBayesAccuracy.estimate, 0.25)
    assert.equal(reg.attackerAccuracy.estimate, 0.25)
  }

  // StatefulFeedback-Strong leaks massively (>35%), Damped leaks >28% and <Strong
  assert.ok(strong.exactBayesAccuracy.estimate > 0.35, `expected strong > 0.35, got ${strong.exactBayesAccuracy.estimate}`)
  assert.ok(damped.exactBayesAccuracy.estimate > 0.28, `expected damped > 0.28, got ${damped.exactBayesAccuracy.estimate}`)
  assert.ok(damped.exactBayesAccuracy.estimate < strong.exactBayesAccuracy.estimate, 'damping attenuates leak')

  // Retroactive decoy de-anonymization: P(X1=1 | L1=2, L2=2) > P(X1=1 | L1=2) > P(X1=1 | L1=2, L2=1)
  assert.ok(
    strong.retroactiveDeanonymization.pGenuineGiven22 > strong.retroactiveDeanonymization.pGenuineGivenL1_2,
    'L2=2 retroactively increases genuine-timeout odds'
  )
  assert.ok(
    strong.retroactiveDeanonymization.pGenuineGiven21 < strong.retroactiveDeanonymization.pGenuineGivenL1_2,
    'L2=1 retroactively indicates synthetic decoy'
  )

  // ExogenousCanary-Recal strictly saves bandwidth vs 2.0x ObliviousRetry2
  assert.ok(canary.bandwidthMultiplier.estimate < 1.90)
})
