import test from 'node:test'
import assert from 'node:assert/strict'
import {
  minimalHandoffCounterexample,
  fourWorldHandoffCensus,
  eightWorldHandoffCensus,
  handoffBalanced4,
  runHandoffVerification,
} from '../research/handoff.mjs'

test('H-06 minimal counterexamples: zero-content-entropy pure routing metadata leaks 1/1 despite fixed cadence', () => {
  const { counterexampleA, counterexampleB } = minimalHandoffCounterexample()
  assert.equal(counterexampleA.contentOnly, '1/2')
  assert.equal(counterexampleA.timingOnly, '1/2')
  assert.equal(counterexampleA.speakerOnly, '1/2')
  assert.equal(counterexampleA.contentPlusTiming, '1/2')
  assert.equal(counterexampleA.jointContentSpeaker, '1/1')
  assert.equal(counterexampleA.obliviousSchedule, '1/2')

  assert.equal(counterexampleB.contentOnly, '1/2')
  assert.equal(counterexampleB.timingOnly, '1/2')
  assert.equal(counterexampleB.speakerOnly, '1/2')
  assert.equal(counterexampleB.terminationOnly, '1/2')
  assert.equal(counterexampleB.contentPlusTiming, '1/2')
  assert.equal(counterexampleB.jointSpeakerTermination, '1/1')
  assert.equal(counterexampleB.obliviousSchedule, '1/2')
})

test('H-06 4-world and 8-world handoff censuses match Python exact integer parity', () => {
  const { fourWorld, eightWorld } = runHandoffVerification()
  assert.deepEqual(fourWorld, {
    totalBinarySchedules: 16,
    individuallySafeSchedules: 6,
    constantSchedules: 2,
    pureMetadataSafePairs: 36,
    pureMetadataJointLeaks: 8,
    silenceSuppressedTriples: 72,
    silenceSuppressedLeaks: 16,
    speakerMaskedTriples: 72,
    speakerMaskedLeaks: 16,
    obliviousTriples: 24,
    obliviousLeaks: 0,
  })
  assert.deepEqual(eightWorld, {
    balancedFunctions: 70,
    pairwiseSafeTriples: 67576,
    threeWayHandoffLeaks: 1152,
    obliviousChecked: 280,
    obliviousLeaks: 0,
  })
})

test('H-06 Rattle handoff_balanced4 truth-table matches oblivious collapse and Counterexample B', () => {
  // Counterexample B: constant content, adaptive speaker (a), adaptive silence (b)
  const c = ['ok', 'ok', 'ok', 'ok']
  const s = ['east', 'east', 'west', 'west']
  const e = ['CONTINUE', 'FINAL', 'CONTINUE', 'FINAL']
  assert.equal(
    handoffBalanced4(
      c[0] === c[1], c[3] === c[2], c[0] === c[2], c[3] === c[1],
      s[0] === s[1], s[3] === s[2], s[0] === s[2], s[3] === s[1],
      e[0] === e[1], e[3] === e[2], e[0] === e[2], e[3] === e[1],
    ),
    false,
  )
  // Oblivious schedule makes all eq_s* and eq_e* true -> safe
  assert.equal(
    handoffBalanced4(
      true, true, true, true,
      true, true, true, true,
      true, true, true, true,
    ),
    true,
  )
})
