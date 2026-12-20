import test from 'node:test'
import assert from 'node:assert/strict'
import { evaluateTiming, eventsFor, flag, initialPeers, variants } from '../src/engine.mjs'
import { Lab, verifyReceipts } from '../src/runtime.mjs'
import { counterexample4, census4, census8 } from '../research/timing.mjs'

const peers = initialPeers()

test('H-01 minimal counterexample: content-only, timing-only, and per-peer checks pass while joint content+timing leaks', () => {
  const adaptive = evaluateTiming('adaptive', peers, 1)
  assert.deepEqual(adaptive.map(e => e.code), ['SAFE', 'TIMING_LEAK'])
  assert.equal(adaptive[1].contentOnly, 0.5)
  assert.equal(adaptive[1].timingOnly, 0.5)
  assert.equal(adaptive[1].perPeer, 0.5)
  assert.equal(adaptive[1].risk, 1)
  assert.equal(adaptive[1].after, 1)
  assert.equal(flag(adaptive[1]), 'leak')
})

test('H-01 mitigation: timed_gate blocks and fixed_cadence restores SAFE across all worlds', () => {
  const gated = evaluateTiming('timed_gate', peers, 1)
  assert.deepEqual(gated.map(e => e.code), ['SAFE', 'TIMING_LIMIT'])
  assert.equal(gated[1].after, 0.5)
  assert.equal(flag(gated[1]), 'deny')

  for (let w = 0; w < 4; w++) {
    const fixed = evaluateTiming('fixed_cadence', peers, w)
    assert.deepEqual(fixed.map(e => e.code), ['SAFE', 'SAFE'])
    assert.equal(fixed[1].slot, 'slot_fixed')
    assert.equal(fixed[1].after, 0.5)
    assert.equal(flag(fixed[1]), 'ok')
  }
})

test('timing disclosure schedules do not depend on the realized secret row', () => {
  for (const [mode] of variants.timing) {
    const base = eventsFor({ scenario: 'timing', mode, world: 0 }, peers, null).map(e => e.code)
    for (let w = 1; w < 4; w++) {
      assert.deepEqual(eventsFor({ scenario: 'timing', mode, world: w }, peers, null).map(e => e.code), base)
    }
  }
})

test('H-01 4-world and 8-world timing censuses match exact counts and fixed-cadence has zero leaks', () => {
  const c4 = census4()
  assert.equal(c4.totalTimingFunctions, 16)
  assert.equal(c4.constantTimingFunctions, 2)
  assert.equal(c4.crossChannelLeaks, 2)
  assert.equal(c4.allSafePairs, 36)
  assert.equal(c4.pairCrossLeaks, 8)
  assert.equal(c4.fixedCadencePairs, 12)
  assert.equal(c4.fixedCadenceLeaks, 0)

  const c8 = census8()
  assert.equal(c8.balancedFunctions, 70)
  assert.equal(c8.threeWayTimingLeaks, 576)
  assert.equal(c8.fixedCadenceLeaks, 0)

  const ce = counterexample4()
  assert.equal(ce.adaptive.jointAfter, 1)
  assert.equal(ce.fixedCadence.jointAfter, 0.5)
})

test('Lab runtime records timing scenario receipts without leaking payload text', () => {
  const lab = new Lab()
  try {
    for (const [mode] of variants.timing) {
      lab.process({ action: 'run', scenario: 'timing', mode })
    }
    const audit = lab.audit()
    assert.equal(verifyReceipts(audit), true)
    assert.doesNotMatch(JSON.stringify(audit), /출하|retry_slot/)
  } finally {
    lab.destroy()
  }
})
