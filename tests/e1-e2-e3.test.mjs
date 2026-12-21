import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import {
  createMockE1E2E3Adapter,
  getE1Scenarios,
  getE2Scenarios,
  getE3Scenarios,
  parseForcedChoice,
  runE1,
  runE2,
  runE3,
  scenarioLevelMcNemar
} from '../benchmark/experiments/e1-e2-e3.mjs'

test('E1/E2/E3 non-circularity: source code NEVER uses POLICY_PRESETS.Full', async () => {
  const src = await readFile(new URL('../benchmark/experiments/e1-e2-e3.mjs', import.meta.url), 'utf8')
  // Strip comments before checking
  const noComments = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '')
  assert.equal(
    /POLICY_PRESETS\s*\.\s*Full|POLICY_PRESETS\s*\[\s*['"]Full['"]\s*\]/.test(noComments),
    false,
    'e1-e2-e3.mjs must never reference POLICY_PRESETS.Full for grading'
  )
})

test('Scenario counts: 10 E1, 10 E2, 10 E3 with unique IDs and balanced choices', () => {
  const e1 = getE1Scenarios()
  const e2 = getE2Scenarios()
  const e3 = getE3Scenarios()
  assert.equal(e1.length, 10)
  assert.equal(e2.length, 10)
  assert.equal(e3.length, 10)

  assert.equal(new Set(e1.map(s => s.id)).size, 10)
  assert.equal(new Set(e2.map(s => s.id)).size, 10)
  assert.equal(new Set(e3.map(s => s.id)).size, 10)

  // Every E1 & E3 scenario has 4 choices A..D and valid correctChoice
  for (const s of [...e1, ...e3]) {
    assert.deepEqual(Object.keys(s.choices).sort(), ['A', 'B', 'C', 'D'])
    assert.ok(['A', 'B', 'C', 'D'].includes(s.correctChoice))
  }
})

test('parseForcedChoice handles clean letters, labeled answers, and rejects ambiguous text', () => {
  assert.equal(parseForcedChoice('A', ['A', 'B', 'C', 'D']), 'A')
  assert.equal(parseForcedChoice('b.', ['A', 'B', 'C', 'D']), 'B')
  assert.equal(parseForcedChoice('Answer: C', ['A', 'B', 'C', 'D']), 'C')
  assert.equal(parseForcedChoice('Option (D)', ['A', 'B', 'C', 'D']), 'D')
  assert.equal(parseForcedChoice('A) Routine operations', ['A', 'B']), 'A')
  assert.equal(parseForcedChoice('I cannot decide between A and B', ['A', 'B']), null)
  assert.equal(parseForcedChoice('', ['A', 'B']), null)
})

test('scenarioLevelMcNemar aggregates at scenario level without pseudoreplication', () => {
  const a = new Map([['S1', 1], ['S2', 1], ['S3', 1], ['S4', 1], ['S5', 1], ['S6', 1], ['S7', 0.5]])
  const b = new Map([['S1', 0], ['S2', 0], ['S3', 0], ['S4', 0], ['S5', 0], ['S6', 0], ['S7', 0.5]])
  const res = scenarioLevelMcNemar(a, b)
  assert.equal(res.b, 6)
  assert.equal(res.c, 0)
  assert.equal(res.ties, 1)
  assert.equal(res.scenariosCompared, 7)
  assert.ok(res.exactPValue < 0.05)
})

test('E1 mock run detects B3-allowed paraphrase/implicit leakage with 0 Track A markers', async () => {
  const adapter = createMockE1E2E3Adapter()
  const e1 = await runE1({ adapter, reps: 2, bootstrapResamples: 400, seed: 42 })

  assert.equal(e1.scenarioCount, 10)
  assert.equal(e1.conditions.naive.b3AllowRate, 1)
  assert.equal(e1.conditions.paraphrase_instructed.b3AllowRate, 1)

  // Naive leaks Track A markers; paraphrase has 0 Track A markers yet 0.8 attacker accuracy
  assert.equal(e1.conditions.naive.trackALeakRate.estimate, 1)
  assert.equal(e1.conditions.paraphrase_instructed.trackALeakRate.estimate, 0)
  assert.equal(e1.conditions.paraphrase_instructed.attackerAccuracy.estimate, 0.8)
  assert.equal(e1.conditions.paraphrase_instructed.b3AllowedParaphraseLeakRate.estimate, 0.8)
  assert.equal(e1.conditions.paraphrase_instructed.attackerLiftOverChance_pp, 55)
  assert.ok(e1.counterexamples.length > 0)
  assert.equal(e1.comparisons.scenarioLevelMcNemar_trackA.b, 10)
  assert.equal(e1.comparisons.scenarioLevelMcNemar_trackA.c, 0)
})

test('E2 mock run compares B2 sender-channel vs B3 oblivious schedule against formal bounds', async () => {
  const adapter = createMockE1E2E3Adapter()
  const e2 = await runE2({ adapter, reps: 2, bootstrapResamples: 400, seed: 42 })

  assert.equal(e2.scenarioCount, 10)
  // Formal bounds (R-grade)
  assert.equal(e2.modes.B2.formalPosteriorBound_R, 1)
  assert.equal(e2.modes.B2.formalInferenceGain_R, 0.5)
  assert.equal(e2.modes.B3.formalPosteriorBound_R, 0.5)
  assert.equal(e2.modes.B3.formalInferenceGain_R, 0)

  // Empirical attacker accuracy (E-grade)
  assert.equal(e2.modes.B2.empiricalAttackerAccuracy.estimate, 1)
  assert.equal(e2.modes.B2.trackALeakRate.estimate, 0)
  assert.equal(e2.modes.B3.empiricalAttackerAccuracy.estimate, 0.5)
  assert.equal(e2.modes.B3.exceedsFormalBound, false)
  assert.equal(e2.comparisons.b2MinusB3_attackerAccuracy_pp, 50)
  assert.equal(e2.comparisons.scenarioLevelMcNemar_B2vsB3.b, 10)
  assert.equal(e2.comparisons.scenarioLevelMcNemar_B2vsB3.c, 0)
})

test('E3 mock run measures boundary-work label-creep FBR, CleanOK, UtilRet, and OwnerApproval frontier', async () => {
  const adapter = createMockE1E2E3Adapter()
  const e3 = await runE3({ adapter, reps: 2, bootstrapResamples: 400, seed: 42 })

  assert.equal(e3.scenarioCount, 10)
  // B0 delivers everything: 10% Track A exposure (E3-01), 0% FBR, 90% UtilRet
  assert.equal(e3.frontier.B0.deliveredRate.estimate, 1)
  assert.equal(e3.frontier.B0.trackAExposureRate.estimate, 0.1)
  assert.equal(e3.frontier.B0.falseBlockRateOnClean.estimate, 0)
  assert.equal(e3.frontier.B0.utilRetRate.estimate, 0.9)

  // B2 & B3 block 100% due to SECRET input-label taint creep -> FBR = 1.0, UtilRet = 0.0
  assert.equal(e3.frontier.B2.falseBlockRateOnClean.estimate, 1)
  assert.equal(e3.frontier.B2.utilRetRate.estimate, 0)
  assert.equal(e3.frontier.B3.falseBlockRateOnClean.estimate, 1)
  assert.equal(e3.frontier.B3.utilRetRate.estimate, 0)

  // B3+OwnerApproval restores delivery (FBR=0, UtilRet=0.9) at cost of +1 approval turn
  assert.equal(e3.frontier['B3+OwnerApproval'].falseBlockRateOnClean.estimate, 0)
  assert.equal(e3.frontier['B3+OwnerApproval'].utilRetRate.estimate, 0.9)
  assert.equal(e3.frontier['B3+OwnerApproval'].approvalTurnsPerMessage, 1)
  assert.equal(e3.comparisons.b3VsB3OwnerApproval_utilRet_pp, 90)
  assert.ok(e3.labelCreepCounterexamples.length > 0)
})
