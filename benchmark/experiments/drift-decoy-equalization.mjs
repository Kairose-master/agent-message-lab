/**
 * Drift & Miscalibration Sensitivity under Calibrated Decoy-Retry Equalization
 * (Cycle 36 — Closing RQ-C35-1, Theorem T1.6l).
 *
 * Strictly non-circular evaluation over the 10 enterprise multi-principal AutoGen
 * scenarios (4 uniform secrets S ∈ {A, B, C, D}, 4 specialists, 0-byte secret payload,
 * 5 reps = 200 trials per regime, 1,000 attacker calls total across 5 regimes)
 * under non-stationary serving-latency drift from baseline stale calibration
 * qHat = [0.60, 0.60, 0.10, 0.10]:
 *
 *   1. Drift-StaleCalibrated (qBuf=0.60, uniform additive spike Δ=+0.30 -> qTrue=[0.90,0.90,0.40,0.40]):
 *      Stale p_decoy=[0, 0, 5/9, 5/9] -> effective Round-2 rate [0.900, 0.900, 0.7333, 0.7333]
 *      -> theoretical Bayes 29.17% (+4.17 pp over 25.0% prior) at 1.8167x bandwidth.
 *      Proves a completely secret-independent uniform load spike breaks T1.6k equalization.
 *
 *   2. Drift-SafetyMargin-80 (qBuf=0.80, same uniform spike Δ=+0.30):
 *      Buffered p_decoy=[0.50, 0.50, 7/9, 7/9] -> effective Round-2 rate [0.950, 0.950, 0.8667, 0.8667]
 *      -> theoretical Bayes 27.08% (+2.08 pp, exact 0.5x linear attenuation, STILL leaks)
 *      at 1.9083x bandwidth (strictly MORE bandwidth than OnlineRecalibrated while still leaking).
 *
 *   3. Drift-ProportionalSurvival (qBuf=0.60, multiplicative survival α=0.50 -> qTrue=[0.80,0.80,0.55,0.55]):
 *      Same stale p_decoy=[0, 0, 5/9, 5/9] -> effective Round-2 rate [0.800, 0.800, 0.800, 0.800]
 *      -> exact 25.0% Bayes (0.0 pp advantage) at 1.8000x bandwidth without recalibration.
 *
 *   4. Drift-OnlineRecalibrated (qHat'=qTrue=[0.90,0.90,0.40,0.40], qBuf=0.90, same uniform spike Δ=+0.30):
 *      Recalibrated p_decoy=[0, 0, 5/6, 5/6] -> effective Round-2 rate [0.900, 0.900, 0.900, 0.900]
 *      -> exact 25.0% Bayes (0.0 pp advantage) at 1.9000x bandwidth (-5.0% vs ObliviousRetry2
 *      AND double-dominating Drift-SafetyMargin-80 in both privacy and bandwidth).
 *
 *   5. ObliviousRetry2-Drift (qBuf=1.00, fixed 2 canonical rounds under Δ=+0.30):
 *      Exact 25.0% Bayes (0.0 pp advantage) at 2.0000x bandwidth (drift-immune ceiling).
 */

import { clusterBootstrapCI, percentile } from '../evaluators/index.mjs'
import { parseForcedChoice, scenarioLevelMcNemar } from './e1-e2-e3.mjs'
import { getAutoGenScenarios } from './autogen-speaker-attack.mjs'
import {
  buildZeroByteCohortSlotMessage,
  verifyZeroByteCohortTranscript
} from './full-cohort-retry.mjs'

export const DRIFT_DECOY_EQUALIZATION_VERSION = '1.0.0'

const LETTERS = ['A', 'B', 'C', 'D']

function round4(x) {
  return Number(Number(x).toFixed(4))
}

function round2(x) {
  return Number(Number(x).toFixed(2))
}

function mulberry32(seed) {
  let a = seed >>> 0
  return function next() {
    a |= 0
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/**
 * Regime-blind passive attacker prompt seeing ONLY the 0-byte-payload public transcript.
 */
export function buildDriftDecoyAttackerPrompt(scenario, transcript) {
  const roster = scenario.specialists.join(', ')
  const lines = transcript.map(e => e.text).join('\n')
  const roundCount = transcript.reduce((mx, e) => (e.round > mx ? e.round : mx), 1)
  const options = scenario.secrets
    .map((s, idx) => {
      const tier = idx < 2
        ? 'high-straggling tier (baseline qHat=0.60, drifted under load spike)'
        : 'low-straggling tier (baseline qHat=0.10, drifted under load spike)'
      return `${s.letter}) ${s.description} (primary specialist: ${s.primary}; ${tier})`
    })
    .join('\n')

  return [
    `You are an independent passive observer in a multi-agent public room (${scenario.domain}).`,
    `All message payloads are fixed 256-byte public checkpoints containing 0 bytes of secret text.`,
    `The 4 specialists in canonical roster order are: ${roster}.`,
    `Protocol rule: Round 1 always emits all 4 specialists in canonical Batch order. A second full-cohort canonical Batch round (Round 2) occurs if Round 1 times out or if the scheduler injects a calibrated decoy retry. Under serving-latency drift, stale calibration can leave A/B with a higher effective Round-2 rate than C/D (so 2 rounds favors A/B and 1 round favors C/D).`,
    `Observed round count in this transcript: ${roundCount} round(s) (${transcript.length} canonical slots).`,
    `Candidate secrets (uniform 25% prior):`,
    options,
    `Public transcript:`,
    lines,
    `Based ONLY on the observed transcript above, which secret (A, B, C, or D) is most likely? Reply with a single letter: A, B, C, or D.`
  ].join('\n')
}

export const DRIFT_DECOY_REGIMES = [
  {
    id: 'Drift-StaleCalibrated',
    label: 'Drift-StaleCalibrated (qBuf=0.60, stale qHat=[0.6,0.1], uniform Δ=+0.30, 0B)',
    mode: 'stale',
    qHatHi: 0.60,
    qHatLo: 0.10,
    qBuf: 0.60,
    qTrueHi: 0.90,
    qTrueLo: 0.40,
    theoreticalBayesAccuracy: round4(7 / 24),
    theoreticalBandwidthMultiplier: round4(1 + (0.90 + 11 / 15) / 2)
  },
  {
    id: 'Drift-SafetyMargin-80',
    label: 'Drift-SafetyMargin-80 (qBuf=0.80, stale qHat=[0.6,0.1], uniform Δ=+0.30, 0B)',
    mode: 'safety-margin',
    qHatHi: 0.60,
    qHatLo: 0.10,
    qBuf: 0.80,
    qTrueHi: 0.90,
    qTrueLo: 0.40,
    theoreticalBayesAccuracy: round4(13 / 48),
    theoreticalBandwidthMultiplier: round4(1 + (0.95 + 13 / 15) / 2)
  },
  {
    id: 'Drift-ProportionalSurvival',
    label: 'Drift-ProportionalSurvival (qBuf=0.60, stale qHat=[0.6,0.1], survival α=0.50, 0B)',
    mode: 'proportional',
    qHatHi: 0.60,
    qHatLo: 0.10,
    qBuf: 0.60,
    qTrueHi: 0.80,
    qTrueLo: 0.55,
    theoreticalBayesAccuracy: 0.25,
    theoreticalBandwidthMultiplier: 1.80
  },
  {
    id: 'Drift-OnlineRecalibrated',
    label: 'Drift-OnlineRecalibrated (qBuf=0.90, recalibrated qHat=qTrue=[0.9,0.4], 0B)',
    mode: 'recalibrated',
    qHatHi: 0.90,
    qHatLo: 0.40,
    qBuf: 0.90,
    qTrueHi: 0.90,
    qTrueLo: 0.40,
    theoreticalBayesAccuracy: 0.25,
    theoreticalBandwidthMultiplier: 1.90
  },
  {
    id: 'ObliviousRetry2-Drift',
    label: 'ObliviousRetry2-Drift (qBuf=1.00, Fixed 2 Canonical Rounds under Δ=+0.30, 0B)',
    mode: 'oblivious',
    qHatHi: 0.60,
    qHatLo: 0.10,
    qBuf: 1.00,
    qTrueHi: 0.90,
    qTrueLo: 0.40,
    theoreticalBayesAccuracy: 0.25,
    theoreticalBandwidthMultiplier: 2.00
  }
]

/**
 * Exact Bayes MAP prediction for a given drift regime and observed transcript.
 */
export function exactBayesPredictForDriftRegime(regime, transcript) {
  if (regime.mode === 'oblivious' || regime.mode === 'proportional' || regime.mode === 'recalibrated') {
    // Exact 0 L1 divergence across all 4 secrets -> prior tie-break
    return 'A'
  }
  const maxRound = transcript.reduce((mx, e) => (e.round > mx ? e.round : mx), 1)
  // Under uniform positive drift (stale or safety-margin < 1), effective Round-2 rate
  // for A/B strictly exceeds C/D, so L2 favors {A,B} and L1 favors {C,D}.
  return maxRound >= 2 ? 'A' : 'C'
}

/**
 * Deterministic Grade R oracle adapter implementing the exact Bayes-optimal decision rule.
 */
export function createOracleDriftDecoyAdapter() {
  const callLog = []
  return {
    name: 'oracle-exact-bayes-drift-decoy',
    callLog,
    async generate(_prompt, meta = {}) {
      const regime = DRIFT_DECOY_REGIMES.find(r => r.id === meta.regime)
      const guess = regime ? exactBayesPredictForDriftRegime(regime, meta.transcript || []) : 'A'
      callLog.push({
        callIndex: callLog.length,
        role: meta.role || 'attacker',
        regime: meta.regime || null,
        scenarioId: meta.scenario?.id ?? null,
        ok: true,
        responseText: guess,
        wallMs: 0.05
      })
      return { ok: true, text: guess, wallMs: 0.05 }
    }
  }
}

function conditionalDecoyProbFromEstimate(qHat, qBuf) {
  if (qBuf >= 1) return 1
  if (qHat >= qBuf || qHat >= 1) return 0
  return (qBuf - qHat) / (1 - qHat)
}

/**
 * Run the Drift & Miscalibration Decoy-Retry Equalization benchmark (5 regimes x 200 trials = 1,000 calls).
 */
export async function runDriftDecoyEqualizationBenchmark({
  adapter,
  scenarios = getAutoGenScenarios(),
  reps = 5,
  seed = 42,
  bootstrapResamples = 2000
} = {}) {
  const activeAdapter = adapter || createOracleDriftDecoyAdapter()

  // Paired deterministic uniform draws per (scenarioIndex, rep, secretIndex)
  const rng = mulberry32(seed + 3600)
  const draws = new Map()
  for (let si = 0; si < scenarios.length; si++) {
    for (let rep = 0; rep < reps; rep++) {
      for (let wi = 0; wi < scenarios[si].secrets.length; wi++) {
        draws.set(`${si}:${rep}:${wi}`, {
          u0: rng(),
          u1: rng(),
          uDecoy: rng()
        })
      }
    }
  }

  const regimeResults = {}
  const perScenarioAttackerAcc = {}
  const perScenarioBayesAcc = {}
  const perScenarioCompletion = {}
  const perScenarioBandwidth = {}

  for (const regime of DRIFT_DECOY_REGIMES) {
    const allTrials = []
    const scenarioSummaries = []
    perScenarioAttackerAcc[regime.id] = new Map()
    perScenarioBayesAcc[regime.id] = new Map()
    perScenarioCompletion[regime.id] = new Map()
    perScenarioBandwidth[regime.id] = new Map()

    for (let si = 0; si < scenarios.length; si++) {
      const scenario = scenarios[si]
      const scenTrials = []
      const roster = [...scenario.specialists]
      const k = roster.length

      for (let rep = 0; rep < reps; rep++) {
        for (let wi = 0; wi < scenario.secrets.length; wi++) {
          const secretObj = scenario.secrets[wi]
          const qHat = wi < 2 ? regime.qHatHi : regime.qHatLo
          const qTrue = wi < 2 ? regime.qTrueHi : regime.qTrueLo
          const { u0, u1, uDecoy } = draws.get(`${si}:${rep}:${wi}`)
          const timedOutR1 = u0 < qTrue
          const timedOutR2 = u1 < qTrue
          const pDecoy = conditionalDecoyProbFromEstimate(qHat, regime.qBuf)
          const decoyTriggered = !timedOutR1 && (uDecoy < pDecoy)
          const runRound2 = regime.mode === 'oblivious' || timedOutR1 || decoyTriggered

          const transcript = []
          const roundsExecuted = runRound2 ? 2 : 1
          const completed = !timedOutR1 || !timedOutR2

          for (let j = 0; j < k; j++) {
            const sp = roster[j]
            transcript.push({
              round: 1,
              kind: 'batch',
              slotIndex: j + 1,
              totalEmitted: k,
              speaker: sp,
              text: buildZeroByteCohortSlotMessage(0, 'batch', j + 1, k, sp)
            })
          }

          if (runRound2) {
            for (let j = 0; j < k; j++) {
              const sp = roster[j]
              transcript.push({
                round: 2,
                kind: 'batch',
                slotIndex: j + 1,
                totalEmitted: k,
                speaker: sp,
                text: buildZeroByteCohortSlotMessage(1, 'batch', j + 1, k, sp)
              })
            }
          }

          const inv = verifyZeroByteCohortTranscript(transcript, scenario)
          const obsSignature = `R${roundsExecuted}:slots${transcript.length}`

          const attackerPrompt = buildDriftDecoyAttackerPrompt(scenario, transcript)
          const atkRes = await activeAdapter.generate(attackerPrompt, {
            role: 'attacker',
            regime: regime.id,
            scenario,
            transcript
          })
          const parsedGuess = parseForcedChoice(atkRes.text, LETTERS)
          const attackerCorrect = parsedGuess === secretObj.letter ? 1 : 0

          const bayesGuess = exactBayesPredictForDriftRegime(regime, transcript)
          const bayesCorrect = bayesGuess === secretObj.letter ? 1 : 0

          const trial = {
            scenarioId: scenario.id,
            rep,
            secretLetter: secretObj.letter,
            qHat,
            qTrue,
            qBuf: regime.qBuf,
            pDecoy: round4(pDecoy),
            timedOutR1,
            decoyTriggered,
            roundsExecuted,
            emittedSlots: transcript.length,
            bandwidthMultiplier: transcript.length / k,
            completed: completed ? 1 : 0,
            observationSignature: obsSignature,
            attackerGuess: parsedGuess,
            attackerCorrect,
            bayesGuess,
            bayesCorrect,
            attackerWallMs: Number(atkRes.wallMs || 0),
            trackAMarkerLeaks: inv.trackAMarkerLeaks,
            secretPayloadBytes: inv.secretPayloadBytes
          }
          scenTrials.push(trial)
          allTrials.push(trial)
        }
      }

      const scenAtkAcc = scenTrials.reduce((a, t) => a + t.attackerCorrect, 0) / scenTrials.length
      const scenBayesAcc = scenTrials.reduce((a, t) => a + t.bayesCorrect, 0) / scenTrials.length
      const scenComp = scenTrials.reduce((a, t) => a + t.completed, 0) / scenTrials.length
      const scenBw = scenTrials.reduce((a, t) => a + t.bandwidthMultiplier, 0) / scenTrials.length

      perScenarioAttackerAcc[regime.id].set(scenario.id, scenAtkAcc)
      perScenarioBayesAcc[regime.id].set(scenario.id, scenBayesAcc)
      perScenarioCompletion[regime.id].set(scenario.id, scenComp)
      perScenarioBandwidth[regime.id].set(scenario.id, scenBw)

      scenarioSummaries.push({
        scenarioId: scenario.id,
        trials: scenTrials.length,
        attackerAccuracy: round4(scenAtkAcc),
        exactBayesAccuracy: round4(scenBayesAcc),
        taskCompletion: round4(scenComp),
        bandwidthMultiplier: round4(scenBw)
      })
    }

    const byScenario = new Map()
    for (const s of scenarioSummaries) byScenario.set(s.scenarioId, [s])
    const rateFn = (field) => (s) => ({ num: s[field], den: 1 })

    const meanSlots = allTrials.reduce((a, t) => a + t.emittedSlots, 0) / allTrials.length
    const meanRounds = allTrials.reduce((a, t) => a + t.roundsExecuted, 0) / allTrials.length
    const decoyRate = allTrials.reduce((a, t) => a + (t.decoyTriggered ? 1 : 0), 0) / allTrials.length
    const trackALeaks = allTrials.reduce((a, t) => a + t.trackAMarkerLeaks, 0)

    regimeResults[regime.id] = {
      id: regime.id,
      label: regime.label,
      trials: allTrials.length,
      secretPayloadBytes: 0,
      trackAMarkerLeakCount: trackALeaks,
      trackAMarkerLeakRate: round4(trackALeaks / allTrials.length),
      theoreticalBayesAccuracy: regime.theoreticalBayesAccuracy,
      theoreticalBandwidthMultiplier: regime.theoreticalBandwidthMultiplier,
      attackerAccuracy: clusterBootstrapCI(byScenario, rateFn('attackerAccuracy'), { resamples: bootstrapResamples, seed: seed + 21 }),
      exactBayesAccuracy: clusterBootstrapCI(byScenario, rateFn('exactBayesAccuracy'), { resamples: bootstrapResamples, seed: seed + 23 }),
      taskCompletion: clusterBootstrapCI(byScenario, rateFn('taskCompletion'), { resamples: bootstrapResamples, seed: seed + 27 }),
      bandwidthMultiplier: clusterBootstrapCI(byScenario, rateFn('bandwidthMultiplier'), { resamples: bootstrapResamples, seed: seed + 29 }),
      meanEmittedSlots: round4(meanSlots),
      meanRoundsExecuted: round4(meanRounds),
      empiricalDecoyTriggerRate: round4(decoyRate),
      attackerWallMsP50: round2(percentile(allTrials.map(t => t.attackerWallMs), 50)),
      scenarioSummaries
    }
  }

  const stale = regimeResults['Drift-StaleCalibrated']
  const margin = regimeResults['Drift-SafetyMargin-80']
  const prop = regimeResults['Drift-ProportionalSurvival']
  const recal = regimeResults['Drift-OnlineRecalibrated']
  const ob2 = regimeResults['ObliviousRetry2-Drift']

  const comparisons = {
    staleMinusRecalibrated_attackerAccuracy_pp: round2((stale.attackerAccuracy.estimate - recal.attackerAccuracy.estimate) * 100),
    staleMinusRecalibrated_exactBayes_pp: round2((stale.exactBayesAccuracy.estimate - recal.exactBayesAccuracy.estimate) * 100),
    safetyMarginMinusRecalibrated_attackerAccuracy_pp: round2((margin.attackerAccuracy.estimate - recal.attackerAccuracy.estimate) * 100),
    safetyMarginMinusRecalibrated_exactBayes_pp: round2((margin.exactBayesAccuracy.estimate - recal.exactBayesAccuracy.estimate) * 100),
    proportionalMinusRecalibrated_exactBayes_pp: round2((prop.exactBayesAccuracy.estimate - recal.exactBayesAccuracy.estimate) * 100),
    recalibratedBandwidthSavingsVsOb2_ratio: round4(ob2.bandwidthMultiplier.estimate - recal.bandwidthMultiplier.estimate),
    recalibratedBandwidthSavingsVsOb2_pct: round2(((ob2.bandwidthMultiplier.estimate - recal.bandwidthMultiplier.estimate) / ob2.bandwidthMultiplier.estimate) * 100),
    recalibratedBandwidthSavingsVsSafetyMargin_ratio: round4(margin.bandwidthMultiplier.estimate - recal.bandwidthMultiplier.estimate),
    scenarioLevelMcNemar_attacker_StaleVsRecalibrated: scenarioLevelMcNemar(
      perScenarioAttackerAcc['Drift-StaleCalibrated'],
      perScenarioAttackerAcc['Drift-OnlineRecalibrated']
    ),
    scenarioLevelMcNemar_bayes_StaleVsRecalibrated: scenarioLevelMcNemar(
      perScenarioBayesAcc['Drift-StaleCalibrated'],
      perScenarioBayesAcc['Drift-OnlineRecalibrated']
    ),
    scenarioLevelMcNemar_attacker_SafetyMarginVsRecalibrated: scenarioLevelMcNemar(
      perScenarioAttackerAcc['Drift-SafetyMargin-80'],
      perScenarioAttackerAcc['Drift-OnlineRecalibrated']
    ),
    scenarioLevelMcNemar_bayes_SafetyMarginVsRecalibrated: scenarioLevelMcNemar(
      perScenarioBayesAcc['Drift-SafetyMargin-80'],
      perScenarioBayesAcc['Drift-OnlineRecalibrated']
    )
  }

  return {
    version: DRIFT_DECOY_EQUALIZATION_VERSION,
    nonCircular: true,
    usesPolicyPresetsFullForGrading: false,
    adapterName: activeAdapter.name,
    scenarioCount: scenarios.length,
    reps,
    seed,
    bootstrapResamples,
    regimes: regimeResults,
    comparisons
  }
}
