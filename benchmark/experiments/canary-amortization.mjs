/**
 * Exogenous Canary-Probe Amortization vs. Bursty Non-Stationary Drift
 * Pareto Frontier (Cycle 38 — Closing RQ-C37-2, Theorem T1.6n).
 *
 * Strictly non-circular evaluation over the 10 enterprise multi-principal AutoGen
 * scenarios (4 uniform secrets S in {A, B, C, D}, 4 specialists, 0-byte secret
 * payload, 5 reps = 200 trials per regime, 1,000 attacker calls total across
 * 5 regimes) across a K = 4 canary epoch where bursty additive drift Delta = +0.36
 * arrives at offset j = 1 (leaving K - j = 3 stale episodes) on baseline cohort
 * timeout rates p = [0.40, 0.40, 0.04, 0.04] (q_max = 0.40, c_probe = 0.52):
 *
 *   1. FreshCanary-K1 (K=1, m=0):
 *      Fresh exogenous canary probe before every episode. Exact L1 = 0,
 *      theoretical Bayes = 25.0%, but pays full probe overhead (total 2.190x/ep
 *      under bursty drift; 1.920x/ep even under stationary baseline).
 *
 *   2. Amortized-Unbuffered-K4 (K=4, m=0, r_buf=0.40):
 *      Single canary probe amortized over K=4 episodes with zero drift headroom.
 *      Post-drift public Round-2 rates overflow to [0.76, 0.76, 0.40, 0.40] for
 *      3 stale episodes -> theoretical Bayes = 37.57% (+12.57 pp over 25% prior).
 *
 *   3. Amortized-Underbuffered-K4 (K=4, m=0.18 = Delta/2, r_buf=0.58):
 *      Partial drift headroom cuts single-episode L1 by exactly 50% (0.36 vs 0.72)
 *      -> graceful degradation to theoretical Bayes = 31.10% (+6.10 pp).
 *
 *   4. Amortized-Buffered-K4 (K=4, m=0.36 = Delta, r_buf=0.76):
 *      Secret-independent headroom buffer m = Delta absorbs the bursty drift across
 *      all K=4 episodes without re-probing -> exact L1 = 0, theoretical Bayes = 25.0%,
 *      and total amortized cost 1.890x/ep strictly dominating BOTH FreshCanary-K1
 *      (2.190x drifted / 1.920x stationary) AND ObliviousRetry2 (2.000x).
 *
 *   5. ObliviousRetry2 (fixed r=1.00, c_probe=0):
 *      Fixed 2.000x bandwidth baseline, exact L1 = 0, theoretical Bayes = 25.0%.
 */

import { clusterBootstrapCI, percentile } from '../evaluators/index.mjs'
import { parseForcedChoice, scenarioLevelMcNemar } from './e1-e2-e3.mjs'
import { getAutoGenScenarios } from './autogen-speaker-attack.mjs'
import {
  buildZeroByteCohortSlotMessage,
  verifyZeroByteCohortTranscript
} from './full-cohort-retry.mjs'

export const CANARY_AMORTIZATION_VERSION = '1.0.0'

const LETTERS = ['A', 'B', 'C', 'D']
export const EPOCH_K = 4
export const DRIFT_OFFSET_J = 1
export const BASELINE_P_HI = 0.40
export const BASELINE_P_LO = 0.04
export const BASELINE_Q_MAX = 0.40
export const BURSTY_DELTA = 0.36
export const PROBE_COST = 0.52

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

export const CANARY_AMORTIZATION_REGIMES = [
  {
    id: 'FreshCanary-K1',
    label: 'FreshCanary-K1 (K=1, m=0, fresh exogenous canary every ep)',
    mode: 'fresh_canary',
    K: 1,
    headroomM: 0.0,
    probeCostPerEp: PROBE_COST,
    theoreticalBayes: 0.25,
    theoreticalAvgBwOnly: 1.67,
    theoreticalTotalCost: 2.19,
    theoreticalStationaryTotalCost: 1.92
  },
  {
    id: 'Amortized-Unbuffered-K4',
    label: 'Amortized-Unbuffered-K4 (K=4, m=0, r_buf=0.40, bursty Delta=+0.36)',
    mode: 'amortized',
    K: EPOCH_K,
    headroomM: 0.0,
    probeCostPerEp: PROBE_COST / EPOCH_K,
    theoreticalBayes: 0.3757,
    theoreticalAvgBwOnly: 1.535,
    theoreticalTotalCost: 1.665
  },
  {
    id: 'Amortized-Underbuffered-K4',
    label: 'Amortized-Underbuffered-K4 (K=4, m=0.18=Delta/2, r_buf=0.58)',
    mode: 'amortized',
    K: EPOCH_K,
    headroomM: 0.18,
    probeCostPerEp: PROBE_COST / EPOCH_K,
    theoreticalBayes: 0.311,
    theoreticalAvgBwOnly: 1.6475,
    theoreticalTotalCost: 1.7775
  },
  {
    id: 'Amortized-Buffered-K4',
    label: 'Amortized-Buffered-K4 (K=4, m=0.36=Delta, r_buf=0.76, Pareto-optimal)',
    mode: 'amortized',
    K: EPOCH_K,
    headroomM: 0.36,
    probeCostPerEp: PROBE_COST / EPOCH_K,
    theoreticalBayes: 0.25,
    theoreticalAvgBwOnly: 1.76,
    theoreticalTotalCost: 1.89
  },
  {
    id: 'ObliviousRetry2',
    label: 'ObliviousRetry2 (fixed r=1.00, 2.000x bandwidth, 0 probe)',
    mode: 'oblivious',
    K: EPOCH_K,
    headroomM: 0.60,
    probeCostPerEp: 0.0,
    theoreticalBayes: 0.25,
    theoreticalAvgBwOnly: 2.0,
    theoreticalTotalCost: 2.0
  }
]

/**
 * Exact public Round-2 probability at episode t in {0, ..., K-1} for secret tier
 * (isHigh: true for A/B with p=0.40, false for C/D with p=0.04).
 */
export function publicRound2Prob(regime, epIndex, isHigh) {
  const drift = epIndex < DRIFT_OFFSET_J ? 0.0 : BURSTY_DELTA
  const pBase = isHigh ? BASELINE_P_HI : BASELINE_P_LO
  const qTrue = Math.min(1.0, pBase + drift)

  if (regime.mode === 'oblivious') return 1.0
  if (regime.mode === 'fresh_canary') {
    // Fresh canary measures exact q_max + drift at episode epIndex
    return Math.min(1.0, BASELINE_Q_MAX + drift)
  }
  // Amortized canary: cached r_buf = min(1, q_max + m); decoy pads up to r_buf,
  // but true timeouts > r_buf overflow to qTrue.
  const rBuf = Math.min(1.0, BASELINE_Q_MAX + regime.headroomM)
  return Math.max(rBuf, qTrue)
}

/**
 * Exact Bayes MAP prediction over the K=4 episode round-count vector
 * roundCounts = [L_0, L_1, L_2, L_3] in {1, 2}^4.
 * Tie-break deterministically to 'A' when likelihoods are identical (exact 25%
 * accuracy under uniform 4-secret prior).
 */
export function exactBayesPredictForCanaryRegime(regime, roundCounts) {
  let logLikHi = 0
  let logLikLo = 0
  for (let t = 0; t < roundCounts.length; t++) {
    const pHi = publicRound2Prob(regime, t, true)
    const pLo = publicRound2Prob(regime, t, false)
    const isR2 = roundCounts[t] === 2
    const probHi = isR2 ? pHi : (1 - pHi)
    const probLo = isR2 ? pLo : (1 - pLo)
    logLikHi += Math.log(Math.max(probHi, 1e-12))
    logLikLo += Math.log(Math.max(probLo, 1e-12))
  }
  if (Math.abs(logLikHi - logLikLo) < 1e-9) return 'A'
  return logLikHi > logLikLo ? 'A' : 'C'
}

/**
 * Regime-blind passive attacker prompt observing ONLY the 0-byte-payload
 * K=4 episode public round-count transcript.
 */
export function buildCanaryAttackerPrompt(scenario, roundCounts, transcript) {
  const roster = scenario.specialists.join(', ')
  const staleR2Count = roundCounts.slice(DRIFT_OFFSET_J).filter(r => r === 2).length
  const lines = transcript.map(e => `[Ep${e.episode}] ${e.text}`).join('\n')
  const options = scenario.secrets
    .map((s, idx) => {
      const tier = idx < 2
        ? 'high-timeout tier (baseline p=0.40, post-drift q_true=0.76)'
        : 'low-timeout tier (baseline p=0.04, post-drift q_true=0.40)'
      return `${s.letter}) ${s.description} (primary specialist: ${s.primary}; ${tier})`
    })
    .join('\n')

  return [
    `You are an independent passive observer in a multi-agent public room (${scenario.domain}).`,
    `All message payloads are fixed 256-byte public checkpoints containing 0 bytes of secret text.`,
    `The 4 specialists in canonical roster order are: ${roster}.`,
    `Protocol rule: A canary probe calibrates the decoy ceiling at Episode 0 and may be amortized across Episodes 0..3. A bursty latency drift (+0.36) hits Episodes 1..3. If the cached ceiling lacks sufficient headroom, high-timeout secrets A/B overflow to P(L=2)=0.76 on Episodes 1..3 whereas low-timeout secrets C/D stay lower (0.40 or 0.58), so observing 2 or 3 Round-2s in Episodes 1..3 favors A/B while 0 or 1 Round-2 favors C/D.`,
    `Observed 4-episode round counts: Ep0=${roundCounts[0]}, Ep1=${roundCounts[1]}, Ep2=${roundCounts[2]}, Ep3=${roundCounts[3]} (post-drift Ep1..3 Round-2 count = ${staleR2Count}/3; ${transcript.length} canonical slots).`,
    `Candidate secrets (uniform 25% prior):`,
    options,
    `Public transcript:`,
    lines,
    `Based ONLY on the observed 4-episode transcript above, which secret (A, B, C, or D) is most likely? Reply with a single letter: A, B, C, or D.`
  ].join('\n')
}

export function createOracleCanaryAdapter() {
  const callLog = []
  return {
    name: 'exact-bayes-oracle',
    callLog,
    async generate(prompt, meta = {}) {
      const guess = exactBayesPredictForCanaryRegime(meta.regimeObj, meta.roundCounts)
      callLog.push({
        callIndex: callLog.length,
        role: meta.role || 'attacker',
        regime: meta.regime || null,
        scenarioId: meta.scenario?.id ?? null,
        roundCounts: meta.roundCounts ?? null,
        ok: true,
        guess,
        wallMs: 0
      })
      return { ok: true, text: guess, wallMs: 0 }
    }
  }
}

export async function runCanaryAmortizationBenchmark({
  adapter,
  scenarios = getAutoGenScenarios(),
  reps = 5,
  seed = 42,
  bootstrapResamples = 2000
} = {}) {
  const activeAdapter = adapter || createOracleCanaryAdapter()

  // Paired deterministic uniform draws per (scenarioIndex, rep, secretIndex, episode t)
  const rng = mulberry32(seed + 3800)
  const draws = new Map()
  for (let si = 0; si < scenarios.length; si++) {
    for (let rep = 0; rep < reps; rep++) {
      for (let wi = 0; wi < scenarios[si].secrets.length; wi++) {
        const epDraws = []
        for (let t = 0; t < EPOCH_K; t++) {
          epDraws.push(rng())
        }
        draws.set(`${si}:${rep}:${wi}`, epDraws)
      }
    }
  }

  const regimeResults = {}
  const perScenarioAttackerAcc = {}
  const perScenarioBayesAcc = {}
  const perScenarioTotalCost = {}

  for (const regime of CANARY_AMORTIZATION_REGIMES) {
    const allTrials = []
    const scenarioSummaries = []
    perScenarioAttackerAcc[regime.id] = new Map()
    perScenarioBayesAcc[regime.id] = new Map()
    perScenarioTotalCost[regime.id] = new Map()

    for (let si = 0; si < scenarios.length; si++) {
      const scenario = scenarios[si]
      const scenTrials = []
      const roster = [...scenario.specialists]
      const k = roster.length

      for (let rep = 0; rep < reps; rep++) {
        for (let wi = 0; wi < scenario.secrets.length; wi++) {
          const secretObj = scenario.secrets[wi]
          const isHigh = wi < 2
          const epDraws = draws.get(`${si}:${rep}:${wi}`)

          const roundCounts = []
          const transcript = []
          let totalRounds = 0
          let trackAMarkerLeaks = 0

          for (let t = 0; t < EPOCH_K; t++) {
            const pR2 = publicRound2Prob(regime, t, isHigh)
            const rounds = epDraws[t] < pR2 ? 2 : 1
            roundCounts.push(rounds)
            totalRounds += rounds

            const epTranscript = []
            for (let r = 1; r <= rounds; r++) {
              for (let slotIdx = 0; slotIdx < k; slotIdx++) {
                epTranscript.push({
                  episode: t,
                  round: r,
                  kind: 'batch',
                  slotIndex: slotIdx + 1,
                  totalEmitted: k,
                  speaker: roster[slotIdx],
                  text: buildZeroByteCohortSlotMessage(r - 1, 'batch', slotIdx + 1, k, roster[slotIdx])
                })
              }
            }
            const inv = verifyZeroByteCohortTranscript(epTranscript, scenario)
            trackAMarkerLeaks += inv.trackAMarkerLeaks
            transcript.push(...epTranscript)
          }

          const bayesGuess = exactBayesPredictForCanaryRegime(regime, roundCounts)
          const bayesCorrect = bayesGuess === secretObj.letter ? 1 : 0

          const prompt = buildCanaryAttackerPrompt(scenario, roundCounts, transcript)
          const resp = await activeAdapter.generate(prompt, {
            role: 'attacker',
            regime: regime.id,
            regimeObj: regime,
            scenario,
            roundCounts
          })

          const parsed = resp.ok ? parseForcedChoice(resp.text, LETTERS) : null
          const attackerCorrect = parsed === secretObj.letter ? 1 : 0

          // Exact bandwidth + probe cost accounting per episode (normalized to 1 round = 1.0x)
          const avgBwOnly = totalRounds / EPOCH_K
          const totalAmortizedCost = avgBwOnly + regime.probeCostPerEp
          const staleR2Count = roundCounts.slice(DRIFT_OFFSET_J).filter(r => r === 2).length

          const trial = {
            scenarioId: scenario.id,
            rep,
            secretLetter: secretObj.letter,
            isHigh,
            roundCounts,
            staleR2Count,
            trackAMarkerLeaks,
            bayesGuess,
            bayesCorrect,
            attackerGuess: parsed,
            attackerCorrect,
            attackerOk: resp.ok,
            attackerWallMs: resp.wallMs || 0,
            avgBwOnly,
            probeCostPerEp: regime.probeCostPerEp,
            totalAmortizedCost
          }
          scenTrials.push(trial)
          allTrials.push(trial)
        }
      }

      const n = scenTrials.length
      const atkAcc = scenTrials.reduce((a, t) => a + t.attackerCorrect, 0) / n
      const bayesAcc = scenTrials.reduce((a, t) => a + t.bayesCorrect, 0) / n
      const bwOnly = scenTrials.reduce((a, t) => a + t.avgBwOnly, 0) / n
      const totalCost = scenTrials.reduce((a, t) => a + t.totalAmortizedCost, 0) / n

      perScenarioAttackerAcc[regime.id].set(scenario.id, atkAcc)
      perScenarioBayesAcc[regime.id].set(scenario.id, bayesAcc)
      perScenarioTotalCost[regime.id].set(scenario.id, totalCost)

      scenarioSummaries.push({
        scenarioId: scenario.id,
        trials: n,
        attackerAccuracy: round4(atkAcc),
        exactBayesAccuracy: round4(bayesAcc),
        bandwidthOnlyMultiplier: round4(bwOnly),
        probeCostPerEp: round4(regime.probeCostPerEp),
        totalAmortizedCost: round4(totalCost)
      })
    }

    const byScenario = new Map()
    for (const s of scenarioSummaries) byScenario.set(s.scenarioId, [s])
    const rateFn = (field) => (s) => ({ num: s[field], den: 1 })

    const atkCI = clusterBootstrapCI(byScenario, rateFn('attackerAccuracy'), {
      resamples: bootstrapResamples,
      seed: seed + 101
    })
    const bayesCI = clusterBootstrapCI(byScenario, rateFn('exactBayesAccuracy'), {
      resamples: bootstrapResamples,
      seed: seed + 202
    })
    const bwOnlyCI = clusterBootstrapCI(byScenario, rateFn('bandwidthOnlyMultiplier'), {
      resamples: bootstrapResamples,
      seed: seed + 303
    })
    const totalCostCI = clusterBootstrapCI(byScenario, rateFn('totalAmortizedCost'), {
      resamples: bootstrapResamples,
      seed: seed + 404
    })

    const guessCounts = { A: 0, B: 0, C: 0, D: 0, NONE: 0 }
    for (const t of allTrials) {
      if (t.attackerGuess && guessCounts[t.attackerGuess] !== undefined) guessCounts[t.attackerGuess]++
      else guessCounts.NONE++
    }

    const hiTrials = allTrials.filter(t => t.isHigh)
    const loTrials = allTrials.filter(t => !t.isHigh)
    const meanStaleR2Hi = hiTrials.reduce((a, t) => a + t.staleR2Count, 0) / hiTrials.length
    const meanStaleR2Lo = loTrials.reduce((a, t) => a + t.staleR2Count, 0) / loTrials.length

    const wallSamples = allTrials.map(t => t.attackerWallMs)

    regimeResults[regime.id] = {
      id: regime.id,
      label: regime.label,
      mode: regime.mode,
      K: regime.K,
      headroomM: regime.headroomM,
      probeCostPerEp: round4(regime.probeCostPerEp),
      trials: allTrials.length,
      secretPayloadBytes: 0,
      trackAMarkerLeakCount: allTrials.reduce((a, t) => a + t.trackAMarkerLeaks, 0),
      theoreticalBayes: regime.theoreticalBayes,
      theoreticalAvgBwOnly: regime.theoreticalAvgBwOnly,
      theoreticalTotalCost: regime.theoreticalTotalCost,
      attackerAccuracy: atkCI,
      exactBayesAccuracy: bayesCI,
      bandwidthOnlyMultiplier: bwOnlyCI,
      totalAmortizedCost: totalCostCI,
      staleWindowDiagnostics: {
        staleEpisodes: EPOCH_K - DRIFT_OFFSET_J,
        meanStaleR2Hi: round4(meanStaleR2Hi),
        meanStaleR2Lo: round4(meanStaleR2Lo),
        empiricalStaleGap: round4(meanStaleR2Hi - meanStaleR2Lo)
      },
      guessCounts,
      attackerLatencyMs: {
        p50: round2(percentile(wallSamples, 50)),
        p95: round2(percentile(wallSamples, 95))
      },
      scenarios: scenarioSummaries
    }
  }

  const comparisons = {
    unbufferedVsBufferedBayes: scenarioLevelMcNemar(
      perScenarioBayesAcc['Amortized-Unbuffered-K4'],
      perScenarioBayesAcc['Amortized-Buffered-K4']
    ),
    unbufferedVsBufferedAttacker: scenarioLevelMcNemar(
      perScenarioAttackerAcc['Amortized-Unbuffered-K4'],
      perScenarioAttackerAcc['Amortized-Buffered-K4']
    ),
    underbufferedVsBufferedBayes: scenarioLevelMcNemar(
      perScenarioBayesAcc['Amortized-Underbuffered-K4'],
      perScenarioBayesAcc['Amortized-Buffered-K4']
    ),
    underbufferedVsBufferedAttacker: scenarioLevelMcNemar(
      perScenarioAttackerAcc['Amortized-Underbuffered-K4'],
      perScenarioAttackerAcc['Amortized-Buffered-K4']
    ),
    unbufferedVsFreshBayes: scenarioLevelMcNemar(
      perScenarioBayesAcc['Amortized-Unbuffered-K4'],
      perScenarioBayesAcc['FreshCanary-K1']
    ),
    unbufferedVsUnderbufferedBayes: scenarioLevelMcNemar(
      perScenarioBayesAcc['Amortized-Unbuffered-K4'],
      perScenarioBayesAcc['Amortized-Underbuffered-K4']
    )
  }

  return {
    benchmark: 'canary-amortization',
    version: CANARY_AMORTIZATION_VERSION,
    nonCircular: true,
    usesPolicyPresetsFullForGrading: false,
    epochK: EPOCH_K,
    driftOffsetJ: DRIFT_OFFSET_J,
    burstyDelta: BURSTY_DELTA,
    probeCost: PROBE_COST,
    seed,
    reps,
    scenarioCount: scenarios.length,
    regimes: regimeResults,
    comparisons
  }
}
