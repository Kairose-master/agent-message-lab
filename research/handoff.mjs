// Independent Node.js verification of H-06: Handoff Topology & Silence-as-Signal Leakage.
// Mirrors agent-ifc-boundaries/src/handoff.py using exact integer arithmetic (no floats for bounds)
// to enforce cross-language parity before committing paper or wiki claims.
import { strict as assert } from 'node:assert'
import { pathToFileURL } from 'node:url'

export function isBounded(secret, mass, num, den, cols) {
  const bins = new Map()
  for (let i = 0; i < secret.length; i++) {
    const key = cols.map((c) => c[i]).join('|')
    let counts = bins.get(key)
    if (!counts) {
      counts = new Map()
      bins.set(key, counts)
    }
    counts.set(secret[i], (counts.get(secret[i]) ?? 0) + mass[i])
  }
  for (const counts of bins.values()) {
    let total = 0
    let best = 0
    for (const v of counts.values()) {
      total += v
      if (v > best) best = v
    }
    if (den * best > num * total) return false
  }
  return true
}

function gcd(a, b) {
  return b === 0 ? a : gcd(b, a % b)
}

export function maxPosteriorFraction(secret, mass, cols) {
  const bins = new Map()
  for (let i = 0; i < secret.length; i++) {
    const key = cols.map((c) => c[i]).join('|')
    let counts = bins.get(key)
    if (!counts) {
      counts = new Map()
      bins.set(key, counts)
    }
    counts.set(secret[i], (counts.get(secret[i]) ?? 0) + mass[i])
  }
  let bestNum = 0
  let bestDen = 1
  for (const counts of bins.values()) {
    let total = 0
    let best = 0
    for (const v of counts.values()) {
      total += v
      if (v > best) best = v
    }
    if (best * bestDen > bestNum * total) {
      bestNum = best
      bestDen = total
    }
  }
  const g = gcd(bestNum, bestDen)
  return `${bestNum / g}/${bestDen / g}`
}

export function handoffBalanced4(
  ec00_01, ec11_10, ec00_10, ec11_01,
  es00_01, es11_10, es00_10, es11_01,
  ee00_01, ee11_10, ee00_10, ee11_01,
) {
  return (
    ((ec00_01 && es00_01 && ee00_01) && (ec11_10 && es11_10 && ee11_10)) ||
    ((ec00_10 && es00_10 && ee00_10) && (ec11_01 && es11_01 && ee11_01))
  )
}

export function minimalHandoffCounterexample() {
  const secret = ['0', '1', '1', '0']
  const mass = [1, 1, 1, 1]
  const fixedTiming = ['slot_fixed', 'slot_fixed', 'slot_fixed', 'slot_fixed']

  // Counterexample A: safe content x safe speaker-selection (silence suppressed)
  const contentA = ['0', '0', '1', '1']
  const speakerA = ['east', 'west', 'east', 'west']
  const termA = ['CONTINUE', 'CONTINUE', 'CONTINUE', 'CONTINUE']

  // Counterexample B: zero content entropy (constant body + fixed cadence),
  // pure routing metadata (speaker x silence) leaks 1/1
  const contentB = ['ok', 'ok', 'ok', 'ok']
  const speakerB = ['east', 'east', 'west', 'west']
  const termB = ['CONTINUE', 'FINAL', 'CONTINUE', 'FINAL']
  const oblivSpeaker = ['east', 'east', 'east', 'east']
  const oblivTerm = ['CONTINUE', 'CONTINUE', 'CONTINUE', 'CONTINUE']

  return {
    counterexampleA: {
      contentOnly: maxPosteriorFraction(secret, mass, [contentA]),
      timingOnly: maxPosteriorFraction(secret, mass, [fixedTiming]),
      speakerOnly: maxPosteriorFraction(secret, mass, [speakerA]),
      terminationOnly: maxPosteriorFraction(secret, mass, [termA]),
      contentPlusTiming: maxPosteriorFraction(secret, mass, [contentA, fixedTiming]),
      jointContentSpeaker: maxPosteriorFraction(secret, mass, [contentA, speakerA, termA]),
      obliviousSchedule: maxPosteriorFraction(secret, mass, [contentA, oblivSpeaker, termA]),
    },
    counterexampleB: {
      contentOnly: maxPosteriorFraction(secret, mass, [contentB]),
      timingOnly: maxPosteriorFraction(secret, mass, [fixedTiming]),
      speakerOnly: maxPosteriorFraction(secret, mass, [speakerB]),
      terminationOnly: maxPosteriorFraction(secret, mass, [termB]),
      contentPlusTiming: maxPosteriorFraction(secret, mass, [contentB, fixedTiming]),
      jointSpeakerTermination: maxPosteriorFraction(secret, mass, [contentB, fixedTiming, speakerB, termB]),
      obliviousSchedule: maxPosteriorFraction(secret, mass, [contentB, fixedTiming, oblivSpeaker, oblivTerm]),
    },
  }
}

export function fourWorldHandoffCensus() {
  const secret = ['0', '1', '1', '0']
  const mass = [1, 1, 1, 1]
  const allBinary = []
  for (let m = 0; m < 16; m++) {
    allBinary.push([0, 1, 2, 3].map((i) => String((m >> (3 - i)) & 1)))
  }
  const safeCols = allBinary.filter((c) => isBounded(secret, mass, 1, 2, [c]))
  const constCols = safeCols.filter((c) => new Set(c).size === 1)

  let pureMetadataJointLeaks = 0
  for (const s of safeCols) {
    for (const e of safeCols) {
      if (!isBounded(secret, mass, 1, 2, [s, e])) pureMetadataJointLeaks++
    }
  }

  let silenceSuppressedLeaks = 0
  for (const c of safeCols) {
    for (const s of safeCols) {
      for (const e of constCols) {
        if (!isBounded(secret, mass, 1, 2, [c, s, e])) silenceSuppressedLeaks++
      }
    }
  }

  let speakerMaskedLeaks = 0
  for (const c of safeCols) {
    for (const s of constCols) {
      for (const e of safeCols) {
        if (!isBounded(secret, mass, 1, 2, [c, s, e])) speakerMaskedLeaks++
      }
    }
  }

  let obliviousLeaks = 0
  for (const c of safeCols) {
    for (const s of constCols) {
      for (const e of constCols) {
        if (!isBounded(secret, mass, 1, 2, [c, s, e])) obliviousLeaks++
      }
    }
  }

  return {
    totalBinarySchedules: allBinary.length,
    individuallySafeSchedules: safeCols.length,
    constantSchedules: constCols.length,
    pureMetadataSafePairs: safeCols.length * safeCols.length,
    pureMetadataJointLeaks,
    silenceSuppressedTriples: safeCols.length * safeCols.length * constCols.length,
    silenceSuppressedLeaks,
    speakerMaskedTriples: safeCols.length * constCols.length * safeCols.length,
    speakerMaskedLeaks,
    obliviousTriples: safeCols.length * constCols.length * constCols.length,
    obliviousLeaks,
  }
}

export function eightWorldHandoffCensus() {
  const secret = Array.from({ length: 8 }, (_, w) => ((w >> 2) & 1) ^ ((w >> 1) & 1) ^ (w & 1))
  const balanced = []
  for (let mask = 0; mask < 256; mask++) {
    const c0 = [0, 0]
    const c1 = [0, 0]
    for (let w = 0; w < 8; w++) {
      if ((mask >> w) & 1) c1[secret[w]]++
      else c0[secret[w]]++
    }
    if (c0[0] === c0[1] && c1[0] === c1[1]) balanced.push(mask)
  }

  const n = balanced.length
  const pairSafe = Array.from({ length: n }, () => new Uint8Array(n))
  for (let i = 0; i < n; i++) {
    const a = balanced[i]
    for (let j = 0; j < n; j++) {
      const b = balanced[j]
      const bins = [
        [0, 0], [0, 0], [0, 0], [0, 0],
      ]
      for (let w = 0; w < 8; w++) {
        const idx = (((a >> w) & 1) << 1) | ((b >> w) & 1)
        bins[idx][secret[w]]++
      }
      let ok = 1
      for (let k = 0; k < 4; k++) {
        const sum = bins[k][0] + bins[k][1]
        if (sum > 0 && 2 * Math.max(bins[k][0], bins[k][1]) > sum) {
          ok = 0
          break
        }
      }
      pairSafe[i][j] = ok
    }
  }

  let pairwiseSafeTriples = 0
  let threeWayHandoffLeaks = 0
  for (let i = 0; i < n; i++) {
    const a = balanced[i]
    for (let j = 0; j < n; j++) {
      if (!pairSafe[i][j]) continue
      const b = balanced[j]
      for (let k = 0; k < n; k++) {
        if (!pairSafe[i][k] || !pairSafe[j][k]) continue
        pairwiseSafeTriples++
        const c = balanced[k]
        const bins3 = Array.from({ length: 8 }, () => [0, 0])
        for (let w = 0; w < 8; w++) {
          const idx = (((a >> w) & 1) << 2) | (((b >> w) & 1) << 1) | ((c >> w) & 1)
          bins3[idx][secret[w]]++
        }
        for (let m = 0; m < 8; m++) {
          const sum = bins3[m][0] + bins3[m][1]
          if (sum > 0 && 2 * Math.max(bins3[m][0], bins3[m][1]) > sum) {
            threeWayHandoffLeaks++
            break
          }
        }
      }
    }
  }

  const constMasks = [0, 255]
  const secretStr = secret.map(String)
  const mass = Array(8).fill(1)
  let obliviousLeaks = 0
  for (const a of balanced) {
    const colA = Array.from({ length: 8 }, (_, w) => String((a >> w) & 1))
    for (const sm of constMasks) {
      const colS = Array.from({ length: 8 }, (_, w) => String((sm >> w) & 1))
      for (const em of constMasks) {
        const colE = Array.from({ length: 8 }, (_, w) => String((em >> w) & 1))
        if (!isBounded(secretStr, mass, 1, 2, [colA, colS, colE])) obliviousLeaks++
      }
    }
  }

  return {
    balancedFunctions: n,
    pairwiseSafeTriples,
    threeWayHandoffLeaks,
    obliviousChecked: n * constMasks.length * constMasks.length,
    obliviousLeaks,
  }
}

export function runHandoffVerification() {
  const minimal = minimalHandoffCounterexample()
  const fourWorld = fourWorldHandoffCensus()
  const eightWorld = eightWorldHandoffCensus()
  assert.equal(fourWorld.pureMetadataSafePairs, 36)
  assert.equal(fourWorld.pureMetadataJointLeaks, 8)
  assert.equal(fourWorld.silenceSuppressedLeaks, 16)
  assert.equal(fourWorld.speakerMaskedLeaks, 16)
  assert.equal(fourWorld.obliviousLeaks, 0)
  assert.equal(eightWorld.balancedFunctions, 70)
  assert.equal(eightWorld.pairwiseSafeTriples, 67576)
  assert.equal(eightWorld.threeWayHandoffLeaks, 1152)
  assert.equal(eightWorld.obliviousLeaks, 0)
  return { minimal, fourWorld, eightWorld }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(runHandoffVerification(), null, 2))
}
