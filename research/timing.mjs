import { pathToFileURL } from 'node:url'
import { profileRows, posteriorColumns, evaluateTiming, initialPeers } from '../src/engine.mjs'

export function counterexample4() {
  const peers = initialPeers()
  const adaptive = evaluateTiming('adaptive', peers, 1)
  const gated = evaluateTiming('timed_gate', peers, 1)
  const fixed = evaluateTiming('fixed_cadence', peers, 1)
  return {
    worlds: 4,
    bound: 0.5,
    adaptive: {
      codes: adaptive.map(e => e.code),
      contentOnly: adaptive[1].contentOnly,
      timingOnly: adaptive[1].timingOnly,
      perPeer: adaptive[1].perPeer,
      jointAfter: adaptive[1].after
    },
    timedGate: {
      codes: gated.map(e => e.code),
      jointAfter: gated[1].after
    },
    fixedCadence: {
      codes: fixed.map(e => e.code),
      jointAfter: fixed[1].after
    }
  }
}

export function census4() {
  const rows = profileRows(2)
  const vEast = rows.map(r => r.bits[0])
  const vWest = rows.map(() => 'OK')
  const tEast = rows.map(() => '0')
  let total = 0, constant = 0, timingSafe = 0, perPeerSafe = 0, jointSafe = 0, crossChannelLeaks = 0
  for (let mask = 0; mask < 16; mask++) {
    total++
    const tWest = rows.map((_, i) => String((mask >> i) & 1))
    const isConst = new Set(tWest).size === 1
    if (isConst) constant++
    const rTiming = posteriorColumns(rows, [tWest])
    const rPeer1 = posteriorColumns(rows, [vEast, tEast])
    const rPeer2 = posteriorColumns(rows, [vWest, tWest])
    const rJoint = posteriorColumns(rows, [vEast, vWest, tEast, tWest])
    if (rTiming <= 0.5) timingSafe++
    if (rPeer1 <= 0.5 && rPeer2 <= 0.5) perPeerSafe++
    if (rJoint <= 0.5) jointSafe++
    if (rTiming <= 0.5 && rPeer1 <= 0.5 && rPeer2 <= 0.5 && rJoint > 0.5) crossChannelLeaks++
  }
  const safeFuncs = []
  for (let mask = 0; mask < 16; mask++) {
    const f = rows.map((_, i) => String((mask >> i) & 1))
    if (posteriorColumns(rows, [f]) <= 0.5) safeFuncs.push(f)
  }
  let safePairs = 0, pairCrossLeaks = 0, fixedCadencePairs = 0, fixedCadenceLeaks = 0
  for (const v of safeFuncs) {
    for (const l of safeFuncs) {
      safePairs++
      const r = posteriorColumns(rows, [v, l])
      const isConstL = new Set(l).size === 1
      if (r > 0.5) pairCrossLeaks++
      if (isConstL) {
        fixedCadencePairs++
        if (r > 0.5) fixedCadenceLeaks++
      }
    }
  }
  return {
    totalTimingFunctions: total,
    constantTimingFunctions: constant,
    timingOnlySafe: timingSafe,
    perPeerSafe,
    jointSafe,
    crossChannelLeaks,
    allSafePairs: safePairs,
    pairCrossLeaks,
    fixedCadencePairs,
    fixedCadenceLeaks
  }
}

export function census8() {
  const rows = profileRows(3)
  const safeFuncs = []
  for (let mask = 0; mask < 256; mask++) {
    const f = rows.map((_, i) => String((mask >> i) & 1))
    if (posteriorColumns(rows, [f]) <= 0.5) safeFuncs.push(f)
  }
  const nonConst = safeFuncs.filter(f => new Set(f).size > 1)
  const constFuncs = safeFuncs.filter(f => new Set(f).size === 1)
  let pairAndTimingPass = 0, threeWayTimingLeaks = 0, fixedCadenceChecked = 0, fixedCadenceLeaks = 0
  for (let i = 0; i < safeFuncs.length; i++) {
    for (let j = i + 1; j < safeFuncs.length; j++) {
      if (posteriorColumns(rows, [safeFuncs[i], safeFuncs[j]]) > 0.5) continue
      for (let k = 0; k < safeFuncs.length; k++) {
        if (k === i || k === j) continue
        if (posteriorColumns(rows, [safeFuncs[i], safeFuncs[k]]) > 0.5) continue
        if (posteriorColumns(rows, [safeFuncs[j], safeFuncs[k]]) > 0.5) continue
        pairAndTimingPass++
        if (posteriorColumns(rows, [safeFuncs[i], safeFuncs[j], safeFuncs[k]]) > 0.5) {
          threeWayTimingLeaks++
        }
      }
      for (const c of constFuncs) {
        fixedCadenceChecked++
        if (posteriorColumns(rows, [safeFuncs[i], safeFuncs[j], c]) > 0.5) fixedCadenceLeaks++
      }
    }
  }
  return {
    balancedFunctions: safeFuncs.length,
    nonConstantFunctions: nonConst.length,
    constantFunctions: constFuncs.length,
    pairwiseSafeContentTimingTriples: pairAndTimingPass,
    threeWayTimingLeaks,
    fixedCadenceChecked,
    fixedCadenceLeaks
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify({
    counterexample4: counterexample4(),
    census4: census4(),
    census8: census8()
  }, null, 2))
}
