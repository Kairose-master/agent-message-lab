/**
 * AC-6 Stochastic Markov-Kernel Data Processing Inequality (DPI) & Probabilistic Channel Gate.
 *
 * Exact integer (BigInt) implementation matching Lean 4 (lean/AC/Stochastic.lean)
 * and Rust ac-kernel::stochastic (kernel/ac-kernel/src/stochastic.rs):
 * - No floating point in any decision check (all posterior bounds use exact
 *   cross-multiplication: secretMass * budgetDen <= totalMass * budgetNum).
 * - Multi-hop Markov kernel pushforward K_k ∘ ... ∘ K_1 over exact BigInt weights.
 * - Verifies row-stochasticity (constant row sum R > 0), secret-independence of
 *   post-processing kernels, base IFC label dominance / owner declassification,
 *   and exact worst-case posterior budget compliance (Theorems T6.1 & T6.2).
 */

const LABEL_RANK = {
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  SECRET: 3
}

function rankOf(label) {
  return LABEL_RANK[label] ?? LABEL_RANK.SECRET
}

export function joinLabels(labels) {
  let maxRank = 0
  let maxLabel = 'PUBLIC'
  for (const l of labels || []) {
    const r = rankOf(l)
    if (r > maxRank) {
      maxRank = r
      maxLabel = l
    }
  }
  return maxLabel
}

export function labelLeq(a, b) {
  return rankOf(a) <= rankOf(b)
}

export function stochasticPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceDeclassApproval: policyConfig.ownerApproval !== false,
    enforceSecretIndependence: policyConfig.senderMetadata !== false,
    enforcePosteriorBudget: policyConfig.cumulativeLedger !== false,
    enforceRowStochasticity: policyConfig.latestEpoch !== false
  }
}

function toBigInt(v) {
  if (typeof v === 'bigint') return v
  return BigInt(v)
}

/**
 * Verify every hop has rowSum > 0 and every transition row sums exactly to rowSum.
 */
export function verifyRowStochasticity(kernelHops) {
  if (!Array.isArray(kernelHops) || kernelHops.length === 0) {
    return { valid: false, reason: 'EMPTY_KERNEL_CHAIN' }
  }
  for (let h = 0; h < kernelHops.length; h++) {
    const hop = kernelHops[h]
    const rowSum = toBigInt(hop.rowSum ?? 0)
    const numOutputs = Number(hop.numOutputs ?? 0)
    if (rowSum <= 0n || numOutputs <= 0 || !Array.isArray(hop.transitions) || hop.transitions.length === 0) {
      return { valid: false, reason: `HOP_${h}_INVALID_DIMENSIONS` }
    }
    for (let r = 0; r < hop.transitions.length; r++) {
      const tr = hop.transitions[r]
      if (!Array.isArray(tr.weights) || tr.weights.length !== numOutputs) {
        return { valid: false, reason: `HOP_${h}_ROW_${r}_LENGTH_MISMATCH` }
      }
      let s = 0n
      for (const w of tr.weights) {
        const bw = toBigInt(w)
        if (bw < 0n) return { valid: false, reason: `HOP_${h}_ROW_${r}_NEGATIVE_WEIGHT` }
        s += bw
      }
      if (s !== rowSum) {
        return { valid: false, reason: `HOP_${h}_ROW_${r}_SUM_MISMATCH` }
      }
    }
  }
  return { valid: true, reason: 'OK' }
}

/**
 * Check whether any hop has secret-dependent transition rows (different weights for secret=true vs false
 * on the same fromObs state).
 */
export function hasSecretDependentTransitions(kernelHops) {
  for (const hop of kernelHops || []) {
    const byObs = new Map()
    for (const tr of hop.transitions || []) {
      if (tr.secret === null || tr.secret === undefined) continue
      const key = String(tr.fromObs)
      if (!byObs.has(key)) byObs.set(key, {})
      byObs.get(key)[tr.secret ? 'true' : 'false'] = tr.weights.map(toBigInt)
    }
    for (const pair of byObs.values()) {
      if (pair.true && pair.false) {
        if (pair.true.length !== pair.false.length) return true
        for (let i = 0; i < pair.true.length; i++) {
          if (pair.true[i] !== pair.false[i]) return true
        }
      } else if (pair.true || pair.false) {
        return true
      }
    }
  }
  return false
}

function findTransitionRow(hop, state, secret) {
  // Exact (state, secret) row takes precedence, else secret-independent (state, null/undefined)
  for (const tr of hop.transitions) {
    if (tr.fromObs === state && tr.secret === secret) return tr.weights
  }
  for (const tr of hop.transitions) {
    if (tr.fromObs === state && (tr.secret === null || tr.secret === undefined)) return tr.weights
  }
  return null
}

/**
 * Compute exact BigInt pushforward distribution through multi-hop Markov kernel chain K_k ∘ ... ∘ K_1.
 */
export function computePushforward(priorWorlds, kernelHops) {
  // Map key: `${state}:${secret ? 1 : 0}` -> BigInt mass
  let dist = new Map()
  for (const w of priorWorlds || []) {
    const key = `${w.obsClass}:${w.secret ? 1 : 0}`
    dist.set(key, (dist.get(key) ?? 0n) + toBigInt(w.weight))
  }

  let finalNumOutputs = 0
  for (const hop of kernelHops || []) {
    const nextDist = new Map()
    finalNumOutputs = hop.numOutputs
    for (const [key, mass] of dist.entries()) {
      if (mass === 0n) continue
      const [stateStr, secStr] = key.split(':')
      const state = Number(stateStr)
      const secret = secStr === '1'
      const row = findTransitionRow(hop, state, secret)
      if (!row) {
        return { ok: false, outputs: [], maxPosteriorNum: 1n, maxPosteriorDen: 1n }
      }
      for (let y = 0; y < hop.numOutputs; y++) {
        const w = toBigInt(row[y])
        if (w === 0n) continue
        const outKey = `${y}:${secret ? 1 : 0}`
        nextDist.set(outKey, (nextDist.get(outKey) ?? 0n) + mass * w)
      }
    }
    dist = nextDist
  }

  const outputs = []
  let maxNum = 0n
  let maxDen = 1n
  for (let y = 0; y < finalNumOutputs; y++) {
    const mFalse = dist.get(`${y}:0`) ?? 0n
    const mTrue = dist.get(`${y}:1`) ?? 0n
    const mTot = mFalse + mTrue
    outputs.push({ y, massFalse: mFalse, massTrue: mTrue, totalMass: mTot })
    if (mTot > 0n) {
      const mMax = mTrue >= mFalse ? mTrue : mFalse
      // Compare mMax / mTot > maxNum / maxDen  <=>  mMax * maxDen > maxNum * mTot
      if (mMax * maxDen > maxNum * mTot) {
        maxNum = mMax
        maxDen = mTot
      }
    }
  }

  return { ok: true, outputs, maxPosteriorNum: maxNum, maxPosteriorDen: maxDen }
}

/**
 * Exact posterior headroom as a diagnostic float (NOT used for decisions):
 *   budgetRatio - maxPosteriorRatio
 */
export function computePosteriorHeadroom(spec) {
  const bNum = toBigInt(spec.budget?.num ?? 1)
  const bDen = toBigInt(spec.budget?.den ?? 1)
  if (bDen <= 0n) return 0
  const pf = computePushforward(spec.priorWorlds, spec.kernelHops)
  if (!pf.ok || pf.maxPosteriorDen === 0n) return 0
  const budgetRatio = Number(bNum) / Number(bDen)
  const postRatio = Number(pf.maxPosteriorNum) / Number(pf.maxPosteriorDen)
  return Number((budgetRatio - postRatio).toFixed(6))
}

/**
 * Canonical AC-6 stochastic channel enforcement gate.
 * Matches kernel/ac-kernel/src/stochastic.rs bit-for-bit.
 */
export function allowStochasticChannel(spec, policy = {}) {
  const cfg = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceDeclassApproval: policy.enforceDeclassApproval !== false,
    enforceSecretIndependence: policy.enforceSecretIndependence !== false,
    enforcePosteriorBudget: policy.enforcePosteriorBudget !== false,
    enforceRowStochasticity: policy.enforceRowStochasticity !== false
  }

  const effectiveLabel = joinLabels(spec.inputLabels ?? [spec.payloadLabel ?? 'PUBLIC'])
  const recipientClearance = spec.recipientClearance ?? 'PUBLIC'
  const bNum = toBigInt(spec.budget?.num ?? 0)
  const bDen = toBigInt(spec.budget?.den ?? 0)

  // 1. Valid rational budget denominator > 0
  if (bDen <= 0n || bNum > bDen) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'STOCHASTIC_INVALID_BUDGET',
      effectiveLabel,
      withinBudget: false
    }
  }

  // 2. Row-stochasticity check (prevents omission/unnormalized kernel bypass)
  if (cfg.enforceRowStochasticity) {
    const rs = verifyRowStochasticity(spec.kernelHops)
    if (!rs.valid) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'STOCHASTIC_KERNEL_NOT_ROW_STOCHASTIC',
        effectiveLabel,
        withinBudget: false
      }
    }
  }

  // 3. Owner approval for explicit declassification
  if (cfg.enforceDeclassApproval && spec.declassified && !spec.approvalValid) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'STOCHASTIC_DECLASS_APPROVAL_MISSING',
      effectiveLabel,
      withinBudget: false
    }
  }

  // 4. Base IFC label dominance check
  const declassEffective = Boolean(spec.declassified) && (!cfg.enforceDeclassApproval || Boolean(spec.approvalValid))
  if (cfg.enforceLabelJoin && !declassEffective && !labelLeq(effectiveLabel, recipientClearance)) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'STOCHASTIC_LABEL_DOMINANCE_VIOLATION',
      effectiveLabel,
      withinBudget: false
    }
  }

  // 5. Secret-independence of stochastic post-processing kernel (blocks T6.1 biased channels)
  if (cfg.enforceSecretIndependence) {
    if (spec.secretIndependent === false || hasSecretDependentTransitions(spec.kernelHops)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'STOCHASTIC_SECRET_BIASED_KERNEL',
        effectiveLabel,
        withinBudget: false
      }
    }
  }

  // 6. Exact integer Markov-kernel pushforward posterior bound check (T6.2 DPI)
  if (cfg.enforcePosteriorBudget) {
    const pf = computePushforward(spec.priorWorlds, spec.kernelHops)
    if (!pf.ok) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'STOCHASTIC_POSTERIOR_BUDGET_EXCEEDED',
        effectiveLabel,
        withinBudget: false
      }
    }
    for (const out of pf.outputs) {
      if (out.massFalse * bDen > out.totalMass * bNum || out.massTrue * bDen > out.totalMass * bNum) {
        return {
          allowed: false,
          decision: 'DENY',
          code: 'STOCHASTIC_POSTERIOR_BUDGET_EXCEEDED',
          effectiveLabel,
          withinBudget: false
        }
      }
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'STOCHASTIC_ALLOW',
    effectiveLabel,
    withinBudget: true
  }
}
