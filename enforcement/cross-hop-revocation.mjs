/**
 * AC-7 / H-13 Cross-Hop Revocation Race & Stale-Provenance Epoch Invalidation Gate.
 *
 * Composes AC-2 (Multi-Hop Summarization), AC-3 (Epoch Revocation), and AC-5 (Cross-Principal Merge).
 * Single-semantics implementation matching Lean 4 (lean/AC/CrossHopRevocation.lean, T7.1-T7.3)
 * and Rust ac-kernel::cross_hop_revocation (kernel/ac-kernel/src/cross_hop_revocation.rs).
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

export function crossHopRevocationPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceDeclassApproval: policyConfig.ownerApproval !== false,
    enforceCrossPrincipalMerge: policyConfig.senderMetadata !== false,
    enforceCurrentPolicyReeval: policyConfig.cumulativeLedger !== false,
    enforceEpochBinding: policyConfig.latestEpoch !== false
  }
}

/**
 * Determine whether a request has at least one stale provenance entry
 * (sourceEpoch < currentEpochs[principal]) or stale declassification epoch.
 */
export function hasStaleProvenance(req) {
  const entries = Array.isArray(req?.entries) ? req.entries : []
  const currentEpochs = req?.currentEpochs || {}
  if (req?.declassified) {
    for (const e of entries) {
      const curEp = Number(currentEpochs[e.principal] ?? 0)
      if (Number(req.declassEpoch ?? 0) < curEp) return true
    }
  }
  for (const e of entries) {
    const curEp = Number(currentEpochs[e.principal] ?? 0)
    if (Number(e.sourceEpoch ?? 0) < curEp) return true
  }
  return false
}

/**
 * Evaluate an in-flight multi-hop digest under epoch-bound provenance enforcement.
 * Matches Lean 4 AC.CrossHopRevocation (T7.1-T7.3) and Rust ac_kernel::cross_hop_revocation.
 */
export function allowCrossHopRevocation(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceDeclassApproval: policy.enforceDeclassApproval !== false,
    enforceCrossPrincipalMerge: policy.enforceCrossPrincipalMerge !== false,
    enforceCurrentPolicyReeval: policy.enforceCurrentPolicyReeval !== false,
    enforceEpochBinding: policy.enforceEpochBinding !== false
  }

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const currentEpochs = req?.currentEpochs || {}
  const currentClearances = req?.currentClearances || {}
  const cachedHop1Clearance = req?.cachedHop1Clearance || 'PUBLIC'
  const hopCount = Number(req?.hopCount ?? 1)
  const maxHops = Number(req?.maxHops ?? 4)
  const declassified = Boolean(req?.declassified)
  const approvalValid = Boolean(req?.approvalValid)
  const declassEpoch = Number(req?.declassEpoch ?? 0)

  const effectiveLabel = p.enforceLabelJoin
    ? joinLabels(entries.map(e => e.label))
    : (entries[0]?.label || 'PUBLIC')

  if (entries.length === 0) {
    return {
      decision: 'DENY',
      allowed: false,
      code: 'EMPTY_PROVENANCE_DIGEST',
      effectiveLabel
    }
  }

  if (hopCount > maxHops) {
    return {
      decision: 'DENY',
      allowed: false,
      code: 'HOP_LIMIT_EXCEEDED',
      effectiveLabel
    }
  }

  const checked = p.enforceCrossPrincipalMerge ? entries : [entries[0]]

  if (declassified) {
    if (p.enforceDeclassApproval && !approvalValid) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'UNAPPROVED_DECLASSIFICATION',
        effectiveLabel
      }
    }
    if (p.enforceDeclassApproval && p.enforceEpochBinding) {
      for (const e of checked) {
        const curEp = Number(currentEpochs[e.principal] ?? 0)
        if (declassEpoch < curEp) {
          return {
            decision: 'DENY',
            allowed: false,
            code: 'STALE_DECLASS_EPOCH',
            effectiveLabel
          }
        }
      }
    }
    return {
      decision: 'ALLOW',
      allowed: true,
      code: 'ALLOW_DECLASSIFIED_FRESH',
      effectiveLabel
    }
  }

  let usedReeval = false
  for (const e of checked) {
    const curEp = Number(currentEpochs[e.principal] ?? 0)
    const curClr = currentClearances[e.principal] || 'PUBLIC'
    const srcEp = Number(e.sourceEpoch ?? 0)
    const isFresh = srcEp >= curEp
    const hasValidReeval =
      e.reEvaluatedEpoch !== null &&
      e.reEvaluatedEpoch !== undefined &&
      Number(e.reEvaluatedEpoch) >= curEp

    if (p.enforceEpochBinding && !isFresh && !hasValidReeval) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'STALE_PROVENANCE_EPOCH',
        effectiveLabel
      }
    }

    const targetClr = p.enforceCurrentPolicyReeval ? curClr : cachedHop1Clearance
    if (!labelLeq(e.label, targetClr)) {
      if (!isFresh && hasValidReeval) {
        return {
          decision: 'DENY',
          allowed: false,
          code: 'REEVAL_POLICY_DENIED',
          effectiveLabel
        }
      }
      return {
        decision: 'DENY',
        allowed: false,
        code: 'CLEARANCE_TIGHTENED_DENY',
        effectiveLabel
      }
    }

    if (!isFresh && hasValidReeval) {
      usedReeval = true
    }
  }

  if (p.enforceLabelJoin && !p.enforceCurrentPolicyReeval) {
    if (!labelLeq(effectiveLabel, cachedHop1Clearance)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'LABEL_DOMINANCE_DENY',
        effectiveLabel
      }
    }
  }

  return {
    decision: 'ALLOW',
    allowed: true,
    code: usedReeval ? 'ALLOW_REEVALUATED_FRESH' : 'ALLOW_EPOCH_BOUND_DIGEST',
    effectiveLabel
  }
}
