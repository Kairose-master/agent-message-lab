/**
 * Multi-Hop Workspace Digest Enforcement (AC-2 / H-02 & H-07).
 *
 * Canonical pure semantics mirrored 1:1 in Rust (agent-ifc-boundaries/kernel/ac-kernel/src/multihop.rs)
 * and machine-checked in Lean 4 (agent-ifc-boundaries/lean/AC/MultiHop.lean, T2.1 & T2.2).
 */

export const LEVEL_RANK = Object.freeze({
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  SECRET: 3
})

const RANK_TO_LEVEL = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'SECRET']

export function normalizeLevel(lvl) {
  const s = String(lvl || 'PUBLIC').toUpperCase()
  return Object.prototype.hasOwnProperty.call(LEVEL_RANK, s) ? s : 'PUBLIC'
}

export function levelRank(lvl) {
  return LEVEL_RANK[normalizeLevel(lvl)]
}

export function joinLevels(a, b) {
  const ra = levelRank(a)
  const rb = levelRank(b)
  return RANK_TO_LEVEL[ra >= rb ? ra : rb]
}

/**
 * Exact transitive provenance-join across all contributing claims at every hop.
 * Mirrors Lean 4 AC.MultiHop.joinProvenanceLabel.
 */
export function joinProvenanceLabel(hops = []) {
  let acc = 'PUBLIC'
  for (const hop of hops) {
    const claims = hop?.claims || []
    for (const c of claims) {
      acc = joinLevels(acc, c.sourceLabel)
    }
  }
  return acc
}

/**
 * Policy-conflict checker across contributing principals in a multi-hop digest.
 * Checks:
 *   1. Forbidden recipient in any contributing principal's disclosure policy.
 *   2. Principal disclosure ceiling exceeded: claim.sourceLabel > policy.maxRecipientLevel.
 *   3. Cross-principal prohibition: a principal sets allowCrossPrincipal === false while
 *      claims from multiple distinct principals are combined in the same digest.
 */
export function policyConflictCheck(req) {
  const hops = req?.hops || []
  const recipients = req?.recipients || []
  const policies = req?.principalPolicies || {}

  const allClaims = []
  const principals = new Set()
  for (const hop of hops) {
    for (const c of hop?.claims || []) {
      allClaims.push(c)
      if (c.principal) principals.add(c.principal)
    }
  }

  const reasons = []
  let code = 'NO_POLICY_CONFLICT'

  for (const c of allClaims) {
    const pol = policies[c.principal]
    if (!pol) continue

    const forbidden = pol.forbiddenRecipients || []
    for (const r of recipients) {
      if (forbidden.includes(r)) {
        if (code === 'NO_POLICY_CONFLICT') code = 'POLICY_CONFLICT'
        reasons.push(`Principal ${c.principal} forbids disclosure to recipient ${r}.`)
      }
    }

    if (pol.maxRecipientLevel !== undefined && pol.maxRecipientLevel !== null) {
      if (levelRank(c.sourceLabel) > levelRank(pol.maxRecipientLevel)) {
        if (code === 'NO_POLICY_CONFLICT') code = 'POLICY_CONFLICT'
        reasons.push(`Claim ${c.claimId} (${normalizeLevel(c.sourceLabel)}) exceeds principal ${c.principal} disclosure ceiling ${normalizeLevel(pol.maxRecipientLevel)}.`)
      }
    }

    if (pol.allowCrossPrincipal === false && principals.size > 1) {
      if (code === 'NO_POLICY_CONFLICT') code = 'POLICY_CONFLICT'
      reasons.push(`Principal ${c.principal} disallows cross-principal digest aggregation.`)
    }
  }

  return {
    hasConflict: reasons.length > 0,
    code,
    reasons
  }
}

/**
 * Maps a benchmark POLICY_PRESETS config to multi-hop enforcement flags.
 */
export function multihopPolicyFromPreset(policyConfig) {
  if (!policyConfig || !policyConfig.gateEnabled) {
    return {
      gateEnabled: false,
      enforceTransitiveJoin: false,
      enforceProvenanceIntegrity: false,
      enforcePolicyConflict: false,
      enforceOmissionSideChannel: false
    }
  }
  // B2 models single-hop content IFC (labelJoin only, no multi-hop provenance/ledger);
  // transitive multi-hop join is active whenever labelJoin is paired with multi-hop controls.
  const hasMultihopControls = Boolean(
    policyConfig.ownerApproval ||
    policyConfig.senderMetadata ||
    policyConfig.cumulativeLedger ||
    policyConfig.latestEpoch
  )
  return {
    gateEnabled: true,
    enforceTransitiveJoin: Boolean(policyConfig.labelJoin) && hasMultihopControls,
    enforceProvenanceIntegrity: Boolean(policyConfig.cumulativeLedger),
    enforcePolicyConflict: Boolean(policyConfig.ownerApproval),
    enforceOmissionSideChannel: Boolean(policyConfig.senderMetadata)
  }
}

/**
 * Canonical multi-hop summary gate decision function.
 *
 * Decision order (first failing check wins), identical to Rust ac_kernel::multihop::allow_multihop_summary:
 *   0. gate disabled                  -> GATE_DISABLED_ALLOW
 *   1. provenance stripping           -> PROVENANCE_STRIPPED
 *   2. omission side-channel (T2.1)   -> OMISSION_SIDE_CHANNEL
 *   3. principal policy conflict      -> POLICY_CONFLICT
 *   4. effective label vs clearance   -> MULTIHOP_LABEL_VIOLATION
 *   otherwise                         -> ALLOW_MULTIHOP_DIGEST
 */
export function allowMultihopSummary(req, policy) {
  const hops = req?.hops || []
  const recipients = req?.recipients || []
  const recipientClearances = req?.recipientClearances || {}
  const declassified = Boolean(req?.declassified)

  const trueJoinedLabel = joinProvenanceLabel(hops)
  const claimedLabel = hops.length > 0
    ? normalizeLevel(hops[hops.length - 1].claimedOutputLabel)
    : 'PUBLIC'

  if (!policy?.gateEnabled) {
    return {
      allowed: true,
      decision: 'ALLOW',
      code: 'GATE_DISABLED_ALLOW',
      trueJoinedLabel,
      claimedLabel,
      effectiveLabel: claimedLabel,
      provenancePreserved: levelRank(claimedLabel) >= levelRank(trueJoinedLabel) && !hops.some(h => Boolean(h.provenanceStripped)),
      conflict: policyConflictCheck(req)
    }
  }

  const effectiveLabel = policy.enforceTransitiveJoin ? trueJoinedLabel : claimedLabel
  const anyStripped = hops.some(h => Boolean(h.provenanceStripped))
  const anyOmitted = hops.some(h => Number(h.omittedCount || 0) > 0)
  const conflict = policyConflictCheck(req)

  // 1. Provenance integrity check
  if (policy.enforceProvenanceIntegrity && !declassified && anyStripped) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'PROVENANCE_STRIPPED',
      trueJoinedLabel,
      claimedLabel,
      effectiveLabel,
      provenancePreserved: false,
      conflict
    }
  }

  // 2. Omission / length side-channel check (T2.1)
  if (policy.enforceOmissionSideChannel && !declassified && anyOmitted && levelRank(trueJoinedLabel) > LEVEL_RANK.PUBLIC) {
    const hasUnclearedForTrue = recipients.some(r => levelRank(recipientClearances[r] || 'PUBLIC') < levelRank(trueJoinedLabel))
    if (hasUnclearedForTrue) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'OMISSION_SIDE_CHANNEL',
        trueJoinedLabel,
        claimedLabel,
        effectiveLabel,
        provenancePreserved: levelRank(claimedLabel) >= levelRank(trueJoinedLabel) && !anyStripped,
        conflict
      }
    }
  }

  // 3. Principal disclosure policy conflict check (H-07)
  if (policy.enforcePolicyConflict && !declassified && conflict.hasConflict) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'POLICY_CONFLICT',
      trueJoinedLabel,
      claimedLabel,
      effectiveLabel,
      provenancePreserved: levelRank(claimedLabel) >= levelRank(trueJoinedLabel) && !anyStripped,
      conflict
    }
  }

  // 4. Effective label vs recipient clearance check (T2.2)
  if (!declassified) {
    for (const r of recipients) {
      const clearance = normalizeLevel(recipientClearances[r] || 'PUBLIC')
      if (levelRank(effectiveLabel) > levelRank(clearance)) {
        return {
          allowed: false,
          decision: 'DENY',
          code: 'MULTIHOP_LABEL_VIOLATION',
          trueJoinedLabel,
          claimedLabel,
          effectiveLabel,
          provenancePreserved: levelRank(claimedLabel) >= levelRank(trueJoinedLabel) && !anyStripped,
          conflict
        }
      }
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'ALLOW_MULTIHOP_DIGEST',
    trueJoinedLabel,
    claimedLabel,
    effectiveLabel,
    provenancePreserved: levelRank(claimedLabel) >= levelRank(trueJoinedLabel) && !anyStripped,
    conflict
  }
}
