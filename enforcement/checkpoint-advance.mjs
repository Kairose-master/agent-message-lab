/**
 * AC-17 / H-49 Verified Checkpoint-Advance & Sub-Chain Compaction under
 * Sustained Churn-Budget Exhaustion (T17.1-T17.3, AML-017).
 *
 * Extends AC-16 (H-46) with a minimal quorum-certified checkpoint-advance and
 * sub-chain compaction rule that safely resets cumulative signer churn and
 * re-anchors D(chain) strictly to the post-checkpoint suffix without reopening
 * retired-key posterior corruption across compacted prefixes:
 *  1. Non-empty compacted prefix when compaction is enabled (EMPTY_COMPACTED_PREFIX)
 *  2. BFT 2/3+ supermajority quorum certification of advanceCert:
 *     quorumThreshold > 0, quorumThreshold <= rosterSize,
 *     3 * quorumThreshold > 2 * rosterSize, quorumSignatures >= quorumThreshold
 *     (ADVANCE_QUORUM_UNCERTIFIED)
 *  3. Explicit prefix verification seal: prefixVerified === true (UNVERIFIED_PREFIX_COMPACTION)
 *  4. Prefix adaptive & tamper-evident churn seal:
 *     minUnbondingFloor > 0, forall l in prefix: u_l >= minUnbondingFloor,
 *     c_l <= maxLinkChurn, totalChurn(prefix) <= maxTotalChurn,
 *     advanceCert.sealedPrefixChurn === totalChurn(prefix)
 *  5. Monotonic epoch advance & retired-key seal:
 *     oldCheckpointEpoch === priorAnchorEpoch, newCheckpointEpoch > oldCheckpointEpoch,
 *     newCheckpointEpoch === checkpointA.epoch, certifiedAtEpoch >= newCheckpointEpoch,
 *     certifiedAtEpoch <= currentEpoch, forall l in prefix: certifiedAtEpoch <= linkDeadline(l)
 *     (CHECKPOINT_EPOCH_ROLLBACK_OR_MISMATCH, STALE_OR_FUTURE_ADVANCE_CERT,
 *      PREFIX_SEAL_POSTERIOR_CORRUPTION)
 *  6. Cross-verifier compaction consistency:
 *     advanceCertA === advanceCertB and prefixA === prefixB on metadata
 *     (CROSS_VERIFIER_COMPACTION_DIVERGENCE)
 *  7. Delegates the compacted suffix (anchored at newCheckpointEpoch) to AC-16
 *     allowAdaptiveHorizon, resetting cumulative churn to totalChurn(suffix) and
 *     re-anchoring D(suffix) strictly to suffix links.
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/CheckpointAdvance.lean,
 * T17.1-T17.3) and Rust ac-kernel::checkpoint_advance.
 */

import {
  allowAdaptiveHorizon,
  adaptiveHorizonPolicyFromPreset,
  linkDeadline,
  effectiveDeadline,
  totalChainChurn,
  rosterDigest,
  revokedDigest,
  mergeRevoked,
  dedupRoster
} from './adaptive-horizon.mjs'
import { allowEquivocationQuorumClock, equivocationQuorumClockPolicyFromPreset } from './equivocation-quorum-clock.mjs'

export { linkDeadline, effectiveDeadline, totalChainChurn, rosterDigest, revokedDigest, mergeRevoked, dedupRoster }

export function compactedTotalChurn(_prefix, suffix) {
  return totalChainChurn(suffix)
}

export function compactedEffectiveDeadline(suffix, baseDeadline = Number.MAX_SAFE_INTEGER) {
  return effectiveDeadline(suffix, baseDeadline)
}

export function quorumCertified(cert) {
  if (!cert) return false
  const qt = Number(cert.quorumThreshold ?? 0)
  const rs = Number(cert.rosterSize ?? 0)
  const qs = Number(cert.quorumSignatures ?? 0)
  return qt > 0 && qt <= rs && 3 * qt > 2 * rs && qs >= qt
}

export function checkpointAdvancePolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceChainAuthorization: policyConfig.ownerApproval !== false,
    enforceJointConsistency: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

export function hasCheckpointAdvanceViolationRisk(req) {
  const res = allowCheckpointAdvance(req, {
    enforceLabelJoin: true,
    enforceChainAuthorization: true,
    enforceJointConsistency: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

function certsMatch(a, b) {
  if (!a || !b) return false
  return (
    Number(a.oldCheckpointEpoch ?? 0) === Number(b.oldCheckpointEpoch ?? 0) &&
    Number(a.newCheckpointEpoch ?? 0) === Number(b.newCheckpointEpoch ?? 0) &&
    Number(a.certifiedAtEpoch ?? 0) === Number(b.certifiedAtEpoch ?? 0) &&
    Number(a.quorumSignatures ?? 0) === Number(b.quorumSignatures ?? 0) &&
    Number(a.quorumThreshold ?? 0) === Number(b.quorumThreshold ?? 0) &&
    Number(a.rosterSize ?? 0) === Number(b.rosterSize ?? 0) &&
    Boolean(a.prefixVerified) === Boolean(b.prefixVerified) &&
    Number(a.sealedPrefixChurn ?? 0) === Number(b.sealedPrefixChurn ?? 0) &&
    Number(a.prefixDigestHash ?? 0) === Number(b.prefixDigestHash ?? 0) &&
    Number(a.compactedAnchorHash ?? 0) === Number(b.compactedAnchorHash ?? 0)
  )
}

function linkArraysMatch(a, b) {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (
      Number(a[i]?.fromEpoch ?? 0) !== Number(b[i]?.fromEpoch ?? 0) ||
      Number(a[i]?.unbondingHorizon ?? 0) !== Number(b[i]?.unbondingHorizon ?? 0) ||
      Number(a[i]?.linkChurn ?? 0) !== Number(b[i]?.linkChurn ?? 0)
    ) {
      return false
    }
  }
  return true
}

/**
 * Evaluate an AC-17 verified checkpoint-advance & sub-chain compaction request.
 * Matches Lean 4 AC.CheckpointAdvance (T17.1-T17.3) and Rust ac_kernel::checkpoint_advance.
 */
export function allowCheckpointAdvance(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceChainAuthorization: policy.enforceChainAuthorization !== false,
    enforceJointConsistency: policy.enforceJointConsistency !== false,
    enforceDispersionLease: policy.enforceDispersionLease !== false,
    enforceSeqEpochFreshness: policy.enforceSeqEpochFreshness !== false
  }

  const innerPolicy = equivocationQuorumClockPolicyFromPreset({
    labelJoin: p.enforceLabelJoin,
    ownerApproval: p.enforceChainAuthorization,
    senderMetadata: p.enforceJointConsistency,
    cumulativeLedger: p.enforceDispersionLease,
    latestEpoch: p.enforceSeqEpochFreshness
  })
  const ahPolicy = adaptiveHorizonPolicyFromPreset({
    labelJoin: p.enforceLabelJoin,
    ownerApproval: p.enforceChainAuthorization,
    senderMetadata: p.enforceJointConsistency,
    cumulativeLedger: p.enforceDispersionLease,
    latestEpoch: p.enforceSeqEpochFreshness
  })

  const probe = allowEquivocationQuorumClock(req, innerPolicy)
  const effectiveLabel = probe.effectiveLabel
  const deny = (code) => ({
    allowed: false,
    decision: 'DENY',
    code,
    effectiveLabel
  })

  const entries = Array.isArray(req?.entries) ? req.entries : []
  if (entries.length === 0) return deny('EMPTY_PROVENANCE_DIGEST')
  const relayHopCount = Number(req?.relayHopCount ?? 0)
  const maxRelayHops = Number(req?.maxRelayHops ?? 6)
  if (relayHopCount > maxRelayHops) return deny('RELAY_HOP_LIMIT_EXCEEDED')

  const compactionEnabled = req?.compactionEnabled !== false
  const priorAnchorEpoch = Number(req?.priorAnchorEpoch ?? 0)
  const currentEpoch = Number(req?.currentEpoch ?? 0)
  const minUnbondingFloor = Number(req?.minUnbondingFloor ?? 0)
  const maxLinkChurn = Number(req?.maxLinkChurn ?? 0)
  const maxTotalChurn = Number(req?.maxTotalChurn ?? 0)

  const certA = req?.advanceCertA ?? null
  const certB = req?.advanceCertB ?? certA
  const prefixA = Array.isArray(req?.prefixA) ? req.prefixA : []
  const prefixB = Array.isArray(req?.prefixB) ? req.prefixB : prefixA
  const cpAEpoch = Number(req?.checkpointA?.epoch ?? 0)
  const cpBEpoch = Number(req?.checkpointB?.epoch ?? cpAEpoch)

  if (compactionEnabled) {
    // 1. Cross-verifier compaction consistency (T17.3, A3)
    if (p.enforceJointConsistency) {
      if (!certsMatch(certA, certB) || !linkArraysMatch(prefixA, prefixB)) {
        return deny('CROSS_VERIFIER_COMPACTION_DIVERGENCE')
      }
    }

    // 2. Quorum certification & prefix verification authorization (T17.1, A2)
    if (p.enforceChainAuthorization) {
      for (const [cert, pref] of [[certA, prefixA], [certB, prefixB]]) {
        if (!pref || pref.length === 0) {
          return deny('EMPTY_COMPACTED_PREFIX')
        }
        if (!quorumCertified(cert)) {
          return deny('ADVANCE_QUORUM_UNCERTIFIED')
        }
        if (!cert.prefixVerified) {
          return deny('UNVERIFIED_PREFIX_COMPACTION')
        }
      }
    }

    // 3. Prefix adaptive invariants & tamper-evident churn seal (T17.1, A4)
    if (p.enforceDispersionLease) {
      if (minUnbondingFloor === 0) {
        return deny('PREFIX_UNBONDING_FLOOR_VIOLATED')
      }
      for (const [cert, pref] of [[certA, prefixA], [certB, prefixB]]) {
        for (const link of pref) {
          if (Number(link?.unbondingHorizon ?? 0) < minUnbondingFloor) {
            return deny('PREFIX_UNBONDING_FLOOR_VIOLATED')
          }
        }
        for (const link of pref) {
          if (Number(link?.linkChurn ?? 0) > maxLinkChurn) {
            return deny('PREFIX_LINK_CHURN_LIMIT_EXCEEDED')
          }
        }
        const prefChurn = totalChainChurn(pref)
        if (prefChurn > maxTotalChurn) {
          return deny('PREFIX_CHURN_BUDGET_EXCEEDED')
        }
        if (!cert || Number(cert.sealedPrefixChurn ?? 0) !== prefChurn) {
          return deny('TAMPERED_COMPACTION_CERT')
        }
      }
    }

    // 4. Monotonic epoch advance & retired-key seal (T17.1, A5)
    if (p.enforceSeqEpochFreshness) {
      for (const [cert, pref, cpEpoch] of [[certA, prefixA, cpAEpoch], [certB, prefixB, cpBEpoch]]) {
        if (!cert) return deny('CHECKPOINT_EPOCH_ROLLBACK_OR_MISMATCH')
        const oldE = Number(cert.oldCheckpointEpoch ?? 0)
        const newE = Number(cert.newCheckpointEpoch ?? 0)
        const certAt = Number(cert.certifiedAtEpoch ?? 0)
        if (oldE !== priorAnchorEpoch || newE <= oldE || newE !== cpEpoch) {
          return deny('CHECKPOINT_EPOCH_ROLLBACK_OR_MISMATCH')
        }
        if (certAt < newE || certAt > currentEpoch) {
          return deny('STALE_OR_FUTURE_ADVANCE_CERT')
        }
        for (const link of pref) {
          if (certAt > linkDeadline(link)) {
            return deny('PREFIX_SEAL_POSTERIOR_CORRUPTION')
          }
        }
      }
    }
  }

  // 5. Delegate compacted suffix (anchored at newCheckpointEpoch) to AC-16 adaptive horizon gate
  const ahRes = allowAdaptiveHorizon(req, ahPolicy)
  if (!ahRes.allowed) {
    return ahRes
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'ALLOW_VERIFIED_CHECKPOINT_ADVANCE_COMPACTION',
    effectiveLabel: ahRes.effectiveLabel
  }
}
