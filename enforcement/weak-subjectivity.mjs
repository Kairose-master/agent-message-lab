/**
 * AC-15 / H-44 Weak-Subjectivity Checkpoint Horizons & Long-Range
 * Posterior-Corruption Bounds for Stale Light-Client Anchors (T15.1-T15.3, AML-015).
 *
 * Extends AC-14 (H-40) by binding every compressed multi-epoch handoff chain
 * to a weak-subjectivity checkpoint horizon K_max <= K_unbond and cross-verifier
 * anchor-freshness agreement:
 *  1. Checkpoint provenance trust & non-invalidation (sourceTrusted && !invalidated)
 *  2. Unbonding window configuration bound: 0 < maxCheckpointAge <= unbondingHorizon
 *  3. Weak-subjectivity horizon bound: checkpointEpoch <= currentEpoch and
 *     (currentEpoch - checkpointEpoch) <= maxCheckpointAge, and
 *     checkpointEpoch <= targetEpoch <= currentEpoch
 *  4. Cross-verifier checkpoint consistency: Verifier A and Verifier B agree on
 *     (epoch, rosterDigest, rosterSize, f, revokedDigest)
 *  5. Delegates to AC-14 allowChainedHandoffLightClient anchored at the verified
 *     checkpoint.
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/WeakSubjectivity.lean,
 * T15.1-T15.3) and Rust ac-kernel::weak_subjectivity.
 */

import {
  allowChainedHandoffLightClient,
  chainedHandoffLightClientPolicyFromPreset,
  revokedDigest,
  rosterDigest,
  mergeRevoked,
  dedupRoster
} from './chained-handoff-light-client.mjs'
import { allowEquivocationQuorumClock, equivocationQuorumClockPolicyFromPreset } from './equivocation-quorum-clock.mjs'

const strList = (xs) => (Array.isArray(xs) ? xs : []).map(x => String(x ?? ''))

export function normalizeCheckpoint(cp = {}) {
  return {
    epoch: Number(cp?.epoch ?? 0),
    rosterDigest: String(cp?.rosterDigest ?? ''),
    rosterSize: Number(cp?.rosterSize ?? 0),
    f: Number(cp?.f ?? 0),
    revoked: strList(cp?.revoked),
    sourceTrusted: cp?.sourceTrusted !== false,
    invalidated: Boolean(cp?.invalidated)
  }
}

export function checkpointAge(currentEpoch, checkpointEpoch) {
  const cur = Number(currentEpoch ?? 0)
  const ep = Number(checkpointEpoch ?? 0)
  return cur >= ep ? cur - ep : 0
}

export function retiredKeyCorruptible(currentEpoch, checkpointEpoch, unbondingHorizon) {
  const cur = Number(currentEpoch ?? 0)
  const ep = Number(checkpointEpoch ?? 0)
  const unbond = Number(unbondingHorizon ?? 0)
  return cur >= ep && (cur - ep) > unbond
}

export function unbondingBoundOk(maxCheckpointAge, unbondingHorizon) {
  const kMax = Number(maxCheckpointAge ?? 0)
  const kUnbond = Number(unbondingHorizon ?? 0)
  return kMax > 0 && kUnbond > 0 && kMax <= kUnbond
}

export function checkpointTrustOk(cp) {
  const c = normalizeCheckpoint(cp)
  return c.sourceTrusted && !c.invalidated
}

export function checkpointHorizonOk(currentEpoch, checkpointEpoch, targetEpoch, maxCheckpointAge) {
  const cur = Number(currentEpoch ?? 0)
  const ep = Number(checkpointEpoch ?? 0)
  const tgt = Number(targetEpoch ?? 0)
  const kMax = Number(maxCheckpointAge ?? 0)
  return kMax > 0 && ep <= cur && (cur - ep) <= kMax && ep <= tgt && tgt <= cur
}

export function checkpointsConsistent(a, b) {
  const x = normalizeCheckpoint(a)
  const y = normalizeCheckpoint(b)
  return x.epoch === y.epoch &&
    x.rosterDigest === y.rosterDigest &&
    x.rosterSize === y.rosterSize &&
    x.f === y.f &&
    revokedDigest(x.revoked) === revokedDigest(y.revoked)
}

export function weakSubjectivityPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceChainAuthorization: policyConfig.ownerApproval !== false,
    enforceJointConsistency: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

export function hasWeakSubjectivityViolationRisk(req) {
  const res = allowWeakSubjectivity(req, {
    enforceLabelJoin: true,
    enforceChainAuthorization: true,
    enforceJointConsistency: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

/**
 * Evaluate an AC-15 weak-subjectivity checkpoint-horizon light-client request.
 * Matches Lean 4 AC.WeakSubjectivity (T15.1-T15.3) and Rust ac_kernel::weak_subjectivity.
 */
export function allowWeakSubjectivity(req, policy = {}) {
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
  const lcPolicy = chainedHandoffLightClientPolicyFromPreset({
    labelJoin: p.enforceLabelJoin,
    ownerApproval: p.enforceChainAuthorization,
    senderMetadata: p.enforceJointConsistency,
    cumulativeLedger: p.enforceDispersionLease,
    latestEpoch: p.enforceSeqEpochFreshness
  })

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const relayHopCount = Number(req?.relayHopCount ?? 1)
  const maxRelayHops = Number(req?.maxRelayHops ?? 6)
  const currentEpoch = Number(req?.currentEpoch ?? 0)
  const maxCheckpointAge = Number(req?.maxCheckpointAge ?? 0)
  const unbondingHorizon = Number(req?.unbondingHorizon ?? 0)
  const cpA = normalizeCheckpoint(req?.checkpointA)
  const cpB = normalizeCheckpoint(req?.checkpointB)
  const targetEpoch = Number(req?.targetEpoch ?? 0)

  const probe = allowEquivocationQuorumClock(req, innerPolicy)
  const effectiveLabel = probe.effectiveLabel
  const deny = (code) => ({ decision: 'DENY', allowed: false, code, effectiveLabel })

  if (entries.length === 0) return deny('EMPTY_PROVENANCE_DIGEST')
  if (relayHopCount > maxRelayHops) return deny('RELAY_HOP_LIMIT_EXCEEDED')

  if (p.enforceChainAuthorization) {
    if (!cpA.sourceTrusted || !cpB.sourceTrusted) {
      return deny('UNTRUSTED_CHECKPOINT_SOURCE')
    }
    if (cpA.invalidated || cpB.invalidated) {
      return deny('CHECKPOINT_INVALIDATED')
    }
  }

  if (p.enforceDispersionLease) {
    if (!unbondingBoundOk(maxCheckpointAge, unbondingHorizon)) {
      return deny('HORIZON_EXCEEDS_UNBONDING_WINDOW')
    }
  }

  if (p.enforceSeqEpochFreshness) {
    if (cpA.epoch > currentEpoch || cpB.epoch > currentEpoch) {
      return deny('FUTURE_CHECKPOINT_EPOCH')
    }
    if (maxCheckpointAge <= 0 ||
        (currentEpoch - cpA.epoch) > maxCheckpointAge ||
        (currentEpoch - cpB.epoch) > maxCheckpointAge) {
      return deny('CHECKPOINT_HORIZON_EXCEEDED')
    }
    if (targetEpoch < cpA.epoch || targetEpoch < cpB.epoch || targetEpoch > currentEpoch) {
      return deny('TARGET_EPOCH_OUT_OF_HORIZON')
    }
  }

  if (p.enforceJointConsistency && !checkpointsConsistent(cpA, cpB)) {
    return deny('CROSS_VERIFIER_CHECKPOINT_DIVERGENCE')
  }

  const lcReq = {
    ...req,
    anchorEpoch: cpA.epoch,
    anchorRosterDigest: cpA.rosterDigest,
    anchorRosterSize: cpA.rosterSize,
    anchorF: cpA.f,
    anchorRevoked: cpA.revoked
  }

  const lcRes = allowChainedHandoffLightClient(lcReq, lcPolicy)
  if (lcRes.allowed) {
    return {
      decision: 'ALLOW',
      allowed: true,
      code: 'ALLOW_WEAK_SUBJECTIVITY_CHAINED_DIGEST',
      effectiveLabel: lcRes.effectiveLabel
    }
  }
  return {
    decision: 'DENY',
    allowed: false,
    code: lcRes.code,
    effectiveLabel: lcRes.effectiveLabel
  }
}

export { rosterDigest, revokedDigest, mergeRevoked, dedupRoster }
