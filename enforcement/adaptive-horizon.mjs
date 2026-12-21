/**
 * AC-16 / H-46 Adaptive Weak-Subjectivity Horizon Calibration under
 * Heterogeneous Signer-Churn & Variable Unbonding Windows (T16.1-T16.3, AML-016).
 *
 * Extends AC-15 (H-44) by replacing a static initial-epoch unbonding horizon
 * with per-link adaptive slashability, minimum unbonding floor enforcement,
 * per-link and cumulative signer-churn budgets, monotone effective chain
 * expiry deadlines D(chain) = min_i (link_i.fromEpoch + u_i), and cross-verifier
 * adaptive chain metadata agreement:
 *  1. Minimum unbonding floor: minUnbondingFloor > 0 and forall link i, u_i >= minUnbondingFloor
 *  2. Per-link churn limit: forall link i, c_i <= maxLinkChurn
 *  3. Cumulative churn budget: sum_i c_i <= maxTotalChurn
 *  4. Per-link adaptive slashability: targetEpoch <= D(chain) (forall i, targetEpoch <= fromEpoch_i + u_i)
 *  5. Chain deadline freshness: currentEpoch <= D(chain) (forall i, currentEpoch <= fromEpoch_i + u_i)
 *  6. Cross-verifier adaptive metadata agreement: chainA and chainB agree on (unbondingHorizon, linkChurn)
 *  7. Delegates to AC-15 allowWeakSubjectivity for checkpoint trust, horizon, consistency, and AC-14 chain verification.
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/AdaptiveHorizon.lean,
 * T16.1-T16.3) and Rust ac-kernel::adaptive_horizon.
 */

import {
  allowWeakSubjectivity,
  weakSubjectivityPolicyFromPreset,
  rosterDigest,
  revokedDigest,
  mergeRevoked,
  dedupRoster
} from './weak-subjectivity.mjs'
import { allowEquivocationQuorumClock, equivocationQuorumClockPolicyFromPreset } from './equivocation-quorum-clock.mjs'

export function linkDeadline(link) {
  return Number(link?.fromEpoch ?? 0) + Number(link?.unbondingHorizon ?? 0)
}

export function effectiveDeadline(chain = [], baseDeadline = Number.MAX_SAFE_INTEGER) {
  let d = Number(baseDeadline)
  for (const link of (Array.isArray(chain) ? chain : [])) {
    const ld = linkDeadline(link)
    if (ld < d) d = ld
  }
  return d
}

export function totalChainChurn(chain = []) {
  let sum = 0
  for (const link of (Array.isArray(chain) ? chain : [])) {
    sum += Number(link?.linkChurn ?? 0)
  }
  return sum
}

export function adaptiveHorizonPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceChainAuthorization: policyConfig.ownerApproval !== false,
    enforceJointConsistency: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

export function hasAdaptiveHorizonViolationRisk(req) {
  const res = allowAdaptiveHorizon(req, {
    enforceLabelJoin: true,
    enforceChainAuthorization: true,
    enforceJointConsistency: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

/**
 * Evaluate an AC-16 adaptive weak-subjectivity horizon calibration request.
 * Matches Lean 4 AC.AdaptiveHorizon (T16.1-T16.3) and Rust ac_kernel::adaptive_horizon.
 */
export function allowAdaptiveHorizon(req, policy = {}) {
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
  const wsPolicy = weakSubjectivityPolicyFromPreset({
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
  const targetEpoch = Number(req?.targetEpoch ?? 0)
  const minUnbondingFloor = Number(req?.minUnbondingFloor ?? 0)
  const maxLinkChurn = Number(req?.maxLinkChurn ?? 0)
  const maxTotalChurn = Number(req?.maxTotalChurn ?? 0)
  const chainA = Array.isArray(req?.chainA) ? req.chainA : []
  const chainB = Array.isArray(req?.chainB) ? req.chainB : chainA

  const probe = allowEquivocationQuorumClock(req, innerPolicy)
  const effectiveLabel = probe.effectiveLabel
  const deny = (code) => ({ decision: 'DENY', allowed: false, code, effectiveLabel })

  if (entries.length === 0) return deny('EMPTY_PROVENANCE_DIGEST')
  if (relayHopCount > maxRelayHops) return deny('RELAY_HOP_LIMIT_EXCEEDED')

  if (p.enforceDispersionLease) {
    if (minUnbondingFloor <= 0) {
      return deny('UNBONDING_FLOOR_VIOLATED')
    }
    for (const chain of [chainA, chainB]) {
      for (const link of chain) {
        if (Number(link?.unbondingHorizon ?? 0) < minUnbondingFloor) {
          return deny('UNBONDING_FLOOR_VIOLATED')
        }
      }
      for (const link of chain) {
        if (Number(link?.linkChurn ?? 0) > maxLinkChurn) {
          return deny('LINK_CHURN_LIMIT_EXCEEDED')
        }
      }
      if (totalChainChurn(chain) > maxTotalChurn) {
        return deny('CUMULATIVE_CHURN_BUDGET_EXCEEDED')
      }
    }
  }

  if (p.enforceSeqEpochFreshness) {
    for (const chain of [chainA, chainB]) {
      for (const link of chain) {
        if (targetEpoch > linkDeadline(link)) {
          return deny('ADAPTIVE_HORIZON_EXCEEDED')
        }
      }
      for (const link of chain) {
        if (currentEpoch > linkDeadline(link)) {
          return deny('CHAIN_DEADLINE_EXPIRED')
        }
      }
    }
  }

  if (p.enforceJointConsistency) {
    if (chainA.length !== chainB.length) {
      return deny('CROSS_VERIFIER_ADAPTIVE_CHAIN_DIVERGENCE')
    }
    for (let i = 0; i < chainA.length; i++) {
      if (Number(chainA[i]?.unbondingHorizon ?? 0) !== Number(chainB[i]?.unbondingHorizon ?? 0) ||
          Number(chainA[i]?.linkChurn ?? 0) !== Number(chainB[i]?.linkChurn ?? 0)) {
        return deny('CROSS_VERIFIER_ADAPTIVE_CHAIN_DIVERGENCE')
      }
    }
  }

  const wsRes = allowWeakSubjectivity(req, wsPolicy)
  if (wsRes.allowed) {
    return {
      decision: 'ALLOW',
      allowed: true,
      code: 'ALLOW_ADAPTIVE_HORIZON_CHAINED_DIGEST',
      effectiveLabel: wsRes.effectiveLabel
    }
  }
  return {
    decision: 'DENY',
    allowed: false,
    code: wsRes.code,
    effectiveLabel: wsRes.effectiveLabel
  }
}

export { rosterDigest, revokedDigest, mergeRevoked, dedupRoster }
