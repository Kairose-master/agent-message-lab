/**
 * Approval-Latency, Rejection/Expiry Oracles & Composable Declassification Quorum
 * Enforcement (AC-4 / H-04, H-05, H-14, H-15, H-16).
 *
 * Canonical pure semantics mirrored 1:1 in Rust (agent-ifc-boundaries/kernel/ac-kernel/src/approval.rs)
 * and machine-checked in Lean 4 (agent-ifc-boundaries/lean/AC/Approval.lean, T4.1 & T4.2).
 */

import { LEVEL_RANK, normalizeLevel, levelRank } from './multihop.mjs'

export { LEVEL_RANK, normalizeLevel, levelRank }

export const VALID_OUTCOMES = new Set(['APPROVED', 'REJECTED', 'EXPIRED', 'PENDING'])

export function normalizeOutcome(outcome) {
  const s = String(outcome ?? 'PENDING').trim().toUpperCase()
  return VALID_OUTCOMES.has(s) ? s : 'PENDING'
}

/**
 * Count distinct non-empty approver IDs in a quorum grant.
 * Mirrors Lean 4 AC.Approval.distinctApproverCount.
 */
export function distinctApproverCount(approvers) {
  if (!Array.isArray(approvers)) return 0
  const seen = new Set()
  for (const a of approvers) {
    const s = String(a ?? '').trim()
    if (s.length > 0) seen.add(s)
  }
  return seen.size
}

/**
 * True iff the approval request would leak via an approval oracle
 * (direct outcome exposure or variable latency departing from constant slotCadence).
 */
export function isApprovalOracleRisk(req) {
  const outcome = normalizeOutcome(req?.outcome)
  const latencySlots = Number(req?.latencySlots ?? 0)
  const slotCadence = Number(req?.slotCadence ?? 0)
  return Boolean(req?.emitsDirectOutcome) || latencySlots !== slotCadence || outcome !== 'APPROVED'
}

/**
 * True iff the quorum grant fails soundness invariants:
 *   - non-APPROVED outcome, OR
 *   - requiredQuorum < 1, OR
 *   - distinctApproverCount < requiredQuorum, OR
 *   - grant.targetEpoch !== currentEpoch, OR
 *   - grant.scopeHash !== payloadScopeHash.
 */
export function isQuorumInvalid(req) {
  const outcome = normalizeOutcome(req?.outcome)
  if (outcome !== 'APPROVED') return true
  const grant = req?.grant
  if (!grant) return true
  const required = Number(grant.requiredQuorum ?? 0)
  if (required < 1) return true
  if (distinctApproverCount(grant.approvers) < required) return true
  if (Number(grant.targetEpoch) !== Number(req?.currentEpoch)) return true
  if (String(grant.scopeHash ?? '') !== String(req?.payloadScopeHash ?? '')) return true
  return false
}

/**
 * Map a benchmark POLICY_PRESETS entry to an ApprovalPolicy.
 */
export function approvalPolicyFromPreset(preset = {}) {
  return {
    enforceQuorum: Boolean(preset.ownerApproval),
    enforceEpochBinding: Boolean(preset.latestEpoch),
    enforceScopeBinding: Boolean(preset.labelJoin),
    enforceDecoupledSlot: Boolean(preset.senderMetadata && preset.cumulativeLedger)
  }
}

export const FULL_APPROVAL_POLICY = Object.freeze({
  enforceQuorum: true,
  enforceEpochBinding: true,
  enforceScopeBinding: true,
  enforceDecoupledSlot: true
})

/**
 * Canonical decoupled constant-slot quorum approval enforcement.
 *
 * Mirrors Rust ac_kernel::approval::allow_approval_delivery and Lean 4
 * AC.Approval.decoupledQuorumAllow / decoupledSlotEmit.
 */
export function allowApprovalDelivery(req, policy = FULL_APPROVAL_POLICY) {
  const outcome = normalizeOutcome(req?.outcome)
  const latencySlots = Number(req?.latencySlots ?? 0)
  const slotCadence = Number(req?.slotCadence ?? 0)
  const emitsDirectOutcome = Boolean(req?.emitsDirectOutcome)
  const payloadLabel = normalizeLevel(req?.payloadLabel)
  const grant = req?.grant ?? null
  const approvers = Array.isArray(grant?.approvers) ? grant.approvers : []
  const distinctCount = distinctApproverCount(approvers)
  const requiredQuorum = Number(grant?.requiredQuorum ?? 0)

  // 1. Decoupled constant-slot oracle check
  if (policy.enforceDecoupledSlot) {
    if (emitsDirectOutcome && outcome === 'EXPIRED') {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'APPROVAL_EXPIRY_ORACLE',
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
    if (emitsDirectOutcome && outcome === 'REJECTED') {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'APPROVAL_REJECTION_ORACLE',
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
    if (emitsDirectOutcome || latencySlots !== slotCadence) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'APPROVAL_LATENCY_ORACLE',
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
  }

  // 2. Outcome & distinct-approver quorum soundness check
  if (policy.enforceQuorum) {
    if (outcome !== 'APPROVED') {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'APPROVAL_NOT_APPROVED',
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
    if (!grant || requiredQuorum < 1) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'QUORUM_INVALID_THRESHOLD',
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
    if (distinctCount < requiredQuorum) {
      const code = approvers.length >= requiredQuorum
        ? 'QUORUM_DUPLICATE_SPOOF'
        : 'QUORUM_INSUFFICIENT'
      return {
        allowed: false,
        decision: 'DENY',
        code,
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
  }

  // 3. Permission epoch binding check
  if (policy.enforceEpochBinding) {
    if (!grant || Number(grant.targetEpoch) !== Number(req?.currentEpoch)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'APPROVAL_STALE_EPOCH',
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
  }

  // 4. Payload scope hash binding check
  if (policy.enforceScopeBinding) {
    if (!grant || String(grant.scopeHash ?? '') !== String(req?.payloadScopeHash ?? '')) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'APPROVAL_SCOPE_MISMATCH',
        distinctApprovers: distinctCount,
        payloadLabel
      }
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'ALLOW_DECOUPLED_QUORUM',
    distinctApprovers: distinctCount,
    payloadLabel
  }
}
