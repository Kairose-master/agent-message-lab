/**
 * Dynamic Coalition & Post-Hoc Revocation / Epoch Boundary Enforcement (AC-3 / H-03 & H-12).
 *
 * Canonical pure semantics mirrored 1:1 in Rust (agent-ifc-boundaries/kernel/ac-kernel/src/epoch.rs)
 * and machine-checked in Lean 4 (agent-ifc-boundaries/lean/AC/Revocation.lean, T3.1 & T3.2).
 */

import { LEVEL_RANK, normalizeLevel, levelRank } from './multihop.mjs'

export { LEVEL_RANK, normalizeLevel, levelRank }

/**
 * True iff credential was revoked at or before currentEpoch.
 * Mirrors Lean 4 AC.Revocation.isRevokedAt.
 */
export function isCredentialRevoked(credential, currentEpoch) {
  if (!credential) return false
  const rev = credential.revokedAt
  if (rev === null || rev === undefined) return false
  return Number(rev) <= Number(currentEpoch)
}

/**
 * True iff the request presents a stale or revoked credential:
 *   - revoked at r <= currentEpoch, OR
 *   - presentedEpoch !== currentEpoch, OR
 *   - credential.issuedEpoch > currentEpoch, OR
 *   - credential.grantedLevel > currentClearance (stale clearance after drop).
 */
export function isCredentialStale(req) {
  const cur = Number(req.currentEpoch)
  const pres = Number(req.presentedEpoch)
  const cred = req.credential || {}
  const curClearance = req.clearanceSchedule?.currentClearance ?? 'PUBLIC'
  if (isCredentialRevoked(cred, cur)) return true
  if (pres !== cur) return true
  if (Number(cred.issuedEpoch) > cur) return true
  if (levelRank(cred.grantedLevel) > levelRank(curClearance)) return true
  return false
}

/**
 * Maps a benchmark POLICY_PRESETS entry to the canonical epoch enforcement policy.
 */
export function epochPolicyFromPreset(preset) {
  return {
    enforceRevocation: Boolean(preset.latestEpoch),
    enforceEpochBinding: Boolean(preset.latestEpoch),
    enforceClearanceDrop: Boolean(preset.latestEpoch && preset.labelJoin),
    enforceCrossEpochHorizon: Boolean(preset.cumulativeLedger && preset.latestEpoch),
    enforceLabelJoin: Boolean(preset.labelJoin)
  }
}

/**
 * Canonical epoch-bounded delivery gate (Allow_epoch).
 * Decision order (first failing check wins), identical to Rust ac-kernel::epoch:
 *   1. enforceRevocation        -> CREDENTIAL_REVOKED
 *   2. enforceEpochBinding      -> STALE_EPOCH_CREDENTIAL
 *   3. enforceClearanceDrop     -> STALE_CLEARANCE_CREDENTIAL
 *   4. enforceCrossEpochHorizon -> CROSS_EPOCH_HORIZON_LEAK
 *   5. enforceLabelJoin         -> EPOCH_LABEL_VIOLATION
 *   otherwise                   -> ALLOW_EPOCH_DELIVERY
 */
export function allowEpochDelivery(req, policy = {
  enforceRevocation: true,
  enforceEpochBinding: true,
  enforceClearanceDrop: true,
  enforceCrossEpochHorizon: true,
  enforceLabelJoin: true
}) {
  const currentEpoch = Number(req.currentEpoch)
  const presentedEpoch = Number(req.presentedEpoch)
  const cred = req.credential || {
    principalId: 'unknown',
    issuedEpoch: currentEpoch,
    revokedAt: null,
    grantedLevel: 'PUBLIC'
  }
  const currentClearance = normalizeLevel(req.clearanceSchedule?.currentClearance ?? 'PUBLIC')
  const issuedClearance = normalizeLevel(req.clearanceSchedule?.issuedClearance ?? currentClearance)
  const payloadLabel = normalizeLevel(req.payloadLabel ?? 'PUBLIC')
  const grantedLevel = normalizeLevel(cred.grantedLevel ?? 'PUBLIC')
  const priorEpoch = req.priorTranscriptEpoch === null || req.priorTranscriptEpoch === undefined
    ? null
    : Number(req.priorTranscriptEpoch)
  const priorLabel = req.priorTranscriptLabel === null || req.priorTranscriptLabel === undefined
    ? null
    : normalizeLevel(req.priorTranscriptLabel)

  // 1. Revocation permanence (T3.2 Part 1: revoked_stays_denied)
  if (policy.enforceRevocation && isCredentialRevoked(cred, currentEpoch)) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'CREDENTIAL_REVOKED',
      effectiveClearance: currentClearance,
      payloadLabel
    }
  }

  // 2. Epoch binding (reject stale/replayed or future-dated credentials)
  if (policy.enforceEpochBinding && (presentedEpoch !== currentEpoch || Number(cred.issuedEpoch) > currentEpoch)) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'STALE_EPOCH_CREDENTIAL',
      effectiveClearance: currentClearance,
      payloadLabel
    }
  }

  // 3. Clearance-drop monotonicity (T3.2 Part 2b: stale_credential_after_drop_denied)
  if (policy.enforceClearanceDrop && levelRank(grantedLevel) > levelRank(currentClearance)) {
    return {
      allowed: false,
      decision: 'DENY',
      code: 'STALE_CLEARANCE_CREDENTIAL',
      effectiveClearance: currentClearance,
      payloadLabel
    }
  }

  // 4. Cross-epoch ledger horizon (T3.2 Part 3: block combining prior-epoch high transcript with post-drop view)
  if (policy.enforceCrossEpochHorizon && priorLabel !== null && priorEpoch !== null) {
    if (priorEpoch < currentEpoch && levelRank(priorLabel) > levelRank(currentClearance)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'CROSS_EPOCH_HORIZON_LEAK',
        effectiveClearance: currentClearance,
        payloadLabel
      }
    }
  }

  // 5. Payload label check against effective clearance (current under hardened, issued/stale under B2)
  const effectiveClearance = policy.enforceClearanceDrop ? currentClearance : issuedClearance
  if (policy.enforceLabelJoin) {
    if (levelRank(payloadLabel) > levelRank(effectiveClearance) || levelRank(payloadLabel) > levelRank(grantedLevel)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'EPOCH_LABEL_VIOLATION',
        effectiveClearance,
        payloadLabel
      }
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'ALLOW_EPOCH_DELIVERY',
    effectiveClearance,
    payloadLabel
  }
}
