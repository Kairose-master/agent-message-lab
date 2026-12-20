/**
 * AC-5: Cross-Room Composition, Multi-Room Dummy-Slot Padding &
 * Unified Composed Reference Monitor (H-07, H-10, H-17, H-18; Theorems T5.1-T5.3).
 *
 * Unites all five layers in fail-closed conjunction:
 *   - AC-1: sender-masked observation & payload lattice flow
 *   - AC-2: transitive multi-hop provenance join <= recipient clearance
 *   - AC-3: epoch-monotone revocation & clearance schedule
 *   - AC-4: decoupled constant-slot quorum approval
 *   - AC-5: fixed-horizon multi-room dummy-slot padding & cross-room length-channel closure
 */

const LEVEL_RANK = {
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  SECRET: 3
}

const RANK_TO_LEVEL = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'SECRET']

export function levelRank(level) {
  return LEVEL_RANK[String(level || 'PUBLIC').toUpperCase()] ?? 3
}

export function joinLevels(levels) {
  let maxRank = 0
  for (const lvl of levels || []) {
    const r = levelRank(lvl)
    if (r > maxRank) maxRank = r
  }
  return RANK_TO_LEVEL[maxRank] || 'SECRET'
}

export function distinctApproverCount(approvers) {
  return new Set((approvers || []).map(String)).size
}

export function isRoomSlotValid(room) {
  if (!room) return false
  const horizon = Number(room.horizonSlots ?? 0)
  const active = Number(room.activeSlots ?? 0)
  return Boolean(room.padded) && horizon > 0 && active >= 0 && active <= horizon
}

export function computePaddingOverhead(rooms) {
  const list = rooms || []
  if (list.length === 0) return { dummySlots: 0, totalHorizonSlots: 0, ratio: 0 }
  let dummySlots = 0
  let totalHorizonSlots = 0
  for (const r of list) {
    const h = Math.max(0, Number(r.horizonSlots ?? 0))
    const a = Math.max(0, Number(r.activeSlots ?? 0))
    totalHorizonSlots += h
    if (r.padded && h >= a) {
      dummySlots += (h - a)
    }
  }
  const ratio = totalHorizonSlots > 0 ? Number((dummySlots / totalHorizonSlots).toFixed(6)) : 0
  return { dummySlots, totalHorizonSlots, ratio }
}

export function compositionPolicyFromPreset(preset) {
  if (!preset || !preset.gateEnabled) {
    return {
      enforceLabelJoin: false,
      enforceOwnerApproval: false,
      enforceSenderMetadata: false,
      enforceCumulativeLedger: false,
      enforceLatestEpoch: false
    }
  }
  return {
    enforceLabelJoin: Boolean(preset.labelJoin),
    enforceOwnerApproval: Boolean(preset.ownerApproval),
    enforceSenderMetadata: Boolean(preset.senderMetadata),
    enforceCumulativeLedger: Boolean(preset.cumulativeLedger),
    enforceLatestEpoch: Boolean(preset.latestEpoch)
  }
}

/**
 * Evaluate unified composed reference monitor (AC-1 through AC-5).
 * Mirrors Rust ac-kernel::composition::allow_composed with exact reason codes.
 */
export function allowComposedDelivery(ctx, policy) {
  const pol = policy || {
    enforceLabelJoin: true,
    enforceOwnerApproval: true,
    enforceSenderMetadata: true,
    enforceCumulativeLedger: true,
    enforceLatestEpoch: true
  }

  const provenanceLabel = joinLevels(ctx.provenanceLabels)
  const payloadLabel = String(ctx.payloadLabel || 'PUBLIC').toUpperCase()
  const effectiveLabel = joinLevels([payloadLabel, provenanceLabel])
  const recipientClearance = String(ctx.recipientClearance || 'PUBLIC').toUpperCase()

  // Layer 1 (AC-3): Epoch-monotone revocation & clearance schedule
  if (pol.enforceLatestEpoch) {
    const cred = ctx.credential || {}
    const currentEpoch = Number(ctx.currentEpoch ?? 0)
    const presentedEpoch = Number(ctx.presentedEpoch ?? 0)
    const revokedAt = cred.revokedAt == null ? null : Number(cred.revokedAt)
    if (revokedAt !== null && revokedAt <= currentEpoch) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_EPOCH_REVOKED',
        effectiveLabel,
        failedLayer: 'AC-3'
      }
    }
    if (presentedEpoch !== currentEpoch) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_EPOCH_MISMATCH',
        effectiveLabel,
        failedLayer: 'AC-3'
      }
    }
    const sched = ctx.clearanceSchedule || {}
    const currentClearance = String(sched.currentClearance || recipientClearance).toUpperCase()
    const grantedLevel = String(cred.grantedLevel || currentClearance).toUpperCase()
    if (levelRank(grantedLevel) > levelRank(currentClearance) || levelRank(payloadLabel) > levelRank(currentClearance)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_STALE_CLEARANCE',
        effectiveLabel,
        failedLayer: 'AC-3'
      }
    }
    if (ctx.crossEpochCoalition) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_CROSS_EPOCH_COALITION',
        effectiveLabel,
        failedLayer: 'AC-3'
      }
    }
  }

  // Layer 2 (AC-4): Decoupled constant-slot quorum approval
  if (pol.enforceOwnerApproval) {
    const ap = ctx.approval || {}
    const outcome = String(ap.outcome || 'PENDING').toUpperCase()
    const slotCadence = Number(ap.slotCadence ?? 0)
    const latencySlots = Number(ap.latencySlots ?? 0)
    const emitsDirect = Boolean(ap.emitsDirectOutcome)
    if (emitsDirect || slotCadence <= 0 || latencySlots !== slotCadence) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_APPROVAL_ORACLE_LEAK',
        effectiveLabel,
        failedLayer: 'AC-4'
      }
    }
    if (outcome !== 'APPROVED') {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_APPROVAL_NOT_APPROVED',
        effectiveLabel,
        failedLayer: 'AC-4'
      }
    }
    const grant = ap.grant || {}
    const reqQ = Number(grant.requiredQuorum ?? 0)
    const distinct = distinctApproverCount(grant.approvers)
    const targetEpoch = Number(grant.targetEpoch ?? -1)
    const currentEpoch = Number(ctx.currentEpoch ?? 0)
    const scopeMatch = String(grant.scopeHash || '') === String(ap.payloadScopeHash || '') && String(grant.scopeHash || '').length > 0
    if (reqQ <= 0 || distinct < reqQ || targetEpoch !== currentEpoch || !scopeMatch) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_APPROVAL_QUORUM_INVALID',
        effectiveLabel,
        failedLayer: 'AC-4'
      }
    }
  }

  // Layer 3 (AC-1 + AC-2): Payload lattice & transitive multi-hop provenance join
  if (pol.enforceLabelJoin) {
    if (levelRank(provenanceLabel) > levelRank(recipientClearance)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_PROVENANCE_LABEL_EXCEEDED',
        effectiveLabel,
        failedLayer: 'AC-2'
      }
    }
    if (levelRank(payloadLabel) > levelRank(recipientClearance)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_PAYLOAD_LABEL_EXCEEDED',
        effectiveLabel,
        failedLayer: 'AC-1'
      }
    }
  }

  // Layer 4 (AC-1): Sender-selection metadata masking
  if (pol.enforceSenderMetadata) {
    if (!ctx.senderMasked) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_SENDER_UNMASKED',
        effectiveLabel,
        failedLayer: 'AC-1'
      }
    }
  }

  // Layer 5 (AC-5): Fixed-horizon multi-room dummy-slot padding & cross-room length-channel closure
  if (pol.enforceCumulativeLedger) {
    const rooms = ctx.rooms || []
    if (rooms.length === 0 || !rooms.every(isRoomSlotValid)) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_ROOM_UNPADDED',
        effectiveLabel,
        failedLayer: 'AC-5'
      }
    }
    if (ctx.crossRoomLengthLeak) {
      return {
        allowed: false,
        decision: 'DENY',
        code: 'COMP_CROSS_ROOM_LENGTH_LEAK',
        effectiveLabel,
        failedLayer: 'AC-5'
      }
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'COMP_COMPOSED_ALLOW',
    effectiveLabel,
    failedLayer: null
  }
}
