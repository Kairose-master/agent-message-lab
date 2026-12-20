/**
 * AC-8 / H-24 Byzantine / Split-Brain Epoch Table Divergence Across Federated Relays Gate.
 *
 * Composes AC-3 (Epoch Revocation) and AC-5 (Cross-Principal Composition) across partitioned
 * federated multi-hop relays without global synchronous locking.
 * Single-semantics implementation matching Lean 4 (lean/AC/FederatedEpoch.lean, T8.1-T8.3)
 * and Rust ac-kernel::federated_epoch (kernel/ac-kernel/src/federated_epoch.rs).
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

/**
 * Pointwise-max causal gossip merge of two per-principal epoch vectors (T8.1).
 */
export function joinEpochVectors(v1 = {}, v2 = {}) {
  const out = {}
  const keys = new Set([...Object.keys(v1 || {}), ...Object.keys(v2 || {})])
  for (const k of keys) {
    out[k] = Math.max(Number(v1?.[k] ?? 0), Number(v2?.[k] ?? 0))
  }
  return out
}

/**
 * Compute effective federated epoch view: max(local, watermark, quorumFloor) per principal.
 */
export function effectiveEpochView(localEpochs = {}, watermarkEpochs = {}, quorumFloor = {}) {
  return joinEpochVectors(localEpochs, joinEpochVectors(watermarkEpochs, quorumFloor))
}

export function federatedEpochPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceWatermarkSig: policyConfig.ownerApproval !== false,
    enforceCrossPrincipalMerge: policyConfig.senderMetadata !== false,
    enforceQuorumFloor: policyConfig.cumulativeLedger !== false,
    enforceWatermarkGossip: policyConfig.latestEpoch !== false
  }
}

/**
 * Determine whether a federated request has split-brain staleness or invalid attestation.
 */
export function hasSplitBrainStaleEpoch(req) {
  if (!req?.watermarkSigValid || !req?.quorumValid) return true
  const entries = Array.isArray(req?.entries) ? req.entries : []
  const eff = effectiveEpochView(req?.localEpochs, req?.watermarkEpochs, req?.quorumFloor)
  for (const e of entries) {
    const effEp = Number(eff[e.principal] ?? 0)
    if (Number(e.sourceEpoch ?? 0) < effEp) return true
  }
  return false
}

/**
 * Evaluate a federated multi-relay digest under signed epoch-vector watermark & causal gossip.
 * Matches Lean 4 AC.FederatedEpoch (T8.1-T8.3) and Rust ac_kernel::federated_epoch.
 */
export function allowFederated(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceWatermarkSig: policy.enforceWatermarkSig !== false,
    enforceCrossPrincipalMerge: policy.enforceCrossPrincipalMerge !== false,
    enforceQuorumFloor: policy.enforceQuorumFloor !== false,
    enforceWatermarkGossip: policy.enforceWatermarkGossip !== false
  }

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const localEpochs = req?.localEpochs || {}
  const watermarkEpochs = req?.watermarkEpochs || {}
  const quorumFloor = req?.quorumFloor || {}
  const watermarkSigValid = Boolean(req?.watermarkSigValid)
  const quorumValid = Boolean(req?.quorumValid)
  const effectiveClearances = req?.effectiveClearances || {}
  const cachedLocalClearance = req?.cachedLocalClearance || 'PUBLIC'
  const relayHopCount = Number(req?.relayHopCount ?? 1)
  const maxRelayHops = Number(req?.maxRelayHops ?? 6)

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

  if (relayHopCount > maxRelayHops) {
    return {
      decision: 'DENY',
      allowed: false,
      code: 'RELAY_HOP_LIMIT_EXCEEDED',
      effectiveLabel
    }
  }

  if (p.enforceWatermarkSig) {
    if (!watermarkSigValid) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'INVALID_WATERMARK_SIGNATURE',
        effectiveLabel
      }
    }
    if (!quorumValid) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'INVALID_QUORUM_ATTESTATION',
        effectiveLabel
      }
    }
  }

  const checked = p.enforceCrossPrincipalMerge ? entries : [entries[0]]

  for (const e of checked) {
    const localEp = Number(localEpochs[e.principal] ?? 0)
    const wmEp = p.enforceWatermarkGossip ? Number(watermarkEpochs[e.principal] ?? 0) : 0
    const qEp = p.enforceQuorumFloor ? Number(quorumFloor[e.principal] ?? 0) : 0
    const effEp = Math.max(localEp, wmEp, qEp)
    const srcEp = Number(e.sourceEpoch ?? 0)

    if (srcEp < effEp) {
      let code = 'STALE_QUORUM_FLOOR_EPOCH'
      if (srcEp < localEp) {
        code = 'STALE_LOCAL_EPOCH'
      } else if (p.enforceWatermarkGossip && srcEp < wmEp) {
        code = 'STALE_WATERMARK_EPOCH'
      }
      return {
        decision: 'DENY',
        allowed: false,
        code,
        effectiveLabel
      }
    }

    const clearance = (p.enforceWatermarkGossip || p.enforceQuorumFloor)
      ? (effectiveClearances[e.principal] ?? 'PUBLIC')
      : cachedLocalClearance
    const checkLabel = p.enforceLabelJoin ? e.label : effectiveLabel

    if (!labelLeq(checkLabel, clearance)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'FEDERATED_CLEARANCE_DENIED',
        effectiveLabel
      }
    }
  }

  return {
    decision: 'ALLOW',
    allowed: true,
    code: 'ALLOW_FEDERATED_DIGEST',
    effectiveLabel
  }
}
