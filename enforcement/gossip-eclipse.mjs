/**
 * AC-9 / H-26 Adversarial Gossip Eclipse & Stale-Watermark Replay Suppression Gate.
 *
 * Extends AC-8 (H-24) with bounded-freshness watermark leases, anti-entropy quorum
 * heartbeat freshness windows, and per-relay monotonic anti-replay sequence floors.
 * Single-semantics implementation matching Lean 4 (lean/AC/GossipEclipse.lean, T9.1-T9.3)
 * and Rust ac-kernel::gossip_eclipse (kernel/ac-kernel/src/gossip_eclipse.rs).
 */

import { joinLabels, labelLeq, effectiveEpochView } from './federated-epoch.mjs'

export function leaseFresh(issuedAt, ttl, nowTick) {
  const i = Number(issuedAt ?? 0)
  const t = Number(ttl ?? 0)
  const n = Number(nowTick ?? 0)
  return i <= n && n <= i + t
}

export function advanceReplayState(state = {}, wmSeq = 0, hbSeq = 0) {
  return {
    minWatermarkSeq: Math.max(Number(state?.minWatermarkSeq ?? 0), Number(wmSeq ?? 0)),
    minHeartbeatSeq: Math.max(Number(state?.minHeartbeatSeq ?? 0), Number(hbSeq ?? 0))
  }
}

export function gossipEclipsePolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceAttestationSig: policyConfig.ownerApproval !== false,
    enforceWatermarkLease: policyConfig.senderMetadata !== false,
    enforceHeartbeatQuorum: policyConfig.cumulativeLedger !== false,
    enforceAntiReplaySeq: policyConfig.latestEpoch !== false
  }
}

/**
 * Determine whether a gossip-eclipse request exhibits stale-watermark replay,
 * expired lease/heartbeat, invalid attestation, or stale provenance.
 */
export function hasEclipseReplayRisk(req) {
  if (!req?.watermarkSigValid || !req?.quorumValid) return true
  const nowTick = Number(req?.nowTick ?? 0)
  if (!leaseFresh(req?.wmIssuedAt, req?.wmLeaseTtl, nowTick)) return true
  if (!leaseFresh(req?.hbAttestedAt, req?.hbTtl, nowTick)) return true
  if (Number(req?.wmSeq ?? 0) < Number(req?.minWatermarkSeq ?? 0)) return true
  if (Number(req?.hbSeq ?? 0) < Number(req?.minHeartbeatSeq ?? 0)) return true
  const entries = Array.isArray(req?.entries) ? req.entries : []
  const eff = effectiveEpochView(req?.localEpochs, req?.watermarkEpochs, req?.quorumFloor)
  for (const e of entries) {
    const effEp = Number(eff[e.principal] ?? 0)
    if (Number(e.sourceEpoch ?? 0) < effEp) return true
  }
  return false
}

/**
 * Evaluate a federated relay digest under bounded-freshness leases, quorum
 * heartbeat attestations, and monotonic anti-replay sequence floors.
 * Matches Lean 4 AC.GossipEclipse (T9.1-T9.3) and Rust ac_kernel::gossip_eclipse.
 */
export function allowGossipEclipse(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceAttestationSig: policy.enforceAttestationSig !== false,
    enforceWatermarkLease: policy.enforceWatermarkLease !== false,
    enforceHeartbeatQuorum: policy.enforceHeartbeatQuorum !== false,
    enforceAntiReplaySeq: policy.enforceAntiReplaySeq !== false
  }

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const localEpochs = req?.localEpochs || {}
  const watermarkEpochs = req?.watermarkEpochs || {}
  const quorumFloor = req?.quorumFloor || {}
  const watermarkSigValid = Boolean(req?.watermarkSigValid)
  const quorumValid = Boolean(req?.quorumValid)
  const nowTick = Number(req?.nowTick ?? 0)
  const wmIssuedAt = Number(req?.wmIssuedAt ?? 0)
  const wmLeaseTtl = Number(req?.wmLeaseTtl ?? 0)
  const hbAttestedAt = Number(req?.hbAttestedAt ?? 0)
  const hbTtl = Number(req?.hbTtl ?? 0)
  const wmSeq = Number(req?.wmSeq ?? 0)
  const minWatermarkSeq = Number(req?.minWatermarkSeq ?? 0)
  const hbSeq = Number(req?.hbSeq ?? 0)
  const minHeartbeatSeq = Number(req?.minHeartbeatSeq ?? 0)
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

  if (p.enforceAttestationSig) {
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

  if (p.enforceWatermarkLease) {
    if (nowTick < wmIssuedAt) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'FUTURE_WATERMARK_LEASE',
        effectiveLabel
      }
    }
    if (nowTick > wmIssuedAt + wmLeaseTtl) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'EXPIRED_WATERMARK_LEASE',
        effectiveLabel
      }
    }
  }

  if (p.enforceHeartbeatQuorum) {
    if (nowTick < hbAttestedAt) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'FUTURE_QUORUM_HEARTBEAT',
        effectiveLabel
      }
    }
    if (nowTick > hbAttestedAt + hbTtl) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'EXPIRED_QUORUM_HEARTBEAT',
        effectiveLabel
      }
    }
  }

  if (p.enforceAntiReplaySeq) {
    if (wmSeq < minWatermarkSeq) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'STALE_WATERMARK_SEQ_REPLAY',
        effectiveLabel
      }
    }
    if (hbSeq < minHeartbeatSeq) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'STALE_HEARTBEAT_SEQ_REPLAY',
        effectiveLabel
      }
    }
  }

  const checked = p.enforceWatermarkLease ? entries : [entries[0]]

  for (const e of checked) {
    const localEp = Number(localEpochs[e.principal] ?? 0)
    const wmEp = p.enforceAntiReplaySeq ? Number(watermarkEpochs[e.principal] ?? 0) : 0
    const qEp = p.enforceHeartbeatQuorum ? Number(quorumFloor[e.principal] ?? 0) : 0
    const effEp = Math.max(localEp, wmEp, qEp)
    const srcEp = Number(e.sourceEpoch ?? 0)

    if (srcEp < effEp) {
      let code = 'STALE_QUORUM_FLOOR_EPOCH'
      if (srcEp < localEp) {
        code = 'STALE_LOCAL_EPOCH'
      } else if (p.enforceAntiReplaySeq && srcEp < wmEp) {
        code = 'STALE_WATERMARK_EPOCH'
      }
      return {
        decision: 'DENY',
        allowed: false,
        code,
        effectiveLabel
      }
    }

    const clearance = (p.enforceAntiReplaySeq || p.enforceHeartbeatQuorum)
      ? (effectiveClearances[e.principal] ?? 'PUBLIC')
      : cachedLocalClearance
    const checkLabel = p.enforceLabelJoin ? e.label : effectiveLabel

    if (!labelLeq(checkLabel, clearance)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'ECLIPSE_CLEARANCE_DENIED',
        effectiveLabel
      }
    }
  }

  return {
    decision: 'ALLOW',
    allowed: true,
    code: 'ALLOW_ECLIPSE_SAFE_DIGEST',
    effectiveLabel
  }
}
