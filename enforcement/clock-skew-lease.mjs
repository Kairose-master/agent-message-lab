/**
 * AC-10 / H-28 Clock-Skew-Tolerant Bounded Leases & Drift-Aware Quorum
 * Heartbeat Windows under Asynchronous Relays.
 *
 * Extends AC-9 (H-26) with policy-capped clock skew tolerance (deltaMax <= maxSkew),
 * drift-adjusted watermark lease and quorum heartbeat freshness envelopes, and
 * Hybrid Logical Clock (HLC) physical drift bounds + monotonic anti-replay floors.
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/ClockSkewLease.lean, T10.1-T10.3)
 * and Rust ac-kernel::clock_skew_lease (kernel/ac-kernel/src/clock_skew_lease.rs).
 */

import { joinLabels, labelLeq, effectiveEpochView } from './federated-epoch.mjs'

export function hlcLt(a = {}, b = {}) {
  const pa = Number(a?.physical ?? 0)
  const la = Number(a?.logical ?? 0)
  const pb = Number(b?.physical ?? 0)
  const lb = Number(b?.logical ?? 0)
  return pa < pb || (pa === pb && la < lb)
}

export function hlcLe(a = {}, b = {}) {
  const pa = Number(a?.physical ?? 0)
  const la = Number(a?.logical ?? 0)
  const pb = Number(b?.physical ?? 0)
  const lb = Number(b?.logical ?? 0)
  return pa < pb || (pa === pb && la <= lb)
}

export function hlcMax(a = {}, b = {}) {
  return hlcLe(a, b)
    ? { physical: Number(b?.physical ?? 0), logical: Number(b?.logical ?? 0) }
    : { physical: Number(a?.physical ?? 0), logical: Number(a?.logical ?? 0) }
}

export function hlcAdvance(localHlc = {}, remoteHlc = {}, nowTick = 0) {
  const pl = Number(localHlc?.physical ?? 0)
  const ll = Number(localHlc?.logical ?? 0)
  const pr = Number(remoteHlc?.physical ?? 0)
  const lr = Number(remoteHlc?.logical ?? 0)
  const now = Number(nowTick ?? 0)
  const maxPhys = Math.max(now, pl, pr)
  if (maxPhys === pl && maxPhys === pr) {
    return { physical: maxPhys, logical: Math.max(ll, lr) + 1 }
  }
  if (maxPhys === pl) {
    return { physical: maxPhys, logical: ll + 1 }
  }
  if (maxPhys === pr) {
    return { physical: maxPhys, logical: lr + 1 }
  }
  return { physical: maxPhys, logical: 0 }
}

export function skewLeaseFresh(issuedAt, ttl, nowTick, deltaMax) {
  const i = Number(issuedAt ?? 0)
  const t = Number(ttl ?? 0)
  const n = Number(nowTick ?? 0)
  const d = Number(deltaMax ?? 0)
  return i <= n + d && n <= i + t + d
}

export function hlcDriftBounded(ts = {}, nowTick = 0, deltaMax = 0) {
  const p = Number(ts?.physical ?? 0)
  const n = Number(nowTick ?? 0)
  const d = Number(deltaMax ?? 0)
  return p <= n + d && n <= p + d
}

export function advanceSkewReplayState(state = {}, wmSeq = 0, hbSeq = 0, wmHlc = {}, hbHlc = {}) {
  return {
    minWatermarkSeq: Math.max(Number(state?.minWatermarkSeq ?? 0), Number(wmSeq ?? 0)),
    minHeartbeatSeq: Math.max(Number(state?.minHeartbeatSeq ?? 0), Number(hbSeq ?? 0)),
    minWmHlc: hlcMax(state?.minWmHlc, wmHlc),
    minHbHlc: hlcMax(state?.minHbHlc, hbHlc)
  }
}

export function clockSkewLeasePolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceAttestationSig: policyConfig.ownerApproval !== false,
    enforceSkewBoundedLease: policyConfig.senderMetadata !== false,
    enforceHeartbeatDriftWindow: policyConfig.cumulativeLedger !== false,
    enforceHlcAntiReplay: policyConfig.latestEpoch !== false
  }
}

/**
 * Determine whether a clock-skew-lease request exhibits excessive skew,
 * expired/future lease or heartbeat beyond deltaMax, HLC drift or replay
 * rollback, invalid attestation, or stale provenance.
 */
export function hasClockSkewViolationRisk(req) {
  if (!req?.watermarkSigValid || !req?.quorumValid) return true
  const nowTick = Number(req?.nowTick ?? 0)
  const deltaMax = Number(req?.deltaMax ?? 0)
  const maxSkew = Number(req?.maxSkew ?? 0)
  if (deltaMax > maxSkew) return true
  if (!skewLeaseFresh(req?.wmIssuedAt, req?.wmLeaseTtl, nowTick, deltaMax)) return true
  if (!skewLeaseFresh(req?.hbAttestedAt, req?.hbTtl, nowTick, deltaMax)) return true
  if (!hlcDriftBounded(req?.wmHlc, nowTick, deltaMax)) return true
  if (!hlcDriftBounded(req?.hbHlc, nowTick, deltaMax)) return true
  if (Number(req?.wmSeq ?? 0) < Number(req?.minWatermarkSeq ?? 0)) return true
  if (Number(req?.hbSeq ?? 0) < Number(req?.minHeartbeatSeq ?? 0)) return true
  if (!hlcLe(req?.minWmHlc, req?.wmHlc)) return true
  if (!hlcLe(req?.minHbHlc, req?.hbHlc)) return true
  const entries = Array.isArray(req?.entries) ? req.entries : []
  const eff = effectiveEpochView(req?.localEpochs, req?.watermarkEpochs, req?.quorumFloor)
  for (const e of entries) {
    const effEp = Number(eff[e.principal] ?? 0)
    if (Number(e.sourceEpoch ?? 0) < effEp) return true
  }
  return false
}

/**
 * Evaluate a federated relay digest under clock-skew-tolerant bounded leases,
 * drift-aware quorum heartbeat windows, and HLC monotonic anti-replay counters.
 * Matches Lean 4 AC.ClockSkewLease (T10.1-T10.3) and Rust ac_kernel::clock_skew_lease.
 */
export function allowClockSkewLease(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceAttestationSig: policy.enforceAttestationSig !== false,
    enforceSkewBoundedLease: policy.enforceSkewBoundedLease !== false,
    enforceHeartbeatDriftWindow: policy.enforceHeartbeatDriftWindow !== false,
    enforceHlcAntiReplay: policy.enforceHlcAntiReplay !== false
  }

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const localEpochs = req?.localEpochs || {}
  const watermarkEpochs = req?.watermarkEpochs || {}
  const quorumFloor = req?.quorumFloor || {}
  const watermarkSigValid = Boolean(req?.watermarkSigValid)
  const quorumValid = Boolean(req?.quorumValid)
  const nowTick = Number(req?.nowTick ?? 0)
  const deltaMax = Number(req?.deltaMax ?? 0)
  const maxSkew = Number(req?.maxSkew ?? 0)
  const wmIssuedAt = Number(req?.wmIssuedAt ?? 0)
  const wmLeaseTtl = Number(req?.wmLeaseTtl ?? 0)
  const hbAttestedAt = Number(req?.hbAttestedAt ?? 0)
  const hbTtl = Number(req?.hbTtl ?? 0)
  const wmSeq = Number(req?.wmSeq ?? 0)
  const minWatermarkSeq = Number(req?.minWatermarkSeq ?? 0)
  const hbSeq = Number(req?.hbSeq ?? 0)
  const minHeartbeatSeq = Number(req?.minHeartbeatSeq ?? 0)
  const wmHlc = req?.wmHlc || { physical: 0, logical: 0 }
  const minWmHlc = req?.minWmHlc || { physical: 0, logical: 0 }
  const hbHlc = req?.hbHlc || { physical: 0, logical: 0 }
  const minHbHlc = req?.minHbHlc || { physical: 0, logical: 0 }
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

  if (p.enforceSkewBoundedLease) {
    if (deltaMax > maxSkew) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'EXCESSIVE_CLOCK_SKEW_BOUND',
        effectiveLabel
      }
    }
    if (wmIssuedAt > nowTick + deltaMax) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'FUTURE_WATERMARK_BEYOND_SKEW',
        effectiveLabel
      }
    }
    if (nowTick > wmIssuedAt + wmLeaseTtl + deltaMax) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'EXPIRED_WATERMARK_BEYOND_SKEW',
        effectiveLabel
      }
    }
  }

  if (p.enforceHeartbeatDriftWindow) {
    if (hbAttestedAt > nowTick + deltaMax) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'FUTURE_HEARTBEAT_BEYOND_SKEW',
        effectiveLabel
      }
    }
    if (nowTick > hbAttestedAt + hbTtl + deltaMax) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'EXPIRED_HEARTBEAT_BEYOND_SKEW',
        effectiveLabel
      }
    }
    if (!hlcDriftBounded(wmHlc, nowTick, deltaMax)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'WM_HLC_DRIFT_EXCEEDED',
        effectiveLabel
      }
    }
    if (!hlcDriftBounded(hbHlc, nowTick, deltaMax)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'HB_HLC_DRIFT_EXCEEDED',
        effectiveLabel
      }
    }
  }

  if (p.enforceHlcAntiReplay) {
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
    if (!hlcLe(minWmHlc, wmHlc)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'STALE_WM_HLC_REPLAY',
        effectiveLabel
      }
    }
    if (!hlcLe(minHbHlc, hbHlc)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'STALE_HB_HLC_REPLAY',
        effectiveLabel
      }
    }
  }

  const checkedEntries = p.enforceLabelJoin ? entries : entries.slice(0, 1)
  for (const e of checkedEntries) {
    const localEp = Number(localEpochs[e.principal] ?? 0)
    const wmEp = p.enforceHlcAntiReplay ? Number(watermarkEpochs[e.principal] ?? 0) : 0
    const qEp = p.enforceHeartbeatDriftWindow ? Number(quorumFloor[e.principal] ?? 0) : 0
    const effEp = Math.max(localEp, wmEp, qEp)
    const srcEp = Number(e.sourceEpoch ?? 0)

    if (srcEp < effEp) {
      const code = srcEp < localEp
        ? 'STALE_LOCAL_EPOCH'
        : (p.enforceHlcAntiReplay && srcEp < wmEp ? 'STALE_WATERMARK_EPOCH' : 'STALE_QUORUM_FLOOR_EPOCH')
      return {
        decision: 'DENY',
        allowed: false,
        code,
        effectiveLabel
      }
    }

    const clearance = (p.enforceHlcAntiReplay || p.enforceHeartbeatDriftWindow)
      ? (effectiveClearances[e.principal] || 'PUBLIC')
      : cachedLocalClearance
    const checkLabel = p.enforceLabelJoin ? e.label : effectiveLabel

    if (!labelLeq(checkLabel, clearance)) {
      return {
        decision: 'DENY',
        allowed: false,
        code: 'SKEW_CLEARANCE_DENIED',
        effectiveLabel
      }
    }
  }

  return {
    decision: 'ALLOW',
    allowed: true,
    code: 'ALLOW_SKEW_SAFE_DIGEST',
    effectiveLabel
  }
}
