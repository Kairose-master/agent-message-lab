/**
 * AC-11 / H-32 Median-Timestamp Quorum Aggregation & Byzantine Signer
 * Skew-Dispersion Resistance.
 *
 * Extends AC-10 (H-28) from a single trusted clock to a quorum of n signer
 * timestamps tolerating up to f Byzantine signers (n >= 3*f + 1). The lease
 * envelope is anchored at the trimmed median s[(n-1)/2] of the ascending-sorted
 * quorum timestamps, and the trimmed core must satisfy the dispersion cap
 * s[n-1-f] - s[f] <= 2 * maxSkew. Epoch-vector watermark and monotonic
 * sequence freshness are carried over from H-28.
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/ByzantineQuorumClock.lean,
 * T11.1-T11.3) and Rust ac-kernel::byzantine_quorum_clock.
 */

import { joinLabels, labelLeq, effectiveEpochView } from './federated-epoch.mjs'

export function sortedTimestamps(signers = []) {
  return (Array.isArray(signers) ? signers : [])
    .map(s => Number(s?.timestamp ?? 0))
    .sort((a, b) => a - b)
}

/** Trimmed median: lower median s[(n-1)/2] of the ascending-sorted quorum. */
export function trimmedMedian(signers = []) {
  const s = sortedTimestamps(signers)
  if (s.length === 0) return 0
  return s[Math.floor((s.length - 1) / 2)]
}

/** Trimmed-core dispersion s[n-1-f] - s[f] (null when the core is undefined). */
export function trimmedDispersion(signers = [], f = 0) {
  const s = sortedTimestamps(signers)
  const n = s.length
  const ff = Number(f ?? 0)
  if (n === 0 || n - 1 - ff < ff) return null
  return s[n - 1 - ff] - s[ff]
}

export function quorumBoundOk(n, f) {
  return Number(n) >= 3 * Number(f) + 1
}

export function distinctSigners(signers = []) {
  const ids = (Array.isArray(signers) ? signers : []).map(s => String(s?.signerId ?? ''))
  return new Set(ids).size === ids.length
}

export function skewLeaseFresh(issuedAt, ttl, nowTick, deltaMax) {
  const i = Number(issuedAt ?? 0)
  const t = Number(ttl ?? 0)
  const n = Number(nowTick ?? 0)
  const d = Number(deltaMax ?? 0)
  return i <= n + d && n <= i + t + d
}

/** Naive anchors used only to characterise baseline vulnerabilities (T11.1f/g). */
export function naiveMaxAnchor(signers = []) {
  return sortedTimestamps(signers).reduce((a, b) => Math.max(a, b), 0)
}
export function naiveMinAnchor(signers = []) {
  const s = sortedTimestamps(signers)
  return s.length ? s[0] : 0
}
export function naiveSingleAnchor(signers = []) {
  return Array.isArray(signers) && signers.length ? Number(signers[0]?.timestamp ?? 0) : 0
}
export function naiveMeanAnchor(signers = []) {
  const s = sortedTimestamps(signers)
  return s.length ? Math.floor(s.reduce((a, b) => a + b, 0) / s.length) : 0
}

export function byzantineQuorumClockPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceAttestationSig: policyConfig.ownerApproval !== false,
    enforceMedianAnchoredLease: policyConfig.senderMetadata !== false,
    enforceDispersionHeartbeat: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

/**
 * Determine whether a Byzantine-quorum-clock request exhibits quorum underflow,
 * duplicate signers, excessive skew, trimmed-core dispersion beyond 2*maxSkew,
 * a median-anchored expired/future watermark or heartbeat lease, stale
 * sequences, invalid attestations, or stale provenance.
 */
export function hasByzantineSkewViolationRisk(req) {
  if (!req?.watermarkSigValid || !req?.quorumValid) return true
  const signers = Array.isArray(req?.signerTimestamps) ? req.signerTimestamps : []
  const f = Number(req?.byzantineF ?? 0)
  const nowTick = Number(req?.nowTick ?? 0)
  const deltaMax = Number(req?.deltaMax ?? 0)
  const maxSkew = Number(req?.maxSkew ?? 0)
  if (!quorumBoundOk(signers.length, f)) return true
  if (!distinctSigners(signers)) return true
  if (deltaMax > maxSkew) return true
  const disp = trimmedDispersion(signers, f)
  if (disp === null || disp > 2 * maxSkew) return true
  const med = trimmedMedian(signers)
  if (!skewLeaseFresh(med, req?.wmLeaseTtl, nowTick, deltaMax)) return true
  if (!skewLeaseFresh(med, req?.hbTtl, nowTick, deltaMax)) return true
  if (Number(req?.wmSeq ?? 0) < Number(req?.minWatermarkSeq ?? 0)) return true
  if (Number(req?.hbSeq ?? 0) < Number(req?.minHeartbeatSeq ?? 0)) return true
  const entries = Array.isArray(req?.entries) ? req.entries : []
  const eff = effectiveEpochView(req?.localEpochs, req?.watermarkEpochs, req?.quorumFloor)
  for (const e of entries) {
    if (Number(e.sourceEpoch ?? 0) < Number(eff[e.principal] ?? 0)) return true
  }
  return false
}

/**
 * Evaluate a federated relay digest whose lease envelope is anchored at the
 * trimmed-median quorum timestamp. Matches Lean 4 AC.ByzantineQuorumClock
 * (T11.1-T11.3) and Rust ac_kernel::byzantine_quorum_clock.
 */
export function allowByzantineQuorumClock(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceAttestationSig: policy.enforceAttestationSig !== false,
    enforceMedianAnchoredLease: policy.enforceMedianAnchoredLease !== false,
    enforceDispersionHeartbeat: policy.enforceDispersionHeartbeat !== false,
    enforceSeqEpochFreshness: policy.enforceSeqEpochFreshness !== false
  }

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const localEpochs = req?.localEpochs || {}
  const watermarkEpochs = req?.watermarkEpochs || {}
  const quorumFloor = req?.quorumFloor || {}
  const watermarkSigValid = Boolean(req?.watermarkSigValid)
  const quorumValid = Boolean(req?.quorumValid)
  const signers = Array.isArray(req?.signerTimestamps) ? req.signerTimestamps : []
  const f = Number(req?.byzantineF ?? 0)
  const nowTick = Number(req?.nowTick ?? 0)
  const deltaMax = Number(req?.deltaMax ?? 0)
  const maxSkew = Number(req?.maxSkew ?? 0)
  const wmLeaseTtl = Number(req?.wmLeaseTtl ?? 0)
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

  const deny = (code) => ({ decision: 'DENY', allowed: false, code, effectiveLabel })

  if (entries.length === 0) return deny('EMPTY_PROVENANCE_DIGEST')
  if (relayHopCount > maxRelayHops) return deny('RELAY_HOP_LIMIT_EXCEEDED')

  if (p.enforceAttestationSig) {
    if (!watermarkSigValid) return deny('INVALID_WATERMARK_SIGNATURE')
    if (!quorumValid) return deny('INVALID_QUORUM_ATTESTATION')
  }

  const median = trimmedMedian(signers)

  if (p.enforceMedianAnchoredLease) {
    if (!quorumBoundOk(signers.length, f)) return deny('QUORUM_UNDERFLOW')
    if (!distinctSigners(signers)) return deny('DUPLICATE_SIGNER_ID')
    if (deltaMax > maxSkew) return deny('EXCESSIVE_CLOCK_SKEW_BOUND')
    if (median > nowTick + deltaMax) return deny('FUTURE_MEDIAN_ANCHOR_BEYOND_SKEW')
    if (nowTick > median + wmLeaseTtl + deltaMax) return deny('EXPIRED_MEDIAN_LEASE_BEYOND_SKEW')
  }

  if (p.enforceDispersionHeartbeat) {
    const disp = trimmedDispersion(signers, f)
    if (disp === null || disp > 2 * maxSkew) return deny('TRIMMED_CORE_DISPERSION_EXCEEDED')
    if (median > nowTick + deltaMax) return deny('FUTURE_MEDIAN_HEARTBEAT_BEYOND_SKEW')
    if (nowTick > median + hbTtl + deltaMax) return deny('EXPIRED_MEDIAN_HEARTBEAT_BEYOND_SKEW')
  }

  const checkedEntries = p.enforceLabelJoin ? entries : entries.slice(0, 1)
  for (const e of checkedEntries) {
    const localEp = Number(localEpochs[e.principal] ?? 0)
    const wmEp = p.enforceSeqEpochFreshness ? Number(watermarkEpochs[e.principal] ?? 0) : 0
    const qEp = p.enforceDispersionHeartbeat ? Number(quorumFloor[e.principal] ?? 0) : 0
    const effEp = Math.max(localEp, wmEp, qEp)

    if (Number(e.sourceEpoch ?? 0) < effEp) {
      const code = Number(e.sourceEpoch ?? 0) < localEp
        ? 'STALE_LOCAL_EPOCH'
        : (p.enforceSeqEpochFreshness && Number(e.sourceEpoch ?? 0) < wmEp ? 'STALE_WATERMARK_EPOCH' : 'STALE_QUORUM_FLOOR_EPOCH')
      return deny(code)
    }

    const clearance = (p.enforceSeqEpochFreshness || p.enforceDispersionHeartbeat)
      ? (effectiveClearances[e.principal] || 'PUBLIC')
      : cachedLocalClearance
    const checkLabel = p.enforceLabelJoin ? e.label : effectiveLabel

    if (!labelLeq(checkLabel, clearance)) return deny('QUORUM_CLEARANCE_DENIED')
  }

  if (p.enforceSeqEpochFreshness) {
    if (wmSeq < minWatermarkSeq) return deny('STALE_WATERMARK_SEQ_REPLAY')
    if (hbSeq < minHeartbeatSeq) return deny('STALE_HEARTBEAT_SEQ_REPLAY')
  }

  return { decision: 'ALLOW', allowed: true, code: 'ALLOW_QUORUM_MEDIAN_DIGEST', effectiveLabel }
}
