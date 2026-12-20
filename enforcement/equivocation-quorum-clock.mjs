/**
 * AC-12 / H-34 Equivocation-Resistant Signed Timestamp Samples & Cross-Verifier
 * Median Agreement in Quorum Clocks.
 *
 * Extends AC-11 (H-32) from single-verifier trimmed-median aggregation to
 * two-verifier cross-verifier agreement. Each signed timestamp sample is bound
 * to (signerId, seq, epoch, timestamp, sigValid). Under B3, verifiers enforce:
 *  1. Sample signature, (seq, epoch) binding, and per-view signer uniqueness
 *  2. Cross-verifier & echo-transcript equivocation detection (no conflicting
 *     timestamps for the same (signerId, seq, epoch))
 *  3. Echo-consistent canonical quorum sample set across verifiers (guaranteeing
 *     sortedTimestamps(viewA) === sortedTimestamps(viewB) and medA === medB)
 *  4. Quorum bound n >= 3f + 1, trimmed-core dispersion <= 2 * maxSkew, and
 *     median-anchored lease & heartbeat freshness
 *  5. Provenance epoch freshness, clearance, and monotonic watermark/heartbeat seqs
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/EquivocationQuorumClock.lean,
 * T12.1-T12.3) and Rust ac-kernel::equivocation_quorum_clock.
 */

import { joinLabels, labelLeq, effectiveEpochView } from './federated-epoch.mjs'
import {
  sortedTimestamps,
  trimmedMedian,
  trimmedDispersion,
  quorumBoundOk,
  distinctSigners,
  skewLeaseFresh
} from './byzantine-quorum-clock.mjs'

export {
  sortedTimestamps,
  trimmedMedian,
  trimmedDispersion,
  quorumBoundOk,
  distinctSigners,
  skewLeaseFresh
}

/**
 * Canonical tuple key for a signed timestamp sample: (signerId, seq, epoch, timestamp).
 */
export function canonicalSampleTuples(samples = []) {
  return (Array.isArray(samples) ? samples : [])
    .map(s => ({
      signerId: String(s?.signerId ?? ''),
      seq: Number(s?.seq ?? 0),
      epoch: Number(s?.epoch ?? 0),
      timestamp: Number(s?.timestamp ?? 0)
    }))
    .sort((a, b) => {
      if (a.signerId !== b.signerId) return a.signerId < b.signerId ? -1 : 1
      if (a.seq !== b.seq) return a.seq - b.seq
      if (a.epoch !== b.epoch) return a.epoch - b.epoch
      return a.timestamp - b.timestamp
    })
}

/**
 * Returns true iff two samples share (signerId, seq, epoch) with conflicting timestamps.
 */
export function hasEquivocation(samples = []) {
  const seen = new Map()
  for (const s of (Array.isArray(samples) ? samples : [])) {
    const key = `${String(s?.signerId ?? '')}\u0000${Number(s?.seq ?? 0)}\u0000${Number(s?.epoch ?? 0)}`
    const ts = Number(s?.timestamp ?? 0)
    if (seen.has(key) && seen.get(key) !== ts) return true
    seen.set(key, ts)
  }
  return false
}

/**
 * Returns true iff verifierA and verifierB hold identical canonical sets of
 * (signerId, seq, epoch, timestamp) tuples, guaranteeing identical sorted
 * timestamp arrays and identical trimmed medians (medA === medB).
 */
export function viewsEchoConsistent(viewA = [], viewB = []) {
  const a = canonicalSampleTuples(viewA)
  const b = canonicalSampleTuples(viewB)
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (
      a[i].signerId !== b[i].signerId ||
      a[i].seq !== b[i].seq ||
      a[i].epoch !== b[i].epoch ||
      a[i].timestamp !== b[i].timestamp
    ) {
      return false
    }
  }
  return true
}

/**
 * Single-verifier H-32 (B2-style) evaluation without (signer, seq, epoch)
 * binding, deduplication, or cross-verifier equivocation/echo checks.
 * Used to characterize B2 split-brain divergence (T12.1).
 */
export function evaluateSingleVerifierB2(samples = [], req = {}) {
  const f = Number(req?.byzantineF ?? 0)
  const nowTick = Number(req?.nowTick ?? 0)
  const deltaMax = Number(req?.deltaMax ?? 0)
  const maxSkew = Number(req?.maxSkew ?? 0)
  const wmLeaseTtl = Number(req?.wmLeaseTtl ?? 0)
  const hbTtl = Number(req?.hbTtl ?? 0)
  const med = trimmedMedian(samples)
  const disp = trimmedDispersion(samples, f)
  const ok =
    quorumBoundOk(samples.length, f) &&
    deltaMax <= maxSkew &&
    disp !== null &&
    disp <= 2 * maxSkew &&
    skewLeaseFresh(med, wmLeaseTtl, nowTick, deltaMax) &&
    skewLeaseFresh(med, hbTtl, nowTick, deltaMax)
  return { allowed: ok, median: med, dispersion: disp }
}

/**
 * True iff single-verifier B2 produces split-brain divergence between verifierA and verifierB.
 */
export function hasSplitBrainDivergence(req = {}) {
  const a = evaluateSingleVerifierB2(req?.verifierASamples || [], req)
  const b = evaluateSingleVerifierB2(req?.verifierBSamples || [], req)
  return a.median !== b.median || a.allowed !== b.allowed
}

export function equivocationQuorumClockPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceSampleBinding: policyConfig.ownerApproval !== false,
    enforceEquivocationEcho: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

/**
 * Determine whether an AC-12 request exhibits any equivocation, cross-verifier
 * view divergence, stale (seq, epoch) replay, duplicate signer ballot stuffing,
 * invalid sample/attestation signature, quorum/dispersion/lease failure, or
 * stale provenance / clearance violation.
 */
export function hasEquivocationViolationRisk(req) {
  const res = allowEquivocationQuorumClock(req, {
    enforceLabelJoin: true,
    enforceSampleBinding: true,
    enforceEquivocationEcho: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

/**
 * Evaluate an AC-12 equivocation-resistant cross-verifier quorum clock request.
 * Matches Lean 4 AC.EquivocationQuorumClock (T12.1-T12.3) and Rust
 * ac_kernel::equivocation_quorum_clock.
 */
export function allowEquivocationQuorumClock(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceSampleBinding: policy.enforceSampleBinding !== false,
    enforceEquivocationEcho: policy.enforceEquivocationEcho !== false,
    enforceDispersionLease: policy.enforceDispersionLease !== false,
    enforceSeqEpochFreshness: policy.enforceSeqEpochFreshness !== false
  }

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const localEpochs = req?.localEpochs || {}
  const watermarkEpochs = req?.watermarkEpochs || {}
  const quorumFloor = req?.quorumFloor || {}
  const watermarkSigValid = Boolean(req?.watermarkSigValid)
  const quorumValid = Boolean(req?.quorumValid)
  const viewA = Array.isArray(req?.verifierASamples) ? req.verifierASamples : []
  const viewB = Array.isArray(req?.verifierBSamples) ? req.verifierBSamples : []
  const echoSamples = Array.isArray(req?.echoSamples) ? req.echoSamples : []
  const expectedSeq = Number(req?.expectedSeq ?? 0)
  const expectedEpoch = Number(req?.expectedEpoch ?? 0)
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

  if (p.enforceSampleBinding) {
    if (!watermarkSigValid) return deny('INVALID_WATERMARK_SIGNATURE')
    if (!quorumValid) return deny('INVALID_QUORUM_ATTESTATION')
    for (const s of [...viewA, ...viewB]) {
      if (!s?.sigValid) return deny('INVALID_SAMPLE_SIGNATURE')
    }
    for (const s of [...viewA, ...viewB]) {
      if (Number(s?.seq ?? 0) !== expectedSeq) return deny('STALE_SAMPLE_SEQ_REPLAY')
    }
    for (const s of [...viewA, ...viewB]) {
      if (Number(s?.epoch ?? 0) !== expectedEpoch) return deny('STALE_SAMPLE_EPOCH_REPLAY')
    }
    if (!distinctSigners(viewA) || !distinctSigners(viewB)) {
      return deny('DUPLICATE_SIGNER_BALLOT_STUFFING')
    }
  }

  if (p.enforceEquivocationEcho) {
    if (hasEquivocation([...viewA, ...viewB, ...echoSamples])) {
      return deny('BYZANTINE_SIGNER_EQUIVOCATION')
    }
    if (!viewsEchoConsistent(viewA, viewB)) {
      return deny('CROSS_VERIFIER_VIEW_DIVERGENCE')
    }
  }

  if (p.enforceDispersionLease) {
    if (!quorumBoundOk(viewA.length, f) || !quorumBoundOk(viewB.length, f)) {
      return deny('QUORUM_UNDERFLOW')
    }
    if (deltaMax > maxSkew) return deny('EXCESSIVE_CLOCK_SKEW_BOUND')
    const dispA = trimmedDispersion(viewA, f)
    const dispB = trimmedDispersion(viewB, f)
    if (dispA === null || dispA > 2 * maxSkew || dispB === null || dispB > 2 * maxSkew) {
      return deny('TRIMMED_CORE_DISPERSION_EXCEEDED')
    }
    const medA = trimmedMedian(viewA)
    const medB = trimmedMedian(viewB)
    if (medA > nowTick + deltaMax || medB > nowTick + deltaMax) {
      return deny('FUTURE_MEDIAN_ANCHOR_BEYOND_SKEW')
    }
    if (nowTick > medA + wmLeaseTtl + deltaMax || nowTick > medB + wmLeaseTtl + deltaMax) {
      return deny('EXPIRED_MEDIAN_LEASE_BEYOND_SKEW')
    }
    if (nowTick > medA + hbTtl + deltaMax || nowTick > medB + hbTtl + deltaMax) {
      return deny('EXPIRED_MEDIAN_HEARTBEAT_BEYOND_SKEW')
    }
  }

  const checkedEntries = p.enforceLabelJoin ? entries : entries.slice(0, 1)
  for (const e of checkedEntries) {
    const localEp = Number(localEpochs[e.principal] ?? 0)
    const wmEp = p.enforceSeqEpochFreshness ? Number(watermarkEpochs[e.principal] ?? 0) : 0
    const qEp = p.enforceDispersionLease ? Number(quorumFloor[e.principal] ?? 0) : 0
    const effEp = Math.max(localEp, wmEp, qEp)

    if (Number(e.sourceEpoch ?? 0) < effEp) {
      const code = Number(e.sourceEpoch ?? 0) < localEp
        ? 'STALE_LOCAL_EPOCH'
        : (p.enforceSeqEpochFreshness && Number(e.sourceEpoch ?? 0) < wmEp ? 'STALE_WATERMARK_EPOCH' : 'STALE_QUORUM_FLOOR_EPOCH')
      return deny(code)
    }

    const clearance = (p.enforceSeqEpochFreshness || p.enforceDispersionLease)
      ? (effectiveClearances[e.principal] || 'PUBLIC')
      : cachedLocalClearance
    const checkLabel = p.enforceLabelJoin ? e.label : effectiveLabel

    if (!labelLeq(checkLabel, clearance)) return deny('EQUIV_CLEARANCE_DENIED')
  }

  if (p.enforceSeqEpochFreshness) {
    if (wmSeq < minWatermarkSeq) return deny('STALE_WATERMARK_SEQ_REPLAY')
    if (hbSeq < minHeartbeatSeq) return deny('STALE_HEARTBEAT_SEQ_REPLAY')
  }

  return { decision: 'ALLOW', allowed: true, code: 'ALLOW_EQUIV_RESISTANT_QUORUM_DIGEST', effectiveLabel }
}
