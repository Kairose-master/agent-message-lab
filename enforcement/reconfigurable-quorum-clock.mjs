/**
 * AC-13 / H-39 Dynamic Signer-Set Reconfiguration & Epoch-Transition
 * Key-Rotation Soundness in Equivocation-Resistant Quorum Clocks.
 *
 * Extends AC-12 (H-34) from a fixed quorum membership to dynamic signer-set
 * reconfiguration across the epoch transition e -> e+1:
 *  1. Joint handoff certificate anchored at the trusted epoch-e roster, advancing
 *     exactly e -> e+1 (monotonic epoch anchoring; rollback/skip rejected)
 *  2. Old-quorum authorization: distinct, non-revoked anchor members, strict
 *     majority of the anchor roster and >= 2*fOld + 1
 *  3. New-quorum endorsement: distinct active new-roster members, strict majority
 *     of the new roster and >= 2*fNew + 1
 *  4. Equivocation-triggered revocations backed by evidence; revoked signers
 *     excluded from the active e+1 roster
 *  5. Joint observation: both verifiers' handoff certificates must be consistent
 *     (same canonical e+1 roster, revocations, fNew, epochs)
 *  6. Post-rotation samples only from active (non-revoked) e+1 roster members and
 *     bound to epoch e+1, then delegated to the AC-12 equivocation-resistant monitor
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/ReconfigurableQuorumClock.lean,
 * T13.1-T13.3) and Rust ac-kernel::reconfigurable_quorum_clock.
 */

import {
  allowEquivocationQuorumClock,
  equivocationQuorumClockPolicyFromPreset,
  hasEquivocation
} from './equivocation-quorum-clock.mjs'

export { hasEquivocation }

const strList = (xs) => (Array.isArray(xs) ? xs : []).map(x => String(x ?? ''))

export function canonicalRoster(r = []) {
  return strList(r).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
}

export function rosterEq(a = [], b = []) {
  const x = canonicalRoster(a)
  const y = canonicalRoster(b)
  return x.length === y.length && x.every((v, i) => v === y[i])
}

export function nodupRoster(r = []) {
  const xs = strList(r)
  return new Set(xs).size === xs.length
}

export function subsetOf(xs = [], ys = []) {
  const set = new Set(strList(ys))
  return strList(xs).every(x => set.has(x))
}

export function disjointFrom(xs = [], ys = []) {
  const set = new Set(strList(ys))
  return strList(xs).every(x => !set.has(x))
}

export function strictMajority(k, n) {
  return 2 * k > n
}

export function oldQuorumAuthorized(anchor = [], revoked = [], sigs = [], fOld = 0) {
  const s = strList(sigs)
  return nodupRoster(s) &&
    subsetOf(s, anchor) &&
    disjointFrom(s, revoked) &&
    strictMajority(s.length, strList(anchor).length) &&
    s.length >= 2 * fOld + 1
}

export function newQuorumEndorsed(newRoster = [], revoked = [], sigs = [], fNew = 0) {
  const s = strList(sigs)
  return nodupRoster(s) &&
    subsetOf(s, newRoster) &&
    disjointFrom(s, revoked) &&
    strictMajority(s.length, strList(newRoster).length) &&
    s.length >= 2 * fNew + 1
}

function equivocationPair(s1, s2) {
  return String(s1?.signerId ?? '') === String(s2?.signerId ?? '') &&
    Number(s1?.seq ?? 0) === Number(s2?.seq ?? 0) &&
    Number(s1?.epoch ?? 0) === Number(s2?.epoch ?? 0) &&
    Number(s1?.timestamp ?? 0) !== Number(s2?.timestamp ?? 0)
}

export function evidenceJustified(evidence = [], revoked = []) {
  const ev = Array.isArray(evidence) ? evidence : []
  return strList(revoked).every(r => ev.some(e =>
    String(e?.signer ?? '') === r &&
    String(e?.a?.signerId ?? '') === r &&
    String(e?.b?.signerId ?? '') === r &&
    Boolean(e?.a?.sigValid) &&
    Boolean(e?.b?.sigValid) &&
    equivocationPair(e?.a, e?.b)))
}

export function normalizeCert(c = {}) {
  const o = c || {}
  return {
    fromEpoch: Number(o.fromEpoch ?? 0),
    toEpoch: Number(o.toEpoch ?? 0),
    anchorRoster: strList(o.anchorRoster),
    fOld: Number(o.fOld ?? 0),
    newRoster: strList(o.newRoster),
    fNew: Number(o.fNew ?? 0),
    revoked: strList(o.revoked),
    oldQuorumSigs: strList(o.oldQuorumSigs),
    newQuorumSigs: strList(o.newQuorumSigs),
    oldSigsValid: Boolean(o.oldSigsValid),
    newSigsValid: Boolean(o.newSigsValid)
  }
}

export function certWellFormed(anchorEpoch, anchor, fOld, cert) {
  const c = normalizeCert(cert)
  return c.fromEpoch === anchorEpoch &&
    c.toEpoch === anchorEpoch + 1 &&
    rosterEq(c.anchorRoster, anchor) &&
    c.fOld === fOld &&
    nodupRoster(anchor) &&
    strList(anchor).length >= 3 * fOld + 1 &&
    nodupRoster(c.newRoster) &&
    c.newRoster.length >= 3 * c.fNew + 1 &&
    nodupRoster(c.revoked) &&
    subsetOf(c.revoked, anchor)
}

/** Returns null if the handoff is valid, otherwise the specific failure code. */
export function handoffFailure(anchorEpoch, anchor, fOld, evidence, cert) {
  const c = normalizeCert(cert)
  const a = strList(anchor)
  if (c.fromEpoch !== anchorEpoch || !rosterEq(c.anchorRoster, a) || c.fOld !== fOld) {
    return 'EPOCH_ANCHOR_MISMATCH'
  }
  if (c.toEpoch !== anchorEpoch + 1) return 'NON_MONOTONIC_EPOCH_TRANSITION'
  if (!nodupRoster(a) ||
      a.length < 3 * fOld + 1 ||
      !nodupRoster(c.newRoster) ||
      c.newRoster.length < 3 * c.fNew + 1 ||
      !nodupRoster(c.revoked) ||
      !subsetOf(c.revoked, a)) {
    return 'MALFORMED_HANDOFF_ROSTER'
  }
  if (!c.oldSigsValid || !c.newSigsValid) return 'INVALID_HANDOFF_SIGNATURE'
  if (!oldQuorumAuthorized(a, c.revoked, c.oldQuorumSigs, fOld)) return 'OLD_QUORUM_AUTHORIZATION_MISSING'
  if (!newQuorumEndorsed(c.newRoster, c.revoked, c.newQuorumSigs, c.fNew)) return 'NEW_QUORUM_ENDORSEMENT_MISSING'
  if (!disjointFrom(c.revoked, c.newRoster)) return 'REVOKED_SIGNER_IN_NEW_ROSTER'
  if (!evidenceJustified(evidence, c.revoked)) return 'UNJUSTIFIED_REVOCATION'
  return null
}

export function handoffValid(anchorEpoch, anchor, fOld, evidence, cert) {
  return handoffFailure(anchorEpoch, anchor, fOld, evidence, cert) === null
}

export function certsConsistent(c1, c2) {
  const a = normalizeCert(c1)
  const b = normalizeCert(c2)
  return a.fromEpoch === b.fromEpoch &&
    a.toEpoch === b.toEpoch &&
    rosterEq(a.anchorRoster, b.anchorRoster) &&
    a.fOld === b.fOld &&
    rosterEq(a.newRoster, b.newRoster) &&
    a.fNew === b.fNew &&
    rosterEq(a.revoked, b.revoked)
}

export function activeMember(activeRoster, revoked, s) {
  const id = String(s ?? '')
  return strList(activeRoster).includes(id) && !strList(revoked).includes(id)
}

export function allActiveMembers(samples, activeRoster, revoked) {
  return (Array.isArray(samples) ? samples : []).every(s => activeMember(activeRoster, revoked, s?.signerId))
}

export function allBoundToEpoch(samples, ep) {
  return (Array.isArray(samples) ? samples : []).every(s => Number(s?.epoch ?? 0) === ep)
}

/**
 * Naive reconfiguration baseline (T13.1): trusts a presented certificate if its
 * new-quorum signature flag is set and at least one new-quorum signer is listed;
 * ignores old-quorum authorization, revocation exclusion, epoch anchoring and
 * post-rotation roster membership.
 */
export function naiveHandoffAccepted(cert) {
  const c = normalizeCert(cert)
  return c.newSigsValid && c.newQuorumSigs.length >= 1
}

export function reconfigurableQuorumClockPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceHandoffAuthorization: policyConfig.ownerApproval !== false,
    enforceJointConsistency: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

/** True iff the full AC-13 monitor rejects the reconfiguration request. */
export function hasReconfigurationViolationRisk(req) {
  const res = allowReconfigurableQuorumClock(req, {
    enforceLabelJoin: true,
    enforceHandoffAuthorization: true,
    enforceJointConsistency: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

/**
 * Evaluate an AC-13 reconfigurable quorum clock request.
 * Matches Lean 4 AC.ReconfigurableQuorumClock (T13.1-T13.3) and Rust
 * ac_kernel::reconfigurable_quorum_clock.
 */
export function allowReconfigurableQuorumClock(req, policy = {}) {
  const p = {
    enforceLabelJoin: policy.enforceLabelJoin !== false,
    enforceHandoffAuthorization: policy.enforceHandoffAuthorization !== false,
    enforceJointConsistency: policy.enforceJointConsistency !== false,
    enforceDispersionLease: policy.enforceDispersionLease !== false,
    enforceSeqEpochFreshness: policy.enforceSeqEpochFreshness !== false
  }
  const innerPolicy = equivocationQuorumClockPolicyFromPreset({
    labelJoin: p.enforceLabelJoin,
    ownerApproval: p.enforceHandoffAuthorization,
    senderMetadata: p.enforceJointConsistency,
    cumulativeLedger: p.enforceDispersionLease,
    latestEpoch: p.enforceSeqEpochFreshness
  })

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const relayHopCount = Number(req?.relayHopCount ?? 1)
  const maxRelayHops = Number(req?.maxRelayHops ?? 6)
  const anchorEpoch = Number(req?.anchorEpoch ?? 0)
  const anchorRoster = strList(req?.anchorRoster)
  const fOld = Number(req?.fOld ?? 0)
  const certA = normalizeCert(req?.handoffCertA)
  const certB = normalizeCert(req?.handoffCertB)
  const evidence = Array.isArray(req?.revocationEvidence) ? req.revocationEvidence : []
  const viewA = Array.isArray(req?.verifierASamples) ? req.verifierASamples : []
  const viewB = Array.isArray(req?.verifierBSamples) ? req.verifierBSamples : []

  // Effective label identical to AC-12 (delegated evaluation computes the same label).
  const probe = allowEquivocationQuorumClock(req, innerPolicy)
  const effectiveLabel = probe.effectiveLabel
  const deny = (code) => ({ decision: 'DENY', allowed: false, code, effectiveLabel })

  if (entries.length === 0) return deny('EMPTY_PROVENANCE_DIGEST')
  if (relayHopCount > maxRelayHops) return deny('RELAY_HOP_LIMIT_EXCEEDED')

  if (p.enforceHandoffAuthorization) {
    const fa = handoffFailure(anchorEpoch, anchorRoster, fOld, evidence, certA)
    if (fa) return deny(fa)
    const fb = handoffFailure(anchorEpoch, anchorRoster, fOld, evidence, certB)
    if (fb) return deny(fb)
  }

  if (p.enforceJointConsistency && !certsConsistent(certA, certB)) {
    return deny('SPLIT_BRAIN_HANDOFF_CERTIFICATES')
  }

  if (p.enforceHandoffAuthorization) {
    if (!allActiveMembers(viewA, certA.newRoster, certA.revoked) ||
        !allActiveMembers(viewB, certA.newRoster, certA.revoked)) {
      return deny('STALE_OR_REVOKED_SIGNER_SAMPLE')
    }
    if (!allBoundToEpoch(viewA, certA.toEpoch) || !allBoundToEpoch(viewB, certA.toEpoch)) {
      return deny('STALE_POST_ROTATION_EPOCH_SAMPLE')
    }
  }

  const inner = allowEquivocationQuorumClock(
    { ...req, byzantineF: certA.fNew, expectedEpoch: certA.toEpoch },
    innerPolicy
  )
  if (inner.allowed) {
    return { decision: 'ALLOW', allowed: true, code: 'ALLOW_RECONFIGURED_QUORUM_DIGEST', effectiveLabel: inner.effectiveLabel }
  }
  return { decision: 'DENY', allowed: false, code: inner.code, effectiveLabel: inner.effectiveLabel }
}
