/**
 * AC-14 / H-40 Multi-Epoch Chained Handoff Compression & Light-Client
 * Verification of Reconfigurable Quorum Clocks (T14.1-T14.3, AML-014).
 *
 * Extends AC-13 (H-39) from single-step e -> e+1 reconfiguration to compressed
 * multi-epoch chained handoff proofs e_0 -> e_1 -> ... -> e_k verified by a
 * light client / late-joining verifier anchored at a trusted epoch-e_0 roster
 * digest in O(k) link checks instead of O(k * n) raw signature replay:
 *  1. Anchor commitment: first link must bind to (anchorEpoch, anchorRosterDigest,
 *     anchorRosterSize, anchorF, anchorRevokedDigest)
 *  2. Strictly contiguous transitions: every link advances e_i -> e_i + 1
 *     (skips, gaps, and rollbacks rejected)
 *  3. Roster-digest chain continuity: link[i].fromRosterDigest == link[i-1].toRosterDigest,
 *     with matching roster sizes and fault bounds
 *  4. Aggregated old/new quorum endorsements on every link: valid aggregated
 *     signatures, strict majority, and >= 2*f + 1
 *  5. Accumulated revocation/slashing digest continuity & exclusion: every
 *     link's revocations are evidence-justified, folded into the accumulated
 *     revocation digest, and excluded from compressed links and the target roster
 *  6. Cross-verifier chain consistency: both verifiers' compressed chains agree
 *     on every link tuple
 *  7. Target-epoch roster authentication & AC-12 quorum-clock lease evaluation
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/ChainedHandoffLightClient.lean,
 * T14.1-T14.3) and Rust ac-kernel::chained_handoff_light_client.
 */

import {
  allowEquivocationQuorumClock,
  equivocationQuorumClockPolicyFromPreset
} from './equivocation-quorum-clock.mjs'
import {
  canonicalRoster,
  nodupRoster,
  disjointFrom,
  strictMajority,
  allActiveMembers,
  allBoundToEpoch
} from './reconfigurable-quorum-clock.mjs'

const strList = (xs) => (Array.isArray(xs) ? xs : []).map(x => String(x ?? ''))

export function dedupRoster(r = []) {
  const seen = new Set()
  const out = []
  for (const x of strList(r)) {
    if (!seen.has(x)) {
      seen.add(x)
      out.push(x)
    }
  }
  return out
}

export function mergeRevoked(acc = [], added = []) {
  return canonicalRoster(dedupRoster([...strList(acc), ...strList(added)]))
}

export function rosterDigest(roster = []) {
  return 'roster:' + canonicalRoster(roster).join(',')
}

export function revokedDigest(revoked = []) {
  return 'revoked:' + canonicalRoster(dedupRoster(revoked)).join(',')
}

export function normalizeLink(l = {}) {
  const o = l || {}
  return {
    fromEpoch: Number(o.fromEpoch ?? 0),
    toEpoch: Number(o.toEpoch ?? 0),
    fromRosterDigest: String(o.fromRosterDigest ?? ''),
    toRosterDigest: String(o.toRosterDigest ?? ''),
    fromRosterSize: Number(o.fromRosterSize ?? 0),
    toRosterSize: Number(o.toRosterSize ?? 0),
    fOld: Number(o.fOld ?? 0),
    fNew: Number(o.fNew ?? 0),
    oldEndorserCount: Number(o.oldEndorserCount ?? 0),
    newEndorserCount: Number(o.newEndorserCount ?? 0),
    oldAggSigValid: Boolean(o.oldAggSigValid),
    newAggSigValid: Boolean(o.newAggSigValid),
    linkRevoked: strList(o.linkRevoked),
    linkRevocationJustified: o.linkRevocationJustified !== false,
    fromRevokedDigest: String(o.fromRevokedDigest ?? ''),
    toRevokedDigest: String(o.toRevokedDigest ?? ''),
    revokedSignerIncluded: Boolean(o.revokedSignerIncluded),
    equivocatingLink: Boolean(o.equivocatingLink)
  }
}

export function linkQuorumValid(count, size, f) {
  return strictMajority(count, size) && count >= 2 * f + 1 && count <= size
}

/**
 * Verify a compressed multi-epoch chained handoff proof in O(k) link checks.
 * Returns { ok: true, accumulatedRevoked } or { ok: false, code }.
 */
export function verifyChainedHandoff({
  anchorEpoch,
  anchorRosterDigest,
  anchorRosterSize,
  anchorF,
  anchorRevoked,
  targetEpoch,
  targetRoster,
  targetF,
  chain
}) {
  const links = (Array.isArray(chain) ? chain : []).map(normalizeLink)
  const initRev = strList(anchorRevoked)
  const tRoster = strList(targetRoster)

  if (links.length === 0) return { ok: false, code: 'EMPTY_HANDOFF_CHAIN', accumulatedRevoked: [] }
  if (anchorRosterSize < 3 * anchorF + 1 || !nodupRoster(initRev)) {
    return { ok: false, code: 'MALFORMED_ANCHOR_STATE', accumulatedRevoked: [] }
  }

  let curEpoch = anchorEpoch
  let curDigest = String(anchorRosterDigest ?? '')
  let curSize = anchorRosterSize
  let curF = anchorF
  let accRevoked = canonicalRoster(dedupRoster(initRev))

  for (let i = 0; i < links.length; i++) {
    const l = links[i]
    if (i === 0) {
      if (l.fromEpoch !== curEpoch ||
          l.fromRosterDigest !== curDigest ||
          l.fromRosterSize !== curSize ||
          l.fOld !== curF) {
        return { ok: false, code: 'ANCHOR_ROSTER_MISMATCH', accumulatedRevoked: accRevoked }
      }
    } else {
      if (l.fromEpoch !== curEpoch) {
        return { ok: false, code: 'NON_CONTIGUOUS_EPOCH_CHAIN', accumulatedRevoked: accRevoked }
      }
      if (l.fromRosterDigest !== curDigest ||
          l.fromRosterSize !== curSize ||
          l.fOld !== curF) {
        return { ok: false, code: 'BROKEN_ROSTER_DIGEST_CHAIN', accumulatedRevoked: accRevoked }
      }
    }

    if (l.toEpoch !== curEpoch + 1) {
      return { ok: false, code: 'NON_CONTIGUOUS_EPOCH_CHAIN', accumulatedRevoked: accRevoked }
    }
    if (l.fromRosterSize < 3 * l.fOld + 1 ||
        l.toRosterSize < 3 * l.fNew + 1 ||
        !nodupRoster(l.linkRevoked)) {
      return { ok: false, code: 'MALFORMED_HANDOFF_LINK', accumulatedRevoked: accRevoked }
    }
    if (l.equivocatingLink) {
      return { ok: false, code: 'EQUIVOCATING_INTERMEDIATE_LINK', accumulatedRevoked: accRevoked }
    }
    if (!l.oldAggSigValid || !l.newAggSigValid) {
      return { ok: false, code: 'INVALID_AGGREGATED_LINK_SIGNATURE', accumulatedRevoked: accRevoked }
    }
    if (!linkQuorumValid(l.oldEndorserCount, l.fromRosterSize, l.fOld)) {
      return { ok: false, code: 'INSUFFICIENT_OLD_QUORUM_ENDORSEMENT', accumulatedRevoked: accRevoked }
    }
    if (!linkQuorumValid(l.newEndorserCount, l.toRosterSize, l.fNew)) {
      return { ok: false, code: 'INSUFFICIENT_NEW_QUORUM_ENDORSEMENT', accumulatedRevoked: accRevoked }
    }
    if (l.linkRevoked.length > 0 && !l.linkRevocationJustified) {
      return { ok: false, code: 'UNJUSTIFIED_LINK_REVOCATION', accumulatedRevoked: accRevoked }
    }

    const expectedFromRev = revokedDigest(accRevoked)
    const nextRevoked = mergeRevoked(accRevoked, l.linkRevoked)
    const expectedToRev = revokedDigest(nextRevoked)
    if (l.fromRevokedDigest !== expectedFromRev || l.toRevokedDigest !== expectedToRev) {
      return { ok: false, code: 'BROKEN_REVOCATION_DIGEST_CHAIN', accumulatedRevoked: accRevoked }
    }
    if (l.revokedSignerIncluded) {
      return { ok: false, code: 'REVOKED_SIGNER_IN_COMPRESSED_LINK', accumulatedRevoked: accRevoked }
    }

    curEpoch = l.toEpoch
    curDigest = l.toRosterDigest
    curSize = l.toRosterSize
    curF = l.fNew
    accRevoked = nextRevoked
  }

  if (curEpoch !== targetEpoch) {
    return { ok: false, code: 'TARGET_EPOCH_MISMATCH', accumulatedRevoked: accRevoked }
  }
  if (!nodupRoster(tRoster) ||
      tRoster.length !== curSize ||
      rosterDigest(tRoster) !== curDigest ||
      targetF !== curF) {
    return { ok: false, code: 'TARGET_ROSTER_DIGEST_MISMATCH', accumulatedRevoked: accRevoked }
  }
  if (!disjointFrom(accRevoked, tRoster)) {
    return { ok: false, code: 'REVOKED_SIGNER_IN_TARGET_ROSTER', accumulatedRevoked: accRevoked }
  }

  return { ok: true, code: null, accumulatedRevoked: accRevoked }
}

export function linkConsistent(a, b) {
  const x = normalizeLink(a)
  const y = normalizeLink(b)
  const rx = canonicalRoster(x.linkRevoked)
  const ry = canonicalRoster(y.linkRevoked)
  return x.fromEpoch === y.fromEpoch &&
    x.toEpoch === y.toEpoch &&
    x.fromRosterDigest === y.fromRosterDigest &&
    x.toRosterDigest === y.toRosterDigest &&
    x.fromRosterSize === y.fromRosterSize &&
    x.toRosterSize === y.toRosterSize &&
    x.fOld === y.fOld &&
    x.fNew === y.fNew &&
    x.fromRevokedDigest === y.fromRevokedDigest &&
    x.toRevokedDigest === y.toRevokedDigest &&
    rx.length === ry.length &&
    rx.every((v, i) => v === ry[i])
}

export function chainsConsistent(chainA = [], chainB = []) {
  const a = Array.isArray(chainA) ? chainA : []
  const b = Array.isArray(chainB) ? chainB : []
  return a.length === b.length && a.every((l, i) => linkConsistent(l, b[i]))
}

/**
 * Naive light-client baseline (T14.1): trusts a presented chain if it is
 * non-empty and its final link has newAggSigValid && newEndorserCount >= 1;
 * ignores anchor binding, intermediate links, epoch contiguity, old-quorum
 * endorsement, and accumulated revocations.
 */
export function naiveLightClientAccepted(chain = []) {
  const links = (Array.isArray(chain) ? chain : []).map(normalizeLink)
  if (links.length === 0) return false
  const last = links[links.length - 1]
  return last.newAggSigValid && last.newEndorserCount >= 1
}

export function chainedHandoffLightClientPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceChainAuthorization: policyConfig.ownerApproval !== false,
    enforceJointConsistency: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

export function hasLightClientChainViolationRisk(req) {
  const res = allowChainedHandoffLightClient(req, {
    enforceLabelJoin: true,
    enforceChainAuthorization: true,
    enforceJointConsistency: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

/**
 * Evaluate an AC-14 light-client chained handoff quorum-clock request.
 * Matches Lean 4 AC.ChainedHandoffLightClient (T14.1-T14.3) and Rust
 * ac_kernel::chained_handoff_light_client.
 */
export function allowChainedHandoffLightClient(req, policy = {}) {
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

  const entries = Array.isArray(req?.entries) ? req.entries : []
  const relayHopCount = Number(req?.relayHopCount ?? 1)
  const maxRelayHops = Number(req?.maxRelayHops ?? 6)
  const anchorEpoch = Number(req?.anchorEpoch ?? 0)
  const anchorRosterDigest = String(req?.anchorRosterDigest ?? '')
  const anchorRosterSize = Number(req?.anchorRosterSize ?? 0)
  const anchorF = Number(req?.anchorF ?? 0)
  const anchorRevoked = strList(req?.anchorRevoked)
  const targetEpoch = Number(req?.targetEpoch ?? 0)
  const targetRoster = strList(req?.targetRoster)
  const targetF = Number(req?.targetF ?? 0)
  const chainA = Array.isArray(req?.chainA) ? req.chainA : []
  const chainB = Array.isArray(req?.chainB) ? req.chainB : []
  const viewA = Array.isArray(req?.verifierASamples) ? req.verifierASamples : []
  const viewB = Array.isArray(req?.verifierBSamples) ? req.verifierBSamples : []

  const probe = allowEquivocationQuorumClock(req, innerPolicy)
  const effectiveLabel = probe.effectiveLabel
  const deny = (code) => ({ decision: 'DENY', allowed: false, code, effectiveLabel })

  if (entries.length === 0) return deny('EMPTY_PROVENANCE_DIGEST')
  if (relayHopCount > maxRelayHops) return deny('RELAY_HOP_LIMIT_EXCEEDED')

  let accRevoked = canonicalRoster(dedupRoster(anchorRevoked))

  if (p.enforceChainAuthorization) {
    const resA = verifyChainedHandoff({
      anchorEpoch,
      anchorRosterDigest,
      anchorRosterSize,
      anchorF,
      anchorRevoked,
      targetEpoch,
      targetRoster,
      targetF,
      chain: chainA
    })
    if (!resA.ok) return deny(resA.code)

    const resB = verifyChainedHandoff({
      anchorEpoch,
      anchorRosterDigest,
      anchorRosterSize,
      anchorF,
      anchorRevoked,
      targetEpoch,
      targetRoster,
      targetF,
      chain: chainB
    })
    if (!resB.ok) return deny(resB.code)
    accRevoked = resA.accumulatedRevoked
  }

  if (p.enforceJointConsistency && !chainsConsistent(chainA, chainB)) {
    return deny('CROSS_VERIFIER_CHAIN_DIVERGENCE')
  }

  if (p.enforceChainAuthorization) {
    if (!allActiveMembers(viewA, targetRoster, accRevoked) ||
        !allActiveMembers(viewB, targetRoster, accRevoked)) {
      return deny('STALE_OR_REVOKED_TARGET_SIGNER')
    }
    if (!allBoundToEpoch(viewA, targetEpoch) || !allBoundToEpoch(viewB, targetEpoch)) {
      return deny('STALE_TARGET_EPOCH_SAMPLE')
    }
  }

  const inner = allowEquivocationQuorumClock(
    { ...req, byzantineF: targetF, expectedEpoch: targetEpoch },
    innerPolicy
  )
  if (inner.allowed) {
    return {
      decision: 'ALLOW',
      allowed: true,
      code: 'ALLOW_LIGHT_CLIENT_CHAINED_DIGEST',
      effectiveLabel: inner.effectiveLabel
    }
  }
  return {
    decision: 'DENY',
    allowed: false,
    code: inner.code,
    effectiveLabel: inner.effectiveLabel
  }
}
