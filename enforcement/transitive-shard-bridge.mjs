/**
 * AC-19 / H-55 Transitive Multi-Shard Bridge Paths & k-Shard Joint-Seal
 * Composition (T19.1-T19.3, AML-019).
 *
 * Extends AC-18 (H-52), which couples exactly two shards through one bridge
 * receipt and one joint seal, to a path of k >= 2 asynchronously compacted
 * shards S_0 -> S_1 -> ... -> S_{k-1} joined by k-1 adjacent bridge hops.
 * A single inductive path seal commits the whole path; no quadratic all-pairs
 * receipts or seals are exchanged.
 *
 * Minimal transitive composition rule (AC-19):
 *   - the path is well formed: k >= 2 shards, exactly k-1 hops, and the path
 *     seal declares sealedShardCount = k;
 *   - all shard identities on the path are pairwise distinct;
 *   - every shard's local AC-17 advance is accepted under its own floor;
 *   - every hop is label-consistent, verified, 2/3+ quorum certified,
 *     non-equivocating and not signed by a slashed signer;
 *   - every hop binds its adjacent shard identities and both compacted anchors
 *     (epoch and hash);
 *   - hops chain transitively: hop i starts at the shard where hop i-1 ended
 *     and relays exactly hop i-1's provenance digest;
 *   - the path seal commits to the inductive fold of all hop digests
 *     d_0 = hop_0.digest, d_i = 31*d_{i-1} + hop_i.digest, and to every shard floor;
 *   - the origin is live on S_0 and every hop relays the same origin epoch;
 *   - the path seal follows every shard seal and every hop issuance and is
 *     <= currentEpoch;
 *   - pathSealEpoch <= D_path = min over all k shards of the per-shard deadline
 *     (S_0: originEpoch + floor_0; S_i, i>=1: anchor_i + floor_i), computed by
 *     the inductive accumulator acc_0 = d_0, acc_i = min(acc_{i-1}, d_i);
 *   - a retired signer of any hop i issued at or before retirement and the path
 *     seal falls within retiredAt + floor of the hop's source shard.
 *
 * Evaluation order (first failing check wins), identical in Lean 4 and Rust:
 *   A3: 0 path views agree (shards, hops, seal)  -> TRANSITIVE_BRIDGE_PATH_DIVERGENCE
 *       1 well formed                              -> PATH_STRUCTURE_INVALID
 *       2 pairwise distinct shard ids              -> SHARD_ID_COLLISION
 *       3 hop chaining continuity                  -> TRANSITIVE_HOP_CHAIN_BROKEN
 *   4 each shard-local AC-17 (path order)          -> SHARD_LOCAL_ADVANCE_REJECTED
 *   A1: 5 every hop label consistent               -> HOP_LABEL_INCONSISTENT
 *   A2: 6 every hop verified                       -> BRIDGE_HOP_UNVERIFIED
 *       7 every hop quorum certified               -> BRIDGE_HOP_QUORUM_UNCERTIFIED
 *       8 every hop non-equivocating               -> BRIDGE_HOP_EQUIVOCATION
 *       9 no hop signed by a slashed signer        -> SLASHED_HOP_SIGNER
 *   A4: 10 every hop binds adjacent anchors        -> BRIDGE_HOP_ANCHOR_MISMATCH
 *       11 path seal commits fold & floors         -> PATH_SEAL_DIGEST_MISMATCH
 *   A5: 12 origin live & relayed unchanged         -> STALE_ORIGIN_EPOCH
 *       13 path seal ordering                      -> PATH_SEAL_EPOCH_OUT_OF_ORDER
 *       14 pathSealEpoch <= D_path                 -> PATH_JOINT_UNBONDING_DEADLINE_EXCEEDED
 *       15 retired hop signer safety               -> RETIRED_HOP_SIGNER_TRANSITIVE_FORGERY
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/TransitiveShardBridge.lean,
 * T19.1-T19.3) and Rust ac-kernel::transitive_shard_bridge.
 */

import {
  allowCheckpointAdvance,
  checkpointAdvancePolicyFromPreset
} from './checkpoint-advance.mjs'
import { allowEquivocationQuorumClock, equivocationQuorumClockPolicyFromPreset } from './equivocation-quorum-clock.mjs'
import { shardLocalRequest } from './multi-shard-compaction.mjs'

export const PATH_DIGEST_BASE = 31

export function transitiveBridgePolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceChainAuthorization: policyConfig.ownerApproval !== false,
    enforceJointConsistency: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

export function hasTransitiveBridgeViolationRisk(req) {
  const res = allowTransitiveShardBridge(req, {
    enforceLabelJoin: true,
    enforceChainAuthorization: true,
    enforceJointConsistency: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

const arr = (x) => (Array.isArray(x) ? x : [])
const num = (x) => Number(x ?? 0)

/** Per-shard unbonding deadline: origin shard uses the relayed origin epoch. */
export function shardDeadline(shards, hops, i) {
  const s = shards[i] ?? {}
  if (i === 0) return num(hops[0]?.originEpoch) + num(s.unbondingFloor)
  return num(s.view?.advanceCertA?.newCheckpointEpoch) + num(s.unbondingFloor)
}

/** Inductive path-seal accumulator: acc_0 = d_0, acc_i = min(acc_{i-1}, d_i). */
export function pathJointDeadline(shards, hops) {
  const k = shards.length
  if (k === 0) return 0
  let acc = shardDeadline(shards, hops, 0)
  for (let i = 1; i < k; i++) acc = Math.min(acc, shardDeadline(shards, hops, i))
  return acc
}

/** Endpoint-only deadline (the unsound shortcut T19.1 refutes). */
export function endpointOnlyDeadline(shards, hops) {
  const k = shards.length
  if (k === 0) return 0
  return Math.min(shardDeadline(shards, hops, 0), shardDeadline(shards, hops, k - 1))
}

/** Inductive digest fold over the k-1 hops. */
export function pathDigestFold(hops) {
  let acc = 0
  let first = true
  for (const h of hops) {
    acc = first ? num(h?.provenanceDigest) : PATH_DIGEST_BASE * acc + num(h?.provenanceDigest)
    first = false
  }
  return acc
}

function quorumCertified(h) {
  const qt = num(h.quorumThreshold)
  const rs = num(h.rosterSize)
  const qs = num(h.quorumSignatures)
  return qt > 0 && qt <= rs && 3 * qt > 2 * rs && qs >= qt
}

const HOP_NUM_FIELDS = [
  'sourceShardId', 'destShardId', 'originEpoch', 'issuedAtEpoch', 'sourceAnchorEpoch',
  'destAnchorEpoch', 'sourceAnchorHash', 'destAnchorHash', 'provenanceDigest', 'inboundDigest',
  'signerId', 'signerRetiredAtEpoch', 'quorumSignatures', 'quorumThreshold', 'rosterSize'
]
const HOP_BOOL_FIELDS = ['signerRetired', 'signerSlashed', 'receiptVerified', 'nonEquivocation', 'labelConsistent']

function hopsMatch(a, b) {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    const x = a[i] ?? {}
    const y = b[i] ?? {}
    for (const f of HOP_NUM_FIELDS) if (num(x[f]) !== num(y[f])) return false
    for (const f of HOP_BOOL_FIELDS) if (Boolean(x[f]) !== Boolean(y[f])) return false
  }
  return true
}

function shardsMatch(a, b) {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (num(a[i]?.shardId) !== num(b[i]?.shardId)) return false
    if (num(a[i]?.unbondingFloor) !== num(b[i]?.unbondingFloor)) return false
  }
  return true
}

function sealsMatch(a, b) {
  if (num(a.pathSealEpoch) !== num(b.pathSealEpoch)) return false
  if (num(a.sealedPathDigest) !== num(b.sealedPathDigest)) return false
  if (num(a.sealedShardCount) !== num(b.sealedShardCount)) return false
  const fa = arr(a.sealedFloors)
  const fb = arr(b.sealedFloors)
  if (fa.length !== fb.length) return false
  return fa.every((f, i) => num(f) === num(fb[i]))
}

/** Evaluate an AC-19 transitive bridge path request. */
export function allowTransitiveShardBridge(req, policy = {}) {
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
  const caPolicy = checkpointAdvancePolicyFromPreset({
    labelJoin: p.enforceLabelJoin,
    ownerApproval: p.enforceChainAuthorization,
    senderMetadata: p.enforceJointConsistency,
    cumulativeLedger: p.enforceDispersionLease,
    latestEpoch: p.enforceSeqEpochFreshness
  })

  const base = req?.base ?? {}
  const probe = allowEquivocationQuorumClock(base, innerPolicy)
  const effectiveLabel = probe.effectiveLabel
  const deny = (code) => ({ allowed: false, decision: 'DENY', code, effectiveLabel })

  const entries = Array.isArray(base?.entries) ? base.entries : []
  if (entries.length === 0) return deny('EMPTY_PROVENANCE_DIGEST')
  const relayHopCount = Number(base?.relayHopCount ?? 0)
  const maxRelayHops = Number(base?.maxRelayHops ?? 6)
  if (relayHopCount > maxRelayHops) return deny('RELAY_HOP_LIMIT_EXCEEDED')

  const shards = arr(req?.shards)
  const hops = arr(req?.hops)
  const seal = req?.pathSeal ?? {}
  const currentEpoch = Number(req?.currentEpoch ?? base?.currentEpoch ?? 0)
  const k = shards.length

  // A3: cross-view consistency, well-formedness, identity separation, hop chaining
  if (p.enforceJointConsistency) {
    const shardsB = req?.shardsB !== undefined && req?.shardsB !== null ? arr(req.shardsB) : shards
    const hopsB = req?.hopsB !== undefined && req?.hopsB !== null ? arr(req.hopsB) : hops
    const sealB = req?.pathSealB !== undefined && req?.pathSealB !== null ? req.pathSealB : seal
    if (!shardsMatch(shards, shardsB) || !hopsMatch(hops, hopsB) || !sealsMatch(seal, sealB)) {
      return deny('TRANSITIVE_BRIDGE_PATH_DIVERGENCE')
    }
    if (k < 2 || hops.length !== k - 1 || num(seal.sealedShardCount) !== k) {
      return deny('PATH_STRUCTURE_INVALID')
    }
    const ids = shards.map(s => num(s?.shardId))
    if (new Set(ids).size !== ids.length) return deny('SHARD_ID_COLLISION')
    for (let i = 1; i < hops.length; i++) {
      if (num(hops[i]?.sourceShardId) !== num(hops[i - 1]?.destShardId) ||
          num(hops[i]?.inboundDigest) !== num(hops[i - 1]?.provenanceDigest)) {
        return deny('TRANSITIVE_HOP_CHAIN_BROKEN')
      }
    }
  }

  // Shard-local AC-17 advances, each under its own unbonding floor (T19.1)
  let lastLocal = null
  for (const s of shards) {
    const res = allowCheckpointAdvance(shardLocalRequest(req, s), caPolicy)
    if (!res.allowed) return deny('SHARD_LOCAL_ADVANCE_REJECTED')
    lastLocal = res
  }

  // A1: hop label consistency (label join along the relayed provenance)
  if (p.enforceLabelJoin) {
    for (const h of hops) if (!h?.labelConsistent) return deny('HOP_LABEL_INCONSISTENT')
  }

  // A2: hop verification, quorum certification, non-equivocation, slashing (T19.1)
  if (p.enforceChainAuthorization) {
    for (const h of hops) if (!h?.receiptVerified) return deny('BRIDGE_HOP_UNVERIFIED')
    for (const h of hops) if (!quorumCertified(h ?? {})) return deny('BRIDGE_HOP_QUORUM_UNCERTIFIED')
    for (const h of hops) if (!h?.nonEquivocation) return deny('BRIDGE_HOP_EQUIVOCATION')
    for (const h of hops) if (h?.signerSlashed) return deny('SLASHED_HOP_SIGNER')
  }

  // A4: adjacent anchor binding & inductive path-seal commitment (T19.2)
  if (p.enforceDispersionLease) {
    for (let i = 0; i < hops.length; i++) {
      const h = hops[i] ?? {}
      const src = shards[i]
      const dst = shards[i + 1]
      if (!src || !dst) return deny('BRIDGE_HOP_ANCHOR_MISMATCH')
      const cs = src.view?.advanceCertA ?? {}
      const cd = dst.view?.advanceCertA ?? {}
      if (
        num(h.sourceShardId) !== num(src.shardId) ||
        num(h.destShardId) !== num(dst.shardId) ||
        num(h.sourceAnchorEpoch) !== num(cs.newCheckpointEpoch) ||
        num(h.destAnchorEpoch) !== num(cd.newCheckpointEpoch) ||
        num(h.sourceAnchorHash) !== num(cs.compactedAnchorHash) ||
        num(h.destAnchorHash) !== num(cd.compactedAnchorHash)
      ) {
        return deny('BRIDGE_HOP_ANCHOR_MISMATCH')
      }
    }
    const floors = arr(seal.sealedFloors)
    if (
      num(seal.sealedPathDigest) !== pathDigestFold(hops) ||
      floors.length !== k ||
      !floors.every((f, i) => num(f) === num(shards[i]?.unbondingFloor))
    ) {
      return deny('PATH_SEAL_DIGEST_MISMATCH')
    }
  }

  // A5: origin liveness, seal ordering, path joint deadline, retired hop signer (T19.1)
  if (p.enforceSeqEpochFreshness) {
    const origin = num(hops[0]?.originEpoch)
    if (origin < num(shards[0]?.view?.advanceCertA?.newCheckpointEpoch)) return deny('STALE_ORIGIN_EPOCH')
    for (let i = 1; i < hops.length; i++) {
      if (num(hops[i]?.originEpoch) !== origin) return deny('STALE_ORIGIN_EPOCH')
    }
    const ps = num(seal.pathSealEpoch)
    for (const s of shards) {
      if (ps < num(s?.view?.advanceCertA?.certifiedAtEpoch)) return deny('PATH_SEAL_EPOCH_OUT_OF_ORDER')
    }
    for (const h of hops) {
      if (ps < num(h?.issuedAtEpoch)) return deny('PATH_SEAL_EPOCH_OUT_OF_ORDER')
    }
    if (ps > currentEpoch) return deny('PATH_SEAL_EPOCH_OUT_OF_ORDER')
    if (ps > pathJointDeadline(shards, hops)) return deny('PATH_JOINT_UNBONDING_DEADLINE_EXCEEDED')
    for (let i = 0; i < hops.length; i++) {
      const h = hops[i] ?? {}
      if (h.signerRetired) {
        const retiredAt = num(h.signerRetiredAtEpoch)
        if (num(h.issuedAtEpoch) > retiredAt || ps > retiredAt + num(shards[i]?.unbondingFloor)) {
          return deny('RETIRED_HOP_SIGNER_TRANSITIVE_FORGERY')
        }
      }
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'ALLOW_TRANSITIVE_SHARD_BRIDGE_PATH',
    effectiveLabel: lastLocal ? lastLocal.effectiveLabel : effectiveLabel
  }
}
