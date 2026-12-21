/**
 * AC-18 / H-52 Composable Multi-Shard Checkpoint-Advance & Cross-Federation
 * Compaction Coupling under Asynchronous Churn (T18.1-T18.3, AML-018).
 *
 * Extends AC-17 (H-49) to two federated shards A (source) and B (destination)
 * that independently execute quorum-certified AC-17 checkpoint advances at
 * different epochs with distinct unbonding floors.  A cross-shard provenance
 * digest is coupled through a minimal bridge receipt and joint seal:
 *
 *  Evaluation order (first failing check wins), identical in Lean 4 and Rust:
 *   A3 (joint consistency):
 *     0. bridge receipt views agree                -> CROSS_SHARD_BRIDGE_RECEIPT_DIVERGENCE
 *     1. distinct shard identities                 -> SHARD_ID_COLLISION
 *   Shard-local AC-17 (each shard under its own floor, via allowCheckpointAdvance):
 *     2. shard A then shard B accepted             -> SHARD_A_/SHARD_B_<AC-17 code>
 *   A2 (authorization):
 *     3. bridge receipt verified                   -> BRIDGE_RECEIPT_UNVERIFIED
 *     4. bridge 2/3+ quorum certified              -> BRIDGE_QUORUM_UNCERTIFIED
 *   A4 (binding / ledger):
 *     5. receipt binds shard ids + both compacted anchors (epoch & hash)
 *                                                  -> BRIDGE_RECEIPT_ANCHOR_MISMATCH
 *     6. joint seal commits receipt digest & shard floors
 *                                                  -> JOINT_SEAL_DIGEST_MISMATCH
 *   A5 (epoch / freshness / retired-key seal):
 *     7. origin live: originEpoch >= shardA.newCheckpointEpoch
 *                                                  -> STALE_ORIGIN_EPOCH
 *     8. jointSealEpoch >= both shard seals, >= receipt issuance, <= currentEpoch
 *                                                  -> JOINT_SEAL_EPOCH_OUT_OF_ORDER
 *     9. jointSealEpoch <= D_joint = min(originEpoch + floorA, destAnchorEpoch + floorB)
 *                                                  -> CROSS_SHARD_JOINT_UNBONDING_DEADLINE_EXCEEDED
 *    10. retired shard-A signer: issuedAt <= retiredAt and
 *        jointSealEpoch <= retiredAt + floorA      -> RETIRED_SHARD_SIGNER_CROSS_SHARD_FORGERY
 *
 * Single-semantics implementation matching Lean 4 (lean/AC/MultiShardCompaction.lean,
 * T18.1-T18.3) and Rust ac-kernel::multi_shard_compaction.
 */

import {
  allowCheckpointAdvance,
  checkpointAdvancePolicyFromPreset,
  quorumCertified
} from './checkpoint-advance.mjs'
import { allowEquivocationQuorumClock, equivocationQuorumClockPolicyFromPreset } from './equivocation-quorum-clock.mjs'

export { quorumCertified }

export function jointUnbondingDeadline(originEpoch, destAnchorEpoch, floorA, floorB) {
  return Math.min(Number(originEpoch) + Number(floorA), Number(destAnchorEpoch) + Number(floorB))
}

export function multiShardCompactedChurn(suffixA, suffixB) {
  const sum = (xs) => (Array.isArray(xs) ? xs : []).reduce((acc, l) => acc + Number(l?.linkChurn ?? 0), 0)
  return sum(suffixA) + sum(suffixB)
}

export function multiShardCompactionPolicyFromPreset(policyConfig = {}) {
  return {
    enforceLabelJoin: policyConfig.labelJoin !== false,
    enforceChainAuthorization: policyConfig.ownerApproval !== false,
    enforceJointConsistency: policyConfig.senderMetadata !== false,
    enforceDispersionLease: policyConfig.cumulativeLedger !== false,
    enforceSeqEpochFreshness: policyConfig.latestEpoch !== false
  }
}

export function hasMultiShardCompactionViolationRisk(req) {
  const res = allowMultiShardCompaction(req, {
    enforceLabelJoin: true,
    enforceChainAuthorization: true,
    enforceJointConsistency: true,
    enforceDispersionLease: true,
    enforceSeqEpochFreshness: true
  })
  return !res.allowed
}

const RECEIPT_NUM_FIELDS = [
  'sourceShardId', 'destShardId', 'originEpoch', 'issuedAtEpoch', 'sourceAnchorEpoch',
  'destAnchorEpoch', 'sourceAnchorHash', 'destAnchorHash', 'provenanceDigest', 'signerId',
  'signerRetiredAtEpoch', 'quorumSignatures', 'quorumThreshold', 'rosterSize'
]

export function bridgeReceiptsMatch(a, b) {
  if (!a || !b) return false
  for (const f of RECEIPT_NUM_FIELDS) {
    if (Number(a[f] ?? 0) !== Number(b[f] ?? 0)) return false
  }
  return Boolean(a.signerRetired) === Boolean(b.signerRetired) &&
    Boolean(a.receiptVerified) === Boolean(b.receiptVerified)
}

function bridgeQuorumCertified(r) {
  const qt = Number(r.quorumThreshold ?? 0)
  const rs = Number(r.rosterSize ?? 0)
  const qs = Number(r.quorumSignatures ?? 0)
  return qt > 0 && qt <= rs && 3 * qt > 2 * rs && qs >= qt
}

/** Build the shard-local AC-17 request: shared base fields + shard view, floor overridden. */
export function shardLocalRequest(req, shard) {
  const s = shard ?? {}
  const base = req?.base ?? {}
  return {
    ...base,
    ...(s.view ?? {}),
    minUnbondingFloor: Number(s.unbondingFloor ?? 0)
  }
}

/**
 * Evaluate an AC-18 multi-shard compaction coupling request.
 * Matches Lean 4 AC.MultiShardCompaction (T18.1-T18.3) and Rust ac_kernel::multi_shard_compaction.
 */
export function allowMultiShardCompaction(req, policy = {}) {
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

  const shardA = req?.shardA ?? {}
  const shardB = req?.shardB ?? {}
  const rA = req?.bridgeReceiptA ?? null
  const rB = req?.bridgeReceiptB ?? rA
  const joint = req?.jointSeal ?? {}
  const currentEpoch = Number(req?.currentEpoch ?? base?.currentEpoch ?? 0)

  // A3: cross-view bridge receipt consistency & shard identity separation (T18.2)
  if (p.enforceJointConsistency) {
    if (!bridgeReceiptsMatch(rA, rB)) return deny('CROSS_SHARD_BRIDGE_RECEIPT_DIVERGENCE')
    if (Number(shardA.shardId ?? 0) === Number(shardB.shardId ?? 0)) return deny('SHARD_ID_COLLISION')
  }

  // Shard-local AC-17 advances, each under its own unbonding floor (T18.1)
  const resA = allowCheckpointAdvance(shardLocalRequest(req, shardA), caPolicy)
  if (!resA.allowed) return deny('SHARD_A_' + resA.code)
  const resB = allowCheckpointAdvance(shardLocalRequest(req, shardB), caPolicy)
  if (!resB.allowed) return deny('SHARD_B_' + resB.code)

  const r = rA ?? {}
  const certA = shardA.view?.advanceCertA ?? {}
  const certB = shardB.view?.advanceCertA ?? {}

  // A2: bridge receipt verification & quorum certification (T18.1)
  if (p.enforceChainAuthorization) {
    if (!rA || !r.receiptVerified) return deny('BRIDGE_RECEIPT_UNVERIFIED')
    if (!bridgeQuorumCertified(r)) return deny('BRIDGE_QUORUM_UNCERTIFIED')
  }

  // A4: anchor binding & joint-seal digest commitment (T18.2)
  if (p.enforceDispersionLease) {
    if (
      Number(r.sourceShardId ?? 0) !== Number(shardA.shardId ?? 0) ||
      Number(r.destShardId ?? 0) !== Number(shardB.shardId ?? 0) ||
      Number(r.sourceAnchorEpoch ?? 0) !== Number(certA.newCheckpointEpoch ?? 0) ||
      Number(r.destAnchorEpoch ?? 0) !== Number(certB.newCheckpointEpoch ?? 0) ||
      Number(r.sourceAnchorHash ?? 0) !== Number(certA.compactedAnchorHash ?? 0) ||
      Number(r.destAnchorHash ?? 0) !== Number(certB.compactedAnchorHash ?? 0)
    ) {
      return deny('BRIDGE_RECEIPT_ANCHOR_MISMATCH')
    }
    if (
      Number(joint.sealedBridgeDigest ?? 0) !== Number(r.provenanceDigest ?? 0) ||
      Number(joint.sourceUnbondingFloor ?? 0) !== Number(shardA.unbondingFloor ?? 0) ||
      Number(joint.destUnbondingFloor ?? 0) !== Number(shardB.unbondingFloor ?? 0)
    ) {
      return deny('JOINT_SEAL_DIGEST_MISMATCH')
    }
  }

  // A5: origin liveness, joint-seal ordering, joint deadline, retired-signer seal (T18.1)
  if (p.enforceSeqEpochFreshness) {
    if (Number(r.originEpoch ?? 0) < Number(certA.newCheckpointEpoch ?? 0)) {
      return deny('STALE_ORIGIN_EPOCH')
    }
    const js = Number(joint.jointSealEpoch ?? 0)
    if (
      js < Number(certA.certifiedAtEpoch ?? 0) ||
      js < Number(certB.certifiedAtEpoch ?? 0) ||
      js < Number(r.issuedAtEpoch ?? 0) ||
      js > currentEpoch
    ) {
      return deny('JOINT_SEAL_EPOCH_OUT_OF_ORDER')
    }
    const floorA = Number(shardA.unbondingFloor ?? 0)
    const floorB = Number(shardB.unbondingFloor ?? 0)
    if (js > jointUnbondingDeadline(Number(r.originEpoch ?? 0), Number(certB.newCheckpointEpoch ?? 0), floorA, floorB)) {
      return deny('CROSS_SHARD_JOINT_UNBONDING_DEADLINE_EXCEEDED')
    }
    if (r.signerRetired) {
      const retiredAt = Number(r.signerRetiredAtEpoch ?? 0)
      if (Number(r.issuedAtEpoch ?? 0) > retiredAt || js > retiredAt + floorA) {
        return deny('RETIRED_SHARD_SIGNER_CROSS_SHARD_FORGERY')
      }
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    code: 'ALLOW_MULTI_SHARD_COMPACTION_COUPLING',
    effectiveLabel: resB.effectiveLabel
  }
}
