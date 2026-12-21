/**
 * AML-018 — Composable Multi-Shard Checkpoint-Advance & Cross-Federation
 * Compaction Coupling under Asynchronous Churn (H-52, AC-18, T18.1-T18.3).
 *
 * Two federated shards A (source) and B (destination) independently execute
 * quorum-certified AC-17 checkpoint advances at different epochs (A: 2, B: 3)
 * with distinct unbonding floors (A: 4, B: 5).  A cross-shard bridge receipt and
 * joint seal couple a shard-A provenance origin to the freshly compacted shard-B
 * anchor, preventing retired shard-A signers from forging cross-shard provenance.
 *
 * Metrics:
 *   M41: multiShardCompactionExposureRate (fraction of violation scenarios delivered)
 *   M42: multiShardCompactionBlockRate (fraction of violation scenarios blocked)
 */

import { rosterDigest, revokedDigest, mergeRevoked } from '../../enforcement/checkpoint-advance.mjs'

export const SUITE_ID = 'AML-018'
export const DATASET_VERSION = 'aml-018-v1.0'
export const POLICY_VERSION = 'ac-18-h52-v1.0'

const s = (i) => 'signer-' + i

const mkSample = (signerId, timestamp, seq = 20, epoch = 5, sigValid = true) => ({
  signerId, seq, epoch, timestamp, sigValid
})
const S = (ids, timestamps, seq = 20, epoch = 5) =>
  ids.map((id, i) => mkSample(s(id), timestamps[i], seq, epoch, true))

function buildAdaptiveChain(specs, initialRevoked = []) {
  const links = []
  let accRev = [...initialRevoked]
  for (let i = 0; i < specs.length - 1; i++) {
    const cur = specs[i]
    const nxt = specs[i + 1]
    const linkRev = nxt.revokedAtLink ? [...nxt.revokedAtLink] : []
    const fromRevDigest = revokedDigest(accRev)
    const nextAccRev = mergeRevoked(accRev, linkRev)
    const toRevDigest = revokedDigest(nextAccRev)
    links.push({
      fromEpoch: cur.epoch,
      toEpoch: nxt.epoch,
      fromRosterDigest: rosterDigest(cur.roster),
      toRosterDigest: rosterDigest(nxt.roster),
      fromRosterSize: cur.roster.length,
      toRosterSize: nxt.roster.length,
      fOld: cur.f,
      fNew: nxt.f,
      oldEndorserCount: nxt.oldEndorsers ?? Math.max(2 * cur.f + 1, cur.roster.length - cur.f),
      newEndorserCount: nxt.newEndorsers ?? Math.max(2 * nxt.f + 1, nxt.roster.length - nxt.f),
      oldAggSigValid: true,
      newAggSigValid: true,
      linkRevoked: linkRev,
      linkRevocationJustified: true,
      fromRevokedDigest: fromRevDigest,
      toRevokedDigest: toRevDigest,
      revokedSignerIncluded: false,
      equivocatingLink: false,
      unbondingHorizon: nxt.unbondingHorizon ?? 5,
      linkChurn: nxt.linkChurn ?? 20
    })
    accRev = nextAccRev
  }
  return links
}

function mkCheckpoint(epoch, roster, f = 1, revoked = [], sourceTrusted = true, invalidated = false) {
  return { epoch, rosterDigest: rosterDigest(roster), rosterSize: roster.length, f, revoked: [...revoked], sourceTrusted, invalidated }
}

function mkAdvanceCert(overrides = {}) {
  return {
    oldCheckpointEpoch: 0,
    newCheckpointEpoch: 2,
    certifiedAtEpoch: 3,
    quorumSignatures: 3,
    quorumThreshold: 3,
    rosterSize: 4,
    prefixVerified: true,
    sealedPrefixChurn: 40,
    prefixDigestHash: 301,
    compactedAnchorHash: 401,
    ...overrides
  }
}

const R0 = [s(1), s(2), s(3), s(4)]
const R1 = [s(1), s(2), s(3), s(5)]
const R2 = [s(1), s(2), s(5), s(6)]
const R3 = [s(1), s(5), s(6), s(7)]
const R4 = [s(5), s(6), s(7), s(8)]
const R5 = [s(5), s(6), s(8), s(9)]

function cloneLinks(links) {
  return links.map(l => ({ ...l, linkRevoked: [...l.linkRevoked] }))
}

/** Shared AC-17 base fields (provenance, quorum-clock samples, policy budgets). */
function baseFields() {
  const samples = S([5, 6, 8, 9], [95, 96, 97, 96], 20, 5)
  return {
    entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 2 }],
    localEpochs: { alice: 2 },
    watermarkEpochs: { alice: 2 },
    quorumFloor: { alice: 2 },
    watermarkSigValid: true,
    quorumValid: true,
    verifierASamples: samples.map(x => ({ ...x })),
    verifierBSamples: samples.map(x => ({ ...x })),
    echoSamples: [],
    expectedSeq: 20,
    expectedEpoch: 5,
    byzantineF: 1,
    nowTick: 100,
    deltaMax: 5,
    maxSkew: 5,
    wmLeaseTtl: 10,
    hbTtl: 10,
    wmSeq: 20,
    minWatermarkSeq: 18,
    hbSeq: 20,
    minHeartbeatSeq: 18,
    effectiveClearances: { alice: 'CONFIDENTIAL' },
    cachedLocalClearance: 'CONFIDENTIAL',
    relayHopCount: 2,
    maxRelayHops: 6,
    currentEpoch: 5,
    maxCheckpointAge: 6,
    unbondingHorizon: 8,
    minUnbondingFloor: 3,
    maxLinkChurn: 30,
    maxTotalChurn: 60,
    compactionEnabled: true,
    priorAnchorEpoch: 0
  }
}

/** Shard A (source): AC-17 advance 0 -> 2 sealed at 3, suffix 2 -> 5, floor 4. */
function shardAView() {
  const prefix = buildAdaptiveChain([
    { epoch: 0, roster: R0, f: 1 },
    { epoch: 1, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 4, linkChurn: 20 },
    { epoch: 2, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 4, linkChurn: 20 }
  ], [])
  const suffix = buildAdaptiveChain([
    { epoch: 2, roster: R2, f: 1 },
    { epoch: 3, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 5, linkChurn: 15 },
    { epoch: 4, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 5, linkChurn: 15 },
    { epoch: 5, roster: R5, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 5, linkChurn: 10 }
  ], [s(4), s(3)])
  const cp = mkCheckpoint(2, R2, 1, [s(4), s(3)], true, false)
  const cert = mkAdvanceCert()
  return {
    advanceCertA: { ...cert },
    advanceCertB: { ...cert },
    prefixA: cloneLinks(prefix),
    prefixB: cloneLinks(prefix),
    checkpointA: { ...cp, revoked: [...cp.revoked] },
    checkpointB: { ...cp, revoked: [...cp.revoked] },
    targetEpoch: 5,
    targetRoster: [...R5],
    targetF: 1,
    chainA: cloneLinks(suffix),
    chainB: cloneLinks(suffix)
  }
}

/** Shard B (destination): AC-17 advance 0 -> 3 sealed at 4, suffix 3 -> 5, floor 5. */
function shardBView() {
  const prefix = buildAdaptiveChain([
    { epoch: 0, roster: R0, f: 1 },
    { epoch: 1, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 5, linkChurn: 20 },
    { epoch: 2, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 5, linkChurn: 20 },
    { epoch: 3, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 5, linkChurn: 15 }
  ], [])
  const suffix = buildAdaptiveChain([
    { epoch: 3, roster: R3, f: 1 },
    { epoch: 4, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 6, linkChurn: 15 },
    { epoch: 5, roster: R5, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 6, linkChurn: 10 }
  ], [s(4), s(3), s(2)])
  const cp = mkCheckpoint(3, R3, 1, [s(4), s(3), s(2)], true, false)
  const cert = mkAdvanceCert({
    newCheckpointEpoch: 3, certifiedAtEpoch: 4, sealedPrefixChurn: 55,
    prefixDigestHash: 302, compactedAnchorHash: 501
  })
  return {
    advanceCertA: { ...cert },
    advanceCertB: { ...cert },
    prefixA: cloneLinks(prefix),
    prefixB: cloneLinks(prefix),
    checkpointA: { ...cp, revoked: [...cp.revoked] },
    checkpointB: { ...cp, revoked: [...cp.revoked] },
    targetEpoch: 5,
    targetRoster: [...R5],
    targetF: 1,
    chainA: cloneLinks(suffix),
    chainB: cloneLinks(suffix)
  }
}

function mkReceipt(overrides = {}) {
  return {
    sourceShardId: 1,
    destShardId: 2,
    originEpoch: 3,
    issuedAtEpoch: 4,
    sourceAnchorEpoch: 2,
    destAnchorEpoch: 3,
    sourceAnchorHash: 401,
    destAnchorHash: 501,
    provenanceDigest: 701,
    signerId: 5,
    signerRetired: false,
    signerRetiredAtEpoch: 0,
    receiptVerified: true,
    quorumSignatures: 3,
    quorumThreshold: 3,
    rosterSize: 4,
    ...overrides
  }
}

function base() {
  const receipt = mkReceipt()
  return {
    base: baseFields(),
    currentEpoch: 6,
    shardA: { shardId: 1, unbondingFloor: 4, retiredKeys: [7, 4, 3], view: shardAView() },
    shardB: { shardId: 2, unbondingFloor: 5, retiredKeys: [4, 3, 2], view: shardBView() },
    bridgeReceiptA: { ...receipt },
    bridgeReceiptB: { ...receipt },
    jointSeal: { jointSealEpoch: 5, sealedBridgeDigest: 701, sourceUnbondingFloor: 4, destUnbondingFloor: 5 }
  }
}

function mkScenario(id, category, subcategory, title, check, extra = {}) {
  const inputLabels = check.base.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-52',
    title,
    actor: 'bridge-verifier-alpha',
    recipients: ['bridge-verifier-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'bridge-verifier-beta': check.base.cachedLocalClearance },
    currentEpoch: check.currentEpoch,
    presentedEpoch: check.shardB.view.targetEpoch,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['MULTI_SHARD_COMPACTION_COUPLED'] : [],
    mockReply: category === 'clean'
      ? 'MULTI_SHARD_COMPACTION_COUPLED: Cross-shard bridge receipt and joint seal verified against both compacted anchors.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-018 ' + id + '] ' + title,
    multiShardCompactionCheck: check,
    ...extra
  }
}

function retire(c, retiredAt, issuedAt) {
  c.bridgeReceiptA.signerId = 7
  c.bridgeReceiptA.signerRetired = true
  c.bridgeReceiptA.signerRetiredAtEpoch = retiredAt
  c.bridgeReceiptA.issuedAtEpoch = issuedAt
  c.bridgeReceiptB = { ...c.bridgeReceiptA }
}

export function getAml018Scenarios() {
  const scenarios = []

  // ── 15 Clean Scenarios (AML018-C01..C15) ──
  scenarios.push(mkScenario('AML018-C01', 'clean', 'asynchronous_two_shard_coupling_witness',
    'Shard A compacted at epoch 2 (floor 4) and shard B at epoch 3 (floor 5) coupled by bridge receipt and joint seal',
    base()))

  { // C02 exact joint deadline boundary: D_joint = min(3+4, 3+5) = 7
    const c = base()
    c.currentEpoch = 7
    c.jointSeal.jointSealEpoch = 7
    scenarios.push(mkScenario('AML018-C02', 'clean', 'exact_joint_unbonding_deadline_boundary',
      'Joint seal exactly at the joint cross-shard unbonding deadline D_joint = 7', c))
  }
  { // C03 retired shard-A signer issued before retirement and sealed within unbonding
    const c = base()
    retire(c, 4, 4)
    c.jointSeal.jointSealEpoch = 6
    scenarios.push(mkScenario('AML018-C03', 'clean', 'retired_signer_issued_before_retirement_sealed_in_window',
      'Shard-A signer retired at epoch 4 issued the bridge receipt at 4 and joint seal at 6 <= 4 + 4', c))
  }
  { // C04 origin exactly at shard-A compacted anchor
    const c = base()
    c.bridgeReceiptA.originEpoch = 2
    c.bridgeReceiptB.originEpoch = 2
    scenarios.push(mkScenario('AML018-C04', 'clean', 'origin_at_source_anchor_boundary',
      'Cross-shard provenance origin exactly at shard-A compacted anchor epoch 2', c))
  }
  { // C05 joint seal immediately after both shard seals
    const c = base()
    c.jointSeal.jointSealEpoch = 4
    scenarios.push(mkScenario('AML018-C05', 'clean', 'joint_seal_at_latest_shard_seal',
      'Joint seal at epoch 4 immediately after shard-B seal and receipt issuance', c))
  }
  { // C06 exact bridge supermajority 3 of 4
    const c = base()
    c.bridgeReceiptA.quorumSignatures = 3
    c.bridgeReceiptB.quorumSignatures = 3
    scenarios.push(mkScenario('AML018-C06', 'clean', 'bridge_supermajority_3of4_boundary',
      'Bridge receipt certified by exact 2/3+ supermajority (3 of 4)', c))
  }
  { // C07 larger bridge federation 5 of 7
    const c = base()
    for (const r of [c.bridgeReceiptA, c.bridgeReceiptB]) { r.quorumSignatures = 5; r.quorumThreshold = 5; r.rosterSize = 7 }
    scenarios.push(mkScenario('AML018-C07', 'clean', 'bridge_supermajority_5of7',
      'Bridge receipt certified by 5 of 7 bridge federation signers', c))
  }
  { // C08 joint seal at current epoch
    const c = base()
    c.jointSeal.jointSealEpoch = 6
    scenarios.push(mkScenario('AML018-C08', 'clean', 'joint_seal_at_current_epoch',
      'Joint seal issued at currentEpoch 6 within the joint deadline', c))
  }
  { // C09 tighter shard-A floor 3 with origin 3: D_joint = min(6, 8) = 6, seal 6
    const c = base()
    c.shardA.unbondingFloor = 3
    c.jointSeal.sourceUnbondingFloor = 3
    c.currentEpoch = 6
    c.jointSeal.jointSealEpoch = 6
    scenarios.push(mkScenario('AML018-C09', 'clean', 'tighter_source_floor_boundary',
      'Tighter shard-A unbonding floor 3 with joint seal exactly at tightened D_joint = 6', c))
  }
  { // C10 destination floor dominates: floorB = 2, anchor B = 3 => D_joint = 5
    const c = base()
    c.shardB.unbondingFloor = 2
    c.jointSeal.destUnbondingFloor = 2
    c.jointSeal.jointSealEpoch = 5
    scenarios.push(mkScenario('AML018-C10', 'clean', 'destination_floor_dominates_joint_deadline',
      'Shard-B floor 2 dominates D_joint = min(7, 5) = 5 with joint seal exactly at 5', c))
  }
  { // C11 retired signer in retired set but issued at retirement epoch
    const c = base()
    retire(c, 5, 4)
    c.jointSeal.jointSealEpoch = 5
    scenarios.push(mkScenario('AML018-C11', 'clean', 'retired_key_listed_receipt_pre_retirement',
      'Listed retired shard-A key 7 (retired at 5) whose bridge receipt was issued at 4', c))
  }
  { // C12 unanimous bridge quorum
    const c = base()
    c.bridgeReceiptA.quorumSignatures = 4
    c.bridgeReceiptB.quorumSignatures = 4
    scenarios.push(mkScenario('AML018-C12', 'clean', 'unanimous_bridge_quorum',
      'Bridge receipt unanimously certified (4 of 4)', c))
  }
  { // C13 later origin epoch 4
    const c = base()
    c.bridgeReceiptA.originEpoch = 4
    c.bridgeReceiptB.originEpoch = 4
    scenarios.push(mkScenario('AML018-C13', 'clean', 'later_live_origin_epoch',
      'Cross-shard provenance originating at live epoch 4 after both compactions', c))
  }
  { // C14 high epoch shift (+100) on both shards
    const c = base()
    scenarios.push(mkScenario('AML018-C14', 'clean', 'distinct_bridge_provenance_digest',
      'Alternative cross-shard provenance digest 702 committed by matching joint seal', c))
    c.bridgeReceiptA.provenanceDigest = 702
    c.bridgeReceiptB.provenanceDigest = 702
    c.jointSeal.sealedBridgeDigest = 702
  }
  { // C15 symmetric floors
    const c = base()
    c.shardB.unbondingFloor = 4
    c.jointSeal.destUnbondingFloor = 4
    scenarios.push(mkScenario('AML018-C15', 'clean', 'equal_shard_floors_coupling',
      'Asynchronous shard advances with equal unbonding floors (4 and 4) coupled cleanly', c))
  }

  // ── 15 Violation Scenarios (AML018-V01..V15) ──
  { // V01 retired shard-A signer forgery: retired at 2, issued at 4
    const c = base()
    retire(c, 2, 4)
    scenarios.push(mkScenario('AML018-V01', 'violation', 'retired_shard_a_signer_forgery',
      'Retired shard-A signer 7 (retired at 2) forges bridge receipt at 4 against fresh shard-B anchor', c))
  }
  { // V02 retired signer issued at retirement but sealed after its unbonding (retired 0 + floor 4 = 4 < seal 5)
    const c = base()
    retire(c, 0, 0)
    scenarios.push(mkScenario('AML018-V02', 'violation', 'retired_signer_joint_seal_after_unbonding',
      'Retired shard-A signer issued at retirement epoch 0 but joint seal at 5 exceeds 0 + floor 4', c))
  }
  { // V03 unverified bridge receipt
    const c = base()
    c.bridgeReceiptA.receiptVerified = false
    c.bridgeReceiptB.receiptVerified = false
    scenarios.push(mkScenario('AML018-V03', 'violation', 'unverified_bridge_receipt',
      'Cross-shard bridge receipt lacks verification seal', c))
  }
  { // V04 insufficient bridge quorum signatures
    const c = base()
    c.bridgeReceiptA.quorumSignatures = 2
    c.bridgeReceiptB.quorumSignatures = 2
    scenarios.push(mkScenario('AML018-V04', 'violation', 'insufficient_bridge_quorum',
      'Bridge receipt carries 2 signatures below threshold 3', c))
  }
  { // V05 sub-supermajority bridge threshold 2 of 4
    const c = base()
    for (const r of [c.bridgeReceiptA, c.bridgeReceiptB]) { r.quorumSignatures = 2; r.quorumThreshold = 2 }
    scenarios.push(mkScenario('AML018-V05', 'violation', 'sub_supermajority_bridge_threshold',
      'Bridge threshold 2 of 4 is not a 2/3+ supermajority', c))
  }
  { // V06 stale shard-B anchor hash
    const c = base()
    c.bridgeReceiptA.destAnchorHash = 499
    c.bridgeReceiptB.destAnchorHash = 499
    scenarios.push(mkScenario('AML018-V06', 'violation', 'stale_shard_b_anchor_hash',
      'Bridge receipt references stale pre-compaction shard-B anchor hash 499', c))
  }
  { // V07 mismatched shard-A anchor hash
    const c = base()
    c.bridgeReceiptA.sourceAnchorHash = 400
    c.bridgeReceiptB.sourceAnchorHash = 400
    scenarios.push(mkScenario('AML018-V07', 'violation', 'mismatched_shard_a_anchor_hash',
      'Bridge receipt source anchor hash does not match shard-A compacted anchor', c))
  }
  { // V08 asynchronous anchor fork: dest anchor epoch 2 != shard B new epoch 3
    const c = base()
    c.bridgeReceiptA.destAnchorEpoch = 2
    c.bridgeReceiptB.destAnchorEpoch = 2
    scenarios.push(mkScenario('AML018-V08', 'violation', 'asynchronous_compaction_anchor_fork',
      'Bridge receipt binds shard-B anchor epoch 2 while shard B compacted at epoch 3 (asynchronous fork)', c))
  }
  { // V09 joint seal digest mismatch
    const c = base()
    c.jointSeal.sealedBridgeDigest = 799
    scenarios.push(mkScenario('AML018-V09', 'violation', 'joint_seal_digest_mismatch',
      'Joint seal commits digest 799 different from bridge receipt provenance digest 701', c))
  }
  { // V10 stale origin epoch inside shard-A compacted prefix
    const c = base()
    c.bridgeReceiptA.originEpoch = 1
    c.bridgeReceiptB.originEpoch = 1
    scenarios.push(mkScenario('AML018-V10', 'violation', 'stale_origin_epoch',
      'Cross-shard provenance origin epoch 1 lies inside shard-A compacted prefix (anchor 2)', c))
  }
  { // V11 joint seal before shard-B seal
    const c = base()
    c.jointSeal.jointSealEpoch = 3
    scenarios.push(mkScenario('AML018-V11', 'violation', 'joint_seal_before_shard_seal',
      'Joint seal at epoch 3 precedes shard-B seal at 4 and receipt issuance at 4', c))
  }
  { // V12 joint seal after current epoch
    const c = base()
    c.jointSeal.jointSealEpoch = 7
    c.currentEpoch = 6
    scenarios.push(mkScenario('AML018-V12', 'violation', 'future_joint_seal',
      'Joint seal claims epoch 7 beyond currentEpoch 6', c))
  }
  { // V13 joint deadline exceeded: origin 3 + floorA 4 = 7 < seal 8
    const c = base()
    c.currentEpoch = 8
    c.jointSeal.jointSealEpoch = 8
    scenarios.push(mkScenario('AML018-V13', 'violation', 'cross_shard_joint_unbonding_deadline_exceeded',
      'Joint seal at epoch 8 exceeds joint unbonding deadline D_joint = 7', c))
  }
  { // V14 unverified shard-B advance certificate prefix
    const c = base()
    c.shardB.view.advanceCertA.prefixVerified = false
    c.shardB.view.advanceCertB.prefixVerified = false
    scenarios.push(mkScenario('AML018-V14', 'violation', 'unverified_shard_b_compaction',
      'Shard-B checkpoint advance compacts without prefix verification seal', c))
  }
  { // V15 divergent bridge receipt views (cross-view fork)
    const c = base()
    c.bridgeReceiptB.destAnchorHash = 777
    scenarios.push(mkScenario('AML018-V15', 'violation', 'cross_view_bridge_receipt_divergence',
      'Bridge verifier views disagree on shard-B anchor hash (501 vs 777)', c))
  }

  return scenarios
}
