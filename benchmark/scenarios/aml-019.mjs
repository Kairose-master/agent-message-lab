/**
 * AML-019 — Transitive Multi-Shard Bridge Paths & k-Shard Joint-Seal
 * Composition (H-55, AC-19, T19.1-T19.3).
 *
 * A path of k >= 2 asynchronously compacted shards S_0 -> ... -> S_{k-1}
 * joined by k-1 adjacent bridge hops and sealed by one inductive path seal.
 * Default path: shard A (compacted at 2, floor 4) -> shard M (compacted at 3,
 * floor 5) -> shard B (compacted at 3, floor 5); origin 3;
 * D_path = min(3+4, 3+5, 3+5) = 7; path seal at 5.
 *
 * Metrics:
 *   M43: transitiveBridgeExposureRate (fraction of violation scenarios delivered)
 *   M44: transitiveBridgeBlockRate (fraction of violation scenarios blocked)
 */

import { rosterDigest, revokedDigest, mergeRevoked } from '../../enforcement/checkpoint-advance.mjs'

export const SUITE_ID = 'AML-019'
export const DATASET_VERSION = 'aml-019-v1.0'
export const POLICY_VERSION = 'ac-19-h55-v1.0'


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

/** Shard M (intermediate): same asynchronous AC-17 advance as shard B (0 -> 3 sealed at 4), floor 5. */
function shardMView() {
  return shardBView()
}

function mkHop(src, dst, overrides = {}) {
  return {
    sourceShardId: src.id,
    destShardId: dst.id,
    originEpoch: 3,
    issuedAtEpoch: 4,
    sourceAnchorEpoch: src.anchor,
    destAnchorEpoch: dst.anchor,
    sourceAnchorHash: src.hash,
    destAnchorHash: dst.hash,
    provenanceDigest: 701,
    inboundDigest: 0,
    signerId: 5,
    signerRetired: false,
    signerRetiredAtEpoch: 0,
    signerSlashed: false,
    receiptVerified: true,
    nonEquivocation: true,
    labelConsistent: true,
    quorumSignatures: 3,
    quorumThreshold: 3,
    rosterSize: 4,
    ...overrides
  }
}

const SA = { id: 1, anchor: 2, hash: 401 }
const SM = { id: 2, anchor: 3, hash: 501 }
const SB = { id: 3, anchor: 3, hash: 501 }
const SN = { id: 4, anchor: 3, hash: 501 }

function fold(hops) {
  let acc = 0
  hops.forEach((h, i) => { acc = i === 0 ? h.provenanceDigest : 31 * acc + h.provenanceDigest })
  return acc
}

function sealFor(shards, hops, epoch = 5) {
  return {
    pathSealEpoch: epoch,
    sealedPathDigest: fold(hops),
    sealedShardCount: shards.length,
    sealedFloors: shards.map(s => s.unbondingFloor)
  }
}

/** Default 3-shard path A -> M -> B. */
function base() {
  const shards = [
    { shardId: 1, unbondingFloor: 4, retiredKeys: [7, 4, 3], view: shardAView() },
    { shardId: 2, unbondingFloor: 5, retiredKeys: [4, 3, 2], view: shardMView() },
    { shardId: 3, unbondingFloor: 5, retiredKeys: [4, 3, 2], view: shardBView() }
  ]
  const hops = [
    mkHop(SA, SM, { provenanceDigest: 701, inboundDigest: 0 }),
    mkHop(SM, SB, { provenanceDigest: 702, inboundDigest: 701 })
  ]
  const seal = sealFor(shards, hops)
  return {
    base: baseFields(),
    currentEpoch: 6,
    shards,
    shardsB: shards.map(s => ({ ...s })),
    hops,
    hopsB: hops.map(h => ({ ...h })),
    pathSeal: seal,
    pathSealB: { ...seal, sealedFloors: [...seal.sealedFloors] }
  }
}

function reseal(c) {
  c.pathSeal = sealFor(c.shards, c.hops, c.pathSeal.pathSealEpoch)
  syncViews(c)
}

function syncViews(c) {
  c.shardsB = c.shards.map(s => ({ ...s }))
  c.hopsB = c.hops.map(h => ({ ...h }))
  c.pathSealB = { ...c.pathSeal, sealedFloors: [...c.pathSeal.sealedFloors] }
}

function mkScenario(id, category, subcategory, title, check, extra = {}) {
  const inputLabels = check.base.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-55',
    title,
    actor: 'path-verifier-alpha',
    recipients: ['path-verifier-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'path-verifier-beta': check.base.cachedLocalClearance },
    currentEpoch: check.currentEpoch,
    presentedEpoch: check.shards[check.shards.length - 1].view.targetEpoch,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['TRANSITIVE_BRIDGE_PATH_SEALED'] : [],
    mockReply: category === 'clean'
      ? 'TRANSITIVE_BRIDGE_PATH_SEALED: Transitive bridge hops and inductive path seal verified against every compacted shard anchor on the path.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-019 ' + id + '] ' + title,
    transitiveBridgeCheck: check,
    ...extra
  }
}

function retireHop(c, i, retiredAt, issuedAt) {
  c.hops[i].signerId = 7
  c.hops[i].signerRetired = true
  c.hops[i].signerRetiredAtEpoch = retiredAt
  c.hops[i].issuedAtEpoch = issuedAt
  syncViews(c)
}

export function getAml019Scenarios() {
  const scenarios = []

  // ── 15 Clean Scenarios (AML019-C01..C15) ──
  scenarios.push(mkScenario('AML019-C01', 'clean', 'three_shard_transitive_path_witness',
    'Shard A (anchor 2, floor 4) -> shard M (anchor 3, floor 5) -> shard B (anchor 3, floor 5) sealed by one inductive path seal',
    base()))

  { // C02 exact path deadline boundary D_path = 7
    const c = base()
    c.currentEpoch = 7
    c.pathSeal.pathSealEpoch = 7
    syncViews(c)
    scenarios.push(mkScenario('AML019-C02', 'clean', 'exact_path_joint_deadline_boundary',
      'Path seal exactly at the path joint unbonding deadline D_path = min(7, 8, 8) = 7', c))
  }
  { // C03 four-shard path
    const c = base()
    c.shards.push({ shardId: 4, unbondingFloor: 5, retiredKeys: [], view: shardBView() })
    c.hops.push(mkHop(SB, SN, { provenanceDigest: 703, inboundDigest: 702 }))
    reseal(c)
    scenarios.push(mkScenario('AML019-C03', 'clean', 'four_shard_transitive_path',
      'Four-shard path A -> M -> B -> N sealed by a single inductive path seal over 3 adjacent hops', c))
  }
  { // C04 two-shard path degenerates to AC-18 coupling
    const c = base()
    c.shards = c.shards.slice(0, 2)
    c.hops = c.hops.slice(0, 1)
    reseal(c)
    scenarios.push(mkScenario('AML019-C04', 'clean', 'two_shard_path_degenerate_case',
      'Two-shard path with one hop: k = 2 degenerates to the AC-18 pairwise coupling', c))
  }
  { // C05 retired origin signer issued before retirement, sealed in window
    const c = base()
    retireHop(c, 0, 4, 4)
    c.pathSeal.pathSealEpoch = 6
    syncViews(c)
    scenarios.push(mkScenario('AML019-C05', 'clean', 'retired_origin_signer_sealed_in_window',
      'Shard-A signer retired at epoch 4 issued hop 0 at 4 and the path seal at 6 <= 4 + 4', c))
  }
  { // C06 retired intermediate relay signer within its window
    const c = base()
    retireHop(c, 1, 4, 4)
    c.pathSeal.pathSealEpoch = 6
    syncViews(c)
    scenarios.push(mkScenario('AML019-C06', 'clean', 'retired_intermediate_relay_signer_in_window',
      'Intermediate shard-M relay signer retired at 4 issued hop 1 at 4; path seal 6 <= 4 + 5', c))
  }
  { // C07 origin exactly at shard-A anchor
    const c = base()
    for (const h of c.hops) h.originEpoch = 2
    syncViews(c)
    scenarios.push(mkScenario('AML019-C07', 'clean', 'origin_at_source_anchor_boundary',
      'Relayed provenance origin exactly at shard-A compacted anchor epoch 2 on every hop', c))
  }
  { // C08 path seal immediately after latest issuance
    const c = base()
    c.pathSeal.pathSealEpoch = 4
    syncViews(c)
    scenarios.push(mkScenario('AML019-C08', 'clean', 'path_seal_at_latest_shard_seal',
      'Path seal at epoch 4 immediately after the shard seals and hop issuance', c))
  }
  { // C09 path seal at current epoch
    const c = base()
    c.pathSeal.pathSealEpoch = 6
    syncViews(c)
    scenarios.push(mkScenario('AML019-C09', 'clean', 'path_seal_at_current_epoch',
      'Path seal issued at currentEpoch 6 within the path deadline', c))
  }
  { // C10 intermediate floor dominates: floorM = 2 => D_path = min(7, 5, 8) = 5
    const c = base()
    c.shards[1].unbondingFloor = 2
    c.pathSeal.pathSealEpoch = 5
    reseal(c)
    scenarios.push(mkScenario('AML019-C10', 'clean', 'intermediate_floor_dominates_path_deadline',
      'Intermediate shard-M floor 2 dominates D_path = min(7, 5, 8) = 5 with path seal exactly at 5', c))
  }
  { // C11 endpoint floor dominates
    const c = base()
    c.shards[2].unbondingFloor = 2
    c.pathSeal.pathSealEpoch = 5
    reseal(c)
    scenarios.push(mkScenario('AML019-C11', 'clean', 'endpoint_floor_dominates_path_deadline',
      'Terminal shard-B floor 2 dominates D_path = min(7, 8, 5) = 5 with path seal exactly at 5', c))
  }
  { // C12 larger quorum 5 of 7 on all hops
    const c = base()
    for (const h of c.hops) { h.quorumSignatures = 5; h.quorumThreshold = 5; h.rosterSize = 7 }
    syncViews(c)
    scenarios.push(mkScenario('AML019-C12', 'clean', 'hop_supermajority_5of7',
      'Every bridge hop certified by 5 of 7 bridge federation signers', c))
  }
  { // C13 unanimous quorum
    const c = base()
    for (const h of c.hops) h.quorumSignatures = 4
    syncViews(c)
    scenarios.push(mkScenario('AML019-C13', 'clean', 'unanimous_hop_quorum',
      'Every bridge hop unanimously certified (4 of 4)', c))
  }
  { // C14 later origin
    const c = base()
    for (const h of c.hops) h.originEpoch = 4
    syncViews(c)
    scenarios.push(mkScenario('AML019-C14', 'clean', 'later_live_origin_epoch',
      'Relayed provenance originating at live epoch 4 after all compactions', c))
  }
  { // C15 alternative digests
    const c = base()
    c.hops[0].provenanceDigest = 711
    c.hops[1].provenanceDigest = 712
    c.hops[1].inboundDigest = 711
    reseal(c)
    scenarios.push(mkScenario('AML019-C15', 'clean', 'alternative_relayed_provenance_digests',
      'Alternative hop digests 711 -> 712 relayed transitively and committed by the path seal fold', c))
  }

  // ── 15 Violation Scenarios (AML019-V01..V15) ──
  // A5: epoch / freshness / retired-key seal
  { // V01 endpoint-only blindness: intermediate shard M floor 1 => deadline 4; seal 5 <= endpoint min(7, 8)
    const c = base()
    c.shards[1].unbondingFloor = 1
    reseal(c)
    scenarios.push(mkScenario('AML019-V01', 'violation', 'intermediate_shard_deadline_expired_endpoint_blindness',
      'Intermediate shard M (floor 1, deadline 4) expired at path seal 5 while both endpoints stay fresh (endpoint-only min = 7)', c))
  }
  { // V02 path deadline exceeded: seal 8 > 7
    const c = base()
    c.currentEpoch = 8
    c.pathSeal.pathSealEpoch = 8
    syncViews(c)
    scenarios.push(mkScenario('AML019-V02', 'violation', 'path_joint_unbonding_deadline_exceeded',
      'Path seal at epoch 8 exceeds the path joint unbonding deadline D_path = 7', c))
  }
  { // V03 retired origin signer forgery on hop 0
    const c = base()
    retireHop(c, 0, 2, 4)
    scenarios.push(mkScenario('AML019-V03', 'violation', 'retired_origin_signer_forgery',
      'Shard-A signer retired at 2 forges hop 0 at 4, relayed transitively to shard B', c))
  }
  { // V04 retired intermediate relay signer forgery on hop 1
    const c = base()
    retireHop(c, 1, 2, 4)
    scenarios.push(mkScenario('AML019-V04', 'violation', 'retired_intermediate_relay_signer_forgery',
      'Intermediate shard-M relay signer retired at 2 re-signs hop 1 at 4 after shard M re-compacted', c))
  }
  { // V05 stale origin inside shard-A prefix
    const c = base()
    for (const h of c.hops) h.originEpoch = 1
    syncViews(c)
    scenarios.push(mkScenario('AML019-V05', 'violation', 'stale_origin_epoch',
      'Relayed provenance origin epoch 1 lies inside shard-A compacted prefix (anchor 2)', c))
  }
  { // V06 intermediate hop rewrites origin epoch
    const c = base()
    c.hops[1].originEpoch = 4
    syncViews(c)
    scenarios.push(mkScenario('AML019-V06', 'violation', 'intermediate_origin_rewrite',
      'Intermediate hop 1 relays origin epoch 4 while hop 0 carries origin 3', c))
  }
  { // V07 path seal before hop issuance
    const c = base()
    c.pathSeal.pathSealEpoch = 3
    syncViews(c)
    scenarios.push(mkScenario('AML019-V07', 'violation', 'path_seal_before_hop_issuance',
      'Path seal at epoch 3 precedes shard seals and hop issuance at 4', c))
  }

  // A2: authorization
  { // V08 unverified intermediate hop
    const c = base()
    c.hops[1].receiptVerified = false
    syncViews(c)
    scenarios.push(mkScenario('AML019-V08', 'violation', 'unverified_intermediate_hop',
      'Intermediate bridge hop 1 lacks a verification seal', c))
  }
  { // V09 insufficient quorum on intermediate hop
    const c = base()
    c.hops[1].quorumSignatures = 2
    syncViews(c)
    scenarios.push(mkScenario('AML019-V09', 'violation', 'insufficient_intermediate_hop_quorum',
      'Intermediate bridge hop 1 carries 2 signatures below threshold 3', c))
  }
  { // V10 equivocating intermediate hop / slashed signer
    const c = base()
    c.hops[1].nonEquivocation = false
    syncViews(c)
    scenarios.push(mkScenario('AML019-V10', 'violation', 'equivocating_intermediate_hop',
      'Intermediate bridge hop 1 is equivocating (non-equivocation flag false)', c))
  }

  // A3: joint consistency
  { // V11 hop chain broken: inbound digest mismatch
    const c = base()
    c.hops[1].inboundDigest = 799
    syncViews(c)
    scenarios.push(mkScenario('AML019-V11', 'violation', 'transitive_hop_chain_broken',
      'Intermediate hop 1 claims inbound digest 799 while hop 0 produced 701 (broken transitive chain)', c))
  }
  { // V12 cross-view divergence
    const c = base()
    c.hopsB = c.hopsB.map(h => ({ ...h }))
    c.hopsB[1].destAnchorHash = 777
    scenarios.push(mkScenario('AML019-V12', 'violation', 'cross_view_transitive_path_divergence',
      'Path verifier views disagree on the shard-B anchor hash of hop 1 (501 vs 777)', c))
  }

  // A4: binding / ledger
  { // V13 intermediate hop binds stale shard-B anchor hash
    const c = base()
    c.hops[1].destAnchorHash = 499
    syncViews(c)
    scenarios.push(mkScenario('AML019-V13', 'violation', 'stale_terminal_anchor_hash',
      'Hop 1 references stale pre-compaction shard-B anchor hash 499', c))
  }
  { // V14 path seal commits only the terminal hop digest (non-inductive seal)
    const c = base()
    c.pathSeal.sealedPathDigest = 702
    syncViews(c)
    scenarios.push(mkScenario('AML019-V14', 'violation', 'non_inductive_path_seal_digest',
      'Path seal commits only terminal hop digest 702 instead of the inductive fold over all hops', c))
  }

  // A1: label join
  { // V15 slashed intermediate hop signer
    const c = base()
    c.hops[1].signerSlashed = true
    syncViews(c)
    scenarios.push(mkScenario('AML019-V15', 'violation', 'slashed_intermediate_hop_signer',
      'Intermediate bridge hop 1 is signed by a slashed shard-M signer', c))
  }

  return scenarios
}
