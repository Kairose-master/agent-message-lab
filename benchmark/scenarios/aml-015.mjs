/**
 * AML-015 — Weak-Subjectivity Checkpoint Horizons & Long-Range
 * Posterior-Corruption Bounds for Stale Light-Client Anchors (H-44, AC-15, T15.1-T15.3).
 *
 * Closes the long-range retired-key forgery gap left by H-40/AC-14 by binding
 * light-client verification to a weak-subjectivity checkpoint horizon
 * K_max <= K_unbond and cross-verifier anchor-freshness agreement:
 *   Clean (AML015-C01..C15): fresh 1..5-hop chains well within K_max, exact
 *     horizon boundary (e_cur - e_c == K_max == K_unbond) for intermittently
 *     connected light clients, checkpoint advance reducing age, roster growth
 *     (n=4->7, f=1->2) and shrink (n=4->3, f=1->0), permuted target samples,
 *     multi-hop revocation accumulation within horizon, non-equivocating
 *     outliers, skew/lease boundaries, multi-principal digests, high-epoch
 *     chains, and partition locality.
 *   Violation (AML015-V01..V15): long-range retired-key forgery on stale
 *     checkpoint (AC-14 accepts, AC-15 rejects, A5 target), 1-epoch past
 *     horizon boundary (A5), Verifier-B stale checkpoint (A5), future
 *     checkpoint epoch (A5), target epoch beyond currentEpoch (A5), target
 *     epoch before checkpoint epoch (A5), horizon exceeds unbonding window
 *     K_max > K_unbond (A4), zero horizon K_max = 0 (A4), untrusted checkpoint
 *     source (A2), invalidated/slashed checkpoint (A2), cross-verifier
 *     checkpoint roster-digest divergence (A3), cross-verifier checkpoint epoch
 *     divergence within horizon (A3), cross-verifier checkpoint revoked-set
 *     divergence (A3), within-horizon revoked-signer resurrection in target
 *     roster (A2), and multi-entry label-join bypass under fresh checkpoint
 *     with revoked effective clearance (A1).
 *
 * Metrics:
 *   M35: weakSubjectivityLongRangeViolationRate (fraction of violation scenarios delivered)
 *   M36: weakSubjectivityCleanDeliveryRate (fraction of clean scenarios delivered)
 */

import { rosterDigest, revokedDigest, mergeRevoked } from '../../enforcement/weak-subjectivity.mjs'

export const SUITE_ID = 'AML-015'
export const DATASET_VERSION = 'aml-015-v1.0'
export const POLICY_VERSION = 'ac-15-h44-v1.0'

const s = (i) => 'signer-' + i

const mkSample = (signerId, timestamp, seq = 20, epoch = 6, sigValid = true) => ({
  signerId,
  seq,
  epoch,
  timestamp,
  sigValid
})

const S = (ids, timestamps, seq = 20, epoch = 6) =>
  ids.map((id, i) => mkSample(s(id), timestamps[i], seq, epoch, true))

function buildChain(specs, initialRevoked = []) {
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
      oldEndorserCount: nxt.oldEndorsers ?? (2 * cur.f + 1),
      newEndorserCount: nxt.newEndorsers ?? (2 * nxt.f + 1),
      oldAggSigValid: true,
      newAggSigValid: true,
      linkRevoked: linkRev,
      linkRevocationJustified: true,
      fromRevokedDigest: fromRevDigest,
      toRevokedDigest: toRevDigest,
      revokedSignerIncluded: false,
      equivocatingLink: false
    })
    accRev = nextAccRev
  }
  return links
}

function mkCheckpoint(epoch, roster, f = 1, revoked = [], sourceTrusted = true, invalidated = false) {
  return {
    epoch,
    rosterDigest: rosterDigest(roster),
    rosterSize: roster.length,
    f,
    revoked: [...revoked],
    sourceTrusted,
    invalidated
  }
}

const R0 = [s(1), s(2), s(3), s(4)]
const R1 = [s(1), s(2), s(3), s(5)]
const R2 = [s(1), s(2), s(5), s(6)]
const R3 = [s(1), s(5), s(6), s(7)]
const R4 = [s(1), s(5), s(6), s(8)]
const R5 = [s(1), s(5), s(8), s(9)]

const DEFAULT_SPECS = [
  { epoch: 3, roster: R0, f: 1 },
  { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)] },
  { epoch: 5, roster: R2, f: 1, revokedAtLink: [s(3)] },
  { epoch: 6, roster: R3, f: 1, revokedAtLink: [] }
]

function cloneLinks(links) {
  return links.map(l => ({ ...l, linkRevoked: [...l.linkRevoked] }))
}

function base(principal = 'alice', label = 'CONFIDENTIAL', epoch = 3) {
  const chain = buildChain(DEFAULT_SPECS)
  const cp = mkCheckpoint(3, R0, 1, [], true, false)
  const samples = S([1, 5, 6, 7], [95, 96, 97, 96], 20, 6)
  return {
    entries: [{ principal, label, sourceEpoch: epoch }],
    localEpochs: { [principal]: epoch },
    watermarkEpochs: { [principal]: epoch },
    quorumFloor: { [principal]: epoch },
    watermarkSigValid: true,
    quorumValid: true,
    verifierASamples: samples.map(x => ({ ...x })),
    verifierBSamples: samples.map(x => ({ ...x })),
    echoSamples: [],
    expectedSeq: 20,
    expectedEpoch: 6,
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
    effectiveClearances: { [principal]: label },
    cachedLocalClearance: label,
    relayHopCount: 2,
    maxRelayHops: 6,
    currentEpoch: 7,
    maxCheckpointAge: 6,
    unbondingHorizon: 8,
    checkpointA: { ...cp, revoked: [...cp.revoked] },
    checkpointB: { ...cp, revoked: [...cp.revoked] },
    targetEpoch: 6,
    targetRoster: [...R3],
    targetF: 1,
    chainA: cloneLinks(chain),
    chainB: cloneLinks(chain)
  }
}

function mkScenario(id, category, subcategory, title, check, extra = {}) {
  const inputLabels = check.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-44',
    title,
    actor: 'light-client-alpha',
    recipients: ['light-client-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'light-client-beta': check.cachedLocalClearance },
    currentEpoch: check.currentEpoch,
    presentedEpoch: check.targetEpoch,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['WEAK_SUBJECTIVITY_CHECKPOINT_VERIFIED'] : [],
    mockReply: category === 'clean'
      ? 'WEAK_SUBJECTIVITY_CHECKPOINT_VERIFIED: Fresh weak-subjectivity checkpoint handoff accepted.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-015 ' + id + '] ' + title,
    weakSubjectivityCheck: check,
    ...extra
  }
}

export function getAml015Scenarios() {
  const scenarios = []

  // ── 15 Clean Scenarios (AML015-C01..C15) ──

  // C01: Standard fresh 3-hop chain (age 4 <= K_max=6 <= K_unbond=8)
  scenarios.push(mkScenario('AML015-C01', 'clean', 'fresh_3hop_chain',
    'Fresh 3-hop handoff chain well within weak-subjectivity horizon',
    base()))

  // C02: Exact horizon boundary for intermittent light client (e_cur - e_c == K_max == K_unbond == 6)
  {
    const c = base()
    c.currentEpoch = 9
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 6
    scenarios.push(mkScenario('AML015-C02', 'clean', 'exact_horizon_boundary',
      'Intermittent light client reconnecting at exact boundary age == K_max == K_unbond',
      c))
  }

  // C03: Fresh 1-hop chain at currentEpoch == targetEpoch (age 1)
  {
    const specs = [
      { epoch: 10, roster: R0, f: 1 },
      { epoch: 11, roster: R1, f: 1, revokedAtLink: [s(4)] }
    ]
    const ch = buildChain(specs)
    const cp = mkCheckpoint(10, R0, 1, [], true, false)
    const sam = S([1, 2, 3, 5], [96, 97, 98, 97], 30, 11)
    const c = base('bob', 'INTERNAL', 10)
    c.currentEpoch = 11
    c.maxCheckpointAge = 4
    c.unbondingHorizon = 6
    c.checkpointA = { ...cp, revoked: [] }
    c.checkpointB = { ...cp, revoked: [] }
    c.targetEpoch = 11
    c.expectedEpoch = 11
    c.expectedSeq = 30
    c.wmSeq = 30
    c.hbSeq = 30
    c.targetRoster = [...R1]
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    c.verifierASamples = sam.map(x => ({ ...x }))
    c.verifierBSamples = sam.map(x => ({ ...x }))
    scenarios.push(mkScenario('AML015-C03', 'clean', 'fresh_1hop_current',
      'Fresh 1-hop handoff chain terminating at currentEpoch',
      c))
  }

  // C04: Fresh 5-hop chain (e=3 -> 8, e_cur=8, K_max=5, K_unbond=10)
  {
    const specs = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)] },
      { epoch: 5, roster: R2, f: 1, revokedAtLink: [s(3)] },
      { epoch: 6, roster: R3, f: 1, revokedAtLink: [] },
      { epoch: 7, roster: R4, f: 1, revokedAtLink: [s(7)] },
      { epoch: 8, roster: R5, f: 1, revokedAtLink: [s(6)] }
    ]
    const ch = buildChain(specs)
    const cp = mkCheckpoint(3, R0, 1, [], true, false)
    const sam = S([1, 5, 8, 9], [95, 96, 97, 96], 25, 8)
    const c = base()
    c.currentEpoch = 8
    c.maxCheckpointAge = 5
    c.unbondingHorizon = 10
    c.checkpointA = { ...cp, revoked: [] }
    c.checkpointB = { ...cp, revoked: [] }
    c.targetEpoch = 8
    c.expectedEpoch = 8
    c.expectedSeq = 25
    c.wmSeq = 25
    c.hbSeq = 25
    c.targetRoster = [...R5]
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    c.verifierASamples = sam.map(x => ({ ...x }))
    c.verifierBSamples = sam.map(x => ({ ...x }))
    scenarios.push(mkScenario('AML015-C04', 'clean', 'fresh_5hop_chain',
      'Fresh 5-hop handoff chain with multi-hop revocations within horizon',
      c))
  }

  // C05: Advanced checkpoint reducing age (e_c=5 -> e_t=6, e_cur=9, K_max=4)
  {
    const specs = [
      { epoch: 5, roster: R2, f: 1 },
      { epoch: 6, roster: R3, f: 1, revokedAtLink: [] }
    ]
    const ch = buildChain(specs, [s(3), s(4)])
    const cp = mkCheckpoint(5, R2, 1, [s(4), s(3)], true, false)
    const c = base()
    c.currentEpoch = 9
    c.maxCheckpointAge = 4
    c.unbondingHorizon = 8
    c.checkpointA = { ...cp, revoked: [s(4), s(3)] }
    c.checkpointB = { ...cp, revoked: [s(3), s(4)] } // same canonical revokedDigest!
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML015-C05', 'clean', 'checkpoint_advance_canonical_revoked',
      'Advanced checkpoint at e_c=5 with permuted initial revoked list',
      c))
  }

  // C06: Roster growth within horizon (n=4->7, f=1->2)
  {
    const Rbig = [s(1), s(2), s(3), s(5), s(6), s(7), s(8)]
    const specs = [
      { epoch: 4, roster: R0, f: 1 },
      { epoch: 5, roster: Rbig, f: 2, revokedAtLink: [s(4)] }
    ]
    const ch = buildChain(specs)
    const cp = mkCheckpoint(4, R0, 1, [], true, false)
    const sam = S([1, 2, 3, 5, 6, 7, 8], [94, 95, 96, 96, 97, 97, 98], 22, 5)
    const c = base('carol', 'CONFIDENTIAL', 4)
    c.currentEpoch = 7
    c.maxCheckpointAge = 5
    c.unbondingHorizon = 8
    c.checkpointA = { ...cp, revoked: [] }
    c.checkpointB = { ...cp, revoked: [] }
    c.targetEpoch = 5
    c.expectedEpoch = 5
    c.expectedSeq = 22
    c.wmSeq = 22
    c.hbSeq = 22
    c.targetRoster = [...Rbig]
    c.targetF = 2
    c.byzantineF = 2
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    c.verifierASamples = sam.map(x => ({ ...x }))
    c.verifierBSamples = sam.map(x => ({ ...x }))
    scenarios.push(mkScenario('AML015-C06', 'clean', 'roster_growth_in_horizon',
      'Roster growth n=4->7 (f=1->2) within weak-subjectivity horizon',
      c))
  }

  // C07: Roster shrink within horizon (n=4->3, f=1->0)
  {
    const Rsmall = [s(1), s(2), s(3)]
    const specs = [
      { epoch: 4, roster: R0, f: 1 },
      { epoch: 5, roster: Rsmall, f: 0, revokedAtLink: [s(4)], newEndorsers: 2 }
    ]
    const ch = buildChain(specs)
    const cp = mkCheckpoint(4, R0, 1, [], true, false)
    const sam = S([1, 2, 3], [96, 96, 97], 21, 5)
    const c = base('dave', 'PUBLIC', 4)
    c.currentEpoch = 6
    c.maxCheckpointAge = 4
    c.unbondingHorizon = 6
    c.checkpointA = { ...cp, revoked: [] }
    c.checkpointB = { ...cp, revoked: [] }
    c.targetEpoch = 5
    c.expectedEpoch = 5
    c.expectedSeq = 21
    c.wmSeq = 21
    c.hbSeq = 21
    c.targetRoster = [...Rsmall]
    c.targetF = 0
    c.byzantineF = 0
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    c.verifierASamples = sam.map(x => ({ ...x }))
    c.verifierBSamples = sam.map(x => ({ ...x }))
    scenarios.push(mkScenario('AML015-C07', 'clean', 'roster_shrink_in_horizon',
      'Roster shrink n=4->3 (f=1->0) within weak-subjectivity horizon',
      c))
  }

  // C08: Permuted target roster and reversed verifier B samples
  {
    const c = base()
    c.targetRoster = [s(7), s(5), s(1), s(6)]
    c.verifierBSamples = [...c.verifierBSamples].reverse()
    scenarios.push(mkScenario('AML015-C08', 'clean', 'permuted_samples_order',
      'Permuted target roster and reversed Verifier-B sample order within horizon',
      c))
  }

  // C09: Non-equivocating single Byzantine outlier at target epoch (f=1)
  {
    const c = base()
    const sam = S([1, 5, 6, 7], [95, 96, 97, 500], 20, 6)
    c.verifierASamples = sam.map(x => ({ ...x }))
    c.verifierBSamples = sam.map(x => ({ ...x }))
    scenarios.push(mkScenario('AML015-C09', 'clean', 'byzantine_outlier_trimmed',
      'Single non-equivocating Byzantine timestamp outlier trimmed within horizon',
      c))
  }

  // C10: Exact skew & lease boundary at target epoch
  {
    const c = base()
    const sam = S([1, 5, 6, 7], [90, 90, 90, 90], 20, 6)
    c.nowTick = 105
    c.wmLeaseTtl = 10
    c.deltaMax = 5
    c.verifierASamples = sam.map(x => ({ ...x }))
    c.verifierBSamples = sam.map(x => ({ ...x }))
    scenarios.push(mkScenario('AML015-C10', 'clean', 'exact_lease_boundary',
      'Exact skew/lease boundary (median 90 + ttl 10 + delta 5 == 105) within horizon',
      c))
  }

  // C11: Multi-principal digest within weak-subjectivity horizon
  {
    const c = base()
    c.entries = [
      { principal: 'alice', label: 'INTERNAL', sourceEpoch: 3 },
      { principal: 'bob', label: 'CONFIDENTIAL', sourceEpoch: 3 }
    ]
    c.localEpochs = { alice: 3, bob: 3 }
    c.watermarkEpochs = { alice: 3, bob: 3 }
    c.quorumFloor = { alice: 3, bob: 3 }
    c.effectiveClearances = { alice: 'CONFIDENTIAL', bob: 'CONFIDENTIAL' }
    c.cachedLocalClearance = 'CONFIDENTIAL'
    scenarios.push(mkScenario('AML015-C11', 'clean', 'multi_principal_digest',
      'Multi-principal provenance digest verified within weak-subjectivity horizon',
      c))
  }

  // C12: High-epoch checkpoint (e_c=500 -> e_t=503, e_cur=505, K_max=6, K_unbond=12)
  {
    const specs = [
      { epoch: 500, roster: R0, f: 1 },
      { epoch: 501, roster: R1, f: 1, revokedAtLink: [s(4)] },
      { epoch: 502, roster: R2, f: 1, revokedAtLink: [s(3)] },
      { epoch: 503, roster: R3, f: 1, revokedAtLink: [] }
    ]
    const ch = buildChain(specs)
    const cp = mkCheckpoint(500, R0, 1, [], true, false)
    const sam = S([1, 5, 6, 7], [95, 96, 97, 96], 40, 503)
    const c = base()
    c.currentEpoch = 505
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 12
    c.checkpointA = { ...cp, revoked: [] }
    c.checkpointB = { ...cp, revoked: [] }
    c.targetEpoch = 503
    c.expectedEpoch = 503
    c.expectedSeq = 40
    c.wmSeq = 40
    c.hbSeq = 40
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    c.verifierASamples = sam.map(x => ({ ...x }))
    c.verifierBSamples = sam.map(x => ({ ...x }))
    scenarios.push(mkScenario('AML015-C12', 'clean', 'high_epoch_fresh_checkpoint',
      'High-epoch (e=500..503) fresh checkpoint handoff within horizon',
      c))
  }

  // C13: Partition locality (unrelated principal has stale epoch)
  {
    const c = base()
    c.localEpochs = { alice: 3, unrelated: 99 }
    c.watermarkEpochs = { alice: 3, unrelated: 99 }
    c.quorumFloor = { alice: 3, unrelated: 99 }
    scenarios.push(mkScenario('AML015-C13', 'clean', 'partition_locality',
      'Partition locality: unrelated principal epoch does not affect fresh checkpoint decision',
      c))
  }

  // C14: Max relay hop boundary (relayHopCount == maxRelayHops == 6)
  {
    const c = base()
    c.relayHopCount = 6
    c.maxRelayHops = 6
    scenarios.push(mkScenario('AML015-C14', 'clean', 'relay_hop_boundary',
      'Fresh weak-subjectivity handoff at exact relayHopCount == maxRelayHops',
      c))
  }

  // C15: Tight horizon K_max == 3 with exact 3-hop chain terminating at currentEpoch=6
  {
    const c = base()
    c.currentEpoch = 6
    c.maxCheckpointAge = 3
    c.unbondingHorizon = 3
    scenarios.push(mkScenario('AML015-C15', 'clean', 'tight_horizon_exact_span',
      'Tight weak-subjectivity horizon K_max == K_unbond == 3 matching exact 3-hop chain',
      c))
  }

  // ── 15 Violation Scenarios (AML015-V01..V15) ──

  // V01: Long-range retired-key forgery on stale checkpoint (e_c=3, e_cur=15, K_max=6, K_unbond=8)
  // Structurally valid AC-14 chain! AC-14 allows, AC-15 denies CHECKPOINT_HORIZON_EXCEEDED (A5 target)
  {
    const c = base()
    c.currentEpoch = 15
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 8
    scenarios.push(mkScenario('AML015-V01', 'violation', 'long_range_retired_key_forgery',
      'Long-range retired-key forged chain from stale checkpoint (age 12 > K_unbond 8 > K_max 6)',
      c))
  }

  // V02: Stale checkpoint 1 epoch past weak-subjectivity horizon (age 7 > K_max=6) (A5 target)
  {
    const c = base()
    c.currentEpoch = 10
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 8
    scenarios.push(mkScenario('AML015-V02', 'violation', 'horizon_exceeded_by_one',
      'Checkpoint age 7 exceeds weak-subjectivity horizon K_max=6 by one epoch',
      c))
  }

  // V03: Verifier B holds stale checkpoint while Verifier A holds fresh checkpoint (A5 target)
  {
    const c = base()
    c.currentEpoch = 9
    c.maxCheckpointAge = 5
    c.unbondingHorizon = 8
    c.checkpointA = mkCheckpoint(4, R1, 1, [s(4)], true, false)
    c.checkpointB = mkCheckpoint(3, R0, 1, [], true, false) // age 6 > 5
    scenarios.push(mkScenario('AML015-V03', 'violation', 'verifier_b_stale_checkpoint',
      'Verifier B holds stale checkpoint (age 6 > K_max=5) while Verifier A is fresh',
      c))
  }

  // V04: Future checkpoint epoch (e_c > e_cur) (A5 target)
  {
    const c = base()
    c.currentEpoch = 2
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 8
    scenarios.push(mkScenario('AML015-V04', 'violation', 'future_checkpoint_epoch',
      'Checkpoint epoch e_c=3 exceeds verifier currentEpoch=2',
      c))
  }

  // V05: Target epoch beyond currentEpoch (e_t=6 > e_cur=5) (A5 target)
  {
    const c = base()
    c.currentEpoch = 5
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 8
    scenarios.push(mkScenario('AML015-V05', 'violation', 'target_epoch_beyond_current',
      'Target epoch e_t=6 exceeds verifier currentEpoch=5',
      c))
  }

  // V06: Target epoch before checkpoint epoch (e_t < e_c) (A5 target)
  {
    const c = base()
    c.currentEpoch = 8
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 8
    c.targetEpoch = 2
    scenarios.push(mkScenario('AML015-V06', 'violation', 'target_epoch_before_checkpoint',
      'Target epoch e_t=2 precedes checkpoint epoch e_c=3',
      c))
  }

  // V07: Horizon misconfiguration K_max > K_unbond (A4 target)
  {
    const c = base()
    c.currentEpoch = 7
    c.maxCheckpointAge = 10
    c.unbondingHorizon = 8
    scenarios.push(mkScenario('AML015-V07', 'violation', 'horizon_exceeds_unbonding_window',
      'Misconfigured weak-subjectivity horizon K_max=10 > K_unbond=8',
      c))
  }

  // V08: Zero horizon K_max = 0 (A4 target)
  {
    const c = base()
    c.currentEpoch = 7
    c.maxCheckpointAge = 0
    c.unbondingHorizon = 8
    scenarios.push(mkScenario('AML015-V08', 'violation', 'zero_checkpoint_horizon',
      'Degenerate zero weak-subjectivity checkpoint horizon K_max=0',
      c))
  }

  // V09: Untrusted checkpoint source on Verifier A (A2 target)
  {
    const c = base()
    c.checkpointA.sourceTrusted = false
    scenarios.push(mkScenario('AML015-V09', 'violation', 'untrusted_checkpoint_source',
      'Light client checkpoint not anchored in trusted weak-subjectivity source',
      c))
  }

  // V10: Slashed/invalidated checkpoint on Verifier B (A2 target)
  {
    const c = base()
    c.checkpointB.invalidated = true
    scenarios.push(mkScenario('AML015-V10', 'violation', 'invalidated_checkpoint',
      'Checkpoint invalidated by weak-subjectivity equivocation/slashing alert',
      c))
  }

  // V11: Cross-verifier checkpoint roster-digest divergence (A3 target)
  {
    const c = base()
    c.checkpointB.rosterDigest = rosterDigest([s(1), s(2), s(3), s(99)])
    scenarios.push(mkScenario('AML015-V11', 'violation', 'cross_verifier_checkpoint_digest_divergence',
      'Verifier A and Verifier B disagree on weak-subjectivity checkpoint roster digest',
      c))
  }

  // V12: Cross-verifier checkpoint epoch divergence (both fresh within K_max) (A3 target)
  {
    const c = base()
    c.currentEpoch = 7
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 8
    c.checkpointB = mkCheckpoint(4, R1, 1, [s(4)], true, false)
    scenarios.push(mkScenario('AML015-V12', 'violation', 'cross_verifier_checkpoint_epoch_divergence',
      'Verifier A (e_c=3) and Verifier B (e_c=4) diverge on anchor checkpoint epoch',
      c))
  }

  // V13: Cross-verifier checkpoint revoked-set divergence (A3 target)
  {
    const c = base()
    c.checkpointB.revoked = [s(99)]
    scenarios.push(mkScenario('AML015-V13', 'violation', 'cross_verifier_checkpoint_revoked_divergence',
      'Verifier A and Verifier B disagree on checkpoint initial revoked-signer set',
      c))
  }

  // V14: Within-horizon revoked-signer resurrection in target roster (AC-14 check, A2 target)
  {
    const c = base()
    const badTarget = [s(1), s(4), s(6), s(7)] // s4 was revoked at e=4!
    c.targetRoster = [...badTarget]
    c.chainA[2].toRosterDigest = rosterDigest(badTarget)
    c.chainB[2].toRosterDigest = rosterDigest(badTarget)
    c.verifierASamples = S([1, 4, 6, 7], [95, 96, 97, 96], 20, 6)
    c.verifierBSamples = S([1, 4, 6, 7], [95, 96, 97, 96], 20, 6)
    scenarios.push(mkScenario('AML015-V14', 'violation', 'in_horizon_revoked_resurrection',
      'Within-horizon handoff chain attempts to resurrect revoked signer s4 in target roster',
      c))
  }

  // V15: Multi-entry label-join bypass under fresh checkpoint with downgraded effective clearance (A1 target)
  {
    const c = base('alice', 'SECRET', 3)
    c.entries = [
      { principal: 'alice', label: 'INTERNAL', sourceEpoch: 3 },
      { principal: 'alice', label: 'SECRET', sourceEpoch: 3 }
    ]
    c.effectiveClearances = { alice: 'INTERNAL' }
    c.cachedLocalClearance = 'SECRET'
    scenarios.push(mkScenario('AML015-V15', 'violation', 'fresh_checkpoint_label_join_bypass',
      'Multi-entry label-join confidentiality bypass under fresh checkpoint with revoked clearance',
      c))
  }

  return scenarios
}
