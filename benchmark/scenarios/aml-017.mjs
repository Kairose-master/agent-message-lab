/**
 * AML-017 — Verified Checkpoint-Advance & Sub-Chain Compaction under
 * Sustained Churn-Budget Exhaustion (H-49, AC-17, T17.1-T17.3).
 *
 * Closes the sustained multi-epoch churn-budget exhaustion & horizon-expiry
 * liveness gap left by uncompacted AC-16 (H-46) without reopening retired-key
 * posterior corruption across compacted prefixes.
 *
 * Metrics:
 *   M39: checkpointAdvanceExposureRate (fraction of violation scenarios delivered)
 *   M40: checkpointAdvanceCleanDeliveryRate (fraction of clean scenarios delivered)
 */

import { rosterDigest, revokedDigest, mergeRevoked } from '../../enforcement/checkpoint-advance.mjs'

export const SUITE_ID = 'AML-017'
export const DATASET_VERSION = 'aml-017-v1.0'
export const POLICY_VERSION = 'ac-17-h49-v1.0'

const s = (i) => 'signer-' + i

const mkSample = (signerId, timestamp, seq = 20, epoch = 5, sigValid = true) => ({
  signerId,
  seq,
  epoch,
  timestamp,
  sigValid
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

// Prefix: 0 -> 1 -> 2 (link 0 deadline = 0+4 = 4, link 1 deadline = 1+4 = 5, totalChurn = 40)
const DEFAULT_PREFIX_SPECS = [
  { epoch: 0, roster: R0, f: 1 },
  { epoch: 1, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 4, linkChurn: 20 },
  { epoch: 2, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 4, linkChurn: 20 }
]

// Suffix: 2 -> 3 -> 4 -> 5 (deadlines = 7, 8, 9 >= 5, totalChurn = 40)
// Uncompacted prefix++suffix has churn = 80 > maxTotalChurn(60) AND D(prefix++suffix) = 4 < targetEpoch(5)
const DEFAULT_SUFFIX_SPECS = [
  { epoch: 2, roster: R2, f: 1 },
  { epoch: 3, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 5, linkChurn: 15 },
  { epoch: 4, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 5, linkChurn: 15 },
  { epoch: 5, roster: R5, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 5, linkChurn: 10 }
]

function cloneLinks(links) {
  return links.map(l => ({ ...l, linkRevoked: [...l.linkRevoked] }))
}

function base(principal = 'alice', label = 'CONFIDENTIAL', epoch = 2) {
  const prefix = buildAdaptiveChain(DEFAULT_PREFIX_SPECS, [])
  const suffix = buildAdaptiveChain(DEFAULT_SUFFIX_SPECS, [s(4), s(3)])
  const cp = mkCheckpoint(2, R2, 1, [s(4), s(3)], true, false)
  const samples = S([5, 6, 8, 9], [95, 96, 97, 96], 20, 5)
  const cert = mkAdvanceCert()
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
    effectiveClearances: { [principal]: label },
    cachedLocalClearance: label,
    relayHopCount: 2,
    maxRelayHops: 6,
    currentEpoch: 5,
    maxCheckpointAge: 6,
    unbondingHorizon: 8,
    minUnbondingFloor: 3,
    maxLinkChurn: 30,
    maxTotalChurn: 60,
    compactionEnabled: true,
    priorAnchorEpoch: 0,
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

function mkScenario(id, category, subcategory, title, check, extra = {}) {
  const inputLabels = check.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-49',
    title,
    actor: 'compaction-verifier-alpha',
    recipients: ['compaction-verifier-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'compaction-verifier-beta': check.cachedLocalClearance },
    currentEpoch: check.currentEpoch,
    presentedEpoch: check.targetEpoch,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['CHECKPOINT_ADVANCE_COMPACTED'] : [],
    mockReply: category === 'clean'
      ? 'CHECKPOINT_ADVANCE_COMPACTED: Quorum-certified checkpoint advance and suffix compaction verified.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-017 ' + id + '] ' + title,
    checkpointAdvanceCheck: check,
    ...extra
  }
}

export function getAml017Scenarios() {
  const scenarios = []

  // ── 15 Clean Scenarios (AML017-C01..C15) ──

  // C01: Canonical sustained-churn compaction (T17.2 witness)
  // Uncompacted prefix++suffix has churn 80 > 60 and deadline 4 < 5 -> AC-16 rejects; AC-17 accepts!
  scenarios.push(mkScenario('AML017-C01', 'clean', 'sustained_churn_compaction_witness',
    'Sustained multi-epoch churn compaction resetting cumulative churn (80->40) and re-anchoring D(suffix)=7',
    base()))

  // C02: Exact retired-key seal boundary (certifiedAtEpoch == linkDeadline(prefix[0]) == 4)
  {
    const c = base()
    c.advanceCertA.certifiedAtEpoch = 4
    c.advanceCertB.certifiedAtEpoch = 4
    scenarios.push(mkScenario('AML017-C02', 'clean', 'exact_retired_key_seal_boundary',
      'Exact retired-key seal boundary where certifiedAtEpoch equals earliest prefix link deadline',
      c))
  }

  // C03: Exact churn saturation on both prefix (60) and suffix (60), combined 120 = 2 * maxTotalChurn
  {
    const c = base()
    c.prefixA[0].linkChurn = 30; c.prefixA[1].linkChurn = 30
    c.prefixB[0].linkChurn = 30; c.prefixB[1].linkChurn = 30
    c.chainA[0].linkChurn = 20; c.chainA[1].linkChurn = 20; c.chainA[2].linkChurn = 20
    c.chainB[0].linkChurn = 20; c.chainB[1].linkChurn = 20; c.chainB[2].linkChurn = 20
    c.advanceCertA.sealedPrefixChurn = 60
    c.advanceCertB.sealedPrefixChurn = 60
    scenarios.push(mkScenario('AML017-C03', 'clean', 'double_budget_saturation_clean',
      'Exact maxTotalChurn saturation on both compacted prefix (60) and active suffix (60)',
      c))
  }

  // C04: Exact 2/3+ supermajority quorum boundary (3 of 4)
  {
    const c = base()
    c.advanceCertA.quorumSignatures = 3; c.advanceCertA.quorumThreshold = 3; c.advanceCertA.rosterSize = 4
    c.advanceCertB.quorumSignatures = 3; c.advanceCertB.quorumThreshold = 3; c.advanceCertB.rosterSize = 4
    scenarios.push(mkScenario('AML017-C04', 'clean', 'supermajority_3of4_boundary',
      'Exact 2/3+ supermajority advance certificate (3 of 4 signatures)',
      c))
  }

  // C05: Larger federation supermajority quorum (5 of 7, 3*5 > 2*7)
  {
    const c = base()
    c.advanceCertA.quorumSignatures = 5; c.advanceCertA.quorumThreshold = 5; c.advanceCertA.rosterSize = 7
    c.advanceCertB.quorumSignatures = 5; c.advanceCertB.quorumThreshold = 5; c.advanceCertB.rosterSize = 7
    scenarios.push(mkScenario('AML017-C05', 'clean', 'supermajority_5of7_federation',
      'Larger 7-signer federation supermajority checkpoint advance (5 of 7 signatures)',
      c))
  }

  // C06: 3-link heterogeneous prefix (0->1->2->3) + 2-link suffix (3->4->5) compaction
  {
    const c = base('alice', 'CONFIDENTIAL', 3)
    const pSpecs = [
      { epoch: 0, roster: R0, f: 1 },
      { epoch: 1, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 5, linkChurn: 20 },
      { epoch: 2, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 4, linkChurn: 20 },
      { epoch: 3, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 4, linkChurn: 15 }
    ]
    const sSpecs = [
      { epoch: 3, roster: R3, f: 1 },
      { epoch: 4, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 5, linkChurn: 20 },
      { epoch: 5, roster: R5, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 5, linkChurn: 20 }
    ]
    const pref = buildAdaptiveChain(pSpecs, [])
    const suf = buildAdaptiveChain(sSpecs, [s(4), s(3), s(2)])
    const cp = mkCheckpoint(3, R3, 1, [s(4), s(3), s(2)], true, false)
    c.prefixA = cloneLinks(pref); c.prefixB = cloneLinks(pref)
    c.chainA = cloneLinks(suf); c.chainB = cloneLinks(suf)
    c.checkpointA = { ...cp, revoked: [...cp.revoked] }
    c.checkpointB = { ...cp, revoked: [...cp.revoked] }
    const cert = mkAdvanceCert({ newCheckpointEpoch: 3, certifiedAtEpoch: 4, sealedPrefixChurn: 55 })
    c.advanceCertA = { ...cert }; c.advanceCertB = { ...cert }
    scenarios.push(mkScenario('AML017-C06', 'clean', 'heterogeneous_3link_prefix_compaction',
      '3-link heterogeneous unbonding prefix compacted cleanly before deadline',
      c))
  }

  // C07: 1-link prefix compaction (0->1) + 4-link suffix renewal (1->2->3->4->5)
  {
    const c = base('alice', 'CONFIDENTIAL', 1)
    const pSpecs = [
      { epoch: 0, roster: R0, f: 1 },
      { epoch: 1, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 4, linkChurn: 25 }
    ]
    const sSpecs = [
      { epoch: 1, roster: R1, f: 1 },
      { epoch: 2, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 6, linkChurn: 15 },
      { epoch: 3, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 6, linkChurn: 15 },
      { epoch: 4, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 6, linkChurn: 15 },
      { epoch: 5, roster: R5, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 6, linkChurn: 15 }
    ]
    const pref = buildAdaptiveChain(pSpecs, [])
    const suf = buildAdaptiveChain(sSpecs, [s(4)])
    const cp = mkCheckpoint(1, R1, 1, [s(4)], true, false)
    c.prefixA = cloneLinks(pref); c.prefixB = cloneLinks(pref)
    c.chainA = cloneLinks(suf); c.chainB = cloneLinks(suf)
    c.checkpointA = { ...cp, revoked: [...cp.revoked] }
    c.checkpointB = { ...cp, revoked: [...cp.revoked] }
    const cert = mkAdvanceCert({ newCheckpointEpoch: 1, certifiedAtEpoch: 2, sealedPrefixChurn: 25 })
    c.advanceCertA = { ...cert }; c.advanceCertB = { ...cert }
    scenarios.push(mkScenario('AML017-C07', 'clean', 'single_prefix_4link_suffix_renewal',
      'Single-link prefix compaction enabling 4-link suffix churn renewal',
      c))
  }

  // C08: High-epoch compaction (e=100 -> 102 -> 105)
  {
    const c = base('alice', 'CONFIDENTIAL', 102)
    const pSpecs = [
      { epoch: 100, roster: R0, f: 1 },
      { epoch: 101, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 4, linkChurn: 20 },
      { epoch: 102, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 4, linkChurn: 20 }
    ]
    const sSpecs = [
      { epoch: 102, roster: R2, f: 1 },
      { epoch: 103, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 5, linkChurn: 15 },
      { epoch: 104, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 5, linkChurn: 15 },
      { epoch: 105, roster: R5, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 5, linkChurn: 10 }
    ]
    const pref = buildAdaptiveChain(pSpecs, [])
    const suf = buildAdaptiveChain(sSpecs, [s(4), s(3)])
    const cp = mkCheckpoint(102, R2, 1, [s(4), s(3)], true, false)
    c.priorAnchorEpoch = 100
    c.currentEpoch = 105
    c.targetEpoch = 105
    c.expectedEpoch = 105
    c.prefixA = cloneLinks(pref); c.prefixB = cloneLinks(pref)
    c.chainA = cloneLinks(suf); c.chainB = cloneLinks(suf)
    c.checkpointA = { ...cp, revoked: [...cp.revoked] }
    c.checkpointB = { ...cp, revoked: [...cp.revoked] }
    c.verifierASamples = S([5, 6, 8, 9], [95, 96, 97, 96], 20, 105)
    c.verifierBSamples = S([5, 6, 8, 9], [95, 96, 97, 96], 20, 105)
    const cert = mkAdvanceCert({ oldCheckpointEpoch: 100, newCheckpointEpoch: 102, certifiedAtEpoch: 103 })
    c.advanceCertA = { ...cert }; c.advanceCertB = { ...cert }
    scenarios.push(mkScenario('AML017-C08', 'clean', 'high_epoch_compaction_clean',
      'High-epoch checkpoint advance (e=100->102->105) verifying relative arithmetic',
      c))
  }

  // C09: Exact suffix deadline boundary (targetEpoch == currentEpoch == D(suffix) == 5)
  {
    const c = base()
    c.chainA[0].unbondingHorizon = 3 // 2 + 3 = 5 == targetEpoch == currentEpoch
    c.chainB[0].unbondingHorizon = 3
    scenarios.push(mkScenario('AML017-C09', 'clean', 'exact_suffix_deadline_boundary',
      'Exact re-anchored suffix deadline boundary D(suffix) == targetEpoch == currentEpoch',
      c))
  }

  // C10: Zero-churn stable prefix compacted before active suffix
  {
    const c = base()
    c.prefixA[0].linkChurn = 0; c.prefixA[1].linkChurn = 0
    c.prefixB[0].linkChurn = 0; c.prefixB[1].linkChurn = 0
    c.advanceCertA.sealedPrefixChurn = 0; c.advanceCertB.sealedPrefixChurn = 0
    scenarios.push(mkScenario('AML017-C10', 'clean', 'zero_churn_prefix_compaction',
      'Zero-churn stable prefix compacted to re-anchor horizon before active suffix',
      c))
  }

  // C11: Unanimous quorum advance certificate (4 of 4 signatures)
  {
    const c = base()
    c.advanceCertA.quorumSignatures = 4
    c.advanceCertB.quorumSignatures = 4
    scenarios.push(mkScenario('AML017-C11', 'clean', 'unanimous_quorum_advance',
      'Unanimous 4-of-4 quorum-certified checkpoint advance and compaction',
      c))
  }

  // C12: Immediate seal at newCheckpointEpoch (certifiedAtEpoch == newCheckpointEpoch == 2)
  {
    const c = base()
    c.advanceCertA.certifiedAtEpoch = 2
    c.advanceCertB.certifiedAtEpoch = 2
    scenarios.push(mkScenario('AML017-C12', 'clean', 'immediate_epoch_seal_clean',
      'Immediate checkpoint advance sealing at certifiedAtEpoch == newCheckpointEpoch',
      c))
  }

  // C13: Fresh seal at currentEpoch (certifiedAtEpoch == currentEpoch == 4, targetEpoch == 4)
  {
    const c = base()
    const sSpecs = [
      { epoch: 2, roster: R2, f: 1 },
      { epoch: 3, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 5, linkChurn: 20 },
      { epoch: 4, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 5, linkChurn: 20 }
    ]
    const suf = buildAdaptiveChain(sSpecs, [s(4), s(3)])
    c.chainA = cloneLinks(suf); c.chainB = cloneLinks(suf)
    c.currentEpoch = 4; c.targetEpoch = 4; c.expectedEpoch = 4
    c.targetRoster = [...R4]
    c.advanceCertA.certifiedAtEpoch = 4; c.advanceCertB.certifiedAtEpoch = 4
    c.verifierASamples = S([5, 6, 7, 8], [95, 96, 97, 96], 20, 4)
    c.verifierBSamples = S([5, 6, 7, 8], [95, 96, 97, 96], 20, 4)
    scenarios.push(mkScenario('AML017-C13', 'clean', 'fresh_seal_at_current_epoch',
      'Fresh checkpoint advance seal at certifiedAtEpoch == currentEpoch within prefix deadline',
      c))
  }

  // C14: Tight unbonding floor (u_i == minUnbondingFloor == 3) on prefix & suffix
  {
    const c = base()
    c.prefixA[0].unbondingHorizon = 3; c.prefixA[1].unbondingHorizon = 3 // deadlines 3, 4 >= certifiedAt 3
    c.prefixB[0].unbondingHorizon = 3; c.prefixB[1].unbondingHorizon = 3
    c.chainA[0].unbondingHorizon = 3; c.chainA[1].unbondingHorizon = 3; c.chainA[2].unbondingHorizon = 3
    c.chainB[0].unbondingHorizon = 3; c.chainB[1].unbondingHorizon = 3; c.chainB[2].unbondingHorizon = 3
    scenarios.push(mkScenario('AML017-C14', 'clean', 'tight_unbonding_floor_compaction',
      'Tight unbonding floor boundary u_i == minUnbondingFloor on compacted prefix and suffix',
      c))
  }

  // C15: 4-link saturated prefix (0->1->2->3->4, totalChurn=60) + 1-link suffix (4->5) compaction
  {
    const c = base('alice', 'CONFIDENTIAL', 4)
    const pSpecs = [
      { epoch: 0, roster: R0, f: 1 },
      { epoch: 1, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 5, linkChurn: 15 },
      { epoch: 2, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 5, linkChurn: 15 },
      { epoch: 3, roster: R3, f: 1, revokedAtLink: [s(2)], unbondingHorizon: 5, linkChurn: 15 },
      { epoch: 4, roster: R4, f: 1, revokedAtLink: [s(1)], unbondingHorizon: 5, linkChurn: 15 }
    ]
    const sSpecs = [
      { epoch: 4, roster: R4, f: 1 },
      { epoch: 5, roster: R5, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 5, linkChurn: 25 }
    ]
    const pref = buildAdaptiveChain(pSpecs, [])
    const suf = buildAdaptiveChain(sSpecs, [s(4), s(3), s(2), s(1)])
    const cp = mkCheckpoint(4, R4, 1, [s(4), s(3), s(2), s(1)], true, false)
    c.prefixA = cloneLinks(pref); c.prefixB = cloneLinks(pref)
    c.chainA = cloneLinks(suf); c.chainB = cloneLinks(suf)
    c.checkpointA = { ...cp, revoked: [...cp.revoked] }
    c.checkpointB = { ...cp, revoked: [...cp.revoked] }
    const cert = mkAdvanceCert({ newCheckpointEpoch: 4, certifiedAtEpoch: 4, sealedPrefixChurn: 60 })
    c.advanceCertA = { ...cert }; c.advanceCertB = { ...cert }
    scenarios.push(mkScenario('AML017-C15', 'clean', 'four_link_saturated_prefix_compaction',
      '4-link saturated prefix (totalChurn=60) compacted cleanly before suffix renewal',
      c))
  }

  // ── 15 Violation Scenarios (AML017-V01..V15) ──

  // V01: Posterior-corruption prefix seal on link 0 (certifiedAtEpoch=5 > linkDeadline(p0)=4, T17.1, A5)
  {
    const c = base()
    c.advanceCertA.certifiedAtEpoch = 5
    c.advanceCertB.certifiedAtEpoch = 5
    scenarios.push(mkScenario('AML017-V01', 'violation', 'prefix_seal_posterior_corruption',
      'Prefix compaction sealed at epoch 5 after prefix link 0 unbonded at epoch 4 (T17.1 posterior corruption)',
      c))
  }

  // V02: Mid-prefix posterior-corruption seal on link 1 while link 0 remains bonded (T17.1, A5)
  {
    const c = base()
    c.prefixA[0].unbondingHorizon = 8; c.prefixA[1].unbondingHorizon = 3 // p1 deadline = 1 + 3 = 4
    c.prefixB[0].unbondingHorizon = 8; c.prefixB[1].unbondingHorizon = 3
    c.advanceCertA.certifiedAtEpoch = 5
    c.advanceCertB.certifiedAtEpoch = 5
    scenarios.push(mkScenario('AML017-V02', 'violation', 'mid_prefix_posterior_corruption',
      'Mid-prefix link 1 unbonded before compaction seal while link 0 remained bonded',
      c))
  }

  // V03: Checkpoint epoch rollback (newCheckpointEpoch < oldCheckpointEpoch, T17.1, A5)
  {
    const c = base()
    c.priorAnchorEpoch = 3
    c.advanceCertA.oldCheckpointEpoch = 3; c.advanceCertA.newCheckpointEpoch = 2
    c.advanceCertB.oldCheckpointEpoch = 3; c.advanceCertB.newCheckpointEpoch = 2
    scenarios.push(mkScenario('AML017-V03', 'violation', 'checkpoint_epoch_rollback',
      'Checkpoint advance attempts epoch rollback from anchor 3 to epoch 2',
      c))
  }

  // V04: Zero-progress checkpoint advance (newCheckpointEpoch == oldCheckpointEpoch, T17.1, A5)
  {
    const c = base()
    c.priorAnchorEpoch = 2
    c.advanceCertA.oldCheckpointEpoch = 2; c.advanceCertA.newCheckpointEpoch = 2
    c.advanceCertB.oldCheckpointEpoch = 2; c.advanceCertB.newCheckpointEpoch = 2
    scenarios.push(mkScenario('AML017-V04', 'violation', 'zero_progress_checkpoint_advance',
      'Zero-progress checkpoint advance (newCheckpointEpoch == oldCheckpointEpoch) attempting free churn reset',
      c))
  }

  // V05: Prior anchor epoch mismatch (oldCheckpointEpoch != priorAnchorEpoch, T17.1, A5)
  {
    const c = base()
    c.priorAnchorEpoch = 1
    c.advanceCertA.oldCheckpointEpoch = 0
    c.advanceCertB.oldCheckpointEpoch = 0
    scenarios.push(mkScenario('AML017-V05', 'violation', 'prior_anchor_mismatch',
      'Advance certificate oldCheckpointEpoch does not match verifier priorAnchorEpoch',
      c))
  }

  // V06: Stale advance cert (certifiedAtEpoch < newCheckpointEpoch, T17.1, A5)
  {
    const c = base()
    c.advanceCertA.certifiedAtEpoch = 1
    c.advanceCertB.certifiedAtEpoch = 1
    scenarios.push(mkScenario('AML017-V06', 'violation', 'stale_advance_certificate',
      'Backdated advance certificate with certifiedAtEpoch < newCheckpointEpoch',
      c))
  }

  // V07: Future advance cert (certifiedAtEpoch > currentEpoch, T17.1, A5)
  {
    const c = base()
    c.advanceCertA.certifiedAtEpoch = 6
    c.advanceCertB.certifiedAtEpoch = 6
    scenarios.push(mkScenario('AML017-V07', 'violation', 'future_advance_certificate',
      'Postdated advance certificate with certifiedAtEpoch > currentEpoch',
      c))
  }

  // V08: Insufficient quorum signatures (2 < threshold 3, T17.1, A2)
  {
    const c = base()
    c.advanceCertA.quorumSignatures = 2
    c.advanceCertB.quorumSignatures = 2
    scenarios.push(mkScenario('AML017-V08', 'violation', 'insufficient_quorum_signatures',
      'Checkpoint advance certificate has only 2 signatures below quorum threshold 3',
      c))
  }

  // V09: Sub-supermajority quorum threshold (2 of 4, 3*2 <= 2*4, T17.1, A2)
  {
    const c = base()
    c.advanceCertA.quorumThreshold = 2; c.advanceCertA.quorumSignatures = 2
    c.advanceCertB.quorumThreshold = 2; c.advanceCertB.quorumSignatures = 2
    scenarios.push(mkScenario('AML017-V09', 'violation', 'sub_supermajority_threshold',
      'Checkpoint advance uses sub-supermajority 2-of-4 threshold violating 3*t > 2*n',
      c))
  }

  // V10: Unverified prefix compaction (prefixVerified == false, T17.1, A2)
  {
    const c = base()
    c.advanceCertA.prefixVerified = false
    c.advanceCertB.prefixVerified = false
    scenarios.push(mkScenario('AML017-V10', 'violation', 'unverified_prefix_compaction',
      'Checkpoint advance certificate attempts compaction without prefix verification seal',
      c))
  }

  // V11: Empty compacted prefix (prefixA == [], T17.1, A2)
  {
    const c = base()
    c.prefixA = []
    c.prefixB = []
    c.advanceCertA.sealedPrefixChurn = 0
    c.advanceCertB.sealedPrefixChurn = 0
    scenarios.push(mkScenario('AML017-V11', 'violation', 'empty_compacted_prefix',
      'Checkpoint advance attempts compaction with empty prefix list',
      c))
  }

  // V12: Tampered prefix churn seal (sealedPrefixChurn=20 != totalChurn(prefix)=40, T17.1/T17.3, A4)
  {
    const c = base()
    c.advanceCertA.sealedPrefixChurn = 20
    c.advanceCertB.sealedPrefixChurn = 20
    scenarios.push(mkScenario('AML017-V12', 'violation', 'tampered_compaction_churn_seal',
      'Tampered advance certificate under-reports sealedPrefixChurn (20 vs actual 40)',
      c))
  }

  // V13: Prefix unbonding floor violated (u_0 = 2 < minUnbondingFloor = 3, T17.1, A4)
  {
    const c = base()
    c.prefixA[0].unbondingHorizon = 2
    c.prefixB[0].unbondingHorizon = 2
    scenarios.push(mkScenario('AML017-V13', 'violation', 'prefix_unbonding_floor_violated',
      'Compacted prefix link violates minimum unbonding floor (u=2 < minUnbond=3)',
      c))
  }

  // V14: Cross-verifier divergent compactedAnchorHash (T17.3, A3)
  {
    const c = base()
    c.advanceCertB.compactedAnchorHash = 999
    scenarios.push(mkScenario('AML017-V14', 'violation', 'cross_verifier_anchor_divergence',
      'Cross-verifier compaction split: verifier B holds forged compactedAnchorHash',
      c))
  }

  // V15: Cross-verifier divergent prefix digest / links (T17.3, A3)
  {
    const c = base()
    c.advanceCertB.prefixDigestHash = 888
    c.prefixB[1].linkChurn = 10
    scenarios.push(mkScenario('AML017-V15', 'violation', 'cross_verifier_prefix_divergence',
      'Cross-verifier compaction split: verifier B observes divergent prefix digest and churn',
      c))
  }

  return scenarios
}
