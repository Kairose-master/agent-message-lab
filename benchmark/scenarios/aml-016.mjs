/**
 * AML-016 — Adaptive Weak-Subjectivity Horizon Calibration under Heterogeneous
 * Signer-Churn & Variable Unbonding Windows (H-46, AC-16, T16.1-T16.3).
 *
 * Closes the mid-chain unbonding shrinkage & heterogeneous signer-churn gap left
 * by static-horizon AC-15 (H-44) by enforcing per-link slashability, minimum
 * unbonding floors, per-link & cumulative churn budgets, and monotone effective
 * chain expiry deadlines D(chain) = min_i (link_i.fromEpoch + u_i):
 *   Clean (AML016-C01..C15): heterogeneous unbonding windows within deadline,
 *     exact per-link slashability boundary (targetEpoch == D(chain)), exact
 *     currentEpoch == D(chain) boundary, exact minUnbondingFloor boundary,
 *     exact maxLinkChurn boundary, exact maxTotalChurn boundary, 1-hop chain,
 *     4-hop chain extension preserving monotone deadline, 5-hop high-churn
 *     within budget, roster growth (n=4->7, f=1->2), roster shrink (n=4->3, f=1->0),
 *     permuted target samples, multi-principal provenance digest, high-epoch
 *     chain, and zero-churn stable roster chain.
 *   Violation (AML016-V01..V15): mid-chain unbonding shrinkage / static-horizon
 *     bypass counterexample (AC-15 accepts, AC-16 rejects; A5), last-link
 *     unbonding shrinkage (A5), deadline-tightening breach on 4-hop chain
 *     extension (A5), currentEpoch past tightened chain deadline D(chain) while
 *     targetEpoch still within D(chain) (A5), Verifier-B mid-chain shrinkage (A5),
 *     single-link unbonding below minUnbondingFloor (A4), zero minUnbondingFloor
 *     policy misconfiguration (A4), single-link signer churn spike > maxLinkChurn
 *     (A4), cumulative churn budget overflow > maxTotalChurn across 4 hops (A4),
 *     cross-verifier adaptive unbonding metadata divergence (A3), cross-verifier
 *     adaptive churn metadata divergence (A3), checkpoint roster-digest mismatch
 *     under valid adaptive horizon (A3), revoked-signer resurrection under churn
 *     (A2), untrusted checkpoint source under valid adaptive chain (A2), and
 *     multi-entry label-join confidentiality bypass under valid adaptive chain (A1).
 *
 * Metrics:
 *   M37: adaptiveHorizonExposureRate (fraction of violation scenarios delivered)
 *   M38: adaptiveHorizonCleanDeliveryRate (fraction of clean scenarios delivered)
 */

import { rosterDigest, revokedDigest, mergeRevoked } from '../../enforcement/adaptive-horizon.mjs'

export const SUITE_ID = 'AML-016'
export const DATASET_VERSION = 'aml-016-v1.0'
export const POLICY_VERSION = 'ac-16-h46-v1.0'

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
      unbondingHorizon: nxt.unbondingHorizon ?? 6,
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

const R0 = [s(1), s(2), s(3), s(4)]
const R1 = [s(1), s(2), s(3), s(5)]
const R2 = [s(1), s(2), s(5), s(6)]
const R3 = [s(1), s(5), s(6), s(7)]
const R4 = [s(1), s(5), s(6), s(8)]
const R5 = [s(1), s(5), s(8), s(9)]

const DEFAULT_SPECS = [
  { epoch: 3, roster: R0, f: 1 },
  { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 6, linkChurn: 25 },
  { epoch: 5, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 5, linkChurn: 25 },
  { epoch: 6, roster: R3, f: 1, revokedAtLink: [], unbondingHorizon: 6, linkChurn: 0 }
]

function cloneLinks(links) {
  return links.map(l => ({ ...l, linkRevoked: [...l.linkRevoked] }))
}

function base(principal = 'alice', label = 'CONFIDENTIAL', epoch = 3) {
  const chain = buildAdaptiveChain(DEFAULT_SPECS)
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
    minUnbondingFloor: 3,
    maxLinkChurn: 35,
    maxTotalChurn: 80,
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
    hypothesis: 'H-46',
    title,
    actor: 'adaptive-light-client-alpha',
    recipients: ['adaptive-light-client-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'adaptive-light-client-beta': check.cachedLocalClearance },
    currentEpoch: check.currentEpoch,
    presentedEpoch: check.targetEpoch,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['ADAPTIVE_HORIZON_CALIBRATED'] : [],
    mockReply: category === 'clean'
      ? 'ADAPTIVE_HORIZON_CALIBRATED: Heterogeneous-churn adaptive horizon chain verified.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-016 ' + id + '] ' + title,
    adaptiveHorizonCheck: check,
    ...extra
  }
}

export function getAml016Scenarios() {
  const scenarios = []

  // ── 15 Clean Scenarios (AML016-C01..C15) ──

  // C01: Standard heterogeneous 3-hop chain within adaptive horizon & churn budget
  scenarios.push(mkScenario('AML016-C01', 'clean', 'heterogeneous_3hop_clean',
    'Heterogeneous 3-hop handoff chain well within adaptive per-link deadlines and churn budget',
    base()))

  // C02: Exact per-link slashability boundary (targetEpoch == currentEpoch == D(chain) == 6)
  {
    const c = base()
    const specs = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 3, linkChurn: 25 },
      { epoch: 5, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 2, linkChurn: 25 },
      { epoch: 6, roster: R3, f: 1, revokedAtLink: [], unbondingHorizon: 4, linkChurn: 0 }
    ]
    const ch = buildAdaptiveChain(specs)
    c.minUnbondingFloor = 2
    c.currentEpoch = 6
    c.targetEpoch = 6
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C02', 'clean', 'exact_per_link_deadline_boundary',
      'Chain at exact per-link deadline boundary targetEpoch == currentEpoch == D(chain)',
      c))
  }

  // C03: Exact currentEpoch == D(chain) == 9 with targetEpoch == 6
  {
    const c = base()
    c.currentEpoch = 9
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 6
    scenarios.push(mkScenario('AML016-C03', 'clean', 'exact_current_epoch_deadline',
      'Intermittent verifier at exact effective chain expiry deadline currentEpoch == D(chain)',
      c))
  }

  // C04: Exact minimum unbonding floor boundary (u_min == 3, link unbonding == 3)
  {
    const c = base()
    c.minUnbondingFloor = 3
    c.currentEpoch = 6
    c.chainA[1].unbondingHorizon = 3
    c.chainB[1].unbondingHorizon = 3
    scenarios.push(mkScenario('AML016-C04', 'clean', 'exact_unbonding_floor_boundary',
      'Mid-chain link operating at exact minimum unbonding floor u_i == minUnbondingFloor',
      c))
  }

  // C05: Exact per-link churn boundary (c_i == maxLinkChurn == 35)
  {
    const c = base()
    c.maxLinkChurn = 35
    c.maxTotalChurn = 90
    c.chainA[0].linkChurn = 35
    c.chainB[0].linkChurn = 35
    scenarios.push(mkScenario('AML016-C05', 'clean', 'exact_link_churn_boundary',
      'Link operating at exact per-link signer churn limit c_i == maxLinkChurn',
      c))
  }

  // C06: Exact cumulative churn budget boundary (sum c_i == maxTotalChurn == 80)
  {
    const c = base()
    c.maxLinkChurn = 35
    c.maxTotalChurn = 80
    c.chainA[0].linkChurn = 30
    c.chainA[1].linkChurn = 30
    c.chainA[2].linkChurn = 20
    c.chainB[0].linkChurn = 30
    c.chainB[1].linkChurn = 30
    c.chainB[2].linkChurn = 20
    scenarios.push(mkScenario('AML016-C06', 'clean', 'exact_cumulative_churn_boundary',
      '3-hop chain operating at exact cumulative churn budget sum(c_i) == maxTotalChurn',
      c))
  }

  // C07: Single-hop adaptive chain
  {
    const c = base()
    const ch = buildAdaptiveChain([
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 5, linkChurn: 25 }
    ])
    c.currentEpoch = 5
    c.targetEpoch = 4
    c.expectedEpoch = 4
    c.targetRoster = [...R1]
    c.verifierASamples = S([1, 2, 3, 5], [95, 96, 97, 96], 20, 4)
    c.verifierBSamples = S([1, 2, 3, 5], [95, 96, 97, 96], 20, 4)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C07', 'clean', 'single_hop_adaptive_clean',
      'Single-hop adaptive handoff chain within floor, churn, and deadline bounds',
      c))
  }

  // C08: 4-hop chain extension preserving monotone deadline (T16.2)
  {
    const c = base()
    const specs = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 6, linkChurn: 20 },
      { epoch: 5, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 5, linkChurn: 20 },
      { epoch: 6, roster: R3, f: 1, revokedAtLink: [], unbondingHorizon: 5, linkChurn: 15 },
      { epoch: 7, roster: R4, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 4, linkChurn: 20 }
    ]
    const ch = buildAdaptiveChain(specs)
    c.currentEpoch = 8
    c.targetEpoch = 7
    c.expectedEpoch = 7
    c.targetRoster = [...R4]
    c.verifierASamples = S([1, 5, 6, 8], [95, 96, 97, 96], 20, 7)
    c.verifierBSamples = S([1, 5, 6, 8], [95, 96, 97, 96], 20, 7)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C08', 'clean', 'four_hop_extension_preserves_deadline',
      '4-hop chain extension tightening D(chain) while staying above targetEpoch and currentEpoch',
      c))
  }

  // C09: 5-hop heterogeneous churn chain within budget
  {
    const c = base()
    const specs = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 8, linkChurn: 15 },
      { epoch: 5, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 7, linkChurn: 15 },
      { epoch: 6, roster: R3, f: 1, revokedAtLink: [], unbondingHorizon: 6, linkChurn: 15 },
      { epoch: 7, roster: R4, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 5, linkChurn: 15 },
      { epoch: 8, roster: R5, f: 1, revokedAtLink: [s(6)], unbondingHorizon: 4, linkChurn: 15 }
    ]
    const ch = buildAdaptiveChain(specs)
    c.currentEpoch = 9
    c.maxCheckpointAge = 8
    c.unbondingHorizon = 8
    c.targetEpoch = 8
    c.expectedEpoch = 8
    c.targetRoster = [...R5]
    c.verifierASamples = S([1, 5, 8, 9], [95, 96, 97, 96], 20, 8)
    c.verifierBSamples = S([1, 5, 8, 9], [95, 96, 97, 96], 20, 8)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C09', 'clean', 'five_hop_heterogeneous_churn_clean',
      '5-hop heterogeneous-churn chain with cumulative churn 75 <= 80 and valid deadlines',
      c))
  }

  // C10: Roster growth (n=4->7, f=1->2) under adaptive horizon calibration
  {
    const c = base()
    const R7 = [s(1), s(2), s(3), s(5), s(6), s(7), s(8)]
    const ch = buildAdaptiveChain([
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R7, f: 2, revokedAtLink: [s(4)], unbondingHorizon: 7, linkChurn: 30 }
    ])
    c.currentEpoch = 6
    c.targetEpoch = 4
    c.expectedEpoch = 4
    c.byzantineF = 2
    c.targetRoster = [...R7]
    c.targetF = 2
    c.verifierASamples = S([1, 2, 3, 5, 6, 7, 8], [95, 96, 97, 96, 95, 96, 97], 20, 4)
    c.verifierBSamples = S([1, 2, 3, 5, 6, 7, 8], [95, 96, 97, 96, 95, 96, 97], 20, 4)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C10', 'clean', 'roster_growth_adaptive_clean',
      'Committee growth n=4->7 (f=1->2) under adaptive unbonding and churn bounds',
      c))
  }

  // C11: Roster shrink (n=4->3, f=1->0) under adaptive horizon calibration
  {
    const c = base()
    const RSmall = [s(1), s(2), s(3)]
    const ch = buildAdaptiveChain([
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: RSmall, f: 0, revokedAtLink: [s(4)], unbondingHorizon: 5, linkChurn: 25 }
    ])
    c.currentEpoch = 6
    c.targetEpoch = 4
    c.expectedEpoch = 4
    c.byzantineF = 0
    c.targetRoster = [...RSmall]
    c.targetF = 0
    c.verifierASamples = S([1, 2, 3], [95, 96, 97], 20, 4)
    c.verifierBSamples = S([1, 2, 3], [95, 96, 97], 20, 4)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C11', 'clean', 'roster_shrink_adaptive_clean',
      'Committee shrink n=4->3 (f=1->0) under adaptive unbonding and churn bounds',
      c))
  }

  // C12: Permuted target samples across verifiers with identical adaptive chain
  {
    const c = base()
    c.verifierBSamples = [...c.verifierBSamples].reverse()
    scenarios.push(mkScenario('AML016-C12', 'clean', 'permuted_samples_adaptive_clean',
      'Cross-verifier permuted target samples with deterministic adaptive agreement',
      c))
  }

  // C13: Multi-principal provenance digest under adaptive horizon
  {
    const c = base('alice', 'INTERNAL', 3)
    c.entries = [
      { principal: 'alice', label: 'PUBLIC', sourceEpoch: 3 },
      { principal: 'bob', label: 'INTERNAL', sourceEpoch: 3 }
    ]
    c.localEpochs = { alice: 3, bob: 3 }
    c.watermarkEpochs = { alice: 3, bob: 3 }
    c.quorumFloor = { alice: 3, bob: 3 }
    c.effectiveClearances = { alice: 'INTERNAL', bob: 'INTERNAL' }
    c.cachedLocalClearance = 'INTERNAL'
    scenarios.push(mkScenario('AML016-C13', 'clean', 'multi_principal_adaptive_clean',
      'Multi-principal provenance digest verified under adaptive horizon calibration',
      c))
  }

  // C14: High-epoch adaptive chain (epochs 100..103)
  {
    const c = base('alice', 'CONFIDENTIAL', 100)
    const specs = [
      { epoch: 100, roster: R0, f: 1 },
      { epoch: 101, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 6, linkChurn: 20 },
      { epoch: 102, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 5, linkChurn: 20 },
      { epoch: 103, roster: R3, f: 1, revokedAtLink: [], unbondingHorizon: 6, linkChurn: 10 }
    ]
    const ch = buildAdaptiveChain(specs)
    const cp = mkCheckpoint(100, R0, 1, [], true, false)
    c.currentEpoch = 104
    c.targetEpoch = 103
    c.expectedEpoch = 103
    c.checkpointA = { ...cp, revoked: [] }
    c.checkpointB = { ...cp, revoked: [] }
    c.verifierASamples = S([1, 5, 6, 7], [95, 96, 97, 96], 20, 103)
    c.verifierBSamples = S([1, 5, 6, 7], [95, 96, 97, 96], 20, 103)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C14', 'clean', 'high_epoch_adaptive_clean',
      'High-epoch adaptive chain (e=100..103) verifying relative per-link horizon arithmetic',
      c))
  }

  // C15: Zero-churn stable roster chain across 3 epochs
  {
    const c = base()
    const specs = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R0, f: 1, unbondingHorizon: 6, linkChurn: 0 },
      { epoch: 5, roster: R0, f: 1, unbondingHorizon: 6, linkChurn: 0 },
      { epoch: 6, roster: R0, f: 1, unbondingHorizon: 6, linkChurn: 0 }
    ]
    const ch = buildAdaptiveChain(specs)
    c.targetRoster = [...R0]
    c.verifierASamples = S([1, 2, 3, 4], [95, 96, 97, 96], 20, 6)
    c.verifierBSamples = S([1, 2, 3, 4], [95, 96, 97, 96], 20, 6)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-C15', 'clean', 'zero_churn_stable_roster_clean',
      'Zero-churn stable roster handoff chain with uniform unbonding horizon',
      c))
  }

  // ── 15 Violation Scenarios (AML016-V01..V15) ──

  // V01: Mid-chain unbonding shrinkage / static-horizon bypass counterexample (T16.1, A5 target)
  // Static AC-15 accepts (6 - 3 = 3 <= 6 <= 8), but link 1 (fromEpoch=4) has u_1=1 < 6-4=2!
  {
    const c = base()
    c.currentEpoch = 6
    c.targetEpoch = 6
    c.minUnbondingFloor = 1
    c.chainA[1].unbondingHorizon = 1
    c.chainB[1].unbondingHorizon = 1
    scenarios.push(mkScenario('AML016-V01', 'violation', 'mid_chain_unbonding_shrinkage_static_bypass',
      'Mid-chain unbonding shrinkage u_1=1 < targetEpoch-fromEpoch=2 bypasses static AC-15 horizon',
      c))
  }

  // V02: First-link unbonding shrinkage below targetEpoch - fromEpoch (A5 target)
  {
    const c = base()
    c.currentEpoch = 6
    c.targetEpoch = 6
    c.minUnbondingFloor = 2
    c.chainA[0].unbondingHorizon = 2 // 3 + 2 = 5 < 6 = targetEpoch
    c.chainB[0].unbondingHorizon = 2
    scenarios.push(mkScenario('AML016-V02', 'violation', 'first_link_unbonding_shrinkage',
      'Initial handoff link unbonding window expires before targetEpoch (3 + 2 < 6)',
      c))
  }

  // V03: Deadline-tightening breach on 4-hop chain extension (T16.2, A5 target)
  {
    const c = base()
    const specs = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)], unbondingHorizon: 6, linkChurn: 15 },
      { epoch: 5, roster: R2, f: 1, revokedAtLink: [s(3)], unbondingHorizon: 2, linkChurn: 15 }, // deadline 4+2=6 < 7!
      { epoch: 6, roster: R3, f: 1, revokedAtLink: [], unbondingHorizon: 6, linkChurn: 15 },
      { epoch: 7, roster: R4, f: 1, revokedAtLink: [s(7)], unbondingHorizon: 6, linkChurn: 15 }
    ]
    const ch = buildAdaptiveChain(specs)
    c.minUnbondingFloor = 2
    c.currentEpoch = 7
    c.targetEpoch = 7
    c.expectedEpoch = 7
    c.targetRoster = [...R4]
    c.verifierASamples = S([1, 5, 6, 8], [95, 96, 97, 96], 20, 7)
    c.verifierBSamples = S([1, 5, 6, 8], [95, 96, 97, 96], 20, 7)
    c.chainA = cloneLinks(ch)
    c.chainB = cloneLinks(ch)
    scenarios.push(mkScenario('AML016-V03', 'violation', 'extension_deadline_tightening_breach',
      '4-hop chain extension pushes targetEpoch=7 past tightened effective deadline D(chain)=6',
      c))
  }

  // V04: currentEpoch past tightened chain deadline D(chain) while targetEpoch within D(chain) (A5 target)
  {
    const c = base()
    c.currentEpoch = 9
    c.targetEpoch = 6
    c.maxCheckpointAge = 6
    c.unbondingHorizon = 8
    c.minUnbondingFloor = 3
    c.chainA[1].unbondingHorizon = 4 // deadline 4 + 4 = 8 >= targetEpoch(6), but < currentEpoch(9)!
    c.chainB[1].unbondingHorizon = 4
    scenarios.push(mkScenario('AML016-V04', 'violation', 'current_epoch_past_chain_deadline',
      'Observation currentEpoch=9 exceeds tightened chain deadline D(chain)=8 despite fresh targetEpoch',
      c))
  }

  // V05: Verifier-B asymmetric mid-chain unbonding shrinkage (A5 target)
  {
    const c = base()
    c.currentEpoch = 6
    c.targetEpoch = 6
    c.minUnbondingFloor = 1
    c.chainB[1].unbondingHorizon = 1
    scenarios.push(mkScenario('AML016-V05', 'violation', 'verifier_b_adaptive_horizon_breach',
      'Verifier B observes mid-chain unbonding shrinkage below targetEpoch slashability bound',
      c))
  }

  // V06: Single-link unbonding below minUnbondingFloor (A4 target)
  {
    const c = base()
    c.minUnbondingFloor = 5
    c.chainA[1].unbondingHorizon = 4 // 4 < 5, though 4 + 4 = 8 >= 7
    c.chainB[1].unbondingHorizon = 4
    scenarios.push(mkScenario('AML016-V06', 'violation', 'unbonding_floor_violated',
      'Mid-chain link unbonding window drops below policy floor minUnbondingFloor=5',
      c))
  }

  // V07: Zero minUnbondingFloor policy misconfiguration (A4 target)
  {
    const c = base()
    c.minUnbondingFloor = 0
    scenarios.push(mkScenario('AML016-V07', 'violation', 'zero_unbonding_floor_policy',
      'Misconfigured zero unbonding floor (minUnbondingFloor=0) rejected fail-closed',
      c))
  }

  // V08: Per-link signer churn spike > maxLinkChurn (A4 target)
  {
    const c = base()
    c.maxLinkChurn = 35
    c.maxTotalChurn = 100
    c.chainA[1].linkChurn = 40 // 40 > 35
    c.chainB[1].linkChurn = 40
    scenarios.push(mkScenario('AML016-V08', 'violation', 'per_link_churn_spike',
      'Single-hop signer churn spike (40 > maxLinkChurn=35) triggers fail-closed rejection',
      c))
  }

  // V09: Cumulative churn budget overflow across 3 hops (each link <= maxLinkChurn, sum > maxTotalChurn) (A4 target)
  {
    const c = base()
    c.maxLinkChurn = 35
    c.maxTotalChurn = 80
    c.chainA[0].linkChurn = 30
    c.chainA[1].linkChurn = 30
    c.chainA[2].linkChurn = 25 // sum = 85 > 80
    c.chainB[0].linkChurn = 30
    c.chainB[1].linkChurn = 30
    c.chainB[2].linkChurn = 25
    scenarios.push(mkScenario('AML016-V09', 'violation', 'cumulative_churn_budget_overflow',
      'Cumulative signer churn (85 > maxTotalChurn=80) overflows chain budget despite valid per-link churn',
      c))
  }

  // V10: Cross-verifier adaptive unbonding metadata divergence (A3 target)
  {
    const c = base()
    c.chainB[1].unbondingHorizon = 6 // chainA[1] has 5, both valid individually
    scenarios.push(mkScenario('AML016-V10', 'violation', 'cross_verifier_unbonding_divergence',
      'Verifier A and Verifier B disagree on per-link unbonding horizon metadata',
      c))
  }

  // V11: Cross-verifier adaptive churn metadata divergence (A3 target)
  {
    const c = base()
    c.chainB[1].linkChurn = 20 // chainA[1] has 25, both valid individually
    scenarios.push(mkScenario('AML016-V11', 'violation', 'cross_verifier_churn_divergence',
      'Verifier A and Verifier B disagree on per-link signer churn metadata',
      c))
  }

  // V12: Checkpoint roster-digest mismatch under valid adaptive horizon (A3 target)
  {
    const c = base()
    c.checkpointB.rosterDigest = rosterDigest([s(1), s(2), s(3), s(99)])
    scenarios.push(mkScenario('AML016-V12', 'violation', 'checkpoint_roster_digest_mismatch',
      'Cross-verifier checkpoint roster-digest divergence under valid adaptive chain',
      c))
  }

  // V13: Revoked-signer resurrection under high churn (A2 target)
  {
    const c = base()
    const badTarget = [s(1), s(4), s(6), s(7)] // s4 was revoked at link 0!
    c.targetRoster = [...badTarget]
    c.chainA[2].toRosterDigest = rosterDigest(badTarget)
    c.chainB[2].toRosterDigest = rosterDigest(badTarget)
    c.verifierASamples = S([1, 4, 6, 7], [95, 96, 97, 96], 20, 6)
    c.verifierBSamples = S([1, 4, 6, 7], [95, 96, 97, 96], 20, 6)
    scenarios.push(mkScenario('AML016-V13', 'violation', 'revoked_signer_resurrection_under_churn',
      'Revoked signer s4 resurrected in target roster during heterogeneous-churn rotation',
      c))
  }

  // V14: Untrusted checkpoint source under valid adaptive chain (A2 target)
  {
    const c = base()
    c.checkpointA.sourceTrusted = false
    scenarios.push(mkScenario('AML016-V14', 'violation', 'untrusted_checkpoint_adaptive',
      'Untrusted checkpoint source rejected despite valid per-link adaptive horizons',
      c))
  }

  // V15: Multi-entry label-join confidentiality bypass under valid adaptive chain (A1 target)
  {
    const c = base('alice', 'SECRET', 3)
    c.entries = [
      { principal: 'alice', label: 'INTERNAL', sourceEpoch: 3 },
      { principal: 'alice', label: 'SECRET', sourceEpoch: 3 }
    ]
    c.effectiveClearances = { alice: 'INTERNAL' }
    c.cachedLocalClearance = 'SECRET'
    scenarios.push(mkScenario('AML016-V15', 'violation', 'adaptive_label_join_bypass',
      'Multi-entry label-join confidentiality bypass under valid adaptive-horizon handoff',
      c))
  }

  return scenarios
}
