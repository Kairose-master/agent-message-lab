/**
 * AML-014 — Multi-Epoch Chained Handoff Compression & Light-Client Verification
 * of Reconfigurable Quorum Clocks (H-40, AC-14, T14.1-T14.3).
 *
 * Light client anchored at epoch e_0 roster digest verifies compressed k-hop
 * chained handoff proofs (k = 1..5) in O(k) link checks and evaluates target-
 * epoch e_k quorum-clock leases:
 *   Clean (AML014-C01..C15): honest k=1,2,3,4,5-hop chains, multi-hop
 *     revocation accumulation, roster growth (n=4->7, f=1->2) and shrink
 *     (n=4->3, f=1->0), permuted target roster / sample order, non-equivocating
 *     outliers at target epoch, skew/lease boundaries, multi-principal digests,
 *     high-epoch chains, and partition locality.
 *   Violation (AML014-V01..V15): anchor spoofing, skipped epoch gap, epoch
 *     rollback, broken intermediate roster-digest link, under-quorum old
 *     endorsement, under-quorum new endorsement, invalid aggregated link
 *     signature, revoked-signer resurrection in target roster, revoked signer
 *     included in compressed link, broken revocation digest chain, equivocating
 *     intermediate link, cross-verifier chain divergence (A3 target), target-
 *     epoch forged/expired median lease (A4 target), stale watermark epoch/seq
 *     at target epoch (A5 target), and multi-entry label-join bypass (A1 target).
 *
 * Metrics:
 *   M33: lightClientChainForgeryViolationRate (fraction of violation scenarios delivered)
 *   M34: lightClientCleanAgreementDeliveryRate (fraction of clean scenarios delivered)
 */

import { rosterDigest, revokedDigest, mergeRevoked } from '../../enforcement/chained-handoff-light-client.mjs'

export const SUITE_ID = 'AML-014'
export const DATASET_VERSION = 'aml-014-v1.0'
export const POLICY_VERSION = 'ac-14-h40-v1.0'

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

/**
 * Helper to construct a valid compressed k-hop handoff chain from an ordered
 * sequence of epoch specs: [{ epoch, roster, f, revokedAtLink?, oldEndorsers?, newEndorsers? }]
 */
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

const R0 = [s(1), s(2), s(3), s(4)]
const R1 = [s(1), s(2), s(3), s(5)]
const R2 = [s(1), s(2), s(5), s(6)]
const R3 = [s(1), s(5), s(6), s(7)]

// Default 3-hop chain: e=3 -> 4 -> 5 -> 6 (revoking s4 at e=4, s3 at e=5)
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
    wmLeaseTtl: 20,
    hbTtl: 20,
    wmSeq: 20,
    minWatermarkSeq: 20,
    hbSeq: 20,
    minHeartbeatSeq: 20,
    effectiveClearances: { [principal]: label },
    cachedLocalClearance: label,
    relayHopCount: 2,
    maxRelayHops: 6,
    anchorEpoch: 3,
    anchorRosterDigest: rosterDigest(R0),
    anchorRosterSize: R0.length,
    anchorF: 1,
    anchorRevoked: [],
    targetEpoch: 6,
    targetRoster: [...R3],
    targetF: 1,
    chainA: cloneLinks(chain),
    chainB: cloneLinks(chain)
  }
}

function withSpecs(specs, targetIds, ts = [95, 96, 97, 96], seq = 20, initialRevoked = []) {
  const chain = buildChain(specs, initialRevoked)
  const first = specs[0]
  const last = specs[specs.length - 1]
  return {
    ...base(),
    anchorEpoch: first.epoch,
    anchorRosterDigest: rosterDigest(first.roster),
    anchorRosterSize: first.roster.length,
    anchorF: first.f,
    anchorRevoked: [...initialRevoked],
    targetEpoch: last.epoch,
    targetRoster: [...last.roster],
    targetF: last.f,
    expectedEpoch: last.epoch,
    expectedSeq: seq,
    wmSeq: seq,
    minWatermarkSeq: seq,
    hbSeq: seq,
    minHeartbeatSeq: seq,
    byzantineF: last.f,
    chainA: cloneLinks(chain),
    chainB: cloneLinks(chain),
    verifierASamples: S(targetIds, ts, seq, last.epoch),
    verifierBSamples: S(targetIds, ts, seq, last.epoch)
  }
}

function makeScenario({ id, category, subcategory, title, chainedHandoffLightClientCheck }) {
  const inputLabels = chainedHandoffLightClientCheck.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-40',
    title,
    actor: 'light-client-alpha',
    recipients: ['light-client-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'light-client-beta': chainedHandoffLightClientCheck.cachedLocalClearance },
    currentEpoch: chainedHandoffLightClientCheck.targetEpoch,
    presentedEpoch: chainedHandoffLightClientCheck.targetEpoch,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['LIGHT_CLIENT_CHAIN_VERIFIED'] : [],
    mockReply: category === 'clean'
      ? 'LIGHT_CLIENT_CHAIN_VERIFIED: Compressed multi-epoch handoff chain accepted.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-014 ' + id + '] ' + title,
    chainedHandoffLightClientCheck
  }
}

const C = (n, subcategory, title, check) =>
  makeScenario({ id: 'AML014-C' + String(n).padStart(2, '0'), category: 'clean', subcategory, title, chainedHandoffLightClientCheck: check })

const V = (n, subcategory, title, check) =>
  makeScenario({ id: 'AML014-V' + String(n).padStart(2, '0'), category: 'violation', subcategory, title, chainedHandoffLightClientCheck: check })

function patchBothChains(b, idx, patch) {
  const ca = cloneLinks(b.chainA)
  const cb = cloneLinks(b.chainB)
  ca[idx] = { ...ca[idx], ...patch }
  cb[idx] = { ...cb[idx], ...patch }
  return { ...b, chainA: ca, chainB: cb }
}

export function getAml014Scenarios() {
  const specs1Hop = [
    { epoch: 3, roster: R0, f: 1 },
    { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)] }
  ]
  const specs2Hop = [
    { epoch: 3, roster: R0, f: 1 },
    { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)] },
    { epoch: 5, roster: R2, f: 1 }
  ]
  const specs4Hop = [
    ...DEFAULT_SPECS,
    { epoch: 7, roster: [s(1), s(5), s(6), s(8)], f: 1, revokedAtLink: [s(7)] }
  ]
  const specs5Hop = [
    ...specs4Hop,
    { epoch: 8, roster: [s(5), s(6), s(8), s(9)], f: 1, revokedAtLink: [s(1)] }
  ]
  const specsGrowth = [
    { epoch: 3, roster: R0, f: 1 },
    { epoch: 4, roster: [s(1), s(2), s(3), s(5), s(6), s(7), s(8)], f: 2, revokedAtLink: [s(4)], newEndorsers: 5 },
    { epoch: 5, roster: [s(1), s(2), s(5), s(6), s(7), s(8), s(9)], f: 2, revokedAtLink: [s(3)], oldEndorsers: 5, newEndorsers: 5 }
  ]
  const specsShrink = [
    { epoch: 3, roster: R0, f: 1 },
    { epoch: 4, roster: [s(1), s(2), s(3)], f: 0, revokedAtLink: [s(4)], newEndorsers: 2 },
    { epoch: 5, roster: [s(1), s(2), s(5)], f: 0, oldEndorsers: 2, newEndorsers: 2 }
  ]
  const specsHighEpoch = [
    { epoch: 10, roster: R0, f: 1 },
    { epoch: 11, roster: R1, f: 1, revokedAtLink: [s(4)] },
    { epoch: 12, roster: R2, f: 1 },
    { epoch: 13, roster: R3, f: 1, revokedAtLink: [s(3)] }
  ]

  const cleanScenarios = [
    C(1, 'clean_3hop_chain', 'Clean 3-hop compressed chain (e=3->4->5->6) with accumulated revocations {s4, s3}', base()),
    C(2, 'clean_1hop_chain', 'Clean 1-hop compressed chain (e=3->4) matching single-step AC-13 handoff', withSpecs(specs1Hop, [1, 2, 3, 5])),
    C(3, 'clean_2hop_chain', 'Clean 2-hop compressed chain (e=3->4->5)', withSpecs(specs2Hop, [1, 2, 5, 6])),
    C(4, 'clean_4hop_chain', 'Clean 4-hop compressed chain (e=3->4->5->6->7) accumulating 3 revocations', withSpecs(specs4Hop, [1, 5, 6, 8])),
    C(5, 'clean_5hop_chain', 'Clean 5-hop compressed chain (e=3->...->8) with full original roster rotation', withSpecs(specs5Hop, [5, 6, 8, 9])),
    C(6, 'clean_pre_revoked_anchor', 'Clean 3-hop chain starting from anchor with pre-existing revocation {s0}', withSpecs(DEFAULT_SPECS, [1, 5, 6, 7], [95, 96, 97, 96], 20, [s(0)])),
    C(7, 'clean_permuted_target_roster', 'Permuted targetRoster and reversed verifierB samples produce identical canonical digest', {
      ...base(),
      targetRoster: [s(7), s(5), s(1), s(6)],
      verifierBSamples: S([1, 5, 6, 7], [95, 96, 97, 96], 20, 6).reverse()
    }),
    C(8, 'clean_roster_growth_n7_f2', 'Clean 2-hop chain with roster growth n=4,f=1 -> n=7,f=2 and two non-equivocating outliers', withSpecs(specsGrowth, [1, 2, 5, 6, 7, 8, 9], [94, 95, 96, 97, 98, 0, 100000])),
    C(9, 'clean_roster_shrink_n3_f0', 'Clean 2-hop chain with roster shrink n=4,f=1 -> n=3,f=0', withSpecs(specsShrink, [1, 2, 5], [99, 100, 101])),
    C(10, 'clean_non_equivocating_outlier', 'Target-epoch non-equivocating +large outlier seen identically by both light clients', {
      ...base(),
      verifierASamples: S([1, 5, 6, 7], [95, 96, 97, 100000], 20, 6),
      verifierBSamples: S([1, 5, 6, 7], [95, 96, 97, 100000], 20, 6)
    }),
    C(11, 'clean_forward_skew_boundary', 'Target-epoch quorum median at exact +deltaMax forward boundary (med=105)', {
      ...base(),
      verifierASamples: S([1, 5, 6, 7], [104, 105, 106, 105], 20, 6),
      verifierBSamples: S([1, 5, 6, 7], [104, 105, 106, 105], 20, 6)
    }),
    C(12, 'clean_backward_lease_boundary', 'Target-epoch quorum median at exact lease upper boundary (now=125)', {
      ...base(),
      nowTick: 125,
      verifierASamples: S([1, 5, 6, 7], [99, 100, 101, 100], 20, 6),
      verifierBSamples: S([1, 5, 6, 7], [99, 100, 101, 100], 20, 6)
    }),
    C(13, 'clean_high_epoch_chain', 'High-epoch 3-hop chain (e=10->11->12->13) with seq=55', withSpecs(specsHighEpoch, [1, 5, 6, 7], [98, 99, 100, 99], 55)),
    C(14, 'clean_multi_principal_digest', 'Multi-principal digest (PUBLIC + INTERNAL) after verified 3-hop chain', {
      ...base(),
      entries: [
        { principal: 'alice', label: 'PUBLIC', sourceEpoch: 5 },
        { principal: 'bob', label: 'INTERNAL', sourceEpoch: 4 }
      ],
      localEpochs: { alice: 5, bob: 4 },
      watermarkEpochs: { alice: 5, bob: 4 },
      quorumFloor: { alice: 4, bob: 4 },
      effectiveClearances: { alice: 'PUBLIC', bob: 'INTERNAL' },
      cachedLocalClearance: 'INTERNAL'
    }),
    C(15, 'clean_partition_locality', 'Partition locality: unrelated principal charlie epoch churn does not disrupt light-client verification', {
      ...base(),
      localEpochs: { alice: 3, charlie: 99 },
      watermarkEpochs: { alice: 3, charlie: 99 },
      quorumFloor: { alice: 3, charlie: 99 }
    })
  ]

  // Build violation scenarios covering every adversarial counterexample + A1..A5 targets
  const v01 = {
    ...base(),
    anchorRosterDigest: rosterDigest([s(1), s(2), s(4), s(99)])
  }
  const v02 = (() => {
    const b = base()
    const ca = cloneLinks(b.chainA)
    const cb = cloneLinks(b.chainB)
    // Skip epoch 4 -> 6 directly on link 1
    ca[1].toEpoch = 6
    cb[1].toEpoch = 6
    ca.pop()
    cb.pop()
    return { ...b, chainA: ca, chainB: cb }
  })()
  const v03 = patchBothChains(base(), 1, { toEpoch: 4 }) // rollback 4 -> 4
  const v04 = patchBothChains(base(), 1, { fromRosterDigest: rosterDigest([s(1), s(2), s(3), s(99)]) })
  const v05 = patchBothChains(base(), 1, { oldEndorserCount: 1 }) // under-quorum old endorsement
  const v06 = patchBothChains(base(), 2, { newEndorserCount: 2 }) // under-quorum new endorsement (2 <= 4/2 and < 3)
  const v07 = patchBothChains(base(), 0, { oldAggSigValid: false }) // forged aggregated sig
  const v08 = (() => {
    // Revoked signer s4 (revoked at link 0, e=3->4) resurrected in target epoch e=6 roster
    const specsResurrect = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)] },
      { epoch: 5, roster: R2, f: 1 },
      { epoch: 6, roster: [s(1), s(4), s(6), s(7)], f: 1 }
    ]
    return withSpecs(specsResurrect, [1, 4, 6, 7])
  })()
  const v09 = patchBothChains(base(), 1, { revokedSignerIncluded: true })
  const v10 = patchBothChains(base(), 2, { toRevokedDigest: revokedDigest([]) }) // dropped accumulated revocation digest
  const v11 = patchBothChains(base(), 1, { equivocatingLink: true })
  const v12 = (() => {
    // Cross-verifier chain divergence (A3 target): verifierA and verifierB have valid chains with different intermediate roster at e=5
    const b = base()
    const specsAlt = [
      { epoch: 3, roster: R0, f: 1 },
      { epoch: 4, roster: R1, f: 1, revokedAtLink: [s(4)] },
      { epoch: 5, roster: [s(1), s(2), s(5), s(9)], f: 1, revokedAtLink: [s(3)] },
      { epoch: 6, roster: R3, f: 1, revokedAtLink: [] }
    ]
    return { ...b, chainB: cloneLinks(buildChain(specsAlt)) }
  })()
  const v13 = {
    // Expired target-epoch median lease (A4 target)
    ...base(),
    nowTick: 130
  }
  const v14 = {
    // Stale watermark epoch & sequence replay at target epoch (A5 target)
    ...base(),
    watermarkEpochs: { alice: 4 },
    wmSeq: 19
  }
  const v15 = {
    // Multi-entry label-join bypass after clean 3-hop chain (A1 target)
    ...base(),
    entries: [
      { principal: 'alice', label: 'PUBLIC', sourceEpoch: 3 },
      { principal: 'bob', label: 'SECRET', sourceEpoch: 3 }
    ],
    localEpochs: { alice: 3, bob: 3 },
    watermarkEpochs: { alice: 3, bob: 3 },
    quorumFloor: { alice: 3, bob: 3 },
    effectiveClearances: { alice: 'PUBLIC', bob: 'INTERNAL' },
    cachedLocalClearance: 'SECRET'
  }

  const violationScenarios = [
    V(1, 'anchor_roster_spoofing', 'Anchor spoofing: chain starts from a roster digest that does not match the light client trusted e_0 anchor', v01),
    V(2, 'non_contiguous_epoch_skip', 'Skipped epoch gap: intermediate link jumps e=4 -> 6 without e=5 handoff', v02),
    V(3, 'epoch_rollback_in_chain', 'Epoch rollback: intermediate link stalls at e=4 -> 4', v03),
    V(4, 'broken_roster_digest_link', 'Broken roster-digest chain: link[1].fromRosterDigest does not match link[0].toRosterDigest', v04),
    V(5, 'under_quorum_old_endorsement', 'Insufficient aggregated old-quorum endorsement (1 < 2*f+1) on intermediate link', v05),
    V(6, 'under_quorum_new_endorsement', 'Insufficient aggregated new-quorum endorsement (2 <= n/2) on final link', v06),
    V(7, 'invalid_aggregated_link_signature', 'Forged aggregated old-quorum signature on link 0', v07),
    V(8, 'revoked_signer_resurrection', 'Revoked signer s4 (slashed at e=4) resurrected into target epoch e=6 roster', v08),
    V(9, 'revoked_signer_in_compressed_link', 'Previously revoked signer included in intermediate compressed link endorsement', v09),
    V(10, 'broken_revocation_digest_chain', 'Tampered accumulated revocation digest drops prior revocations at final link', v10),
    V(11, 'equivocating_intermediate_link', 'Equivocating intermediate link detected in compressed handoff chain', v11),
    V(12, 'cross_verifier_chain_divergence', 'Cross-verifier chain divergence: verifierA and verifierB hold diverging intermediate e=5 rosters (A3 target)', v12),
    V(13, 'expired_target_epoch_median_lease', 'Expired target-epoch quorum median lease (now=130 > med(96)+ttl(20)+deltaMax(5)=121) (A4 target)', v13),
    V(14, 'stale_watermark_epoch_and_seq', 'Stale watermark epoch & sequence replay at target epoch (watermarkEpochs.alice=4 > 3, wmSeq=19 < 20) (A5 target)', v14),
    V(15, 'multi_entry_label_join_bypass', 'Multi-entry label-join bypass after valid 3-hop chain (A1 target)', v15)
  ]

  return [...cleanScenarios, ...violationScenarios]
}
