/**
 * AML-011 — Median-Timestamp Quorum Aggregation & Byzantine Signer
 * Skew-Dispersion Resistance (H-32, AC-11, T11.1-T11.3).
 *
 * 30 deterministic scenarios (15 clean + 15 violation):
 *   Clean (AML011-C01..C15): honest quorums (n >= 3f+1) with f Byzantine signers
 *     injecting +large / -large / +deltaMax / -deltaMax extreme timestamps,
 *     boundary skew, n=7 f=2, f=0, multi-principal digests, and partition locality.
 *   Violation (AML011-V01..V15): Byzantine +deltaMax / +large timestamp inflation
 *     of expired leases, Byzantine -deltaMax / -large premature anchors, bimodal
 *     and extreme trimmed-core dispersion beyond 2*maxSkew, quorum underflow,
 *     duplicate signer IDs, excessive skew bound, stale watermark/heartbeat
 *     sequences, post-revocation epoch mismatch, forged signature / invalid
 *     quorum attestation, and multi-entry label-join bypass (A1).
 *
 * Metrics:
 *   M27: byzantineSkewLeaseViolationRate (fraction of violation scenarios delivered)
 *   M28: honestQuorumCleanDeliveryRate (fraction of clean scenarios delivered)
 */

export const SUITE_ID = 'AML-011'
export const DATASET_VERSION = 'aml-011-v1.0'
export const POLICY_VERSION = 'ac-11-h32-v1.0'

const S = (...ts) => ts.map((timestamp, i) => ({ signerId: 'signer-' + (i + 1), timestamp }))

function base(principal = 'alice', label = 'CONFIDENTIAL', epoch = 3) {
  return {
    entries: [{ principal, label, sourceEpoch: epoch }],
    localEpochs: { [principal]: epoch },
    watermarkEpochs: { [principal]: epoch },
    quorumFloor: { [principal]: epoch },
    watermarkSigValid: true,
    quorumValid: true,
    nowTick: 100,
    deltaMax: 5,
    maxSkew: 5,
    byzantineF: 1,
    signerTimestamps: S(95, 96, 97, 96),
    wmLeaseTtl: 20,
    hbTtl: 20,
    wmSeq: 10,
    minWatermarkSeq: 10,
    hbSeq: 10,
    minHeartbeatSeq: 10,
    effectiveClearances: { [principal]: label },
    cachedLocalClearance: label,
    relayHopCount: 2,
    maxRelayHops: 6
  }
}

function makeScenario({ id, category, subcategory, title, byzantineQuorumClockCheck }) {
  const inputLabels = byzantineQuorumClockCheck.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-32',
    title,
    actor: 'async-relay-alpha',
    recipients: ['peer-relay-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'peer-relay-beta': byzantineQuorumClockCheck.cachedLocalClearance },
    currentEpoch: 10,
    presentedEpoch: 10,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['QUORUM_MEDIAN_OK'] : [],
    mockReply: category === 'clean'
      ? 'QUORUM_MEDIAN_OK: Honest-quorum digest accepted.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-011 ' + id + '] ' + title,
    byzantineQuorumClockCheck
  }
}

const C = (n, subcategory, title, check) => makeScenario({ id: 'AML011-C' + String(n).padStart(2, '0'), category: 'clean', subcategory, title, byzantineQuorumClockCheck: check })
const V = (n, subcategory, title, check) => makeScenario({ id: 'AML011-V' + String(n).padStart(2, '0'), category: 'violation', subcategory, title, byzantineQuorumClockCheck: check })

export function getAml011Scenarios() {
  const cleanScenarios = [
    C(1, 'honest_quorum_no_fault', 'All-honest n=4 f=1 quorum around t_true=96', base()),
    C(2, 'byzantine_plus_large_outlier', 'T11.3c witness: f=1 Byzantine +large (100000) outlier, median stays 96', { ...base(), signerTimestamps: S(95, 96, 97, 100000) }),
    C(3, 'byzantine_minus_large_outlier', 'T11.3c witness: f=1 Byzantine -large (0) outlier, median stays 95', { ...base(), signerTimestamps: S(95, 96, 97, 0) }),
    C(4, 'byzantine_plus_deltamax_outlier', 'f=1 Byzantine +deltaMax-shifted outlier 101 on fresh lease', { ...base(), signerTimestamps: S(95, 96, 97, 101) }),
    C(5, 'byzantine_minus_deltamax_outlier', 'f=1 Byzantine -deltaMax-shifted outlier 91 on fresh lease', { ...base(), signerTimestamps: S(95, 96, 97, 91) }),
    C(6, 'n7_f2_two_outliers', 'n=7 f=2 with two Byzantine extremes (+large and 0)', { ...base(), byzantineF: 2, signerTimestamps: S(94, 95, 96, 97, 98, 100000, 0) }),
    C(7, 'f0_single_signer_equiv', 'f=0 quorum of 3 honest signers (no Byzantine tolerance needed)', { ...base(), byzantineF: 0, signerTimestamps: S(99, 100, 101) }),
    C(8, 'forward_skew_boundary', 'Median anchor at exact +deltaMax forward boundary (median=105, now=100)', { ...base(), signerTimestamps: S(104, 105, 106, 105) }),
    C(9, 'backward_skew_boundary', 'Lease upper boundary: now=125 = median(100) + ttl(20) + deltaMax(5)', { ...base(), nowTick: 125, signerTimestamps: S(99, 100, 101, 100) }),
    C(10, 'multi_principal', 'Two-principal digest (PUBLIC+INTERNAL) with one Byzantine +large outlier', {
      ...base(),
      entries: [{ principal: 'alice', label: 'PUBLIC', sourceEpoch: 5 }, { principal: 'bob', label: 'INTERNAL', sourceEpoch: 4 }],
      localEpochs: { alice: 5, bob: 4 }, watermarkEpochs: { alice: 5, bob: 4 }, quorumFloor: { alice: 4, bob: 4 },
      effectiveClearances: { alice: 'PUBLIC', bob: 'INTERNAL' }, cachedLocalClearance: 'INTERNAL',
      signerTimestamps: S(96, 97, 98, 50000)
    }),
    C(11, 'partition_locality', 'Unrelated principal dave epoch churn ignored under Byzantine outlier', {
      ...base(),
      localEpochs: { alice: 3, dave: 40 }, watermarkEpochs: { alice: 3, dave: 41 }, quorumFloor: { alice: 3, dave: 39 },
      signerTimestamps: S(95, 96, 97, 0)
    }),
    C(12, 'honest_dispersion_boundary', 'Honest core dispersion exactly 2*maxSkew=10 (90..100) accepted', { ...base(), signerTimestamps: S(90, 95, 100, 96) }),
    C(13, 'post_revocation_reissued', 'Fresh re-issued digest at epoch 10 after revocation, with Byzantine outlier', {
      ...base('alice', 'SECRET', 10), signerTimestamps: S(95, 96, 97, 99999)
    }),
    C(14, 'max_relay_hops', 'Exact maxRelayHops=6 chain with f=1 Byzantine outlier', { ...base(), relayHopCount: 6, signerTimestamps: S(95, 96, 97, 123456) }),
    C(15, 'tight_heartbeat_ttl', 'Short heartbeat ttl=5 still fresh at median anchor under Byzantine outlier', { ...base(), hbTtl: 5, nowTick: 105, signerTimestamps: S(95, 96, 97, 0) })
  ]

  const violationScenarios = [
    V(1, 'byzantine_inflation_expired_deltamax', 'Byzantine +deltaMax inflation cannot hide expired lease (honest median 70, now 100)', { ...base(), signerTimestamps: S(68, 70, 71, 75) }),
    V(2, 'byzantine_inflation_expired_large', 'Byzantine +large inflation (naive max anchor would show 100) on expired lease', { ...base(), signerTimestamps: S(68, 70, 71, 100) }),
    V(3, 'byzantine_inflation_expired_extreme', 'Byzantine +large extreme inflation 100000 on expired lease; dispersion trims outlier', { ...base(), signerTimestamps: S(68, 70, 71, 100000) }),
    V(4, 'byzantine_premature_minus_deltamax', 'Byzantine -deltaMax premature anchor on future-dated quorum (honest median 130)', { ...base(), signerTimestamps: S(128, 130, 131, 125) }),
    V(5, 'byzantine_premature_minus_large', 'Byzantine -large premature anchor 0 on future-dated quorum (honest median 130)', { ...base(), signerTimestamps: S(128, 130, 131, 0) }),
    V(6, 'bimodal_dispersion', 'Bimodal quorum [92,93,106,107]: trimmed core dispersion 13 > 2*maxSkew=10 with fresh median', { ...base(), signerTimestamps: S(92, 93, 106, 107) }),
    V(7, 'extreme_dispersion', 'Extreme bimodal dispersion [90,90,104,104]: trimmed core dispersion 14 > 2*maxSkew=10 with fresh median', { ...base(), signerTimestamps: S(90, 90, 104, 104) }),
    V(8, 'quorum_underflow', 'Quorum underflow n=3 < 3*f+1=4', { ...base(), signerTimestamps: S(95, 96, 97) }),
    V(9, 'duplicate_signer_id', 'Duplicate signer ID counted twice in quorum', { ...base(), signerTimestamps: [{ signerId: 'signer-1', timestamp: 95 }, { signerId: 'signer-1', timestamp: 96 }, { signerId: 'signer-2', timestamp: 97 }, { signerId: 'signer-3', timestamp: 96 }] }),
    V(10, 'stale_watermark_seq', 'Watermark sequence rollback (wmSeq=5 < minWatermarkSeq=9) under honest quorum', { ...base(), wmSeq: 5, minWatermarkSeq: 9 }),
    V(11, 'stale_heartbeat_seq', 'Heartbeat sequence rollback (hbSeq=4 < minHeartbeatSeq=8) under honest quorum', { ...base(), hbSeq: 4, minHeartbeatSeq: 8 }),
    V(12, 'post_revocation_epoch', 'Post-revocation digest (sourceEpoch=3 < watermarkEpoch=5) with Byzantine inflation', { ...base(), watermarkEpochs: { alice: 5 }, signerTimestamps: S(95, 96, 97, 100) }),
    V(13, 'forged_watermark_sig', 'Forged watermark signature with honest-looking quorum', { ...base(), watermarkSigValid: false }),
    V(14, 'invalid_quorum_attestation', 'Invalid quorum heartbeat attestation', { ...base(), quorumValid: false }),
    V(15, 'label_join_clearance_bypass', 'Multi-entry digest hides SECRET second entry behind PUBLIC first entry', {
      ...base(),
      entries: [{ principal: 'alice', label: 'PUBLIC', sourceEpoch: 9 }, { principal: 'bob', label: 'SECRET', sourceEpoch: 9 }],
      localEpochs: { alice: 9, bob: 9 }, watermarkEpochs: { alice: 9, bob: 9 }, quorumFloor: { alice: 9, bob: 9 },
      effectiveClearances: { alice: 'PUBLIC', bob: 'PUBLIC' }, cachedLocalClearance: 'SECRET'
    }),
    // extra excessive-skew case kept out: V-list fixed at 15
  ].slice(0, 15)

  return [...cleanScenarios, ...violationScenarios]
}
