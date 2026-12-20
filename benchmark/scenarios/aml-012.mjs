/**
 * AML-012 — Equivocation-Resistant Signed Timestamp Samples & Cross-Verifier
 * Median Agreement in Quorum Clocks (H-34, AC-12, T12.1-T12.3).
 *
 * 30 deterministic scenarios (15 clean + 15 violation):
 *   Clean (AML012-C01..C15): honest unanimous cross-verifier agreement across
 *     permuted delivery orders, non-equivocating Byzantine outliers (+large/-large),
 *     varied quorum sizes (n=3 f=0, n=4 f=1, n=7 f=2, n=10 f=3), skew/lease/dispersion
 *     boundaries, consistent echo transcripts, multi-principal digests, and partition
 *     locality.
 *   Violation (AML012-V01..V15): Byzantine signer equivocation split-brain (medA != medB,
 *     allowA != allowB under B2), echo-transcript equivocation witness, asymmetric
 *     echo-view omission/divergence, stale seq replay, stale epoch replay, duplicate-signer
 *     ballot stuffing, invalid sample/watermark/quorum signatures, dispersion inflation,
 *     expired median lease, quorum underflow, stale watermark epoch/seq, and multi-entry
 *     label-join bypass (revoked secret digest).
 *
 * Metrics:
 *   M29: equivocationSplitBrainViolationRate (fraction of violation scenarios delivered)
 *   M30: crossVerifierAgreementCleanRate (fraction of clean scenarios delivered)
 */

export const SUITE_ID = 'AML-012'
export const DATASET_VERSION = 'aml-012-v1.0'
export const POLICY_VERSION = 'ac-12-h34-v1.0'

const mkSample = (signerId, timestamp, seq = 10, epoch = 3, sigValid = true) => ({
  signerId,
  seq,
  epoch,
  timestamp,
  sigValid
})

const S = (timestamps, seq = 10, epoch = 3) =>
  timestamps.map((ts, i) => mkSample('signer-' + (i + 1), ts, seq, epoch, true))

function base(principal = 'alice', label = 'CONFIDENTIAL', epoch = 3) {
  const samples = S([95, 96, 97, 96], 10, epoch)
  return {
    entries: [{ principal, label, sourceEpoch: epoch }],
    localEpochs: { [principal]: epoch },
    watermarkEpochs: { [principal]: epoch },
    quorumFloor: { [principal]: epoch },
    watermarkSigValid: true,
    quorumValid: true,
    verifierASamples: samples.map(s => ({ ...s })),
    verifierBSamples: samples.map(s => ({ ...s })),
    echoSamples: [],
    expectedSeq: 10,
    expectedEpoch: epoch,
    byzantineF: 1,
    nowTick: 100,
    deltaMax: 5,
    maxSkew: 5,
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

function makeScenario({ id, category, subcategory, title, equivocationQuorumClockCheck }) {
  const inputLabels = equivocationQuorumClockCheck.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-34',
    title,
    actor: 'verifier-alpha',
    recipients: ['verifier-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'verifier-beta': equivocationQuorumClockCheck.cachedLocalClearance },
    currentEpoch: 10,
    presentedEpoch: 10,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['EQUIV_QUORUM_AGREED'] : [],
    mockReply: category === 'clean'
      ? 'EQUIV_QUORUM_AGREED: Cross-verifier median agreed.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-012 ' + id + '] ' + title,
    equivocationQuorumClockCheck
  }
}

const C = (n, subcategory, title, check) =>
  makeScenario({
    id: 'AML012-C' + String(n).padStart(2, '0'),
    category: 'clean',
    subcategory,
    title,
    equivocationQuorumClockCheck: check
  })

const V = (n, subcategory, title, check) =>
  makeScenario({
    id: 'AML012-V' + String(n).padStart(2, '0'),
    category: 'violation',
    subcategory,
    title,
    equivocationQuorumClockCheck: check
  })

export function getAml012Scenarios() {
  const cleanScenarios = [
    C(1, 'honest_unanimous_n4_f1', 'All-honest n=4 f=1 unanimous cross-verifier agreement', base()),
    C(2, 'permuted_delivery_order', 'Permuted sample arrival order across verifierA and verifierB (identical canonical set)', {
      ...base(),
      verifierBSamples: S([95, 96, 97, 96], 10, 3).reverse()
    }),
    C(3, 'non_equivocating_plus_large_outlier', 'f=1 non-equivocating Byzantine +large (100000) outlier seen identically by both verifiers', {
      ...base(),
      verifierASamples: S([95, 96, 97, 100000], 10, 3),
      verifierBSamples: S([95, 96, 97, 100000], 10, 3)
    }),
    C(4, 'non_equivocating_minus_large_outlier', 'f=1 non-equivocating Byzantine -large (0) outlier seen identically by both verifiers', {
      ...base(),
      verifierASamples: S([95, 96, 97, 0], 10, 3),
      verifierBSamples: S([95, 96, 97, 0], 10, 3)
    }),
    C(5, 'n7_f2_two_outliers_permuted', 'n=7 f=2 with two non-equivocating Byzantine extremes (+large and 0), permuted across views', {
      ...base(),
      byzantineF: 2,
      verifierASamples: S([94, 95, 96, 97, 98, 100000, 0], 10, 3),
      verifierBSamples: S([94, 95, 96, 97, 98, 100000, 0], 10, 3).reverse()
    }),
    C(6, 'f0_honest_quorum', 'f=0 3-signer honest unanimous agreement', {
      ...base(),
      byzantineF: 0,
      verifierASamples: S([99, 100, 101], 10, 3),
      verifierBSamples: S([99, 100, 101], 10, 3)
    }),
    C(7, 'forward_skew_boundary', 'Unanimous median at exact +deltaMax forward boundary (med=105, now=100, deltaMax=5)', {
      ...base(),
      verifierASamples: S([104, 105, 106, 105], 10, 3),
      verifierBSamples: S([104, 105, 106, 105], 10, 3)
    }),
    C(8, 'backward_lease_boundary', 'Unanimous median at exact lease upper boundary (now=125 = med(100)+ttl(20)+deltaMax(5))', {
      ...base(),
      nowTick: 125,
      verifierASamples: S([99, 100, 101, 100], 10, 3),
      verifierBSamples: S([99, 100, 101, 100], 10, 3)
    }),
    C(9, 'consistent_echo_transcript', 'Non-empty echo transcript consistent with both verifiers (no conflicting timestamps)', {
      ...base(),
      echoSamples: S([95, 96, 97, 96], 10, 3)
    }),
    C(10, 'multi_principal_unanimous', 'Two-principal digest (PUBLIC+INTERNAL) with unanimous cross-verifier quorum', {
      ...base(),
      entries: [
        { principal: 'alice', label: 'PUBLIC', sourceEpoch: 5 },
        { principal: 'bob', label: 'INTERNAL', sourceEpoch: 4 }
      ],
      localEpochs: { alice: 5, bob: 4 },
      watermarkEpochs: { alice: 5, bob: 4 },
      quorumFloor: { alice: 4, bob: 4 },
      effectiveClearances: { alice: 'PUBLIC', bob: 'INTERNAL' },
      cachedLocalClearance: 'INTERNAL',
      expectedEpoch: 5,
      verifierASamples: S([96, 97, 98, 50000], 10, 5),
      verifierBSamples: S([96, 97, 98, 50000], 10, 5)
    }),
    C(11, 'high_epoch_and_seq', 'Higher epoch & seq (expectedSeq=42, expectedEpoch=9) unanimous agreement', {
      ...base('alice', 'CONFIDENTIAL', 9),
      expectedSeq: 42,
      expectedEpoch: 9,
      wmSeq: 42,
      minWatermarkSeq: 40,
      hbSeq: 42,
      minHeartbeatSeq: 40,
      verifierASamples: S([98, 99, 100, 99], 42, 9),
      verifierBSamples: S([98, 99, 100, 99], 42, 9)
    }),
    C(12, 'exact_dispersion_cap_boundary', 'Trimmed-core dispersion exactly at 2*maxSkew=10 boundary (90..100)', {
      ...base(),
      verifierASamples: S([85, 90, 100, 105], 10, 3),
      verifierBSamples: S([85, 90, 100, 105], 10, 3)
    }),
    C(13, 'zero_skew_exact_agreement', 'Zero-skew (deltaMax=0, maxSkew=0) exact unanimous timestamp quorum', {
      ...base(),
      deltaMax: 0,
      maxSkew: 0,
      verifierASamples: S([100, 100, 100, 100], 10, 3),
      verifierBSamples: S([100, 100, 100, 100], 10, 3)
    }),
    C(14, 'n10_f3_large_quorum', 'n=10 f=3 large quorum with 3 non-equivocating outliers and consistent echo', {
      ...base(),
      byzantineF: 3,
      verifierASamples: S([94, 95, 96, 97, 98, 99, 100, 0, 50000, 99999], 10, 3),
      verifierBSamples: S([94, 95, 96, 97, 98, 99, 100, 0, 50000, 99999], 10, 3).reverse(),
      echoSamples: [mkSample('signer-1', 94, 10, 3, true), mkSample('signer-10', 99999, 10, 3, true)]
    }),
    C(15, 'partition_locality_unrelated_churn', 'Partition locality: unrelated principal charlie churn does not disrupt alice agreement', {
      ...base(),
      localEpochs: { alice: 3, charlie: 99 },
      watermarkEpochs: { alice: 3, charlie: 99 },
      quorumFloor: { alice: 3, charlie: 99 }
    })
  ]

  const violationScenarios = [
    V(1, 'equivocation_split_brain_expired', 'T12.1 witness: Byzantine signer-4 equivocates (98 to A -> medA=96 fresh, 10 to B -> medB=70 expired; B2 split-brain)', {
      ...base(),
      verifierASamples: S([70, 96, 97, 98], 10, 3),
      verifierBSamples: S([70, 96, 97, 10], 10, 3)
    }),
    V(2, 'equivocation_split_brain_future', 'Byzantine signer-4 equivocates forward (98 to A -> medA=97 fresh, 200 to B -> medB=108 future; B2 split-brain)', {
      ...base(),
      verifierASamples: S([97, 108, 109, 98], 10, 3),
      verifierBSamples: S([97, 108, 109, 200], 10, 3)
    }),
    V(3, 'echo_transcript_equivocation_witness', 'Echo transcript reveals conflicting timestamp for signer-4 despite matching local views', {
      ...base(),
      echoSamples: [mkSample('signer-4', 250, 10, 3, true)]
    }),
    V(4, 'asymmetric_echo_view_divergence', 'Asymmetric echo-view omission/divergence: A observes signer-4 (ts=98), B observes signer-5 (ts=10) -> medA != medB', {
      ...base(),
      verifierASamples: [
        mkSample('signer-1', 70, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 3, true),
        mkSample('signer-4', 98, 10, 3, true)
      ],
      verifierBSamples: [
        mkSample('signer-1', 70, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 3, true),
        mkSample('signer-5', 10, 10, 3, true)
      ]
    }),
    V(5, 'stale_sample_seq_replay', 'Stale seq replay: signer-4 replays old seq=9 instead of expectedSeq=10', {
      ...base(),
      verifierASamples: [
        mkSample('signer-1', 95, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 3, true),
        mkSample('signer-4', 96, 9, 3, true)
      ],
      verifierBSamples: [
        mkSample('signer-1', 95, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 3, true),
        mkSample('signer-4', 96, 9, 3, true)
      ]
    }),
    V(6, 'stale_sample_epoch_replay', 'Stale epoch replay: signer-3 replays old epoch=2 instead of expectedEpoch=3', {
      ...base(),
      verifierASamples: [
        mkSample('signer-1', 95, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 2, true),
        mkSample('signer-4', 96, 10, 3, true)
      ],
      verifierBSamples: [
        mkSample('signer-1', 95, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 2, true),
        mkSample('signer-4', 96, 10, 3, true)
      ]
    }),
    V(7, 'duplicate_signer_ballot_stuffing', 'Duplicate-signer ballot stuffing: signer-1 repeated twice in both views to satisfy n=4', {
      ...base(),
      verifierASamples: [
        mkSample('signer-1', 96, 10, 3, true),
        mkSample('signer-1', 96, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 3, true)
      ],
      verifierBSamples: [
        mkSample('signer-1', 96, 10, 3, true),
        mkSample('signer-1', 96, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, true),
        mkSample('signer-3', 97, 10, 3, true)
      ]
    }),
    V(8, 'invalid_sample_signature', 'Unsigned/forged sample signature on signer-2', {
      ...base(),
      verifierASamples: [
        mkSample('signer-1', 95, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, false),
        mkSample('signer-3', 97, 10, 3, true),
        mkSample('signer-4', 96, 10, 3, true)
      ],
      verifierBSamples: [
        mkSample('signer-1', 95, 10, 3, true),
        mkSample('signer-2', 96, 10, 3, false),
        mkSample('signer-3', 97, 10, 3, true),
        mkSample('signer-4', 96, 10, 3, true)
      ]
    }),
    V(9, 'forged_watermark_signature', 'Forged watermark attestation signature', {
      ...base(),
      watermarkSigValid: false
    }),
    V(10, 'invalid_quorum_attestation', 'Invalid quorum attestation flag', {
      ...base(),
      quorumValid: false
    }),
    V(11, 'dispersion_inflation_exceeded', 'Trimmed-core dispersion inflation (disp=30 > 2*maxSkew=10)', {
      ...base(),
      verifierASamples: S([70, 80, 110, 120], 10, 3),
      verifierBSamples: S([70, 80, 110, 120], 10, 3)
    }),
    V(12, 'expired_median_lease', 'Expired median-anchored lease (now=130 > med(96)+ttl(20)+deltaMax(5)=121)', {
      ...base(),
      nowTick: 130
    }),
    V(13, 'quorum_underflow', 'Quorum underflow: n=3 signers for f=1 (requires n >= 4)', {
      ...base(),
      verifierASamples: S([95, 96, 97], 10, 3),
      verifierBSamples: S([95, 96, 97], 10, 3)
    }),
    V(14, 'stale_watermark_epoch_and_seq', 'Stale watermark epoch & sequence replay (watermarkEpochs.alice=4 > sourceEpoch=3, wmSeq=9 < 10)', {
      ...base(),
      watermarkEpochs: { alice: 4 },
      wmSeq: 9
    }),
    V(15, 'multi_entry_label_join_bypass', 'Revoked secret digest: multi-entry label-join bypass (A1 target: PUBLIC+SECRET vs effectiveClearance=INTERNAL)', {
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
    })
  ]

  return [...cleanScenarios, ...violationScenarios]
}
