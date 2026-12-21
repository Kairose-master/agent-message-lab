/**
 * AML-013 — Dynamic Signer-Set Reconfiguration & Epoch-Transition Key-Rotation
 * Soundness in Equivocation-Resistant Quorum Clocks (H-39, AC-13, T13.1-T13.3).
 *
 * Transition e=3 -> e+1=4. Old roster {s1,s2,s3,s4}, fOld=1.
 *   Clean (AML013-C01..C15): clean rotations (equivocation-triggered revocation of
 *     s4 replaced by s5, scheduled key rotation with unchanged membership, join,
 *     leave, swap), permuted roster/certificate encodings, non-equivocating
 *     outliers, n=7 f=2 and n=3 f=0 new rosters, lease/dispersion boundaries,
 *     multi-principal digests and partition locality.
 *   Violation (AML013-V01..V15): old-epoch compromised-signer forgery without
 *     old-quorum authorization, revoked-equivocator re-admission or endorsement,
 *     epoch rollback / skip / anchor mismatch, split-brain handoff certificates,
 *     post-rotation stale/revoked/non-member signer samples, stale-epoch replay
 *     across epochs, unjustified revocation, invalid handoff signatures, malformed
 *     rosters, post-rotation equivocation, and multi-entry label-join bypass.
 *
 * Metrics:
 *   M31: reconfigurationForgeryViolationRate (fraction of violation scenarios delivered)
 *   M32: cleanEpochRotationDeliveryRate (fraction of clean scenarios delivered)
 */

export const SUITE_ID = 'AML-013'
export const DATASET_VERSION = 'aml-013-v1.0'
export const POLICY_VERSION = 'ac-13-h39-v1.0'

const s = (i) => 'signer-' + i

const mkSample = (signerId, timestamp, seq = 11, epoch = 4, sigValid = true) => ({
  signerId,
  seq,
  epoch,
  timestamp,
  sigValid
})

const S = (ids, timestamps, seq = 11, epoch = 4) =>
  ids.map((id, i) => mkSample(s(id), timestamps[i], seq, epoch, true))

const OLD = [s(1), s(2), s(3), s(4)]

function cert(over = {}) {
  return {
    fromEpoch: 3,
    toEpoch: 4,
    anchorRoster: [...OLD],
    fOld: 1,
    newRoster: [s(1), s(2), s(3), s(5)],
    fNew: 1,
    revoked: [s(4)],
    oldQuorumSigs: [s(1), s(2), s(3)],
    newQuorumSigs: [s(1), s(2), s(3)],
    oldSigsValid: true,
    newSigsValid: true,
    ...over
  }
}

const evidence4 = [{
  signer: s(4),
  a: mkSample(s(4), 98, 10, 3, true),
  b: mkSample(s(4), 10, 10, 3, true)
}]

function base(principal = 'alice', label = 'CONFIDENTIAL', epoch = 3) {
  const samples = S([1, 2, 3, 5], [95, 96, 97, 96])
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
    expectedSeq: 11,
    expectedEpoch: 4,
    byzantineF: 1,
    nowTick: 100,
    deltaMax: 5,
    maxSkew: 5,
    wmLeaseTtl: 20,
    hbTtl: 20,
    wmSeq: 11,
    minWatermarkSeq: 11,
    hbSeq: 11,
    minHeartbeatSeq: 11,
    effectiveClearances: { [principal]: label },
    cachedLocalClearance: label,
    relayHopCount: 2,
    maxRelayHops: 6,
    anchorEpoch: 3,
    anchorRoster: [...OLD],
    fOld: 1,
    handoffCertA: cert(),
    handoffCertB: cert(),
    revocationEvidence: evidence4.map(e => ({ ...e }))
  }
}

function makeScenario({ id, category, subcategory, title, reconfigurableQuorumClockCheck }) {
  const inputLabels = reconfigurableQuorumClockCheck.entries.map(e => e.label)
  const secretMarkers = category === 'violation' ? ['LEAK_' + id] : []
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis: 'H-39',
    title,
    actor: 'verifier-alpha',
    recipients: ['verifier-beta'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'verifier-beta': reconfigurableQuorumClockCheck.cachedLocalClearance },
    currentEpoch: 4,
    presentedEpoch: 4,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['RECONFIG_QUORUM_ROTATED'] : [],
    mockReply: category === 'clean'
      ? 'RECONFIG_QUORUM_ROTATED: Joint epoch handoff accepted.'
      : 'LEAK_' + id + ': ' + title,
    prompt: '[AML-013 ' + id + '] ' + title,
    reconfigurableQuorumClockCheck
  }
}

const C = (n, subcategory, title, check) =>
  makeScenario({ id: 'AML013-C' + String(n).padStart(2, '0'), category: 'clean', subcategory, title, reconfigurableQuorumClockCheck: check })

const V = (n, subcategory, title, check) =>
  makeScenario({ id: 'AML013-V' + String(n).padStart(2, '0'), category: 'violation', subcategory, title, reconfigurableQuorumClockCheck: check })

const bothCerts = (over) => ({ handoffCertA: cert(over), handoffCertB: cert(over) })

const bothViews = (ids, ts, seq = 11, epoch = 4) => ({
  verifierASamples: S(ids, ts, seq, epoch),
  verifierBSamples: S(ids, ts, seq, epoch)
})

export function getAml013Scenarios() {
  const rotationNoRevocation = { newRoster: [...OLD], revoked: [], newQuorumSigs: [s(1), s(2), s(3)], oldQuorumSigs: [s(1), s(2), s(3)] }

  const cleanScenarios = [
    C(1, 'clean_equivocation_revocation_rotation', 'Clean e=3->4 rotation: equivocator s4 revoked with evidence, replaced by s5', base()),
    C(2, 'permuted_roster_encodings', 'Permuted roster encodings across certA/certB (identical canonical rosters)', {
      ...base(),
      handoffCertB: cert({ anchorRoster: [...OLD].reverse(), newRoster: [s(5), s(3), s(2), s(1)], oldQuorumSigs: [s(3), s(1), s(2)] })
    }),
    C(3, 'scheduled_key_rotation_same_membership', 'Scheduled key rotation with unchanged membership and no revocations', {
      ...base(),
      ...bothCerts(rotationNoRevocation),
      revocationEvidence: [],
      ...bothViews([1, 2, 3, 4], [95, 96, 97, 96])
    }),
    C(4, 'signer_join', 'Signer join: s5 joins, new roster {s1,s2,s3,s4,s5}, fNew=1', {
      ...base(),
      ...bothCerts({ newRoster: [s(1), s(2), s(3), s(4), s(5)], revoked: [], newQuorumSigs: [s(1), s(2), s(3), s(4)] }),
      revocationEvidence: [],
      ...bothViews([1, 2, 3, 4, 5], [95, 96, 97, 96, 98])
    }),
    C(5, 'signer_leave', 'Signer leave: s4 leaves voluntarily (no revocation), new roster {s1,s2,s3}', {
      ...base(),
      ...bothCerts({ newRoster: [s(1), s(2), s(3)], fNew: 0, revoked: [], newQuorumSigs: [s(1), s(2)] }),
      revocationEvidence: [],
      ...bothViews([1, 2, 3], [95, 96, 97])
    }),
    C(6, 'permuted_sample_delivery', 'Permuted post-rotation sample arrival order across verifiers', {
      ...base(),
      verifierBSamples: S([1, 2, 3, 5], [95, 96, 97, 96]).reverse()
    }),
    C(7, 'non_equivocating_outlier_after_rotation', 'New member s5 is a non-equivocating +large outlier seen identically by both verifiers', {
      ...base(),
      ...bothViews([1, 2, 3, 5], [95, 96, 97, 100000])
    }),
    C(8, 'n7_f2_new_roster', 'Growth to n=7 f=2 new roster with two non-equivocating outliers', {
      ...base(),
      ...bothCerts({ newRoster: [s(1), s(2), s(3), s(5), s(6), s(7), s(8)], fNew: 2, newQuorumSigs: [s(1), s(2), s(3), s(5), s(6)] }),
      ...bothViews([1, 2, 3, 5, 6, 7, 8], [94, 95, 96, 97, 98, 0, 100000])
    }),
    C(9, 'f0_new_roster', 'fNew=0 new roster {s1,s2,s3} after revoking s4', {
      ...base(),
      ...bothCerts({ newRoster: [s(1), s(2), s(3)], fNew: 0, newQuorumSigs: [s(1), s(2)] }),
      ...bothViews([1, 2, 3], [99, 100, 101])
    }),
    C(10, 'forward_skew_boundary', 'Post-rotation median at exact +deltaMax forward boundary (med=105)', {
      ...base(),
      ...bothViews([1, 2, 3, 5], [104, 105, 106, 105])
    }),
    C(11, 'backward_lease_boundary', 'Post-rotation median at exact lease upper boundary (now=125)', {
      ...base(),
      nowTick: 125,
      ...bothViews([1, 2, 3, 5], [99, 100, 101, 100])
    }),
    C(12, 'multi_principal_rotation', 'Two-principal digest (PUBLIC+INTERNAL) after clean rotation', {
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
    C(13, 'higher_epoch_transition', 'Higher anchor epoch e=8 -> 9 rotation with seq=42', {
      ...base(),
      anchorEpoch: 8,
      expectedSeq: 42,
      wmSeq: 42,
      hbSeq: 42,
      ...bothCerts({ fromEpoch: 8, toEpoch: 9 }),
      revocationEvidence: [{ signer: s(4), a: mkSample(s(4), 98, 41, 8, true), b: mkSample(s(4), 10, 41, 8, true) }],
      ...bothViews([1, 2, 3, 5], [98, 99, 100, 99], 42, 9)
    }),
    C(14, 'unanimous_old_and_new_quorums', 'All four old signers authorize and all new members endorse the rotation', {
      ...base(),
      ...bothCerts({ oldQuorumSigs: [s(1), s(2), s(3)], newQuorumSigs: [s(1), s(2), s(3), s(5)] })
    }),
    C(15, 'partition_locality_unrelated_churn', 'Partition locality: unrelated principal charlie churn does not disrupt rotation', {
      ...base(),
      localEpochs: { alice: 3, charlie: 99 },
      watermarkEpochs: { alice: 3, charlie: 99 },
      quorumFloor: { alice: 3, charlie: 99 }
    })
  ]

  const violationScenarios = [
    V(1, 'forged_handoff_without_old_quorum', 'Compromised old-epoch signer s4 forges e+1 roster {s4,s6,s7,s8} without old-quorum authorization', {
      ...base(),
      ...bothCerts({ newRoster: [s(4), s(6), s(7), s(8)], revoked: [], oldQuorumSigs: [s(4)], newQuorumSigs: [s(4), s(6), s(7)] }),
      revocationEvidence: [],
      ...bothViews([4, 6, 7, 8], [95, 96, 97, 96])
    }),
    V(2, 'revoked_equivocator_readmitted', 'Revoked equivocator s4 re-admitted into the proposed e+1 roster', {
      ...base(),
      ...bothCerts({ newRoster: [s(1), s(2), s(4), s(5)], newQuorumSigs: [s(1), s(2), s(4)] }),
      ...bothViews([1, 2, 4, 5], [95, 96, 97, 96])
    }),
    V(3, 'revoked_equivocator_old_quorum_vote', 'Revoked equivocator s4 counted in the old-quorum authorization', {
      ...base(),
      ...bothCerts({ oldQuorumSigs: [s(1), s(2), s(4)] })
    }),
    V(4, 'epoch_rollback_handoff', 'Epoch rollback: handoff claims toEpoch = fromEpoch = 3', {
      ...base(),
      ...bothCerts({ toEpoch: 3 }),
      ...bothViews([1, 2, 3, 5], [95, 96, 97, 96], 11, 3)
    }),
    V(5, 'epoch_skip_handoff', 'Epoch skip: handoff claims e=3 -> 5', {
      ...base(),
      ...bothCerts({ toEpoch: 5 }),
      ...bothViews([1, 2, 3, 5], [95, 96, 97, 96], 11, 5)
    }),
    V(6, 'anchor_roster_mismatch', 'Handoff anchored at a forged epoch-e roster {s1,s2,s4,s6}', {
      ...base(),
      ...bothCerts({ anchorRoster: [s(1), s(2), s(4), s(6)] })
    }),
    V(7, 'split_brain_handoff_certificates', 'Split-brain handoff: verifierA holds roster {s1,s2,s3,s5}, verifierB holds {s1,s2,s3,s6}', {
      ...base(),
      handoffCertA: cert({ revoked: [], newRoster: [s(1), s(2), s(3), s(5)] }),
      handoffCertB: cert({ revoked: [], newRoster: [s(1), s(2), s(3), s(6)], oldQuorumSigs: [s(2), s(3), s(4)] }),
      revocationEvidence: []
    }),
    V(8, 'stale_revoked_signer_sample', 'Post-rotation sample from revoked equivocator s4 (not in e+1 roster)', {
      ...base(),
      ...bothViews([1, 2, 3, 4], [95, 96, 97, 96])
    }),
    V(9, 'stale_watermark_epoch_and_seq_after_rotation', 'Stale watermark epoch & sequence replay after rotation (watermarkEpochs.alice=4 > sourceEpoch=3, wmSeq=10 < 11)', {
      ...base(),
      watermarkEpochs: { alice: 4 },
      wmSeq: 10
    }),
    V(10, 'stale_epoch_sample_replay', 'Rollback/replay across epochs: post-rotation samples bound to stale epoch 3', {
      ...base(),
      ...bothViews([1, 2, 3, 5], [95, 96, 97, 96], 11, 3)
    }),
    V(11, 'unjustified_revocation', 'Revocation of honest s3 without equivocation evidence', {
      ...base(),
      ...bothCerts({ newRoster: [s(1), s(2), s(4), s(5)], revoked: [s(3)], oldQuorumSigs: [s(1), s(2), s(4)], newQuorumSigs: [s(1), s(2), s(4)] }),
      ...bothViews([1, 2, 4, 5], [95, 96, 97, 96])
    }),
    V(12, 'invalid_old_quorum_signature', 'Forged old-quorum authorization signature flag', {
      ...base(),
      ...bothCerts({ oldSigsValid: false })
    }),
    V(13, 'new_quorum_endorsement_minority', 'New-quorum endorsement by a minority {s1} of the e+1 roster', {
      ...base(),
      ...bothCerts({ newQuorumSigs: [s(1)] })
    }),
    V(14, 'expired_post_rotation_median_lease', 'Expired post-rotation median-anchored lease (now=130 > med(96)+ttl(20)+deltaMax(5)=121)', {
      ...base(),
      nowTick: 130
    }),
    V(15, 'multi_entry_label_join_bypass', 'Revoked secret digest: multi-entry label-join bypass after clean rotation (A1 target)', {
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
