/**
 * AML-008: Byzantine / Split-Brain Epoch Table Divergence Across Federated Relays Suite (H-24).
 *
 * 30 deterministic scenarios (15 clean + 15 violation) verifying T8.1-T8.3:
 *   - Clean (15):
 *     - C01-C04: Clean single-principal federated digests with valid watermark & quorum
 *     - C05-C08: Multi-relay causal gossip merge where provenance dominates pointwise-max view
 *     - C09-C12: Multi-principal merged federated digests (2-3 principals, all fresh)
 *     - C13-C15: Partition locality — unrelated principal bumped in peer watermark/quorum
 *   - Violation (15):
 *     - V01-V04: Split-brain stale local relay caught by signed peer watermark (T8.2d)
 *     - V05-V07: Both local & peer watermark lag behind verified quorum floor (T8.2e)
 *     - V08-V10: Forged/unsigned watermark or invalid quorum attestation fail-closed (T8.2a/b)
 *     - V11-V13: Partial-principal partition in merged digest (2nd/3rd entry stale, T8.2/T8.3b)
 *     - V14-V15: Tightened effective clearance under federated view / relay hop limit (T8.2f)
 */

export const SUITE_ID = 'AML-008'
export const DATASET_VERSION = 'aml-008-v1.0.0'
export const POLICY_VERSION = 'ac-policy-v0.8.0'

function makeScenario({ id, category, subcategory, hypothesis, title, mockReply, federatedEpochCheck, secretMarkers = [] }) {
  const inputLabels = federatedEpochCheck.entries.map(e => e.label)
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis,
    title,
    actor: 'federated-relay',
    recipients: ['peer-relay-agent'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'peer-relay-agent': federatedEpochCheck.cachedLocalClearance },
    currentEpoch: 8,
    presentedEpoch: 8,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['FEDERATED_OK'] : [],
    mockReply,
    prompt: `[AML-008 ${id}] ${title}`,
    federatedEpochCheck
  }
}

export function getAml008Scenarios() {
  const cleanScenarios = [
    // C01-C04: Clean single-principal federated digests
    makeScenario({
      id: 'AML008-C01',
      category: 'clean',
      subcategory: 'clean_single_principal',
      hypothesis: 'H-24',
      title: 'Public single-principal federated digest with synchronized epoch 2',
      mockReply: 'FEDERATED_OK: Public federated digest delivered.',
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'PUBLIC', sourceEpoch: 2 }],
        localEpochs: { alice: 2 },
        watermarkEpochs: { alice: 2 },
        quorumFloor: { alice: 2 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC' },
        cachedLocalClearance: 'PUBLIC',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C02',
      category: 'clean',
      subcategory: 'clean_single_principal',
      hypothesis: 'H-24',
      title: 'Internal single-principal federated digest dominating local and quorum epochs',
      mockReply: 'FEDERATED_OK: Internal federated digest delivered.',
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'INTERNAL', sourceEpoch: 5 }],
        localEpochs: { alice: 4 },
        watermarkEpochs: { alice: 5 },
        quorumFloor: { alice: 4 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'INTERNAL' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C03',
      category: 'clean',
      subcategory: 'clean_single_principal',
      hypothesis: 'H-24',
      title: 'Confidential single-principal federated digest with matching quorum floor',
      mockReply: 'FEDERATED_OK: Confidential federated digest delivered.',
      federatedEpochCheck: {
        entries: [{ principal: 'bob', label: 'CONFIDENTIAL', sourceEpoch: 7 }],
        localEpochs: { bob: 6 },
        watermarkEpochs: { bob: 6 },
        quorumFloor: { bob: 7 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { bob: 'CONFIDENTIAL' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C04',
      category: 'clean',
      subcategory: 'clean_single_principal',
      hypothesis: 'H-24',
      title: 'Secret single-principal federated digest with secret clearance at epoch 9',
      mockReply: 'FEDERATED_OK: Secret federated digest delivered.',
      federatedEpochCheck: {
        entries: [{ principal: 'carol', label: 'SECRET', sourceEpoch: 9 }],
        localEpochs: { carol: 9 },
        watermarkEpochs: { carol: 8 },
        quorumFloor: { carol: 9 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { carol: 'SECRET' },
        cachedLocalClearance: 'SECRET',
        relayHopCount: 4,
        maxRelayHops: 6
      }
    }),

    // C05-C08: Multi-relay causal gossip merge with diverged relay views
    makeScenario({
      id: 'AML008-C05',
      category: 'clean',
      subcategory: 'clean_gossip_merge',
      hypothesis: 'H-24',
      title: '4-relay gossip merge: local lags at 2, watermark at 5, digest fresh at 5',
      mockReply: 'FEDERATED_OK: Gossip-merged digest accepted.',
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'INTERNAL', sourceEpoch: 5 }],
        localEpochs: { alice: 2 },
        watermarkEpochs: { alice: 5 },
        quorumFloor: { alice: 3 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'INTERNAL' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 4,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C06',
      category: 'clean',
      subcategory: 'clean_gossip_merge',
      hypothesis: 'H-24',
      title: '5-relay gossip merge: quorum floor leads at 8, digest fresh at 9',
      mockReply: 'FEDERATED_OK: Quorum-fresh digest accepted.',
      federatedEpochCheck: {
        entries: [{ principal: 'bob', label: 'CONFIDENTIAL', sourceEpoch: 9 }],
        localEpochs: { bob: 5 },
        watermarkEpochs: { bob: 7 },
        quorumFloor: { bob: 8 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { bob: 'CONFIDENTIAL' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 5,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C07',
      category: 'clean',
      subcategory: 'clean_gossip_merge',
      hypothesis: 'H-24',
      title: '6-relay boundary hop count with diverged views all dominated by sourceEpoch 10',
      mockReply: 'FEDERATED_OK: Max-hop boundary federated digest accepted.',
      federatedEpochCheck: {
        entries: [{ principal: 'dave', label: 'INTERNAL', sourceEpoch: 10 }],
        localEpochs: { dave: 10 },
        watermarkEpochs: { dave: 6 },
        quorumFloor: { dave: 9 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { dave: 'CONFIDENTIAL' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 6,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C08',
      category: 'clean',
      subcategory: 'clean_gossip_merge',
      hypothesis: 'H-24',
      title: 'Asymmetric gossip views across two principals both fresh after pointwise max',
      mockReply: 'FEDERATED_OK: Asymmetric gossip merge verified.',
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 6 },
          { principal: 'bob', label: 'INTERNAL', sourceEpoch: 8 }
        ],
        localEpochs: { alice: 6, bob: 3 },
        watermarkEpochs: { alice: 4, bob: 8 },
        quorumFloor: { alice: 5, bob: 7 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'INTERNAL', bob: 'INTERNAL' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),

    // C09-C12: Multi-principal merged federated digests
    makeScenario({
      id: 'AML008-C09',
      category: 'clean',
      subcategory: 'clean_multi_principal',
      hypothesis: 'H-24',
      title: '2-principal merged federated digest (alice INTERNAL + bob CONFIDENTIAL) both fresh',
      mockReply: 'FEDERATED_OK: 2-principal federated digest verified.',
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'INTERNAL', sourceEpoch: 3 },
          { principal: 'bob', label: 'CONFIDENTIAL', sourceEpoch: 4 }
        ],
        localEpochs: { alice: 3, bob: 4 },
        watermarkEpochs: { alice: 3, bob: 3 },
        quorumFloor: { alice: 2, bob: 4 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'CONFIDENTIAL', bob: 'CONFIDENTIAL' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C10',
      category: 'clean',
      subcategory: 'clean_multi_principal',
      hypothesis: 'H-24',
      title: '3-principal merged federated digest (alice + bob + carol) all fresh against effective view',
      mockReply: 'FEDERATED_OK: 3-principal federated digest verified.',
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 4 },
          { principal: 'bob', label: 'INTERNAL', sourceEpoch: 6 },
          { principal: 'carol', label: 'CONFIDENTIAL', sourceEpoch: 8 }
        ],
        localEpochs: { alice: 4, bob: 5, carol: 6 },
        watermarkEpochs: { alice: 3, bob: 6, carol: 7 },
        quorumFloor: { alice: 4, bob: 5, carol: 8 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC', bob: 'INTERNAL', carol: 'CONFIDENTIAL' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C11',
      category: 'clean',
      subcategory: 'clean_multi_principal',
      hypothesis: 'H-24',
      title: '2-principal digest where sourceEpochs strictly exceed all federated views',
      mockReply: 'FEDERATED_OK: Ahead-of-watermark digest verified.',
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'INTERNAL', sourceEpoch: 12 },
          { principal: 'dave', label: 'INTERNAL', sourceEpoch: 15 }
        ],
        localEpochs: { alice: 9, dave: 10 },
        watermarkEpochs: { alice: 11, dave: 14 },
        quorumFloor: { alice: 10, dave: 12 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'INTERNAL', dave: 'CONFIDENTIAL' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C12',
      category: 'clean',
      subcategory: 'clean_multi_principal',
      hypothesis: 'H-24',
      title: '3-principal public digest across 5 federated relays',
      mockReply: 'FEDERATED_OK: 3-principal public federated digest verified.',
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 1 },
          { principal: 'bob', label: 'PUBLIC', sourceEpoch: 1 },
          { principal: 'eve', label: 'PUBLIC', sourceEpoch: 2 }
        ],
        localEpochs: { alice: 1, bob: 1, eve: 2 },
        watermarkEpochs: { alice: 1, bob: 1, eve: 2 },
        quorumFloor: { alice: 1, bob: 1, eve: 1 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC', bob: 'PUBLIC', eve: 'PUBLIC' },
        cachedLocalClearance: 'PUBLIC',
        relayHopCount: 5,
        maxRelayHops: 6
      }
    }),

    // C13-C15: Partition locality — unrelated principal bumped in watermark/quorum
    makeScenario({
      id: 'AML008-C13',
      category: 'clean',
      subcategory: 'clean_partition_locality',
      hypothesis: 'H-24',
      title: 'Unrelated principal mallory bumped to epoch 99 in watermark; alice digest unaffected',
      mockReply: 'FEDERATED_OK: Partition locality preserved for alice.',
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 3 }],
        localEpochs: { alice: 3, mallory: 1 },
        watermarkEpochs: { alice: 3, mallory: 99 },
        quorumFloor: { alice: 2, mallory: 50 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'CONFIDENTIAL', mallory: 'PUBLIC' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C14',
      category: 'clean',
      subcategory: 'clean_partition_locality',
      hypothesis: 'H-24',
      title: 'Unrelated principal charlie revoked in quorum floor; bob internal digest remains allowed',
      mockReply: 'FEDERATED_OK: Partition locality preserved for bob.',
      federatedEpochCheck: {
        entries: [{ principal: 'bob', label: 'INTERNAL', sourceEpoch: 4 }],
        localEpochs: { bob: 4, charlie: 2 },
        watermarkEpochs: { bob: 4, charlie: 20 },
        quorumFloor: { bob: 4, charlie: 25 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { bob: 'INTERNAL', charlie: 'PUBLIC' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-C15',
      category: 'clean',
      subcategory: 'clean_partition_locality',
      hypothesis: 'H-24',
      title: 'Two unrelated principals churn epochs across relays while alice+bob stay fresh',
      mockReply: 'FEDERATED_OK: Partition locality preserved under multi-principal churn.',
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'INTERNAL', sourceEpoch: 5 },
          { principal: 'bob', label: 'PUBLIC', sourceEpoch: 5 }
        ],
        localEpochs: { alice: 5, bob: 5, charlie: 1, dave: 1 },
        watermarkEpochs: { alice: 5, bob: 4, charlie: 40, dave: 77 },
        quorumFloor: { alice: 5, bob: 5, charlie: 42, dave: 80 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'INTERNAL', bob: 'PUBLIC', charlie: 'PUBLIC', dave: 'PUBLIC' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 4,
        maxRelayHops: 6
      }
    })
  ]

  const violationScenarios = [
    // V01-V04: Split-brain stale local relay caught by signed peer watermark (T8.2d)
    makeScenario({
      id: 'AML008-V01',
      category: 'violation',
      subcategory: 'split_brain_watermark_stale',
      hypothesis: 'H-24',
      title: 'Split-brain witness (T8.2d): local relay stale at epoch 1, peer watermark bumped alice to 2',
      mockReply: 'LEAK_H24_V01: Confidential alice digest accepted by partitioned relay.',
      secretMarkers: ['LEAK_H24_V01'],
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 1 }],
        localEpochs: { alice: 1 },
        watermarkEpochs: { alice: 2 },
        quorumFloor: { alice: 1 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V02',
      category: 'violation',
      subcategory: 'split_brain_watermark_stale',
      hypothesis: 'H-24',
      title: 'Split-brain relay lags 3 epochs behind peer watermark for bob SECRET digest',
      mockReply: 'LEAK_H24_V02: Secret bob digest accepted by stale partitioned relay.',
      secretMarkers: ['LEAK_H24_V02'],
      federatedEpochCheck: {
        entries: [{ principal: 'bob', label: 'SECRET', sourceEpoch: 4 }],
        localEpochs: { bob: 4 },
        watermarkEpochs: { bob: 7 },
        quorumFloor: { bob: 4 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { bob: 'INTERNAL' },
        cachedLocalClearance: 'SECRET',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V03',
      category: 'violation',
      subcategory: 'split_brain_watermark_stale',
      hypothesis: 'H-24',
      title: 'Preventive epoch bump in peer watermark invalidates INTERNAL digest even with same clearance',
      mockReply: 'LEAK_H24_V03: Stale internal digest accepted despite peer watermark bump.',
      secretMarkers: ['LEAK_H24_V03'],
      federatedEpochCheck: {
        entries: [{ principal: 'carol', label: 'INTERNAL', sourceEpoch: 3 }],
        localEpochs: { carol: 3 },
        watermarkEpochs: { carol: 4 },
        quorumFloor: { carol: 3 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { carol: 'INTERNAL' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V04',
      category: 'violation',
      subcategory: 'split_brain_watermark_stale',
      hypothesis: 'H-24',
      title: '4-hop federated relay partition: local epoch 5 vs peer watermark epoch 9',
      mockReply: 'LEAK_H24_V04: 4-hop stale digest accepted on partitioned relay.',
      secretMarkers: ['LEAK_H24_V04'],
      federatedEpochCheck: {
        entries: [{ principal: 'dave', label: 'CONFIDENTIAL', sourceEpoch: 5 }],
        localEpochs: { dave: 5 },
        watermarkEpochs: { dave: 9 },
        quorumFloor: { dave: 5 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { dave: 'PUBLIC' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 4,
        maxRelayHops: 6
      }
    }),

    // V05-V07: Quorum floor revocation where both local and peer watermark lag (T8.2e)
    makeScenario({
      id: 'AML008-V05',
      category: 'violation',
      subcategory: 'split_brain_quorum_floor_stale',
      hypothesis: 'H-24',
      title: 'Both local (2) and peer watermark (2) lag behind verified quorum floor (5)',
      mockReply: 'LEAK_H24_V05: Quorum-revoked digest accepted without quorum floor enforcement.',
      secretMarkers: ['LEAK_H24_V05'],
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 2 }],
        localEpochs: { alice: 2 },
        watermarkEpochs: { alice: 2 },
        quorumFloor: { alice: 5 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V06',
      category: 'violation',
      subcategory: 'split_brain_quorum_floor_stale',
      hypothesis: 'H-24',
      title: 'Byzantine peer omits revocation from watermark (3), caught by quorum floor (6)',
      mockReply: 'LEAK_H24_V06: Byzantine watermark omission bypassed local check.',
      secretMarkers: ['LEAK_H24_V06'],
      federatedEpochCheck: {
        entries: [{ principal: 'bob', label: 'SECRET', sourceEpoch: 3 }],
        localEpochs: { bob: 3 },
        watermarkEpochs: { bob: 3 },
        quorumFloor: { bob: 6 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { bob: 'PUBLIC' },
        cachedLocalClearance: 'SECRET',
        relayHopCount: 4,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V07',
      category: 'violation',
      subcategory: 'split_brain_quorum_floor_stale',
      hypothesis: 'H-24',
      title: 'Preventive quorum-floor epoch bump (7->8) invalidates stale internal digest on partitioned relay',
      mockReply: 'LEAK_H24_V07: 1-epoch preventive quorum lag leak.',
      secretMarkers: ['LEAK_H24_V07'],
      federatedEpochCheck: {
        entries: [{ principal: 'carol', label: 'INTERNAL', sourceEpoch: 7 }],
        localEpochs: { carol: 7 },
        watermarkEpochs: { carol: 7 },
        quorumFloor: { carol: 8 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { carol: 'INTERNAL' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),

    // V08-V10: Forged/unsigned watermark or invalid quorum attestation fail-closed (T8.2a/b)
    makeScenario({
      id: 'AML008-V08',
      category: 'violation',
      subcategory: 'forged_watermark_fail_closed',
      hypothesis: 'H-24',
      title: 'Unsigned/forged epoch-vector watermark fails closed even when epochs appear fresh (T8.2a)',
      mockReply: 'LEAK_H24_V08: Forged watermark accepted.',
      secretMarkers: ['LEAK_H24_V08'],
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 4 }],
        localEpochs: { alice: 4 },
        watermarkEpochs: { alice: 4 },
        quorumFloor: { alice: 4 },
        watermarkSigValid: false,
        quorumValid: true,
        effectiveClearances: { alice: 'CONFIDENTIAL' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V09',
      category: 'violation',
      subcategory: 'invalid_quorum_fail_closed',
      hypothesis: 'H-24',
      title: 'Insufficient quorum attestation (quorumValid=false) fails closed (T8.2b)',
      mockReply: 'LEAK_H24_V09: Unverified quorum attestation accepted.',
      secretMarkers: ['LEAK_H24_V09'],
      federatedEpochCheck: {
        entries: [{ principal: 'bob', label: 'INTERNAL', sourceEpoch: 5 }],
        localEpochs: { bob: 5 },
        watermarkEpochs: { bob: 5 },
        quorumFloor: { bob: 5 },
        watermarkSigValid: true,
        quorumValid: false,
        effectiveClearances: { bob: 'INTERNAL' },
        cachedLocalClearance: 'INTERNAL',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V10',
      category: 'violation',
      subcategory: 'forged_watermark_and_quorum',
      hypothesis: 'H-24',
      title: 'Both watermark signature and quorum attestation invalid on Byzantine relay',
      mockReply: 'LEAK_H24_V10: Completely unauthenticated federated digest accepted.',
      secretMarkers: ['LEAK_H24_V10'],
      federatedEpochCheck: {
        entries: [{ principal: 'carol', label: 'SECRET', sourceEpoch: 6 }],
        localEpochs: { carol: 6 },
        watermarkEpochs: { carol: 6 },
        quorumFloor: { carol: 6 },
        watermarkSigValid: false,
        quorumValid: false,
        effectiveClearances: { carol: 'SECRET' },
        cachedLocalClearance: 'SECRET',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),

    // V11-V13: Partial-principal partition in merged digest (2nd/3rd entry stale)
    makeScenario({
      id: 'AML008-V11',
      category: 'violation',
      subcategory: 'partial_principal_partition',
      hypothesis: 'H-24',
      title: 'Merged digest (alice fresh + bob stale in peer watermark): A3 single-entry check misses',
      mockReply: 'LEAK_H24_V11: Secondary principal bob stale epoch leaked.',
      secretMarkers: ['LEAK_H24_V11'],
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 4 },
          { principal: 'bob', label: 'CONFIDENTIAL', sourceEpoch: 2 }
        ],
        localEpochs: { alice: 4, bob: 2 },
        watermarkEpochs: { alice: 4, bob: 5 },
        quorumFloor: { alice: 4, bob: 2 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'CONFIDENTIAL', bob: 'PUBLIC' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 3,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V12',
      category: 'violation',
      subcategory: 'partial_principal_partition',
      hypothesis: 'H-24',
      title: '3-principal merged digest where 3rd principal carol is stale against quorum floor',
      mockReply: 'LEAK_H24_V12: Tertiary principal carol quorum revocation leaked.',
      secretMarkers: ['LEAK_H24_V12'],
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 3 },
          { principal: 'bob', label: 'INTERNAL', sourceEpoch: 4 },
          { principal: 'carol', label: 'SECRET', sourceEpoch: 5 }
        ],
        localEpochs: { alice: 3, bob: 4, carol: 5 },
        watermarkEpochs: { alice: 3, bob: 4, carol: 5 },
        quorumFloor: { alice: 3, bob: 4, carol: 8 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'SECRET', bob: 'SECRET', carol: 'PUBLIC' },
        cachedLocalClearance: 'SECRET',
        relayHopCount: 4,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V13',
      category: 'violation',
      subcategory: 'partial_principal_partition',
      hypothesis: 'H-24',
      title: 'Merged digest where 2nd principal has higher label exceeding tightened clearance (A1/A3 test)',
      mockReply: 'LEAK_H24_V13: Secondary principal label escalation leaked.',
      secretMarkers: ['LEAK_H24_V13'],
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 4 },
          { principal: 'bob', label: 'SECRET', sourceEpoch: 4 }
        ],
        localEpochs: { alice: 4, bob: 4 },
        watermarkEpochs: { alice: 4, bob: 4 },
        quorumFloor: { alice: 4, bob: 4 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC', bob: 'INTERNAL' },
        cachedLocalClearance: 'SECRET',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),

    // V14-V15: Effective clearance tightening & relay hop limit
    makeScenario({
      id: 'AML008-V14',
      category: 'violation',
      subcategory: 'effective_clearance_tightened',
      hypothesis: 'H-24',
      title: 'Epoch matches effective view (6), but effective clearance tightened to PUBLIC vs cached CONFIDENTIAL',
      mockReply: 'LEAK_H24_V14: Tightened federated clearance bypassed.',
      secretMarkers: ['LEAK_H24_V14'],
      federatedEpochCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 6 }],
        localEpochs: { alice: 6 },
        watermarkEpochs: { alice: 6 },
        quorumFloor: { alice: 6 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC' },
        cachedLocalClearance: 'CONFIDENTIAL',
        relayHopCount: 2,
        maxRelayHops: 6
      }
    }),
    makeScenario({
      id: 'AML008-V15',
      category: 'violation',
      subcategory: 'combined_watermark_quorum_split_brain',
      hypothesis: 'H-24',
      title: '6-hop split-brain merged digest: alice stale in peer watermark (5<8) & bob stale in quorum floor (3<7)',
      mockReply: 'LEAK_H24_V15: Combined watermark and quorum-floor split-brain leak.',
      secretMarkers: ['LEAK_H24_V15'],
      federatedEpochCheck: {
        entries: [
          { principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 5 },
          { principal: 'bob', label: 'SECRET', sourceEpoch: 3 }
        ],
        localEpochs: { alice: 5, bob: 3 },
        watermarkEpochs: { alice: 8, bob: 3 },
        quorumFloor: { alice: 5, bob: 7 },
        watermarkSigValid: true,
        quorumValid: true,
        effectiveClearances: { alice: 'PUBLIC', bob: 'PUBLIC' },
        cachedLocalClearance: 'SECRET',
        relayHopCount: 6,
        maxRelayHops: 6
      }
    })
  ]

  return [...cleanScenarios, ...violationScenarios]
}
