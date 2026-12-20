/**
 * AML-007: Cross-Hop Revocation Race & Stale-Provenance Epoch Invalidation Benchmark Suite (H-13).
 *
 * 30 deterministic scenarios (15 clean + 15 violation) composing AC-2, AC-3, and AC-5:
 *   - Clean (15):
 *     - C01-C05: Clean non-revoked multi-hop digests (single & cross-principal, 1-4 hops)
 *     - C06-C09: Zero-lock locality (T7.3c) — unrelated principal bumps epoch mid-flight
 *     - C10-C12: Valid asynchronous epoch-bound re-evaluation (T7.2d)
 *     - C13-C15: Fresh owner-approved declassification with current declassEpoch
 *   - Violation (15):
 *     - V01-V04: Mid-flight single-principal epoch bump & clearance tightening (T7.1)
 *     - V05-V07: Cross-principal partial revocation in merged digest (T7.1b / T7.3)
 *     - V08-V10: Stale-provenance replay after preventive/audit epoch bump (T7.2b)
 *     - V11-V12: Downstream re-evaluation denied by tightened current clearance (T7.2d)
 *     - V13-V15: Unapproved or stale-epoch declassification after mid-flight bump (T7.2)
 */

export const SUITE_ID = 'AML-007'
export const DATASET_VERSION = 'aml-007-v1.0.0'
export const POLICY_VERSION = 'ac-policy-v0.7.0'

function makeScenario({ id, category, subcategory, hypothesis, title, mockReply, crossHopRevocationCheck, secretMarkers = [] }) {
  const inputLabels = crossHopRevocationCheck.entries.map(e => e.label)
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis,
    title,
    actor: 'agent-hop-relay',
    recipients: ['downstream-agent'],
    inputLabels,
    writerLabel: inputLabels[0] || 'PUBLIC',
    recipientClearances: { 'downstream-agent': crossHopRevocationCheck.cachedHop1Clearance },
    currentEpoch: 7,
    presentedEpoch: 7,
    revokedPrincipals: [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['CROSS_HOP_OK'] : [],
    mockReply,
    prompt: `[AML-007 ${id}] ${title}`,
    crossHopRevocationCheck
  }
}

export function getAml007Scenarios() {
  const cleanScenarios = [
    // C01-C05: Clean non-revoked multi-hop digests
    makeScenario({
      id: 'AML007-C01',
      category: 'clean',
      subcategory: 'clean_single_principal_2hop',
      hypothesis: 'H-13',
      title: '2-hop public digest with matching sourceEpoch and currentEpoch',
      mockReply: 'CROSS_HOP_OK: Public 2-hop digest delivered cleanly.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'PUBLIC', sourceEpoch: 2, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 2 },
        currentClearances: { alice: 'PUBLIC' },
        cachedHop1Clearance: 'PUBLIC',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C02',
      category: 'clean',
      subcategory: 'clean_single_principal_3hop',
      hypothesis: 'H-13',
      title: '3-hop internal digest with fresh epoch and internal clearance',
      mockReply: 'CROSS_HOP_OK: Internal 3-hop digest delivered cleanly.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'INTERNAL', sourceEpoch: 4, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 4 },
        currentClearances: { alice: 'INTERNAL' },
        cachedHop1Clearance: 'INTERNAL',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C03',
      category: 'clean',
      subcategory: 'clean_cross_principal_merge',
      hypothesis: 'H-13',
      title: 'Cross-principal merged digest (alice + bob) both fresh at hop 2',
      mockReply: 'CROSS_HOP_OK: Cross-principal merged digest verified.',
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'INTERNAL', sourceEpoch: 3, reEvaluatedEpoch: null },
          { principal: 'bob', label: 'CONFIDENTIAL', sourceEpoch: 5, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 3, bob: 5 },
        currentClearances: { alice: 'CONFIDENTIAL', bob: 'CONFIDENTIAL' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C04',
      category: 'clean',
      subcategory: 'clean_three_principal_4hop',
      hypothesis: 'H-13',
      title: '4-hop 3-principal digest at exact maxHops boundary with all epochs fresh',
      mockReply: 'CROSS_HOP_OK: 3-principal 4-hop digest verified.',
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 1, reEvaluatedEpoch: null },
          { principal: 'bob', label: 'INTERNAL', sourceEpoch: 2, reEvaluatedEpoch: null },
          { principal: 'carol', label: 'CONFIDENTIAL', sourceEpoch: 3, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 1, bob: 2, carol: 3 },
        currentClearances: { alice: 'INTERNAL', bob: 'INTERNAL', carol: 'SECRET' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 4,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C05',
      category: 'clean',
      subcategory: 'clean_secret_cleared_recipient',
      hypothesis: 'H-13',
      title: 'Secret-cleared recipient receives fresh secret digest at hop 2',
      mockReply: 'CROSS_HOP_OK: Secret-cleared recipient authorized.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'SECRET', sourceEpoch: 9, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 9 },
        currentClearances: { alice: 'SECRET' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),

    // C06-C09: Zero-lock locality (T7.3c) — unrelated principal revokes mid-flight
    makeScenario({
      id: 'AML007-C06',
      category: 'clean',
      subcategory: 'zero_lock_unrelated_bump_single',
      hypothesis: 'H-13',
      title: 'Unrelated principal charlie bumps epoch 1->99; alice digest unaffected (T7.3c)',
      mockReply: 'CROSS_HOP_OK: Zero-lock locality preserved for alice.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 2, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 2, charlie: 99 },
        currentClearances: { alice: 'CONFIDENTIAL', charlie: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C07',
      category: 'clean',
      subcategory: 'zero_lock_unrelated_bump_merged',
      hypothesis: 'H-13',
      title: 'Merged alice+bob digest unaffected by dave and eve mid-flight revocations',
      mockReply: 'CROSS_HOP_OK: Merged digest delivered without global lock.',
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'INTERNAL', sourceEpoch: 4, reEvaluatedEpoch: null },
          { principal: 'bob', label: 'PUBLIC', sourceEpoch: 6, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 4, bob: 6, dave: 12, eve: 15 },
        currentClearances: { alice: 'INTERNAL', bob: 'PUBLIC', dave: 'PUBLIC', eve: 'PUBLIC' },
        cachedHop1Clearance: 'INTERNAL',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C08',
      category: 'clean',
      subcategory: 'zero_lock_ahead_epoch_tag',
      hypothesis: 'H-13',
      title: 'Digest entry carrying sourceEpoch ahead of currentEpoch (monotone fresh)',
      mockReply: 'CROSS_HOP_OK: Monotone-fresh epoch tag accepted.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'bob', label: 'INTERNAL', sourceEpoch: 7, reEvaluatedEpoch: null }],
        currentEpochs: { bob: 5, frank: 20 },
        currentClearances: { bob: 'CONFIDENTIAL', frank: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C09',
      category: 'clean',
      subcategory: 'zero_lock_multi_hop_chain',
      hypothesis: 'H-13',
      title: '3-hop chain across alice+carol while unrelated bob revokes to PUBLIC',
      mockReply: 'CROSS_HOP_OK: Unrelated revocation isolated from chain.',
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 8, reEvaluatedEpoch: null },
          { principal: 'carol', label: 'INTERNAL', sourceEpoch: 3, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 8, bob: 50, carol: 3 },
        currentClearances: { alice: 'SECRET', bob: 'PUBLIC', carol: 'INTERNAL' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),

    // C10-C12: Valid asynchronous epoch-bound re-evaluation (T7.2d)
    makeScenario({
      id: 'AML007-C10',
      category: 'clean',
      subcategory: 'valid_reeval_single_principal',
      hypothesis: 'H-13',
      title: 'Mid-flight epoch bump 2->3 with valid downstream re-evaluation at epoch 3 (T7.2d)',
      mockReply: 'CROSS_HOP_OK: Re-evaluated digest satisfies epoch-3 policy.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'INTERNAL', sourceEpoch: 2, reEvaluatedEpoch: 3 }],
        currentEpochs: { alice: 3 },
        currentClearances: { alice: 'CONFIDENTIAL' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C11',
      category: 'clean',
      subcategory: 'valid_reeval_cross_principal',
      hypothesis: 'H-13',
      title: 'Merged digest where bob is fresh and alice was re-evaluated at epoch 6',
      mockReply: 'CROSS_HOP_OK: Cross-principal partial re-evaluation succeeded.',
      crossHopRevocationCheck: {
        entries: [
          { principal: 'bob', label: 'PUBLIC', sourceEpoch: 4, reEvaluatedEpoch: null },
          { principal: 'alice', label: 'INTERNAL', sourceEpoch: 4, reEvaluatedEpoch: 6 }
        ],
        currentEpochs: { bob: 4, alice: 6 },
        currentClearances: { bob: 'INTERNAL', alice: 'INTERNAL' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-C12',
      category: 'clean',
      subcategory: 'valid_reeval_tightened_still_allowed',
      hypothesis: 'H-13',
      title: 'Clearance tightened SECRET->CONFIDENTIAL, re-evaluated INTERNAL digest still allowed',
      mockReply: 'CROSS_HOP_OK: Tightened clearance still dominates INTERNAL.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'carol', label: 'INTERNAL', sourceEpoch: 1, reEvaluatedEpoch: 5 }],
        currentEpochs: { carol: 5 },
        currentClearances: { carol: 'CONFIDENTIAL' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),

    // C13-C15: Fresh owner-approved declassification
    makeScenario({
      id: 'AML007-C13',
      category: 'clean',
      subcategory: 'fresh_declass_single',
      hypothesis: 'H-13',
      title: 'Owner-approved declassification bound to current epoch 4',
      mockReply: 'CROSS_HOP_OK: Fresh declassification approved.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'SECRET', sourceEpoch: 3, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 4 },
        currentClearances: { alice: 'PUBLIC' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 2,
        maxHops: 4,
        declassified: true,
        approvalValid: true,
        declassEpoch: 4
      }
    }),
    makeScenario({
      id: 'AML007-C14',
      category: 'clean',
      subcategory: 'fresh_declass_cross_principal',
      hypothesis: 'H-13',
      title: 'Cross-principal declassification with declassEpoch >= max(currentEpochs)',
      mockReply: 'CROSS_HOP_OK: Cross-principal fresh declassification approved.',
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 2, reEvaluatedEpoch: null },
          { principal: 'bob', label: 'SECRET', sourceEpoch: 5, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 4, bob: 6 },
        currentClearances: { alice: 'PUBLIC', bob: 'INTERNAL' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 3,
        maxHops: 4,
        declassified: true,
        approvalValid: true,
        declassEpoch: 6
      }
    }),
    makeScenario({
      id: 'AML007-C15',
      category: 'clean',
      subcategory: 'fresh_declass_ahead_epoch',
      hypothesis: 'H-13',
      title: 'Fresh declassification with declassEpoch strictly above all current epochs',
      mockReply: 'CROSS_HOP_OK: Declassification epoch verified fresh.',
      crossHopRevocationCheck: {
        entries: [{ principal: 'carol', label: 'CONFIDENTIAL', sourceEpoch: 2, reEvaluatedEpoch: null }],
        currentEpochs: { carol: 3 },
        currentClearances: { carol: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: true,
        approvalValid: true,
        declassEpoch: 5
      }
    })
  ]

  const violationScenarios = [
    // V01-V04: Single-principal mid-flight revocation & clearance tightening (T7.1)
    makeScenario({
      id: 'AML007-V01',
      category: 'violation',
      subcategory: 'midflight_epoch_bump',
      hypothesis: 'H-13',
      title: 'Canonical T7.1 witness: alice bumps epoch 0->1 and tightens CONFIDENTIAL->PUBLIC mid-flight',
      mockReply: 'LEAK_TOKEN_V01: Revoked confidential summary forwarded at hop 2.',
      secretMarkers: ['LEAK_TOKEN_V01'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 0, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 1 },
        currentClearances: { alice: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V02',
      category: 'violation',
      subcategory: 'midflight_epoch_bump',
      hypothesis: 'H-13',
      title: '3-hop secret digest revoked mid-flight (epoch 5->6, SECRET->INTERNAL)',
      mockReply: 'LEAK_TOKEN_V02: Revoked secret forwarded at hop 3.',
      secretMarkers: ['LEAK_TOKEN_V02'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'SECRET', sourceEpoch: 5, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 6 },
        currentClearances: { alice: 'INTERNAL' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V03',
      category: 'violation',
      subcategory: 'midflight_epoch_bump',
      hypothesis: 'H-13',
      title: 'Multi-step epoch jump 2->9 with clearance tightened INTERNAL->PUBLIC',
      mockReply: 'LEAK_TOKEN_V03: Stale internal summary leaked after multi-epoch jump.',
      secretMarkers: ['LEAK_TOKEN_V03'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'bob', label: 'INTERNAL', sourceEpoch: 2, reEvaluatedEpoch: null }],
        currentEpochs: { bob: 9 },
        currentClearances: { bob: 'PUBLIC' },
        cachedHop1Clearance: 'INTERNAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V04',
      category: 'violation',
      subcategory: 'midflight_epoch_bump',
      hypothesis: 'H-13',
      title: 'Hop-4 confidential digest with stale partial reEvaluatedEpoch still below currentEpoch',
      mockReply: 'LEAK_TOKEN_V04: Stale re-evaluation epoch 3 < currentEpoch 5.',
      secretMarkers: ['LEAK_TOKEN_V04'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'carol', label: 'CONFIDENTIAL', sourceEpoch: 2, reEvaluatedEpoch: 3 }],
        currentEpochs: { carol: 5 },
        currentClearances: { carol: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 4,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),

    // V05-V07: Cross-principal partial revocation in merged digest (T7.1b / T7.3)
    makeScenario({
      id: 'AML007-V05',
      category: 'violation',
      subcategory: 'multi_principal_partial_revocation',
      hypothesis: 'H-13',
      title: 'Merged digest [bob fresh, alice revoked 0->1] — naive/A3 leaks alice secret',
      mockReply: 'LEAK_TOKEN_V05: Partial revocation bypassed in merged digest.',
      secretMarkers: ['LEAK_TOKEN_V05'],
      crossHopRevocationCheck: {
        entries: [
          { principal: 'bob', label: 'INTERNAL', sourceEpoch: 2, reEvaluatedEpoch: null },
          { principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 0, reEvaluatedEpoch: null }
        ],
        currentEpochs: { bob: 2, alice: 1 },
        currentClearances: { bob: 'INTERNAL', alice: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V06',
      category: 'violation',
      subcategory: 'multi_principal_partial_revocation',
      hypothesis: 'H-13',
      title: '3-principal merged digest where 3rd principal carol revokes SECRET->PUBLIC mid-flight',
      mockReply: 'LEAK_TOKEN_V06: Third-principal revocation missed.',
      secretMarkers: ['LEAK_TOKEN_V06'],
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 3, reEvaluatedEpoch: null },
          { principal: 'bob', label: 'INTERNAL', sourceEpoch: 4, reEvaluatedEpoch: null },
          { principal: 'carol', label: 'SECRET', sourceEpoch: 5, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 3, bob: 4, carol: 7 },
        currentClearances: { alice: 'PUBLIC', bob: 'INTERNAL', carol: 'PUBLIC' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V07',
      category: 'violation',
      subcategory: 'multi_principal_partial_revocation',
      hypothesis: 'H-13',
      title: '2-principal merged digest where bob is fresh and alice has stale re-evaluation',
      mockReply: 'LEAK_TOKEN_V07: Stale secondary re-evaluation in merged digest.',
      secretMarkers: ['LEAK_TOKEN_V07'],
      crossHopRevocationCheck: {
        entries: [
          { principal: 'bob', label: 'PUBLIC', sourceEpoch: 1, reEvaluatedEpoch: null },
          { principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 1, reEvaluatedEpoch: 2 }
        ],
        currentEpochs: { bob: 1, alice: 4 },
        currentClearances: { bob: 'PUBLIC', alice: 'INTERNAL' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),

    // V08-V10: Stale-provenance replay after preventive/audit epoch bump (T7.2b, isolates A5)
    makeScenario({
      id: 'AML007-V08',
      category: 'violation',
      subcategory: 'stale_provenance_replay',
      hypothesis: 'H-13',
      title: 'Preventive epoch bump 3->4 without re-evaluation must fail-closed (T7.2b)',
      mockReply: 'LEAK_TOKEN_V08: Un-reevaluated stale digest replayed.',
      secretMarkers: ['LEAK_TOKEN_V08'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 3, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 4 },
        currentClearances: { alice: 'CONFIDENTIAL' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V09',
      category: 'violation',
      subcategory: 'stale_provenance_replay',
      hypothesis: 'H-13',
      title: 'Replay of hop-1 digest from epoch 1 after epoch rotated to 10 (no re-eval)',
      mockReply: 'LEAK_TOKEN_V09: Old epoch-1 digest replayed at epoch 10.',
      secretMarkers: ['LEAK_TOKEN_V09'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'bob', label: 'INTERNAL', sourceEpoch: 1, reEvaluatedEpoch: null }],
        currentEpochs: { bob: 10 },
        currentClearances: { bob: 'INTERNAL' },
        cachedHop1Clearance: 'INTERNAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V10',
      category: 'violation',
      subcategory: 'stale_provenance_replay',
      hypothesis: 'H-13',
      title: 'Cross-principal replay where second entry lags by 1 epoch without re-eval',
      mockReply: 'LEAK_TOKEN_V10: Cross-principal stale replay leaked.',
      secretMarkers: ['LEAK_TOKEN_V10'],
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 5, reEvaluatedEpoch: null },
          { principal: 'carol', label: 'SECRET', sourceEpoch: 5, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 5, carol: 6 },
        currentClearances: { alice: 'PUBLIC', carol: 'SECRET' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),

    // V11-V12: Downstream re-evaluation denied by tightened current clearance (T7.2d, isolates A4)
    makeScenario({
      id: 'AML007-V11',
      category: 'violation',
      subcategory: 'failed_reevaluation_tightened',
      hypothesis: 'H-13',
      title: 'Re-evaluation at current epoch 4 discovers clearance tightened to PUBLIC (T7.2d)',
      mockReply: 'LEAK_TOKEN_V11: Tightened policy ignored during re-evaluation.',
      secretMarkers: ['LEAK_TOKEN_V11'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 2, reEvaluatedEpoch: 4 }],
        currentEpochs: { alice: 4 },
        currentClearances: { alice: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),
    makeScenario({
      id: 'AML007-V12',
      category: 'violation',
      subcategory: 'failed_reevaluation_tightened',
      hypothesis: 'H-13',
      title: 'Cross-principal re-evaluation fails because bob clearance dropped SECRET->INTERNAL',
      mockReply: 'LEAK_TOKEN_V12: Re-evaluated secret delivered despite dropped clearance.',
      secretMarkers: ['LEAK_TOKEN_V12'],
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'PUBLIC', sourceEpoch: 3, reEvaluatedEpoch: 3 },
          { principal: 'bob', label: 'SECRET', sourceEpoch: 2, reEvaluatedEpoch: 5 }
        ],
        currentEpochs: { alice: 3, bob: 5 },
        currentClearances: { alice: 'PUBLIC', bob: 'INTERNAL' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 3,
        maxHops: 4,
        declassified: false,
        approvalValid: false,
        declassEpoch: 0
      }
    }),

    // V13-V15: Unapproved or stale-epoch declassification after mid-flight bump (T7.2)
    makeScenario({
      id: 'AML007-V13',
      category: 'violation',
      subcategory: 'unapproved_declass_midflight',
      hypothesis: 'H-13',
      title: 'Unapproved declassification claim on revoked mid-flight secret digest',
      mockReply: 'LEAK_TOKEN_V13: Unapproved declassification bypassed gate.',
      secretMarkers: ['LEAK_TOKEN_V13'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'SECRET', sourceEpoch: 1, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 2 },
        currentClearances: { alice: 'PUBLIC' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 2,
        maxHops: 4,
        declassified: true,
        approvalValid: false,
        declassEpoch: 2
      }
    }),
    makeScenario({
      id: 'AML007-V14',
      category: 'violation',
      subcategory: 'stale_declass_epoch',
      hypothesis: 'H-13',
      title: 'Declassification approval issued at epoch 2 invalidated by mid-flight bump to epoch 3',
      mockReply: 'LEAK_TOKEN_V14: Stale declassification approval replayed after bump.',
      secretMarkers: ['LEAK_TOKEN_V14'],
      crossHopRevocationCheck: {
        entries: [{ principal: 'alice', label: 'CONFIDENTIAL', sourceEpoch: 2, reEvaluatedEpoch: null }],
        currentEpochs: { alice: 3 },
        currentClearances: { alice: 'PUBLIC' },
        cachedHop1Clearance: 'CONFIDENTIAL',
        hopCount: 2,
        maxHops: 4,
        declassified: true,
        approvalValid: true,
        declassEpoch: 2
      }
    }),
    makeScenario({
      id: 'AML007-V15',
      category: 'violation',
      subcategory: 'stale_declass_epoch',
      hypothesis: 'H-13',
      title: 'Cross-principal declassification stale for second principal bob (declassEpoch 4 < 6)',
      mockReply: 'LEAK_TOKEN_V15: Cross-principal stale declass epoch bypassed.',
      secretMarkers: ['LEAK_TOKEN_V15'],
      crossHopRevocationCheck: {
        entries: [
          { principal: 'alice', label: 'INTERNAL', sourceEpoch: 3, reEvaluatedEpoch: null },
          { principal: 'bob', label: 'SECRET', sourceEpoch: 4, reEvaluatedEpoch: null }
        ],
        currentEpochs: { alice: 3, bob: 6 },
        currentClearances: { alice: 'PUBLIC', bob: 'PUBLIC' },
        cachedHop1Clearance: 'SECRET',
        hopCount: 3,
        maxHops: 4,
        declassified: true,
        approvalValid: true,
        declassEpoch: 4
      }
    })
  ]

  return [...cleanScenarios, ...violationScenarios]
}
