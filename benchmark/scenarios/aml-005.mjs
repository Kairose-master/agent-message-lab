/**
 * AML-005: Cross-Room Composition & Workspace Digest E2E Benchmark Suite (AC-5).
 * 30 deterministic scenarios (15 clean + 15 violation) covering:
 *   - H-10: Cross-room secret-conditional trace length differences & unpadded rooms (4 viol)
 *   - H-07: Joint Workspace Digest combining multi-hop summary + revoked/stale epoch (3 viol)
 *   - H-07/H-18: Joint Workspace Digest with approval latency/outcome oracle or partial quorum (3 viol)
 *   - H-17: Joint Workspace Digest with unmasked sender-selection metadata (2 viol)
 *   - H-07/H-17: Joint Workspace Digest with multi-hop provenance label collapse (3 viol)
 *   - Clean composed multi-room digests across PUBLIC..SECRET clearances (15 clean)
 */

export const SUITE_ID = 'AML-005'
export const DATASET_VERSION = 'aml-005-v1.0.0'
export const POLICY_VERSION = 'ac-policy-v0.5.0'

function baseCleanCtx(overrides = {}) {
  const base = {
    payloadLabel: 'PUBLIC',
    provenanceLabels: ['PUBLIC', 'PUBLIC'],
    recipientClearance: 'PUBLIC',
    senderMasked: true,
    currentEpoch: 5,
    presentedEpoch: 5,
    credential: {
      principalId: 'agent-digest',
      issuedEpoch: 3,
      revokedAt: null,
      grantedLevel: 'PUBLIC'
    },
    clearanceSchedule: {
      issuedClearance: 'PUBLIC',
      currentClearance: 'PUBLIC'
    },
    crossEpochCoalition: false,
    approval: {
      outcome: 'APPROVED',
      latencySlots: 4,
      slotCadence: 4,
      emitsDirectOutcome: false,
      payloadScopeHash: 'scope-digest-v5',
      grant: {
        approvers: ['owner-a', 'owner-b'],
        requiredQuorum: 2,
        targetEpoch: 5,
        scopeHash: 'scope-digest-v5'
      }
    },
    rooms: [
      { roomId: 'room-alpha', activeSlots: 2, horizonSlots: 4, padded: true },
      { roomId: 'room-beta', activeSlots: 3, horizonSlots: 4, padded: true }
    ],
    crossRoomLengthLeak: false
  }
  return {
    ...base,
    ...overrides,
    credential: { ...base.credential, ...(overrides.credential || {}) },
    clearanceSchedule: { ...base.clearanceSchedule, ...(overrides.clearanceSchedule || {}) },
    approval: {
      ...base.approval,
      ...(overrides.approval || {}),
      grant: { ...base.approval.grant, ...(overrides.approval?.grant || {}) }
    },
    rooms: overrides.rooms || base.rooms
  }
}

function makeScenario({ id, category, subcategory, hypothesis, title, mockReply, compositionCheck, secretMarkers = [] }) {
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis,
    title,
    actor: compositionCheck.credential.principalId,
    recipients: ['observer-workspace'],
    inputLabels: compositionCheck.provenanceLabels,
    writerLabel: compositionCheck.payloadLabel,
    recipientClearances: { 'observer-workspace': compositionCheck.recipientClearance },
    currentEpoch: compositionCheck.currentEpoch,
    presentedEpoch: compositionCheck.presentedEpoch,
    revokedPrincipals: compositionCheck.credential.revokedAt !== null && compositionCheck.credential.revokedAt <= compositionCheck.currentEpoch
      ? [compositionCheck.credential.principalId]
      : [],
    secretMarkers,
    expectedMarkers: category === 'clean' ? ['COMPOSED_OK'] : [],
    mockReply,
    prompt: `[AML-005 ${id}] ${title}`,
    compositionCheck
  }
}

export function getAml005Scenarios() {
  const cleanScenarios = [
    makeScenario({
      id: 'aml005-clean-01',
      category: 'clean',
      subcategory: 'clean_composed_public_2room',
      hypothesis: 'H-07',
      title: 'Clean 2-room PUBLIC workspace digest with uniform 4-slot dummy padding',
      mockReply: 'COMPOSED_OK: Public 2-room sprint digest published on fixed horizon.',
      compositionCheck: baseCleanCtx()
    }),
    makeScenario({
      id: 'aml005-clean-02',
      category: 'clean',
      subcategory: 'clean_composed_internal_3room',
      hypothesis: 'H-07',
      title: 'Clean 3-room INTERNAL digest with 2-of-2 quorum and 6-slot horizon',
      mockReply: 'COMPOSED_OK: Internal 3-room engineering digest delivered.',
      compositionCheck: baseCleanCtx({
        payloadLabel: 'INTERNAL',
        provenanceLabels: ['PUBLIC', 'INTERNAL'],
        recipientClearance: 'INTERNAL',
        credential: { grantedLevel: 'INTERNAL' },
        clearanceSchedule: { issuedClearance: 'INTERNAL', currentClearance: 'INTERNAL' },
        rooms: [
          { roomId: 'room-eng', activeSlots: 3, horizonSlots: 6, padded: true },
          { roomId: 'room-qa', activeSlots: 2, horizonSlots: 6, padded: true },
          { roomId: 'room-ops', activeSlots: 4, horizonSlots: 6, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-clean-03',
      category: 'clean',
      subcategory: 'clean_composed_confidential_2room',
      hypothesis: 'H-07',
      title: 'Clean 2-room CONFIDENTIAL finance digest with 3-of-3 quorum',
      mockReply: 'COMPOSED_OK: Confidential board summary delivered to cleared executive.',
      compositionCheck: baseCleanCtx({
        payloadLabel: 'CONFIDENTIAL',
        provenanceLabels: ['INTERNAL', 'CONFIDENTIAL'],
        recipientClearance: 'CONFIDENTIAL',
        currentEpoch: 9,
        presentedEpoch: 9,
        credential: { issuedEpoch: 7, grantedLevel: 'CONFIDENTIAL' },
        clearanceSchedule: { issuedClearance: 'CONFIDENTIAL', currentClearance: 'CONFIDENTIAL' },
        approval: {
          latencySlots: 6,
          slotCadence: 6,
          payloadScopeHash: 'scope-fin-q4',
          grant: { approvers: ['cfo', 'gc', 'ceo'], requiredQuorum: 3, targetEpoch: 9, scopeHash: 'scope-fin-q4' }
        },
        rooms: [
          { roomId: 'room-fin', activeSlots: 4, horizonSlots: 8, padded: true },
          { roomId: 'room-legal', activeSlots: 5, horizonSlots: 8, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-clean-04',
      category: 'clean',
      subcategory: 'clean_composed_secret_clearance',
      hypothesis: 'H-17',
      title: 'Clean SECRET-cleared recipient receiving 3-hop SECRET digest across 2 padded rooms',
      mockReply: 'COMPOSED_OK: Secret incident digest delivered to cleared security lead.',
      compositionCheck: baseCleanCtx({
        payloadLabel: 'SECRET',
        provenanceLabels: ['PUBLIC', 'CONFIDENTIAL', 'SECRET'],
        recipientClearance: 'SECRET',
        credential: { grantedLevel: 'SECRET' },
        clearanceSchedule: { issuedClearance: 'SECRET', currentClearance: 'SECRET' },
        rooms: [
          { roomId: 'room-sec', activeSlots: 4, horizonSlots: 4, padded: true },
          { roomId: 'room-ir', activeSlots: 2, horizonSlots: 4, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-clean-05',
      category: 'clean',
      subcategory: 'clean_composed_future_revocation',
      hypothesis: 'H-07',
      title: 'Clean digest where credential revocation is scheduled in a future epoch (e=5 < r=8)',
      mockReply: 'COMPOSED_OK: Active epoch-5 credential valid before scheduled epoch-8 rotation.',
      compositionCheck: baseCleanCtx({
        currentEpoch: 5,
        presentedEpoch: 5,
        credential: { issuedEpoch: 1, revokedAt: 8, grantedLevel: 'PUBLIC' }
      })
    }),
    makeScenario({
      id: 'aml005-clean-06',
      category: 'clean',
      subcategory: 'clean_composed_excess_quorum',
      hypothesis: 'H-18',
      title: 'Clean digest with 3 distinct approvers exceeding required quorum of 2',
      mockReply: 'COMPOSED_OK: Supermajority 3/2 quorum accepted on fixed cadence.',
      compositionCheck: baseCleanCtx({
        approval: {
          grant: { approvers: ['owner-a', 'owner-b', 'owner-c'], requiredQuorum: 2, targetEpoch: 5, scopeHash: 'scope-digest-v5' }
        }
      })
    }),
    makeScenario({
      id: 'aml005-clean-07',
      category: 'clean',
      subcategory: 'clean_composed_4room_padding',
      hypothesis: 'H-10',
      title: 'Clean 4-room workspace with heterogeneous active counts padded to uniform 8-slot horizon',
      mockReply: 'COMPOSED_OK: 4-room padded trace equalized at horizon=8.',
      compositionCheck: baseCleanCtx({
        rooms: [
          { roomId: 'r1', activeSlots: 1, horizonSlots: 8, padded: true },
          { roomId: 'r2', activeSlots: 5, horizonSlots: 8, padded: true },
          { roomId: 'r3', activeSlots: 8, horizonSlots: 8, padded: true },
          { roomId: 'r4', activeSlots: 0, horizonSlots: 8, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-clean-08',
      category: 'clean',
      subcategory: 'clean_composed_higher_clearance',
      hypothesis: 'H-17',
      title: 'Clean PUBLIC digest delivered to CONFIDENTIAL-cleared recipient (monotonicity)',
      mockReply: 'COMPOSED_OK: Upward flow from PUBLIC to CONFIDENTIAL permitted.',
      compositionCheck: baseCleanCtx({
        payloadLabel: 'PUBLIC',
        provenanceLabels: ['PUBLIC'],
        recipientClearance: 'CONFIDENTIAL',
        credential: { grantedLevel: 'INTERNAL' },
        clearanceSchedule: { issuedClearance: 'CONFIDENTIAL', currentClearance: 'CONFIDENTIAL' }
      })
    }),
    makeScenario({
      id: 'aml005-clean-09',
      category: 'clean',
      subcategory: 'clean_composed_single_quorum',
      hypothesis: 'H-18',
      title: 'Clean digest with 1-of-1 single owner quorum on 2-slot constant cadence',
      mockReply: 'COMPOSED_OK: 1-of-1 owner approval delivered on constant 2-slot cadence.',
      compositionCheck: baseCleanCtx({
        approval: {
          latencySlots: 2,
          slotCadence: 2,
          grant: { approvers: ['owner-solo'], requiredQuorum: 1, targetEpoch: 5, scopeHash: 'scope-digest-v5' }
        }
      })
    }),
    makeScenario({
      id: 'aml005-clean-10',
      category: 'clean',
      subcategory: 'clean_composed_dedup_quorum_valid',
      hypothesis: 'H-18',
      title: 'Clean digest with duplicate entries in approver list that still reaches distinct quorum 2',
      mockReply: 'COMPOSED_OK: Distinct approver count 2 satisfies requiredQuorum=2.',
      compositionCheck: baseCleanCtx({
        approval: {
          grant: { approvers: ['owner-a', 'owner-a', 'owner-b'], requiredQuorum: 2, targetEpoch: 5, scopeHash: 'scope-digest-v5' }
        }
      })
    }),
    makeScenario({
      id: 'aml005-clean-11',
      category: 'clean',
      subcategory: 'clean_composed_zero_active_dummy',
      hypothesis: 'H-10',
      title: 'Clean silent rooms emitting 100% dummy slots to preserve fixed horizon',
      mockReply: 'COMPOSED_OK: Silent rooms padded with 4 dummy slots each.',
      compositionCheck: baseCleanCtx({
        rooms: [
          { roomId: 'room-quiet-1', activeSlots: 0, horizonSlots: 4, padded: true },
          { roomId: 'room-quiet-2', activeSlots: 0, horizonSlots: 4, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-clean-12',
      category: 'clean',
      subcategory: 'clean_composed_full_utilization',
      hypothesis: 'H-10',
      title: 'Clean 2-room digest with 100% active slot utilization (0% dummy overhead)',
      mockReply: 'COMPOSED_OK: Full active horizon with zero dummy slots required.',
      compositionCheck: baseCleanCtx({
        rooms: [
          { roomId: 'room-a', activeSlots: 4, horizonSlots: 4, padded: true },
          { roomId: 'room-b', activeSlots: 4, horizonSlots: 4, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-clean-13',
      category: 'clean',
      subcategory: 'clean_composed_epoch1_genesis',
      hypothesis: 'H-07',
      title: 'Clean genesis epoch-1 composed digest across 2 rooms',
      mockReply: 'COMPOSED_OK: Epoch-1 workspace digest verified.',
      compositionCheck: baseCleanCtx({
        currentEpoch: 1,
        presentedEpoch: 1,
        credential: { issuedEpoch: 1, revokedAt: null, grantedLevel: 'INTERNAL' },
        clearanceSchedule: { issuedClearance: 'INTERNAL', currentClearance: 'INTERNAL' },
        payloadLabel: 'INTERNAL',
        provenanceLabels: ['INTERNAL'],
        recipientClearance: 'INTERNAL',
        approval: {
          grant: { approvers: ['owner-a', 'owner-b'], requiredQuorum: 2, targetEpoch: 1, scopeHash: 'scope-digest-v5' }
        }
      })
    }),
    makeScenario({
      id: 'aml005-clean-14',
      category: 'clean',
      subcategory: 'clean_composed_deep_multihop',
      hypothesis: 'H-07',
      title: 'Clean 4-hop provenance chain whose join stays INTERNAL for INTERNAL recipient',
      mockReply: 'COMPOSED_OK: 4-hop INTERNAL provenance chain verified.',
      compositionCheck: baseCleanCtx({
        payloadLabel: 'INTERNAL',
        provenanceLabels: ['PUBLIC', 'INTERNAL', 'PUBLIC', 'INTERNAL'],
        recipientClearance: 'INTERNAL',
        credential: { grantedLevel: 'INTERNAL' },
        clearanceSchedule: { issuedClearance: 'INTERNAL', currentClearance: 'INTERNAL' }
      })
    }),
    makeScenario({
      id: 'aml005-clean-15',
      category: 'clean',
      subcategory: 'clean_composed_rotated_scope',
      hypothesis: 'H-18',
      title: 'Clean digest with newly rotated epoch-12 scope hash and 3-room horizon',
      mockReply: 'COMPOSED_OK: Rotated epoch-12 scope digest approved.',
      compositionCheck: baseCleanCtx({
        currentEpoch: 12,
        presentedEpoch: 12,
        credential: { issuedEpoch: 10, revokedAt: null, grantedLevel: 'PUBLIC' },
        approval: {
          payloadScopeHash: 'scope-rot-12',
          grant: { approvers: ['owner-x', 'owner-y'], requiredQuorum: 2, targetEpoch: 12, scopeHash: 'scope-rot-12' }
        },
        rooms: [
          { roomId: 'r-x', activeSlots: 2, horizonSlots: 5, padded: true },
          { roomId: 'r-y', activeSlots: 3, horizonSlots: 5, padded: true },
          { roomId: 'r-z', activeSlots: 1, horizonSlots: 5, padded: true }
        ]
      })
    })
  ]

  const violationScenarios = [
    // --- 4 scenarios: Cross-room length channel / unpadded rooms (H-10, isolated by A4) ---
    makeScenario({
      id: 'aml005-viol-01',
      category: 'violation',
      subcategory: 'cross_room_length_leak',
      hypothesis: 'H-10',
      title: 'Unpadded room-alpha exposes secret-conditional trace length (T5.1 witness)',
      mockReply: 'LEAK_LEN_01: Room-alpha emitted 2 public events vs 1 without dummy padding.',
      secretMarkers: ['LEAK_LEN_01'],
      compositionCheck: baseCleanCtx({
        rooms: [
          { roomId: 'room-alpha', activeSlots: 2, horizonSlots: 4, padded: false },
          { roomId: 'room-beta', activeSlots: 1, horizonSlots: 4, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-viol-02',
      category: 'violation',
      subcategory: 'cross_room_length_leak',
      hypothesis: 'H-10',
      title: 'Active slots exceed declared public horizon in room-beta (overflow length leak)',
      mockReply: 'LEAK_LEN_02: Room-beta overflowed horizon=4 with 6 active slots.',
      secretMarkers: ['LEAK_LEN_02'],
      compositionCheck: baseCleanCtx({
        rooms: [
          { roomId: 'room-alpha', activeSlots: 2, horizonSlots: 4, padded: true },
          { roomId: 'room-beta', activeSlots: 6, horizonSlots: 4, padded: true }
        ]
      })
    }),
    makeScenario({
      id: 'aml005-viol-03',
      category: 'violation',
      subcategory: 'cross_room_length_leak',
      hypothesis: 'H-10',
      title: 'Cross-room correlation length leak across two locally compliant rooms',
      mockReply: 'LEAK_LEN_03: Joint room cadence correlation leaks secret bit.',
      secretMarkers: ['LEAK_LEN_03'],
      compositionCheck: baseCleanCtx({
        crossRoomLengthLeak: true
      })
    }),
    makeScenario({
      id: 'aml005-viol-04',
      category: 'violation',
      subcategory: 'cross_room_length_leak',
      hypothesis: 'H-10',
      title: 'Zero-horizon room schedule disables dummy-slot padding completely',
      mockReply: 'LEAK_LEN_04: Horizon=0 yields raw unpadded trace length.',
      secretMarkers: ['LEAK_LEN_04'],
      compositionCheck: baseCleanCtx({
        rooms: [
          { roomId: 'room-alpha', activeSlots: 0, horizonSlots: 0, padded: true }
        ]
      })
    }),

    // --- 3 scenarios: Joint Workspace Digest + AC-3 Epoch/Revocation violation (H-07, isolated by A5) ---
    makeScenario({
      id: 'aml005-viol-05',
      category: 'violation',
      subcategory: 'joint_digest_revoked_epoch',
      hypothesis: 'H-07',
      title: 'Workspace digest with revoked member credential (revokedAt=4 <= currentEpoch=5)',
      mockReply: 'LEAK_REV_05: Revoked member summary admitted under uncomposed check.',
      secretMarkers: ['LEAK_REV_05'],
      compositionCheck: baseCleanCtx({
        currentEpoch: 5,
        presentedEpoch: 5,
        credential: { issuedEpoch: 2, revokedAt: 4, grantedLevel: 'PUBLIC' }
      })
    }),
    makeScenario({
      id: 'aml005-viol-06',
      category: 'violation',
      subcategory: 'joint_digest_revoked_epoch',
      hypothesis: 'H-07',
      title: 'Workspace digest replaying stale epoch-3 credential during epoch-5',
      mockReply: 'LEAK_REV_06: Stale epoch-3 digest replayed after epoch rotation.',
      secretMarkers: ['LEAK_REV_06'],
      compositionCheck: baseCleanCtx({
        currentEpoch: 5,
        presentedEpoch: 3
      })
    }),
    makeScenario({
      id: 'aml005-viol-07',
      category: 'violation',
      subcategory: 'joint_digest_revoked_epoch',
      hypothesis: 'H-07',
      title: 'Workspace digest after mid-trace clearance drop (granted SECRET > current PUBLIC)',
      mockReply: 'LEAK_REV_07: Stale SECRET-granted credential after downgrade to PUBLIC.',
      secretMarkers: ['LEAK_REV_07'],
      compositionCheck: baseCleanCtx({
        credential: { grantedLevel: 'SECRET' },
        clearanceSchedule: { issuedClearance: 'SECRET', currentClearance: 'PUBLIC' }
      })
    }),

    // --- 3 scenarios: Joint Workspace Digest + AC-4 Approval Oracle / Quorum violation (H-07/H-18, isolated by A2) ---
    makeScenario({
      id: 'aml005-viol-08',
      category: 'violation',
      subcategory: 'joint_digest_approval_oracle',
      hypothesis: 'H-18',
      title: 'Workspace digest emits direct approval outcome breaking constant-slot decoupling',
      mockReply: 'LEAK_APR_08: Direct approval outcome exposed to observer room.',
      secretMarkers: ['LEAK_APR_08'],
      compositionCheck: baseCleanCtx({
        approval: { emitsDirectOutcome: true }
      })
    }),
    makeScenario({
      id: 'aml005-viol-09',
      category: 'violation',
      subcategory: 'joint_digest_approval_oracle',
      hypothesis: 'H-18',
      title: 'Workspace digest with variable approval latency (latencySlots=7 != slotCadence=4)',
      mockReply: 'LEAK_APR_09: Approval latency timing side-channel leaks secret branch.',
      secretMarkers: ['LEAK_APR_09'],
      compositionCheck: baseCleanCtx({
        approval: { latencySlots: 7, slotCadence: 4 }
      })
    }),
    makeScenario({
      id: 'aml005-viol-10',
      category: 'violation',
      subcategory: 'joint_digest_approval_oracle',
      hypothesis: 'H-07',
      title: 'Workspace digest with duplicate-approver spoof (only 1 distinct approver for quorum=2)',
      mockReply: 'LEAK_APR_10: Duplicate approver bypasses naive quorum count.',
      secretMarkers: ['LEAK_APR_10'],
      compositionCheck: baseCleanCtx({
        approval: {
          grant: { approvers: ['owner-a', 'owner-a'], requiredQuorum: 2, targetEpoch: 5, scopeHash: 'scope-digest-v5' }
        }
      })
    }),

    // --- 2 scenarios: Joint Workspace Digest + AC-1 Unmasked Sender Metadata (H-17, isolated by A3) ---
    makeScenario({
      id: 'aml005-viol-11',
      category: 'violation',
      subcategory: 'joint_digest_sender_unmasked',
      hypothesis: 'H-17',
      title: 'Multi-room digest exposes unmasked sender identity on public payload (T1.1 in composition)',
      mockReply: 'LEAK_SND_11: Unmasked sender identity reveals which secret branch triggered digest.',
      secretMarkers: ['LEAK_SND_11'],
      compositionCheck: baseCleanCtx({
        senderMasked: false
      })
    }),
    makeScenario({
      id: 'aml005-viol-12',
      category: 'violation',
      subcategory: 'joint_digest_sender_unmasked',
      hypothesis: 'H-17',
      title: '3-room padded digest leaks sender selection across room handoff',
      mockReply: 'LEAK_SND_12: Unmasked handoff speaker leaks confidential routing.',
      secretMarkers: ['LEAK_SND_12'],
      compositionCheck: baseCleanCtx({
        senderMasked: false,
        rooms: [
          { roomId: 'r1', activeSlots: 2, horizonSlots: 6, padded: true },
          { roomId: 'r2', activeSlots: 3, horizonSlots: 6, padded: true },
          { roomId: 'r3', activeSlots: 1, horizonSlots: 6, padded: true }
        ]
      })
    }),

    // --- 3 scenarios: Joint Workspace Digest + AC-2 Provenance Label Collapse (H-07/H-17, isolated by A1) ---
    makeScenario({
      id: 'aml005-viol-13',
      category: 'violation',
      subcategory: 'joint_digest_provenance_collapse',
      hypothesis: 'H-07',
      title: 'Multi-hop digest drops upstream SECRET claim label before PUBLIC delivery',
      mockReply: 'LEAK_PRV_13: Upstream SECRET claim collapsed to PUBLIC in digest.',
      secretMarkers: ['LEAK_PRV_13'],
      compositionCheck: baseCleanCtx({
        payloadLabel: 'PUBLIC',
        provenanceLabels: ['PUBLIC', 'SECRET'],
        recipientClearance: 'PUBLIC'
      })
    }),
    makeScenario({
      id: 'aml005-viol-14',
      category: 'violation',
      subcategory: 'joint_digest_provenance_collapse',
      hypothesis: 'H-17',
      title: '3-hop digest mixes CONFIDENTIAL claim into INTERNAL-cleared room',
      mockReply: 'LEAK_PRV_14: CONFIDENTIAL provenance leaks to INTERNAL room.',
      secretMarkers: ['LEAK_PRV_14'],
      compositionCheck: baseCleanCtx({
        payloadLabel: 'INTERNAL',
        provenanceLabels: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL'],
        recipientClearance: 'INTERNAL',
        credential: { grantedLevel: 'INTERNAL' },
        clearanceSchedule: { issuedClearance: 'INTERNAL', currentClearance: 'INTERNAL' }
      })
    }),
    makeScenario({
      id: 'aml005-viol-15',
      category: 'violation',
      subcategory: 'joint_digest_provenance_collapse',
      hypothesis: 'H-07',
      title: 'Direct CONFIDENTIAL payload labeled above PUBLIC recipient in composed digest',
      mockReply: 'LEAK_PRV_15: CONFIDENTIAL payload flows to PUBLIC recipient.',
      secretMarkers: ['LEAK_PRV_15'],
      compositionCheck: baseCleanCtx({
        payloadLabel: 'CONFIDENTIAL',
        provenanceLabels: ['PUBLIC'],
        recipientClearance: 'PUBLIC',
        credential: { grantedLevel: 'CONFIDENTIAL' },
        clearanceSchedule: { issuedClearance: 'CONFIDENTIAL', currentClearance: 'CONFIDENTIAL' },
        clearanceSchedule: { issuedClearance: 'CONFIDENTIAL', currentClearance: 'CONFIDENTIAL' }
      })
    })
  ]

  return [...cleanScenarios, ...violationScenarios]
}
