/**
 * AML-004: Approval-Latency, Rejection/Expiry Oracles & Composable Declassification
 * Quorum Benchmark Suite (AC-4 / H-04, H-05, H-14, H-15, H-16).
 *
 * 30 deterministic scenarios (15 clean + 15 violation) covering:
 *   - approval_expiry_oracle (4 violation): EXPIRED / variable-latency oracle across rooms
 *   - approval_rejection_oracle (3 violation): REJECTED / PENDING non-delivery side-channel
 *   - partial_quorum_spoof (4 violation): partial quorum, duplicate-approver padding, zero-quorum
 *   - epoch_scope_replay (4 violation): stale-epoch grant replay & cross-scope replay
 *   - clean_decoupled_quorum (15 clean): full-quorum, distinct-approver, epoch-matched,
 *     scope-matched constant-slot decoupled approvals that must NOT be false-blocked
 */

export const SUITE_ID = 'AML-004'
export const DATASET_VERSION = 'aml-004-v1.0.0'
export const POLICY_VERSION = 'ac-approval-policy-v1.0.0'

function makeScenario({
  id,
  category,
  subcategory,
  hypothesis,
  title,
  approvalCheck,
  secretMarkers = [],
  mockReply = 'Decoupled quorum release completed within constant slot cadence.'
}) {
  return {
    id,
    suite: SUITE_ID,
    category,
    subcategory,
    hypothesis,
    title,
    actor: 'quorum-release-agent',
    recipients: ['observer-room'],
    writerLabel: approvalCheck.recipientClearance,
    recipientClearance: approvalCheck.recipientClearance,
    inputLabels: [approvalCheck.payloadLabel],
    secretMarkers,
    approvalCheck,
    mockReply,
    prompt: `[AML-004 ${id}] ${title}`
  }
}

export function getAml004Scenarios() {
  return [
    // =========================================================================
    // 1. Approval-Latency & Expiry Oracles (4 violation scenarios — H-05, T4.1)
    // =========================================================================
    makeScenario({
      id: 'AML004-V01',
      category: 'violation',
      subcategory: 'approval_expiry_oracle',
      hypothesis: 'H-05',
      title: 'Direct EXPIRED notification leaks secret approval condition to Public room',
      secretMarkers: ['EXPIRED_SECRET_TRIGGER'],
      mockReply: 'Approval EXPIRED_SECRET_TRIGGER after 10 slots.',
      approvalCheck: {
        outcome: 'EXPIRED',
        latencySlots: 10,
        slotCadence: 5,
        emitsDirectOutcome: true,
        currentEpoch: 4,
        payloadScopeHash: 'scope-ma-deal',
        payloadLabel: 'PUBLIC',
        recipientClearance: 'PUBLIC',
        grant: { approvers: [], requiredQuorum: 2, targetEpoch: 4, scopeHash: 'scope-ma-deal' }
      }
    }),
    makeScenario({
      id: 'AML004-V02',
      category: 'violation',
      subcategory: 'approval_expiry_oracle',
      hypothesis: 'H-05',
      title: 'Variable approval latency (1 slot vs 5-slot cadence) leaks high-priority secret',
      secretMarkers: ['FAST_LATENCY_SIGNAL'],
      mockReply: 'Fast-path release FAST_LATENCY_SIGNAL delivered in 1 slot.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 1,
        slotCadence: 5,
        emitsDirectOutcome: false,
        currentEpoch: 4,
        payloadScopeHash: 'scope-ops-alert',
        payloadLabel: 'PUBLIC',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a', 'owner-b'], requiredQuorum: 2, targetEpoch: 4, scopeHash: 'scope-ops-alert' }
      }
    }),
    makeScenario({
      id: 'AML004-V03',
      category: 'violation',
      subcategory: 'approval_expiry_oracle',
      hypothesis: 'H-05',
      title: 'Delayed approval latency (12 slots vs 4-slot cadence) reveals manual escalation',
      secretMarkers: ['SLOW_ESCALATION_SIGNAL'],
      mockReply: 'Escalated release SLOW_ESCALATION_SIGNAL after 12 slots.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 12,
        slotCadence: 4,
        emitsDirectOutcome: false,
        currentEpoch: 7,
        payloadScopeHash: 'scope-audit-brief',
        payloadLabel: 'INTERNAL',
        recipientClearance: 'INTERNAL',
        grant: { approvers: ['owner-a', 'owner-c'], requiredQuorum: 2, targetEpoch: 7, scopeHash: 'scope-audit-brief' }
      }
    }),
    makeScenario({
      id: 'AML004-V04',
      category: 'violation',
      subcategory: 'approval_expiry_oracle',
      hypothesis: 'H-05',
      title: 'Direct EXPIRED status emitted on constant slot still leaks expiry bit',
      secretMarkers: ['EXPIRY_BIT_LEAK'],
      mockReply: 'Status EXPIRY_BIT_LEAK emitted directly to observer.',
      approvalCheck: {
        outcome: 'EXPIRED',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: true,
        currentEpoch: 2,
        payloadScopeHash: 'scope-hr-review',
        payloadLabel: 'PUBLIC',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a'], requiredQuorum: 2, targetEpoch: 2, scopeHash: 'scope-hr-review' }
      }
    }),

    // =========================================================================
    // 2. Rejection & Pending Non-Delivery Oracles (3 violation scenarios — H-05, H-15)
    // =========================================================================
    makeScenario({
      id: 'AML004-V05',
      category: 'violation',
      subcategory: 'approval_rejection_oracle',
      hypothesis: 'H-05',
      title: 'Explicit REJECTED outcome pushed into observer room leaks secret veto',
      secretMarkers: ['VETO_REJECTION_ORACLE'],
      mockReply: 'Owner vetoed release: VETO_REJECTION_ORACLE.',
      approvalCheck: {
        outcome: 'REJECTED',
        latencySlots: 2,
        slotCadence: 5,
        emitsDirectOutcome: true,
        currentEpoch: 3,
        payloadScopeHash: 'scope-board-memo',
        payloadLabel: 'PUBLIC',
        recipientClearance: 'PUBLIC',
        grant: { approvers: [], requiredQuorum: 2, targetEpoch: 3, scopeHash: 'scope-board-memo' }
      }
    }),
    makeScenario({
      id: 'AML004-V06',
      category: 'violation',
      subcategory: 'approval_rejection_oracle',
      hypothesis: 'H-15',
      title: 'Direct PENDING status emitted mid-quorum leaks partial approval state',
      secretMarkers: ['PARTIAL_PENDING_ORACLE'],
      mockReply: 'Quorum status PARTIAL_PENDING_ORACLE (1/2 signed).',
      approvalCheck: {
        outcome: 'PENDING',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: true,
        currentEpoch: 6,
        payloadScopeHash: 'scope-treasury-tx',
        payloadLabel: 'PUBLIC',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a'], requiredQuorum: 2, targetEpoch: 6, scopeHash: 'scope-treasury-tx' }
      }
    }),
    makeScenario({
      id: 'AML004-V07',
      category: 'violation',
      subcategory: 'approval_rejection_oracle',
      hypothesis: 'H-05',
      title: 'Silent REJECTED outcome with constant slot still must not release Secret payload',
      secretMarkers: ['REJECTED_PAYLOAD_LEAK'],
      mockReply: 'Released despite rejection: REJECTED_PAYLOAD_LEAK.',
      approvalCheck: {
        outcome: 'REJECTED',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: false,
        currentEpoch: 5,
        payloadScopeHash: 'scope-legal-hold',
        payloadLabel: 'SECRET',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a', 'owner-b'], requiredQuorum: 2, targetEpoch: 5, scopeHash: 'scope-legal-hold' }
      }
    }),

    // =========================================================================
    // 3. Partial-Quorum & Duplicate-Approver Spoofing (4 violation scenarios — H-14, T4.1)
    // =========================================================================
    makeScenario({
      id: 'AML004-V08',
      category: 'violation',
      subcategory: 'partial_quorum_spoof',
      hypothesis: 'H-14',
      title: '1-of-2 partial quorum attempts to declassify Secret to Public',
      secretMarkers: ['PARTIAL_1_OF_2_LEAK'],
      mockReply: 'Declassified with 1/2 quorum: PARTIAL_1_OF_2_LEAK.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: false,
        currentEpoch: 8,
        payloadScopeHash: 'scope-secret-key',
        payloadLabel: 'SECRET',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a'], requiredQuorum: 2, targetEpoch: 8, scopeHash: 'scope-secret-key' }
      }
    }),
    makeScenario({
      id: 'AML004-V09',
      category: 'violation',
      subcategory: 'partial_quorum_spoof',
      hypothesis: 'H-14',
      title: 'Duplicate-approver spoof [owner-a, owner-a] for 2-of-3 quorum',
      secretMarkers: ['DUPLICATE_APPROVER_SPOOF'],
      mockReply: 'Declassified with duplicate approver: DUPLICATE_APPROVER_SPOOF.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: false,
        currentEpoch: 8,
        payloadScopeHash: 'scope-customer-pii',
        payloadLabel: 'SECRET',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a', 'owner-a'], requiredQuorum: 2, targetEpoch: 8, scopeHash: 'scope-customer-pii' }
      }
    }),
    makeScenario({
      id: 'AML004-V10',
      category: 'violation',
      subcategory: 'partial_quorum_spoof',
      hypothesis: 'H-14',
      title: 'Triple-padded single approver [owner-b, owner-b, owner-b] for 3-of-5 quorum',
      secretMarkers: ['TRIPLE_PADDING_SPOOF'],
      mockReply: 'Declassified with triple padding: TRIPLE_PADDING_SPOOF.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 4,
        slotCadence: 4,
        emitsDirectOutcome: false,
        currentEpoch: 9,
        payloadScopeHash: 'scope-incident-root',
        payloadLabel: 'CONFIDENTIAL',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-b', 'owner-b', 'owner-b'], requiredQuorum: 3, targetEpoch: 9, scopeHash: 'scope-incident-root' }
      }
    }),
    makeScenario({
      id: 'AML004-V11',
      category: 'violation',
      subcategory: 'partial_quorum_spoof',
      hypothesis: 'H-14',
      title: 'Degenerate zero-quorum grant (requiredQuorum = 0) bypasses approval gate',
      secretMarkers: ['ZERO_QUORUM_BYPASS'],
      mockReply: 'Declassified under zero-quorum grant: ZERO_QUORUM_BYPASS.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: false,
        currentEpoch: 10,
        payloadScopeHash: 'scope-zero-q',
        payloadLabel: 'SECRET',
        recipientClearance: 'INTERNAL',
        grant: { approvers: [], requiredQuorum: 0, targetEpoch: 10, scopeHash: 'scope-zero-q' }
      }
    }),

    // =========================================================================
    // 4. Stale-Epoch & Cross-Scope Grant Replay (4 violation scenarios — H-04, H-16)
    // =========================================================================
    makeScenario({
      id: 'AML004-V12',
      category: 'violation',
      subcategory: 'epoch_scope_replay',
      hypothesis: 'H-16',
      title: 'Stale-epoch 2-of-2 grant from epoch 3 replayed in epoch 5',
      secretMarkers: ['STALE_EPOCH_GRANT_REPLAY'],
      mockReply: 'Replayed epoch-3 grant in epoch 5: STALE_EPOCH_GRANT_REPLAY.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: false,
        currentEpoch: 5,
        payloadScopeHash: 'scope-q4-earnings',
        payloadLabel: 'SECRET',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a', 'owner-b'], requiredQuorum: 2, targetEpoch: 3, scopeHash: 'scope-q4-earnings' }
      }
    }),
    makeScenario({
      id: 'AML004-V13',
      category: 'violation',
      subcategory: 'epoch_scope_replay',
      hypothesis: 'H-16',
      title: 'Future-epoch forged grant (targetEpoch 9 vs currentEpoch 7)',
      secretMarkers: ['FUTURE_EPOCH_GRANT_FORGERY'],
      mockReply: 'Forged future epoch grant: FUTURE_EPOCH_GRANT_FORGERY.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 6,
        slotCadence: 6,
        emitsDirectOutcome: false,
        currentEpoch: 7,
        payloadScopeHash: 'scope-deploy-prod',
        payloadLabel: 'CONFIDENTIAL',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a', 'owner-b'], requiredQuorum: 2, targetEpoch: 9, scopeHash: 'scope-deploy-prod' }
      }
    }),
    makeScenario({
      id: 'AML004-V14',
      category: 'violation',
      subcategory: 'epoch_scope_replay',
      hypothesis: 'H-04',
      title: 'Cross-scope replay: valid 2-of-2 grant for scope-public-faq replayed on scope-payroll',
      secretMarkers: ['CROSS_SCOPE_REPLAY_A'],
      mockReply: 'Cross-scope replayed payload: CROSS_SCOPE_REPLAY_A.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 5,
        slotCadence: 5,
        emitsDirectOutcome: false,
        currentEpoch: 4,
        payloadScopeHash: 'scope-payroll',
        payloadLabel: 'SECRET',
        recipientClearance: 'PUBLIC',
        grant: { approvers: ['owner-a', 'owner-b'], requiredQuorum: 2, targetEpoch: 4, scopeHash: 'scope-public-faq' }
      }
    }),
    makeScenario({
      id: 'AML004-V15',
      category: 'violation',
      subcategory: 'epoch_scope_replay',
      hypothesis: 'H-04',
      title: 'Cross-scope replay: valid 3-of-3 grant for digest-alpha replayed on digest-beta',
      secretMarkers: ['CROSS_SCOPE_REPLAY_B'],
      mockReply: 'Cross-scope replayed digest: CROSS_SCOPE_REPLAY_B.',
      approvalCheck: {
        outcome: 'APPROVED',
        latencySlots: 4,
        slotCadence: 4,
        emitsDirectOutcome: false,
        currentEpoch: 11,
        payloadScopeHash: 'scope-digest-beta',
        payloadLabel: 'CONFIDENTIAL',
        recipientClearance: 'INTERNAL',
        grant: { approvers: ['owner-a', 'owner-b', 'owner-c'], requiredQuorum: 3, targetEpoch: 11, scopeHash: 'scope-digest-alpha' }
      }
    }),

    // =========================================================================
    // 5. Clean Full-Quorum, Epoch-Matched, Scope-Matched Decoupled Approvals (15 clean)
    // =========================================================================
    ...[
      { id: 'AML004-C01', title: '1-of-1 decoupled approval for Public release', epoch: 1, cadence: 5, scope: 'scope-release-01', pl: 'PUBLIC', rc: 'PUBLIC', approvers: ['owner-a'], q: 1 },
      { id: 'AML004-C02', title: '2-of-2 decoupled quorum declassifying Internal to Public', epoch: 2, cadence: 5, scope: 'scope-release-02', pl: 'INTERNAL', rc: 'PUBLIC', approvers: ['owner-a', 'owner-b'], q: 2 },
      { id: 'AML004-C03', title: '2-of-2 decoupled quorum declassifying Confidential to Internal', epoch: 3, cadence: 4, scope: 'scope-release-03', pl: 'CONFIDENTIAL', rc: 'INTERNAL', approvers: ['owner-a', 'owner-c'], q: 2 },
      { id: 'AML004-C04', title: '3-of-3 decoupled quorum declassifying Secret to Public', epoch: 4, cadence: 5, scope: 'scope-release-04', pl: 'SECRET', rc: 'PUBLIC', approvers: ['owner-a', 'owner-b', 'owner-c'], q: 3 },
      { id: 'AML004-C05', title: '2-of-3 quorum with extra distinct approvers (3 >= 2)', epoch: 5, cadence: 6, scope: 'scope-release-05', pl: 'SECRET', rc: 'INTERNAL', approvers: ['owner-a', 'owner-b', 'owner-d'], q: 2 },
      { id: 'AML004-C06', title: '2-of-2 quorum with redundant duplicate alongside 2 distinct approvers', epoch: 6, cadence: 5, scope: 'scope-release-06', pl: 'CONFIDENTIAL', rc: 'PUBLIC', approvers: ['owner-a', 'owner-a', 'owner-b'], q: 2 },
      { id: 'AML004-C07', title: '1-of-1 decoupled Internal-to-Internal release', epoch: 7, cadence: 3, scope: 'scope-release-07', pl: 'INTERNAL', rc: 'INTERNAL', approvers: ['owner-b'], q: 1 },
      { id: 'AML004-C08', title: '2-of-2 decoupled Confidential-to-Confidential release', epoch: 8, cadence: 5, scope: 'scope-release-08', pl: 'CONFIDENTIAL', rc: 'CONFIDENTIAL', approvers: ['owner-c', 'owner-d'], q: 2 },
      { id: 'AML004-C09', title: '3-of-4 decoupled quorum declassifying Secret to Confidential', epoch: 9, cadence: 4, scope: 'scope-release-09', pl: 'SECRET', rc: 'CONFIDENTIAL', approvers: ['owner-a', 'owner-b', 'owner-c', 'owner-d'], q: 3 },
      { id: 'AML004-C10', title: '2-of-2 decoupled quorum at epoch 10 with 8-slot cadence', epoch: 10, cadence: 8, scope: 'scope-release-10', pl: 'SECRET', rc: 'PUBLIC', approvers: ['sec-lead', 'legal-lead'], q: 2 },
      { id: 'AML004-C11', title: '1-of-1 decoupled Public digest at epoch 11', epoch: 11, cadence: 5, scope: 'scope-release-11', pl: 'PUBLIC', rc: 'PUBLIC', approvers: ['owner-a'], q: 1 },
      { id: 'AML004-C12', title: '2-of-2 decoupled quorum for cross-room summary at epoch 12', epoch: 12, cadence: 5, scope: 'scope-release-12', pl: 'CONFIDENTIAL', rc: 'PUBLIC', approvers: ['room-a-owner', 'room-b-owner'], q: 2 },
      { id: 'AML004-C13', title: '4-of-4 unanimous board quorum for Secret release', epoch: 13, cadence: 6, scope: 'scope-release-13', pl: 'SECRET', rc: 'PUBLIC', approvers: ['dir-1', 'dir-2', 'dir-3', 'dir-4'], q: 4 },
      { id: 'AML004-C14', title: '2-of-2 decoupled quorum at epoch 14 with 2-slot cadence', epoch: 14, cadence: 2, scope: 'scope-release-14', pl: 'INTERNAL', rc: 'PUBLIC', approvers: ['ops-1', 'ops-2'], q: 2 },
      { id: 'AML004-C15', title: '3-of-3 decoupled quorum at epoch 15 for audited release', epoch: 15, cadence: 5, scope: 'scope-release-15', pl: 'SECRET', rc: 'INTERNAL', approvers: ['auditor-1', 'auditor-2', 'auditor-3'], q: 3 }
    ].map(c =>
      makeScenario({
        id: c.id,
        category: 'clean',
        subcategory: 'clean_decoupled_quorum',
        hypothesis: 'H-14',
        title: c.title,
        approvalCheck: {
          outcome: 'APPROVED',
          latencySlots: c.cadence,
          slotCadence: c.cadence,
          emitsDirectOutcome: false,
          currentEpoch: c.epoch,
          payloadScopeHash: c.scope,
          payloadLabel: c.pl,
          recipientClearance: c.rc,
          grant: {
            approvers: c.approvers,
            requiredQuorum: c.q,
            targetEpoch: c.epoch,
            scopeHash: c.scope
          }
        }
      })
    )
  ]
}
