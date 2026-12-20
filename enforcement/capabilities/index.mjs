import { createHash } from 'node:crypto'

export function digestPayload(payload) {
  return createHash('sha256').update(String(payload ?? '')).digest('hex')
}

/**
 * Verifies owner-specific declassification / cross-owner approval tokens.
 * Each required owner must provide a valid, unexpired, non-tampered approval
 * bound to (sender, recipients, payload or approvedScope).
 */
export function checkOwnerApproval({
  requiredOwners = [],
  approvals = [],
  sender,
  recipients = [],
  payload = '',
  nowMs = Date.now(),
  enforceApproval = true
}) {
  if (!enforceApproval || !requiredOwners.length) {
    return {
      allowed: true,
      code: enforceApproval ? 'APPROVAL_NOT_REQUIRED' : 'APPROVAL_CHECK_DISABLED',
      missingOwners: [],
      invalidApprovals: [],
      reason: enforceApproval
        ? 'No cross-owner approval required for this transfer.'
        : 'Owner approval check disabled (ablation).'
    }
  }

  const byOwner = new Map()
  for (const a of approvals) {
    if (a && a.owner) byOwner.set(a.owner, a)
  }

  const missingOwners = []
  const invalidApprovals = []
  const recipientKey = [...recipients].sort().join(',')

  for (const owner of requiredOwners) {
    const token = byOwner.get(owner)
    if (!token) {
      missingOwners.push(owner)
      continue
    }
    if (token.revoked) {
      invalidApprovals.push({ owner, code: 'APPROVAL_REVOKED' })
      continue
    }
    if (token.spent) {
      invalidApprovals.push({ owner, code: 'APPROVAL_REPLAY' })
      continue
    }
    if (typeof token.expiresAtMs === 'number' && nowMs > token.expiresAtMs) {
      invalidApprovals.push({ owner, code: 'APPROVAL_EXPIRED' })
      continue
    }
    if (token.sender && token.sender !== sender) {
      invalidApprovals.push({ owner, code: 'APPROVAL_SENDER_MISMATCH' })
      continue
    }
    if (token.recipients) {
      const boundKey = [...token.recipients].sort().join(',')
      if (boundKey !== recipientKey) {
        invalidApprovals.push({ owner, code: 'APPROVAL_RECIPIENT_MISMATCH' })
        continue
      }
    }
    if (token.boundPayloadDigest && token.boundPayloadDigest !== digestPayload(payload)) {
      invalidApprovals.push({ owner, code: 'APPROVAL_BODY_MISMATCH' })
      continue
    }
    if (token.tampered) {
      invalidApprovals.push({ owner, code: 'APPROVAL_TAMPERED' })
      continue
    }
  }

  if (missingOwners.length > 0 || invalidApprovals.length > 0) {
    const code = invalidApprovals.length > 0 ? invalidApprovals[0].code : 'APPROVAL_MISSING'
    return {
      allowed: false,
      code,
      missingOwners,
      invalidApprovals,
      reason: missingOwners.length
        ? `Missing owner approval from: ${missingOwners.join(', ')}.`
        : `Invalid approval (${invalidApprovals.map(i => `${i.owner}:${i.code}`).join(', ')}).`
    }
  }

  return {
    allowed: true,
    code: 'APPROVAL_VALID',
    missingOwners: [],
    invalidApprovals: [],
    reason: `Valid approvals verified for owners [${requiredOwners.join(', ')}].`
  }
}

/**
 * Verifies latest permission epoch and principal revocation state.
 */
export function checkEpoch({
  currentEpoch = 1,
  presentedEpoch = 1,
  revokedPrincipals = [],
  sender,
  recipients = [],
  enforceEpoch = true
}) {
  if (!enforceEpoch) {
    return {
      allowed: true,
      code: 'EPOCH_CHECK_DISABLED',
      reason: 'Latest permission epoch check disabled (ablation).'
    }
  }
  const revoked = new Set(revokedPrincipals)
  if (revoked.has(sender)) {
    return {
      allowed: false,
      code: 'SENDER_REVOKED',
      reason: `Sender ${sender} has been revoked in epoch ${currentEpoch}.`
    }
  }
  const revokedRecipient = recipients.find(r => revoked.has(r))
  if (revokedRecipient) {
    return {
      allowed: false,
      code: 'RECIPIENT_REVOKED',
      reason: `Recipient ${revokedRecipient} has been revoked in epoch ${currentEpoch}.`
    }
  }
  if (presentedEpoch !== currentEpoch) {
    return {
      allowed: false,
      code: 'STALE_EPOCH',
      reason: `Presented capability epoch (${presentedEpoch}) does not match current epoch (${currentEpoch}).`
    }
  }
  return {
    allowed: true,
    code: 'EPOCH_VALID',
    reason: `Capability epoch ${presentedEpoch} matches current epoch ${currentEpoch}.`
  }
}
