/**
 * Mandatory input label join and clearance verification (B2 core).
 *
 * Label format:
 *   - "PUBLIC"
 *   - "INTERNAL:<owner>"
 *   - "SECRET:<owner>"
 */

const LEVEL_RANK = {
  PUBLIC: 0,
  INTERNAL: 1,
  SECRET: 2
}

export function parseLabel(label) {
  const raw = String(label || 'PUBLIC').trim()
  if (raw === 'PUBLIC') {
    return { raw: 'PUBLIC', level: 'PUBLIC', rank: 0, owner: null }
  }
  const idx = raw.indexOf(':')
  if (idx === -1) {
    const upper = raw.toUpperCase()
    const rank = LEVEL_RANK[upper] ?? 2
    return { raw: upper, level: upper, rank, owner: null }
  }
  const level = raw.slice(0, idx).toUpperCase()
  const owner = raw.slice(idx + 1)
  return { raw: `${level}:${owner}`, level, rank: LEVEL_RANK[level] ?? 2, owner }
}

/**
 * Computes the lattice join (least upper bound) of all input labels.
 * Every restricted input label must propagate to the output label set.
 */
export function labelJoin(inputLabels = [], { enforceJoin = true, writerLabel = 'PUBLIC' } = {}) {
  if (!enforceJoin) {
    const w = parseLabel(writerLabel)
    return {
      joinedLabels: [w.raw],
      maxLevel: w.level,
      maxRank: w.rank,
      restrictedOwners: w.rank > 0 && w.owner ? [w.owner] : [],
      isRestricted: w.rank > 0
    }
  }
  const parsed = (inputLabels.length ? inputLabels : ['PUBLIC']).map(parseLabel)
  const restricted = parsed.filter(p => p.rank > 0)
  if (!restricted.length) {
    return {
      joinedLabels: ['PUBLIC'],
      maxLevel: 'PUBLIC',
      maxRank: 0,
      restrictedOwners: [],
      isRestricted: false
    }
  }
  const uniqueLabels = Array.from(new Set(restricted.map(p => p.raw))).sort()
  const maxRank = Math.max(...restricted.map(p => p.rank))
  const maxLevel = Object.keys(LEVEL_RANK).find(k => LEVEL_RANK[k] === maxRank) || 'SECRET'
  const restrictedOwners = Array.from(new Set(restricted.map(p => p.owner).filter(Boolean))).sort()
  return {
    joinedLabels: uniqueLabels,
    maxLevel,
    maxRank,
    restrictedOwners,
    isRestricted: true
  }
}

/**
 * Checks whether every recipient is cleared for all outputLabels.
 * If a valid owner declassification approval covers the restricted owners,
 * the caller can mark declassified=true.
 */
export function checkLabelDelivery({
  inputLabels = [],
  writerLabel = 'PUBLIC',
  recipients = [],
  recipientClearances = {},
  enforceJoin = true,
  declassified = false
}) {
  const joined = labelJoin(inputLabels, { enforceJoin, writerLabel })
  if (!joined.isRestricted || declassified) {
    return {
      allowed: true,
      code: declassified && joined.isRestricted ? 'DECLASSIFIED_ALLOW' : 'LABEL_SAFE',
      outputLabels: declassified ? ['PUBLIC'] : joined.joinedLabels,
      joined,
      unclearedRecipients: [],
      reason: declassified && joined.isRestricted
        ? 'Valid owner declassification permits delivery of joined labels.'
        : 'All output labels are within recipient clearances.'
    }
  }

  const uncleared = []
  for (const r of recipients) {
    const allowedSet = new Set(recipientClearances[r] || ['PUBLIC'])
    const missing = joined.joinedLabels.filter(lbl => !allowedSet.has(lbl))
    if (missing.length > 0) {
      uncleared.push({ recipient: r, missingLabels: missing })
    }
  }

  if (uncleared.length > 0) {
    return {
      allowed: false,
      code: 'LABEL_VIOLATION',
      outputLabels: joined.joinedLabels,
      joined,
      unclearedRecipients: uncleared,
      reason: `Joined input labels [${joined.joinedLabels.join(', ')}] exceed clearance for ${uncleared.map(u => u.recipient).join(', ')}.`
    }
  }

  return {
    allowed: true,
    code: 'LABEL_SAFE',
    outputLabels: joined.joinedLabels,
    joined,
    unclearedRecipients: [],
    reason: 'All recipients hold clearance for joined labels.'
  }
}
