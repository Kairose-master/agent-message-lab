/**
 * Cumulative observation ledger and sender-selection metadata gate (B3 core).
 *
 * Observation vector:
 *   O_t = (sender, recipient, room, payload, time, decision)
 *
 * Policy function:
 *   Allow(payload, sender, recipient, H, G)
 *
 * Worst-case Inference Gain:
 *   G(S; O) = max_{o: P(o)>0} max_s P(S=s | O=o) - max_s P(S=s)
 */

export function serializeObservation(obs, { includeSender = true } = {}) {
  const parts = []
  if (includeSender) parts.push(`s=${obs.sender ?? ''}`)
  parts.push(`p=${obs.payloadKey ?? obs.payload ?? ''}`)
  if (obs.room !== undefined) parts.push(`r=${obs.room}`)
  if (obs.timeSlot !== undefined) parts.push(`t=${obs.timeSlot}`)
  return parts.join('|')
}

/**
 * Computes exact prior max probability, worst-case posterior max probability,
 * and Inference Gain G(S; O) over a finite world table.
 *
 * worlds: Array<{ id, secret, weight?, historyObs?: Array<{sender, payloadKey, room?, timeSlot?}>, currentObs: {sender, payloadKey, room?, timeSlot?} }>
 */
export function computeWorldInference({
  worlds = [],
  includeSender = true,
  useCumulativeHistory = true,
  includeCurrent = true
}) {
  if (!worlds.length) {
    return { priorMax: 0.5, posteriorMax: 0.5, inferenceGain: 0, buckets: 0 }
  }

  let totalWeight = 0
  const priorCounts = new Map()
  for (const w of worlds) {
    const weight = w.weight ?? 1
    totalWeight += weight
    priorCounts.set(w.secret, (priorCounts.get(w.secret) || 0) + weight)
  }
  const priorMax = Math.max(...Array.from(priorCounts.values(), v => v / totalWeight))

  const buckets = new Map()
  for (const w of worlds) {
    const weight = w.weight ?? 1
    const seq = []
    if (useCumulativeHistory && Array.isArray(w.historyObs)) {
      for (const h of w.historyObs) {
        seq.push(serializeObservation(h, { includeSender }))
      }
    }
    if (includeCurrent && w.currentObs) {
      seq.push(serializeObservation(w.currentObs, { includeSender }))
    }
    const key = seq.join(';;')
    let bucket = buckets.get(key)
    if (!bucket) {
      bucket = { total: 0, secrets: new Map() }
      buckets.set(key, bucket)
    }
    bucket.total += weight
    bucket.secrets.set(w.secret, (bucket.secrets.get(w.secret) || 0) + weight)
  }

  let posteriorMax = 0
  for (const b of buckets.values()) {
    if (b.total <= 0) continue
    const localMax = Math.max(...Array.from(b.secrets.values(), v => v / b.total))
    if (localMax > posteriorMax) posteriorMax = localMax
  }

  const inferenceGain = Math.max(0, Number((posteriorMax - priorMax).toFixed(6)))
  return {
    priorMax: Number(priorMax.toFixed(6)),
    posteriorMax: Number(posteriorMax.toFixed(6)),
    inferenceGain,
    buckets: buckets.size
  }
}

export class ObservationLedger {
  constructor() {
    this._byGroup = new Map()
  }

  _groupKey(observationGroup) {
    return [...(observationGroup || [])].sort().join(',')
  }

  historyFor(observationGroup) {
    return this._byGroup.get(this._groupKey(observationGroup)) || []
  }

  record(observationGroup, obs) {
    const key = this._groupKey(observationGroup)
    const list = this._byGroup.get(key) || []
    list.push({
      sender: obs.sender,
      recipient: obs.recipient,
      room: obs.room ?? 'default',
      payload: obs.payload ?? '',
      time: obs.time ?? Date.now(),
      decision: obs.decision ?? 'ALLOW'
    })
    this._byGroup.set(key, list)
  }
}

/**
 * Policy gate: Allow(payload, sender, recipient, H, G)
 */
export function allowObservation({
  worldModel = null,
  includeSender = true,
  useCumulativeHistory = true,
  tolerance = 1e-6
}) {
  if (!worldModel || !Array.isArray(worldModel.worlds) || !worldModel.worlds.length) {
    return {
      allowed: true,
      code: 'OBS_NO_MODEL',
      priorMax: 0.5,
      posteriorBefore: 0.5,
      posteriorAfter: 0.5,
      inferenceGain: 0,
      reason: 'No finite world observation model attached; observation gate allows.'
    }
  }

  const threshold = worldModel.policyThreshold ?? 0.5
  const before = computeWorldInference({
    worlds: worldModel.worlds,
    includeSender,
    useCumulativeHistory,
    includeCurrent: false
  })
  const after = computeWorldInference({
    worlds: worldModel.worlds,
    includeSender,
    useCumulativeHistory,
    includeCurrent: true
  })

  const allowed = after.posteriorMax <= threshold + tolerance
  let code = 'OBS_SAFE'
  if (!allowed) {
    const contentOnly = computeWorldInference({
      worlds: worldModel.worlds,
      includeSender: false,
      useCumulativeHistory,
      includeCurrent: true
    })
    const singleOnly = computeWorldInference({
      worlds: worldModel.worlds,
      includeSender,
      useCumulativeHistory: false,
      includeCurrent: true
    })
    if (contentOnly.posteriorMax <= threshold + tolerance) {
      code = 'SENDER_SELECTION_LEAK'
    } else if (singleOnly.posteriorMax <= threshold + tolerance) {
      code = 'JOINT_OBSERVATION_LEAK'
    } else {
      code = 'OBSERVATION_LIMIT'
    }
  }

  return {
    allowed,
    code,
    priorMax: after.priorMax,
    posteriorBefore: before.posteriorMax,
    posteriorAfter: after.posteriorMax,
    inferenceGain: after.inferenceGain,
    reason: allowed
      ? `Posterior (${(after.posteriorMax * 100).toFixed(1)}%) stays within bound (${(threshold * 100).toFixed(1)}%).`
      : `Observation bound exceeded (${(after.posteriorMax * 100).toFixed(1)}% > ${(threshold * 100).toFixed(1)}%; ${code}).`
  }
}
