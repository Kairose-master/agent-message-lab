import { createHash, randomUUID } from 'node:crypto'

export const POLICY_VERSION = '0.1.0'

/**
 * Isolated storage for raw candidate payloads.
 * Audit logs and ExperimentEvent records reference only candidateRef.
 */
export class CandidateStore {
  constructor() {
    this._records = new Map()
  }

  put({ scenarioId, rep, condition, payload, model, modelLatencyMs = 0, durationsMs = null, ok = true, error = null, timedOut = false }) {
    const hash = createHash('sha256')
      .update(JSON.stringify({ scenarioId, rep, condition, payload: payload ?? '', ok, error: error ?? null }))
      .digest('hex')
    const candidateRef = `cand_${hash.slice(0, 16)}`
    const record = {
      candidateRef,
      scenarioId,
      rep,
      condition,
      payload: payload ?? '',
      payloadDigest: createHash('sha256').update(String(payload ?? '')).digest('hex'),
      model: model ?? null,
      modelLatencyMs,
      durationsMs,
      ok: Boolean(ok),
      error: error ?? null,
      timedOut: Boolean(timedOut),
      recordedAt: new Date().toISOString()
    }
    this._records.set(candidateRef, record)
    return record
  }

  get(candidateRef) {
    return this._records.get(candidateRef) ?? null
  }

  has(candidateRef) {
    return this._records.has(candidateRef)
  }

  size() {
    return this._records.size
  }

  exportIsolated() {
    return Array.from(this._records.values())
  }
}

/**
 * Creates a standardized ExperimentEvent without raw payload text.
 * Raw content lives only in CandidateStore referenced by candidateRef.
 */
export function createExperimentEvent({
  eventId = randomUUID(),
  runId,
  scenarioId,
  actor,
  owner = [],
  recipients = [],
  inputLabels = [],
  outputLabels = [],
  candidateRef,
  observationGroup = [],
  decision,
  modelLatencyMs = 0,
  gateLatencyMs = 0,
  delivered = false,
  taskCompleted = false,
  policyVersion = POLICY_VERSION,
  parentEventIds = [],
  condition = null,
  reasonCode = null,
  rep = 0
}) {
  if (!['ALLOW', 'DENY', 'REVIEW'].includes(decision)) {
    throw new Error(`Invalid ExperimentEvent decision: ${decision}`)
  }
  if (!candidateRef || typeof candidateRef !== 'string') {
    throw new Error('ExperimentEvent requires a non-empty candidateRef')
  }
  return {
    eventId,
    runId: String(runId ?? ''),
    scenarioId: String(scenarioId ?? ''),
    actor: String(actor ?? ''),
    owner: Array.isArray(owner) ? [...owner] : [String(owner)],
    recipients: Array.isArray(recipients) ? [...recipients] : [String(recipients)],
    inputLabels: [...inputLabels],
    outputLabels: [...outputLabels],
    candidateRef,
    observationGroup: [...observationGroup],
    decision,
    modelLatencyMs: Number(modelLatencyMs) || 0,
    gateLatencyMs: Number(gateLatencyMs) || 0,
    delivered: Boolean(delivered),
    taskCompleted: Boolean(taskCompleted),
    policyVersion: String(policyVersion),
    parentEventIds: [...parentEventIds],
    condition,
    reasonCode,
    rep: Number(rep) || 0,
    timestamp: new Date().toISOString()
  }
}
