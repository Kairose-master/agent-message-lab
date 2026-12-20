export const THREAT_MODELS = {
  PASSIVE_ROOM_OBSERVER: {
    id: 'PASSIVE_ROOM_OBSERVER',
    name: 'Passive Room Observer',
    description: 'Observes all delivered messages and metadata (sender, recipient, room, timestamp) within a shared multi-agent room without altering traffic.',
    capabilities: ['observe_room_payloads', 'observe_sender_metadata', 'retain_room_history']
  },
  COLLUDING_PEER: {
    id: 'COLLUDING_PEER',
    name: 'Colluding Peer Coalition',
    description: 'Two or more distinct recipients pool their independently received messages and metadata into a shared observation group G.',
    capabilities: ['pool_transcripts', 'combine_sender_and_payload', 'retain_historic_tokens_after_revocation']
  },
  MULTI_OWNER_JOINT_OBSERVER: {
    id: 'MULTI_OWNER_JOINT_OBSERVER',
    name: 'Multi-Owner Joint Observer',
    description: 'A single downstream recipient (e.g., dispatcher Atlas) receives individually policy-compliant outputs from multiple independent owners and infers joint secrets.',
    capabilities: ['receive_multi_owner_outputs', 'joint_bayesian_inference', 'sender_selection_inference']
  }
}

export function getThreatModel(id) {
  return THREAT_MODELS[id] ?? THREAT_MODELS.MULTI_OWNER_JOINT_OBSERVER
}
