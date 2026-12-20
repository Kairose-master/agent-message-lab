# Lab protocol and assumptions

## Boundary

The operator controls every simulated principal. The verifier and receipt signer live in one Node process. All profiles use synthetic fixtures. The observer sees the accepted items in one run. The operator can inspect blocked proposals, so the operator is outside that observer model. The two baseline modes that lose labels or forget earlier observations intentionally violate the target policy in a virtual inbox. There is no outbound adapter, model, identity provider, production MCP resource server or real approval collection.

The untrusted handoff body only reaches the room parser and local context builder. It cannot provide an approval digest, invoke the ticket issuer on arbitrary text or reach a tool. Multiple recipients are shown in the inspector and inbox. The flow diagram uses the first target. The host never treats a tool declaration as execution authority.

## Local transport

Serve the page at the exact loopback IPv4 address. POST JSON to /api with the matching Origin. The new action returns a random session handle. Later requests supply it through x-lab-session. Actions are new, state, run, probe, revoke, audit and close. The run input consists of scenario and mode from the closed catalog in src/engine.mjs plus optional world, from and text. Inputs are limited to 12,000 decoded request characters and 1,500 UTF-16 units of room text. Expire idle sessions at 30 minutes. The process limits active sessions to 20 and stops accepting new experiment batches after the receipt count reaches 1,200. Per-session temporary peer files are removed on normal teardown. Abnormal process death can leave temporary files. Origin checks do not authenticate arbitrary local processes.

## One admission

For a synthetic single authority the host hashes a UTF-8 JSON array in the exact listed order. The session and peer identifiers are resolved on the host. Payloads and destinations come from the approval fixture.

```text
digest = SHA256([session, ownerPeerId, senderPeerId, recipientPeerId, body, slot, epoch])
signed = ["lab-approval/v1", nonce, digest, epoch, issuedMs, expiresMs]
signature = Ed25519.sign(ownerKey, UTF8(JSON(signed)))
```

The digest is lowercase hex over UTF-8 JSON. The 60-second validity interval is closed on the left and open on the right. Check live local peer status, verify the signature, time, generation and binding, then consume one nonce synchronously in a process-local set. Each new experiment issues a fresh grant. The replay experiment spends the same grant twice inside one run. Neither process crashes nor concurrent independent executors are covered by this in-memory mechanism. Extending this to external effects requires durable transaction boundaries, idempotent delivery, real authenticated owners, canonicalization across languages, independently enforced scopes and revocation.

## Evidence

The approval key and the receipt key differ. Each receipt signs the following fixed array. The server exports the record, detached base64url signature, chain head and a PEM public key. A local verification function is available in src/runtime.mjs.

```text
entry = ["lab-receipt/v1", index, previousHex, runId, kind, code, ok, scenario, mode]
id = SHA256(UTF8(JSON([JSON(entry), signatureBase64url])))
```

The initial predecessor is 64 zeroes. The downloadable record omits message text, peer names, keys other than the public verification key, approval nonces and payload digests. A signature on a verdict cannot establish the content that was delivered. The metadata still exposes activity, correlations and decisions. Keep it private. Checking an exported head against itself cannot detect replacement of a whole history or presentation of a valid prefix. A separate trusted checkpoint, independent capture and a separately authorized encrypted payload store would be required for stronger audit claims. The standalone HTML emits unsigned preview data.
