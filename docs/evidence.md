# Sanitized Evidence

The SQLite ledger stores four append-only receipt kinds: policy, mint, call,
and outcome. Database triggers reject updates and deletes. Policy and mint
receipts are committed in one transaction so an allowed decision cannot appear
without its credential-mint metadata.

Receipts contain attribution, stable reason codes, versions, credential IDs,
and SHA-256 digests for resources, scopes, and delegation chains. They never
contain assertion bodies, issued JWTs, authorization headers, private payloads,
or reusable secrets. Structured details pass through recursive key- and
value-based redaction before insertion.

The reporting layer produces:

- a Markdown decision-chain table for human review;
- a structured escalation packet with conflict, risk, alternatives, and an
  evidence reference;
- versioned JSONL security events for visualization and evaluation consumers.

The proxy treats evidence as part of execution safety. If decision or call
evidence cannot be persisted, the credential is discarded and the downstream
tool is not invoked.
