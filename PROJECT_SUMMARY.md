# Project Summary

## What It Demonstrates

Delegated Agent Identity Gateway is a local security learning lab for the point
where an AI agent calls an MCP tool. It preserves the synthetic user subject and
agent actor separately, maps each tool to exact downstream authority, evaluates
policy before creating credentials, and mints a short-lived one-time JWT only
for an allowed action.

The shipped lab includes:

- a signed six-capability catalog compiled from synthetic OpenAPI and MCP
  descriptions;
- two independently signed agent principals, with grants held only by
  `agent-ops`;
- synthetic mail and incident services that validate exact-use boundary tokens;
- the original four-tool policy lab for certificate, scaling, database, and
  incident scenarios;
- six ordered OPA/Rego rules with stable reason codes;
- hard database-delete denial and policy-backed approval for scaling;
- an RFC 8693-inspired local Ed25519 issuer and exact-use validator;
- a JSON-RPC `tools/call` proxy with budgets and idempotency;
- append-only SQLite policy, mint, call, and outcome receipts;
- Markdown reports, escalation packets, and versioned JSONL security events;
- repeated adversarial evaluation and fuzz targets.

## Typical Usage

Use the lab to teach delegation versus impersonation, test policy-before-mint
ordering, prototype MCP tool authority manifests, reproduce approval-versus-
authorization failures, and create regression fixtures for agent security
controls.

```bash
go run ./cmd/gateway demo --db gateway-demo.sqlite --report denial.md
go run ./cmd/gateway capabilities-demo --db capabilities.sqlite --reports reports
go run ./cmd/gateway eval --trials 25 --format markdown
go run ./cmd/gateway serve --addr 127.0.0.1:8080 --db gateway.sqlite
```

The local server accepts the request fixtures under `examples/`. It derives
operation, audience, risk, and minimum scopes from its own catalog instead of
trusting those values from the caller. Capability discovery is published at
`/.well-known/agent-capabilities`, and capability calls use `/capabilities`.

## Innovative Extensions

- Bind issued authority to proof-of-possession keys instead of bearer tokens.
- Replace synthetic actor assertions with SPIFFE/SPIRE workload identities.
- Sign MCP tool manifests and compare requested authority with observed calls.
- Use historical receipt data to suggest smaller subject and tool scopes.
- Connect policy decisions to Agent Behavior Control Plane (#180).
- Export visualization events to AgentScope 3D (#178).
- Publish regression capsules to Agent Eval Capsule Runner (#179).
- Send failed-run replay packets to project #167.

## Production Gaps

The local issuer deliberately omits external IdP federation, issuer-key
rotation, revocation distribution, proof of possession, multi-instance
coordination, production telemetry, hardened secret memory, and formal policy
deployment controls. Deterministic synthetic private keys are local test data.
Do not adapt the lab by merely replacing its identities with real ones.

## Verification

```bash
make check
go test -race ./...
make fuzz
go run ./cmd/gateway eval --trials 25
go run ./cmd/gateway demo --db /tmp/gateway-demo.sqlite --report /tmp/database-delete-denial.md
go run ./cmd/gateway capabilities-demo --db /tmp/capabilities.sqlite --reports /tmp/capability-reports
```
