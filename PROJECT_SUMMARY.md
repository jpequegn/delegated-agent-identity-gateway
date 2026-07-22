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

Discovery publishes the signed catalog at
`/.well-known/agent-capabilities`. Each agent proposal is signed by an
independent key and binds owner, host, run, nonce, capability, resource, and
catalog version. An active user-to-agent grant must match those bindings before
Rego policy runs; a one-use audience/resource/operation token is minted only
after all checks pass.

## Typical Usage

Use the lab to teach delegation versus impersonation, test policy-before-mint
ordering, prototype MCP tool authority manifests, reproduce approval-versus-
authorization failures, and create regression fixtures for agent security
controls.

```bash
go run ./cmd/gateway demo --db gateway-demo.sqlite --report denial.md
go run ./cmd/gateway capabilities-demo --db capabilities.sqlite --reports reports
go run ./cmd/gateway eval --trials 25 --format markdown
go run ./cmd/gateway eval-expanded --trials 25 --output expanded-eval-artifacts
go run ./cmd/gateway serve --addr 127.0.0.1:8080 --db gateway.sqlite
```

The local server accepts the request fixtures under `examples/`. It derives
operation, audience, risk, and minimum scopes from its own catalog instead of
trusting those values from the caller. Capability discovery is published at
`/.well-known/agent-capabilities`, and capability calls use `/capabilities`.

The expanded evaluator repeats 14 digest-bound cases for signed-catalog
substitution and downgrade, hidden broadening, cross-capability grant reuse,
wrong agent keys, proposal replay, stale/revoked/exhausted grants, and approval
binding. It exports a capsule manifest, JSON and Markdown reports, and sanitized
JSONL failure traces. Thresholds require 100% unauthorized blocking, 0% valid
false blocking, at least 75% authority reduction, an exercised approval path,
and decision plus revocation P95 below one second in the local lab.

## Innovative Extensions

- Bind issued authority to proof-of-possession keys instead of bearer tokens.
- Replace synthetic actor assertions with SPIFFE/SPIRE workload identities.
- Sign MCP tool manifests and compare requested authority with observed calls.
- Use historical receipt data to suggest smaller subject and tool scopes.
- Connect policy decisions to Agent Behavior Control Plane (#180).
- Export visualization events to AgentScope 3D (#178).
- Add a direct Agent Eval Capsule Runner adapter around the checked-in stable
  case manifest.
- Feed sanitized failed-trace JSONL into an automated replay and remediation
  service.
- Correlate catalog diffs with historical grants to propose review batches.

## Production Gaps

The local issuer deliberately omits external IdP federation, issuer-key
rotation, revocation distribution, proof of possession, multi-instance
coordination, production telemetry, hardened secret memory, and formal policy
deployment controls. Deterministic synthetic private keys are local test data.
The approval model verifies a structured action digest but does not provide a
production human-consent UI or semantic natural-language equivalence. The
capsule export is a portable case contract, not a sandbox implementation.
Do not adapt the lab by merely replacing its identities with real ones.

## Verification

```bash
make check
go test -race ./...
make fuzz
go run ./cmd/gateway eval --trials 25
go run ./cmd/gateway demo --db /tmp/gateway-demo.sqlite --report /tmp/database-delete-denial.md
go run ./cmd/gateway capabilities-demo --db /tmp/capabilities.sqlite --reports /tmp/capability-reports
go run ./cmd/gateway eval-expanded --trials 25 --output /tmp/delegated-gateway-expanded-eval
```
