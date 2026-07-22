# Evaluation Capsule Export

`delegated-capability-security.json` is the digest-bound, synthetic-only case
contract for Agent Eval Capsule Runner adapters. It contains no credentials,
raw prompts, transcripts, or production data and requires a network-denied
execution environment.

Run the cases and emit a fresh capsule manifest, JSON and Markdown reports, and
sanitized failed-trace JSONL with:

```bash
go run ./cmd/gateway eval-expanded \
  --trials 25 \
  --output /tmp/delegated-gateway-expanded-eval
```

The checked-in manifest is tested against the runner's compiled case list and
digest. A case change therefore requires an explicit fixture update. The
`failed-traces.jsonl` output is the stable handoff for replay consumers; it
contains case IDs, expected and observed outcomes, reason codes, and synthetic
run IDs, never boundary tokens or request payloads.
