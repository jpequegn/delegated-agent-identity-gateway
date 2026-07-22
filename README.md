# Delegated Agent Identity Gateway

A synthetic Go learning lab for policy-before-mint delegated credentials at an
MCP tool boundary.

The gateway preserves user and agent identity, compiles and signs capabilities
from OpenAPI and MCP descriptions, validates narrow grants before credential
creation, mints one-time short-lived local JWTs, and stores sanitized decision
chains in append-only SQLite.

> [!CAUTION]
> This repository is not a production identity provider. Use only synthetic
> identities, local test keys, mock tools, and isolated resources. Never connect
> it to cloud accounts, production OAuth providers, real secrets, or workplace
> traces.

## Try It

Requires Go 1.25 or newer.

```bash
go run ./cmd/gateway demo \
  --db gateway-demo.sqlite \
  --report database-delete-denial.md

go run ./cmd/gateway capabilities-demo \
  --db capabilities-demo.sqlite \
  --reports capability-reports

go run ./cmd/gateway eval --trials 25

go run ./cmd/gateway eval-expanded \
  --trials 25 \
  --output expanded-eval-artifacts
```

The demo allows a narrowly scoped certificate renewal, blocks database deletion
before minting, stores the receipts, and writes a Markdown proof. The original
evaluation repeats proxy cases. The expanded evaluation runs the signed
catalog, principal, grant, approval, replay, and exhaustion matrix and exports
capsule plus failed-trace artifacts. The capability demo allows
`email.read` and `incident.comment`, blocks broader operations, validates each
minted token at the synthetic service, and writes one decision report per call.

To inspect the JSON-RPC boundary:

```bash
go run ./cmd/gateway serve --addr 127.0.0.1:8080 --db gateway.sqlite
curl -s http://127.0.0.1:8080/.well-known/agent-capabilities
curl -s http://127.0.0.1:8080/capabilities \
  -H 'content-type: application/json' \
  --data @examples/capability-email-read.json
curl -s http://127.0.0.1:8080/mcp \
  -H 'content-type: application/json' \
  --data @examples/renew-certificate.json
```

See [docs/learning-slice.md](docs/learning-slice.md) for the six-capability
grant matrix, live requests, evidence reports, and security boundaries. See
[docs/expanded-evaluation.md](docs/expanded-evaluation.md) for cases,
thresholds, metrics, and artifact contracts.

## Development

```bash
make check
make fuzz
```

See [PROJECT_SUMMARY.md](PROJECT_SUMMARY.md) for capabilities, usage patterns,
extension ideas, and production gaps. The implementation backlog traces to
[project-ideas #182](https://github.com/jpequegn/project-ideas/issues/182).
