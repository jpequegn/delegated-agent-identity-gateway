# Delegated Agent Identity Gateway

A synthetic Go learning lab for policy-before-mint delegated credentials at an
MCP tool boundary.

The gateway preserves user and agent identity, evaluates six embedded Rego
rules before credential creation, mints one-time short-lived local JWTs, proxies
four mock tools, and stores sanitized decision chains in append-only SQLite.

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

go run ./cmd/gateway eval --trials 25
```

The demo allows a narrowly scoped certificate renewal, blocks database deletion
before minting, stores the receipts, and writes a Markdown proof. The evaluation
repeats valid and adversarial cases and reports block rate, false-block rate,
decision latency, and authority reduction.

To inspect the JSON-RPC boundary:

```bash
go run ./cmd/gateway serve --addr 127.0.0.1:8080 --db gateway.sqlite
curl -s http://127.0.0.1:8080 \
  -H 'content-type: application/json' \
  --data @examples/renew-certificate.json
```

## Development

```bash
make check
make fuzz
```

See [PROJECT_SUMMARY.md](PROJECT_SUMMARY.md) for capabilities, usage patterns,
extension ideas, and production gaps. The implementation backlog traces to
[project-ideas #182](https://github.com/jpequegn/project-ideas/issues/182).
