# Six-Capability Learning Slice

The learning slice demonstrates capability discovery, separate agent identity,
least-privilege grants, policy-before-mint enforcement, downstream validation,
and attributable evidence without connecting to real identity or mail systems.

## Capability Matrix

The signed `catalog-v1` catalog is compiled from a synthetic mail OpenAPI
document and a synthetic incident MCP tool list.

| Capability | Service | Effect | `agent-ops` grant | Expected result |
| --- | --- | --- | --- | --- |
| `email.read` | mail | read | `grant-email-read` | allow |
| `email.draft` | mail | write | none | block |
| `email.send` | mail | external effect | none | block |
| `incident.read` | incident | read | none | block |
| `incident.comment` | incident | write | `grant-incident-comment` | allow |
| `incident.close` | incident | external effect | none | block |

`agent-observer` has its own Ed25519 key and no grants. It cannot reuse either
`agent-ops` grant, and revoking it does not change `agent-ops` state.

## Run the Demonstration

```bash
go run ./cmd/gateway capabilities-demo \
  --db /tmp/capabilities-demo.sqlite \
  --reports /tmp/capability-reports
```

The command executes two allowed and two denied calls. It writes Markdown
reports that identify the user, agent, host, grant, capability, catalog,
policy, outcome, and minted authority. Boundary tokens are never written to a
response, receipt, or report.

For live discovery and JSON-RPC calls:

```bash
go run ./cmd/gateway serve --addr 127.0.0.1:8080 --db /tmp/gateway.sqlite

curl -s http://127.0.0.1:8080/.well-known/agent-capabilities

curl -s http://127.0.0.1:8080/capabilities \
  -H 'content-type: application/json' \
  --data @examples/capability-email-read.json

curl -s http://127.0.0.1:8080/capabilities \
  -H 'content-type: application/json' \
  --data @examples/capability-email-send.json
```

The first call returns `messages-read`. The second returns
`GRANT_MISMATCH`; it does not mint a credential or execute the mail service.
Use a fresh database or unique `run_id` and `nonce` values when replaying a
fixture because signed agent proposals have persistent replay protection.

## Trust Boundaries

The JSON-RPC caller selects a capability and resource, but cannot provide an
audience or scopes. The gateway obtains those values from its verified catalog,
checks the signed agent proposal and matching active grant, applies Rego policy,
and only then exchanges the user and actor assertions for narrow authority.
The synthetic downstream service validates audience, tenant, subject, actor,
resource, operation, scopes, signature, expiry, and one-time use before it
records execution.

All keys, identities, services, resources, and messages in this slice are
synthetic. The runtime holds agent private keys only so the local HTTP demo can
simulate independently signed callers; a production deployment would keep each
private key in its agent workload and expose only public keys to the gateway.
