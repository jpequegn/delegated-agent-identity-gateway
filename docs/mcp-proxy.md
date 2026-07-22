# MCP JSON-RPC Proxy

The HTTP handler accepts only JSON-RPC 2.0 `tools/call` requests. The client
names one of the four synthetic tools and supplies identities, a concrete
tenant resource, budgets, versions, and optional approval evidence. Operation,
audience, risk, and requested scopes come from the server-side tool catalog,
not the caller.

Before authorization, the proxy rejects insufficient cost or side-effect
budgets and reserves an idempotency key for consequential tools. Denials release
the reservation because no execution began. Once a downstream call starts, the
key remains consumed even if the outcome is uncertain.

The issued token exists only in the local invocation value passed to the mock
resource. The mock validates and consumes it before execution. Client responses
contain the sanitized decision and credential identifier, never the token body.
