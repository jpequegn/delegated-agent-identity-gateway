# Capability Catalog

The compiler accepts OpenAPI 3.x operations and MCP tool manifests only when
each transport operation has an explicit intent mapping. It never infers a user
grant from an operation name, description, HTTP method, or downstream scope.

Each normalized capability records a stable intent ID, source operation and
manifest digest, risk and effect class, input constraints, resource pattern,
and exact downstream audience/resource/scopes. Catalogs are deterministic,
versioned, Ed25519-signed, and discoverable at
`/.well-known/agent-capabilities`.

Catalog comparison classifies:

- unchanged authority as compatible;
- smaller scope or a more specific resource as narrowing;
- new or expanded authority as broadening;
- removed capabilities or changed identity/audience/effect as breaking.

Broadening and breaking changes are signals for grant re-review; they never
silently expand an existing grant.
