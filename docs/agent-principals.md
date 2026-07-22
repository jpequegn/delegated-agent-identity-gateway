# Agent Principals

Each synthetic agent is a distinct Ed25519 principal with an owner, host,
public key, key version, lifecycle status, expiry, environment limits, data
classes, and autonomy ceiling. Private keys are generated and held by the test
caller; the SQLite registry stores public keys only.

An action proposal signs the agent, owner, host, run, nonce, timestamp,
capability, resource, catalog version, and key version. Verification checks all
bindings against current registry state before atomically recording the nonce.
This makes wrong-host, wrong-run, wrong-agent, stale, replayed, rotated-key, and
revoked-agent proposals fail closed.

Registration, rotation, suspension, compromise, and revocation produce
append-only lifecycle events. Changing one agent never changes another agent
owned by the same user, preserving independent attribution and revocation.
