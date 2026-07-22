# Delegated Grants

A grant explicitly binds one user to one agent, one intent-level capability,
one resource pattern, purpose, environment, catalog and policy versions, call
and cost ceilings, and a time window.

The lifecycle is request, approve, activate, consume, and then expire, exhaust,
revoke, or require review. Approval is checked against synthetic user authority
and can only narrow the request. Child grants can only attenuate the remaining
resource, calls, cost, time, purpose, environment, and catalog authority of an
active parent.

Consumption is transactional in SQLite. Cross-user, cross-agent,
cross-capability, cross-environment, out-of-pattern, stale-catalog, expired,
revoked, review-required, and exhausted grants fail closed. Narrowing catalog
changes can update a grant version; broadening or breaking changes move it to
`review_required` without changing its authority.

Approval packets describe the exact intent, authority, side effects,
alternatives, and expiry. Approval remains distinct from authorization and does
not create authority the user or requested grant did not already possess.
