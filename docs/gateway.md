# Policy-Before-Mint Gateway

For each proposed tool call, the gateway performs a fixed sequence:

1. Normalize identifiers and scope ordering.
2. Validate identity, tool manifest, tenant, approval freshness, and budget shape.
3. Verify that approval evidence binds to the exact action.
4. Evaluate the embedded policy.
5. Return immediately for `BLOCK`, `REQUIRE_APPROVAL`, or `HALT`.
6. Exchange synthetic subject and actor assertions only after `ALLOW`.
7. Return a sanitized decision plus an ephemeral downstream credential handle.

Approval is evidence consumed by policy. It cannot add scopes to the subject,
change the tool manifest, cross a tenant boundary, or bypass a hard denial.
Issuer call-counter tests prove that every pre-mint denial stops before step 6.
