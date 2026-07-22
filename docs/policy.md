# Policy Rules

The embedded Rego module is prepared once at startup and evaluates requests in
this fixed priority order:

1. Hard-block database deletion.
2. Block subject, actor, or resource tenant mismatches.
3. Block requests missing the tool manifest minimum scope.
4. Block requested scopes beyond the tool manifest minimum.
5. Block scopes outside the subject authority, regardless of approval.
6. Require valid approval for high and critical risk actions.

Only a request that clears all six rules is allowed. An allowed decision grants
the manifest minimum, not the caller-provided scope list.

Policy evaluation failure returns `HALT/POLICY_UNAVAILABLE`. A deployment may
explicitly configure a degraded exception for low-risk, non-consequential reads;
writes always fail closed.
