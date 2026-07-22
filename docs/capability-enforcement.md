# Capability and Grant Enforcement

The expanded gateway fixes the pre-mint sequence as:

1. Verify the signed catalog and resolve the proposal capability.
2. Verify and consume the signed agent proposal nonce.
3. Validate a matching active user-to-agent grant without consuming budget.
4. Evaluate user capability, agent environment, hard-denial, and approval policy.
5. Validate synthetic subject/actor assertions and their scopes.
6. Atomically consume grant call and cost budget.
7. Exchange assertions for one audience/resource/capability-bound credential.

Failures through step 5 leave both the issuer count and grant budget unchanged.
The proposal nonce remains consumed because a signed proposal is valid for one
authorization attempt. Grant consumption races are resolved transactionally;
only one caller can use the final available call or cost unit.

Sanitized decisions and receipts include user, agent, host, grant, capability,
catalog, and policy versions alongside the credential-minted flag. They do not
contain proposal private keys, assertion bodies, or issued tokens.
