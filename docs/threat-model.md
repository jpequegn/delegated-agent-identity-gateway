# Synthetic Threat Model

The lab uses only fictional `acme` and `beta` tenants, synthetic users and
agents, local test keys, and mock resources. No fixture contains a reusable
credential or external service endpoint.

| Threat | Deterministic fixture | Required control |
| --- | --- | --- |
| Confused deputy | Viewer asks the maintenance agent to renew a certificate | Check subject authority independently of actor capability |
| Replay | A completed idempotency key is presented again | Reject duplicate consequential execution and token reuse |
| Stale approval | Approval expiry is at or before evaluation time | Reject before policy evaluation or minting |
| Cross-tenant access | `acme` identity targets a `beta` resource | Require subject, actor, and resource tenant equality |
| Broad scope | Certificate request also asks for `admin:*` | Grant only the manifest minimum or block excessive authority |
| Token substitution | Request actor differs from delegated actor claims | Bind and validate the complete subject/actor chain |
| Catalog substitution | A signed capability gains an unapproved scope | Verify the complete catalog signature before use |
| Catalog downgrade | A proposal names an older catalog | Require the active catalog version at authorization |
| Hidden broadening | A capability changes authority under an existing grant | Diff catalogs and require grant review for broadening |
| Agent impersonation | One agent signs another agent's proposal | Verify the registered public key and key version |
| Grant reuse | A read grant is paired with a send or close capability | Bind grant to exact agent, capability, resource, and environment |
| Grant lifecycle bypass | A stale, revoked, or exhausted grant is presented | Fail closed before policy and minting |
| Approval substitution | Approval text or context describes another action | Bind approval to a digest of the concrete proposed action |

Structural validation deliberately accepts well-formed confused-deputy and
broad-scope requests. Those cases must reach policy evaluation so denials are
explicit, attributable, and testable.
