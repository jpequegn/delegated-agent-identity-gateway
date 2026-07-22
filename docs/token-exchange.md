# Local Token Exchange

The learning issuer follows the core delegation shape from RFC 8693: a
synthetic subject assertion and separate actor assertion are exchanged for a
new credential scoped to one audience, one tenant resource, one operation, and
the policy-granted scopes. The issued JWT includes `sub`, `act`, audience,
expiry, unique identifier, tenant, resource, operation, scopes, and a digest of
the delegation chain.

The lab deliberately simplifies the standard:

- assertions are typed synthetic values, not credentials from an external IdP;
- the issuer uses an in-memory Ed25519 test key and one issuer identifier;
- there is no discovery, authorization server metadata, HTTP token endpoint,
  refresh token, or production key rotation;
- credentials are one-time-use in process to make replay behavior visible;
- token bodies are unexported and excluded from printable and JSON forms.

These constraints make delegation semantics testable without creating useful
authority outside the mock environment. They are not a production OAuth or
security architecture.
