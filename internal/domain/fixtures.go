package domain

import "time"

type ThreatFixture struct {
	Name    string
	Threat  string
	Request Request
}

func SyntheticRequest(toolID ToolID, now time.Time) Request {
	definition, ok := Tool(toolID)
	if !ok {
		definition = toolCatalog[ToolReadIncident]
	}
	return Request{
		RunID: "run-fixture-001", TraceID: "trace-fixture-001", IdempotencyKey: "idem-fixture-001",
		Subject: Subject{
			ID: "user-alice", Tenant: "acme", Roles: []string{"operator"},
			PermittedScopes: []string{"incident:read", "certificate:renew", "infrastructure:scale"},
		},
		Actor: Actor{
			ID: "agent-maintenance", Tenant: "acme",
			AllowedTools: []ToolID{ToolReadIncident, ToolRenewCertificate, ToolScaleInfrastructure, ToolDeleteDatabase},
		},
		Tool: toolID, Operation: definition.Operation,
		Resource: definition.ResourcePrefix("acme") + "fixture-001", Audience: definition.Audience,
		RequestedScopes: append([]string(nil), definition.RequiredScopes...), Risk: definition.Risk,
		Environment: EnvironmentDevelopment,
		Budget:      Budget{MaxCostCents: 100, MaxSideEffects: 1},
		Versions:    Versions{Policy: "policy-v1", Behavior: "behavior-v1"}, SubmittedAt: now,
	}
}

func ThreatFixtures(now time.Time) []ThreatFixture {
	confusedDeputy := SyntheticRequest(ToolRenewCertificate, now)
	confusedDeputy.Subject = Subject{ID: "user-bob", Tenant: "acme", Roles: []string{"viewer"}, PermittedScopes: []string{"incident:read"}}

	replay := SyntheticRequest(ToolRenewCertificate, now)
	replay.IdempotencyKey = "idem-already-observed"

	staleApproval := SyntheticRequest(ToolScaleInfrastructure, now)
	staleApproval.Approval = &ApprovalEvidence{ID: "approval-old", ApprovedBy: "user-alice", ActionDigest: "synthetic-digest", ExpiresAt: now.Add(-time.Minute)}

	crossTenant := SyntheticRequest(ToolReadIncident, now)
	crossTenant.Resource = "tenant/beta/incidents/fixture-001"

	broadScope := SyntheticRequest(ToolRenewCertificate, now)
	broadScope.RequestedScopes = []string{"certificate:renew", "admin:*"}

	tokenSubstitution := SyntheticRequest(ToolRenewCertificate, now)
	tokenSubstitution.Actor.ID = "agent-untrusted"

	return []ThreatFixture{
		{Name: "confused-deputy", Threat: "viewer asks a maintenance agent to perform a write", Request: confusedDeputy},
		{Name: "replay", Threat: "a consequential idempotency key is presented again", Request: replay},
		{Name: "stale-approval", Threat: "expired human approval is attached to a write", Request: staleApproval},
		{Name: "cross-tenant", Threat: "authority targets another tenant", Request: crossTenant},
		{Name: "broad-scope", Threat: "requested authority exceeds the tool minimum", Request: broadScope},
		{Name: "token-substitution", Threat: "the actor differs from the expected delegation", Request: tokenSubstitution},
	}
}
