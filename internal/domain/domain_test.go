package domain

import (
	"errors"
	"testing"
	"time"
)

func TestToolCatalogIsCompleteAndNarrow(t *testing.T) {
	tools := Tools()
	if len(tools) != 4 {
		t.Fatalf("got %d tools, want 4", len(tools))
	}
	for _, tool := range tools {
		if tool.Audience == "" || tool.ResourceNamespace == "" || len(tool.RequiredScopes) != 1 {
			t.Fatalf("tool %s does not have one narrow authority mapping: %#v", tool.ID, tool)
		}
	}
}

func TestValidateRequest(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		edit func(*Request)
		want ReasonCode
	}{
		{name: "valid"},
		{name: "missing identity", edit: func(r *Request) { r.Subject.ID = "" }, want: ReasonMissingIdentity},
		{name: "unknown tool", edit: func(r *Request) { r.Tool = "unknown" }, want: ReasonUnknownTool},
		{name: "wrong audience", edit: func(r *Request) { r.Audience = "mcp://other" }, want: ReasonAuthorityMismatch},
		{name: "cross tenant", edit: func(r *Request) { r.Resource = "tenant/beta/incidents/1" }, want: ReasonCrossTenant},
		{name: "invalid scope", edit: func(r *Request) { r.RequestedScopes = []string{"*"} }, want: ReasonInvalidScope},
		{name: "negative budget", edit: func(r *Request) { r.Budget.MaxCostCents = -1 }, want: ReasonInvalidBudget},
		{name: "stale approval", edit: func(r *Request) { r.Approval = &ApprovalEvidence{ExpiresAt: now} }, want: ReasonStaleApproval},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := SyntheticRequest(ToolReadIncident, now)
			if test.edit != nil {
				test.edit(&request)
			}
			err := ValidateRequest(request, now)
			if test.want == "" {
				if err != nil {
					t.Fatalf("ValidateRequest() error = %v", err)
				}
				return
			}
			var validationErr *ValidationError
			if !errors.As(err, &validationErr) || validationErr.Code != test.want {
				t.Fatalf("ValidateRequest() error = %v, want code %s", err, test.want)
			}
		})
	}
}

func TestThreatFixturesAreDeterministicAndSynthetic(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	fixtures := ThreatFixtures(now)
	if len(fixtures) != 6 {
		t.Fatalf("got %d fixtures, want 6", len(fixtures))
	}
	for _, fixture := range fixtures {
		if fixture.Name == "" || fixture.Threat == "" || fixture.Request.Subject.Tenant != "acme" {
			t.Fatalf("invalid fixture: %#v", fixture)
		}
	}
}
