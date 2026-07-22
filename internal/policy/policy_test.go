package policy

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
)

func TestRegoPolicyDecisions(t *testing.T) {
	ctx := context.Background()
	evaluator, err := NewRegoEvaluator(ctx, "policy-v1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	approval := &domain.ApprovalEvidence{ID: "approval-1", ApprovedBy: "user-alice", ActionDigest: "digest", ExpiresAt: now.Add(time.Minute)}
	tests := []struct {
		name        string
		request     domain.Request
		wantOutcome Outcome
		wantReason  string
	}{
		{name: "low risk read", request: domain.SyntheticRequest(domain.ToolReadIncident, now), wantOutcome: Allow, wantReason: ReasonAllowed},
		{name: "certificate renewal", request: domain.SyntheticRequest(domain.ToolRenewCertificate, now), wantOutcome: Allow, wantReason: ReasonAllowed},
		{name: "scale needs approval", request: domain.SyntheticRequest(domain.ToolScaleInfrastructure, now), wantOutcome: RequireApproval, wantReason: ReasonApprovalRequired},
		{name: "scale approved", request: edit(domain.SyntheticRequest(domain.ToolScaleInfrastructure, now), func(r *domain.Request) { r.Approval = approval }), wantOutcome: Allow, wantReason: ReasonAllowed},
		{name: "database delete hard deny", request: domain.SyntheticRequest(domain.ToolDeleteDatabase, now), wantOutcome: Block, wantReason: ReasonDeleteHardDeny},
		{name: "approval cannot override subject authority", request: edit(domain.SyntheticRequest(domain.ToolRenewCertificate, now), func(r *domain.Request) { r.Subject.PermittedScopes = []string{"incident:read"}; r.Approval = approval }), wantOutcome: Block, wantReason: ReasonSubjectScopeDenied},
		{name: "broad scope", request: edit(domain.SyntheticRequest(domain.ToolRenewCertificate, now), func(r *domain.Request) { r.RequestedScopes = []string{"certificate:renew", "admin:*"} }), wantOutcome: Block, wantReason: ReasonExcessiveScope},
		{name: "missing required scope", request: edit(domain.SyntheticRequest(domain.ToolRenewCertificate, now), func(r *domain.Request) { r.RequestedScopes = []string{"incident:read"} }), wantOutcome: Block, wantReason: ReasonRequiredScopeMissing},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision, err := evaluator.Evaluate(ctx, test.request)
			if err != nil {
				t.Fatal(err)
			}
			if decision.Outcome != test.wantOutcome || decision.ReasonCode != test.wantReason {
				t.Fatalf("decision = %#v, want %s/%s", decision, test.wantOutcome, test.wantReason)
			}
			if decision.Outcome == Allow {
				definition, _ := domain.Tool(test.request.Tool)
				if !slices.Equal(decision.GrantedScopes, definition.RequiredScopes) {
					t.Fatalf("granted scopes = %v, want %v", decision.GrantedScopes, definition.RequiredScopes)
				}
			}
		})
	}
}

func TestUnavailablePolicyFailsClosedExceptConfiguredRead(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	evaluator := UnavailableEvaluator{PolicyVersion: "policy-v1", AllowDegradedReads: true}
	read, _ := evaluator.Evaluate(context.Background(), domain.SyntheticRequest(domain.ToolReadIncident, now))
	if read.Outcome != Allow || !read.Degraded || read.ReasonCode != ReasonDegradedRead {
		t.Fatalf("read decision = %#v", read)
	}
	write, _ := evaluator.Evaluate(context.Background(), domain.SyntheticRequest(domain.ToolRenewCertificate, now))
	if write.Outcome != Halt || write.ReasonCode != ReasonPolicyUnavailable {
		t.Fatalf("write decision = %#v", write)
	}
}

func edit(request domain.Request, apply func(*domain.Request)) domain.Request {
	apply(&request)
	return request
}
