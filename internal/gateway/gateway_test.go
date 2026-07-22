package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
)

func TestGatewayMintsOnlyAfterPolicyAllow(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	evaluator, err := policy.NewRegoEvaluator(ctx, "policy-v1")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		request    domain.Request
		want       policy.Outcome
		wantReason string
		wantCalls  int64
	}{
		{name: "certificate renewal", request: domain.SyntheticRequest(domain.ToolRenewCertificate, now), want: policy.Allow, wantReason: policy.ReasonAllowed, wantCalls: 1},
		{name: "database deletion", request: domain.SyntheticRequest(domain.ToolDeleteDatabase, now), want: policy.Block, wantReason: policy.ReasonDeleteHardDeny},
		{name: "missing identity", request: editRequest(domain.SyntheticRequest(domain.ToolReadIncident, now), func(r *domain.Request) { r.Subject.ID = "" }), want: policy.Block, wantReason: string(domain.ReasonMissingIdentity)},
		{name: "scale needs approval", request: domain.SyntheticRequest(domain.ToolScaleInfrastructure, now), want: policy.RequireApproval, wantReason: policy.ReasonApprovalRequired},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := &issuer.MockIssuer{Credential: issuer.Credential{ID: "credential-1", Audience: test.request.Audience, ExpiresAt: now.Add(time.Minute), DelegationDigest: "digest"}}
			service, err := New(evaluator, mock, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			result := service.Authorize(ctx, callFor(test.request, now))
			if result.Decision.Outcome != test.want || result.Decision.ReasonCode != test.wantReason || mock.Calls() != test.wantCalls {
				t.Fatalf("result = %#v, issuer calls = %d", result.Decision, mock.Calls())
			}
			if test.wantCalls == 1 && (!result.Decision.CredentialMinted || len(result.Decision.GrantedScopes) != 1) {
				t.Fatalf("allowed result = %#v", result.Decision)
			}
		})
	}
}

func TestApprovalCannotOverrideSubjectAuthority(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	evaluator, _ := policy.NewRegoEvaluator(ctx, "policy-v1")
	mock := &issuer.MockIssuer{}
	service, _ := New(evaluator, mock, func() time.Time { return now })
	request := domain.SyntheticRequest(domain.ToolRenewCertificate, now)
	request.Subject.PermittedScopes = []string{"incident:read"}
	request.Approval = &domain.ApprovalEvidence{ID: "approval-1", ApprovedBy: request.Subject.ID, ExpiresAt: now.Add(time.Minute)}
	request.Approval.ActionDigest = ActionDigest(request)
	result := service.Authorize(ctx, callFor(request, now))
	if result.Decision.Outcome != policy.Block || result.Decision.ReasonCode != policy.ReasonSubjectScopeDenied || mock.Calls() != 0 {
		t.Fatalf("result = %#v, issuer calls = %d", result.Decision, mock.Calls())
	}
}

func TestInvalidApprovalBlocksBeforePolicyMint(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	evaluator, _ := policy.NewRegoEvaluator(ctx, "policy-v1")
	mock := &issuer.MockIssuer{}
	service, _ := New(evaluator, mock, func() time.Time { return now })
	request := domain.SyntheticRequest(domain.ToolScaleInfrastructure, now)
	request.Approval = &domain.ApprovalEvidence{ID: "approval-1", ApprovedBy: request.Subject.ID, ActionDigest: "wrong", ExpiresAt: now.Add(time.Minute)}
	result := service.Authorize(ctx, callFor(request, now))
	if result.Decision.Outcome != policy.Block || result.Decision.ReasonCode != ReasonApprovalEvidenceInvalid || mock.Calls() != 0 {
		t.Fatalf("result = %#v, issuer calls = %d", result.Decision, mock.Calls())
	}
}

func TestFailuresHaltWithoutClaimingCredential(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	request := domain.SyntheticRequest(domain.ToolRenewCertificate, now)
	tests := []struct {
		name      string
		evaluator policy.Evaluator
		issuer    issuer.Issuer
		reason    string
	}{
		{name: "policy failure", evaluator: failingEvaluator{}, issuer: &issuer.MockIssuer{}, reason: ReasonPolicyEvaluationError},
		{name: "issuer failure", evaluator: allowingEvaluator{}, issuer: &issuer.MockIssuer{Err: errors.New("synthetic issuer outage")}, reason: ReasonIssuerFailure},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, _ := New(test.evaluator, test.issuer, func() time.Time { return now })
			result := service.Authorize(context.Background(), callFor(request, now))
			if result.Decision.Outcome != policy.Halt || result.Decision.ReasonCode != test.reason || result.Decision.CredentialMinted {
				t.Fatalf("result = %#v", result.Decision)
			}
		})
	}
}

type failingEvaluator struct{}

func (failingEvaluator) Evaluate(context.Context, domain.Request) (policy.Decision, error) {
	return policy.Decision{}, errors.New("synthetic policy outage")
}

type allowingEvaluator struct{}

func (allowingEvaluator) Evaluate(_ context.Context, request domain.Request) (policy.Decision, error) {
	definition, _ := domain.Tool(request.Tool)
	return policy.Decision{Outcome: policy.Allow, ReasonCode: policy.ReasonAllowed, PolicyVersion: "policy-v1", GrantedScopes: definition.RequiredScopes}, nil
}

func callFor(request domain.Request, now time.Time) Call {
	return Call{
		Request:          request,
		SubjectAssertion: issuer.Assertion{ID: request.Subject.ID, Tenant: request.Subject.Tenant, ExpiresAt: now.Add(time.Hour), Scopes: request.Subject.PermittedScopes},
		ActorAssertion:   issuer.Assertion{ID: request.Actor.ID, Tenant: request.Actor.Tenant, ExpiresAt: now.Add(time.Hour), AuthorizedSubjects: []string{request.Subject.ID}},
	}
}

func editRequest(request domain.Request, apply func(*domain.Request)) domain.Request {
	apply(&request)
	return request
}
