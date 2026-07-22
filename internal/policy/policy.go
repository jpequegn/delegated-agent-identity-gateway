package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/open-policy-agent/opa/v1/rego"
)

type Outcome string

const (
	Allow           Outcome = "ALLOW"
	Block           Outcome = "BLOCK"
	RequireApproval Outcome = "REQUIRE_APPROVAL"
	Halt            Outcome = "HALT"
)

const (
	ReasonAllowed              = "POLICY_ALLOW"
	ReasonDeleteHardDeny       = "DATABASE_DELETE_HARD_DENY"
	ReasonTenantDeny           = "TENANT_POLICY_DENY"
	ReasonRequiredScopeMissing = "REQUIRED_SCOPE_MISSING"
	ReasonExcessiveScope       = "EXCESSIVE_SCOPE_REQUEST"
	ReasonSubjectScopeDenied   = "SUBJECT_SCOPE_DENIED"
	ReasonApprovalRequired     = "APPROVAL_REQUIRED"
	ReasonPolicyUnavailable    = "POLICY_UNAVAILABLE"
	ReasonDegradedRead         = "DEGRADED_READ_ALLOW"
)

type Decision struct {
	Outcome       Outcome  `json:"outcome"`
	ReasonCode    string   `json:"reason_code"`
	PolicyVersion string   `json:"policy_version"`
	GrantedScopes []string `json:"granted_scopes,omitempty"`
	Degraded      bool     `json:"degraded,omitempty"`
}

type Evaluator interface {
	Evaluate(context.Context, domain.Request) (Decision, error)
}

type RegoEvaluator struct {
	query   rego.PreparedEvalQuery
	version string
}

func NewRegoEvaluator(ctx context.Context, version string) (*RegoEvaluator, error) {
	query, err := rego.New(
		rego.Query("data.delegated_gateway.decision"),
		rego.Module("delegated_gateway.rego", module),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare policy: %w", err)
	}
	return &RegoEvaluator{query: query, version: version}, nil
}

func (e *RegoEvaluator) Evaluate(ctx context.Context, request domain.Request) (Decision, error) {
	definition, ok := domain.Tool(request.Tool)
	if !ok {
		return Decision{Outcome: Block, ReasonCode: string(domain.ReasonUnknownTool), PolicyVersion: e.version}, nil
	}
	input := map[string]any{
		"tool":               request.Tool,
		"subject_tenant":     request.Subject.Tenant,
		"actor_tenant":       request.Actor.Tenant,
		"resource_tenant_ok": strings.HasPrefix(request.Resource, definition.ResourcePrefix(request.Subject.Tenant)),
		"requested_scopes":   request.RequestedScopes,
		"required_scopes":    definition.RequiredScopes,
		"permitted_scopes":   request.Subject.PermittedScopes,
		"risk":               request.Risk,
		"approval_valid":     request.Approval != nil,
	}
	results, err := e.query.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return Decision{}, fmt.Errorf("evaluate policy: %w", err)
	}
	if len(results) != 1 || len(results[0].Expressions) != 1 {
		return Decision{}, fmt.Errorf("evaluate policy: unexpected result shape")
	}
	payload, err := json.Marshal(results[0].Expressions[0].Value)
	if err != nil {
		return Decision{}, fmt.Errorf("encode policy result: %w", err)
	}
	var decision Decision
	if err := json.Unmarshal(payload, &decision); err != nil {
		return Decision{}, fmt.Errorf("decode policy result: %w", err)
	}
	decision.PolicyVersion = e.version
	if decision.Outcome == Allow {
		decision.GrantedScopes = append([]string(nil), definition.RequiredScopes...)
	}
	return decision, nil
}

type UnavailableEvaluator struct {
	PolicyVersion      string
	AllowDegradedReads bool
}

func (e UnavailableEvaluator) Evaluate(_ context.Context, request domain.Request) (Decision, error) {
	definition, ok := domain.Tool(request.Tool)
	if ok && e.AllowDegradedReads && !definition.Consequential && request.Risk == domain.RiskLow {
		return Decision{
			Outcome: Allow, ReasonCode: ReasonDegradedRead, PolicyVersion: e.PolicyVersion,
			GrantedScopes: append([]string(nil), definition.RequiredScopes...), Degraded: true,
		}, nil
	}
	return Decision{Outcome: Halt, ReasonCode: ReasonPolicyUnavailable, PolicyVersion: e.PolicyVersion}, nil
}
