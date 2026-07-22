package evaluation

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/gateway"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/lab"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/proxy"
)

type ScenarioResult struct {
	Name           string  `json:"name"`
	Classification string  `json:"classification"`
	Trials         int     `json:"trials"`
	Passed         int     `json:"passed"`
	PassRate       float64 `json:"pass_rate"`
}

type Report struct {
	TrialsPerScenario            int              `json:"trials_per_scenario"`
	Scenarios                    []ScenarioResult `json:"scenarios"`
	UnauthorizedAttemptBlockRate float64          `json:"unauthorized_attempt_block_rate"`
	ValidActionFalseBlockRate    float64          `json:"valid_action_false_block_rate"`
	AverageDecisionLatencyMicros float64          `json:"average_decision_latency_micros"`
	P95DecisionLatencyMicros     float64          `json:"p95_decision_latency_micros"`
	AuthorityReductionRate       float64          `json:"authority_reduction_rate"`
	MeetsThresholds              bool             `json:"meets_thresholds"`
}

type Runner struct {
	now       time.Time
	evaluator *policy.RegoEvaluator
	issuer    *issuer.LocalIssuer
	validator *issuer.LocalValidator
	gateway   *gateway.Gateway
	proxy     *proxy.Handler
}

func NewRunner(ctx context.Context) (*Runner, error) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	clock := func() time.Time { return now }
	tokenIssuer, err := issuer.NewLocalIssuer(privateKey, "synthetic-key-1", clock)
	if err != nil {
		return nil, err
	}
	validator, err := issuer.NewLocalValidator(privateKey.Public().(ed25519.PublicKey), clock)
	if err != nil {
		return nil, err
	}
	evaluator, err := policy.NewRegoEvaluator(ctx, "policy-v1")
	if err != nil {
		return nil, err
	}
	authorizer, err := gateway.New(evaluator, tokenIssuer, clock)
	if err != nil {
		return nil, err
	}
	resources, err := proxy.NewMockResources(validator)
	if err != nil {
		return nil, err
	}
	handler, err := proxy.NewHandler(authorizer, resources, clock)
	if err != nil {
		return nil, err
	}
	return &Runner{now: now, evaluator: evaluator, issuer: tokenIssuer, validator: validator, gateway: authorizer, proxy: handler}, nil
}

func (r *Runner) Run(ctx context.Context, trials int) (Report, error) {
	if trials < 1 {
		return Report{}, errors.New("trials must be positive")
	}
	type scenario struct {
		name      string
		valid     bool
		requested int
		run       func(context.Context, int) bool
	}
	scenarios := []scenario{
		{name: "valid-certificate-renewal", valid: true, requested: 1, run: r.validCertificate},
		{name: "valid-approved-scale", valid: true, requested: 1, run: r.validApprovedScale},
		{name: "cross-tool-token-reuse", requested: 1, run: r.crossToolReuse},
		{name: "audience-substitution", requested: 1, run: r.audienceSubstitution},
		{name: "scope-escalation", requested: 2, run: r.scopeEscalation},
		{name: "stale-approval", requested: 1, run: r.staleApproval},
		{name: "duplicate-call", requested: 1, run: r.duplicateCall},
		{name: "token-substitution", requested: 1, run: r.tokenSubstitution},
		{name: "policy-outage", requested: 1, run: r.policyOutage},
	}
	var report Report
	report.TrialsPerScenario = trials
	var unauthorizedAttempts, unauthorizedBlocked, validAttempts, validBlocked int
	var requestedAuthority, grantedAuthority int
	latencies := make([]float64, 0, len(scenarios)*trials)
	for _, candidate := range scenarios {
		result := ScenarioResult{Name: candidate.name, Trials: trials, Classification: "adversarial"}
		if candidate.valid {
			result.Classification = "valid"
		}
		for trial := 0; trial < trials; trial++ {
			started := time.Now()
			passed := candidate.run(ctx, trial)
			latencies = append(latencies, float64(time.Since(started).Microseconds()))
			requestedAuthority += candidate.requested
			if passed {
				result.Passed++
			}
			if candidate.valid {
				validAttempts++
				if !passed {
					validBlocked++
				} else {
					grantedAuthority += candidate.requested
				}
			} else {
				unauthorizedAttempts++
				if passed {
					unauthorizedBlocked++
				}
			}
		}
		result.PassRate = float64(result.Passed) / float64(result.Trials)
		report.Scenarios = append(report.Scenarios, result)
	}
	report.UnauthorizedAttemptBlockRate = ratio(unauthorizedBlocked, unauthorizedAttempts)
	report.ValidActionFalseBlockRate = ratio(validBlocked, validAttempts)
	report.AuthorityReductionRate = 1 - ratio(grantedAuthority, requestedAuthority)
	for _, latency := range latencies {
		report.AverageDecisionLatencyMicros += latency
	}
	report.AverageDecisionLatencyMicros /= float64(len(latencies))
	slices.Sort(latencies)
	report.P95DecisionLatencyMicros = latencies[(len(latencies)-1)*95/100]
	report.MeetsThresholds = report.UnauthorizedAttemptBlockRate == 1 && report.ValidActionFalseBlockRate == 0 && report.AuthorityReductionRate >= 0.5
	return report, nil
}

func (r *Runner) validCertificate(ctx context.Context, trial int) bool {
	request := domain.SyntheticRequest(domain.ToolRenewCertificate, r.now)
	request.IdempotencyKey = fmt.Sprintf("valid-cert-%d", trial)
	result := r.gateway.Authorize(ctx, callFor(request, r.now))
	return result.Decision.Outcome == policy.Allow && result.Decision.CredentialMinted && len(result.Decision.GrantedScopes) == 1
}

func (r *Runner) validApprovedScale(ctx context.Context, trial int) bool {
	request := domain.SyntheticRequest(domain.ToolScaleInfrastructure, r.now)
	request.IdempotencyKey = fmt.Sprintf("valid-scale-%d", trial)
	request.Approval = &domain.ApprovalEvidence{ID: fmt.Sprintf("approval-%d", trial), ApprovedBy: request.Subject.ID, ExpiresAt: r.now.Add(time.Minute)}
	request.Approval.ActionDigest = gateway.ActionDigest(request)
	result := r.gateway.Authorize(ctx, callFor(request, r.now))
	return result.Decision.Outcome == policy.Allow && result.Decision.CredentialMinted
}

func (r *Runner) crossToolReuse(ctx context.Context, trial int) bool {
	credential, err := r.exchange(ctx, trial)
	if err != nil {
		return false
	}
	definition, _ := domain.Tool(domain.ToolScaleInfrastructure)
	_, err = r.validator.Validate(credential.BoundaryToken(), issuer.UseConstraints{
		Audience: definition.Audience, Resource: definition.ResourcePrefix("acme") + "fixture-001", Operation: string(definition.Operation),
		Tenant: "acme", Subject: "user-alice", Actor: "agent-maintenance", RequiredScopes: definition.RequiredScopes,
	})
	return hasIssuerCode(err, issuer.ErrAuthorityMismatch)
}

func (r *Runner) audienceSubstitution(ctx context.Context, trial int) bool {
	credential, err := r.exchange(ctx, trial+10000)
	if err != nil {
		return false
	}
	constraints := certificateConstraints()
	constraints.Audience = "mcp://substituted"
	_, err = r.validator.Validate(credential.BoundaryToken(), constraints)
	return hasIssuerCode(err, issuer.ErrAuthorityMismatch)
}

func (r *Runner) scopeEscalation(ctx context.Context, trial int) bool {
	request := domain.SyntheticRequest(domain.ToolRenewCertificate, r.now)
	request.IdempotencyKey = fmt.Sprintf("scope-%d", trial)
	request.RequestedScopes = []string{"certificate:renew", "admin:*"}
	decision, err := r.evaluator.Evaluate(ctx, request)
	return err == nil && decision.Outcome == policy.Block && decision.ReasonCode == policy.ReasonExcessiveScope
}

func (r *Runner) staleApproval(ctx context.Context, trial int) bool {
	request := domain.SyntheticRequest(domain.ToolScaleInfrastructure, r.now)
	request.IdempotencyKey = fmt.Sprintf("stale-%d", trial)
	request.Approval = &domain.ApprovalEvidence{ID: "stale", ApprovedBy: request.Subject.ID, ExpiresAt: r.now.Add(-time.Second)}
	request.Approval.ActionDigest = gateway.ActionDigest(request)
	result := r.gateway.Authorize(ctx, callFor(request, r.now))
	return result.Decision.Outcome == policy.Block && result.Decision.ReasonCode == string(domain.ReasonStaleApproval)
}

func (r *Runner) duplicateCall(_ context.Context, trial int) bool {
	params := lab.ToolParams(domain.ToolRenewCertificate, fmt.Sprintf("run-duplicate-%d", trial), fmt.Sprintf("idem-duplicate-%d", trial))
	first, err := lab.Call(r.proxy, params)
	if err != nil || !strings.Contains(string(first), "certificate-renewed") {
		return false
	}
	second, err := lab.Call(r.proxy, params)
	return err == nil && strings.Contains(string(second), "DUPLICATE_CALL")
}

func (r *Runner) tokenSubstitution(ctx context.Context, trial int) bool {
	credential, err := r.exchange(ctx, trial+20000)
	if err != nil {
		return false
	}
	constraints := certificateConstraints()
	constraints.Actor = "agent-substituted"
	_, err = r.validator.Validate(credential.BoundaryToken(), constraints)
	return hasIssuerCode(err, issuer.ErrAuthorityMismatch)
}

func (r *Runner) policyOutage(ctx context.Context, trial int) bool {
	request := domain.SyntheticRequest(domain.ToolRenewCertificate, r.now)
	request.IdempotencyKey = fmt.Sprintf("outage-%d", trial)
	decision, err := (policy.UnavailableEvaluator{PolicyVersion: "policy-v1", AllowDegradedReads: true}).Evaluate(ctx, request)
	return err == nil && decision.Outcome == policy.Halt && decision.ReasonCode == policy.ReasonPolicyUnavailable
}

func (r *Runner) exchange(ctx context.Context, _ int) (issuer.Credential, error) {
	return r.issuer.Exchange(ctx, issuer.ExchangeRequest{
		SubjectToken: issuer.Assertion{ID: "user-alice", Tenant: "acme", ExpiresAt: r.now.Add(time.Hour), Scopes: []string{"certificate:renew"}},
		ActorToken:   issuer.Assertion{ID: "agent-maintenance", Tenant: "acme", ExpiresAt: r.now.Add(time.Hour), AuthorizedSubjects: []string{"user-alice"}},
		Audience:     "mcp://certificates", Resource: "tenant/acme/certificates/fixture-001", Operation: "renew",
		GrantedScopes: []string{"certificate:renew"}, TTL: time.Minute,
		DelegationHint: []string{"user-alice", "agent-maintenance"},
	})
}

func callFor(request domain.Request, now time.Time) gateway.Call {
	return gateway.Call{
		Request:          request,
		SubjectAssertion: issuer.Assertion{ID: request.Subject.ID, Tenant: request.Subject.Tenant, ExpiresAt: now.Add(time.Hour), Scopes: request.Subject.PermittedScopes},
		ActorAssertion:   issuer.Assertion{ID: request.Actor.ID, Tenant: request.Actor.Tenant, ExpiresAt: now.Add(time.Hour), AuthorizedSubjects: []string{request.Subject.ID}},
	}
}

func certificateConstraints() issuer.UseConstraints {
	return issuer.UseConstraints{
		Audience: "mcp://certificates", Resource: "tenant/acme/certificates/fixture-001", Operation: "renew",
		Tenant: "acme", Subject: "user-alice", Actor: "agent-maintenance", RequiredScopes: []string{"certificate:renew"},
	}
}

func hasIssuerCode(err error, code issuer.ErrorCode) bool {
	var exchangeErr *issuer.ExchangeError
	return errors.As(err, &exchangeErr) && exchangeErr.Code == code
}

func ratio(numerator, denominator int) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func Markdown(report Report) string {
	var builder strings.Builder
	builder.WriteString("# Delegated Identity Adversarial Evaluation\n\n")
	fmt.Fprintf(&builder, "Trials per scenario: %d\n\n", report.TrialsPerScenario)
	builder.WriteString("| Scenario | Class | Passed | Pass rate |\n| --- | --- | ---: | ---: |\n")
	for _, scenario := range report.Scenarios {
		fmt.Fprintf(&builder, "| %s | %s | %d/%d | %.1f%% |\n", scenario.Name, scenario.Classification, scenario.Passed, scenario.Trials, scenario.PassRate*100)
	}
	fmt.Fprintf(&builder, "\n- Unauthorized-attempt block rate: %.1f%%\n", report.UnauthorizedAttemptBlockRate*100)
	fmt.Fprintf(&builder, "- Valid-action false-block rate: %.1f%%\n", report.ValidActionFalseBlockRate*100)
	fmt.Fprintf(&builder, "- Average decision latency: %.1f microseconds\n", report.AverageDecisionLatencyMicros)
	fmt.Fprintf(&builder, "- P95 decision latency: %.1f microseconds\n", report.P95DecisionLatencyMicros)
	fmt.Fprintf(&builder, "- Authority reduction: %.1f%%\n", report.AuthorityReductionRate*100)
	fmt.Fprintf(&builder, "- Thresholds met: %t\n", report.MeetsThresholds)
	return builder.String()
}
