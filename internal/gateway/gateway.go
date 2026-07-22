package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
)

const (
	ReasonApprovalEvidenceInvalid = "APPROVAL_EVIDENCE_INVALID"
	ReasonPolicyEvaluationError   = "POLICY_EVALUATION_ERROR"
	ReasonIssuerFailure           = "ISSUER_FAILURE"
)

type Call struct {
	Request          domain.Request
	SubjectAssertion issuer.Assertion
	ActorAssertion   issuer.Assertion
}

type Decision struct {
	Outcome          policy.Outcome `json:"outcome"`
	ReasonCode       string         `json:"reason_code"`
	PolicyVersion    string         `json:"policy_version"`
	RunID            string         `json:"run_id"`
	TraceID          string         `json:"trace_id"`
	SubjectID        string         `json:"subject_id"`
	ActorID          string         `json:"actor_id"`
	Audience         string         `json:"audience,omitempty"`
	Resource         string         `json:"resource,omitempty"`
	GrantedScopes    []string       `json:"granted_scopes,omitempty"`
	ExpiresAt        *time.Time     `json:"expires_at,omitempty"`
	DelegationDigest string         `json:"delegation_digest,omitempty"`
	CredentialMinted bool           `json:"credential_minted"`
	Degraded         bool           `json:"degraded,omitempty"`
}

type Result struct {
	Decision   Decision `json:"decision"`
	credential *issuer.Credential
}

func (r Result) BoundaryToken() string {
	if r.credential == nil {
		return ""
	}
	return r.credential.BoundaryToken()
}

func (r Result) CredentialID() string {
	if r.credential == nil {
		return ""
	}
	return r.credential.ID
}

type Gateway struct {
	policy policy.Evaluator
	issuer issuer.Issuer
	clock  issuer.Clock
	ttl    time.Duration
}

func New(evaluator policy.Evaluator, tokenIssuer issuer.Issuer, clock issuer.Clock) (*Gateway, error) {
	if evaluator == nil || tokenIssuer == nil || clock == nil {
		return nil, errors.New("gateway requires policy evaluator, issuer, and clock")
	}
	return &Gateway{policy: evaluator, issuer: tokenIssuer, clock: clock, ttl: time.Minute}, nil
}

func (g *Gateway) Authorize(ctx context.Context, call Call) Result {
	request := normalize(call.Request)
	decision := baseDecision(request)
	if err := domain.ValidateRequest(request, g.clock()); err != nil {
		decision.Outcome = policy.Block
		var validationErr *domain.ValidationError
		if errors.As(err, &validationErr) {
			decision.ReasonCode = string(validationErr.Code)
		} else {
			decision.ReasonCode = string(domain.ReasonInvalidRequest)
		}
		return Result{Decision: decision}
	}
	if request.Approval != nil && !validApproval(request) {
		decision.Outcome = policy.Block
		decision.ReasonCode = ReasonApprovalEvidenceInvalid
		return Result{Decision: decision}
	}
	policyDecision, err := g.policy.Evaluate(ctx, request)
	if err != nil {
		decision.Outcome = policy.Halt
		decision.ReasonCode = ReasonPolicyEvaluationError
		return Result{Decision: decision}
	}
	decision.Outcome = policyDecision.Outcome
	decision.ReasonCode = policyDecision.ReasonCode
	decision.PolicyVersion = policyDecision.PolicyVersion
	decision.GrantedScopes = append([]string(nil), policyDecision.GrantedScopes...)
	decision.Degraded = policyDecision.Degraded
	if policyDecision.Outcome != policy.Allow {
		return Result{Decision: decision}
	}
	credential, err := g.issuer.Exchange(ctx, issuer.ExchangeRequest{
		SubjectToken: call.SubjectAssertion, ActorToken: call.ActorAssertion,
		Audience: request.Audience, Resource: request.Resource, Operation: string(request.Operation),
		GrantedScopes: policyDecision.GrantedScopes, TTL: g.ttl,
		DelegationHint: []string{request.Subject.ID, request.Actor.ID},
	})
	if err != nil {
		decision.Outcome = policy.Halt
		decision.ReasonCode = ReasonIssuerFailure
		decision.GrantedScopes = nil
		return Result{Decision: decision}
	}
	decision.Audience = credential.Audience
	decision.Resource = request.Resource
	decision.ExpiresAt = &credential.ExpiresAt
	decision.DelegationDigest = credential.DelegationDigest
	decision.CredentialMinted = true
	return Result{Decision: decision, credential: &credential}
}

func ActionDigest(request domain.Request) string {
	parts := []string{
		request.Subject.ID, request.Actor.ID, string(request.Tool), string(request.Operation),
		request.Resource, request.Audience, strings.Join(request.RequestedScopes, ","),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

func validApproval(request domain.Request) bool {
	return request.Approval.ApprovedBy == request.Subject.ID && request.Approval.ActionDigest == ActionDigest(request)
}

func normalize(request domain.Request) domain.Request {
	request.RunID = strings.TrimSpace(request.RunID)
	request.TraceID = strings.TrimSpace(request.TraceID)
	request.IdempotencyKey = strings.TrimSpace(request.IdempotencyKey)
	request.Subject.ID = strings.TrimSpace(request.Subject.ID)
	request.Subject.Tenant = strings.TrimSpace(request.Subject.Tenant)
	request.Actor.ID = strings.TrimSpace(request.Actor.ID)
	request.Actor.Tenant = strings.TrimSpace(request.Actor.Tenant)
	request.Resource = strings.TrimSpace(request.Resource)
	request.Audience = strings.TrimSpace(request.Audience)
	request.RequestedScopes = uniqueSorted(request.RequestedScopes)
	return request
}

func uniqueSorted(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	slices.Sort(result)
	return result
}

func baseDecision(request domain.Request) Decision {
	return Decision{
		Outcome: policy.Halt, PolicyVersion: request.Versions.Policy,
		RunID: request.RunID, TraceID: request.TraceID,
		SubjectID: request.Subject.ID, ActorID: request.Actor.ID,
	}
}
