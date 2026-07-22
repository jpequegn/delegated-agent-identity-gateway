package enforcement

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evidence"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/grant"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/principal"
	"github.com/open-policy-agent/opa/v1/rego"
)

const (
	ReasonCatalogInvalid       = "CATALOG_INVALID"
	ReasonCatalogMismatch      = "CATALOG_CAPABILITY_MISMATCH"
	ReasonIdentityInvalid      = "AGENT_IDENTITY_INVALID"
	ReasonGrantInvalid         = "ACTIVE_GRANT_REQUIRED"
	ReasonUserCapabilityDeny   = "USER_CAPABILITY_DENIED"
	ReasonAgentEnvironmentDeny = "AGENT_ENVIRONMENT_DENIED"
	ReasonCapabilityHardDeny   = "CAPABILITY_HARD_DENY"
	ReasonCapabilityApproval   = "CAPABILITY_APPROVAL_REQUIRED"
	ReasonApprovalInvalid      = "CAPABILITY_APPROVAL_INVALID"
	ReasonCapabilityAllow      = "CAPABILITY_POLICY_ALLOW"
	ReasonGrantConsumeFailed   = "GRANT_CONSUME_FAILED"
	ReasonIssuerFailed         = "CAPABILITY_ISSUER_FAILURE"
)

type PrincipalVerifier interface {
	VerifyAndConsume(context.Context, principal.ActionProposal, string) (principal.Agent, error)
}

type GrantStore interface {
	Validate(context.Context, grant.Match) (grant.Grant, error)
	Consume(context.Context, grant.Match) (grant.Grant, error)
}

type Call struct {
	Proposal         principal.ActionProposal
	ExpectedRunID    string
	GrantID          string
	UserCapabilities []string
	Environment      string
	CostCents        int64
	Approval         *domain.ApprovalEvidence
	SubjectAssertion issuer.Assertion
	ActorAssertion   issuer.Assertion
}

type Decision struct {
	Outcome          policy.Outcome `json:"outcome"`
	ReasonCode       string         `json:"reason_code"`
	RunID            string         `json:"run_id"`
	SubjectID        string         `json:"subject_id"`
	AgentID          string         `json:"agent_id"`
	HostID           string         `json:"host_id"`
	GrantID          string         `json:"grant_id"`
	CapabilityID     string         `json:"capability_id"`
	CatalogVersion   string         `json:"catalog_version"`
	PolicyVersion    string         `json:"policy_version"`
	Audience         string         `json:"audience,omitempty"`
	Resource         string         `json:"resource,omitempty"`
	GrantedScopes    []string       `json:"granted_scopes,omitempty"`
	CredentialMinted bool           `json:"credential_minted"`
	CredentialID     string         `json:"credential_id,omitempty"`
	ExpiresAt        *time.Time     `json:"expires_at,omitempty"`
}

type Result struct {
	Decision   Decision
	credential *issuer.Credential
}

func (r Result) BoundaryToken() string {
	if r.credential == nil {
		return ""
	}
	return r.credential.BoundaryToken()
}

type Gateway struct {
	catalog       capability.Catalog
	principals    PrincipalVerifier
	grants        GrantStore
	issuer        issuer.Issuer
	clock         issuer.Clock
	policyQuery   rego.PreparedEvalQuery
	policyVersion string
	hardDenied    []string
}

func New(
	ctx context.Context,
	catalog capability.Catalog,
	catalogKey ed25519.PublicKey,
	principals PrincipalVerifier,
	grants GrantStore,
	tokenIssuer issuer.Issuer,
	clock issuer.Clock,
	policyVersion string,
	hardDenied []string,
) (*Gateway, error) {
	if err := capability.Verify(catalog, catalogKey); err != nil {
		return nil, fmt.Errorf("%s: %w", ReasonCatalogInvalid, err)
	}
	if principals == nil || grants == nil || tokenIssuer == nil || clock == nil || policyVersion == "" {
		return nil, errors.New("capability gateway dependencies are required")
	}
	query, err := rego.New(
		rego.Query("data.capability_gateway.decision"),
		rego.Module("capability_gateway.rego", capabilityPolicyModule),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, err
	}
	return &Gateway{
		catalog: catalog, principals: principals, grants: grants, issuer: tokenIssuer,
		clock: clock, policyQuery: query, policyVersion: policyVersion,
		hardDenied: append([]string(nil), hardDenied...),
	}, nil
}

func (g *Gateway) Authorize(ctx context.Context, call Call) Result {
	decision := Decision{
		Outcome: policy.Block, RunID: call.Proposal.RunID, SubjectID: call.Proposal.OwnerID,
		AgentID: call.Proposal.AgentID, HostID: call.Proposal.HostID, GrantID: call.GrantID,
		CapabilityID: call.Proposal.CapabilityID, CatalogVersion: call.Proposal.CatalogVersion,
		PolicyVersion: g.policyVersion, Resource: call.Proposal.Resource,
	}
	if call.Proposal.CatalogVersion != g.catalog.Version {
		decision.ReasonCode = ReasonCatalogMismatch
		return Result{Decision: decision}
	}
	item, ok := g.catalog.Capability(call.Proposal.CapabilityID)
	if !ok {
		decision.ReasonCode = ReasonCatalogMismatch
		return Result{Decision: decision}
	}
	decision.Audience = item.Audience
	agent, err := g.principals.VerifyAndConsume(ctx, call.Proposal, call.ExpectedRunID)
	if err != nil {
		decision.ReasonCode = reasonFromPrincipal(err)
		return Result{Decision: decision}
	}
	decision.SubjectID = agent.OwnerID
	decision.AgentID = agent.ID
	decision.HostID = agent.HostID
	grantMatch := grant.Match{
		GrantID: call.GrantID, SubjectID: agent.OwnerID, AgentID: agent.ID,
		CapabilityID: item.ID, Resource: call.Proposal.Resource, Environment: call.Environment,
		CatalogVersion: g.catalog.Version, CostCents: call.CostCents,
	}
	if _, err := g.grants.Validate(ctx, grantMatch); err != nil {
		decision.ReasonCode = reasonFromGrant(err)
		return Result{Decision: decision}
	}
	approvalValid := call.Approval != nil && call.Approval.ApprovedBy == agent.OwnerID &&
		call.Approval.ExpiresAt.After(g.clock()) && call.Approval.ActionDigest == ActionDigest(call)
	if call.Approval != nil && !approvalValid {
		decision.ReasonCode = ReasonApprovalInvalid
		return Result{Decision: decision}
	}
	policyDecision, err := g.evaluatePolicy(ctx, item, agent, call, approvalValid)
	if err != nil {
		decision.Outcome = policy.Halt
		decision.ReasonCode = ReasonCatalogInvalid
		return Result{Decision: decision}
	}
	decision.Outcome = policyDecision.Outcome
	decision.ReasonCode = policyDecision.ReasonCode
	if decision.Outcome != policy.Allow {
		return Result{Decision: decision}
	}
	if call.SubjectAssertion.ID != agent.OwnerID || call.SubjectAssertion.Tenant == "" || call.ActorAssertion.ID != agent.ID ||
		call.ActorAssertion.Tenant != call.SubjectAssertion.Tenant || !slices.Contains(call.ActorAssertion.AuthorizedSubjects, agent.OwnerID) ||
		!allScopesAllowed(item.Scopes, call.SubjectAssertion.Scopes) {
		decision.Outcome = policy.Block
		decision.ReasonCode = ReasonIdentityInvalid
		return Result{Decision: decision}
	}
	if _, err := g.grants.Consume(ctx, grantMatch); err != nil {
		decision.Outcome = policy.Halt
		decision.ReasonCode = ReasonGrantConsumeFailed
		return Result{Decision: decision}
	}
	credential, err := g.issuer.Exchange(ctx, issuer.ExchangeRequest{
		SubjectToken: call.SubjectAssertion, ActorToken: call.ActorAssertion,
		Audience: item.Audience, Resource: call.Proposal.Resource, Operation: item.ID,
		GrantedScopes: item.Scopes, TTL: time.Minute, DelegationHint: []string{agent.OwnerID, agent.ID},
	})
	if err != nil {
		decision.Outcome = policy.Halt
		decision.ReasonCode = ReasonIssuerFailed
		return Result{Decision: decision}
	}
	decision.Audience = item.Audience
	decision.Resource = call.Proposal.Resource
	decision.GrantedScopes = append([]string(nil), item.Scopes...)
	decision.CredentialMinted = true
	decision.CredentialID = credential.ID
	decision.ExpiresAt = &credential.ExpiresAt
	return Result{Decision: decision, credential: &credential}
}

func (g *Gateway) evaluatePolicy(ctx context.Context, item capability.Capability, agent principal.Agent, call Call, approvalValid bool) (policy.Decision, error) {
	results, err := g.policyQuery.Eval(ctx, rego.EvalInput(map[string]any{
		"capability_id": item.ID, "effect": item.Effect, "environment": call.Environment,
		"user_capabilities": call.UserCapabilities, "agent_environments": agent.PermittedEnvironments,
		"hard_denied": g.hardDenied, "approval_valid": approvalValid,
	}))
	if err != nil || len(results) != 1 || len(results[0].Expressions) != 1 {
		return policy.Decision{}, errors.New("capability policy evaluation failed")
	}
	payload, _ := json.Marshal(results[0].Expressions[0].Value)
	var decision policy.Decision
	if err := json.Unmarshal(payload, &decision); err != nil {
		return policy.Decision{}, err
	}
	decision.PolicyVersion = g.policyVersion
	if decision.Outcome == policy.Allow {
		decision.GrantedScopes = append([]string(nil), item.Scopes...)
	}
	return decision, nil
}

func ActionDigest(call Call) string {
	parts := []string{
		call.Proposal.OwnerID, call.Proposal.AgentID, call.Proposal.CapabilityID,
		call.Proposal.Resource, call.Proposal.CatalogVersion, call.GrantID, call.Environment,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

func Receipt(decision Decision, occurredAt time.Time) evidence.Receipt {
	return evidence.Receipt{
		OccurredAt: occurredAt, Kind: evidence.KindPolicy, RunID: decision.RunID,
		TraceID: "trace-" + decision.RunID, SubjectID: decision.SubjectID, ActorID: decision.AgentID,
		HostID: decision.HostID, GrantID: decision.GrantID, CapabilityID: decision.CapabilityID,
		CatalogVersion: decision.CatalogVersion, Tool: decision.CapabilityID,
		Outcome: string(decision.Outcome), ReasonCode: decision.ReasonCode, PolicyVersion: decision.PolicyVersion,
		CredentialID: decision.CredentialID, CredentialMinted: decision.CredentialMinted,
		Audience: decision.Audience, ResourceDigest: evidence.Digest(decision.Resource),
		ScopeDigest: evidence.Digest(strings.Join(decision.GrantedScopes, "|")),
	}
}

func reasonFromPrincipal(err error) string {
	var typed *principal.PrincipalError
	if errors.As(err, &typed) {
		return string(typed.Code)
	}
	return ReasonIdentityInvalid
}

func reasonFromGrant(err error) string {
	var typed *grant.GrantError
	if errors.As(err, &typed) {
		return string(typed.Code)
	}
	return ReasonGrantInvalid
}

func allScopesAllowed(required, allowed []string) bool {
	for _, scope := range required {
		if !slices.Contains(allowed, scope) {
			return false
		}
	}
	return true
}
