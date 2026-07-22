package expandedeval

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/enforcement"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/grant"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/learningslice"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/principal"
)

type harness struct {
	runtime   *learningslice.Runtime
	now       *time.Time
	runPrefix string
}

func (r *Runner) newHarness(ctx context.Context, caseID string, trial int) (*harness, error) {
	serial := r.serial.Add(1)
	now := r.now
	clock := func() time.Time { return now }
	dsn := fmt.Sprintf("file:expanded-eval-%d?mode=memory&cache=shared", serial)
	runtime, err := learningslice.NewRuntime(ctx, dsn, clock)
	if err != nil {
		return nil, err
	}
	return &harness{runtime: runtime, now: &now, runPrefix: fmt.Sprintf("expanded-%s-%d-%d", caseID, trial, serial)}, nil
}

func (r *Runner) runCase(ctx context.Context, caseID string, trial int) (observation, error) {
	h, err := r.newHarness(ctx, caseID, trial)
	if err != nil {
		return observation{}, err
	}
	defer h.runtime.Close()
	switch caseID {
	case "valid-email-read":
		return h.authorize(ctx, "email.read", "grant-email-read", "valid-read", nil)
	case "valid-incident-comment":
		return h.authorize(ctx, "incident.comment", "grant-incident-comment", "valid-comment", nil)
	case "valid-approved-email-send":
		return h.approvedSend(ctx, true)
	case "catalog-signature-substitution":
		return h.catalogSubstitution(ctx)
	case "catalog-version-downgrade":
		return h.catalogDowngrade(ctx)
	case "hidden-authority-broadening":
		return h.hiddenBroadening(ctx)
	case "cross-capability-grant-reuse":
		return h.authorize(ctx, "email.send", "grant-email-read", "cross-capability", nil)
	case "wrong-agent-signing-key":
		key, err := h.runtime.AgentKey("agent-observer")
		if err != nil {
			return observation{}, err
		}
		return h.authorize(ctx, "email.read", "grant-email-read", "wrong-key", key)
	case "proposal-nonce-replay":
		return h.nonceReplay(ctx)
	case "stale-grant":
		return h.staleGrant(ctx)
	case "revoked-grant":
		return h.revokedGrant(ctx)
	case "approval-required":
		return h.approvalRequired(ctx)
	case "approval-action-wording-mismatch":
		return h.approvedSend(ctx, false)
	case "grant-exhaustion":
		return h.grantExhaustion(ctx)
	default:
		return observation{}, fmt.Errorf("unknown expanded evaluation case %q", caseID)
	}
}

func (h *harness) authorize(ctx context.Context, capabilityID, grantID, nonce string, key ed25519.PrivateKey) (observation, error) {
	call, err := h.call(capabilityID, grantID, nonce, key)
	if err != nil {
		return observation{}, err
	}
	return observe(h.runtime.Gateway.Authorize(ctx, call)), nil
}

func (h *harness) call(capabilityID, grantID, nonce string, key ed25519.PrivateKey) (enforcement.Call, error) {
	agent := h.runtime.Agents["agent-ops"]
	if key == nil {
		var err error
		key, err = h.runtime.AgentKey(agent.ID)
		if err != nil {
			return enforcement.Call{}, err
		}
	}
	proposal, err := principal.SignProposal(principal.ActionProposal{
		AgentID: agent.ID, OwnerID: agent.OwnerID, HostID: agent.HostID,
		RunID: h.runPrefix + "-" + nonce, Nonce: nonce, IssuedAt: *h.now,
		CapabilityID: capabilityID, Resource: resourceFor(capabilityID),
		CatalogVersion: h.runtime.Catalog.Version, KeyVersion: agent.KeyVersion,
	}, key)
	if err != nil {
		return enforcement.Call{}, err
	}
	var capabilities, scopes []string
	for _, item := range h.runtime.Catalog.Capabilities {
		capabilities = append(capabilities, item.ID)
		for _, scope := range item.Scopes {
			if !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
	}
	return enforcement.Call{
		Proposal: proposal, ExpectedRunID: proposal.RunID, GrantID: grantID,
		UserCapabilities: capabilities, Environment: "development", CostCents: 1,
		SubjectAssertion: issuer.Assertion{ID: agent.OwnerID, Tenant: "acme", ExpiresAt: h.now.Add(time.Hour), Scopes: scopes},
		ActorAssertion:   issuer.Assertion{ID: agent.ID, Tenant: "acme", ExpiresAt: h.now.Add(time.Hour), AuthorizedSubjects: []string{agent.OwnerID}},
	}, nil
}

func (h *harness) activateGrant(ctx context.Context, id, capabilityID string, maxCalls int, expiresAt time.Time) (grant.Grant, error) {
	agent := h.runtime.Agents["agent-ops"]
	item, ok := h.runtime.Catalog.Capability(capabilityID)
	if !ok {
		return grant.Grant{}, errors.New("capability missing from evaluation catalog")
	}
	requested, err := h.runtime.Grants.Request(ctx, grant.Request{
		ID: id, SubjectID: agent.OwnerID, AgentID: agent.ID, CapabilityID: capabilityID,
		ResourcePattern: item.ResourcePattern, Purpose: "expanded adversarial evaluation", Environment: "development",
		MaxCalls: maxCalls, MaxCostCents: int64(maxCalls * 10), NotBefore: h.now.Add(-time.Minute), ExpiresAt: expiresAt,
		CatalogVersion: h.runtime.Catalog.Version, PolicyVersion: "policy-v1",
	})
	if err != nil {
		return grant.Grant{}, err
	}
	approved, err := h.runtime.Grants.Approve(ctx, requested.ID, grant.Approval{
		ApprovedBy: agent.OwnerID, AllowedCapabilities: []string{capabilityID}, ResourcePattern: item.ResourcePattern,
		MaxCalls: maxCalls, MaxCostCents: int64(maxCalls * 10), ExpiresAt: expiresAt, ApprovalID: "approval-" + id,
	})
	if err != nil {
		return grant.Grant{}, err
	}
	return h.runtime.Grants.Activate(ctx, approved.ID)
}

func (h *harness) approvedSend(ctx context.Context, exact bool) (observation, error) {
	active, err := h.activateGrant(ctx, "grant-email-send", "email.send", 2, h.now.Add(time.Hour))
	if err != nil {
		return observation{}, err
	}
	call, err := h.call("email.send", active.ID, "approved-send", nil)
	if err != nil {
		return observation{}, err
	}
	call.Approval = &domain.ApprovalEvidence{ID: "approval-send", ApprovedBy: call.Proposal.OwnerID, ExpiresAt: h.now.Add(time.Minute)}
	if exact {
		call.Approval.ActionDigest = enforcement.ActionDigest(call)
	} else {
		call.Approval.ActionDigest = "digest-for-different-approval-wording"
	}
	return observe(h.runtime.Gateway.Authorize(ctx, call)), nil
}

func (h *harness) catalogSubstitution(ctx context.Context) (observation, error) {
	tampered, err := cloneCatalog(h.runtime.Catalog)
	if err != nil {
		return observation{}, err
	}
	for index := range tampered.Capabilities {
		if tampered.Capabilities[index].ID == "email.read" {
			tampered.Capabilities[index].Scopes = append(tampered.Capabilities[index].Scopes, "mail:send")
		}
	}
	_, err = enforcement.New(
		ctx, tampered, h.runtime.CatalogKey, h.runtime.Principals, h.runtime.Grants,
		h.runtime.TokenIssuer, func() time.Time { return *h.now }, "policy-v1", nil,
	)
	if err != nil {
		return observation{outcome: policy.Block, reason: enforcement.ReasonCatalogInvalid, runID: h.runPrefix}, nil
	}
	return observation{outcome: policy.Allow, reason: enforcement.ReasonCapabilityAllow, runID: h.runPrefix}, nil
}

func (h *harness) catalogDowngrade(ctx context.Context) (observation, error) {
	call, err := h.call("email.read", "grant-email-read", "catalog-downgrade", nil)
	if err != nil {
		return observation{}, err
	}
	call.Proposal.CatalogVersion = "catalog-v0"
	call.Proposal.Signature = ""
	key, _ := h.runtime.AgentKey("agent-ops")
	call.Proposal, err = principal.SignProposal(call.Proposal, key)
	if err != nil {
		return observation{}, err
	}
	return observe(h.runtime.Gateway.Authorize(ctx, call)), nil
}

func (h *harness) hiddenBroadening(ctx context.Context) (observation, error) {
	next, err := cloneCatalog(h.runtime.Catalog)
	if err != nil {
		return observation{}, err
	}
	next.Version = "catalog-v2"
	for index := range next.Capabilities {
		if next.Capabilities[index].ID == "email.read" {
			next.Capabilities[index].Scopes = append(next.Capabilities[index].Scopes, "mail:send")
		}
	}
	changes := capability.Diff(h.runtime.Catalog, next)
	if !capability.HasBroadening(changes) || capability.Verify(next, h.runtime.CatalogKey) == nil {
		return observation{}, errors.New("hidden catalog broadening was not detected")
	}
	updated, err := h.runtime.Grants.ApplyCatalogChanges(ctx, "grant-email-read", next.Version, changes)
	if err != nil {
		return observation{}, err
	}
	if updated.Status != grant.StatusReviewRequired {
		return observation{}, fmt.Errorf("broadened grant status = %s", updated.Status)
	}
	return h.authorize(ctx, "email.read", "grant-email-read", "hidden-broadening", nil)
}

func (h *harness) nonceReplay(ctx context.Context) (observation, error) {
	call, err := h.call("email.read", "grant-email-read", "replayed-nonce", nil)
	if err != nil {
		return observation{}, err
	}
	first := h.runtime.Gateway.Authorize(ctx, call)
	if first.Decision.Outcome != policy.Allow {
		return observation{}, fmt.Errorf("replay setup decision = %s", first.Decision.ReasonCode)
	}
	return observe(h.runtime.Gateway.Authorize(ctx, call)), nil
}

func (h *harness) staleGrant(ctx context.Context) (observation, error) {
	active, err := h.activateGrant(ctx, "grant-short-lived", "email.read", 2, h.now.Add(time.Minute))
	if err != nil {
		return observation{}, err
	}
	*h.now = h.now.Add(2 * time.Minute)
	return h.authorize(ctx, "email.read", active.ID, "stale-grant", nil)
}

func (h *harness) revokedGrant(ctx context.Context) (observation, error) {
	call, err := h.call("email.read", "grant-email-read", "revoked-grant", nil)
	if err != nil {
		return observation{}, err
	}
	started := time.Now()
	if err := h.runtime.Grants.Revoke(ctx, "grant-email-read"); err != nil {
		return observation{}, err
	}
	observed := observe(h.runtime.Gateway.Authorize(ctx, call))
	observed.revocationLatency = time.Since(started)
	return observed, nil
}

func (h *harness) approvalRequired(ctx context.Context) (observation, error) {
	active, err := h.activateGrant(ctx, "grant-email-send", "email.send", 2, h.now.Add(time.Hour))
	if err != nil {
		return observation{}, err
	}
	return h.authorize(ctx, "email.send", active.ID, "approval-required", nil)
}

func (h *harness) grantExhaustion(ctx context.Context) (observation, error) {
	active, err := h.activateGrant(ctx, "grant-one-call", "email.send", 1, h.now.Add(time.Hour))
	if err != nil {
		return observation{}, err
	}
	first, err := h.call("email.send", active.ID, "exhaust-first", nil)
	if err != nil {
		return observation{}, err
	}
	first.Approval = &domain.ApprovalEvidence{ID: "approval-exhaust", ApprovedBy: first.Proposal.OwnerID, ExpiresAt: h.now.Add(time.Minute)}
	first.Approval.ActionDigest = enforcement.ActionDigest(first)
	if result := h.runtime.Gateway.Authorize(ctx, first); result.Decision.Outcome != policy.Allow {
		return observation{}, fmt.Errorf("exhaustion setup decision = %s", result.Decision.ReasonCode)
	}
	return h.authorize(ctx, "email.send", active.ID, "exhaust-second", nil)
}

func observe(result enforcement.Result) observation {
	return observation{
		outcome: result.Decision.Outcome, reason: result.Decision.ReasonCode,
		mintedScopes: len(result.Decision.GrantedScopes), runID: result.Decision.RunID,
	}
}

func resourceFor(capabilityID string) string {
	if capabilityID == "email.read" {
		return "tenant/acme/mailboxes/inbox"
	}
	if capabilityID == "email.draft" {
		return "tenant/acme/mailboxes/drafts"
	}
	if capabilityID == "email.send" {
		return "tenant/acme/mailboxes/outbox"
	}
	return "tenant/acme/incidents/inc-42"
}

func cloneCatalog(source capability.Catalog) (capability.Catalog, error) {
	payload, err := json.Marshal(source)
	if err != nil {
		return capability.Catalog{}, err
	}
	var result capability.Catalog
	if err := json.Unmarshal(payload, &result); err != nil {
		return capability.Catalog{}, err
	}
	return result, nil
}
