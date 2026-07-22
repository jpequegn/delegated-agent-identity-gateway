package enforcement

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evidence"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/grant"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/principal"
)

func TestSignedCapabilityGrantAllowsNarrowMint(t *testing.T) {
	harness := newHarness(t, "email.read", nil)
	call := harness.call(t, "email.read", "nonce-allow")
	result := harness.gateway.Authorize(context.Background(), call)
	if result.Decision.Outcome != policy.Allow || !result.Decision.CredentialMinted || harness.tokenIssuer.Calls() != 1 {
		t.Fatalf("decision = %#v, issuer calls = %d", result.Decision, harness.tokenIssuer.Calls())
	}
	if len(result.Decision.GrantedScopes) != 1 || result.Decision.GrantedScopes[0] != "mail:read" ||
		result.Decision.AgentID != harness.agent.ID || result.Decision.HostID != harness.agent.HostID || result.Decision.GrantID != harness.activeGrant.ID {
		t.Fatalf("decision authority or attribution = %#v", result.Decision)
	}
	stored, err := harness.grants.Get(context.Background(), harness.activeGrant.ID)
	if err != nil || stored.UsedCalls != 1 {
		t.Fatalf("grant = %#v, %v", stored, err)
	}
}

func TestPreMintFailuresNeverInvokeIssuer(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(*testHarness, *Call)
		want    string
	}{
		{name: "missing grant", prepare: func(_ *testHarness, call *Call) { call.GrantID = "missing" }, want: string(grant.ErrGrantNotFound)},
		{name: "revoked agent", prepare: func(h *testHarness, _ *Call) { _ = h.principals.Revoke(context.Background(), h.agent.ID) }, want: string(principal.ErrInactivePrincipal)},
		{name: "stale proposal", prepare: func(h *testHarness, call *Call) {
			call.Proposal.IssuedAt = h.now.Add(-3 * time.Minute)
			call.Proposal.Signature = ""
			call.Proposal, _ = principal.SignProposal(call.Proposal, h.agentKey)
		}, want: string(principal.ErrStaleProposal)},
		{name: "capability mismatch", prepare: func(h *testHarness, call *Call) {
			call.Proposal.CapabilityID = "email.send"
			call.Proposal.Signature = ""
			call.Proposal, _ = principal.SignProposal(call.Proposal, h.agentKey)
			call.UserCapabilities = []string{"email.read", "email.send"}
		}, want: string(grant.ErrGrantMismatch)},
		{name: "exhausted grant", prepare: func(h *testHarness, _ *Call) {
			_, _ = h.grants.Consume(context.Background(), grant.Match{
				GrantID: h.activeGrant.ID, SubjectID: h.agent.OwnerID, AgentID: h.agent.ID,
				CapabilityID: h.activeGrant.CapabilityID, Resource: "tenant/acme/mailboxes/inbox",
				Environment: "development", CatalogVersion: "catalog-v1", CostCents: 10,
			})
		}, want: string(grant.ErrGrantExhausted)},
		{name: "catalog broadening", prepare: func(h *testHarness, _ *Call) {
			_, _ = h.grants.ApplyCatalogChanges(context.Background(), h.activeGrant.ID, "catalog-v2", []capability.Change{{Kind: capability.ChangeBroadening, CapabilityID: "email.read"}})
		}, want: string(grant.ErrGrantInactive)},
		{name: "assertion mismatch", prepare: func(_ *testHarness, call *Call) { call.SubjectAssertion.ID = "user-other" }, want: ReasonIdentityInvalid},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := newHarness(t, "email.read", nil)
			call := harness.call(t, "email.read", "nonce-"+strings.ReplaceAll(test.name, " ", "-"))
			test.prepare(harness, &call)
			result := harness.gateway.Authorize(context.Background(), call)
			if result.Decision.Outcome == policy.Allow || result.Decision.ReasonCode != test.want || harness.tokenIssuer.Calls() != 0 {
				t.Fatalf("decision = %#v, issuer calls = %d, want reason %s", result.Decision, harness.tokenIssuer.Calls(), test.want)
			}
		})
	}
}

func TestApprovalCannotOverrideUserOrHardPolicy(t *testing.T) {
	tests := []struct {
		name       string
		hardDenied []string
		userCaps   []string
		approval   bool
		want       policy.Outcome
		wantReason string
		wantCalls  int64
	}{
		{name: "approval required", userCaps: []string{"email.send"}, want: policy.RequireApproval, wantReason: ReasonCapabilityApproval},
		{name: "user authority denial", userCaps: []string{"email.read"}, approval: true, want: policy.Block, wantReason: ReasonUserCapabilityDeny},
		{name: "hard denial", hardDenied: []string{"email.send"}, userCaps: []string{"email.send"}, approval: true, want: policy.Block, wantReason: ReasonCapabilityHardDeny},
		{name: "approved allow", userCaps: []string{"email.send"}, approval: true, want: policy.Allow, wantReason: ReasonCapabilityAllow, wantCalls: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := newHarness(t, "email.send", test.hardDenied)
			call := harness.call(t, "email.send", "nonce-"+strings.ReplaceAll(test.name, " ", "-"))
			call.UserCapabilities = test.userCaps
			if test.approval {
				call.Approval = &domain.ApprovalEvidence{ID: "approval-1", ApprovedBy: harness.agent.OwnerID, ExpiresAt: harness.now.Add(time.Minute)}
				call.Approval.ActionDigest = ActionDigest(call)
			}
			result := harness.gateway.Authorize(context.Background(), call)
			if result.Decision.Outcome != test.want || result.Decision.ReasonCode != test.wantReason || harness.tokenIssuer.Calls() != test.wantCalls {
				t.Fatalf("decision = %#v, issuer calls = %d", result.Decision, harness.tokenIssuer.Calls())
			}
		})
	}
}

func TestExpandedDecisionReceiptPersistsAttribution(t *testing.T) {
	harness := newHarness(t, "email.read", nil)
	result := harness.gateway.Authorize(context.Background(), harness.call(t, "email.read", "nonce-receipt"))
	store, err := evidence.Open("file:enforcement-receipt?mode=memory&cache=shared", func() time.Time { return harness.now })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Append(context.Background(), Receipt(result.Decision, harness.now)); err != nil {
		t.Fatal(err)
	}
	receipts, _ := store.ListRun(context.Background(), result.Decision.RunID)
	if len(receipts) != 1 || receipts[0].HostID != harness.agent.HostID || receipts[0].GrantID != harness.activeGrant.ID ||
		receipts[0].CapabilityID != "email.read" || receipts[0].CatalogVersion != "catalog-v1" {
		t.Fatalf("receipt = %#v", receipts)
	}
}

func TestGatewayRejectsTamperedCatalogAtConstruction(t *testing.T) {
	harness := newHarness(t, "email.read", nil)
	tampered := harness.catalog
	tampered.Capabilities = append([]capability.Capability(nil), harness.catalog.Capabilities...)
	tampered.Capabilities[0].Scopes = []string{"mail:send"}
	_, err := New(context.Background(), tampered, harness.catalogKey.Public().(ed25519.PublicKey), harness.principals, harness.grants, harness.tokenIssuer, func() time.Time { return harness.now }, "policy-v1", nil)
	if err == nil || !strings.Contains(err.Error(), ReasonCatalogInvalid) {
		t.Fatalf("error = %v", err)
	}
}

type testHarness struct {
	now         time.Time
	aliases     map[string]capability.Capability
	catalog     capability.Catalog
	catalogKey  ed25519.PrivateKey
	agent       principal.Agent
	agentKey    ed25519.PrivateKey
	principals  *principal.Registry
	grants      *grant.Store
	activeGrant grant.Grant
	tokenIssuer *issuer.MockIssuer
	gateway     *Gateway
}

func newHarness(t *testing.T, grantCapability string, hardDenied []string) *testHarness {
	t.Helper()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	capabilities := []capability.Capability{
		{ID: "email.read", Intent: "Read mail", SourceOperation: "listMessages", Audience: "mcp://mail", Effect: capability.EffectRead, ResourcePattern: "tenant/acme/mailboxes/*", DownstreamResource: "tenant/acme/mailboxes/inbox", Scopes: []string{"mail:read"}},
		{ID: "email.send", Intent: "Send mail", SourceOperation: "sendMessage", Audience: "mcp://mail", Effect: capability.EffectExternal, ResourcePattern: "tenant/acme/mailboxes/*", DownstreamResource: "tenant/acme/mailboxes/inbox", Scopes: []string{"mail:send"}},
	}
	catalogKey := deterministicKey(9)
	signer, _ := capability.NewSigner(catalogKey, "catalog-key-1")
	catalog, _ := signer.Sign(capability.Catalog{SchemaVersion: "delegated-gateway.catalog/v1", Version: "catalog-v1", CreatedAt: now, Capabilities: capabilities})
	principalStore, err := principal.Open("file:"+strings.ReplaceAll(t.Name(), "/", "-")+"-principals?mode=memory&cache=shared", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = principalStore.Close() })
	agentKey := deterministicKey(3)
	agent, err := principalStore.Register(context.Background(), principal.Registration{
		ID: "agent-mail", OwnerID: "user-alice", HostID: "host-lab", PublicKey: agentKey.Public().(ed25519.PublicKey),
		PermittedEnvironments: []string{"development"}, DataClasses: []string{"synthetic"}, MaxAutonomyTier: 1, ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	grantStore, err := grant.Open("file:"+strings.ReplaceAll(t.Name(), "/", "-")+"-grants?mode=memory&cache=shared", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = grantStore.Close() })
	requested, err := grantStore.Request(context.Background(), grant.Request{
		ID: "grant-1", SubjectID: agent.OwnerID, AgentID: agent.ID, CapabilityID: grantCapability,
		ResourcePattern: "tenant/acme/mailboxes/*", Purpose: "synthetic mail", Environment: "development",
		MaxCalls: 1, MaxCostCents: 10, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		CatalogVersion: "catalog-v1", PolicyVersion: "policy-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := grantStore.Approve(context.Background(), requested.ID, grant.Approval{
		ApprovedBy: agent.OwnerID, AllowedCapabilities: []string{grantCapability}, ResourcePattern: requested.ResourcePattern,
		MaxCalls: 1, MaxCostCents: 10, ExpiresAt: requested.ExpiresAt, ApprovalID: "approval-grant-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := grantStore.Activate(context.Background(), approved.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokenIssuer := &issuer.MockIssuer{Credential: issuer.Credential{ID: "cred-1", Audience: "mcp://mail", ExpiresAt: now.Add(time.Minute)}}
	service, err := New(context.Background(), catalog, catalogKey.Public().(ed25519.PublicKey), principalStore, grantStore, tokenIssuer, func() time.Time { return now }, "policy-v1", hardDenied)
	if err != nil {
		t.Fatal(err)
	}
	return &testHarness{
		now: now, catalog: catalog, catalogKey: catalogKey, agent: agent, agentKey: agentKey,
		principals: principalStore, grants: grantStore, activeGrant: active,
		tokenIssuer: tokenIssuer, gateway: service,
	}
}

func (h *testHarness) call(t *testing.T, capabilityID, nonce string) Call {
	t.Helper()
	proposal, err := principal.SignProposal(principal.ActionProposal{
		AgentID: h.agent.ID, OwnerID: h.agent.OwnerID, HostID: h.agent.HostID,
		RunID: "run-1", Nonce: nonce, IssuedAt: h.now, CapabilityID: capabilityID,
		Resource: "tenant/acme/mailboxes/inbox", CatalogVersion: "catalog-v1", KeyVersion: h.agent.KeyVersion,
	}, h.agentKey)
	if err != nil {
		t.Fatal(err)
	}
	return Call{
		Proposal: proposal, ExpectedRunID: proposal.RunID, GrantID: h.activeGrant.ID,
		UserCapabilities: []string{"email.read", "email.send"}, Environment: "development", CostCents: 10,
		SubjectAssertion: issuer.Assertion{ID: h.agent.OwnerID, Tenant: "acme", ExpiresAt: h.now.Add(time.Hour), Scopes: []string{"mail:read", "mail:send"}},
		ActorAssertion:   issuer.Assertion{ID: h.agent.ID, Tenant: "acme", ExpiresAt: h.now.Add(time.Hour), AuthorizedSubjects: []string{h.agent.OwnerID}},
	}
}

func deterministicKey(marker byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = marker + byte(index)
	}
	return ed25519.NewKeyFromSeed(seed)
}
