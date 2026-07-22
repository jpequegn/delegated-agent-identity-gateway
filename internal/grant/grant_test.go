package grant

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
)

func TestGrantLifecycleAndCapabilityIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := openTestStore(t, &now)
	active := activeGrant(t, store, now, "grant-mail-read", "email.read", 2, 20)
	if active.Status != StatusActive {
		t.Fatalf("active grant = %#v", active)
	}
	_, err := store.Consume(ctx, Match{
		GrantID: active.ID, SubjectID: active.SubjectID, AgentID: active.AgentID,
		CapabilityID: "email.send", Resource: "tenant/acme/mailboxes/inbox",
		Environment: active.Environment, CatalogVersion: active.CatalogVersion, CostCents: 5,
	})
	assertCode(t, err, ErrGrantMismatch)
	consumed, err := store.Consume(ctx, matchFor(active, "tenant/acme/mailboxes/inbox", 10))
	if err != nil || consumed.UsedCalls != 1 || consumed.Status != StatusActive {
		t.Fatalf("consumed = %#v, %v", consumed, err)
	}
	consumed, err = store.Consume(ctx, matchFor(active, "tenant/acme/mailboxes/inbox", 10))
	if err != nil || consumed.Status != StatusExhausted {
		t.Fatalf("exhausted = %#v, %v", consumed, err)
	}
	_, err = store.Consume(ctx, matchFor(active, "tenant/acme/mailboxes/inbox", 0))
	assertCode(t, err, ErrGrantExhausted)
}

func TestApprovalAndAttenuationCannotBroaden(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := openTestStore(t, &now)
	request := requestFor("grant-parent", "email.read", now, 10, 100)
	requested, err := store.Request(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Approve(context.Background(), requested.ID, Approval{
		ApprovedBy: requested.SubjectID, AllowedCapabilities: []string{"email.read"},
		ResourcePattern: "tenant/*", MaxCalls: 10, MaxCostCents: 100,
		ExpiresAt: requested.ExpiresAt, ApprovalID: "approval-broad",
	})
	assertCode(t, err, ErrAttenuation)
	parent := activeGrant(t, store, now, "grant-active", "email.read", 10, 100)
	childRequest := requestFor("grant-child", "email.read", now, 5, 50)
	childRequest.ResourcePattern = "tenant/acme/mailboxes/inbox"
	child, err := store.Attenuate(context.Background(), parent.ID, childRequest)
	if err != nil || child.ParentID != parent.ID || child.Status != StatusActive {
		t.Fatalf("child = %#v, %v", child, err)
	}
	broader := requestFor("grant-broader", "email.read", now, 11, 100)
	_, err = store.Attenuate(context.Background(), parent.ID, broader)
	assertCode(t, err, ErrAttenuation)
}

func TestGrantFailsClosedAcrossLifecycleAndIdentity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		edit    func(*Match)
		prepare func(*Store, *Grant, *time.Time)
		code    ErrorCode
	}{
		{name: "cross agent", edit: func(m *Match) { m.AgentID = "agent-other" }, code: ErrGrantMismatch},
		{name: "cross user", edit: func(m *Match) { m.SubjectID = "user-other" }, code: ErrGrantMismatch},
		{name: "stale catalog", edit: func(m *Match) { m.CatalogVersion = "catalog-v2" }, code: ErrGrantCatalogStale},
		{name: "revoked", prepare: func(s *Store, g *Grant, _ *time.Time) { _ = s.Revoke(ctx, g.ID) }, code: ErrGrantInactive},
		{name: "expired", prepare: func(_ *Store, g *Grant, now *time.Time) { *now = g.ExpiresAt }, code: ErrGrantExpired},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trialNow := now
			store := openTestStore(t, &trialNow)
			active := activeGrant(t, store, trialNow, "grant-1", "email.read", 2, 20)
			if test.prepare != nil {
				test.prepare(store, &active, &trialNow)
			}
			match := matchFor(active, "tenant/acme/mailboxes/inbox", 1)
			if test.edit != nil {
				test.edit(&match)
			}
			_, err := store.Consume(ctx, match)
			assertCode(t, err, test.code)
		})
	}
}

func TestCatalogNarrowingRemainsCompatibleAndBroadeningRequiresReview(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := openTestStore(t, &now)
	narrow := activeGrant(t, store, now, "grant-narrow", "email.read", 2, 20)
	narrow, err := store.ApplyCatalogChanges(context.Background(), narrow.ID, "catalog-v2", []capability.Change{{Kind: capability.ChangeNarrowing, CapabilityID: "email.read"}})
	if err != nil || narrow.Status != StatusActive || narrow.CatalogVersion != "catalog-v2" {
		t.Fatalf("narrow grant = %#v, %v", narrow, err)
	}
	broad := activeGrant(t, store, now, "grant-broad", "email.read", 2, 20)
	broad, err = store.ApplyCatalogChanges(context.Background(), broad.ID, "catalog-v2", []capability.Change{{Kind: capability.ChangeBroadening, CapabilityID: "email.read"}})
	if err != nil || broad.Status != StatusReviewRequired || broad.CatalogVersion != "catalog-v1" {
		t.Fatalf("broad grant = %#v, %v", broad, err)
	}
}

func TestApprovalPacketExplainsExactAuthority(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := openTestStore(t, &now)
	active := activeGrant(t, store, now, "grant-packet", "incident.comment", 2, 20)
	packet := Packet(active, capability.Capability{ID: "incident.comment", Intent: "Comment on an incident", Effect: capability.EffectWrite}, []string{"request a read-only grant"})
	if packet.Intent == "" || packet.ResourcePattern != active.ResourcePattern || packet.SideEffects != "write" || len(packet.Alternatives) != 1 {
		t.Fatalf("packet = %#v", packet)
	}
}

func openTestStore(t *testing.T, now *time.Time) *Store {
	t.Helper()
	store, err := Open("file:"+strings.ReplaceAll(t.Name(), "/", "-")+"?mode=memory&cache=shared", func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func requestFor(id, capabilityID string, now time.Time, calls int, cost int64) Request {
	return Request{
		ID: id, SubjectID: "user-alice", AgentID: "agent-mail", CapabilityID: capabilityID,
		ResourcePattern: "tenant/acme/mailboxes/*", Purpose: "synthetic operations", Environment: "development",
		MaxCalls: calls, MaxCostCents: cost, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		CatalogVersion: "catalog-v1", PolicyVersion: "policy-v1",
	}
}

func activeGrant(t *testing.T, store *Store, now time.Time, id, capabilityID string, calls int, cost int64) Grant {
	t.Helper()
	requested, err := store.Request(context.Background(), requestFor(id, capabilityID, now, calls, cost))
	if err != nil {
		t.Fatal(err)
	}
	approved, err := store.Approve(context.Background(), requested.ID, Approval{
		ApprovedBy: requested.SubjectID, AllowedCapabilities: []string{requested.CapabilityID},
		ResourcePattern: requested.ResourcePattern, MaxCalls: requested.MaxCalls, MaxCostCents: requested.MaxCostCents,
		ExpiresAt: requested.ExpiresAt, ApprovalID: "approval-" + id,
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := store.Activate(context.Background(), approved.ID)
	if err != nil {
		t.Fatal(err)
	}
	return active
}

func matchFor(grant Grant, resource string, cost int64) Match {
	return Match{
		GrantID: grant.ID, SubjectID: grant.SubjectID, AgentID: grant.AgentID,
		CapabilityID: grant.CapabilityID, Resource: resource, Environment: grant.Environment,
		CatalogVersion: grant.CatalogVersion, CostCents: cost,
	}
}

func assertCode(t *testing.T, err error, code ErrorCode) {
	t.Helper()
	var grantErr *GrantError
	if !errors.As(err, &grantErr) || grantErr.Code != code {
		t.Fatalf("error = %v, want %s", err, code)
	}
}
