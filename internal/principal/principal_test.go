package principal

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestIndependentAgentsSignAndConsumeProposals(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	registry := openTestRegistry(t, &now)
	mailKey := key(1)
	incidentKey := key(2)
	mail := register(t, registry, "agent-mail", mailKey, now)
	incident := register(t, registry, "agent-incident", incidentKey, now)
	if mail.OwnerID != incident.OwnerID || string(mail.PublicKey) == string(incident.PublicKey) {
		t.Fatalf("agents are not independent: mail=%#v incident=%#v", mail, incident)
	}
	proposal := proposalFor(mail, now, "run-1", "nonce-1", "email.read")
	signed, _ := SignProposal(proposal, mailKey)
	verified, err := registry.VerifyAndConsume(ctx, signed, "run-1")
	if err != nil || verified.ID != mail.ID {
		t.Fatalf("verification = %#v, %v", verified, err)
	}
	_, err = registry.VerifyAndConsume(ctx, signed, "run-1")
	assertCode(t, err, ErrNonceReplay)
	if err := registry.Suspend(ctx, mail.ID); err != nil {
		t.Fatal(err)
	}
	active, err := registry.Get(ctx, incident.ID)
	if err != nil || active.Status != StatusActive {
		t.Fatalf("suspending mail agent affected incident agent: %#v %v", active, err)
	}
}

func TestProposalBindingFailures(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		edit   func(*ActionProposal)
		signer int
		run    string
		code   ErrorCode
	}{
		{name: "wrong run", edit: func(p *ActionProposal) {}, signer: 1, run: "run-other", code: ErrProposalMismatch},
		{name: "stale timestamp", edit: func(p *ActionProposal) { p.IssuedAt = now.Add(-3 * time.Minute) }, signer: 1, run: "run-1", code: ErrStaleProposal},
		{name: "wrong owner", edit: func(p *ActionProposal) { p.OwnerID = "user-other" }, signer: 1, run: "run-1", code: ErrProposalMismatch},
		{name: "signature substitution", edit: func(p *ActionProposal) {}, signer: 2, run: "run-1", code: ErrInvalidSignature},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			registry := openTestRegistry(t, &now)
			agent := register(t, registry, "agent-mail", key(1), now)
			proposal := proposalFor(agent, now, "run-1", "nonce-1", "email.read")
			test.edit(&proposal)
			signed, _ := SignProposal(proposal, key(byte(test.signer)))
			_, err := registry.VerifyAndConsume(ctx, signed, test.run)
			assertCode(t, err, test.code)
		})
	}
}

func TestRotationRevocationAndExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	registry := openTestRegistry(t, &now)
	oldKey := key(1)
	agent := register(t, registry, "agent-mail", oldKey, now)
	oldProposal, _ := SignProposal(proposalFor(agent, now, "run-1", "nonce-old", "email.read"), oldKey)
	rotated, err := registry.Rotate(ctx, agent.ID, key(3).Public().(ed25519.PublicKey))
	if err != nil || rotated.KeyVersion != 2 {
		t.Fatalf("rotated = %#v, %v", rotated, err)
	}
	_, err = registry.VerifyAndConsume(ctx, oldProposal, "run-1")
	assertCode(t, err, ErrProposalMismatch)
	newProposal, _ := SignProposal(proposalFor(rotated, now, "run-1", "nonce-new", "email.read"), key(3))
	if _, err := registry.VerifyAndConsume(ctx, newProposal, "run-1"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Revoke(ctx, agent.ID); err != nil {
		t.Fatal(err)
	}
	revokedProposal, _ := SignProposal(proposalFor(rotated, now, "run-2", "nonce-revoked", "email.read"), key(3))
	_, err = registry.VerifyAndConsume(ctx, revokedProposal, "run-2")
	assertCode(t, err, ErrInactivePrincipal)

	expiring := register(t, registry, "agent-expiring", key(4), now)
	now = expiring.ExpiresAt
	expiredProposal, _ := SignProposal(proposalFor(expiring, now, "run-3", "nonce-expired", "incident.read"), key(4))
	_, err = registry.VerifyAndConsume(ctx, expiredProposal, "run-3")
	assertCode(t, err, ErrExpiredPrincipal)
}

func TestRegistryStoresNoPrivateKeyAndEventsAreAppendOnly(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	registry := openTestRegistry(t, &now)
	agent := register(t, registry, "agent-mail", key(1), now)
	rows, err := registry.db.Query(`PRAGMA table_info(agent_principals)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var sequence, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&sequence, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(name), "private") {
			t.Fatalf("private-key column exists: %s", name)
		}
	}
	events, err := registry.Events(context.Background(), agent.ID)
	if err != nil || len(events) != 1 || events[0].Kind != "registered" {
		t.Fatalf("events = %#v, %v", events, err)
	}
	if _, err := registry.db.Exec(`UPDATE agent_lifecycle_events SET kind = 'changed' WHERE sequence = ?`, events[0].Sequence); err == nil {
		t.Fatal("append-only event was updated")
	}
}

func openTestRegistry(t *testing.T, now *time.Time) *Registry {
	t.Helper()
	registry, err := Open("file:"+strings.ReplaceAll(t.Name(), "/", "-")+"?mode=memory&cache=shared", func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	return registry
}

func register(t *testing.T, registry *Registry, id string, privateKey ed25519.PrivateKey, now time.Time) Agent {
	t.Helper()
	agent, err := registry.Register(context.Background(), Registration{
		ID: id, OwnerID: "user-alice", HostID: "host-lab", PublicKey: privateKey.Public().(ed25519.PublicKey),
		PermittedEnvironments: []string{"development"}, DataClasses: []string{"synthetic"}, MaxAutonomyTier: 1,
		ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return agent
}

func proposalFor(agent Agent, now time.Time, runID, nonce, capabilityID string) ActionProposal {
	return ActionProposal{
		AgentID: agent.ID, OwnerID: agent.OwnerID, HostID: agent.HostID, RunID: runID, Nonce: nonce,
		IssuedAt: now, CapabilityID: capabilityID, Resource: "tenant/acme/resources/fixture-001",
		CatalogVersion: "catalog-v1", KeyVersion: agent.KeyVersion,
	}
}

func key(marker byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = marker + byte(index)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func assertCode(t *testing.T, err error, code ErrorCode) {
	t.Helper()
	var principalErr *PrincipalError
	if !errors.As(err, &principalErr) || principalErr.Code != code {
		t.Fatalf("error = %v, want %s", err, code)
	}
}
