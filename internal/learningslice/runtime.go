package learningslice

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/enforcement"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evidence"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/grant"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/principal"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/synthetic"
)

type Runtime struct {
	Catalog     capability.Catalog
	CatalogKey  ed25519.PublicKey
	Directory   *capability.Directory
	Principals  *principal.Registry
	Grants      *grant.Store
	Evidence    *evidence.Store
	TokenIssuer *issuer.LocalIssuer
	Validator   *issuer.LocalValidator
	Gateway     *enforcement.Gateway
	Services    *Services
	Handler     *Handler
	Agents      map[string]principal.Agent
	agentKeys   map[string]ed25519.PrivateKey
}

func NewRuntime(ctx context.Context, dataSourceName string, clock issuer.Clock) (*Runtime, error) {
	compiler, err := capability.NewCompiler(clock)
	if err != nil {
		return nil, err
	}
	catalog, err := compiler.Compile("catalog-v1", synthetic.Sources())
	if err != nil {
		return nil, err
	}
	catalogKey := deterministicKey(20)
	signer, _ := capability.NewSigner(catalogKey, "catalog-key-1")
	catalog, err = signer.Sign(catalog)
	if err != nil {
		return nil, err
	}
	directory, err := capability.NewDirectory(catalog)
	if err != nil {
		return nil, err
	}
	principals, err := principal.Open(dataSourceName, clock)
	if err != nil {
		return nil, err
	}
	grants, err := grant.Open(dataSourceName, clock)
	if err != nil {
		_ = principals.Close()
		return nil, err
	}
	receipts, err := evidence.Open(dataSourceName, clock)
	if err != nil {
		_ = principals.Close()
		_ = grants.Close()
		return nil, err
	}
	agentKeys := map[string]ed25519.PrivateKey{"agent-ops": deterministicKey(21), "agent-observer": deterministicKey(22)}
	agents := make(map[string]principal.Agent, len(agentKeys))
	for id, key := range agentKeys {
		agent, err := ensureAgent(ctx, principals, id, key, clock())
		if err != nil {
			_ = principals.Close()
			_ = grants.Close()
			_ = receipts.Close()
			return nil, err
		}
		agents[id] = agent
	}
	for id, capabilityID := range map[string]string{"grant-email-read": "email.read", "grant-incident-comment": "incident.comment"} {
		if _, err := ensureGrant(ctx, grants, id, agents["agent-ops"], capabilityID, clock()); err != nil {
			_ = principals.Close()
			_ = grants.Close()
			_ = receipts.Close()
			return nil, err
		}
	}
	issuerKey := deterministicKey(23)
	tokenIssuer, err := issuer.NewLocalIssuer(issuerKey, "synthetic-issuer-key-1", clock)
	if err != nil {
		return nil, err
	}
	validator, err := issuer.NewLocalValidator(issuerKey.Public().(ed25519.PublicKey), clock)
	if err != nil {
		return nil, err
	}
	service, err := enforcement.New(
		ctx, catalog, catalogKey.Public().(ed25519.PublicKey), principals, grants,
		tokenIssuer, clock, "policy-v1", nil,
	)
	if err != nil {
		return nil, err
	}
	services := NewServices(catalog, validator)
	runtime := &Runtime{
		Catalog: catalog, CatalogKey: catalogKey.Public().(ed25519.PublicKey), Directory: directory, Principals: principals, Grants: grants,
		Evidence: receipts, TokenIssuer: tokenIssuer, Validator: validator, Gateway: service,
		Services: services, Agents: agents, agentKeys: agentKeys,
	}
	runtime.Handler = &Handler{runtime: runtime, clock: clock}
	return runtime, nil
}

func (r *Runtime) Close() error {
	return errors.Join(r.Evidence.Close(), r.Grants.Close(), r.Principals.Close())
}

func ensureAgent(ctx context.Context, registry *principal.Registry, id string, key ed25519.PrivateKey, now time.Time) (principal.Agent, error) {
	agent, err := registry.Get(ctx, id)
	if err == nil {
		return agent, nil
	}
	var principalErr *principal.PrincipalError
	if !errors.As(err, &principalErr) || principalErr.Code != principal.ErrUnknownPrincipal {
		return principal.Agent{}, err
	}
	return registry.Register(ctx, principal.Registration{
		ID: id, OwnerID: "user-alice", HostID: "host-lab", PublicKey: key.Public().(ed25519.PublicKey),
		PermittedEnvironments: []string{"development"}, DataClasses: []string{"synthetic"},
		MaxAutonomyTier: 1, ExpiresAt: now.Add(24 * time.Hour),
	})
}

func ensureGrant(ctx context.Context, store *grant.Store, id string, agent principal.Agent, capabilityID string, now time.Time) (grant.Grant, error) {
	existing, err := store.Get(ctx, id)
	if err == nil {
		return existing, nil
	}
	var grantErr *grant.GrantError
	if !errors.As(err, &grantErr) || grantErr.Code != grant.ErrGrantNotFound {
		return grant.Grant{}, err
	}
	resourcePattern := "tenant/acme/mailboxes/*"
	if capabilityID == "incident.comment" {
		resourcePattern = "tenant/acme/incidents/*"
	}
	requested, err := store.Request(ctx, grant.Request{
		ID: id, SubjectID: agent.OwnerID, AgentID: agent.ID, CapabilityID: capabilityID,
		ResourcePattern: resourcePattern, Purpose: "synthetic learning slice", Environment: "development",
		MaxCalls: 100, MaxCostCents: 1000, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(24 * time.Hour),
		CatalogVersion: "catalog-v1", PolicyVersion: "policy-v1",
	})
	if err != nil {
		return grant.Grant{}, err
	}
	approved, err := store.Approve(ctx, requested.ID, grant.Approval{
		ApprovedBy: agent.OwnerID, AllowedCapabilities: []string{capabilityID},
		ResourcePattern: resourcePattern, MaxCalls: 100, MaxCostCents: 1000,
		ExpiresAt: requested.ExpiresAt, ApprovalID: "approval-" + id,
	})
	if err != nil {
		return grant.Grant{}, err
	}
	return store.Activate(ctx, approved.ID)
}

func deterministicKey(marker byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = marker + byte(index)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func FixedClock() issuer.Clock {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	return func() time.Time { return now }
}

func (r *Runtime) AgentKey(agentID string) (ed25519.PrivateKey, error) {
	key, ok := r.agentKeys[agentID]
	if !ok {
		return nil, fmt.Errorf("unknown synthetic agent %q", agentID)
	}
	return key, nil
}
