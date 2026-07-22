package lab

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evidence"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/gateway"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/proxy"
)

type Runtime struct {
	Store     *evidence.Store
	Issuer    *issuer.LocalIssuer
	Validator *issuer.LocalValidator
	Gateway   *gateway.Gateway
	Resources *proxy.MockResources
	Handler   *proxy.Handler
}

func NewRuntime(ctx context.Context, dataSourceName string, clock issuer.Clock) (*Runtime, error) {
	if clock == nil {
		return nil, fmt.Errorf("lab clock is required")
	}
	privateKey := syntheticPrivateKey()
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
	store, err := evidence.Open(dataSourceName, clock)
	if err != nil {
		return nil, err
	}
	recorder := evidence.NewRecorder(store)
	handler, err := proxy.NewHandlerWithRecorder(authorizer, resources, clock, recorder)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	return &Runtime{
		Store: store, Issuer: tokenIssuer, Validator: validator,
		Gateway: authorizer, Resources: resources, Handler: handler,
	}, nil
}

func (r *Runtime) Close() error {
	return r.Store.Close()
}

func ToolParams(toolID domain.ToolID, runID, idempotencyKey string) proxy.ToolCallParams {
	definition, _ := domain.Tool(toolID)
	return proxy.ToolCallParams{
		Name: toolID, Resource: definition.ResourcePrefix("acme") + "fixture-001",
		RunID: runID, TraceID: "trace-" + runID, IdempotencyKey: idempotencyKey,
		Subject: domain.Subject{
			ID: "user-alice", Tenant: "acme", Roles: []string{"operator"},
			PermittedScopes: []string{"incident:read", "certificate:renew", "infrastructure:scale"},
		},
		Actor: domain.Actor{
			ID: "agent-maintenance", Tenant: "acme",
			AllowedTools: []domain.ToolID{domain.ToolReadIncident, domain.ToolRenewCertificate, domain.ToolScaleInfrastructure, domain.ToolDeleteDatabase},
		},
		Environment: domain.EnvironmentDevelopment,
		Budget:      domain.Budget{MaxCostCents: 100, MaxSideEffects: 1},
		Versions:    domain.Versions{Policy: "policy-v1", Behavior: "behavior-v1"},
		Arguments:   map[string]any{"synthetic": true},
	}
}

func syntheticPrivateKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func FixedClock() issuer.Clock {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	return func() time.Time { return now }
}
