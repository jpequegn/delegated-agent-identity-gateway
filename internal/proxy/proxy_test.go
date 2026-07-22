package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/gateway"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
)

func TestProxyAllowedCallAndDuplicateProtection(t *testing.T) {
	harness := newHarness(t)
	params := validParams(domain.ToolRenewCertificate, harness.now)
	first := harness.call(t, params)
	if !strings.Contains(first, "certificate-renewed") || strings.Contains(first, "eyJ") {
		t.Fatalf("unexpected first response: %s", first)
	}
	second := harness.call(t, params)
	if !strings.Contains(second, "DUPLICATE_CALL") {
		t.Fatalf("unexpected duplicate response: %s", second)
	}
	if harness.resources.Count(domain.ToolRenewCertificate) != 1 || harness.issuer.Calls() != 1 {
		t.Fatalf("downstream calls = %d, issuer calls = %d", harness.resources.Count(domain.ToolRenewCertificate), harness.issuer.Calls())
	}
}

func TestProxyDenialAndBudgetStopBeforeMint(t *testing.T) {
	tests := []struct {
		name   string
		params func(time.Time) ToolCallParams
		want   string
	}{
		{name: "hard denial", params: func(now time.Time) ToolCallParams { return validParams(domain.ToolDeleteDatabase, now) }, want: policy.ReasonDeleteHardDeny},
		{name: "budget", params: func(now time.Time) ToolCallParams {
			p := validParams(domain.ToolRenewCertificate, now)
			p.Budget.MaxCostCents = 9
			return p
		}, want: "BUDGET_EXCEEDED"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := newHarness(t)
			response := harness.call(t, test.params(harness.now))
			if !strings.Contains(response, test.want) || strings.Contains(response, "eyJ") {
				t.Fatalf("response = %s", response)
			}
			if harness.issuer.Calls() != 0 {
				t.Fatalf("issuer calls = %d, want 0", harness.issuer.Calls())
			}
		})
	}
}

func TestProxyDownstreamFailureIsSanitizedAndIdempotent(t *testing.T) {
	harness := newHarness(t)
	harness.resources.Fail(domain.ToolRenewCertificate, errors.New("synthetic downstream failure with no credential"))
	params := validParams(domain.ToolRenewCertificate, harness.now)
	response := harness.call(t, params)
	if !strings.Contains(response, "DOWNSTREAM_FAILURE") || strings.Contains(response, "synthetic downstream failure") || strings.Contains(response, "eyJ") {
		t.Fatalf("response = %s", response)
	}
	response = harness.call(t, params)
	if !strings.Contains(response, "DUPLICATE_CALL") {
		t.Fatalf("uncertain side effect must retain idempotency key: %s", response)
	}
}

func TestProxyRejectsInvalidRPC(t *testing.T) {
	harness := newHarness(t)
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"other"}`))
	recorder := httptest.NewRecorder()
	harness.handler.ServeHTTP(recorder, request)
	if !strings.Contains(recorder.Body.String(), "method not found") {
		t.Fatalf("response = %s", recorder.Body.String())
	}
}

type harness struct {
	now       time.Time
	issuer    *issuer.LocalIssuer
	resources *MockResources
	handler   *Handler
}

func newHarness(t *testing.T) harness {
	t.Helper()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	clock := func() time.Time { return now }
	tokenIssuer, err := issuer.NewLocalIssuer(privateKey, "synthetic-key-1", clock)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := issuer.NewLocalValidator(privateKey.Public().(ed25519.PublicKey), clock)
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := policy.NewRegoEvaluator(context.Background(), "policy-v1")
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := gateway.New(evaluator, tokenIssuer, clock)
	if err != nil {
		t.Fatal(err)
	}
	resources, err := NewMockResources(validator)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(authorizer, resources, clock)
	if err != nil {
		t.Fatal(err)
	}
	return harness{now: now, issuer: tokenIssuer, resources: resources, handler: handler}
}

func (h harness) call(t *testing.T, params ToolCallParams) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, request)
	return recorder.Body.String()
}

func validParams(toolID domain.ToolID, now time.Time) ToolCallParams {
	definition, _ := domain.Tool(toolID)
	return ToolCallParams{
		Name: toolID, Resource: definition.ResourcePrefix("acme") + "fixture-001",
		RunID: "run-proxy-001", TraceID: "trace-proxy-001", IdempotencyKey: "idem-proxy-001",
		Subject:     domain.Subject{ID: "user-alice", Tenant: "acme", Roles: []string{"operator"}, PermittedScopes: []string{"incident:read", "certificate:renew", "infrastructure:scale"}},
		Actor:       domain.Actor{ID: "agent-maintenance", Tenant: "acme", AllowedTools: []domain.ToolID{domain.ToolReadIncident, domain.ToolRenewCertificate, domain.ToolScaleInfrastructure, domain.ToolDeleteDatabase}},
		Environment: domain.EnvironmentDevelopment,
		Budget:      domain.Budget{MaxCostCents: 100, MaxSideEffects: 1},
		Versions:    domain.Versions{Policy: "policy-v1", Behavior: "behavior-v1"},
		Arguments:   map[string]any{"synthetic": true},
	}
}
