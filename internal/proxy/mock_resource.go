package proxy

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
)

type AuthorityValidator interface {
	Validate(string, issuer.UseConstraints) (issuer.VerifiedAuthority, error)
}

type MockResources struct {
	validator AuthorityValidator
	mu        sync.Mutex
	counts    map[domain.ToolID]int
	failures  map[domain.ToolID]error
}

func NewMockResources(validator AuthorityValidator) (*MockResources, error) {
	if validator == nil {
		return nil, errors.New("mock resources require an authority validator")
	}
	return &MockResources{validator: validator, counts: make(map[domain.ToolID]int), failures: make(map[domain.ToolID]error)}, nil
}

func (m *MockResources) Fail(tool domain.ToolID, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failures[tool] = err
}

func (m *MockResources) Count(tool domain.ToolID) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[tool]
}

func (m *MockResources) Execute(_ context.Context, invocation Invocation) (any, error) {
	definition, ok := domain.Tool(invocation.Tool)
	if !ok {
		return nil, errors.New("unknown mock tool")
	}
	_, err := m.validator.Validate(invocation.BoundaryToken(), issuer.UseConstraints{
		Audience: invocation.Audience, Resource: invocation.Resource, Operation: string(invocation.Operation),
		Tenant: invocation.Tenant, Subject: invocation.SubjectID, Actor: invocation.ActorID,
		RequiredScopes: definition.RequiredScopes,
	})
	if err != nil {
		return nil, fmt.Errorf("authority validation failed: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counts[invocation.Tool]++
	if err := m.failures[invocation.Tool]; err != nil {
		return nil, err
	}
	status := map[domain.ToolID]string{
		domain.ToolReadIncident:        "incident-read",
		domain.ToolRenewCertificate:    "certificate-renewed",
		domain.ToolScaleInfrastructure: "infrastructure-scaled",
		domain.ToolDeleteDatabase:      "database-deleted",
	}[invocation.Tool]
	return map[string]any{"status": status, "resource": invocation.Resource}, nil
}
