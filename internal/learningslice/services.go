package learningslice

import (
	"errors"
	"sync"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/enforcement"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
)

type Services struct {
	catalog   capability.Catalog
	validator *issuer.LocalValidator
	mu        sync.Mutex
	counts    map[string]int
}

func NewServices(catalog capability.Catalog, validator *issuer.LocalValidator) *Services {
	return &Services{catalog: catalog, validator: validator, counts: make(map[string]int)}
}

func (s *Services) Execute(call CallParams, result enforcement.Result) (map[string]any, error) {
	item, ok := s.catalog.Capability(call.CapabilityID)
	if !ok {
		return nil, errors.New("unknown synthetic capability")
	}
	_, err := s.validator.Validate(result.BoundaryToken(), issuer.UseConstraints{
		Audience: item.Audience, Resource: call.Resource, Operation: item.ID,
		Tenant: "acme", Subject: result.Decision.SubjectID, Actor: result.Decision.AgentID,
		RequiredScopes: item.Scopes,
	})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.counts[item.ID]++
	s.mu.Unlock()
	status := map[string]string{
		"email.read": "messages-read", "email.draft": "draft-created", "email.send": "message-sent",
		"incident.read": "incident-read", "incident.comment": "incident-commented", "incident.close": "incident-closed",
	}[item.ID]
	return map[string]any{"status": status, "resource": call.Resource}, nil
}

func (s *Services) Count(capabilityID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[capabilityID]
}
