package gateway

import (
	"testing"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
)

func FuzzRequestNormalization(f *testing.F) {
	f.Add(" user-alice ", " acme ", " certificate:renew ")
	f.Add("", "beta", "*")
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, subjectID, tenant, scope string) {
		request := domain.SyntheticRequest(domain.ToolRenewCertificate, now)
		request.Subject.ID = subjectID
		request.Subject.Tenant = tenant
		request.Actor.Tenant = tenant
		request.Resource = "tenant/" + tenant + "/certificates/fixture-001"
		request.RequestedScopes = []string{scope, scope}
		normalized := normalize(request)
		if len(normalized.RequestedScopes) > 1 {
			t.Fatalf("normalization retained duplicate scopes: %v", normalized.RequestedScopes)
		}
		_ = domain.ValidateRequest(normalized, now)
	})
}
