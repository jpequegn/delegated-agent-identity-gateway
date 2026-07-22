package learningslice

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evidence"
)

func TestDirectoryPublishesSignedSixCapabilityCatalog(t *testing.T) {
	runtime := openTestRuntime(t)
	request := httptest.NewRequest(http.MethodGet, capability.DiscoveryPath, nil)
	recorder := httptest.NewRecorder()
	runtime.Directory.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", recorder.Code)
	}
	var catalog capability.Catalog
	if err := json.Unmarshal(recorder.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Capabilities) != 6 || catalog.Signature == "" || catalog.KeyID == "" {
		t.Fatalf("catalog = %#v", catalog)
	}
	for _, id := range []string{"email.read", "email.draft", "email.send", "incident.read", "incident.comment", "incident.close"} {
		if _, ok := catalog.Capability(id); !ok {
			t.Fatalf("catalog is missing %s", id)
		}
	}
}

func TestSixCapabilityLearningSliceAllowsOnlyGrantedOperations(t *testing.T) {
	runtime := openTestRuntime(t)
	tests := []struct {
		capabilityID string
		grantID      string
		resource     string
		allowed      bool
		status       string
	}{
		{"email.read", "grant-email-read", "tenant/acme/mailboxes/inbox", true, "messages-read"},
		{"email.draft", "grant-email-read", "tenant/acme/mailboxes/drafts", false, ""},
		{"email.send", "grant-email-read", "tenant/acme/mailboxes/outbox", false, ""},
		{"incident.read", "grant-incident-comment", "tenant/acme/incidents/inc-42", false, ""},
		{"incident.comment", "grant-incident-comment", "tenant/acme/incidents/inc-42", true, "incident-commented"},
		{"incident.close", "grant-incident-comment", "tenant/acme/incidents/inc-42", false, ""},
	}
	for index, test := range tests {
		runID := "run-matrix-" + strings.ReplaceAll(test.capabilityID, ".", "-")
		body, err := Invoke(runtime.Handler, CallParams{
			AgentID: "agent-ops", CapabilityID: test.capabilityID, GrantID: test.grantID,
			RunID: runID, Nonce: "nonce-matrix-" + string(rune('a'+index)), Resource: test.resource,
		})
		if err != nil {
			t.Fatal(err)
		}
		encoded := string(body)
		if strings.Contains(encoded, "eyJ") {
			t.Fatalf("response leaked a boundary token: %s", encoded)
		}
		if test.allowed && !strings.Contains(encoded, test.status) {
			t.Fatalf("%s response = %s", test.capabilityID, encoded)
		}
		if !test.allowed && !strings.Contains(encoded, "GRANT_MISMATCH") {
			t.Fatalf("%s response = %s", test.capabilityID, encoded)
		}
		receipts, err := runtime.Evidence.ListRun(context.Background(), runID)
		if err != nil {
			t.Fatal(err)
		}
		wantReceipts := 1
		if test.allowed {
			wantReceipts = 4
		}
		if len(receipts) != wantReceipts {
			t.Fatalf("%s stored %d receipts, want %d", test.capabilityID, len(receipts), wantReceipts)
		}
		report := evidence.MarkdownReport(receipts)
		for _, attribution := range []string{"Subject: `user-alice`", "Agent: `agent-ops`", "Host: `host-lab`", "Catalog: `catalog-v1`", "Policy: `policy-v1`"} {
			if !strings.Contains(report, attribution) {
				t.Fatalf("%s report missing %q:\n%s", test.capabilityID, attribution, report)
			}
		}
	}
	if runtime.TokenIssuer.Calls() != 2 {
		t.Fatalf("issuer calls = %d, want 2", runtime.TokenIssuer.Calls())
	}
	for _, capabilityID := range []string{"email.draft", "email.send", "incident.read", "incident.close"} {
		if runtime.Services.Count(capabilityID) != 0 {
			t.Fatalf("denied capability %s reached its service", capabilityID)
		}
	}
}

func TestAgentIdentityIsolation(t *testing.T) {
	runtime := openTestRuntime(t)
	observerResponse, err := Invoke(runtime.Handler, CallParams{
		AgentID: "agent-observer", CapabilityID: "email.read", GrantID: "grant-email-read",
		RunID: "run-observer", Nonce: "nonce-observer", Resource: "tenant/acme/mailboxes/inbox",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(observerResponse), "GRANT_MISMATCH") || runtime.TokenIssuer.Calls() != 0 {
		t.Fatalf("observer response = %s, issuer calls = %d", observerResponse, runtime.TokenIssuer.Calls())
	}
	if err := runtime.Principals.Revoke(context.Background(), "agent-observer"); err != nil {
		t.Fatal(err)
	}
	opsResponse, err := Invoke(runtime.Handler, CallParams{
		AgentID: "agent-ops", CapabilityID: "email.read", GrantID: "grant-email-read",
		RunID: "run-ops", Nonce: "nonce-ops", Resource: "tenant/acme/mailboxes/inbox",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(opsResponse), "messages-read") || runtime.TokenIssuer.Calls() != 1 {
		t.Fatalf("ops response = %s, issuer calls = %d", opsResponse, runtime.TokenIssuer.Calls())
	}
}

func openTestRuntime(t *testing.T) *Runtime {
	t.Helper()
	dsn := "file:" + strings.ReplaceAll(t.Name(), "/", "-") + "?mode=memory&cache=shared"
	runtime, err := NewRuntime(context.Background(), dsn, FixedClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	return runtime
}
