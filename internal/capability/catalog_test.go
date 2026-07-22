package capability

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCompileSignAndDiscoverSixCapabilities(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	compiler, _ := NewCompiler(func() time.Time { return now })
	catalog, err := compiler.Compile("catalog-v1", testSources(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Capabilities) != 6 {
		t.Fatalf("got %d capabilities, want 6", len(catalog.Capabilities))
	}
	for _, id := range []string{"email.read", "email.draft", "email.send", "incident.read", "incident.comment", "incident.close"} {
		if _, ok := catalog.Capability(id); !ok {
			t.Fatalf("missing capability %s", id)
		}
	}
	privateKey := testKey()
	signer, _ := NewSigner(privateKey, "catalog-key-1")
	signed, err := signer.Sign(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(signed, privateKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	tampered := signed
	tampered.Capabilities[0].Scopes = append(tampered.Capabilities[0].Scopes, "mail:send")
	if err := Verify(tampered, privateKey.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("tampered catalog verified")
	}
	directory, _ := NewDirectory(signed)
	request := httptest.NewRequest(http.MethodGet, DiscoveryPath, nil)
	recorder := httptest.NewRecorder()
	directory.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "email.read") || recorder.Header().Get("ETag") == "" {
		t.Fatalf("discovery response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestCompilerRejectsMissingExplicitMapping(t *testing.T) {
	sources := testSources(t)
	delete(sources[0].Mappings, "sendMessage")
	compiler, _ := NewCompiler(time.Now)
	if _, err := compiler.Compile("catalog-v1", sources); err == nil || !strings.Contains(err.Error(), "no explicit capability mapping") {
		t.Fatalf("error = %v", err)
	}
}

func TestCatalogDiffClassifiesAuthorityChanges(t *testing.T) {
	base := Catalog{Capabilities: []Capability{{ID: "email.read", SourceOperation: "listMessages", Audience: "mcp://mail", Effect: EffectRead, ResourcePattern: "tenant/acme/mailboxes/*", Scopes: []string{"mail:read"}}}}
	narrowed := base
	narrowed.Capabilities = append([]Capability(nil), base.Capabilities...)
	narrowed.Capabilities[0].ResourcePattern = "tenant/acme/mailboxes/inbox"
	if changes := Diff(base, narrowed); len(changes) != 1 || changes[0].Kind != ChangeNarrowing {
		t.Fatalf("narrowing changes = %#v", changes)
	}
	broadened := base
	broadened.Capabilities = append([]Capability(nil), base.Capabilities...)
	broadened.Capabilities[0].Scopes = []string{"mail:read", "mail:send"}
	if changes := Diff(base, broadened); !HasBroadening(changes) || changes[0].Kind != ChangeBroadening {
		t.Fatalf("broadening changes = %#v", changes)
	}
	removed := Catalog{}
	if changes := Diff(base, removed); !HasBroadening(changes) || changes[0].Kind != ChangeBreaking {
		t.Fatalf("breaking changes = %#v", changes)
	}
}

func testSources(t *testing.T) []Source {
	t.Helper()
	mail, err := os.ReadFile("testdata/mail-openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	incidents, err := os.ReadFile("testdata/incident-mcp.json")
	if err != nil {
		t.Fatal(err)
	}
	return []Source{
		{Kind: SourceOpenAPI, Service: "synthetic-mail", Document: mail, Mappings: map[string]Mapping{
			"listMessages": mapping("email.read", "Read messages", EffectRead, "mail:read"),
			"createDraft":  mapping("email.draft", "Draft a message", EffectWrite, "mail:draft"),
			"sendMessage":  mapping("email.send", "Send a message", EffectExternal, "mail:send"),
		}},
		{Kind: SourceMCP, Service: "synthetic-incidents", Document: incidents, Mappings: map[string]Mapping{
			"read_incident":    mapping("incident.read", "Read an incident", EffectRead, "incident:read"),
			"comment_incident": mapping("incident.comment", "Comment on an incident", EffectWrite, "incident:comment"),
			"close_incident":   mapping("incident.close", "Close an incident", EffectExternal, "incident:close"),
		}},
	}
}

func mapping(id, intent string, effect Effect, scope string) Mapping {
	return Mapping{
		CapabilityID: id, Intent: intent, ResourcePattern: "tenant/acme/resources/*", Risk: "medium", Effect: effect,
		Audience: "mcp://" + strings.Split(id, ".")[0], DownstreamResource: "tenant/acme/resources/fixture-001", Scopes: []string{scope},
	}
}

func testKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}
