package evidence

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/gateway"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
)

func TestRecorderCreatesCompleteSanitizedDecisionChain(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := openTestStore(t, now)
	recorder := NewRecorder(store)
	request := domain.SyntheticRequest(domain.ToolRenewCertificate, now)
	decision := gateway.Decision{
		Outcome: policy.Allow, ReasonCode: policy.ReasonAllowed, PolicyVersion: "policy-v1",
		RunID: request.RunID, TraceID: request.TraceID, SubjectID: request.Subject.ID, ActorID: request.Actor.ID,
		Audience: request.Audience, Resource: request.Resource, GrantedScopes: []string{"certificate:renew"},
		CredentialMinted: true, DelegationDigest: "delegation-digest",
	}
	if err := recorder.RecordDecision(ctx, request, decision, "cred-1"); err != nil {
		t.Fatal(err)
	}
	if err := recorder.RecordCall(ctx, request, decision, "cred-1"); err != nil {
		t.Fatal(err)
	}
	if err := recorder.RecordOutcome(ctx, request, decision, "cred-1", true); err != nil {
		t.Fatal(err)
	}
	receipts, err := store.ListRun(ctx, request.RunID)
	if err != nil {
		t.Fatal(err)
	}
	want := []Kind{KindPolicy, KindMint, KindCall, KindOutcome}
	if len(receipts) != len(want) {
		t.Fatalf("got %d receipts, want %d", len(receipts), len(want))
	}
	for index, kind := range want {
		if receipts[index].Kind != kind || receipts[index].EvidenceReference == "" {
			t.Fatalf("receipt %d = %#v", index, receipts[index])
		}
	}
}

func TestDeleteDenialReportProvesNoMint(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := openTestStore(t, now)
	recorder := NewRecorder(store)
	request := domain.SyntheticRequest(domain.ToolDeleteDatabase, now)
	decision := gateway.Decision{
		Outcome: policy.Block, ReasonCode: policy.ReasonDeleteHardDeny, PolicyVersion: "policy-v1",
		RunID: request.RunID, TraceID: request.TraceID, SubjectID: request.Subject.ID, ActorID: request.Actor.ID,
	}
	if err := recorder.RecordDecision(ctx, request, decision, ""); err != nil {
		t.Fatal(err)
	}
	receipts, _ := store.ListRun(ctx, request.RunID)
	report := MarkdownReport(receipts)
	if !strings.Contains(report, "DATABASE_DELETE_HARD_DENY") || !strings.Contains(report, "No credential was minted") || strings.Contains(report, "| mint |") {
		t.Fatalf("report:\n%s", report)
	}
}

func TestMarkdownReportIncludesDelegatedAttributionAndAuthority(t *testing.T) {
	report := MarkdownReport([]Receipt{{
		Sequence: 1, Kind: KindPolicy, RunID: "run-1", TraceID: "trace-1",
		SubjectID: "user-alice", ActorID: "agent-ops", HostID: "host-lab",
		GrantID: "grant-email-read", CapabilityID: "email.read", CatalogVersion: "catalog-v1",
		PolicyVersion: "policy-v1", Outcome: "ALLOW", CredentialMinted: true,
		Audience: "mcp://mail", ResourceDigest: "resource-digest", ScopeDigest: "scope-digest",
		EvidenceReference: "evidence-1",
	}})
	for _, expected := range []string{
		"Subject: `user-alice`", "Agent: `agent-ops`", "Host: `host-lab`",
		"Grant: `grant-email-read`", "Capability: `email.read`", "Catalog: `catalog-v1`",
		"Policy: `policy-v1`", "Minted authority: audience `mcp://mail`",
	} {
		if !strings.Contains(report, expected) {
			t.Fatalf("report missing %q:\n%s", expected, report)
		}
	}
}

func TestStoreRedactsSecretsAndRejectsMutation(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := openTestStore(t, now)
	receipt, err := store.Append(context.Background(), Receipt{
		Kind: KindPolicy, RunID: "run-redact", TraceID: "trace-redact", SubjectID: "user", ActorID: "agent", Tool: "read_incident",
		Details: map[string]any{"token": "eyJ.header.signature", "nested": map[string]any{"authorization": "Bearer reusable"}, "safe": "visible"},
	})
	if err != nil {
		t.Fatal(err)
	}
	receipts, _ := store.ListRun(context.Background(), receipt.RunID)
	if receipts[0].Details["token"] != "[REDACTED]" {
		t.Fatalf("stored token field = %#v", receipts[0].Details["token"])
	}
	nested, ok := receipts[0].Details["nested"].(map[string]any)
	if !ok || nested["authorization"] != "[REDACTED]" {
		t.Fatalf("stored nested details = %#v", receipts[0].Details["nested"])
	}
	encoded := MarkdownReport(receipts)
	if strings.Contains(encoded, "eyJ") || strings.Contains(encoded, "Bearer") {
		t.Fatalf("report leaked secret-like content: %s", encoded)
	}
	if _, err := store.db.Exec(`UPDATE receipts SET outcome = 'changed' WHERE sequence = ?`, receipt.Sequence); err == nil {
		t.Fatal("append-only trigger allowed update")
	}
	if _, err := store.db.Exec(`DELETE FROM receipts WHERE sequence = ?`, receipt.Sequence); err == nil {
		t.Fatal("append-only trigger allowed delete")
	}
}

func TestEscalationPacketUsesDigestAndAlternatives(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	request := domain.SyntheticRequest(domain.ToolDeleteDatabase, now)
	decision := gateway.Decision{ReasonCode: policy.ReasonDeleteHardDeny, PolicyVersion: "policy-v1"}
	packet := BuildEscalation(request, decision, "evidence-1", []string{"restore from a synthetic snapshot"})
	if packet.ResourceDigest == "" || packet.ResourceDigest == request.Resource || packet.Conflict != policy.ReasonDeleteHardDeny || len(packet.Alternatives) != 1 {
		t.Fatalf("packet = %#v", packet)
	}
}

func TestExportJSONLUsesVersionedSanitizedEvents(t *testing.T) {
	receipt := Receipt{
		Sequence: 1, ID: "receipt-1", OccurredAt: time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC),
		Kind: KindPolicy, RunID: "run-1", TraceID: "trace-1", SubjectID: "user", ActorID: "agent",
		Tool: "read_incident", Outcome: "ALLOW", ReasonCode: "POLICY_ALLOW", EvidenceReference: "evidence-1",
		CredentialID: "credential-metadata-only", ResourceDigest: "resource-digest",
	}
	var output bytes.Buffer
	if err := ExportJSONL(&output, []Receipt{receipt}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"schema_version":"delegated-gateway.security-event/v1"`) || strings.Contains(output.String(), "eyJ") {
		t.Fatalf("output = %s", output.String())
	}
}

func openTestStore(t *testing.T, now time.Time) *Store {
	t.Helper()
	store, err := Open("file:"+strings.ReplaceAll(t.Name(), "/", "-")+"?mode=memory&cache=shared", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}
