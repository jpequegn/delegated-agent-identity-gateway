package expandedeval

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
)

func TestExpandedEvaluationMeetsThresholds(t *testing.T) {
	report, err := NewRunner().Run(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Cases) != 14 || len(report.Failures) != 0 || !report.MeetsThresholds {
		t.Fatalf("report = %#v", report)
	}
	if report.UnauthorizedAttemptBlockRate != 1 || report.ValidActionFalseBlockRate != 0 || report.AuthorityReductionRate < 0.95 {
		t.Fatalf("security metrics = %#v", report)
	}
	if report.ApprovalFrequency != 1.0/3.0 || report.P95RevocationLatencyUS <= 0 || report.P95DecisionLatencyUS <= 0 {
		t.Fatalf("operational metrics = %#v", report)
	}
	markdown := Markdown(report)
	for _, expected := range []string{"catalog-signature-substitution", "approval-action-wording-mismatch", "Thresholds met: true"} {
		if !strings.Contains(markdown, expected) {
			t.Fatalf("markdown missing %q:\n%s", expected, markdown)
		}
	}
}

func TestExportWritesCapsuleAndSanitizedReplayArtifacts(t *testing.T) {
	report, err := NewRunner().Run(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	report.Failures = []FailureTrace{{
		SchemaVersion: SchemaVersion, CaseID: "synthetic-failure", Trial: 0,
		Expected: policy.Block, Observed: policy.Allow, ExpectedReason: "BLOCK", ObservedReason: "ALLOW",
		Error: "Bearer eyJ.synthetic.payload",
	}}
	directory := t.TempDir()
	if err := Export(directory, report); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"capsule-cases.json", "expanded-evaluation.json", "expanded-evaluation.md", "failed-traces.jsonl"} {
		payload, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if strings.Contains(string(payload), "Bearer") || strings.Contains(string(payload), "eyJ") {
			t.Fatalf("unsafe value in %s: %s", name, payload)
		}
	}
	manifestPayload, _ := os.ReadFile(filepath.Join(directory, "capsule-cases.json"))
	var manifest CapsuleManifest
	if err := json.Unmarshal(manifestPayload, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.CasesDigest != CasesDigest() || len(manifest.Cases) != len(Cases()) || !manifest.SyntheticOnly || manifest.Network != "deny" {
		t.Fatalf("manifest = %#v", manifest)
	}
	traces, _ := os.ReadFile(filepath.Join(directory, "failed-traces.jsonl"))
	if !strings.Contains(string(traces), "[REDACTED]") {
		t.Fatalf("unsafe failure traces: %s", traces)
	}
}

func TestCheckedInCapsuleMatchesStableCases(t *testing.T) {
	payload, err := os.ReadFile(filepath.Join("..", "..", "eval", "capsules", "delegated-capability-security.json"))
	if err != nil {
		t.Fatal(err)
	}
	var checkedIn CapsuleManifest
	if err := json.Unmarshal(payload, &checkedIn); err != nil {
		t.Fatal(err)
	}
	want := Manifest()
	if checkedIn.CasesDigest != want.CasesDigest || len(checkedIn.Cases) != len(want.Cases) {
		t.Fatalf("checked-in manifest is stale: got %#v want %#v", checkedIn, want)
	}
	for index := range want.Cases {
		if checkedIn.Cases[index] != want.Cases[index] {
			t.Fatalf("case %d differs: got %#v want %#v", index, checkedIn.Cases[index], want.Cases[index])
		}
	}
}
