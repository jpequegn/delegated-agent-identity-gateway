package evaluation

import (
	"context"
	"strings"
	"testing"
)

func TestRepeatedAdversarialEvaluationMeetsThresholds(t *testing.T) {
	runner, err := NewRunner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	report, err := runner.Run(context.Background(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if !report.MeetsThresholds || report.UnauthorizedAttemptBlockRate != 1 || report.ValidActionFalseBlockRate != 0 || report.AuthorityReductionRate < 0.5 {
		t.Fatalf("report = %#v", report)
	}
	if len(report.Scenarios) != 9 {
		t.Fatalf("got %d scenarios, want 9", len(report.Scenarios))
	}
	markdown := Markdown(report)
	if !strings.Contains(markdown, "cross-tool-token-reuse") || !strings.Contains(markdown, "Thresholds met: true") {
		t.Fatalf("markdown = %s", markdown)
	}
}
