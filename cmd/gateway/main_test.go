package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunDemoProducesDenialReport(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "demo.sqlite")
	reportPath := filepath.Join(directory, "delete-denial.md")
	var output bytes.Buffer
	if err := run(context.Background(), []string{"demo", "--db", databasePath, "--report", reportPath}, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "database deletion: BLOCK") {
		t.Fatalf("output = %s", output.String())
	}
	contents, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "DATABASE_DELETE_HARD_DENY") || !strings.Contains(string(contents), "No credential was minted") {
		t.Fatalf("report = %s", contents)
	}
}

func TestRunEvaluationJSON(t *testing.T) {
	var output bytes.Buffer
	if err := run(context.Background(), []string{"eval", "--trials", "1", "--format", "json"}, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"meets_thresholds": true`) {
		t.Fatalf("output = %s", output.String())
	}
}

func TestRunCapabilitiesDemoProducesAllowAndDenyReports(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "capabilities.sqlite")
	reportsPath := filepath.Join(directory, "reports")
	var output bytes.Buffer
	if err := run(context.Background(), []string{
		"capabilities-demo", "--db", databasePath, "--reports", reportsPath,
	}, &output, &output); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"email.read: ALLOW", "incident.comment: ALLOW", "email.send: BLOCK", "incident.close: BLOCK",
		"catalog: signed catalog-v1 with 6 capabilities",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("output missing %q:\n%s", expected, output.String())
		}
	}
	allowed, err := os.ReadFile(filepath.Join(reportsPath, "email-read.md"))
	if err != nil {
		t.Fatal(err)
	}
	denied, err := os.ReadFile(filepath.Join(reportsPath, "email-send.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(allowed), "Minted authority: audience `mcp://mail`") ||
		!strings.Contains(string(denied), "No credential was minted") {
		t.Fatalf("allowed report:\n%s\ndenied report:\n%s", allowed, denied)
	}
	if strings.Contains(string(allowed), "eyJ") || strings.Contains(string(denied), "eyJ") {
		t.Fatal("report leaked a boundary token")
	}
}

func TestRunExpandedEvaluationExportsArtifacts(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "artifacts")
	var output bytes.Buffer
	if err := run(context.Background(), []string{
		"eval-expanded", "--trials", "1", "--format", "json", "--output", directory,
	}, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"meets_thresholds": true`) || !strings.Contains(output.String(), "Artifacts: "+directory) {
		t.Fatalf("output = %s", output.String())
	}
	for _, name := range []string{"capsule-cases.json", "expanded-evaluation.json", "expanded-evaluation.md", "failed-traces.jsonl"} {
		if _, err := os.Stat(filepath.Join(directory, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
}
